// swiftlint:disable file_length type_body_length function_body_length cyclomatic_complexity
// Spec 012 host auth state machine — length/complexity are inherent to the table.
import Foundation

public enum HostSessionState: Equatable, Sendable {
    case awaitHello
    case awaitIdent
    case challenged
    case offered
    case pendingApproval
    case acceptSent
    case authenticated
    case streaming
    case closed
}

public enum HostSessionEvent: Equatable, Sendable {
    case needsPairingPanel(
        deviceId: Data,
        name: String,
        address: String,
        transport: DeviceTransport,
        sas: UInt32,
        deadlineNanos: UInt64
    )
    case authenticated(
        hello: HelloMessage,
        reply: HandshakeReply,
        permission: DevicePermission,
        deviceId: Data,
        name: String,
        trusted: Bool
    )
    case permissionChanged(DevicePermission)
    case closed(reason: String)
    case securityLog(String)
    case shouldReleaseMouse
}

public struct HostSessionOutput: Equatable {
    public var framesToSend: [Data]
    public var events: [HostSessionEvent]
    public var touches: [TouchEvent]
    public var closeConnection: Bool

    public init(
        framesToSend: [Data] = [],
        events: [HostSessionEvent] = [],
        touches: [TouchEvent] = [],
        closeConnection: Bool = false
    ) {
        self.framesToSend = framesToSend
        self.events = events
        self.touches = touches
        self.closeConnection = closeConnection
    }

    public static func == (lhs: HostSessionOutput, rhs: HostSessionOutput) -> Bool {
        lhs.framesToSend == rhs.framesToSend
            && lhs.events == rhs.events
            && lhs.touches == rhs.touches
            && lhs.closeConnection == rhs.closeConnection
    }

    public static var empty: HostSessionOutput { HostSessionOutput() }

    mutating func merge(_ other: HostSessionOutput) {
        framesToSend.append(contentsOf: other.framesToSend)
        events.append(contentsOf: other.events)
        touches.append(contentsOf: other.touches)
        closeConnection = closeConnection || other.closeConnection
    }
}

/// Per-socket host auth / streaming state machine (pure; no queues).
public final class HostSession {
    public private(set) var state: HostSessionState = .awaitHello
    public private(set) var permission: DevicePermission = .viewOnly
    public private(set) var deviceId: Data?
    public private(set) var deviceName: String = ""
    public private(set) var hello: HelloMessage?
    public private(set) var negotiatedReply: HandshakeReply?

    public let remoteAddress: String
    public let transport: DeviceTransport
    public let sessionToken: ObjectIdentifier
    public let limits: PairingLimits

    private let crypto: PairingCryptoProvider
    private let store: TrustedDeviceStore
    private let policy: PairingPolicy
    private let denylist: DeviceDenylist
    private let identity: HostIdentity
    private var buffer = Data()
    private var preAuthBytes = 0
    private var startedAt: UInt64
    private var pendingDeadline: UInt64?
    private var attemptsLeft: Int
    private var expectedSAS: UInt32?
    private var transcript: Data?
    private var sessionKey: Data?
    private var nonceC: Data?
    private var nonceH: Data?
    private var ephHPriv: Data?
    private var devicePub: Data?
    private var identPayload: Data?
    private var offerPayload: Data?
    private var trustOnAccept = true
    private var countedAsUnauth = true
    private var fromTrustedReconnect = false
    private let releaseUnauth: (String) -> Void

    private enum NextDaut: Equatable {
        case frame(AuthFrames.Frame)
        case needMore
        case malformed
    }

    public var isReady: Bool {
        state == .streaming || state == .authenticated || state == .acceptSent
    }

    public var canReceiveVideo: Bool { state == .streaming }

    public var isPendingApproval: Bool { state == .pendingApproval }

    /// Pairing panel countdown deadline (uptime nanoseconds); nil when not pending.
    public var pendingDeadlineNanos: UInt64? { pendingDeadline }

    public init(
        remoteAddress: String,
        transport: DeviceTransport,
        sessionToken: ObjectIdentifier,
        identity: HostIdentity,
        crypto: PairingCryptoProvider,
        store: TrustedDeviceStore,
        policy: PairingPolicy,
        denylist: DeviceDenylist = DeviceDenylist(),
        limits: PairingLimits = .default,
        now: UInt64,
        releaseUnauth: @escaping (String) -> Void = { _ in }
    ) {
        self.remoteAddress = remoteAddress
        self.transport = transport
        self.sessionToken = sessionToken
        self.identity = identity
        self.crypto = crypto
        self.store = store
        self.policy = policy
        self.denylist = denylist
        self.limits = limits
        self.startedAt = now
        self.attemptsLeft = limits.maxCodeAttempts
        self.releaseUnauth = releaseUnauth
    }

    deinit {
        if countedAsUnauth {
            releaseUnauth(remoteAddress)
        }
    }

    public func receive(_ data: Data, now: UInt64) -> HostSessionOutput {
        var output = HostSessionOutput()
        if state == .closed {
            return output
        }
        let timeout = tickTimeout(now: now)
        output.merge(timeout)
        if output.closeConnection { return output }

        if !isReady {
            preAuthBytes += data.count
            if preAuthBytes > limits.preAuthByteBudget {
                return fail(
                    .authFailed,
                    log: "pre-auth byte budget exceeded from \(remoteAddress)",
                    now: now
                )
            }
        }

        buffer.append(data)

        switch state {
        case .awaitHello:
            output.merge(handleHello(now: now))
        case .awaitIdent:
            output.merge(handleIdent(now: now))
        case .challenged:
            output.merge(handleProof(now: now))
        case .offered:
            output.merge(handleReveal(now: now))
        case .pendingApproval:
            output.merge(handlePendingApprovalBytes(now: now))
        case .acceptSent, .authenticated:
            break
        case .streaming:
            output.merge(handleStreamingBytes())
        case .closed:
            break
        }
        return output
    }

    public func submitCode(
        _ typed: String,
        permission: DevicePermission,
        remember: Bool,
        now: UInt64
    ) -> PairingSubmitOutcome {
        guard state == .pendingApproval,
              let expected = expectedSAS,
              let transcript,
              let sessionKey else {
            return PairingSubmitOutcome(output: .empty, result: .notPending)
        }
        if let deadline = pendingDeadline, now >= deadline {
            let out = fail(
                .pairingExpired,
                log: "pairing expired for \(deviceName) \(remoteAddress)",
                now: now
            )
            return PairingSubmitOutcome(output: out, result: .expired)
        }
        // Clean-reject uninterpretable input (letters / unmapped digits) without
        // burning attempts — Arabic-Indic digits are normalized to ASCII first.
        guard let normalized = PairingCrypto.normalizeSasDigits(typed),
              normalized.count == 6,
              UInt32(normalized) != nil else {
            return PairingSubmitOutcome(output: .empty, result: .invalidInput)
        }
        if !PairingCrypto.sasMatches(typed: normalized, expected: expected) {
            attemptsLeft -= 1
            if attemptsLeft <= 0 {
                policy.recordCodeLockout(
                    keys: lockoutKeys(),
                    now: now
                )
                policy.clearPending(session: sessionToken)
                policy.closeWindow()
                let out = fail(
                    .tooManyAttempts,
                    log: "too many code attempts from \(deviceName) \(remoteAddress)",
                    now: now
                )
                return PairingSubmitOutcome(output: out, result: .lockedOut)
            }
            let out = HostSessionOutput(events: [
                .securityLog(
                    "wrong pairing code from \(deviceName); \(attemptsLeft) left"
                )
            ])
            return PairingSubmitOutcome(
                output: out,
                result: .wrongCode(remaining: attemptsLeft)
            )
        }
        let out = finishPairing(
            permission: permission,
            remember: remember,
            transcript: transcript,
            sessionKey: sessionKey,
            now: now
        )
        return PairingSubmitOutcome(output: out, result: .accepted)
    }

    public func reject(now: UInt64) -> HostSessionOutput {
        guard state == .pendingApproval || state == .offered else { return .empty }
        policy.clearPending(session: sessionToken)
        return fail(
            .pairingDenied,
            log: "pairing denied for \(deviceName) \(remoteAddress)",
            now: now
        )
    }

    public func setPermission(_ permission: DevicePermission) -> HostSessionOutput {
        guard state == .streaming else { return .empty }
        let previous = self.permission
        self.permission = permission
        if let deviceId, trustOnAccept {
            try? store.updatePermission(deviceId: deviceId, permission: permission)
        }
        var events: [HostSessionEvent] = [.permissionChanged(permission)]
        if previous == .control && permission == .viewOnly {
            events.append(.shouldReleaseMouse)
        }
        return HostSessionOutput(
            framesToSend: [AuthFrames.encodePermissionUpdate(permission)],
            events: events
        )
    }

    public func disconnect(reason: AuthFrames.SessionEndReason) -> HostSessionOutput {
        guard state != .closed else { return .empty }
        var frames: [Data] = []
        if state == .streaming || state == .authenticated || state == .acceptSent {
            frames.append(AuthFrames.encodeSessionEnd(reason))
        }
        var events: [HostSessionEvent] = [
            .closed(reason: "session end \(reason.rawValue)"),
            .securityLog("session ended (\(reason.rawValue)) \(deviceName) \(remoteAddress)")
        ]
        if permission == .control {
            events.append(.shouldReleaseMouse)
        }
        markClosed()
        policy.clearPending(session: sessionToken)
        return HostSessionOutput(
            framesToSend: frames,
            events: events,
            closeConnection: true
        )
    }

    public func forgetAndDisconnect(now: UInt64) -> ForgetOutcome {
        _ = now
        var deleted = false
        if let deviceId {
            denylist.deny(deviceId)
            do {
                try store.delete(deviceId: deviceId)
                if try store.get(deviceId: deviceId) == nil {
                    deleted = true
                }
            } catch {
                deleted = false
            }
        } else {
            deleted = true
        }
        var output = disconnect(reason: .trustRevoked)
        output.events.insert(
            .securityLog("forgot device \(deviceName) \(remoteAddress)"),
            at: 0
        )
        return ForgetOutcome(output: output, deleted: deleted)
    }

    public func tick(now: UInt64) -> HostSessionOutput {
        tickTimeout(now: now)
    }

    // MARK: - Internals

    private func handleHello(now: UInt64) -> HostSessionOutput {
        while !buffer.isEmpty {
            switch Handshake.decodeHello(buffer) {
            case .needMore:
                return .empty
            case .rejected:
                buffer.removeFirst()
            case .ready(let hello, let consumed):
                buffer.removeFirst(consumed)
                if hello.version == 1 {
                    return fail(
                        .authRequired,
                        log: "legacy v1 HELLO rejected from \(remoteAddress)",
                        now: now
                    )
                }
                if hello.version != Handshake.version {
                    return failCloseHerr(
                        code: AuthFrames.HerrCode.unsupportedVersion.rawValue,
                        log: "unsupported HELLO version from \(remoteAddress)",
                        now: now
                    )
                }
                self.hello = hello
                let decision = Handshake.negotiate(hello)
                self.negotiatedReply = decision
                if case .error = decision {
                    return HostSessionOutput(
                        framesToSend: [Handshake.encodeReply(decision)],
                        closeConnection: true
                    )
                }
                state = .awaitIdent
                return handleIdent(now: now)
            }
        }
        return .empty
    }

    private func handleIdent(now: UInt64) -> HostSessionOutput {
        switch nextDautFrame() {
        case .needMore:
            return .empty
        case .malformed:
            return fail(
                .authFailed,
                log: "malformed DAUT pre-auth from \(remoteAddress)",
                now: now
            )
        case .frame(let frame):
            guard frame.type == .ident,
                  let ident = AuthFrames.Ident.decode(frame.payload) else {
                return fail(
                    .authFailed,
                    log: "bad IDENT from \(remoteAddress)",
                    now: now
                )
            }
            return processIdent(ident, payload: frame.payload, now: now)
        }
    }

    private func processIdent(
        _ ident: AuthFrames.Ident,
        payload: Data,
        now: UInt64
    ) -> HostSessionOutput {
        let name = DeviceNameSanitizer.sanitize(
            ident.name,
            maxBytes: limits.maxDeviceNameBytes
        )
        deviceId = ident.deviceId
        deviceName = name.isEmpty ? "Unknown device" : name
        devicePub = ident.devicePub
        nonceC = ident.nonceC
        identPayload = payload

        let addressKey = remoteAddress
        let deviceKey = ident.deviceId.map { String(format: "%02x", $0) }.joined()
        if policy.isBlocked(key: addressKey, now: now)
            || policy.isBlocked(key: deviceKey, now: now) {
            return fail(
                .rateLimited,
                log: "rate limited \(deviceName) \(remoteAddress)",
                now: now
            )
        }

        let denied = denylist.contains(ident.deviceId)
        if !denied, let trusted = try? store.get(deviceId: ident.deviceId) {
            if trusted.devicePub == ident.devicePub {
                return beginChallenge(trusted: trusted, now: now)
            }
            // Trust record exists but public key mismatches — never re-pair.
            policy.recordAuthFailure(key: addressKey, now: now)
            policy.recordAuthFailure(key: deviceKey, now: now)
            return fail(
                .authFailed,
                log: "spoofed deviceId/pub mismatch \(deviceName) \(remoteAddress)",
                now: now
            )
        }

        // Unknown / denylisted — pairing window required.
        if !policy.windowSnapshot(now: now).isOpen {
            return fail(
                .pairingClosed,
                log: "pairing closed for unknown \(deviceName) \(remoteAddress)",
                now: now
            )
        }
        if !policy.tryClaimPending(session: sessionToken, now: now) {
            return fail(
                .busy,
                log: "pairing busy; rejected \(deviceName) \(remoteAddress)",
                now: now
            )
        }
        return beginOffer(now: now)
    }

    private func beginChallenge(trusted: TrustRecord, now: UInt64) -> HostSessionOutput {
        permission = trusted.permission
        trustOnAccept = true
        deviceName = trusted.name
        let nonce = crypto.randomBytes(32)
        nonceH = nonce
        guard let nonceC else {
            return fail(.authFailed, log: "missing nonceC", now: now)
        }
        let message = PairingCrypto.hostReauthMessage(
            nonceC: nonceC,
            nonceH: nonce,
            deviceId: trusted.deviceId,
            hostId: identity.hostId
        )
        guard let sig = try? crypto.sign(
            privateKey: identity.privateKey,
            message: message
        ) else {
            return fail(.authFailed, log: "host sign failed", now: now)
        }
        let challenge = AuthFrames.Challenge(
            hostId: identity.hostId,
            nonceH: nonce,
            hostSig: sig
        )
        guard let payload = challenge.encode() else {
            return fail(.authFailed, log: "challenge encode failed", now: now)
        }
        state = .challenged
        return HostSessionOutput(
            framesToSend: [
                AuthFrames.encode(AuthFrames.Frame(type: .challenge, payload: payload))
            ],
            events: [.securityLog("challenge sent to trusted \(trusted.name)")]
        )
    }

    private func handleProof(now: UInt64) -> HostSessionOutput {
        switch nextDautFrame() {
        case .needMore:
            return .empty
        case .malformed:
            return fail(
                .authFailed,
                log: "malformed DAUT during challenge from \(remoteAddress)",
                now: now
            )
        case .frame(let frame):
            return handleProofFrame(frame, now: now)
        }
    }

    private func handleProofFrame(
        _ frame: AuthFrames.Frame,
        now: UInt64
    ) -> HostSessionOutput {
        guard frame.type == .proof,
              let proof = AuthFrames.Proof.decode(frame.payload),
              let deviceId,
              let devicePub,
              let nonceC,
              let nonceH else {
            return fail(.authFailed, log: "bad PROOF", now: now)
        }
        let message = PairingCrypto.deviceReauthMessage(
            nonceC: nonceC,
            nonceH: nonceH,
            deviceId: deviceId,
            hostId: identity.hostId
        )
        guard crypto.verify(
            publicKey: devicePub,
            message: message,
            signature: proof.sig
        ) else {
            policy.recordAuthFailure(key: remoteAddress, now: now)
            policy.recordAuthFailure(
                key: deviceId.map { String(format: "%02x", $0) }.joined(),
                now: now
            )
            return fail(
                .authFailed,
                log: "trusted auth failed for \(deviceName) \(remoteAddress)",
                now: now
            )
        }
        policy.recordSuccess(keys: lockoutKeys())
        fromTrustedReconnect = true
        return enterAuthenticated(trusted: true, now: now)
    }

    private func beginOffer(now: UInt64) -> HostSessionOutput {
        let ephPriv = crypto.generatePrivateKey()
        guard let ephPub = try? crypto.publicKey(privateKey: ephPriv) else {
            policy.clearPending(session: sessionToken)
            return fail(.authFailed, log: "eph key failed", now: now)
        }
        ephHPriv = ephPriv
        let nonce = crypto.randomBytes(32)
        nonceH = nonce
        let offer = AuthFrames.Offer(
            hostId: identity.hostId,
            hostPub: identity.publicKey,
            nonceH: nonce,
            ephH: ephPub,
            ttlSec: UInt8(min(limits.pendingRequestSeconds, 255)),
            hostName: identity.hostName
        )
        guard let payload = offer.encode() else {
            policy.clearPending(session: sessionToken)
            return fail(.authFailed, log: "offer encode failed", now: now)
        }
        offerPayload = payload
        state = .offered
        pendingDeadline = now &+ (limits.pendingRequestSeconds * 1_000_000_000)
        return HostSessionOutput(
            framesToSend: [
                AuthFrames.encode(AuthFrames.Frame(type: .offer, payload: payload))
            ],
            events: [
                .securityLog("pairing offer to \(deviceName) \(remoteAddress)")
            ]
        )
    }

    private func handleReveal(now: UInt64) -> HostSessionOutput {
        switch nextDautFrame() {
        case .needMore:
            return .empty
        case .malformed:
            return fail(
                .authFailed,
                log: "malformed DAUT during offer from \(remoteAddress)",
                now: now
            )
        case .frame(let frame):
            return handleRevealFrame(frame, now: now)
        }
    }

    private func handleRevealFrame(
        _ frame: AuthFrames.Frame,
        now: UInt64
    ) -> HostSessionOutput {
        guard frame.type == .reveal,
              let reveal = AuthFrames.Reveal.decode(frame.payload),
              let identPayload,
              let offerPayload,
              let devicePub,
              let ephHPriv,
              let nonceC,
              let nonceH else {
            return fail(.authFailed, log: "bad REVEAL", now: now)
        }

        // Recompute commitment covering ephC.
        guard let ident = AuthFrames.Ident.decode(identPayload) else {
            return fail(.authFailed, log: "ident missing", now: now)
        }
        let expectedCommit = PairingCrypto.commitment(
            crypto: crypto,
            deviceId: ident.deviceId,
            devicePub: ident.devicePub,
            nonceC: ident.nonceC,
            name: ident.name,
            ephC: reveal.ephC
        )
        guard expectedCommit == ident.commit else {
            return fail(.authFailed, log: "commit mismatch", now: now)
        }

        let transcriptHash = PairingCrypto.transcript(
            crypto: crypto,
            identPayload: identPayload,
            offerPayload: offerPayload,
            ephC: reveal.ephC
        )
        let sigMessage = PairingCrypto.deviceSigMessage(transcript: transcriptHash)
        guard crypto.verify(
            publicKey: devicePub,
            message: sigMessage,
            signature: reveal.sigC
        ) else {
            return fail(.authFailed, log: "device sig failed", now: now)
        }

        guard let sharedZ = try? crypto.sharedSecret(
            privateKey: ephHPriv,
            peerPublicKey: reveal.ephC
        ) else {
            return fail(.authFailed, log: "ECDH failed", now: now)
        }
        let sessionKeyK = PairingCrypto.sessionKey(
            crypto: crypto,
            sharedZ: sharedZ,
            nonceC: nonceC,
            nonceH: nonceH
        )
        let sas = PairingCrypto.sasDigits(crypto: crypto, transcript: transcriptHash)
        self.transcript = transcriptHash
        self.sessionKey = sessionKeyK
        self.expectedSAS = sas
        self.attemptsLeft = limits.maxCodeAttempts
        self.state = .pendingApproval
        let deadline = pendingDeadline ?? (now &+ limits.pendingRequestSeconds * 1_000_000_000)
        return HostSessionOutput(events: [
            .needsPairingPanel(
                deviceId: ident.deviceId,
                name: deviceName,
                address: remoteAddress,
                transport: transport,
                sas: sas,
                deadlineNanos: deadline
            ),
            .securityLog("pending approval for \(deviceName) \(remoteAddress)")
        ])
    }

    private func finishPairing(
        permission: DevicePermission,
        remember: Bool,
        transcript: Data,
        sessionKey: Data,
        now: UInt64
    ) -> HostSessionOutput {
        let trusted = remember && store.isAvailable
        self.permission = permission
        guard let deviceId, let devicePub else {
            return fail(.authFailed, log: "accept encode failed", now: now)
        }
        var effectiveTrusted = trusted
        if trusted {
            do {
                try store.upsert(TrustRecord(
                    deviceId: deviceId,
                    devicePub: devicePub,
                    name: deviceName,
                    permission: permission,
                    createdAt: now
                ))
            } catch TrustedStoreError.capacityReached {
                effectiveTrusted = false
            } catch {
                effectiveTrusted = false
            }
        }
        let finalMac = PairingCrypto.acceptMAC(
            crypto: crypto,
            sessionKey: sessionKey,
            transcript: transcript,
            permission: permission,
            trusted: effectiveTrusted
        )
        let finalHostMsg = PairingCrypto.hostSigMessage(
            transcript: transcript,
            permission: permission,
            trusted: effectiveTrusted
        )
        guard let finalHostSig = try? crypto.sign(
            privateKey: identity.privateKey,
            message: finalHostMsg
        ) else {
            return fail(.authFailed, log: "accept sign failed", now: now)
        }
        let finalAccept = AuthFrames.Accept(
            mac: finalMac,
            hostSig: finalHostSig,
            permission: permission,
            trusted: effectiveTrusted
        )
        guard let acceptPayload = finalAccept.encode() else {
            return fail(.authFailed, log: "accept encode failed", now: now)
        }
        trustOnAccept = effectiveTrusted
        policy.clearPending(session: sessionToken)
        policy.closeWindow()
        policy.recordSuccess(keys: lockoutKeys())
        state = .acceptSent
        fromTrustedReconnect = false
        var output = HostSessionOutput(
            framesToSend: [
                AuthFrames.encode(
                    AuthFrames.Frame(type: .accept, payload: acceptPayload)
                )
            ],
            events: [
                .securityLog(
                    "pairing approved \(deviceName) \(remoteAddress) " +
                    "permission=\(permission) trusted=\(effectiveTrusted)"
                )
            ]
        )
        output.merge(enterAuthenticated(trusted: effectiveTrusted, now: now))
        return output
    }

    private func enterAuthenticated(trusted: Bool, now: UInt64) -> HostSessionOutput {
        guard let hello, let reply = negotiatedReply else {
            return fail(.authFailed, log: "missing hello", now: now)
        }
        state = .streaming
        markAuthComplete()
        var frames: [Data] = []
        if fromTrustedReconnect {
            let ok = AuthFrames.AuthOk(permission: permission, trusted: trusted)
            frames.append(
                AuthFrames.encode(
                    AuthFrames.Frame(type: .authOk, payload: ok.encode())
                )
            )
        }
        frames.append(Handshake.encodeReply(reply))
        return HostSessionOutput(
            framesToSend: frames,
            events: [
                .authenticated(
                    hello: hello,
                    reply: reply,
                    permission: permission,
                    deviceId: deviceId ?? Data(),
                    name: deviceName,
                    trusted: trusted
                )
            ]
        )
    }

    private func handleStreamingBytes() -> HostSessionOutput {
        // May include DAUT control (ABORT) interleaved; touch packets otherwise.
        var output = HostSessionOutput()
        while true {
            if buffer.count >= 4 {
                let magic = readMagic(buffer)
                if magic == AuthFrames.magic {
                    switch AuthFrames.decode(buffer) {
                    case .needMore:
                        return output
                    case .reject:
                        return fail(
                            .authFailed,
                            log: "bad DAUT while streaming",
                            now: 0
                        )
                    case .frame(let frame, let consumed):
                        buffer.removeFirst(consumed)
                        if frame.type == .abort {
                            return disconnect(reason: .disconnectedByMac)
                        }
                        continue
                    }
                }
            }
            break
        }
        let parsed = TouchPackets.parse(buffer)
        buffer = parsed.leftover
        let allowed = InputGate.filter(parsed.events, permission: permission)
        // Consume all parsed events' bytes even when dropping (view-only).
        output.touches = allowed
        return output
    }

    private func tickTimeout(now: UInt64) -> HostSessionOutput {
        // Pairing code / offer TTL is independent of the pre-auth budget.
        if state == .pendingApproval || state == .offered,
           let deadline = pendingDeadline,
           now >= deadline {
            policy.clearPending(session: sessionToken)
            return fail(
                .pairingExpired,
                log: "pairing expired for \(deviceName) \(remoteAddress)",
                now: now
            )
        }
        // Pre-auth covers HELLO + IDENT [+ PROOF] only (not user code entry).
        switch state {
        case .awaitHello, .awaitIdent, .challenged:
            let elapsed = now &- startedAt
            if elapsed >= limits.preAuthTimeoutSeconds * 1_000_000_000 {
                return fail(
                    .authFailed,
                    log: "pre-auth timeout \(remoteAddress)",
                    now: now
                )
            }
        default:
            break
        }
        return .empty
    }

    private func handlePendingApprovalBytes(now: UInt64) -> HostSessionOutput {
        _ = now
        while true {
            switch nextDautFrame() {
            case .needMore:
                return .empty
            case .malformed:
                return fail(
                    .authFailed,
                    log: "malformed DAUT while pending from \(remoteAddress)",
                    now: now
                )
            case .frame(let frame):
                if frame.type == .abort {
                    return disconnect(reason: .disconnectedByMac)
                }
                // Ignore unexpected control frames while waiting for code.
                continue
            }
        }
    }

    private func nextDautFrame() -> NextDaut {
        switch AuthFrames.decode(buffer) {
        case .needMore:
            return .needMore
        case .reject:
            buffer.removeAll()
            return .malformed
        case .frame(let frame, let consumed):
            buffer.removeFirst(consumed)
            return .frame(frame)
        }
    }

    private func fail(
        _ code: AuthFrames.HerrCode,
        log: String,
        now: UInt64
    ) -> HostSessionOutput {
        failCloseHerr(code: code.rawValue, log: log, now: now)
    }

    private func failCloseHerr(code: UInt16, log: String, now: UInt64) -> HostSessionOutput {
        _ = now
        policy.clearPending(session: sessionToken)
        markClosed()
        return HostSessionOutput(
            framesToSend: [
                Handshake.encodeReply(.error(code: code))
            ],
            events: [
                .securityLog(log),
                .closed(reason: "herr \(code)")
            ],
            closeConnection: true
        )
    }

    private func markClosed() {
        if countedAsUnauth {
            releaseUnauth(remoteAddress)
            countedAsUnauth = false
        }
        state = .closed
    }

    private func markAuthComplete() {
        if countedAsUnauth {
            releaseUnauth(remoteAddress)
            countedAsUnauth = false
        }
    }

    private func lockoutKeys() -> [String] {
        var keys = [remoteAddress]
        if let deviceId {
            keys.append(deviceId.map { String(format: "%02x", $0) }.joined())
        }
        return keys
    }

    private func readMagic(_ data: Data) -> UInt32 {
        let bytes = [UInt8](data.prefix(4))
        guard bytes.count == 4 else { return 0 }
        return (UInt32(bytes[0]) << 24)
            | (UInt32(bytes[1]) << 16)
            | (UInt32(bytes[2]) << 8)
            | UInt32(bytes[3])
    }
}
// swiftlint:enable file_length type_body_length function_body_length cyclomatic_complexity
