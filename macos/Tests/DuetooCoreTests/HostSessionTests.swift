import XCTest
@testable import DuetooCore
import DuetooCrypto

final class HostSessionTests: XCTestCase {
    private var crypto: ScriptedCrypto!
    private var store: InMemoryTrustedDeviceStore!
    private var policy: PairingPolicy!
    private var identity: HostIdentity!
    private var vectors: PairingVectors!
    private var now: UInt64 = 1_000_000_000

    override func setUpWithError() throws {
        vectors = try PairingVectorLoader.load()
        crypto = ScriptedCrypto()
        store = InMemoryTrustedDeviceStore()
        policy = PairingPolicy()
        identity = HostIdentity(
            hostId: vectors.ids.hostId.hexData,
            privateKey: vectors.keys.hostPriv.hexData,
            publicKey: vectors.keys.hostPub.hexData,
            hostName: vectors.ids.hostName
        )
    }

    func test_unauthenticatedSocketNeverYieldsVideoOrTouches() {
        let session = makeSession()
        XCTAssertFalse(session.canReceiveVideo)
        let touch = makeTouchPacket()
        let out = session.receive(touch, now: now)
        XCTAssertTrue(out.touches.isEmpty)
        XCTAssertFalse(session.canReceiveVideo)
    }

    func test_v1HelloGetsHerr0002() {
        let session = makeSession()
        let hello = Handshake.encodeHello(HelloMessage(
            version: 1,
            widthPx: 1920,
            heightPx: 1080,
            densityDpi: 160,
            profiles: [AvcProfile(profile: 100, level: 40)]
        ))
        let out = session.receive(hello, now: now)
        XCTAssertTrue(out.closeConnection)
        XCTAssertEqual(
            out.framesToSend.first.map { [UInt8]($0) },
            herrBytes(code: 2)
        )
        XCTAssertNil(session.hello)
        XCTAssertFalse(session.isReady)
    }

    func test_unknownDeviceWithoutWindowGetsHerr0003() {
        let session = makeSession()
        var out = session.receive(helloV2(), now: now)
        out.merge(session.receive(vectors.frames.IDENT.hexData, now: now))
        XCTAssertTrue(out.closeConnection)
        XCTAssertEqual(
            out.framesToSend.last.map { [UInt8]($0) },
            herrBytes(code: 3)
        )
    }

    func test_busyWhenAnotherPending() {
        policy.openWindow(now: now)
        let keepFirst = NSObject()
        let keepSecond = NSObject()
        let first = makeSession(token: ObjectIdentifier(keepFirst))
        _ = first.receive(helloV2(), now: now)
        crypto.enqueuePrivateKey(vectors.keys.ephHPriv.hexData)
        crypto.enqueueRandom(vectors.ids.nonceH.hexData)
        _ = first.receive(vectors.frames.IDENT.hexData, now: now)

        let second = makeSession(token: ObjectIdentifier(keepSecond))
        var out = second.receive(helloV2(), now: now)
        // Different device IDENT
        var ident = vectors.payloads.IDENT.hexData
        // flip first deviceId byte
        ident[0] = 0xAA
        // rebuild frame
        let frame = AuthFrames.encode(
            AuthFrames.Frame(type: .ident, payload: ident)
        )
        out.merge(second.receive(frame, now: now))
        XCTAssertEqual(
            out.framesToSend.last.map { [UInt8]($0) },
            herrBytes(code: 8)
        )
        _ = keepFirst
        _ = keepSecond
    }

    func test_correctCodeAccepts() throws {
        let session = pairedPending()
        let sas = vectors.derived.sas
        let outcome = session.submitCode(
            PairingCrypto.formatSAS(sas),
            permission: .viewOnly,
            remember: true,
            now: now
        )
        XCTAssertEqual(outcome.result, .accepted)
        XCTAssertTrue(session.canReceiveVideo)
        XCTAssertTrue(session.isReady)
        XCTAssertTrue(
            outcome.output.events.contains(where: {
                if case .authenticated = $0 { return true }
                return false
            })
        )
        XCTAssertEqual(try store.get(deviceId: vectors.ids.deviceId.hexData)?.permission, .viewOnly)
    }

    func test_wrongCodeThreeTimesLocksOut() {
        let session = pairedPending()
        _ = session.submitCode("000000", permission: .viewOnly, remember: false, now: now)
        _ = session.submitCode("000001", permission: .viewOnly, remember: false, now: now)
        let outcome = session.submitCode(
            "000002",
            permission: .viewOnly,
            remember: false,
            now: now
        )
        XCTAssertEqual(outcome.result, .lockedOut)
        XCTAssertTrue(outcome.output.closeConnection)
        XCTAssertEqual(
            outcome.output.framesToSend.last.map { [UInt8]($0) },
            herrBytes(code: 6)
        )
        XCTAssertTrue(policy.isBlocked(key: "10.0.0.5", now: now))
    }

    func test_wrongCodeReturnsRemainingThenLockedOut() {
        let session = pairedPending()
        let first = session.submitCode(
            "000000",
            permission: .viewOnly,
            remember: false,
            now: now
        )
        XCTAssertEqual(first.result, .wrongCode(remaining: 2))
        XCTAssertFalse(first.output.closeConnection)
        XCTAssertEqual(session.state, .pendingApproval)
        XCTAssertEqual(
            pairingPanelDecision(for: first.result),
            .keepOpenShowWrongCode(triesLeft: 2)
        )

        let second = session.submitCode(
            "000001",
            permission: .viewOnly,
            remember: false,
            now: now
        )
        XCTAssertEqual(second.result, .wrongCode(remaining: 1))
        XCTAssertFalse(second.output.closeConnection)
        XCTAssertEqual(session.state, .pendingApproval)
        XCTAssertEqual(
            pairingPanelDecision(for: second.result),
            .keepOpenShowWrongCode(triesLeft: 1)
        )

        let third = session.submitCode(
            "000002",
            permission: .viewOnly,
            remember: false,
            now: now
        )
        XCTAssertEqual(third.result, .lockedOut)
        XCTAssertTrue(third.output.closeConnection)
        XCTAssertEqual(
            pairingPanelDecision(for: third.result),
            .close
        )
    }

    func test_submitCodeOutsidePendingIsNotPending() {
        let session = makeSession()
        let outcome = session.submitCode(
            "000000",
            permission: .viewOnly,
            remember: false,
            now: now
        )
        XCTAssertEqual(outcome.result, .notPending)
        XCTAssertEqual(outcome.output, .empty)
        XCTAssertEqual(pairingPanelDecision(for: .accepted), .close)
        XCTAssertEqual(pairingPanelDecision(for: .expired), .close)
        XCTAssertEqual(pairingPanelDecision(for: .notPending), .close)
        XCTAssertEqual(pairingPanelDecision(for: .invalidInput), .keepOpenInvalidInput)
    }

    func test_invalidDigitsDoNotBurnAttempts() {
        let session = pairedPending()
        let letters = session.submitCode(
            "abcdef",
            permission: .viewOnly,
            remember: false,
            now: now
        )
        XCTAssertEqual(letters.result, .invalidInput)
        XCTAssertFalse(letters.output.closeConnection)
        XCTAssertEqual(session.state, .pendingApproval)
        XCTAssertEqual(
            pairingPanelDecision(for: letters.result),
            .keepOpenInvalidInput
        )

        // Still three attempts after clean reject.
        let wrong = session.submitCode(
            "000000",
            permission: .viewOnly,
            remember: false,
            now: now
        )
        XCTAssertEqual(wrong.result, .wrongCode(remaining: 2))

        // Release the pending claim before starting a second pairing.
        _ = session.reject(now: now)

        // Arabic-Indic correct code still accepts.
        let session2 = pairedPending()
        let sas = vectors.derived.sas
        let padded = String(format: "%06u", sas)
        let arabic = padded.map { ch -> Character in
            let offset = ch.asciiValue! - 48
            return Character(UnicodeScalar(0x0660 + UInt32(offset))!)
        }
        let accepted = session2.submitCode(
            String(arabic),
            permission: .viewOnly,
            remember: false,
            now: now
        )
        XCTAssertEqual(accepted.result, .accepted)
    }

    func test_submitCodeExpiredWhilePending() {
        let session = pairedPending()
        let later = now + 61_000_000_000
        let outcome = session.submitCode(
            PairingCrypto.formatSAS(vectors.derived.sas),
            permission: .viewOnly,
            remember: false,
            now: later
        )
        XCTAssertEqual(outcome.result, .expired)
        XCTAssertTrue(outcome.output.closeConnection)
        XCTAssertEqual(
            outcome.output.framesToSend.last.map { [UInt8]($0) },
            herrBytes(code: 5)
        )
    }

    func test_codeExpiresAt60s() {
        let session = pairedPending()
        let later = now + 61_000_000_000
        let out = session.tick(now: later)
        XCTAssertTrue(out.closeConnection)
        XCTAssertEqual(
            out.framesToSend.last.map { [UInt8]($0) },
            herrBytes(code: 5)
        )
    }

    func test_trustedReconnectHappyPath() throws {
        try store.upsert(TrustRecord(
            deviceId: vectors.ids.deviceId.hexData,
            devicePub: vectors.keys.devicePub.hexData,
            name: vectors.ids.name,
            permission: .control,
            createdAt: now
        ))
        let session = makeSession()
        crypto.enqueueRandom(vectors.ids.nonceH.hexData)
        var out = session.receive(helloV2(), now: now)
        out.merge(session.receive(vectors.frames.IDENT.hexData, now: now))
        XCTAssertEqual(session.state, .challenged)
        // Build a fresh valid PROOF against challenge nonce
        let proof = try makeProof(for: session)
        out.merge(session.receive(proof, now: now))
        XCTAssertTrue(session.canReceiveVideo)
        XCTAssertEqual(session.permission, .control)
    }

    func test_trustedWrongKeyFails() throws {
        try store.upsert(TrustRecord(
            deviceId: vectors.ids.deviceId.hexData,
            devicePub: vectors.keys.devicePub.hexData,
            name: vectors.ids.name,
            permission: .control,
            createdAt: now
        ))
        let session = makeSession()
        crypto.enqueueRandom(vectors.ids.nonceH.hexData)
        _ = session.receive(helloV2(), now: now)
        _ = session.receive(vectors.frames.IDENT.hexData, now: now)
        // Wrong signature
        let bad = AuthFrames.encode(
            AuthFrames.Frame(type: .proof, payload: Data(repeating: 1, count: 64))
        )
        let out = session.receive(bad, now: now)
        XCTAssertEqual(
            out.framesToSend.last.map { [UInt8]($0) },
            herrBytes(code: 7)
        )
    }

    func test_spoofedDeviceIdWrongPubGetsHerr0007() throws {
        let deviceId = vectors.ids.deviceId.hexData
        try store.upsert(TrustRecord(
            deviceId: deviceId,
            devicePub: vectors.keys.devicePub.hexData,
            name: vectors.ids.name,
            permission: .control,
            createdAt: now
        ))
        policy.openWindow(now: now)
        let session = makeSession()
        _ = session.receive(helloV2(), now: now)

        var identPayload = vectors.payloads.IDENT.hexData
        // IDENT layout: deviceId(16) + devicePub(65) + ...
        // Flip first byte of devicePub so trust record exists but key mismatches.
        identPayload[16] ^= 0xFF
        let frame = AuthFrames.encode(
            AuthFrames.Frame(type: .ident, payload: identPayload)
        )
        let out = session.receive(frame, now: now)
        XCTAssertTrue(out.closeConnection)
        XCTAssertEqual(
            out.framesToSend.last.map { [UInt8]($0) },
            herrBytes(code: 7)
        )
        XCTAssertEqual(session.state, .closed)
        // Trust record unchanged.
        let trusted = try store.get(deviceId: deviceId)
        XCTAssertEqual(trusted?.devicePub, vectors.keys.devicePub.hexData)
        XCTAssertEqual(trusted?.permission, .control)
        // Spoof counts as auth failure on address (exhaust remaining to block).
        let limit = policy.limits.failedAuthPerWindow
        for _ in 0..<(limit - 1) {
            policy.recordAuthFailure(key: "10.0.0.5", now: now)
        }
        XCTAssertTrue(policy.isBlocked(key: "10.0.0.5", now: now))
    }

    func test_malformedDautPreAuthFailsClosed() {
        let session = makeSession()
        _ = session.receive(helloV2(), now: now)
        // Bad magic after HELLO while awaiting IDENT.
        let junk = Data([0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07])
        let out = session.receive(junk, now: now)
        XCTAssertTrue(out.closeConnection)
        XCTAssertEqual(
            out.framesToSend.last.map { [UInt8]($0) },
            herrBytes(code: 7)
        )
        XCTAssertEqual(session.state, .closed)
    }

    func test_abortDuringPendingApprovalDisconnectsCleanly() {
        let session = pairedPending()
        let abort = AuthFrames.encodeAbort(.userCancelled)
        let out = session.receive(abort, now: now)
        XCTAssertTrue(out.closeConnection)
        XCTAssertEqual(session.state, .closed)
        // Clean disconnect — SESSION_END, not HERR authFailed.
        XCTAssertFalse(
            out.framesToSend.contains(where: {
                [UInt8]($0) == herrBytes(code: 7)
            })
        )
    }

    func test_viewOnlyDropsTouchBytesButKeepsFraming() {
        let session = pairedPending()
        _ = session.submitCode(
            PairingCrypto.formatSAS(vectors.derived.sas),
            permission: .viewOnly,
            remember: false,
            now: now
        )
        let out = session.receive(makeTouchPacket(), now: now)
        XCTAssertTrue(out.touches.isEmpty)
        XCTAssertTrue(session.canReceiveVideo)
    }

    func test_permissionChangeAppliesToNextPacket() {
        let session = pairedPending()
        _ = session.submitCode(
            PairingCrypto.formatSAS(vectors.derived.sas),
            permission: .viewOnly,
            remember: false,
            now: now
        )
        let change = session.setPermission(.control)
        XCTAssertTrue(
            change.events.contains(where: {
                if case .permissionChanged(.control) = $0 { return true }
                return false
            })
        )
        let out = session.receive(makeTouchPacket(), now: now)
        XCTAssertEqual(out.touches.count, 1)
        let down = session.setPermission(.viewOnly)
        XCTAssertTrue(
            down.events.contains(where: {
                if case .shouldReleaseMouse = $0 { return true }
                return false
            })
        )
    }

    func test_revokeEndsSession() throws {
        let session = pairedPending()
        _ = session.submitCode(
            PairingCrypto.formatSAS(vectors.derived.sas),
            permission: .control,
            remember: true,
            now: now
        )
        XCTAssertNotNil(try store.get(deviceId: vectors.ids.deviceId.hexData))
        let outcome = session.forgetAndDisconnect(now: now)
        XCTAssertTrue(outcome.output.closeConnection)
        XCTAssertTrue(outcome.deleted)
        XCTAssertNil(try store.get(deviceId: vectors.ids.deviceId.hexData))
    }

    func test_forgetDeleteFailureStillDeniesReconnect() throws {
        let denylist = DeviceDenylist()
        let deviceId = vectors.ids.deviceId.hexData
        try store.upsert(TrustRecord(
            deviceId: deviceId,
            devicePub: vectors.keys.devicePub.hexData,
            name: vectors.ids.name,
            permission: .control,
            createdAt: now
        ))
        let session = makeSession(denylist: denylist)
        crypto.enqueueRandom(vectors.ids.nonceH.hexData)
        _ = session.receive(helloV2(), now: now)
        _ = session.receive(vectors.frames.IDENT.hexData, now: now)
        let proof = try makeProof(for: session)
        _ = session.receive(proof, now: now)
        XCTAssertTrue(session.canReceiveVideo)

        store.deleteFails = true
        let outcome = session.forgetAndDisconnect(now: now)
        XCTAssertFalse(outcome.deleted)
        XCTAssertTrue(outcome.output.closeConnection)
        XCTAssertNotNil(try store.get(deviceId: deviceId))
        XCTAssertTrue(denylist.contains(deviceId))

        // Reconnect must not challenge as trusted.
        let again = makeSession(denylist: denylist)
        policy.openWindow(now: now)
        crypto.enqueuePrivateKey(vectors.keys.ephHPriv.hexData)
        crypto.enqueueRandom(vectors.ids.nonceH.hexData)
        var out = again.receive(helloV2(), now: now)
        out.merge(again.receive(vectors.frames.IDENT.hexData, now: now))
        XCTAssertNotEqual(again.state, .challenged)
        XCTAssertTrue(
            again.state == .offered
                || again.state == .closed
                || out.closeConnection
        )
    }

    func test_preAuthByteBudget() {
        let session = makeSession()
        let junk = Data(repeating: 0xAB, count: 2049)
        let out = session.receive(junk, now: now)
        XCTAssertTrue(out.closeConnection)
    }

    func test_onlyAuthenticatedBecomesReadyReceiver() {
        let session = makeSession()
        XCTAssertFalse(session.isReady)
        policy.openWindow(now: now)
        _ = pairedPending(session: session)
        XCTAssertFalse(session.isReady)
        _ = session.submitCode(
            PairingCrypto.formatSAS(vectors.derived.sas),
            permission: .viewOnly,
            remember: false,
            now: now
        )
        XCTAssertTrue(session.isReady)
    }

    func test_commitMismatchRejected() {
        policy.openWindow(now: now)
        let session = makeSession()
        crypto.enqueuePrivateKey(vectors.keys.ephHPriv.hexData)
        crypto.enqueueRandom(vectors.ids.nonceH.hexData)
        _ = session.receive(helloV2(), now: now)
        _ = session.receive(vectors.frames.IDENT.hexData, now: now)
        var reveal = vectors.payloads.REVEAL.hexData
        reveal[10] ^= 0xFF // corrupt ephC so commit fails
        let frame = AuthFrames.encode(
            AuthFrames.Frame(type: .reveal, payload: reveal)
        )
        let out = session.receive(frame, now: now)
        XCTAssertEqual(
            out.framesToSend.last.map { [UInt8]($0) },
            herrBytes(code: 7)
        )
    }

    func test_rejectWhilePendingSendsDenied() {
        let session = pairedPending()
        XCTAssertTrue(session.isPendingApproval)
        let out = session.reject(now: now)
        XCTAssertTrue(out.closeConnection)
        XCTAssertEqual(
            out.framesToSend.last.map { [UInt8]($0) },
            herrBytes(code: 4)
        )
        XCTAssertEqual(session.state, .closed)
    }

    func test_rejectAndSubmitCodeNoopsOutsidePending() {
        let session = makeSession()
        XCTAssertEqual(session.reject(now: now), .empty)
        let outcome = session.submitCode(
            "000000",
            permission: .viewOnly,
            remember: false,
            now: now
        )
        XCTAssertEqual(outcome.result, .notPending)
        XCTAssertEqual(outcome.output, .empty)
        XCTAssertFalse(session.isPendingApproval)
        let closedReceive = session.receive(Data([0x00]), now: now)
        // Still awaitHello / not closed — but equality of empty outputs is exercised.
        XCTAssertEqual(HostSessionOutput.empty, HostSessionOutput())
        XCTAssertNotEqual(
            HostSessionOutput(closeConnection: true),
            HostSessionOutput.empty
        )
        _ = closedReceive
    }

    func test_receiveOnClosedIsNoop() {
        let session = makeSession()
        _ = session.receive(helloV2(), now: now)
        // Force close via v1 path on a fresh session already advanced — use reject after pending.
        let pending = pairedPending()
        _ = pending.reject(now: now)
        let out = pending.receive(Data(repeating: 1, count: 8), now: now)
        XCTAssertEqual(out, .empty)
    }

    func test_malformedDautWhilePendingFailsClosed() {
        let session = pairedPending()
        let junk = Data([0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07])
        let out = session.receive(junk, now: now)
        XCTAssertTrue(out.closeConnection)
        XCTAssertEqual(
            out.framesToSend.last.map { [UInt8]($0) },
            herrBytes(code: 7)
        )
        XCTAssertEqual(session.state, .closed)
    }

    func test_unexpectedFrameWhilePendingIsIgnored() {
        let session = pairedPending()
        // IDENT again while pending — not ABORT, not malformed; ignored.
        let out = session.receive(vectors.frames.IDENT.hexData, now: now)
        XCTAssertFalse(out.closeConnection)
        XCTAssertEqual(session.state, .pendingApproval)
        XCTAssertTrue(out.framesToSend.isEmpty)
    }

    func test_forgetWithoutDeviceIdStillDeletes() {
        let session = makeSession()
        let outcome = session.forgetAndDisconnect(now: now)
        XCTAssertTrue(outcome.deleted)
        XCTAssertTrue(outcome.output.closeConnection)
    }

    func test_disconnectControlReleasesMouse() {
        let session = pairedPending()
        _ = session.submitCode(
            PairingCrypto.formatSAS(vectors.derived.sas),
            permission: .control,
            remember: false,
            now: now
        )
        let out = session.disconnect(reason: .disconnectedByMac)
        XCTAssertTrue(
            out.events.contains(where: {
                if case .shouldReleaseMouse = $0 { return true }
                return false
            })
        )
    }

    func test_denylistedDeviceGetsOfferNotChallenge() throws {
        let denylist = DeviceDenylist()
        let deviceId = vectors.ids.deviceId.hexData
        denylist.deny(deviceId)
        try store.upsert(TrustRecord(
            deviceId: deviceId,
            devicePub: vectors.keys.devicePub.hexData,
            name: vectors.ids.name,
            permission: .control,
            createdAt: now
        ))
        policy.openWindow(now: now)
        let session = makeSession(denylist: denylist)
        crypto.enqueuePrivateKey(vectors.keys.ephHPriv.hexData)
        crypto.enqueueRandom(vectors.ids.nonceH.hexData)
        _ = session.receive(helloV2(), now: now)
        let out = session.receive(vectors.frames.IDENT.hexData, now: now)
        XCTAssertNotEqual(session.state, .challenged)
        XCTAssertTrue(
            session.state == .offered || out.closeConnection == false
        )
        XCTAssertEqual(session.state, .offered)
    }

    func test_rateLimitedAddressRejected() {
        let limit = policy.limits.failedAuthPerWindow
        for _ in 0..<limit {
            policy.recordAuthFailure(key: "10.0.0.5", now: now)
        }
        XCTAssertTrue(policy.isBlocked(key: "10.0.0.5", now: now))
        policy.openWindow(now: now)
        let session = makeSession()
        _ = session.receive(helloV2(), now: now)
        let out = session.receive(vectors.frames.IDENT.hexData, now: now)
        XCTAssertTrue(out.closeConnection)
        XCTAssertEqual(
            out.framesToSend.last.map { [UInt8]($0) },
            herrBytes(code: 9)
        )
    }

    func test_setPermissionOutsideStreamingIsEmpty() {
        let session = makeSession()
        XCTAssertEqual(session.setPermission(.control), .empty)
    }

    func test_tickNeedMoreHelloIsEmpty() {
        let session = makeSession()
        // Partial HELLO magic only.
        let out = session.receive(Data([0x48, 0x45]), now: now)
        XCTAssertEqual(out, .empty)
        XCTAssertNil(session.hello)
    }

    func test_unsupportedHelloVersionGetsHerr0001() {
        let session = makeSession()
        let hello = Handshake.encodeHello(HelloMessage(
            version: 99,
            widthPx: 1280,
            heightPx: 720,
            densityDpi: 160,
            profiles: [AvcProfile(profile: 100, level: 40)]
        ))
        let out = session.receive(hello, now: now)
        XCTAssertTrue(out.closeConnection)
        XCTAssertEqual(
            out.framesToSend.last.map { [UInt8]($0) },
            herrBytes(code: 1)
        )
    }

    func test_rejectedHelloBytesDrainToEmpty() {
        let session = makeSession()
        let out = session.receive(Data([0x00, 0x01, 0x02, 0x03]), now: now)
        XCTAssertEqual(out, .empty)
    }

    func test_pendingDeadlineNanosExposed() {
        let session = pairedPending()
        XCTAssertNotNil(session.pendingDeadlineNanos)
    }

    func test_badIdentAfterHelloFails() {
        let session = makeSession()
        _ = session.receive(helloV2(), now: now)
        // OFFER where IDENT expected.
        let frame = AuthFrames.encode(
            AuthFrames.Frame(type: .offer, payload: Data(repeating: 0, count: 8))
        )
        let out = session.receive(frame, now: now)
        XCTAssertTrue(out.closeConnection)
        XCTAssertEqual(
            out.framesToSend.last.map { [UInt8]($0) },
            herrBytes(code: 7)
        )
    }

    func test_malformedDuringChallengeAndBadProof() throws {
        try store.upsert(TrustRecord(
            deviceId: vectors.ids.deviceId.hexData,
            devicePub: vectors.keys.devicePub.hexData,
            name: vectors.ids.name,
            permission: .control,
            createdAt: now
        ))
        let session = makeSession()
        crypto.enqueueRandom(vectors.ids.nonceH.hexData)
        _ = session.receive(helloV2(), now: now)
        _ = session.receive(vectors.frames.IDENT.hexData, now: now)
        XCTAssertEqual(session.state, .challenged)

        // Partial DAUT → needMore
        let needMore = session.receive(Data([0x44, 0x41]), now: now)
        XCTAssertEqual(needMore, .empty)

        let junkSession = makeSession()
        crypto.enqueueRandom(vectors.ids.nonceH.hexData)
        _ = junkSession.receive(helloV2(), now: now)
        _ = junkSession.receive(vectors.frames.IDENT.hexData, now: now)
        let malformed = junkSession.receive(
            Data([0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]),
            now: now
        )
        XCTAssertTrue(malformed.closeConnection)

        let badProofSession = makeSession()
        crypto.enqueueRandom(vectors.ids.nonceH.hexData)
        _ = badProofSession.receive(helloV2(), now: now)
        _ = badProofSession.receive(vectors.frames.IDENT.hexData, now: now)
        let bad = AuthFrames.encode(
            AuthFrames.Frame(type: .ident, payload: Data(repeating: 0, count: 4))
        )
        let out = badProofSession.receive(bad, now: now)
        XCTAssertTrue(out.closeConnection)
        XCTAssertEqual(
            out.framesToSend.last.map { [UInt8]($0) },
            herrBytes(code: 7)
        )
    }

    func test_malformedDuringOfferAndBadReveal() {
        policy.openWindow(now: now)
        let session = makeSession()
        crypto.enqueuePrivateKey(vectors.keys.ephHPriv.hexData)
        crypto.enqueueRandom(vectors.ids.nonceH.hexData)
        _ = session.receive(helloV2(), now: now)
        _ = session.receive(vectors.frames.IDENT.hexData, now: now)
        XCTAssertEqual(session.state, .offered)

        let needMore = session.receive(Data([0x44, 0x41]), now: now)
        XCTAssertEqual(needMore, .empty)

        // Non-magic bytes on the same offered session → HERR + close.
        let malformed = session.receive(
            Data([0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]),
            now: now
        )
        XCTAssertTrue(malformed.closeConnection)

        // Fresh offered session for wrong frame type (not REVEAL).
        policy.openWindow(now: now)
        let badReveal = makeSession()
        crypto.enqueuePrivateKey(vectors.keys.ephHPriv.hexData)
        crypto.enqueueRandom(vectors.ids.nonceH.hexData)
        _ = badReveal.receive(helloV2(), now: now)
        _ = badReveal.receive(vectors.frames.IDENT.hexData, now: now)
        XCTAssertEqual(badReveal.state, .offered)
        let frame = AuthFrames.encode(
            AuthFrames.Frame(type: .ident, payload: Data(repeating: 1, count: 8))
        )
        let out = badReveal.receive(frame, now: now)
        XCTAssertTrue(out.closeConnection)
    }

    func test_deviceSigFailureOnReveal() {
        policy.openWindow(now: now)
        let session = makeSession()
        crypto.enqueuePrivateKey(vectors.keys.ephHPriv.hexData)
        crypto.enqueueRandom(vectors.ids.nonceH.hexData)
        _ = session.receive(helloV2(), now: now)
        _ = session.receive(vectors.frames.IDENT.hexData, now: now)
        crypto.verifyAlwaysFalse = true
        let out = session.receive(vectors.frames.REVEAL.hexData, now: now)
        XCTAssertTrue(out.closeConnection)
        XCTAssertEqual(
            out.framesToSend.last.map { [UInt8]($0) },
            herrBytes(code: 7)
        )
    }

    func test_ecdhFailureOnReveal() {
        policy.openWindow(now: now)
        let session = makeSession()
        crypto.enqueuePrivateKey(vectors.keys.ephHPriv.hexData)
        crypto.enqueueRandom(vectors.ids.nonceH.hexData)
        _ = session.receive(helloV2(), now: now)
        _ = session.receive(vectors.frames.IDENT.hexData, now: now)
        crypto.sharedSecretFails = true
        let out = session.receive(vectors.frames.REVEAL.hexData, now: now)
        XCTAssertTrue(out.closeConnection)
    }

    func test_ephPublicKeyFailureOnOffer() {
        policy.openWindow(now: now)
        let session = makeSession()
        crypto.enqueuePrivateKey(vectors.keys.ephHPriv.hexData)
        crypto.publicKeyFails = true
        _ = session.receive(helloV2(), now: now)
        let out = session.receive(vectors.frames.IDENT.hexData, now: now)
        XCTAssertTrue(out.closeConnection)
    }

    func test_hostSignFailureOnChallenge() throws {
        try store.upsert(TrustRecord(
            deviceId: vectors.ids.deviceId.hexData,
            devicePub: vectors.keys.devicePub.hexData,
            name: vectors.ids.name,
            permission: .control,
            createdAt: now
        ))
        let session = makeSession()
        crypto.enqueueRandom(vectors.ids.nonceH.hexData)
        crypto.signFails = true
        _ = session.receive(helloV2(), now: now)
        let out = session.receive(vectors.frames.IDENT.hexData, now: now)
        XCTAssertTrue(out.closeConnection)
    }

    func test_rememberCapacityFallsBackToGuest() {
        store.capacity = 0
        // capacity 0: first upsert hits capacityReached
        let session = pairedPending()
        let outcome = session.submitCode(
            PairingCrypto.formatSAS(vectors.derived.sas),
            permission: .viewOnly,
            remember: true,
            now: now
        )
        XCTAssertEqual(outcome.result, .accepted)
        // Trust upsert failed → guest (no record).
        XCTAssertNil(try? store.get(deviceId: vectors.ids.deviceId.hexData))
    }

    func test_rememberUnavailableFallsBackToGuest() {
        store.markUnavailable()
        let session = pairedPending()
        let outcome = session.submitCode(
            PairingCrypto.formatSAS(vectors.derived.sas),
            permission: .viewOnly,
            remember: true,
            now: now
        )
        XCTAssertEqual(outcome.result, .accepted)
    }

    func test_setPermissionPersistsWhenTrusted() throws {
        let session = pairedPending()
        _ = session.submitCode(
            PairingCrypto.formatSAS(vectors.derived.sas),
            permission: .viewOnly,
            remember: true,
            now: now
        )
        _ = session.setPermission(.control)
        XCTAssertEqual(
            try store.get(deviceId: vectors.ids.deviceId.hexData)?.permission,
            .control
        )
    }

    func test_abortWhileStreamingDisconnects() {
        let session = pairedPending()
        _ = session.submitCode(
            PairingCrypto.formatSAS(vectors.derived.sas),
            permission: .control,
            remember: false,
            now: now
        )
        let abort = AuthFrames.encodeAbort(.userCancelled)
        let out = session.receive(abort, now: now)
        XCTAssertTrue(out.closeConnection)
        XCTAssertEqual(session.state, .closed)
    }

    func test_badDautWhileStreamingFails() {
        let session = pairedPending()
        _ = session.submitCode(
            PairingCrypto.formatSAS(vectors.derived.sas),
            permission: .viewOnly,
            remember: false,
            now: now
        )
        // DAUT magic with truncated/invalid frame.
        var junk = Data()
        junk.append(contentsOf: [0x44, 0x41, 0x55, 0x54, 0xFF, 0x00, 0x01, 0x00])
        let out = session.receive(junk, now: now)
        XCTAssertTrue(out.closeConnection)
    }

    func test_offerExpiresViaTick() {
        policy.openWindow(now: now)
        let session = makeSession()
        crypto.enqueuePrivateKey(vectors.keys.ephHPriv.hexData)
        crypto.enqueueRandom(vectors.ids.nonceH.hexData)
        _ = session.receive(helloV2(), now: now)
        _ = session.receive(vectors.frames.IDENT.hexData, now: now)
        XCTAssertEqual(session.state, .offered)
        let later = now + 61_000_000_000
        let out = session.tick(now: later)
        XCTAssertTrue(out.closeConnection)
        XCTAssertEqual(
            out.framesToSend.last.map { [UInt8]($0) },
            herrBytes(code: 5)
        )
    }

    func test_preAuthTimeout() {
        let session = makeSession()
        _ = session.receive(helloV2(), now: now)
        let later = now + 30_000_000_000
        let out = session.tick(now: later)
        XCTAssertTrue(out.closeConnection)
        XCTAssertEqual(
            out.framesToSend.last.map { [UInt8]($0) },
            herrBytes(code: 7)
        )
    }

    func test_acceptSignFailure() {
        let session = pairedPending()
        crypto.signFails = true
        let outcome = session.submitCode(
            PairingCrypto.formatSAS(vectors.derived.sas),
            permission: .viewOnly,
            remember: false,
            now: now
        )
        // finishPairing fails closed on sign
        XCTAssertTrue(outcome.output.closeConnection)
    }

    func test_normalizeSASInputWrapper() {
        XCTAssertEqual(PairingCrypto.normalizeSASInput("٠٠٠ ٠٤٢"), "000042")
        XCTAssertEqual(PairingCrypto.normalizeSASInput("ab"), "")
        _ = PairingCrypto.hostSigMessage(
            transcript: Data(repeating: 1, count: 32),
            permission: .viewOnly,
            trusted: false
        )
    }

    // MARK: - Helpers

    private func makeSession(
        token: ObjectIdentifier = ObjectIdentifier(NSObject()),
        denylist: DeviceDenylist = DeviceDenylist()
    ) -> HostSession {
        HostSession(
            remoteAddress: "10.0.0.5",
            transport: .wifi,
            sessionToken: token,
            identity: identity,
            crypto: crypto,
            store: store,
            policy: policy,
            denylist: denylist,
            now: now
        )
    }

    private func helloV2() -> Data {
        Handshake.encodeHello(HelloMessage(
            version: 2,
            widthPx: 2560,
            heightPx: 1600,
            densityDpi: 280,
            profiles: [AvcProfile(profile: 100, level: 40)]
        ))
    }

    private func pairedPending(session: HostSession? = nil) -> HostSession {
        policy.openWindow(now: now)
        let session = session ?? makeSession()
        crypto.enqueuePrivateKey(vectors.keys.ephHPriv.hexData)
        crypto.enqueueRandom(vectors.ids.nonceH.hexData)
        _ = session.receive(helloV2(), now: now)
        _ = session.receive(vectors.frames.IDENT.hexData, now: now)
        // REVEAL from vectors uses matching ephC/sig for the vector offer.
        // Our offer used scripted ephH + nonceH from vectors, so transcript matches.
        _ = session.receive(vectors.frames.REVEAL.hexData, now: now)
        XCTAssertEqual(session.state, .pendingApproval)
        return session
    }

    private func makeProof(for session: HostSession) throws -> Data {
        // Sign with device key over nonces from vectors (scripted).
        let message = PairingCrypto.deviceReauthMessage(
            nonceC: vectors.ids.nonceC.hexData,
            nonceH: vectors.ids.nonceH.hexData,
            deviceId: vectors.ids.deviceId.hexData,
            hostId: vectors.ids.hostId.hexData
        )
        let sig = try crypto.sign(
            privateKey: vectors.keys.devicePriv.hexData,
            message: message
        )
        return AuthFrames.encode(
            AuthFrames.Frame(type: .proof, payload: sig)
        )
    }

    private func makeTouchPacket() -> Data {
        var data = Data([0x00]) // down
        func appendFloat(_ value: Float) {
            var be = value.bitPattern.bigEndian
            data.append(Data(bytes: &be, count: 4))
        }
        appendFloat(0.5)
        appendFloat(0.5)
        appendFloat(1.0)
        return data
    }

    private func herrBytes(code: UInt16) -> [UInt8] {
        [UInt8](Handshake.encodeReply(.error(code: code)))
    }
}

private extension HostSessionOutput {
    mutating func merge(_ other: HostSessionOutput) {
        framesToSend.append(contentsOf: other.framesToSend)
        events.append(contentsOf: other.events)
        touches.append(contentsOf: other.touches)
        closeConnection = closeConnection || other.closeConnection
    }
}
