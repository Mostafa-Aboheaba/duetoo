// swiftlint:disable file_length type_body_length function_body_length cyclomatic_complexity
// Spec 012 queue-serialized server — length from session routing + Spec 011 lifecycle.
import Foundation
import Network
import DuetooCore
import DuetooCrypto

enum ReceiverDisconnectReason {
    case closed
    case timedOut
}

struct PairingPanelRequest: Equatable {
    var deviceId: Data
    var name: String
    var address: String
    var transport: DeviceTransport
    var deadlineNanos: UInt64
    var sessionKey: ObjectIdentifier
}

/// Owns sockets + HostSession state on a single serial queue (Spec 011/012).
class NetworkServer {
    private let port: UInt16
    private var listener: NWListener?
    private var connections: [ObjectIdentifier: NWConnection] = [:]
    private var sessions: [ObjectIdentifier: HostSession] = [:]
    private var receiverIDs: [ObjectIdentifier: ReceiverID] = [:]
    private var pendingSendStarted: [ObjectIdentifier: UInt64] = [:]
    private var timedOutKeys: Set<ObjectIdentifier> = []
    private let moves = TouchCoalescer()
    private let injectQueue = DispatchQueue(label: "com.dutoo.touch")
    private let queue = DispatchQueue(label: "com.tabletdisplay.network")
    private let queueKey = DispatchSpecificKey<UInt8>()
    private var reverseKeeper: ADBReverseKeeper?
    private var watchdogTimer: DispatchSourceTimer?
    private let sendWatchdog: SendAckWatchdog
    private let monotonic: () -> UInt64

    private let crypto: PairingCryptoProvider
    private let store: TrustedDeviceStore
    private let policy: PairingPolicy
    private let denylist: DeviceDenylist
    private let budget: ConnectionBudget
    private var identity: HostIdentity
    private(set) var keychainAvailable: Bool
    private var tickTimer: DispatchSourceTimer?
    /// In-memory trusted list for menu/deviceRows — never hits Keychain on the 1 Hz path.
    private var trustedCache: [TrustRecord] = []

    var onTouchEvent: ((TouchEvent) -> Void)?
    var onNegotiated: ((HelloMessage, HandshakeReply) -> Void)?
    var onReceiverDisconnected: ((ReceiverID, ReceiverDisconnectReason) -> Void)?
    var onReceiverReady: ((ReceiverID) -> Void)?
    var onDeviceListChanged: (() -> Void)?
    var onPairingRequest: ((PairingPanelRequest) -> Void)?
    var onSecurityNotice: ((String) -> Void)?
    var onReleaseMouse: (() -> Void)?
    var onForgetFailed: ((Data) -> Void)?

    init(
        port: UInt16,
        sendWatchdog: SendAckWatchdog = SendAckWatchdog(),
        monotonic: @escaping () -> UInt64 = {
            DispatchTime.now().uptimeNanoseconds
        },
        crypto: PairingCryptoProvider = CryptoKitPairingProvider(),
        store: TrustedDeviceStore? = nil,
        hostName: String = HostSupport.computerName()
    ) {
        self.port = port
        self.sendWatchdog = sendWatchdog
        self.monotonic = monotonic
        self.crypto = crypto
        let keychainStore = store ?? KeychainTrustedDeviceStore()
        self.store = keychainStore
        self.policy = PairingPolicy()
        self.denylist = DeviceDenylist()
        self.budget = ConnectionBudget()
        let loaded = HostIdentityStore.loadOrCreate(crypto: crypto, hostName: hostName)
        self.identity = loaded.0
        self.keychainAvailable = loaded.keychainAvailable && keychainStore.isAvailable
        queue.setSpecific(key: queueKey, value: 1)
    }

    deinit { stop() }

    func start() { onQueue { self.startOnQueue() } }
    func stop() { onQueue { self.stopOnQueue() } }

    func disconnectAllClients() {
        onQueue {
            for (key, connection) in Array(self.connections) {
                if let session = self.sessions[key] {
                    let out = session.disconnect(reason: .macQuitting)
                    self.applyOutput(out, key: key, connection: connection)
                }
                connection.cancel()
            }
        }
    }

    func broadcast(videoData: Data) {
        queue.async { [weak self] in
            self?.broadcastOnQueue(videoData)
        }
    }

    func openPairingWindow() {
        onQueue {
            self.policy.openWindow(now: self.monotonic())
            self.notifyDeviceList()
        }
    }

    func closePairingWindow() {
        onQueue {
            self.policy.closeWindow()
            self.notifyDeviceList()
        }
    }

    func pairingWindowRemainingSeconds() -> UInt64 {
        var remaining: UInt64 = 0
        onQueue {
            remaining = self.policy.windowSnapshot(now: self.monotonic()).remainingSeconds
        }
        return remaining
    }

    func submitPairingCode(
        sessionKey: ObjectIdentifier,
        code: String,
        permission: DevicePermission,
        remember: Bool
    ) -> PairingCodeResult {
        var result: PairingCodeResult = .notPending
        onQueue {
            guard let session = self.sessions[sessionKey],
                  let connection = self.connections[sessionKey] else {
                result = .notPending
                return
            }
            let outcome = session.submitCode(
                code,
                permission: permission,
                remember: remember && self.keychainAvailable,
                now: self.monotonic()
            )
            result = outcome.result
            self.applyOutput(
                outcome.output,
                key: sessionKey,
                connection: connection
            )
            self.notifyDeviceList()
        }
        return result
    }

    func rejectPairing(sessionKey: ObjectIdentifier) {
        onQueue {
            guard let session = self.sessions[sessionKey],
                  let connection = self.connections[sessionKey] else { return }
            let out = session.reject(now: self.monotonic())
            self.applyOutput(out, key: sessionKey, connection: connection)
            self.notifyDeviceList()
        }
    }

    /// Rebuild a pairing panel request for a pending device (Enter Code menu).
    func pendingPairingRequest(deviceId: Data) -> PairingPanelRequest? {
        var request: PairingPanelRequest?
        onQueue {
            for (key, session) in self.sessions {
                guard session.deviceId == deviceId, session.isPendingApproval else {
                    continue
                }
                request = PairingPanelRequest(
                    deviceId: deviceId,
                    name: session.deviceName,
                    address: session.remoteAddress,
                    transport: session.transport,
                    deadlineNanos: session.pendingDeadlineNanos ?? self.monotonic(),
                    sessionKey: key
                )
                break
            }
        }
        return request
    }

    func rejectPairing(deviceId: Data) {
        onQueue {
            for (key, session) in self.sessions
            where session.deviceId == deviceId && session.isPendingApproval {
                guard let connection = self.connections[key] else { continue }
                let out = session.reject(now: self.monotonic())
                self.applyOutput(out, key: key, connection: connection)
            }
            self.notifyDeviceList()
        }
    }

    func setPermission(deviceId: Data, permission: DevicePermission) {
        onQueue {
            for (key, session) in self.sessions where session.deviceId == deviceId {
                if let connection = self.connections[key] {
                    let out = session.setPermission(permission)
                    self.applyOutput(out, key: key, connection: connection)
                }
            }
            try? self.store.updatePermission(deviceId: deviceId, permission: permission)
            self.refreshTrustedCache()
            self.notifyDeviceList()
        }
    }

    func disconnectDevice(deviceId: Data) {
        onQueue {
            for (key, session) in self.sessions where session.deviceId == deviceId {
                if let connection = self.connections[key] {
                    let out = session.disconnect(reason: .disconnectedByMac)
                    self.applyOutput(out, key: key, connection: connection)
                    connection.cancel()
                }
            }
            self.notifyDeviceList()
        }
    }

    func forgetDevice(deviceId: Data) {
        onQueue {
            self.denylist.deny(deviceId)
            var deleted = false
            do {
                try self.store.delete(deviceId: deviceId)
                if try self.store.get(deviceId: deviceId) == nil {
                    deleted = true
                }
            } catch {
                deleted = false
            }
            for (key, session) in self.sessions where session.deviceId == deviceId {
                if let connection = self.connections[key] {
                    let out = session.disconnect(reason: .trustRevoked)
                    self.applyOutput(out, key: key, connection: connection)
                    connection.cancel()
                }
            }
            self.refreshTrustedCache()
            self.notifyDeviceList()
            if !deleted {
                let failed = self.onForgetFailed
                DispatchQueue.main.async { failed?(deviceId) }
            }
        }
    }

    func deviceRows() -> [DeviceRow] {
        var rows: [DeviceRow] = []
        onQueue {
            let connected: [ConnectedDeviceSnapshot] = self.sessions.values.compactMap { session in
                guard let deviceId = session.deviceId, session.state != .closed else {
                    return nil
                }
                guard session.isPendingApproval || session.isReady else { return nil }
                return ConnectedDeviceSnapshot(
                    deviceId: deviceId,
                    name: session.deviceName,
                    address: session.remoteAddress,
                    transport: session.transport,
                    permission: session.permission,
                    isPending: session.isPendingApproval
                )
            }
            // Cache only — Keychain I/O must not run on the 1 Hz menu / SIGTERM path.
            rows = DeviceListPresenter.rows(
                connected: connected,
                trusted: self.trustedCache
            )
        }
        return rows
    }

    // MARK: - Queue helpers

    private func onQueue(_ work: @escaping () -> Void) {
        if DispatchQueue.getSpecific(key: queueKey) != nil {
            work()
        } else {
            queue.sync(execute: work)
        }
    }

    private func startOnQueue() {
        do {
            let tcp = NWProtocolTCP.Options()
            tcp.noDelay = true
            tcp.enableKeepalive = true
            tcp.keepaliveIdle = 3
            tcp.keepaliveInterval = 2
            tcp.keepaliveCount = 3
            tcp.connectionDropTime = 10
            let params = NWParameters(tls: nil, tcp: tcp)
            params.allowLocalEndpointReuse = true
            params.acceptLocalOnly = false
            params.includePeerToPeer = true

            listener = try NWListener(using: params, on: NWEndpoint.Port(integerLiteral: port))
            listener?.service = NWListener.Service(name: "Duetoo", type: "_duetoo._tcp")
            listener?.newConnectionHandler = { [weak self] connection in
                self?.handleNewConnection(connection)
            }
            listener?.stateUpdateHandler = { state in
                print("Server state: \(state)")
            }
            listener?.start(queue: queue)
            print("Starting server on port \(port)...")
            let keeper = ADBReverseKeeper(port: port, queue: queue)
            keeper.start()
            reverseKeeper = keeper
            startSendWatchdog()
            startTickTimer()
            refreshTrustedCache()
            if !keychainAvailable {
                let notice = onSecurityNotice
                DispatchQueue.main.async {
                    notice?(
                        "Can't save trusted devices (Keychain unavailable)"
                    )
                }
            }
        } catch {
            print("Failed to start server: \(error)")
        }
    }

    private func stopOnQueue() {
        // No Keychain I/O — SIGTERM must not stall on SecItem*.
        reverseKeeper?.stop()
        reverseKeeper = nil
        watchdogTimer?.cancel()
        watchdogTimer = nil
        tickTimer?.cancel()
        tickTimer = nil
        listener?.cancel()
        listener = nil
        connections.values.forEach { $0.cancel() }
        connections.removeAll()
        sessions.removeAll()
        receiverIDs.removeAll()
        pendingSendStarted.removeAll()
        timedOutKeys.removeAll()
        print("Server stopped")
    }

    private func refreshTrustedCache() {
        do {
            trustedCache = try store.list()
        } catch {
            // Keep last good cache; callers may retry. Do not block quit.
        }
    }

    private func handleNewConnection(_ connection: NWConnection) {
        print("New connection from \(connection.endpoint)")
        connection.stateUpdateHandler = { [weak self, weak connection] state in
            guard let self = self, let connection = connection else { return }
            switch state {
            case .ready:
                let key = ObjectIdentifier(connection)
                let address = self.endpointAddress(connection.endpoint)
                guard self.budget.tryAdmit(address: address) else {
                    print("Connection budget exceeded for \(address)")
                    connection.cancel()
                    return
                }
                let transport = DeviceTransport.infer(fromAddress: address)
                let session = HostSession(
                    remoteAddress: address,
                    transport: transport,
                    sessionToken: key,
                    identity: self.identity,
                    crypto: self.crypto,
                    store: self.store,
                    policy: self.policy,
                    denylist: self.denylist,
                    now: self.monotonic(),
                    releaseUnauth: { [weak self] addr in
                        self?.budget.release(address: addr)
                    }
                )
                self.connections[key] = connection
                self.sessions[key] = session
                self.receiverIDs[key] = UUID().uuidString
                self.startReceiving(connection)
            case .failed(let error):
                print("Connection failed: \(error)")
                connection.cancel()
                self.drop(connection, reason: .closed)
            case .cancelled:
                self.drop(connection, reason: .closed)
            default:
                break
            }
        }
        connection.start(queue: queue)
    }

    private func startReceiving(_ connection: NWConnection) {
        connection.receive(
            minimumIncompleteLength: 1,
            maximumLength: 65536
        ) { [weak self, weak connection] data, _, isComplete, error in
            guard let self = self, let connection = connection else { return }
            if let data = data, !data.isEmpty {
                self.handleReceivedData(data, on: connection)
            }
            if let error = error {
                print("Receive error: \(error)")
                connection.cancel()
                return
            }
            if isComplete {
                connection.cancel()
                return
            }
            self.startReceiving(connection)
        }
    }

    private func drop(_ connection: NWConnection, reason: ReceiverDisconnectReason) {
        let key = ObjectIdentifier(connection)
        let wasReady = sessions[key]?.isReady == true
        let receiverID = receiverIDs[key]
        let effective: ReceiverDisconnectReason =
            timedOutKeys.contains(key) ? .timedOut : reason
        connections.removeValue(forKey: key)
        if let session = sessions.removeValue(forKey: key) {
            policy.clearPending(session: session.sessionToken)
        }
        receiverIDs.removeValue(forKey: key)
        pendingSendStarted.removeValue(forKey: key)
        timedOutKeys.remove(key)
        if wasReady, let receiverID {
            let callback = onReceiverDisconnected
            DispatchQueue.main.async { callback?(receiverID, effective) }
        }
        notifyDeviceList()
    }

    private func handleReceivedData(_ data: Data, on connection: NWConnection) {
        let key = ObjectIdentifier(connection)
        guard let session = sessions[key] else { return }
        let becameReady = !session.isReady
        let result = session.receive(data, now: monotonic())
        applyOutput(result, key: key, connection: connection, becameReady: becameReady)
    }

    private func applyOutput(
        _ result: HostSessionOutput,
        key: ObjectIdentifier,
        connection: NWConnection,
        becameReady: Bool = false
    ) {
        let session = sessions[key]
        for frame in result.framesToSend {
            connection.send(content: frame, completion: .contentProcessed { [weak self, weak connection] error in
                if let error = error {
                    print("Send error: \(error)")
                    connection?.cancel()
                    if let self, let connection {
                        self.queue.async { self.drop(connection, reason: .closed) }
                    }
                }
            })
        }
        for event in result.events {
            switch event {
            case .authenticated(let hello, let reply, _, _, _, _):
                refreshTrustedCache()
                let negotiatedCallback = onNegotiated
                DispatchQueue.main.async {
                    negotiatedCallback?(hello, reply)
                }
                if case .ack = reply,
                   becameReady || (session?.isReady == true),
                   let receiverID = receiverIDs[key] {
                    let ready = onReceiverReady
                    DispatchQueue.main.async { ready?(receiverID) }
                }
                notifyDeviceList()
            case .needsPairingPanel(
                let deviceId, let name, let address, let transport, _, let deadline
            ):
                let request = PairingPanelRequest(
                    deviceId: deviceId,
                    name: name,
                    address: address,
                    transport: transport,
                    deadlineNanos: deadline,
                    sessionKey: key
                )
                let callback = onPairingRequest
                DispatchQueue.main.async { callback?(request) }
                notifyDeviceList()
            case .permissionChanged:
                refreshTrustedCache()
                notifyDeviceList()
            case .shouldReleaseMouse:
                // Order after queued touches: drain injectQueue first, then main.
                let release = onReleaseMouse
                injectQueue.async {
                    DispatchQueue.main.async { release?() }
                }
            case .securityLog(let message):
                DuetooLog.log(message)
            case .closed:
                notifyDeviceList()
            }
        }
        if !result.touches.isEmpty {
            moves.add(result.touches)
            let touch = onTouchEvent
            injectQueue.async { [weak self] in
                guard let self = self else { return }
                let events = self.moves.drain()
                DispatchQueue.main.async {
                    for event in events { touch?(event) }
                }
            }
        }
        if result.closeConnection {
            connection.cancel()
        }
    }

    private func broadcastOnQueue(_ videoData: Data) {
        var packet = Data()
        let magic: UInt32 = 0x5649_4446
        withUnsafeBytes(of: magic.bigEndian) { packet.append(contentsOf: $0) }
        let size = UInt32(videoData.count)
        withUnsafeBytes(of: size.bigEndian) { packet.append(contentsOf: $0) }
        packet.append(videoData)

        let now = monotonic()
        for (key, connection) in Array(connections) {
            guard let session = sessions[key], session.canReceiveVideo else {
                continue
            }
            if let started = pendingSendStarted[key],
               sendWatchdog.isTimedOut(startedAt: started, now: now) {
                cancelForSendTimeout(key: key, connection: connection)
                continue
            }
            if pendingSendStarted[key] == nil {
                pendingSendStarted[key] = now
            }
            connection.send(
                content: packet,
                completion: .contentProcessed { [weak self, weak connection] error in
                    guard let self = self else { return }
                    self.queue.async {
                        guard let connection = connection else { return }
                        let key = ObjectIdentifier(connection)
                        self.pendingSendStarted.removeValue(forKey: key)
                        if error != nil {
                            print("Send error: \(String(describing: error))")
                            connection.cancel()
                        }
                    }
                }
            )
        }
    }

    private func startSendWatchdog() {
        watchdogTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 1, repeating: 1)
        timer.setEventHandler { [weak self] in self?.checkPendingSends() }
        watchdogTimer = timer
        timer.resume()
    }

    private func startTickTimer() {
        tickTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 1, repeating: 1)
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            let now = self.monotonic()
            for (key, session) in Array(self.sessions) {
                guard let connection = self.connections[key] else { continue }
                let out = session.tick(now: now)
                if !out.framesToSend.isEmpty || out.closeConnection || !out.events.isEmpty {
                    self.applyOutput(out, key: key, connection: connection)
                }
            }
            _ = self.policy.windowSnapshot(now: now)
        }
        tickTimer = timer
        timer.resume()
    }

    private func checkPendingSends() {
        let now = monotonic()
        for (key, started) in pendingSendStarted {
            guard sendWatchdog.isTimedOut(startedAt: started, now: now),
                  let connection = connections[key] else { continue }
            cancelForSendTimeout(key: key, connection: connection)
        }
    }

    private func cancelForSendTimeout(key: ObjectIdentifier, connection: NWConnection) {
        print("Send ack watchdog timed out; dropping connection")
        timedOutKeys.insert(key)
        pendingSendStarted.removeValue(forKey: key)
        connection.cancel()
    }

    private func notifyDeviceList() {
        let callback = onDeviceListChanged
        DispatchQueue.main.async { callback?() }
    }

    private func endpointAddress(_ endpoint: NWEndpoint) -> String {
        if case .hostPort(let host, _) = endpoint {
            return "\(host)"
        }
        return "\(endpoint)"
    }
}

extension HostSupport {
    static func computerName() -> String {
        Host.current().localizedName ?? "Mac"
    }
}
// swiftlint:enable file_length type_body_length function_body_length cyclomatic_complexity
