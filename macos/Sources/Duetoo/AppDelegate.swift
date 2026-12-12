// swiftlint:disable type_body_length
import Cocoa
import VideoToolbox
import DuetooCore

// Spec 012 adds pairing/device-menu wiring onto Spec 011 lifecycle.
class AppDelegate: NSObject, NSApplicationDelegate {
    private var statusItem: NSStatusItem?
    private var virtualDisplayManager: VirtualDisplayManager?
    private var screenCaptureManager: ScreenCaptureManager?
    private var networkServer: NetworkServer?
    private var touchInjector: TouchInjector?

    private var isStreaming = false
    private var lastHello: HelloMessage?
    private var chosenProfile: ChosenProfile = .baseline(level: 31)
    private var lifecycle = StreamLifecycle()
    private var signalSources: [DispatchSourceSignal] = []
    private var teardownTask: Task<Void, Never>?
    private let quitController = HostQuitController()
    /// Bumps so an in-flight auto-stop cannot remove a newer display.
    private var sessionGeneration = 0
    private var pairingPanel: PairingPanelController?
    private var keychainNotice: String?
    private var menuRefreshTimer: Timer?

    private var isTerminating: Bool { quitController.isTerminating }

    func applicationDidFinishLaunching(_ notification: Notification) {
        setupMenuBar()
        virtualDisplayManager = VirtualDisplayManager()
        touchInjector = TouchInjector()
        wireQuitController()
        // SIGTERM/SIGINT: never NSApp.terminate (nested runloop deadlock).
        signalSources = quitController.installSignals()
        startNetworkServer()
        observeTestCommands()
        DuetooLog.log("Duetoo launched, listening on 7100")
    }

    func applicationShouldTerminate(
        _ sender: NSApplication
    ) -> NSApplication.TerminateReply {
        quitController.beginAppKitQuit()
    }

    private func wireQuitController() {
        quitController.onSnapshotAndMark = { [weak self] in
            guard let self else { return HostQuitController.Snapshot() }
            let snap = HostQuitController.Snapshot(
                capture: self.screenCaptureManager,
                display: self.virtualDisplayManager,
                server: self.networkServer
            )
            self.screenCaptureManager = nil
            self.isStreaming = false
            self.networkServer = nil
            _ = self.lifecycle.handle(.hostTerminating)
            return snap
        }
        quitController.onAppKitTeardown = { [weak self] in
            await self?.performHostTermination()
        }
        quitController.onWatchdogForce = { [weak self] in
            self?.virtualDisplayManager?.removeDisplay()
            self?.networkServer?.stop()
            self?.networkServer = nil
        }
    }

    @MainActor
    private func performHostTermination() async {
        if let pending = teardownTask { await pending.value }
        let capture = screenCaptureManager
        screenCaptureManager = nil
        isStreaming = false
        await capture?.stopCapture()
        applyRemoveVirtualDisplay(expectedGeneration: nil)
        let effects = lifecycle.handle(.hostTerminating)
        await applyEffects(
            effects,
            restartListener: false,
            generation: sessionGeneration
        )
        networkServer?.stop()
        networkServer = nil
    }

    /// Lets a local test post start/stop without clicking the menu bar.
    private func observeTestCommands() {
        let center = DistributedNotificationCenter.default()
        center.addObserver(
            forName: Notification.Name("com.dutoo.startStreaming"),
            object: nil,
            queue: .main
        ) { [weak self] _ in
            self?.startStreamingHiDPI()
        }
        center.addObserver(
            forName: Notification.Name("com.dutoo.stopStreaming"),
            object: nil,
            queue: .main
        ) { [weak self] _ in
            self?.stopStreaming()
        }
    }

    private func setupMenuBar() {
        statusItem = NSStatusBar.system.statusItem(
            withLength: NSStatusItem.variableLength
        )
        if let button = statusItem?.button {
            let image = HostSupport.loadMenuBarTemplate()
            image?.isTemplate = true
            button.image = image
            button.toolTip = "Duetoo"
        }
        updateMenu()
    }

    private func updateMenu() {
        let rows = networkServer?.deviceRows() ?? []
        let remaining = networkServer?.pairingWindowRemainingSeconds() ?? 0
        statusItem?.menu = StatusMenuBuilder.build(
            model: StatusMenuModel(
                isStreaming: isStreaming,
                plan: currentPlan(),
                deviceRows: rows,
                pairingWindowSeconds: remaining,
                keychainNotice: keychainNotice
            ),
            actions: StatusMenuActions(
                stopStreaming: #selector(stopStreaming),
                startMatched: #selector(startStreamingMatched),
                startHiDPI: #selector(startStreamingHiDPI),
                showQRCode: #selector(showQRCode),
                showAbout: #selector(showAbout),
                quit: #selector(quit),
                pairNewDevice: #selector(pairNewDevice),
                deviceAction: #selector(deviceMenuAction(_:))
            )
        )
    }

    private func startNetworkServer() {
        let server = NetworkServer(port: 7100)
        wireNetworkServer(server)
        server.start()
        networkServer = server
    }

    private func wireNetworkServer(_ server: NetworkServer) {
        // NetworkServer already hops callbacks to main.
        if !server.keychainAvailable {
            keychainNotice = "Can't save trusted devices (Keychain unavailable)"
        }
        server.onNegotiated = { [weak self] hello, reply in
            guard let self = self else { return }
            if case .ack = reply {
                self.lastHello = hello
                self.chosenProfile = Handshake.choose(hello.profiles)
                self.updateMenu()
                DuetooLog.log(
                    "Handshake \(hello.widthPx)x\(hello.heightPx) " +
                    "profile \(self.chosenProfile.profile)"
                )
            } else {
                DuetooLog.log("Handshake rejected")
            }
        }
        server.onReceiverReady = { [weak self] id in
            self?.routeLifecycle(.receiverReady(id))
        }
        server.onReceiverDisconnected = { [weak self] id, reason in
            switch reason {
            case .timedOut:
                self?.routeLifecycle(.receiverTimedOut(id))
            case .closed:
                self?.routeLifecycle(.receiverClosed(id))
            }
        }
        server.onDeviceListChanged = { [weak self] in
            self?.updateMenu()
        }
        server.onPairingRequest = { [weak self] request in
            self?.presentPairingPanel(request)
        }
        wireSecurityAndMouse(server)
        startPairingMenuRefreshTimer()
    }

    private func wireSecurityAndMouse(_ server: NetworkServer) {
        server.onSecurityNotice = { [weak self] message in
            self?.keychainNotice = message
            self?.updateMenu()
        }
        server.onForgetFailed = { [weak self] _ in
            self?.keychainNotice =
                "Couldn't remove trusted device from Keychain (still blocked)"
            self?.updateMenu()
        }
        server.onReleaseMouse = { [weak self] in
            self?.touchInjector?.releaseIfDragging()
        }
    }

    private func startPairingMenuRefreshTimer() {
        menuRefreshTimer?.invalidate()
        menuRefreshTimer = Timer.scheduledTimer(
            withTimeInterval: 1,
            repeats: true
        ) { [weak self] _ in
            guard let self,
                  (self.networkServer?.pairingWindowRemainingSeconds() ?? 0) > 0
            else { return }
            self.updateMenu()
        }
    }

    @objc private func pairNewDevice() {
        networkServer?.openPairingWindow()
        updateMenu()
        // Non-blocking: menu already shows the pairing-window countdown.
        DuetooLog.log("Pairing window open — connect tablet within 2 minutes")
    }

    private func presentPairingPanel(_ request: PairingPanelRequest) {
        pairingPanel?.markResolved()
        pairingPanel?.close()
        let panel = PairingPanelController(
            request: request,
            onSubmit: { [weak self] key, code, permission, remember in
                guard let self else { return }
                let result = self.networkServer?.submitPairingCode(
                    sessionKey: key,
                    code: code,
                    permission: permission,
                    remember: remember
                ) ?? .notPending
                switch pairingPanelDecision(for: result) {
                case .keepOpenShowWrongCode(let triesLeft):
                    self.pairingPanel?.showWrongCode(triesLeft: triesLeft)
                case .keepOpenInvalidInput:
                    self.pairingPanel?.showInvalidInput()
                case .close:
                    self.pairingPanel?.markResolved()
                    self.pairingPanel?.close()
                    self.pairingPanel = nil
                }
                self.updateMenu()
            },
            onReject: { [weak self] key in
                self?.networkServer?.rejectPairing(sessionKey: key)
                self?.pairingPanel = nil
                self?.updateMenu()
            }
        )
        pairingPanel = panel
        panel.showWindow(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc private func deviceMenuAction(_ sender: NSMenuItem) {
        guard let command = sender.representedObject as? DeviceMenuCommand else {
            return
        }
        switch command.action {
        case .setViewOnly:
            networkServer?.setPermission(
                deviceId: command.deviceId,
                permission: .viewOnly
            )
            touchInjector?.releaseIfDragging()
        case .setControl:
            networkServer?.setPermission(
                deviceId: command.deviceId,
                permission: .control
            )
        case .disconnect:
            networkServer?.disconnectDevice(deviceId: command.deviceId)
            touchInjector?.releaseIfDragging()
        case .forget:
            networkServer?.forgetDevice(deviceId: command.deviceId)
            touchInjector?.releaseIfDragging()
        case .enterCode:
            if let request = networkServer?.pendingPairingRequest(
                deviceId: command.deviceId
            ) {
                presentPairingPanel(request)
            }
        case .reject:
            networkServer?.rejectPairing(deviceId: command.deviceId)
            pairingPanel?.markResolved()
            pairingPanel?.close()
            pairingPanel = nil
            touchInjector?.releaseIfDragging()
        }
        updateMenu()
    }

    @objc private func startStreamingMatched() {
        let plan = currentPlan()
        startStreaming(
            width: plan.logicalWidth,
            height: plan.logicalHeight,
            scale: plan.scale
        )
    }

    private func currentPlan() -> DisplayPlan {
        guard let hello = lastHello else { return .fallback }
        return DisplayPlan.matching(widthPx: hello.widthPx, heightPx: hello.heightPx)
    }

    @objc private func startStreamingHiDPI() {
        startStreaming(width: 1280, height: 800, scale: 2)
    }

    private func startStreaming(width: Int, height: Int, scale: Int) {
        guard !isStreaming else { return }
        guard HostSupport.checkPermissions() else {
            HostSupport.showPermissionAlert()
            return
        }

        // Invalidate any in-flight auto-stop so it cannot remove this display.
        sessionGeneration += 1
        let generation = sessionGeneration

        guard let displayID = virtualDisplayManager?.createDisplay(
            width: width,
            height: height,
            scale: scale
        ) else {
            HostSupport.showErrorAlert("Failed to create virtual display")
            return
        }

        let capture = ScreenCaptureManager(
            displayID: displayID,
            profileLevel: chosenProfile.videoToolboxLevel,
            frameRate: 60
        )
        let onFail: (Error) -> Void = { [weak self] _ in
            Task { @MainActor in self?.handleCaptureFailure(generation: generation) }
        }
        capture.onCaptureFailed = onFail
        capture.onStreamStoppedWithError = onFail
        screenCaptureManager = capture

        networkServer?.onTouchEvent = { [weak self] event in
            self?.touchInjector?.injectTouch(event, displayID: displayID)
        }
        capture.onVideoFrame = { [weak self] data in
            self?.networkServer?.broadcast(videoData: data)
        }

        do {
            try capture.startCapture()
            _ = lifecycle.handle(.startRequested)
            isStreaming = true
            updateMenu()
            DuetooLog.log(
                "Streaming started: \(width)x\(height) @ \(scale)x display=\(displayID)"
            )
        } catch {
            HostSupport.showErrorAlert("Failed to start capture: \(error)")
            virtualDisplayManager?.removeDisplay()
        }
    }

    @MainActor
    private func handleCaptureFailure(generation: Int) {
        guard generation == sessionGeneration else { return }
        routeLifecycle(.stopRequested)
    }

    @objc private func stopStreaming() {
        routeLifecycle(.stopRequested)
    }

    private func routeLifecycle(_ event: StreamLifecycle.Event) {
        let effects = lifecycle.handle(event)
        guard !effects.isEmpty else { return }
        let restart = effects.contains(.keepListening)
            && effects.contains(.closeReceiverSockets)
        let allowExit = effects.contains(.allowExit)
        let generation = sessionGeneration
        teardownTask = Task { @MainActor in
            await self.applyEffects(
                effects,
                restartListener: restart && !allowExit,
                generation: generation
            )
        }
    }

    @MainActor
    private func applyEffects(
        _ effects: [StreamLifecycle.Effect],
        restartListener: Bool,
        generation: Int
    ) async {
        for effect in effects {
            switch effect {
            case .stopCapture:
                await applyStopCapture(expectedGeneration: generation)
            case .removeVirtualDisplay:
                applyRemoveVirtualDisplay(expectedGeneration: generation)
            case .closeReceiverSockets:
                await applyCloseReceiverSockets(restartListener: restartListener)
            case .keepListening:
                applyKeepListening()
            case .allowExit:
                break
            }
        }
    }

    @MainActor
    private func applyStopCapture(expectedGeneration: Int) async {
        guard expectedGeneration == sessionGeneration else { return }
        guard isStreaming || screenCaptureManager != nil else { return }
        let capture = screenCaptureManager
        screenCaptureManager = nil
        isStreaming = false
        updateMenu()
        await capture?.stopCapture()
        DuetooLog.log("Streaming stopped")
    }

    @MainActor
    private func applyRemoveVirtualDisplay(expectedGeneration: Int?) {
        if let expectedGeneration, expectedGeneration != sessionGeneration {
            return
        }
        virtualDisplayManager?.removeDisplay()
        networkServer?.onTouchEvent = nil
    }

    @MainActor
    private func applyCloseReceiverSockets(restartListener: Bool) async {
        if restartListener {
            networkServer?.stop()
            networkServer = nil
            try? await Task.sleep(nanoseconds: 400_000_000)
            if !Task.isCancelled && !isTerminating {
                startNetworkServer()
            }
        } else {
            networkServer?.disconnectAllClients()
        }
    }

    @MainActor
    private func applyKeepListening() {
        if networkServer == nil && !isTerminating {
            startNetworkServer()
        }
    }

    @objc private func showQRCode() {
        guard let ip = HostSupport.localIPAddress() else { return }
        HostSupport.presentQRCodeWindow(ip: ip)
    }

    @objc private func showAbout() { HostSupport.showAboutAlert() }

    @objc private func quit() { NSApplication.shared.terminate(nil) }
}
// swiftlint:enable type_body_length
