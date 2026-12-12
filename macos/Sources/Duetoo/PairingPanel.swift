// swiftlint:disable function_body_length
import AppKit
import DuetooCore

/// Floating panel: type the tablet SAS, pick permission, Remember.
final class PairingPanelController: NSWindowController, NSWindowDelegate {
    private let sessionKey: ObjectIdentifier
    private let onSubmit: (ObjectIdentifier, String, DevicePermission, Bool) -> Void
    private let onReject: (ObjectIdentifier) -> Void

    private let codeField = NSTextField(string: "")
    private let statusLabel = NSTextField(labelWithString: "")
    private var permission: DevicePermission = .viewOnly
    private let rememberButton = NSButton(
        checkboxWithTitle: "Remember this device",
        target: nil,
        action: nil
    )
    private var countdownTimer: Timer?
    private let deadlineNanos: UInt64
    private let countdownLabel = NSTextField(labelWithString: "")
    /// Once true, window close must not call onReject again.
    private var resolved = false

    init(
        request: PairingPanelRequest,
        onSubmit: @escaping (ObjectIdentifier, String, DevicePermission, Bool) -> Void,
        onReject: @escaping (ObjectIdentifier) -> Void
    ) {
        self.sessionKey = request.sessionKey
        self.onSubmit = onSubmit
        self.onReject = onReject
        self.deadlineNanos = request.deadlineNanos

        let panel = NSPanel(
            contentRect: NSRect(x: 0, y: 0, width: 420, height: 240),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        panel.title = "Pair a new device"
        panel.isFloatingPanel = true
        panel.level = .floating
        panel.center()

        super.init(window: panel)
        panel.delegate = self
        buildContent(request: request)
        startCountdown()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError() }

    private func buildContent(request: PairingPanelRequest) {
        let root = NSView(frame: NSRect(x: 0, y: 0, width: 420, height: 240))
        let name = NSTextField(labelWithString:
            "\"\(request.name)\"  ·  \(request.address) · \(request.transport.label)"
        )
        name.frame = NSRect(x: 20, y: 200, width: 380, height: 20)
        name.font = .systemFont(ofSize: 12)
        root.addSubview(name)

        let claimed = NSTextField(labelWithString: "(name claimed by the device)")
        claimed.frame = NSRect(x: 20, y: 182, width: 380, height: 16)
        claimed.font = .systemFont(ofSize: 10)
        claimed.textColor = .secondaryLabelColor
        root.addSubview(claimed)

        let prompt = NSTextField(labelWithString:
            "Enter the 6-digit code shown on the tablet:"
        )
        prompt.frame = NSRect(x: 20, y: 150, width: 300, height: 18)
        root.addSubview(prompt)

        countdownLabel.frame = NSRect(x: 320, y: 150, width: 80, height: 18)
        countdownLabel.alignment = .right
        root.addSubview(countdownLabel)

        codeField.frame = NSRect(x: 20, y: 118, width: 160, height: 24)
        codeField.placeholderString = "000 000"
        codeField.font = .monospacedDigitSystemFont(ofSize: 18, weight: .medium)
        root.addSubview(codeField)

        let viewOnly = NSButton(
            radioButtonWithTitle: "View only",
            target: self,
            action: #selector(pickViewOnly)
        )
        viewOnly.frame = NSRect(x: 20, y: 80, width: 120, height: 20)
        viewOnly.state = .on
        root.addSubview(viewOnly)

        let control = NSButton(
            radioButtonWithTitle: "Allow control",
            target: self,
            action: #selector(pickControl)
        )
        control.frame = NSRect(x: 150, y: 80, width: 140, height: 20)
        root.addSubview(control)

        rememberButton.frame = NSRect(x: 20, y: 52, width: 200, height: 20)
        rememberButton.state = .on
        root.addSubview(rememberButton)

        statusLabel.frame = NSRect(x: 20, y: 28, width: 260, height: 18)
        statusLabel.textColor = .systemRed
        statusLabel.font = .systemFont(ofSize: 11)
        root.addSubview(statusLabel)

        let reject = NSButton(
            title: "Reject",
            target: self,
            action: #selector(rejectTapped)
        )
        reject.frame = NSRect(x: 220, y: 16, width: 80, height: 28)
        root.addSubview(reject)

        let pair = NSButton(
            title: "Pair",
            target: self,
            action: #selector(pairTapped)
        )
        pair.frame = NSRect(x: 310, y: 16, width: 80, height: 28)
        pair.keyEquivalent = "\r"
        root.addSubview(pair)

        window?.contentView = root
    }

    func showWrongCode(triesLeft: Int) {
        statusLabel.stringValue = "Code doesn't match — \(triesLeft) tries left"
    }

    func showInvalidInput() {
        statusLabel.stringValue = "Enter the 6-digit code shown on the tablet"
    }

    /// Mark resolved before close so windowWillClose does not reject again.
    func markResolved() {
        resolved = true
    }

    @objc private func pickViewOnly() { permission = .viewOnly }
    @objc private func pickControl() { permission = .control }

    @objc private func pairTapped() {
        onSubmit(
            sessionKey,
            codeField.stringValue,
            permission,
            rememberButton.state == .on
        )
    }

    @objc private func rejectTapped() {
        resolved = true
        onReject(sessionKey)
        close()
    }

    func windowWillClose(_ notification: Notification) {
        countdownTimer?.invalidate()
        if !resolved {
            onReject(sessionKey)
        }
    }

    private func startCountdown() {
        refreshCountdown()
        countdownTimer = Timer.scheduledTimer(
            withTimeInterval: 1,
            repeats: true
        ) { [weak self] _ in
            self?.refreshCountdown()
        }
    }

    private func refreshCountdown() {
        let now = DispatchTime.now().uptimeNanoseconds
        if now >= deadlineNanos {
            countdownLabel.stringValue = "0:00"
            // Host 1s tick owns HERR 0x0005 — do not reject here.
            resolved = true
            countdownTimer?.invalidate()
            close()
            return
        }
        let seconds = (deadlineNanos &- now) / 1_000_000_000
        countdownLabel.stringValue = String(
            format: "%d:%02d left",
            seconds / 60,
            seconds % 60
        )
    }
}
// swiftlint:enable function_body_length
