import Cocoa
import SwiftUI

enum HostSupport {
    static func loadMenuBarTemplate() -> NSImage? {
        if let image = NSImage(named: "MenuBarMarkTemplate") {
            return image
        }
        #if SWIFT_PACKAGE
        if let url = Bundle.module.url(
            forResource: "MenuBarMarkTemplate",
            withExtension: "png"
        ), let image = NSImage(contentsOf: url) {
            return image
        }
        #endif
        if let url = Bundle.main.url(
            forResource: "MenuBarMarkTemplate",
            withExtension: "png"
        ), let image = NSImage(contentsOf: url) {
            return image
        }
        return nil
    }

    static func checkPermissions() -> Bool {
        guard CGPreflightScreenCaptureAccess() else {
            return false
        }
        let options: NSDictionary = [
            kAXTrustedCheckOptionPrompt.takeRetainedValue() as String: false
        ]
        guard AXIsProcessTrustedWithOptions(options) else {
            return false
        }
        return true
    }

    static func showPermissionAlert() {
        let alert = NSAlert()
        alert.messageText = "Permissions Required"
        alert.informativeText = """
        This app requires the following permissions:

        1. Screen Recording - to capture the virtual display
        2. Accessibility - to inject touch events

        Please grant these permissions in System Settings > Privacy & Security.
        """
        alert.alertStyle = .warning
        alert.addButton(withTitle: "Open System Settings")
        alert.addButton(withTitle: "Cancel")

        if alert.runModal() == .alertFirstButtonReturn {
            NSWorkspace.shared.open(
                URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy")!
            )
        }
    }

    static func showInfoAlert(title: String, message: String) {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        alert.alertStyle = .informational
        alert.addButton(withTitle: "OK")
        alert.runModal()
    }

    static func showErrorAlert(_ message: String) {
        let alert = NSAlert()
        alert.messageText = "Error"
        alert.informativeText = message
        alert.alertStyle = .critical
        alert.addButton(withTitle: "OK")
        alert.runModal()
    }

    static func showAboutAlert() {
        let alert = NSAlert()
        alert.messageText = "Duetoo"
        alert.informativeText = """
        Open-source wireless second screen for your tablet.

        Turn your Huawei MatePad into a beautiful display for your Mac.

        Version 1.0.0
        """
        alert.alertStyle = .informational
        alert.addButton(withTitle: "OK")
        alert.runModal()
    }

    static func presentQRCodeWindow(ip: String) {
        let qrWindow = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 300, height: 350),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        qrWindow.title = "Connection QR Code"
        qrWindow.center()
        qrWindow.contentView = NSHostingView(
            rootView: QRCodeView(url: "duetoo://\(ip):7100")
        )
        qrWindow.makeKeyAndOrderFront(nil)
    }

    static func localIPAddress() -> String? {
        var address: String?
        var ifaddr: UnsafeMutablePointer<ifaddrs>?

        guard getifaddrs(&ifaddr) == 0 else { return nil }
        defer { freeifaddrs(ifaddr) }

        var ptr = ifaddr
        while ptr != nil {
            defer { ptr = ptr?.pointee.ifa_next }

            guard let interface = ptr?.pointee else { continue }
            let addrFamily = interface.ifa_addr.pointee.sa_family

            if addrFamily == UInt8(AF_INET) {
                let name = String(cString: interface.ifa_name)
                if name == "en0" || name == "en1" {
                    var hostname = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    getnameinfo(
                        interface.ifa_addr,
                        socklen_t(interface.ifa_addr.pointee.sa_len),
                        &hostname,
                        socklen_t(hostname.count),
                        nil,
                        0,
                        NI_NUMERICHOST
                    )
                    address = String(cString: hostname)
                    break
                }
            }
        }

        return address
    }
}
