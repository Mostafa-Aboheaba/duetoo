import Cocoa
import DuetooCore

struct StatusMenuActions {
    let stopStreaming: Selector
    let startMatched: Selector
    let startHiDPI: Selector
    let showQRCode: Selector
    let showAbout: Selector
    let quit: Selector
    let pairNewDevice: Selector
    let deviceAction: Selector
}

struct StatusMenuModel {
    var isStreaming: Bool
    var plan: DisplayPlan
    var deviceRows: [DeviceRow]
    var pairingWindowSeconds: UInt64
    var keychainNotice: String?
}

enum StatusMenuBuilder {
    static func build(
        model: StatusMenuModel,
        actions: StatusMenuActions
    ) -> NSMenu {
        let isStreaming = model.isStreaming
        let plan = model.plan
        let deviceRows = model.deviceRows
        let pairingWindowSeconds = model.pairingWindowSeconds
        let keychainNotice = model.keychainNotice
        let menu = NSMenu()
        if isStreaming {
            appendStreamingItems(menu, actions: actions)
        } else {
            appendIdleItems(menu, plan: plan, actions: actions)
        }
        menu.addItem(NSMenuItem.separator())
        appendDevices(
            menu,
            rows: deviceRows,
            pairingWindowSeconds: pairingWindowSeconds,
            keychainNotice: keychainNotice,
            actions: actions
        )
        menu.addItem(NSMenuItem.separator())
        menu.addItem(
            NSMenuItem(title: "About", action: actions.showAbout, keyEquivalent: "")
        )
        menu.addItem(
            NSMenuItem(title: "Quit", action: actions.quit, keyEquivalent: "q")
        )
        return menu
    }

    private static func appendStreamingItems(
        _ menu: NSMenu,
        actions: StatusMenuActions
    ) {
        menu.addItem(
            NSMenuItem(
                title: "Stop Streaming",
                action: actions.stopStreaming,
                keyEquivalent: ""
            )
        )
        if let ip = HostSupport.localIPAddress() {
            let ipItem = NSMenuItem(
                title: "IP: \(ip):7100",
                action: nil,
                keyEquivalent: ""
            )
            ipItem.isEnabled = false
            menu.addItem(ipItem)
        }
        menu.addItem(
            NSMenuItem(
                title: "Show QR Code",
                action: actions.showQRCode,
                keyEquivalent: ""
            )
        )
    }

    private static func appendIdleItems(
        _ menu: NSMenu,
        plan: DisplayPlan,
        actions: StatusMenuActions
    ) {
        menu.addItem(
            NSMenuItem(
                title: "Start Streaming (\(plan.pixelWidth)x\(plan.pixelHeight))",
                action: actions.startMatched,
                keyEquivalent: ""
            )
        )
        menu.addItem(
            NSMenuItem(
                title: "Start Streaming (1280x800 HiDPI)",
                action: actions.startHiDPI,
                keyEquivalent: ""
            )
        )
    }

    private static func appendDevices(
        _ menu: NSMenu,
        rows: [DeviceRow],
        pairingWindowSeconds: UInt64,
        keychainNotice: String?,
        actions: StatusMenuActions
    ) {
        let header = NSMenuItem(title: "Devices", action: nil, keyEquivalent: "")
        header.isEnabled = false
        menu.addItem(header)

        if let keychainNotice {
            let notice = NSMenuItem(
                title: keychainNotice,
                action: nil,
                keyEquivalent: ""
            )
            notice.isEnabled = false
            menu.addItem(notice)
        }

        if rows.isEmpty {
            let empty = NSMenuItem(
                title: "No devices yet. Choose Pair New Device…",
                action: nil,
                keyEquivalent: ""
            )
            empty.isEnabled = false
            menu.addItem(empty)
        } else {
            for row in rows {
                let item = NSMenuItem(
                    title: "\(bullet(for: row)) \(row.name)    \(row.subtitle)",
                    action: nil,
                    keyEquivalent: ""
                )
                item.submenu = deviceSubmenu(row: row, actions: actions)
                menu.addItem(item)
            }
        }

        let pairTitle: String
        if pairingWindowSeconds > 0 {
            pairTitle = String(
                format: "Pair New Device… (%d:%02d)",
                pairingWindowSeconds / 60,
                pairingWindowSeconds % 60
            )
        } else {
            pairTitle = "Pair New Device…"
        }
        menu.addItem(
            NSMenuItem(
                title: pairTitle,
                action: actions.pairNewDevice,
                keyEquivalent: ""
            )
        )
    }

    private static func bullet(for row: DeviceRow) -> String {
        switch row.status {
        case .connected: return "●"
        case .trusted: return "○"
        case .pendingApproval: return "◌"
        }
    }

    private static func deviceSubmenu(
        row: DeviceRow,
        actions: StatusMenuActions
    ) -> NSMenu {
        let submenu = NSMenu()
        for action in row.actions {
            let title: String
            switch action {
            case .setViewOnly: title = "View only"
            case .setControl: title = "Allow control"
            case .disconnect: title = "Disconnect"
            case .forget: title = "Forget Device…"
            case .enterCode: title = "Enter Code…"
            case .reject: title = "Reject"
            }
            let item = NSMenuItem(
                title: title,
                action: actions.deviceAction,
                keyEquivalent: ""
            )
            item.representedObject = DeviceMenuCommand(
                deviceId: row.deviceId,
                action: action
            )
            if (action == .setViewOnly && row.permission == .viewOnly)
                || (action == .setControl && row.permission == .control) {
                item.state = .on
            }
            submenu.addItem(item)
        }
        return submenu
    }
}

struct DeviceMenuCommand {
    var deviceId: Data
    var action: DeviceRowAction
}
