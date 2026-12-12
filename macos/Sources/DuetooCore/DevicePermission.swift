import Foundation

/// Per-device input permission enforced on the Mac.
public enum DevicePermission: UInt8, Equatable, Sendable {
    case viewOnly = 0
    case control = 1
}

/// Pure filter: view-only sessions never produce touch events.
public enum InputGate {
    public static func allows(_ permission: DevicePermission) -> Bool {
        permission == .control
    }

    public static func filter(
        _ events: [TouchEvent],
        permission: DevicePermission
    ) -> [TouchEvent] {
        allows(permission) ? events : []
    }
}

/// How the tablet reached the Mac (shown in the menu / pairing panel).
public enum DeviceTransport: Equatable, Sendable {
    case wifi
    case usbCable
    case thisMac

    public var label: String {
        switch self {
        case .wifi: return "Wi-Fi"
        case .usbCable: return "USB cable"
        case .thisMac: return "This Mac"
        }
    }

    public static func infer(fromAddress address: String) -> DeviceTransport {
        if address == "127.0.0.1" || address == "::1" || address.hasPrefix("127.") {
            return .usbCable
        }
        return .wifi
    }
}
