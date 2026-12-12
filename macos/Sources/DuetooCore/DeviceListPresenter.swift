import Foundation

public enum DeviceRowStatus: Equatable, Sendable {
    case connected
    case pendingApproval
    case trusted

    public var label: String {
        switch self {
        case .connected: return "Connected"
        case .pendingApproval: return "Pending approval"
        case .trusted: return "Trusted"
        }
    }
}

public enum DeviceRowAction: Equatable, Sendable {
    case setViewOnly
    case setControl
    case disconnect
    case forget
    case enterCode
    case reject
}

public struct DeviceRow: Equatable, Sendable {
    public var deviceId: Data
    public var name: String
    public var address: String?
    public var transport: DeviceTransport?
    public var status: DeviceRowStatus
    public var permission: DevicePermission
    public var actions: [DeviceRowAction]

    public init(
        deviceId: Data,
        name: String,
        address: String?,
        transport: DeviceTransport?,
        status: DeviceRowStatus,
        permission: DevicePermission,
        actions: [DeviceRowAction]
    ) {
        self.deviceId = deviceId
        self.name = name
        self.address = address
        self.transport = transport
        self.status = status
        self.permission = permission
        self.actions = actions
    }

    public var subtitle: String {
        switch status {
        case .connected:
            return "Connected · \(permissionLabel)"
        case .pendingApproval:
            return "Pending approval…"
        case .trusted:
            return "Trusted · Offline · \(permissionLabel)"
        }
    }

    private var permissionLabel: String {
        permission == .control ? "Control" : "View only"
    }
}

public struct ConnectedDeviceSnapshot: Equatable, Sendable {
    public var deviceId: Data
    public var name: String
    public var address: String
    public var transport: DeviceTransport
    public var permission: DevicePermission
    public var isPending: Bool

    public init(
        deviceId: Data,
        name: String,
        address: String,
        transport: DeviceTransport,
        permission: DevicePermission,
        isPending: Bool
    ) {
        self.deviceId = deviceId
        self.name = name
        self.address = address
        self.transport = transport
        self.permission = permission
        self.isPending = isPending
    }
}

public enum DeviceListPresenter {
    public static func rows(
        connected: [ConnectedDeviceSnapshot],
        trusted: [TrustRecord]
    ) -> [DeviceRow] {
        var rows: [DeviceRow] = []
        var connectedIds = Set<Data>()

        for device in connected {
            connectedIds.insert(device.deviceId)
            if device.isPending {
                rows.append(DeviceRow(
                    deviceId: device.deviceId,
                    name: device.name,
                    address: device.address,
                    transport: device.transport,
                    status: .pendingApproval,
                    permission: device.permission,
                    actions: [.enterCode, .reject]
                ))
            } else {
                rows.append(DeviceRow(
                    deviceId: device.deviceId,
                    name: device.name,
                    address: device.address,
                    transport: device.transport,
                    status: .connected,
                    permission: device.permission,
                    actions: [
                        device.permission == .control ? .setViewOnly : .setControl,
                        .disconnect,
                        .forget
                    ]
                ))
            }
        }

        for record in trusted where !connectedIds.contains(record.deviceId) {
            rows.append(DeviceRow(
                deviceId: record.deviceId,
                name: record.name,
                address: nil,
                transport: nil,
                status: .trusted,
                permission: record.permission,
                actions: [
                    record.permission == .control ? .setViewOnly : .setControl,
                    .forget
                ]
            ))
        }

        return rows.sorted(by: sort)
    }

    private static func sort(_ lhs: DeviceRow, _ rhs: DeviceRow) -> Bool {
        let rank: (DeviceRowStatus) -> Int = { status in
            switch status {
            case .pendingApproval: return 0
            case .connected: return 1
            case .trusted: return 2
            }
        }
        let ra = rank(lhs.status)
        let rb = rank(rhs.status)
        if ra != rb { return ra < rb }
        return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
    }
}
