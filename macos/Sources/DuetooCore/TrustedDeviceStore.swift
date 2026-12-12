import Foundation

public struct TrustRecord: Equatable, Sendable {
    public var deviceId: Data
    public var devicePub: Data
    public var name: String
    public var permission: DevicePermission
    public var createdAt: UInt64

    public init(
        deviceId: Data,
        devicePub: Data,
        name: String,
        permission: DevicePermission,
        createdAt: UInt64
    ) {
        self.deviceId = deviceId
        self.devicePub = devicePub
        self.name = name
        self.permission = permission
        self.createdAt = createdAt
    }
}

public struct HostIdentity: Equatable, Sendable {
    public var hostId: Data
    public var privateKey: Data
    public var publicKey: Data
    public var hostName: String

    public init(hostId: Data, privateKey: Data, publicKey: Data, hostName: String) {
        self.hostId = hostId
        self.privateKey = privateKey
        self.publicKey = publicKey
        self.hostName = hostName
    }
}

public enum TrustedStoreError: Error, Equatable {
    case unavailable
    case capacityReached
    case notFound
}

public protocol TrustedDeviceStore: AnyObject {
    var isAvailable: Bool { get }
    func list() throws -> [TrustRecord]
    func get(deviceId: Data) throws -> TrustRecord?
    func upsert(_ record: TrustRecord) throws
    func delete(deviceId: Data) throws
    func updatePermission(deviceId: Data, permission: DevicePermission) throws
}

/// In-memory store for unit tests and fail-closed fallback.
public final class InMemoryTrustedDeviceStore: TrustedDeviceStore {
    private var records: [Data: TrustRecord] = [:]
    public private(set) var isAvailable: Bool
    public var capacity: Int
    /// When true, `delete` throws `unavailable` without removing the record.
    public var deleteFails = false

    public init(isAvailable: Bool = true, capacity: Int = 32) {
        self.isAvailable = isAvailable
        self.capacity = capacity
    }

    public func markUnavailable() {
        isAvailable = false
    }

    public func list() throws -> [TrustRecord] {
        guard isAvailable else { throw TrustedStoreError.unavailable }
        return Array(records.values)
    }

    public func get(deviceId: Data) throws -> TrustRecord? {
        guard isAvailable else { throw TrustedStoreError.unavailable }
        return records[deviceId]
    }

    public func upsert(_ record: TrustRecord) throws {
        guard isAvailable else { throw TrustedStoreError.unavailable }
        if records[record.deviceId] == nil, records.count >= capacity {
            throw TrustedStoreError.capacityReached
        }
        records[record.deviceId] = record
    }

    public func delete(deviceId: Data) throws {
        guard isAvailable else { throw TrustedStoreError.unavailable }
        if deleteFails { throw TrustedStoreError.unavailable }
        records.removeValue(forKey: deviceId)
    }

    public func updatePermission(
        deviceId: Data,
        permission: DevicePermission
    ) throws {
        guard isAvailable else { throw TrustedStoreError.unavailable }
        guard var record = records[deviceId] else {
            throw TrustedStoreError.notFound
        }
        record.permission = permission
        records[deviceId] = record
    }
}
