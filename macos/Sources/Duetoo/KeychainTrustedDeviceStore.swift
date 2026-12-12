import Foundation
import Security
import DuetooCore

/// macOS Keychain-backed trusted device store (single v2 JSON blob).
/// Fail-closed on Keychain errors without permanently poisoning availability.
final class KeychainTrustedDeviceStore: TrustedDeviceStore {
    /// Always true unless explicitly marked unavailable (tests / permanent policy).
    private(set) var isAvailable = true
    private let capacity: Int
    /// Warm cache so list()/deviceRows avoid Keychain I/O on the hot path.
    private var cache: [TrustRecord]?

    init(capacity: Int = 32) {
        self.capacity = capacity
    }

    /// For tests: force fail-closed without implying a transient Keychain blip.
    func markUnavailable() {
        isAvailable = false
        cache = nil
    }

    static func listQuery() -> [String: Any] {
        TrustedDevicesV2Keychain.listQuery()
    }

    func list() throws -> [TrustRecord] {
        guard isAvailable else { throw TrustedStoreError.unavailable }
        if let cache {
            return cache
        }
        let records = try loadBlob()
        cache = records
        return records
    }

    func get(deviceId: Data) throws -> TrustRecord? {
        try list().first { $0.deviceId == deviceId }
    }

    func upsert(_ record: TrustRecord) throws {
        guard isAvailable else { throw TrustedStoreError.unavailable }
        var records = try list()
        if records.first(where: { $0.deviceId == record.deviceId }) == nil,
           records.count >= capacity {
            throw TrustedStoreError.capacityReached
        }
        if let idx = records.firstIndex(where: { $0.deviceId == record.deviceId }) {
            records[idx] = record
        } else {
            records.append(record)
        }
        try saveBlob(records)
        cache = records
    }

    func delete(deviceId: Data) throws {
        guard isAvailable else { throw TrustedStoreError.unavailable }
        var records = try list()
        let before = records.count
        records.removeAll { $0.deviceId == deviceId }
        if records.count == before {
            cache = records
            return
        }
        try saveBlob(records)
        cache = records
    }

    func updatePermission(deviceId: Data, permission: DevicePermission) throws {
        guard var record = try get(deviceId: deviceId) else {
            throw TrustedStoreError.notFound
        }
        record.permission = permission
        try upsert(record)
    }

    // MARK: - Blob I/O

    private func loadBlob() throws -> [TrustRecord] {
        var result: CFTypeRef?
        let status = SecItemCopyMatching(Self.listQuery() as CFDictionary, &result)
        if status == errSecItemNotFound {
            return []
        }
        guard status == errSecSuccess, let data = result as? Data else {
            // Transient / permanent Keychain error — throw, do not poison isAvailable.
            throw TrustedStoreError.unavailable
        }
        return decodeAll(data)
    }

    private func saveBlob(_ records: [TrustRecord]) throws {
        let payload = encodeAll(records)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: TrustedDevicesV2Keychain.service
        ]
        let update: [String: Any] = [
            kSecValueData as String: payload,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, update as CFDictionary)
        if updateStatus == errSecItemNotFound {
            var add = query
            add[kSecValueData as String] = payload
            add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            add[kSecAttrAccount as String] = "devices"
            let addStatus = SecItemAdd(add as CFDictionary, nil)
            if addStatus != errSecSuccess {
                throw TrustedStoreError.unavailable
            }
        } else if updateStatus != errSecSuccess {
            throw TrustedStoreError.unavailable
        }
    }

    private struct Payload: Codable {
        var name: String
        var devicePub: Data
        var permission: UInt8
        var createdAt: UInt64
        var deviceId: Data
    }

    private func encodeAll(_ records: [TrustRecord]) -> Data {
        let payloads = records.map {
            Payload(
                name: $0.name,
                devicePub: $0.devicePub,
                permission: $0.permission.rawValue,
                createdAt: $0.createdAt,
                deviceId: $0.deviceId
            )
        }
        return (try? JSONEncoder().encode(payloads)) ?? Data("[]".utf8)
    }

    private func decodeAll(_ data: Data) -> [TrustRecord] {
        guard let payloads = try? JSONDecoder().decode([Payload].self, from: data) else {
            return []
        }
        return payloads.compactMap { payload -> TrustRecord? in
            guard let permission = DevicePermission(rawValue: payload.permission) else {
                return nil
            }
            return TrustRecord(
                deviceId: payload.deviceId,
                devicePub: payload.devicePub,
                name: payload.name,
                permission: permission,
                createdAt: payload.createdAt
            )
        }
    }
}
