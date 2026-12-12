import XCTest
@testable import DuetooCore

final class TrustedDeviceStoreTests: XCTestCase {
    func testUnavailablePaths() throws {
        let store = InMemoryTrustedDeviceStore()
        store.markUnavailable()
        XCTAssertFalse(store.isAvailable)
        XCTAssertThrowsError(try store.list()) { error in
            XCTAssertEqual(error as? TrustedStoreError, .unavailable)
        }
        XCTAssertThrowsError(try store.get(deviceId: Data(repeating: 1, count: 16)))
        XCTAssertThrowsError(try store.upsert(sampleRecord()))
        XCTAssertThrowsError(try store.delete(deviceId: Data(repeating: 1, count: 16)))
        XCTAssertThrowsError(
            try store.updatePermission(
                deviceId: Data(repeating: 1, count: 16),
                permission: .control
            )
        )
    }

    func testCapacityAndPermissionUpdate() throws {
        let store = InMemoryTrustedDeviceStore(capacity: 1)
        let a = sampleRecord(idByte: 0x11)
        let b = sampleRecord(idByte: 0x22)
        try store.upsert(a)
        XCTAssertThrowsError(try store.upsert(b)) { error in
            XCTAssertEqual(error as? TrustedStoreError, .capacityReached)
        }
        // Updating existing does not hit capacity.
        var updated = a
        updated.permission = .control
        try store.upsert(updated)
        XCTAssertEqual(try store.get(deviceId: a.deviceId)?.permission, .control)

        try store.updatePermission(deviceId: a.deviceId, permission: .viewOnly)
        XCTAssertEqual(try store.get(deviceId: a.deviceId)?.permission, .viewOnly)

        XCTAssertThrowsError(
            try store.updatePermission(
                deviceId: b.deviceId,
                permission: .control
            )
        ) { error in
            XCTAssertEqual(error as? TrustedStoreError, .notFound)
        }

        let listed = try store.list()
        XCTAssertEqual(listed.count, 1)
        try store.delete(deviceId: a.deviceId)
        XCTAssertNil(try store.get(deviceId: a.deviceId))
    }

    private func sampleRecord(idByte: UInt8 = 0x11) -> TrustRecord {
        TrustRecord(
            deviceId: Data(repeating: idByte, count: 16),
            devicePub: Data(repeating: idByte &+ 1, count: 65),
            name: "Pad",
            permission: .viewOnly,
            createdAt: 1
        )
    }
}
