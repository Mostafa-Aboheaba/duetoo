import XCTest
@testable import DuetooCore

final class DeviceListPresenterTests: XCTestCase {
    func testSortsPendingConnectedTrustedThenByName() {
        let connected = [
            ConnectedDeviceSnapshot(
                deviceId: Data([2]),
                name: "Zebra",
                address: "1.1.1.1",
                transport: .wifi,
                permission: .control,
                isPending: false
            ),
            ConnectedDeviceSnapshot(
                deviceId: Data([1]),
                name: "Pending Tab",
                address: "2.2.2.2",
                transport: .usbCable,
                permission: .viewOnly,
                isPending: true
            ),
        ]
        let trusted = [
            TrustRecord(
                deviceId: Data([3]),
                devicePub: Data(repeating: 1, count: 65),
                name: "Alpha Offline",
                permission: .viewOnly,
                createdAt: 0
            ),
            TrustRecord(
                deviceId: Data([2]),
                devicePub: Data(repeating: 2, count: 65),
                name: "Zebra",
                permission: .control,
                createdAt: 0
            ),
        ]
        let rows = DeviceListPresenter.rows(connected: connected, trusted: trusted)
        XCTAssertEqual(rows.map(\.name), ["Pending Tab", "Zebra", "Alpha Offline"])
        XCTAssertEqual(rows.map(\.status.label), [
            "Pending approval",
            "Connected",
            "Trusted"
        ])
        XCTAssertEqual(rows[0].actions, [.enterCode, .reject])
        XCTAssertTrue(rows[1].actions.contains(.disconnect))
        XCTAssertTrue(rows[1].actions.contains(.forget))
        XCTAssertFalse(rows[2].actions.contains(.disconnect))

        XCTAssertEqual(rows[0].subtitle, "Pending approval…")
        XCTAssertEqual(rows[1].subtitle, "Connected · Control")
        XCTAssertEqual(rows[2].subtitle, "Trusted · Offline · View only")
    }

    func testEmptyList() {
        XCTAssertTrue(DeviceListPresenter.rows(connected: [], trusted: []).isEmpty)
    }

    func testSortsSameStatusByNameCaseInsensitive() {
        let trusted = [
            TrustRecord(
                deviceId: Data([1]),
                devicePub: Data(repeating: 1, count: 65),
                name: "beta",
                permission: .viewOnly,
                createdAt: 0
            ),
            TrustRecord(
                deviceId: Data([2]),
                devicePub: Data(repeating: 2, count: 65),
                name: "Alpha",
                permission: .control,
                createdAt: 0
            ),
        ]
        let rows = DeviceListPresenter.rows(connected: [], trusted: trusted)
        XCTAssertEqual(rows.map(\.name), ["Alpha", "beta"])
        XCTAssertEqual(rows[0].subtitle, "Trusted · Offline · Control")
        XCTAssertEqual(rows[1].subtitle, "Trusted · Offline · View only")
    }
}
