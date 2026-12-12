import XCTest
@testable import DuetooCore

final class DevicePermissionTests: XCTestCase {
    func testInputGateFiltersViewOnly() {
        let event = TouchEvent(type: .down, x: 0.1, y: 0.2, pressure: 1.0)
        XCTAssertTrue(InputGate.allows(.control))
        XCTAssertFalse(InputGate.allows(.viewOnly))
        XCTAssertEqual(
            InputGate.filter([event], permission: .control),
            [event]
        )
        XCTAssertTrue(InputGate.filter([event], permission: .viewOnly).isEmpty)
    }

    func testDeviceTransportLabelsAndInference() {
        XCTAssertEqual(DeviceTransport.wifi.label, "Wi-Fi")
        XCTAssertEqual(DeviceTransport.usbCable.label, "USB cable")
        XCTAssertEqual(DeviceTransport.thisMac.label, "This Mac")

        XCTAssertEqual(DeviceTransport.infer(fromAddress: "127.0.0.1"), .usbCable)
        XCTAssertEqual(DeviceTransport.infer(fromAddress: "::1"), .usbCable)
        XCTAssertEqual(DeviceTransport.infer(fromAddress: "127.1.2.3"), .usbCable)
        XCTAssertEqual(DeviceTransport.infer(fromAddress: "192.168.1.10"), .wifi)
    }
}
