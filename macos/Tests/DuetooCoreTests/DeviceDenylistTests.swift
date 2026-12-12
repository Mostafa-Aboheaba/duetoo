import XCTest
@testable import DuetooCore

final class DeviceDenylistTests: XCTestCase {
    func testDenyContainsAndDistinctIds() {
        let list = DeviceDenylist()
        let a = Data(repeating: 0x11, count: 16)
        let b = Data(repeating: 0x22, count: 16)
        XCTAssertFalse(list.contains(a))
        list.deny(a)
        XCTAssertTrue(list.contains(a))
        XCTAssertFalse(list.contains(b))
        list.deny(a) // idempotent
        XCTAssertTrue(list.contains(a))
        list.deny(b)
        XCTAssertTrue(list.contains(b))
    }

    func testForgetOutcomeEquality() {
        let a = ForgetOutcome(output: .empty, deleted: true)
        let b = ForgetOutcome(output: .empty, deleted: true)
        let c = ForgetOutcome(output: .empty, deleted: false)
        XCTAssertEqual(a, b)
        XCTAssertNotEqual(a, c)
    }
}
