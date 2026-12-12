import XCTest
@testable import DuetooCore

final class HostIdentityBootstrapTests: XCTestCase {
    func test_notFoundGeneratesAndPersists() {
        XCTAssertEqual(
            HostIdentityBootstrap.action(status: .notFound),
            .generateAndPersist
        )
    }

    func test_foundUsesStored() {
        XCTAssertEqual(
            HostIdentityBootstrap.action(status: .found, decodedOK: true),
            .useStored
        )
    }

    func test_errorIsEphemeralNoPersist() {
        XCTAssertEqual(
            HostIdentityBootstrap.action(status: .error),
            .ephemeralNoPersist
        )
    }

    func test_foundButUndecodableIsEphemeralNoPersist() {
        XCTAssertEqual(
            HostIdentityBootstrap.action(status: .found, decodedOK: false),
            .ephemeralNoPersist
        )
    }
}
