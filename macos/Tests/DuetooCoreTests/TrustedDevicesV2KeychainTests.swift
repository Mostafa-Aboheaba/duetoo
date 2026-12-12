import XCTest
@testable import DuetooCore

final class TrustedDevicesV2KeychainTests: XCTestCase {
    func test_listQueryIncludesBlobServiceFilter() {
        let query = TrustedDevicesV2Keychain.listQuery()
        XCTAssertEqual(
            query[TrustedDevicesV2Keychain.secServiceKey] as? String,
            TrustedDevicesV2Keychain.service
        )
        XCTAssertEqual(
            query[TrustedDevicesV2Keychain.secServiceKey] as? String,
            "app.duetoo.trusted-devices.v2"
        )
    }

    func test_listQueryDoesNotOmitServiceFilter() {
        let query = TrustedDevicesV2Keychain.listQuery()
        XCTAssertNotNil(
            query[TrustedDevicesV2Keychain.secServiceKey],
            "listQuery must bind kSecAttrService — never scan all generic passwords"
        )
        XCTAssertEqual(
            query[TrustedDevicesV2Keychain.secClassKey] as? String,
            TrustedDevicesV2Keychain.secClassGenericPassword
        )
        XCTAssertEqual(
            query[TrustedDevicesV2Keychain.secMatchLimitKey] as? String,
            TrustedDevicesV2Keychain.secMatchLimitOne
        )
        // Must not be an unfiltered MatchLimitAll (no service) scan.
        XCTAssertNotEqual(
            query[TrustedDevicesV2Keychain.secMatchLimitKey] as? String,
            "mLimitAll"
        )
    }
}
