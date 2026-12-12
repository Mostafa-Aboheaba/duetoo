import Foundation

/// Layout + pure SecItem query builder for the trusted-devices v2 blob store.
/// Uses Security CFString raw values so DuetooCore stays free of a Security import.
public enum TrustedDevicesV2Keychain {
    public static let service = "app.duetoo.trusted-devices.v2"

    /// kSecClass
    public static let secClassKey = "class"
    /// kSecClassGenericPassword
    public static let secClassGenericPassword = "genp"
    /// kSecAttrService
    public static let secServiceKey = "svce"
    /// kSecMatchLimit
    public static let secMatchLimitKey = "matchLimit"
    /// kSecMatchLimitOne
    public static let secMatchLimitOne = "mLimitOne"
    /// kSecReturnData
    public static let secReturnDataKey = "r_Data"

    /// Strictly filtered blob query — never an unfiltered MatchLimitAll scan.
    public static func listQuery() -> [String: Any] {
        [
            secClassKey: secClassGenericPassword,
            secServiceKey: service,
            secMatchLimitKey: secMatchLimitOne,
            secReturnDataKey: true
        ]
    }
}
