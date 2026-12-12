import Foundation

/// All pairing / pre-auth budgets in one value (FR-050).
public struct PairingLimits: Equatable, Sendable {
    public var pairingWindowSeconds: UInt64
    public var pendingRequestSeconds: UInt64
    public var maxCodeAttempts: Int
    public var initialLockoutSeconds: UInt64
    public var maxLockoutSeconds: UInt64
    public var failedAuthPerWindow: Int
    public var failedAuthWindowSeconds: UInt64
    public var failedAuthBlockSeconds: UInt64
    public var preAuthTimeoutSeconds: UInt64
    public var maxUnauthenticatedSockets: Int
    public var maxUnauthenticatedPerAddress: Int
    public var preAuthByteBudget: Int
    public var maxPendingPairingRequests: Int
    public var maxTrustedDevices: Int
    public var maxDeviceNameBytes: Int
    public var maxDautPayload: Int

    public init(
        pairingWindowSeconds: UInt64 = 120,
        pendingRequestSeconds: UInt64 = 60,
        maxCodeAttempts: Int = 3,
        initialLockoutSeconds: UInt64 = 60,
        maxLockoutSeconds: UInt64 = 15 * 60,
        failedAuthPerWindow: Int = 5,
        failedAuthWindowSeconds: UInt64 = 60,
        failedAuthBlockSeconds: UInt64 = 5 * 60,
        preAuthTimeoutSeconds: UInt64 = 10,
        maxUnauthenticatedSockets: Int = 4,
        maxUnauthenticatedPerAddress: Int = 2,
        preAuthByteBudget: Int = 2048,
        maxPendingPairingRequests: Int = 1,
        maxTrustedDevices: Int = 32,
        maxDeviceNameBytes: Int = 32,
        maxDautPayload: Int = 512
    ) {
        self.pairingWindowSeconds = pairingWindowSeconds
        self.pendingRequestSeconds = pendingRequestSeconds
        self.maxCodeAttempts = maxCodeAttempts
        self.initialLockoutSeconds = initialLockoutSeconds
        self.maxLockoutSeconds = maxLockoutSeconds
        self.failedAuthPerWindow = failedAuthPerWindow
        self.failedAuthWindowSeconds = failedAuthWindowSeconds
        self.failedAuthBlockSeconds = failedAuthBlockSeconds
        self.preAuthTimeoutSeconds = preAuthTimeoutSeconds
        self.maxUnauthenticatedSockets = maxUnauthenticatedSockets
        self.maxUnauthenticatedPerAddress = maxUnauthenticatedPerAddress
        self.preAuthByteBudget = preAuthByteBudget
        self.maxPendingPairingRequests = maxPendingPairingRequests
        self.maxTrustedDevices = maxTrustedDevices
        self.maxDeviceNameBytes = maxDeviceNameBytes
        self.maxDautPayload = maxDautPayload
    }

    public static let `default` = PairingLimits()
}
