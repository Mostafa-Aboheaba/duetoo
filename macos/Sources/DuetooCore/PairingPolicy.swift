import Foundation

public struct PairingWindowSnapshot: Equatable, Sendable {
    public var isOpen: Bool
    public var deadlineNanos: UInt64
    public var remainingSeconds: UInt64

    public init(isOpen: Bool, deadlineNanos: UInt64, remainingSeconds: UInt64) {
        self.isOpen = isOpen
        self.deadlineNanos = deadlineNanos
        self.remainingSeconds = remainingSeconds
    }
}

/// Owns the Mac pairing window, single pending request slot, and rate limits.
public final class PairingPolicy {
    public let limits: PairingLimits
    private var windowDeadline: UInt64?
    private var pendingSessionToken: ObjectIdentifier?
    private var lockouts: [String: LockoutState] = [:]
    private var authFailures: [String: [UInt64]] = [:]

    private struct LockoutState {
        var until: UInt64
        var consecutive: Int
    }

    public init(limits: PairingLimits = .default) {
        self.limits = limits
    }

    public func openWindow(now: UInt64) {
        windowDeadline = now &+ (limits.pairingWindowSeconds * 1_000_000_000)
    }

    public func closeWindow() {
        windowDeadline = nil
    }

    public func windowSnapshot(now: UInt64) -> PairingWindowSnapshot {
        guard let deadline = windowDeadline, now < deadline else {
            if windowDeadline != nil, let deadline = windowDeadline, now >= deadline {
                windowDeadline = nil
            }
            return PairingWindowSnapshot(
                isOpen: false,
                deadlineNanos: 0,
                remainingSeconds: 0
            )
        }
        let remainingNanos = deadline &- now
        return PairingWindowSnapshot(
            isOpen: true,
            deadlineNanos: deadline,
            remainingSeconds: remainingNanos / 1_000_000_000
        )
    }

    public var hasPending: Bool { pendingSessionToken != nil }

    public func tryClaimPending(session: ObjectIdentifier, now: UInt64) -> Bool {
        _ = windowSnapshot(now: now)
        guard windowSnapshot(now: now).isOpen else { return false }
        if let existing = pendingSessionToken, existing != session {
            return false
        }
        pendingSessionToken = session
        return true
    }

    public func clearPending(session: ObjectIdentifier) {
        if pendingSessionToken == session {
            pendingSessionToken = nil
        }
    }

    public func clearPendingIfMatches(_ session: ObjectIdentifier?) {
        if let session, pendingSessionToken == session {
            pendingSessionToken = nil
        }
    }

    public func isBlocked(key: String, now: UInt64) -> Bool {
        if let state = lockouts[key], now < state.until {
            return true
        }
        if let state = lockouts[key], now >= state.until {
            // keep consecutive count for doubling on next lockout
            _ = state
        }
        return false
    }

    public func remainingBlockSeconds(key: String, now: UInt64) -> UInt64 {
        guard let state = lockouts[key], now < state.until else { return 0 }
        return (state.until &- now) / 1_000_000_000
    }

    public func recordCodeLockout(keys: [String], now: UInt64) {
        for key in keys {
            let previous = lockouts[key]?.consecutive ?? 0
            let consecutive = previous + 1
            let seconds = min(
                limits.initialLockoutSeconds << UInt64(max(0, consecutive - 1)),
                limits.maxLockoutSeconds
            )
            lockouts[key] = LockoutState(
                until: now &+ (seconds * 1_000_000_000),
                consecutive: consecutive
            )
        }
    }

    public func recordAuthFailure(key: String, now: UInt64) {
        var stamps = (authFailures[key] ?? []).filter {
            now &- $0 < limits.failedAuthWindowSeconds * 1_000_000_000
        }
        stamps.append(now)
        authFailures[key] = stamps
        if stamps.count >= limits.failedAuthPerWindow {
            lockouts[key] = LockoutState(
                until: now &+ (limits.failedAuthBlockSeconds * 1_000_000_000),
                consecutive: lockouts[key]?.consecutive ?? 0
            )
            authFailures[key] = []
        }
    }

    public func recordSuccess(keys: [String]) {
        for key in keys {
            lockouts[key] = LockoutState(until: 0, consecutive: 0)
            authFailures[key] = []
        }
    }
}

/// Caps concurrent unauthenticated sockets.
public final class ConnectionBudget {
    public let limits: PairingLimits
    private var total = 0
    private var perAddress: [String: Int] = [:]

    public init(limits: PairingLimits = .default) {
        self.limits = limits
    }

    public func tryAdmit(address: String) -> Bool {
        let count = perAddress[address] ?? 0
        if total >= limits.maxUnauthenticatedSockets { return false }
        if count >= limits.maxUnauthenticatedPerAddress { return false }
        perAddress[address] = count + 1
        total += 1
        return true
    }

    public func release(address: String) {
        guard let count = perAddress[address], count > 0 else { return }
        if count == 1 {
            perAddress.removeValue(forKey: address)
        } else {
            perAddress[address] = count - 1
        }
        total = max(0, total - 1)
    }
}
