import XCTest
@testable import DuetooCore

final class PairingPolicyTests: XCTestCase {
    func testWindowOpenExpireClose() {
        let policy = PairingPolicy()
        let now: UInt64 = 10_000_000_000
        XCTAssertFalse(policy.windowSnapshot(now: now).isOpen)
        policy.openWindow(now: now)
        XCTAssertTrue(policy.windowSnapshot(now: now).isOpen)
        XCTAssertEqual(policy.windowSnapshot(now: now).remainingSeconds, 120)
        let expired = now + 121_000_000_000
        XCTAssertFalse(policy.windowSnapshot(now: expired).isOpen)
    }

    func testOnePendingClaim() {
        let policy = PairingPolicy()
        let now: UInt64 = 1
        policy.openWindow(now: now)
        let keepA = NSObject()
        let keepB = NSObject()
        let a = ObjectIdentifier(keepA)
        let b = ObjectIdentifier(keepB)
        XCTAssertTrue(policy.tryClaimPending(session: a, now: now))
        XCTAssertFalse(policy.tryClaimPending(session: b, now: now))
        policy.clearPending(session: a)
        XCTAssertTrue(policy.tryClaimPending(session: b, now: now))
    }

    func testLockoutDoublesAndCaps() {
        let policy = PairingPolicy()
        let now: UInt64 = 0
        policy.recordCodeLockout(keys: ["ip"], now: now)
        XCTAssertTrue(policy.isBlocked(key: "ip", now: now + 30_000_000_000))
        XCTAssertFalse(policy.isBlocked(key: "ip", now: now + 61_000_000_000))
        policy.recordCodeLockout(keys: ["ip"], now: now + 61_000_000_000)
        // second lockout = 120s
        XCTAssertTrue(
            policy.isBlocked(key: "ip", now: now + 61_000_000_000 + 100_000_000_000)
        )
    }

    func testConnectionBudget() {
        let budget = ConnectionBudget(
            limits: PairingLimits(
                maxUnauthenticatedSockets: 2,
                maxUnauthenticatedPerAddress: 1
            )
        )
        XCTAssertTrue(budget.tryAdmit(address: "a"))
        XCTAssertFalse(budget.tryAdmit(address: "a"))
        XCTAssertTrue(budget.tryAdmit(address: "b"))
        XCTAssertFalse(budget.tryAdmit(address: "c"))
        budget.release(address: "a")
        XCTAssertTrue(budget.tryAdmit(address: "c"))
    }

    func testHasPendingClearIfMatchesAndRemainingBlock() {
        let policy = PairingPolicy()
        let now: UInt64 = 5_000_000_000
        policy.openWindow(now: now)
        let keep = NSObject()
        let token = ObjectIdentifier(keep)
        XCTAssertFalse(policy.hasPending)
        XCTAssertTrue(policy.tryClaimPending(session: token, now: now))
        XCTAssertTrue(policy.hasPending)
        policy.clearPendingIfMatches(nil)
        XCTAssertTrue(policy.hasPending)
        policy.clearPendingIfMatches(ObjectIdentifier(NSObject()))
        XCTAssertTrue(policy.hasPending)
        policy.clearPendingIfMatches(token)
        XCTAssertFalse(policy.hasPending)

        // Claim fails when window closed.
        XCTAssertFalse(policy.tryClaimPending(session: token, now: now + 200_000_000_000))

        policy.recordCodeLockout(keys: ["dev"], now: now)
        XCTAssertGreaterThan(policy.remainingBlockSeconds(key: "dev", now: now), 0)
        XCTAssertEqual(
            policy.remainingBlockSeconds(key: "dev", now: now + 999_000_000_000),
            0
        )
        // Expired lockout keeps consecutive for doubling but is not blocked.
        XCTAssertFalse(policy.isBlocked(key: "dev", now: now + 999_000_000_000))
        _ = keep
    }

    func testConnectionBudgetReleaseMultiAndNoop() {
        let budget = ConnectionBudget(
            limits: PairingLimits(
                maxUnauthenticatedSockets: 4,
                maxUnauthenticatedPerAddress: 3
            )
        )
        XCTAssertTrue(budget.tryAdmit(address: "x"))
        XCTAssertTrue(budget.tryAdmit(address: "x"))
        budget.release(address: "x") // count 2 → 1
        budget.release(address: "x") // count 1 → remove
        budget.release(address: "x") // noop
        budget.release(address: "missing") // noop
        XCTAssertTrue(budget.tryAdmit(address: "x"))
    }
}
