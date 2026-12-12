import Foundation

/// Structured outcome of typing a pairing code (UI keeps panel open on wrong).
public enum PairingCodeResult: Equatable, Sendable {
    case accepted
    case wrongCode(remaining: Int)
    /// Input could not be interpreted as 6 digits (e.g. letters); attempts unchanged.
    case invalidInput
    case lockedOut
    case expired
    case notPending
}

public struct PairingSubmitOutcome: Equatable {
    public var output: HostSessionOutput
    public var result: PairingCodeResult

    public init(output: HostSessionOutput, result: PairingCodeResult) {
        self.output = output
        self.result = result
    }
}

/// Pure helper for Mac pairing-panel close / wrong-code UX.
public enum PairingPanelDecision: Equatable, Sendable {
    case keepOpenShowWrongCode(triesLeft: Int)
    case keepOpenInvalidInput
    case close
}

public func pairingPanelDecision(
    for result: PairingCodeResult
) -> PairingPanelDecision {
    switch result {
    case .wrongCode(let remaining):
        return .keepOpenShowWrongCode(triesLeft: remaining)
    case .invalidInput:
        return .keepOpenInvalidInput
    case .accepted, .lockedOut, .expired, .notPending:
        return .close
    }
}
