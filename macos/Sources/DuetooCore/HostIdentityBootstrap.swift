import Foundation

/// Pure decision for host-identity Keychain load (fail-closed on transient errors).
public enum HostIdentityLoadStatus: Equatable, Sendable {
    case found
    case notFound
    case error
}

public enum HostIdentityBootstrapAction: Equatable, Sendable {
    /// Use the decoded Keychain payload.
    case useStored
    /// Generate a new identity and attempt to persist it.
    case generateAndPersist
    /// Ephemeral in-memory only — do not SecItemDelete / SecItemAdd.
    case ephemeralNoPersist
}

public enum HostIdentityBootstrap {
    /// Maps Keychain load outcome (+ optional decode failure) to a bootstrap action.
    public static func action(
        status: HostIdentityLoadStatus,
        decodedOK: Bool = true
    ) -> HostIdentityBootstrapAction {
        switch status {
        case .found:
            return decodedOK ? .useStored : .ephemeralNoPersist
        case .notFound:
            return .generateAndPersist
        case .error:
            return .ephemeralNoPersist
        }
    }
}
