import Foundation

/// In-memory deny set so forgotten devices cannot reconnect as trusted
/// even if Keychain delete fails (fail-closed forget).
public final class DeviceDenylist: @unchecked Sendable {
    private var ids = Set<Data>()

    public init() {}

    public func deny(_ id: Data) {
        ids.insert(id)
    }

    public func contains(_ id: Data) -> Bool {
        ids.contains(id)
    }
}

public struct ForgetOutcome: Equatable {
    public var output: HostSessionOutput
    /// True only when trust record was confirmed gone.
    public var deleted: Bool

    public init(output: HostSessionOutput, deleted: Bool) {
        self.output = output
        self.deleted = deleted
    }
}
