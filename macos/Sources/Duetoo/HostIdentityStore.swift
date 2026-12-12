import Foundation
import Security
import DuetooCore
import DuetooCrypto

/// Loads or creates the Mac host identity key in Keychain.
/// Fail-closed: transient Keychain errors yield an ephemeral identity and never overwrite pins.
enum HostIdentityStore {
    private static let service = "app.duetoo.host-identity"

    struct Stored: Codable {
        var hostId: Data
        var privateKey: Data
        var publicKey: Data
        var hostName: String
    }

    private enum LoadResult {
        case found(Stored)
        case notFound
        case error
    }

    static func loadOrCreate(
        crypto: PairingCryptoProvider,
        hostName: String
    ) -> (HostIdentity, keychainAvailable: Bool) {
        let loaded = loadStatus()
        let status: HostIdentityLoadStatus
        switch loaded {
        case .found: status = .found
        case .notFound: status = .notFound
        case .error: status = .error
        }
        switch HostIdentityBootstrap.action(status: status) {
        case .useStored:
            guard case .found(let existing) = loaded else {
                return createNew(crypto: crypto, hostName: hostName, persist: false)
            }
            return (
                HostIdentity(
                    hostId: existing.hostId,
                    privateKey: existing.privateKey,
                    publicKey: existing.publicKey,
                    hostName: existing.hostName.isEmpty ? hostName : existing.hostName
                ),
                true
            )
        case .generateAndPersist:
            return createNew(crypto: crypto, hostName: hostName, persist: true)
        case .ephemeralNoPersist:
            return createNew(crypto: crypto, hostName: hostName, persist: false)
        }
    }

    private static func createNew(
        crypto: PairingCryptoProvider,
        hostName: String,
        persist: Bool
    ) -> (HostIdentity, keychainAvailable: Bool) {
        let privateKey = crypto.generatePrivateKey()
        let publicKey = (try? crypto.publicKey(privateKey: privateKey))
            ?? Data(repeating: 0, count: 65)
        let identity = HostIdentity(
            hostId: crypto.randomBytes(16),
            privateKey: privateKey,
            publicKey: publicKey,
            hostName: hostName
        )
        guard persist else {
            return (identity, false)
        }
        let ok = save(Stored(
            hostId: identity.hostId,
            privateKey: identity.privateKey,
            publicKey: identity.publicKey,
            hostName: identity.hostName
        ))
        return (identity, ok)
    }

    private static func loadStatus() -> LoadResult {
        var result: CFTypeRef?
        let status = SecItemCopyMatching(
            [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecMatchLimit as String: kSecMatchLimitOne,
                kSecReturnData as String: true
            ] as CFDictionary,
            &result
        )
        if status == errSecItemNotFound {
            return .notFound
        }
        guard status == errSecSuccess, let data = result as? Data else {
            return .error
        }
        guard let stored = try? JSONDecoder().decode(Stored.self, from: data) else {
            // Corrupt payload: treat as error so we do not delete/overwrite.
            return .error
        }
        return .found(stored)
    }

    private static func save(_ stored: Stored) -> Bool {
        guard let data = try? JSONEncoder().encode(stored) else { return false }
        // Only called on .notFound path — delete is a no-op when absent.
        SecItemDelete([
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service
        ] as CFDictionary)
        let status = SecItemAdd(
            [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: "host",
                kSecValueData as String: data,
                kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            ] as CFDictionary,
            nil
        )
        return status == errSecSuccess
    }
}
