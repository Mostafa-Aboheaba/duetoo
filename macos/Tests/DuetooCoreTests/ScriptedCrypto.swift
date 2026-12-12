import Foundation
import DuetooCore
import DuetooCrypto

/// Wraps CryptoKit with scripted `randomBytes` / `generatePrivateKey` for tests.
final class ScriptedCrypto: PairingCryptoProvider {
    private let inner = CryptoKitPairingProvider()
    private var randomQueue: [Data] = []
    private var privateKeyQueue: [Data] = []
    var publicKeyFails = false
    var signFails = false
    var sharedSecretFails = false
    var verifyAlwaysFalse = false

    func enqueueRandom(_ data: Data) { randomQueue.append(data) }
    func enqueuePrivateKey(_ data: Data) { privateKeyQueue.append(data) }

    func sha256(_ data: Data) -> Data { inner.sha256(data) }

    func hmacSHA256(key: Data, message: Data) -> Data {
        inner.hmacSHA256(key: key, message: message)
    }

    func hkdfSHA256(
        ikm: Data,
        salt: Data,
        info: Data,
        byteCount: Int
    ) -> Data {
        inner.hkdfSHA256(ikm: ikm, salt: salt, info: info, byteCount: byteCount)
    }

    func randomBytes(_ count: Int) -> Data {
        if !randomQueue.isEmpty {
            let next = randomQueue.removeFirst()
            precondition(next.count == count)
            return next
        }
        return inner.randomBytes(count)
    }

    func generatePrivateKey() -> Data {
        if !privateKeyQueue.isEmpty {
            return privateKeyQueue.removeFirst()
        }
        return inner.generatePrivateKey()
    }

    func publicKey(privateKey: Data) throws -> Data {
        if publicKeyFails { throw PairingCryptoError.invalidKey }
        return try inner.publicKey(privateKey: privateKey)
    }

    func sharedSecret(privateKey: Data, peerPublicKey: Data) throws -> Data {
        if sharedSecretFails { throw PairingCryptoError.invalidPoint }
        return try inner.sharedSecret(privateKey: privateKey, peerPublicKey: peerPublicKey)
    }

    func sign(privateKey: Data, message: Data) throws -> Data {
        if signFails { throw PairingCryptoError.signFailed }
        return try inner.sign(privateKey: privateKey, message: message)
    }

    func verify(publicKey: Data, message: Data, signature: Data) -> Bool {
        if verifyAlwaysFalse { return false }
        return inner.verify(publicKey: publicKey, message: message, signature: signature)
    }
}
