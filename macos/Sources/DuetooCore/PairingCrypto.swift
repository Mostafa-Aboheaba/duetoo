import Foundation

/// Platform crypto primitives injected into pure pairing derivations.
public protocol PairingCryptoProvider: AnyObject {
    func sha256(_ data: Data) -> Data
    func hmacSHA256(key: Data, message: Data) -> Data
    func hkdfSHA256(ikm: Data, salt: Data, info: Data, byteCount: Int) -> Data
    func randomBytes(_ count: Int) -> Data
    func generatePrivateKey() -> Data
    func publicKey(privateKey: Data) throws -> Data
    func sharedSecret(privateKey: Data, peerPublicKey: Data) throws -> Data
    func sign(privateKey: Data, message: Data) throws -> Data
    func verify(publicKey: Data, message: Data, signature: Data) -> Bool
}

public enum PairingCryptoError: Error, Equatable {
    case invalidKey
    case invalidPoint
    case signFailed
}

/// Domain-separated labels and pure KAT derivations for pairing v2.
public enum PairingCrypto {
    public static let commitLabel = Data("DUETOO-v2/commit".utf8)
    public static let transcriptLabel = Data("DUETOO-v2/transcript".utf8)
    public static let sasLabel = Data("DUETOO-v2/sas".utf8)
    public static let sessionInfo = Data("DUETOO-v2/session".utf8)
    public static let deviceSigLabel = Data("DUETOO-v2/device-sig".utf8)
    public static let hostSigLabel = Data("DUETOO-v2/host-sig".utf8)
    public static let acceptLabel = Data("DUETOO-v2/accept".utf8)
    public static let hostReauthLabel = Data("DUETOO-v2/host-reauth".utf8)
    public static let deviceReauthLabel = Data("DUETOO-v2/device-reauth".utf8)

    // swiftlint:disable:next function_parameter_count
    public static func commitment(
        crypto: PairingCryptoProvider,
        deviceId: Data,
        devicePub: Data,
        nonceC: Data,
        name: String,
        ephC: Data
    ) -> Data {
        let nameData = Data(name.utf8)
        var material = commitLabel
        material.append(deviceId)
        material.append(devicePub)
        material.append(nonceC)
        material.append(UInt8(nameData.count))
        material.append(nameData)
        material.append(ephC)
        return crypto.sha256(material)
    }

    public static func transcript(
        crypto: PairingCryptoProvider,
        identPayload: Data,
        offerPayload: Data,
        ephC: Data
    ) -> Data {
        var material = transcriptLabel
        material.append(identPayload)
        material.append(offerPayload)
        material.append(ephC)
        return crypto.sha256(material)
    }

    public static func sessionKey(
        crypto: PairingCryptoProvider,
        sharedZ: Data,
        nonceC: Data,
        nonceH: Data
    ) -> Data {
        crypto.hkdfSHA256(
            ikm: sharedZ,
            salt: nonceC + nonceH,
            info: sessionInfo,
            byteCount: 32
        )
    }

    public static func sasDigits(
        crypto: PairingCryptoProvider,
        transcript: Data
    ) -> UInt32 {
        let digest = crypto.sha256(sasLabel + transcript)
        let bytes = [UInt8](digest)
        let u32 = (UInt32(bytes[0]) << 24)
            | (UInt32(bytes[1]) << 16)
            | (UInt32(bytes[2]) << 8)
            | UInt32(bytes[3])
        return u32 % 1_000_000
    }

    public static func formatSAS(_ digits: UInt32) -> String {
        let padded = String(format: "%06u", digits)
        let mid = padded.index(padded.startIndex, offsetBy: 3)
        return "\(padded[..<mid]) \(padded[mid...])"
    }

    public static func normalizeSASInput(_ typed: String) -> String {
        normalizeSasDigits(typed) ?? ""
    }

    /// Map Arabic-Indic / Extended Arabic-Indic digits to ASCII 0–9; strip spaces.
    /// Returns `nil` when any non-digit remains (clean reject — do not burn attempts).
    public static func normalizeSasDigits(_ raw: String) -> String? {
        var out = String()
        out.reserveCapacity(6)
        for ch in raw {
            if ch == " " || ch == "\u{00A0}" || ch == "\u{2007}" || ch == "\u{202F}" {
                continue
            }
            if let ascii = asciiDigit(from: ch) {
                out.append(ascii)
            } else {
                return nil
            }
        }
        return out
    }

    public static func sasMatches(typed: String, expected: UInt32) -> Bool {
        guard let normalized = normalizeSasDigits(typed),
              normalized.count == 6,
              let value = UInt32(normalized) else {
            return false
        }
        return value == expected
    }

    private static func asciiDigit(from ch: Character) -> Character? {
        guard let scalar = ch.unicodeScalars.first, ch.unicodeScalars.count == 1 else {
            return nil
        }
        let codePoint = scalar.value
        switch codePoint {
        case 0x30...0x39: // ASCII 0-9
            return ch
        case 0x0660...0x0669: // Arabic-Indic
            return Character(UnicodeScalar(0x30 + (codePoint - 0x0660))!)
        case 0x06F0...0x06F9: // Extended Arabic-Indic
            return Character(UnicodeScalar(0x30 + (codePoint - 0x06F0))!)
        default:
            return nil
        }
    }

    public static func acceptMAC(
        crypto: PairingCryptoProvider,
        sessionKey: Data,
        transcript: Data,
        permission: DevicePermission,
        trusted: Bool
    ) -> Data {
        var message = acceptLabel
        message.append(transcript)
        message.append(permission.rawValue)
        message.append(trusted ? 1 : 0)
        return crypto.hmacSHA256(key: sessionKey, message: message)
    }

    public static func deviceSigMessage(transcript: Data) -> Data {
        deviceSigLabel + transcript
    }

    public static func hostSigMessage(
        transcript: Data,
        permission: DevicePermission,
        trusted: Bool
    ) -> Data {
        var message = hostSigLabel
        message.append(transcript)
        message.append(permission.rawValue)
        message.append(trusted ? 1 : 0)
        return message
    }

    public static func hostReauthMessage(
        nonceC: Data,
        nonceH: Data,
        deviceId: Data,
        hostId: Data
    ) -> Data {
        hostReauthLabel + nonceC + nonceH + deviceId + hostId
    }

    public static func deviceReauthMessage(
        nonceC: Data,
        nonceH: Data,
        deviceId: Data,
        hostId: Data
    ) -> Data {
        deviceReauthLabel + nonceC + nonceH + deviceId + hostId
    }
}
