// swiftlint:disable type_body_length
// Spec 012 DAUT codecs — payload structs keep one wire-facing type.
import Foundation

/// Wire protocol v2 DAUT control frames and HERR auth codes.
public enum AuthFrames {
    public static let magic: UInt32 = 0x4441_5554 // "DAUT"
    public static let maxPayload = 512

    public enum FrameType: UInt8, Equatable, Sendable {
        case ident = 0x01
        case reveal = 0x02
        case proof = 0x03
        case abort = 0x0F
        case offer = 0x11
        case accept = 0x12
        case challenge = 0x13
        case authOk = 0x14
        case permissionUpdate = 0x15
        case sessionEnd = 0x16
    }

    public enum HerrCode: UInt16, Equatable, Sendable {
        case unsupportedVersion = 0x0001
        case authRequired = 0x0002
        case pairingClosed = 0x0003
        case pairingDenied = 0x0004
        case pairingExpired = 0x0005
        case tooManyAttempts = 0x0006
        case authFailed = 0x0007
        case busy = 0x0008
        case rateLimited = 0x0009
    }

    public enum SessionEndReason: UInt8, Equatable, Sendable {
        case disconnectedByMac = 1
        case trustRevoked = 2
        case macQuitting = 3
    }

    public enum AbortReason: UInt8, Equatable, Sendable {
        case userCancelled = 1
    }

    public struct Frame: Equatable, Sendable {
        public var type: FrameType
        public var payload: Data

        public init(type: FrameType, payload: Data) {
            self.type = type
            self.payload = payload
        }
    }

    public enum Decode: Equatable, Sendable {
        case needMore
        case frame(Frame, consumed: Int)
        case reject
    }

    public static func encode(_ frame: Frame) -> Data {
        precondition(frame.payload.count <= maxPayload)
        var data = Data()
        appendU32(magic, to: &data)
        data.append(frame.type.rawValue)
        appendU16(UInt16(frame.payload.count), to: &data)
        data.append(frame.payload)
        return data
    }

    public static func decode(_ data: Data) -> Decode {
        let bytes = [UInt8](data)
        guard bytes.count >= 4 else { return .needMore }
        guard readU32(bytes, 0) == magic else { return .reject }
        guard bytes.count >= 7 else { return .needMore }
        let typeRaw = bytes[4]
        let length = Int(readU16(bytes, 5))
        if length > maxPayload { return .reject }
        guard bytes.count >= 7 + length else { return .needMore }
        guard let type = FrameType(rawValue: typeRaw) else { return .reject }
        let payload = Data(bytes[7..<(7 + length)])
        return .frame(Frame(type: type, payload: payload), consumed: 7 + length)
    }

    // MARK: - Payload codecs

    public struct Ident: Equatable, Sendable {
        public var deviceId: Data // 16
        public var devicePub: Data // 65
        public var nonceC: Data // 32
        public var commit: Data // 32
        public var name: String

        public init(
            deviceId: Data,
            devicePub: Data,
            nonceC: Data,
            commit: Data,
            name: String
        ) {
            self.deviceId = deviceId
            self.devicePub = devicePub
            self.nonceC = nonceC
            self.commit = commit
            self.name = name
        }

        public func encode() -> Data? {
            let nameData = Data(name.utf8)
            guard deviceId.count == 16,
                  devicePub.count == 65,
                  nonceC.count == 32,
                  commit.count == 32,
                  nameData.count <= 32 else { return nil }
            var data = Data()
            data.append(deviceId)
            data.append(devicePub)
            data.append(nonceC)
            data.append(commit)
            data.append(UInt8(nameData.count))
            data.append(nameData)
            return data
        }

        public static func decode(_ payload: Data) -> Ident? {
            let bytes = [UInt8](payload)
            guard bytes.count >= 16 + 65 + 32 + 32 + 1 else { return nil }
            var offset = 0
            let deviceId = Data(bytes[offset..<(offset + 16)]); offset += 16
            let devicePub = Data(bytes[offset..<(offset + 65)]); offset += 65
            let nonceC = Data(bytes[offset..<(offset + 32)]); offset += 32
            let commit = Data(bytes[offset..<(offset + 32)]); offset += 32
            let nameLen = Int(bytes[offset]); offset += 1
            guard nameLen <= 32, bytes.count == offset + nameLen else { return nil }
            let nameData = Data(bytes[offset..<(offset + nameLen)])
            guard let name = String(data: nameData, encoding: .utf8) else { return nil }
            return Ident(
                deviceId: deviceId,
                devicePub: devicePub,
                nonceC: nonceC,
                commit: commit,
                name: name
            )
        }
    }

    public struct Offer: Equatable, Sendable {
        public var hostId: Data
        public var hostPub: Data
        public var nonceH: Data
        public var ephH: Data
        public var ttlSec: UInt8
        public var hostName: String

        public init(
            hostId: Data,
            hostPub: Data,
            nonceH: Data,
            ephH: Data,
            ttlSec: UInt8,
            hostName: String
        ) {
            self.hostId = hostId
            self.hostPub = hostPub
            self.nonceH = nonceH
            self.ephH = ephH
            self.ttlSec = ttlSec
            self.hostName = hostName
        }

        public func encode() -> Data? {
            let nameData = Data(hostName.utf8)
            guard hostId.count == 16,
                  hostPub.count == 65,
                  nonceH.count == 32,
                  ephH.count == 65,
                  nameData.count <= 32 else { return nil }
            var data = Data()
            data.append(hostId)
            data.append(hostPub)
            data.append(nonceH)
            data.append(ephH)
            data.append(ttlSec)
            data.append(UInt8(nameData.count))
            data.append(nameData)
            return data
        }

        public static func decode(_ payload: Data) -> Offer? {
            let bytes = [UInt8](payload)
            guard bytes.count >= 16 + 65 + 32 + 65 + 1 + 1 else { return nil }
            var offset = 0
            let hostId = Data(bytes[offset..<(offset + 16)]); offset += 16
            let hostPub = Data(bytes[offset..<(offset + 65)]); offset += 65
            let nonceH = Data(bytes[offset..<(offset + 32)]); offset += 32
            let ephH = Data(bytes[offset..<(offset + 65)]); offset += 65
            let ttlSec = bytes[offset]; offset += 1
            let nameLen = Int(bytes[offset]); offset += 1
            guard nameLen <= 32, bytes.count == offset + nameLen else { return nil }
            let nameData = Data(bytes[offset..<(offset + nameLen)])
            guard let hostName = String(data: nameData, encoding: .utf8) else {
                return nil
            }
            return Offer(
                hostId: hostId,
                hostPub: hostPub,
                nonceH: nonceH,
                ephH: ephH,
                ttlSec: ttlSec,
                hostName: hostName
            )
        }
    }

    public struct Reveal: Equatable, Sendable {
        public var ephC: Data
        public var sigC: Data

        public init(ephC: Data, sigC: Data) {
            self.ephC = ephC
            self.sigC = sigC
        }

        public func encode() -> Data? {
            guard ephC.count == 65, sigC.count == 64 else { return nil }
            return ephC + sigC
        }

        public static func decode(_ payload: Data) -> Reveal? {
            guard payload.count == 129 else { return nil }
            return Reveal(
                ephC: payload.prefix(65),
                sigC: payload.suffix(64)
            )
        }
    }

    public struct Accept: Equatable, Sendable {
        public var mac: Data
        public var hostSig: Data
        public var permission: DevicePermission
        public var trusted: Bool

        public init(
            mac: Data,
            hostSig: Data,
            permission: DevicePermission,
            trusted: Bool
        ) {
            self.mac = mac
            self.hostSig = hostSig
            self.permission = permission
            self.trusted = trusted
        }

        public func encode() -> Data? {
            guard mac.count == 32, hostSig.count == 64 else { return nil }
            var data = mac + hostSig
            data.append(permission.rawValue)
            data.append(trusted ? 1 : 0)
            return data
        }

        public static func decode(_ payload: Data) -> Accept? {
            guard payload.count == 98 else { return nil }
            let bytes = [UInt8](payload)
            guard let permission = DevicePermission(rawValue: bytes[96]) else {
                return nil
            }
            return Accept(
                mac: Data(bytes[0..<32]),
                hostSig: Data(bytes[32..<96]),
                permission: permission,
                trusted: bytes[97] == 1
            )
        }
    }

    public struct Challenge: Equatable, Sendable {
        public var hostId: Data
        public var nonceH: Data
        public var hostSig: Data

        public init(hostId: Data, nonceH: Data, hostSig: Data) {
            self.hostId = hostId
            self.nonceH = nonceH
            self.hostSig = hostSig
        }

        public func encode() -> Data? {
            guard hostId.count == 16, nonceH.count == 32, hostSig.count == 64 else {
                return nil
            }
            return hostId + nonceH + hostSig
        }

        public static func decode(_ payload: Data) -> Challenge? {
            guard payload.count == 112 else { return nil }
            return Challenge(
                hostId: payload.prefix(16),
                nonceH: payload.dropFirst(16).prefix(32),
                hostSig: payload.suffix(64)
            )
        }
    }

    public struct Proof: Equatable, Sendable {
        public var sig: Data

        public init(sig: Data) { self.sig = sig }

        public func encode() -> Data? {
            guard sig.count == 64 else { return nil }
            return sig
        }

        public static func decode(_ payload: Data) -> Proof? {
            guard payload.count == 64 else { return nil }
            return Proof(sig: payload)
        }
    }

    public struct AuthOk: Equatable, Sendable {
        public var permission: DevicePermission
        public var trusted: Bool

        public init(permission: DevicePermission, trusted: Bool) {
            self.permission = permission
            self.trusted = trusted
        }

        public func encode() -> Data {
            Data([permission.rawValue, trusted ? 1 : 0])
        }

        public static func decode(_ payload: Data) -> AuthOk? {
            guard payload.count == 2,
                  let permission = DevicePermission(rawValue: payload[0]) else {
                return nil
            }
            return AuthOk(permission: permission, trusted: payload[1] == 1)
        }
    }

    public static func encodePermissionUpdate(_ permission: DevicePermission) -> Data {
        encode(Frame(type: .permissionUpdate, payload: Data([permission.rawValue])))
    }

    public static func encodeSessionEnd(_ reason: SessionEndReason) -> Data {
        encode(Frame(type: .sessionEnd, payload: Data([reason.rawValue])))
    }

    public static func encodeAbort(_ reason: AbortReason) -> Data {
        encode(Frame(type: .abort, payload: Data([reason.rawValue])))
    }

    public static func encodeHerr(version: UInt16, code: HerrCode) -> Data {
        Handshake.encodeReply(.error(code: code.rawValue))
    }

    // MARK: - Helpers

    private static func appendU32(_ value: UInt32, to data: inout Data) {
        var be = value.bigEndian
        data.append(Data(bytes: &be, count: 4))
    }

    private static func appendU16(_ value: UInt16, to data: inout Data) {
        var be = value.bigEndian
        data.append(Data(bytes: &be, count: 2))
    }

    private static func readU16(_ bytes: [UInt8], _ offset: Int) -> UInt16 {
        (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
    }

    private static func readU32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
        (UInt32(bytes[offset]) << 24)
            | (UInt32(bytes[offset + 1]) << 16)
            | (UInt32(bytes[offset + 2]) << 8)
            | UInt32(bytes[offset + 3])
    }
}

/// Sanitize attacker-controlled device names (≤ 32 UTF-8 bytes, no controls/bidi).
public enum DeviceNameSanitizer {
    public static func sanitize(_ raw: String, maxBytes: Int = 32) -> String {
        var result = ""
        var byteCount = 0
        for scalar in raw.unicodeScalars {
            if scalar.value < 0x20
                || scalar.value == 0x7F
                || (scalar.value >= 0x202A && scalar.value <= 0x202E)
                || (scalar.value >= 0x2066 && scalar.value <= 0x2069) {
                continue
            }
            let piece = String(scalar)
            let pieceBytes = piece.utf8.count
            if byteCount + pieceBytes > maxBytes { break }
            result += piece
            byteCount += pieceBytes
        }
        return result
    }
}
// swiftlint:enable type_body_length
