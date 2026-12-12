import Foundation

public struct AvcProfile: Equatable, Sendable {
    public var profile: UInt8
    public var level: UInt8

    public init(profile: UInt8, level: UInt8) {
        self.profile = profile
        self.level = level
    }
}

public struct HelloMessage: Equatable, Sendable {
    public var version: UInt16
    public var widthPx: Int
    public var heightPx: Int
    public var densityDpi: Int
    public var profiles: [AvcProfile]

    public init(
        version: UInt16,
        widthPx: Int,
        heightPx: Int,
        densityDpi: Int,
        profiles: [AvcProfile]
    ) {
        self.version = version
        self.widthPx = widthPx
        self.heightPx = heightPx
        self.densityDpi = densityDpi
        self.profiles = profiles
    }
}

public struct HelloAck: Equatable, Sendable {
    public var version: UInt16
    public var widthPx: UInt16
    public var heightPx: UInt16
    public var profile: UInt8
    public var level: UInt8
    public var fps: UInt8

    public init(
        version: UInt16,
        widthPx: UInt16,
        heightPx: UInt16,
        profile: UInt8,
        level: UInt8,
        fps: UInt8
    ) {
        self.version = version
        self.widthPx = widthPx
        self.heightPx = heightPx
        self.profile = profile
        self.level = level
        self.fps = fps
    }
}

public enum HandshakeReply: Equatable, Sendable {
    case ack(HelloAck)
    case error(code: UInt16)
}

public enum HelloDecode: Equatable {
    case needMore
    case rejected
    case ready(HelloMessage, consumed: Int)

    public var message: HelloMessage? {
        if case .ready(let message, _) = self { return message }
        return nil
    }

    public var consumed: Int {
        if case .ready(_, let consumed) = self { return consumed }
        return 0
    }
}

public enum ChosenProfile: Equatable {
    case high(level: UInt8)
    case main(level: UInt8)
    case baseline(level: UInt8)

    public var profile: UInt8 {
        switch self {
        case .high: return 100
        case .main: return 77
        case .baseline: return 66
        }
    }

    public var level: UInt8 {
        switch self {
        case .high(let level), .main(let level), .baseline(let level):
            return level
        }
    }
}

public enum Handshake {
    public static let version: UInt16 = 2
    public static let helloMagic: UInt32 = 0x48454C4F
    public static let ackMagic: UInt32 = 0x4841434B
    public static let errorMagic: UInt32 = 0x48455252
    public static let unsupportedVersion: UInt16 = 1
    /// Legacy HELLO v1 is hard-rejected (no silent downgrade).
    public static let authRequired: UInt16 = 2

    public static func encodeHello(_ hello: HelloMessage) -> Data {
        var data = Data()
        append(helloMagic, to: &data)
        append(hello.version, to: &data)
        append(UInt16(clamping: hello.widthPx), to: &data)
        append(UInt16(clamping: hello.heightPx), to: &data)
        append(UInt16(clamping: hello.densityDpi), to: &data)
        let count = UInt8(min(hello.profiles.count, 255))
        data.append(count)
        for profile in hello.profiles.prefix(Int(count)) {
            data.append(profile.profile)
            data.append(profile.level)
        }
        return data
    }

    public static func decodeHello(_ data: Data) -> HelloDecode {
        let bytes = [UInt8](data)
        guard bytes.count >= 4 else { return .needMore }
        guard readU32(bytes, 0) == helloMagic else { return .rejected }
        guard bytes.count >= 13 else { return .needMore }
        let count = Int(bytes[12])
        let total = 13 + count * 2
        guard bytes.count >= total else { return .needMore }
        var profiles: [AvcProfile] = []
        profiles.reserveCapacity(count)
        for index in 0..<count {
            let offset = 13 + index * 2
            profiles.append(AvcProfile(profile: bytes[offset], level: bytes[offset + 1]))
        }
        let hello = HelloMessage(
            version: readU16(bytes, 4),
            widthPx: Int(readU16(bytes, 6)),
            heightPx: Int(readU16(bytes, 8)),
            densityDpi: Int(readU16(bytes, 10)),
            profiles: profiles
        )
        return .ready(hello, consumed: total)
    }

    public static func choose(_ profiles: [AvcProfile]) -> ChosenProfile {
        func best(_ id: UInt8) -> UInt8? {
            profiles.filter { $0.profile == id }.map(\.level).max()
        }
        if let level = best(100) { return .high(level: level) }
        if let level = best(77) { return .main(level: level) }
        if let level = best(66) { return .baseline(level: level) }
        return .baseline(level: 31)
    }

    public static func negotiate(_ hello: HelloMessage) -> HandshakeReply {
        if hello.version == 1 {
            return .error(code: authRequired)
        }
        guard hello.version == version else {
            return .error(code: unsupportedVersion)
        }
        let plan = DisplayPlan.matching(widthPx: hello.widthPx, heightPx: hello.heightPx)
        let chosen = choose(hello.profiles)
        return .ack(HelloAck(
            version: version,
            widthPx: UInt16(plan.pixelWidth),
            heightPx: UInt16(plan.pixelHeight),
            profile: chosen.profile,
            level: chosen.level,
            fps: 60
        ))
    }

    public static func encodeReply(_ reply: HandshakeReply) -> Data {
        var data = Data()
        switch reply {
        case .ack(let ack):
            append(ackMagic, to: &data)
            append(ack.version, to: &data)
            append(ack.widthPx, to: &data)
            append(ack.heightPx, to: &data)
            data.append(ack.profile)
            data.append(ack.level)
            data.append(ack.fps)
        case .error(let code):
            append(errorMagic, to: &data)
            append(version, to: &data)
            append(code, to: &data)
        }
        return data
    }

    private static func append(_ value: UInt32, to data: inout Data) {
        var be = value.bigEndian
        data.append(Data(bytes: &be, count: 4))
    }

    private static func append(_ value: UInt16, to data: inout Data) {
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

private extension UInt16 {
    init(clamping value: Int) {
        let limited = Swift.min(Swift.max(value, 0), Int(UInt16.max))
        self = UInt16(limited)
    }
}
