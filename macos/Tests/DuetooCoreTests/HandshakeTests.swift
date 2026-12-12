import XCTest
@testable import DuetooCore

final class HandshakeTests: XCTestCase {
    func testHelloRoundTripsBigEndian() throws {
        let hello = HelloMessage(
            version: 2,
            widthPx: 2560,
            heightPx: 1600,
            densityDpi: 280,
            profiles: [
                AvcProfile(profile: 100, level: 40),
                AvcProfile(profile: 77, level: 31)
            ]
        )
        let data = Handshake.encodeHello(hello)
        XCTAssertEqual(
            [UInt8](data),
            [
                0x48, 0x45, 0x4C, 0x4F,
                0x00, 0x02,
                0x0A, 0x00,
                0x06, 0x40,
                0x01, 0x18,
                0x02,
                0x64, 0x28,
                0x4D, 0x1F
            ]
        )
        let decoded = try XCTUnwrap(Handshake.decodeHello(data).message)
        XCTAssertEqual(decoded, hello)
        XCTAssertEqual(Handshake.decodeHello(data).consumed, data.count)
    }

    func testShortHelloAsksForMoreBytes() {
        let partial = Data([0x48, 0x45, 0x4C, 0x4F, 0x00])
        XCTAssertEqual(Handshake.decodeHello(partial), .needMore)
    }

    func testUnsupportedVersionBecomesAnErrorAck() {
        let hello = HelloMessage(
            version: 99,
            widthPx: 1920,
            heightPx: 1080,
            densityDpi: 160,
            profiles: [AvcProfile(profile: 100, level: 40)]
        )
        let reply = Handshake.negotiate(hello)
        XCTAssertEqual(reply, .error(code: 1))
        let bytes = Handshake.encodeReply(reply)
        XCTAssertEqual(
            [UInt8](bytes.prefix(4)),
            [0x48, 0x45, 0x52, 0x52]
        )
    }

    func testLegacyV1HelloGetsAuthRequired() {
        let hello = HelloMessage(
            version: 1,
            widthPx: 1920,
            heightPx: 1080,
            densityDpi: 160,
            profiles: [AvcProfile(profile: 100, level: 40)]
        )
        XCTAssertEqual(Handshake.negotiate(hello), .error(code: 2))
    }

    func testNegotiatePrefersHighProfileAndPixelSize() {
        let hello = HelloMessage(
            version: 2,
            widthPx: 2560,
            heightPx: 1600,
            densityDpi: 280,
            profiles: [
                AvcProfile(profile: 66, level: 31),
                AvcProfile(profile: 77, level: 40),
                AvcProfile(profile: 100, level: 31),
                AvcProfile(profile: 100, level: 42)
            ]
        )
        let reply = Handshake.negotiate(hello)
        XCTAssertEqual(
            reply,
            .ack(HelloAck(
                version: 2,
                widthPx: 2560,
                heightPx: 1600,
                profile: 100,
                level: 42,
                fps: 60
            ))
        )
    }

    func testEmptyProfileListFallsBackToBaseline() {
        let hello = HelloMessage(
            version: 2,
            widthPx: 1280,
            heightPx: 800,
            densityDpi: 160,
            profiles: []
        )
        XCTAssertEqual(
            Handshake.negotiate(hello),
            .ack(HelloAck(
                version: 2,
                widthPx: 1280,
                heightPx: 800,
                profile: 66,
                level: 31,
                fps: 60
            ))
        )
    }
}
