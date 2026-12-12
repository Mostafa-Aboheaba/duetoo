import XCTest
@testable import DuetooCore

final class InboundSessionTests: XCTestCase {
    func testHelloThenTouches() {
        let session = InboundSession()
        XCTAssertFalse(session.isReady)
        let hello = Handshake.encodeHello(HelloMessage(
            version: 2,
            widthPx: 1280,
            heightPx: 720,
            densityDpi: 160,
            profiles: [AvcProfile(profile: 100, level: 40)]
        ))
        let first = session.receive(hello)
        XCTAssertNotNil(first.reply)
        XCTAssertTrue(session.isReady)

        var touch = Data([0x00]) // down
        func appendFloat(_ value: Float) {
            var be = value.bitPattern.bigEndian
            touch.append(Data(bytes: &be, count: 4))
        }
        appendFloat(0.5)
        appendFloat(0.5)
        appendFloat(1.0)
        let second = session.receive(touch)
        XCTAssertEqual(second.touches.count, 1)
    }

    func testRejectedBytesThenNeedMore() {
        let session = InboundSession()
        let junk = session.receive(Data([0x00, 0x01, 0x02]))
        XCTAssertNil(junk.reply)
        XCTAssertFalse(session.isReady)
        // Partial HELLO magic
        let partial = session.receive(Data([0x48, 0x45]))
        XCTAssertNil(partial.reply)
    }

    func testInboundResultEqualityIgnoresNegotiated() {
        let a = InboundResult(reply: Data([1]), negotiated: nil, touches: [])
        let b = InboundResult(reply: Data([1]), negotiated: nil, touches: [])
        XCTAssertEqual(a, b)
        let c = InboundResult(reply: Data([2]), negotiated: nil, touches: [])
        XCTAssertNotEqual(a, c)
    }
}
