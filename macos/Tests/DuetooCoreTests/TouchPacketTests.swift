import XCTest
@testable import DuetooCore

final class TouchPacketTests: XCTestCase {
    func testOneReadCanCarryTwoTouches() {
        var data = touch(type: 0, x: 0.25, y: 0.5, pressure: 1)
        data.append(touch(type: 1, x: 0.75, y: 0.125, pressure: 0.5))
        let parsed = TouchPackets.parse(data)
        XCTAssertEqual(parsed.events.count, 2)
        XCTAssertEqual(parsed.events[0].type, .down)
        XCTAssertEqual(parsed.events[0].x, 0.25, accuracy: 0.0001)
        XCTAssertEqual(parsed.events[1].type, .move)
        XCTAssertEqual(parsed.events[1].y, 0.125, accuracy: 0.0001)
        XCTAssertTrue(parsed.leftover.isEmpty)
    }

    func testPartialPacketIsKeptForTheNextRead() {
        let full = touch(type: 2, x: 1, y: 0, pressure: 1)
        let first = TouchPackets.parse(full.prefix(5))
        XCTAssertTrue(first.events.isEmpty)
        XCTAssertEqual(first.leftover, full.prefix(5))
        var rest = first.leftover
        rest.append(full.dropFirst(5))
        let second = TouchPackets.parse(rest)
        XCTAssertEqual(second.events.count, 1)
        XCTAssertEqual(second.events[0].type, .up)
        XCTAssertEqual(second.events[0].x, 1, accuracy: 0.0001)
    }

    func testWaitingMovesCollapseToTheLatest() {
        let queue = TouchCoalescer()
        queue.add([
            TouchEvent(type: .down, x: 0.1, y: 0.1, pressure: 1),
            TouchEvent(type: .move, x: 0.2, y: 0.2, pressure: 1),
            TouchEvent(type: .move, x: 0.5, y: 0.4, pressure: 1),
            TouchEvent(type: .move, x: 0.9, y: 0.8, pressure: 1)
        ])
        queue.add([
            TouchEvent(type: .up, x: 0.9, y: 0.8, pressure: 1)
        ])
        let drained = queue.drain()
        XCTAssertEqual(drained.map(\.type), [.down, .move, .up])
        XCTAssertEqual(drained[1].x, 0.9, accuracy: 0.0001)
        XCTAssertTrue(queue.drain().isEmpty)
    }

    func testHelloAndATouchInTheSameBuffer() {
        let hello = HelloMessage(
            version: 2,
            widthPx: 1920,
            heightPx: 1200,
            densityDpi: 220,
            profiles: [AvcProfile(profile: 77, level: 40)]
        )
        var bytes = Handshake.encodeHello(hello)
        bytes.append(touch(type: 0, x: 0.5, y: 0.5, pressure: 1))
        // Legacy InboundSession still ACKs immediately; HostSession is the
        // gated path. Keep this framing smoke test on version 2 HELLO bytes.
        let session = InboundSession()
        let first = session.receive(bytes)
        XCTAssertEqual([UInt8](first.reply!.prefix(4)), [0x48, 0x41, 0x43, 0x4B])
        XCTAssertEqual(first.touches.count, 1)
        XCTAssertEqual(first.touches[0].x, 0.5, accuracy: 0.0001)
    }

    private func touch(type: UInt8, x: Float, y: Float, pressure: Float) -> Data {
        var data = Data([type])
        data.append(bigEndian(x))
        data.append(bigEndian(y))
        data.append(bigEndian(pressure))
        return data
    }

    private func bigEndian(_ value: Float) -> Data {
        var bits = value.bitPattern.bigEndian
        return Data(bytes: &bits, count: 4)
    }
}
