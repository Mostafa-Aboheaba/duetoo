import XCTest
@testable import DuetooCore

final class AuthFramesTests: XCTestCase {
    func testVectorFramesRoundTrip() throws {
        let vectors = try PairingVectorLoader.load()
        let cases: [(AuthFrames.FrameType, String)] = [
            (.ident, vectors.frames.IDENT),
            (.offer, vectors.frames.OFFER),
            (.reveal, vectors.frames.REVEAL),
            (.accept, vectors.frames.ACCEPT),
            (.challenge, vectors.frames.CHALLENGE),
            (.proof, vectors.frames.PROOF),
            (.authOk, vectors.frames.AUTH_OK),
            (.permissionUpdate, vectors.frames.PERMISSION_UPDATE),
            (.sessionEnd, vectors.frames.SESSION_END),
            (.abort, vectors.frames.ABORT),
        ]
        for (type, hex) in cases {
            let data = hex.hexData
            guard case .frame(let frame, let consumed) = AuthFrames.decode(data) else {
                XCTFail("decode failed for \(type)")
                continue
            }
            XCTAssertEqual(frame.type, type)
            XCTAssertEqual(consumed, data.count)
            XCTAssertEqual(AuthFrames.encode(frame), data)
        }
    }

    func testPayloadCodecsMatchVectors() throws {
        let vectors = try PairingVectorLoader.load()

        let ident = try XCTUnwrap(
            AuthFrames.Ident.decode(vectors.payloads.IDENT.hexData)
        )
        XCTAssertEqual(ident.deviceId, vectors.ids.deviceId.hexData)
        XCTAssertEqual(ident.devicePub, vectors.keys.devicePub.hexData)
        XCTAssertEqual(ident.nonceC, vectors.ids.nonceC.hexData)
        XCTAssertEqual(ident.commit, vectors.derived.commit.hexData)
        XCTAssertEqual(ident.name, vectors.ids.name)
        XCTAssertEqual(ident.encode(), vectors.payloads.IDENT.hexData)

        let offer = try XCTUnwrap(
            AuthFrames.Offer.decode(vectors.payloads.OFFER.hexData)
        )
        XCTAssertEqual(offer.hostId, vectors.ids.hostId.hexData)
        XCTAssertEqual(offer.hostPub, vectors.keys.hostPub.hexData)
        XCTAssertEqual(offer.nonceH, vectors.ids.nonceH.hexData)
        XCTAssertEqual(offer.ephH, vectors.keys.ephHPub.hexData)
        XCTAssertEqual(offer.hostName, vectors.ids.hostName)
        XCTAssertEqual(offer.encode(), vectors.payloads.OFFER.hexData)

        let reveal = try XCTUnwrap(
            AuthFrames.Reveal.decode(vectors.payloads.REVEAL.hexData)
        )
        XCTAssertEqual(reveal.ephC, vectors.keys.ephCPub.hexData)
        XCTAssertEqual(reveal.encode(), vectors.payloads.REVEAL.hexData)

        let accept = try XCTUnwrap(
            AuthFrames.Accept.decode(vectors.payloads.ACCEPT.hexData)
        )
        XCTAssertEqual(accept.mac, vectors.derived.acceptMac.hexData)
        XCTAssertEqual(accept.permission, .viewOnly)
        XCTAssertEqual(accept.encode(), vectors.payloads.ACCEPT.hexData)

        let challenge = try XCTUnwrap(
            AuthFrames.Challenge.decode(vectors.payloads.CHALLENGE.hexData)
        )
        XCTAssertEqual(challenge.hostId, vectors.ids.hostId.hexData)
        XCTAssertEqual(challenge.nonceH, vectors.ids.nonceH.hexData)
        XCTAssertEqual(challenge.encode(), vectors.payloads.CHALLENGE.hexData)

        let proof = try XCTUnwrap(
            AuthFrames.Proof.decode(vectors.payloads.PROOF.hexData)
        )
        XCTAssertEqual(proof.encode(), vectors.payloads.PROOF.hexData)

        let authOk = try XCTUnwrap(
            AuthFrames.AuthOk.decode(vectors.payloads.AUTH_OK.hexData)
        )
        XCTAssertEqual(authOk.permission, .viewOnly)
        XCTAssertEqual(authOk.encode(), vectors.payloads.AUTH_OK.hexData)
    }

    func testPayloadRejectsWrongSizes() {
        XCTAssertNil(AuthFrames.Ident.decode(Data(count: 10)))
        XCTAssertNil(AuthFrames.Offer.decode(Data(count: 10)))
        XCTAssertNil(AuthFrames.Reveal.decode(Data(count: 10)))
        XCTAssertNil(AuthFrames.Accept.decode(Data(count: 10)))
        XCTAssertNil(AuthFrames.Challenge.decode(Data(count: 10)))
        XCTAssertNil(AuthFrames.Proof.decode(Data(count: 10)))
        XCTAssertNil(AuthFrames.AuthOk.decode(Data(count: 1)))

        XCTAssertNil(
            AuthFrames.Ident(
                deviceId: Data(count: 1),
                devicePub: Data(count: 65),
                nonceC: Data(count: 32),
                commit: Data(count: 32),
                name: "x"
            ).encode()
        )
        XCTAssertNil(
            AuthFrames.Offer(
                hostId: Data(count: 1),
                hostPub: Data(count: 65),
                nonceH: Data(count: 32),
                ephH: Data(count: 65),
                ttlSec: 60,
                hostName: "Mac"
            ).encode()
        )
        XCTAssertNil(
            AuthFrames.Reveal(
                ephC: Data(count: 1),
                sigC: Data(count: 64)
            ).encode()
        )
        XCTAssertNil(
            AuthFrames.Accept(
                mac: Data(count: 1),
                hostSig: Data(count: 64),
                permission: .control,
                trusted: true
            ).encode()
        )
        XCTAssertNil(
            AuthFrames.Challenge(
                hostId: Data(count: 1),
                nonceH: Data(count: 32),
                hostSig: Data(count: 64)
            ).encode()
        )
        XCTAssertNil(AuthFrames.Proof(sig: Data(count: 1)).encode())
    }

    func testAcceptRejectsUnknownPermissionByte() {
        var payload = Data(count: 98)
        payload[96] = 0xFF
        payload[97] = 1
        XCTAssertNil(AuthFrames.Accept.decode(payload))
    }

    func testAuthOkRejectsUnknownPermissionByte() {
        XCTAssertNil(AuthFrames.AuthOk.decode(Data([0xFF, 1])))
    }

    func testOfferRejectsNameLengthMismatch() {
        var payload = Data(count: 16 + 65 + 32 + 65 + 1 + 1)
        // nameLen claims 5 bytes but none follow
        payload[16 + 65 + 32 + 65 + 1] = 5
        XCTAssertNil(AuthFrames.Offer.decode(payload))
    }

    func testOfferRejectsInvalidUTF8Name() {
        var payload = Data(count: 16 + 65 + 32 + 65 + 1 + 1 + 1)
        let nameLenIndex = 16 + 65 + 32 + 65 + 1
        payload[nameLenIndex] = 1
        payload[nameLenIndex + 1] = 0xFF // invalid UTF-8
        XCTAssertNil(AuthFrames.Offer.decode(payload))
    }

    func testConvenienceEncoders() {
        let perm = AuthFrames.encodePermissionUpdate(.control)
        guard case .frame(let frame, _) = AuthFrames.decode(perm) else {
            return XCTFail("permission update")
        }
        XCTAssertEqual(frame.type, .permissionUpdate)
        XCTAssertEqual(frame.payload, Data([DevicePermission.control.rawValue]))

        let end = AuthFrames.encodeSessionEnd(.trustRevoked)
        guard case .frame(let endFrame, _) = AuthFrames.decode(end) else {
            return XCTFail("session end")
        }
        XCTAssertEqual(endFrame.type, .sessionEnd)
        XCTAssertEqual(
            endFrame.payload,
            Data([AuthFrames.SessionEndReason.trustRevoked.rawValue])
        )

        let abort = AuthFrames.encodeAbort(.userCancelled)
        guard case .frame(let abortFrame, _) = AuthFrames.decode(abort) else {
            return XCTFail("abort")
        }
        XCTAssertEqual(abortFrame.type, .abort)
        XCTAssertEqual(
            abortFrame.payload,
            Data([AuthFrames.AbortReason.userCancelled.rawValue])
        )

        let herr = AuthFrames.encodeHerr(
            version: 2,
            code: .pairingClosed
        )
        XCTAssertFalse(herr.isEmpty)
    }

    func testOversizeLengthRejected() {
        var data = Data()
        var magic = AuthFrames.magic.bigEndian
        data.append(Data(bytes: &magic, count: 4))
        data.append(0x01)
        var length = UInt16(513).bigEndian
        data.append(Data(bytes: &length, count: 2))
        XCTAssertEqual(AuthFrames.decode(data), .reject)
    }

    func testTruncatedNeedsMore() {
        let partial = Data([0x44, 0x41, 0x55, 0x54, 0x01, 0x00])
        XCTAssertEqual(AuthFrames.decode(partial), .needMore)
        XCTAssertEqual(AuthFrames.decode(Data([0x44, 0x41])), .needMore)
    }

    func testBadMagicRejected() {
        let data = Data([0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00])
        XCTAssertEqual(AuthFrames.decode(data), .reject)
    }

    func testUnknownTypeRejected() {
        var data = Data()
        var magic = AuthFrames.magic.bigEndian
        data.append(Data(bytes: &magic, count: 4))
        data.append(0xEE)
        var length = UInt16(0).bigEndian
        data.append(Data(bytes: &length, count: 2))
        XCTAssertEqual(AuthFrames.decode(data), .reject)
    }

    func testSplitAtEveryOffset() throws {
        let vectors = try PairingVectorLoader.load()
        let full = vectors.frames.IDENT.hexData
        for split in 0..<full.count {
            let first = AuthFrames.decode(full.prefix(split))
            if split < 7 {
                XCTAssertEqual(first, .needMore)
            }
            var buffer = Data(full.prefix(split))
            buffer.append(full.suffix(from: split))
            guard case .frame(_, let consumed) = AuthFrames.decode(buffer) else {
                XCTFail("split \(split)")
                return
            }
            XCTAssertEqual(consumed, full.count)
        }
    }

    func testDeviceNameSanitizerStripsControlsAndTruncates() {
        let raw = "Hi\u{202E}there\u{0001}!"
        let cleaned = DeviceNameSanitizer.sanitize(raw)
        XCTAssertFalse(cleaned.contains("\u{202E}"))
        XCTAssertEqual(cleaned, "Hithere!")

        let long = String(repeating: "あ", count: 40)
        let capped = DeviceNameSanitizer.sanitize(long, maxBytes: 32)
        XCTAssertLessThanOrEqual(capped.utf8.count, 32)
        XCTAssertFalse(capped.isEmpty)
    }
}
