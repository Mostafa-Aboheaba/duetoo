import XCTest
@testable import DuetooCore
import DuetooCrypto

final class PairingCryptoTests: XCTestCase {
    func testKnownAnswerDerivations() throws {
        let vectors = try PairingVectorLoader.load()
        let crypto = CryptoKitPairingProvider()

        let commit = PairingCrypto.commitment(
            crypto: crypto,
            deviceId: vectors.ids.deviceId.hexData,
            devicePub: vectors.keys.devicePub.hexData,
            nonceC: vectors.ids.nonceC.hexData,
            name: vectors.ids.name,
            ephC: vectors.keys.ephCPub.hexData
        )
        XCTAssertEqual(commit, vectors.derived.commit.hexData)

        let transcript = PairingCrypto.transcript(
            crypto: crypto,
            identPayload: vectors.payloads.IDENT.hexData,
            offerPayload: vectors.payloads.OFFER.hexData,
            ephC: vectors.keys.ephCPub.hexData
        )
        XCTAssertEqual(transcript, vectors.derived.transcript.hexData)

        let z = try crypto.sharedSecret(
            privateKey: vectors.keys.ephCPriv.hexData,
            peerPublicKey: vectors.keys.ephHPub.hexData
        )
        XCTAssertEqual(z, vectors.derived.ecdhZ.hexData)

        let k = PairingCrypto.sessionKey(
            crypto: crypto,
            sharedZ: z,
            nonceC: vectors.ids.nonceC.hexData,
            nonceH: vectors.ids.nonceH.hexData
        )
        XCTAssertEqual(k, vectors.derived.sessionKeyK.hexData)

        let sas = PairingCrypto.sasDigits(crypto: crypto, transcript: transcript)
        XCTAssertEqual(sas, vectors.derived.sas)
        XCTAssertEqual(
            PairingCrypto.formatSAS(sas),
            vectors.derived.sasFormatted
        )

        let mac = PairingCrypto.acceptMAC(
            crypto: crypto,
            sessionKey: k,
            transcript: transcript,
            permission: .viewOnly,
            trusted: true
        )
        XCTAssertEqual(mac, vectors.derived.acceptMac.hexData)
    }

    func testHKDFMatchesRFC5869Case1() {
        // RFC 5869 Appendix A.1
        let crypto = CryptoKitPairingProvider()
        let ikm = Data(repeating: 0x0b, count: 22)
        let salt = Data(
            (0x00...0x0c).map { UInt8($0) }
        )
        let info = Data(
            (0xf0...0xf9).map { UInt8($0) }
        )
        let okm = crypto.hkdfSHA256(ikm: ikm, salt: salt, info: info, byteCount: 42)
        XCTAssertEqual(
            okm,
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865".hexData
        )
    }

    func testECDSAVerifyVectorSignatures() throws {
        let vectors = try PairingVectorLoader.load()
        let crypto = CryptoKitPairingProvider()
        let transcript = vectors.derived.transcript.hexData
        let deviceMsg = PairingCrypto.deviceSigMessage(transcript: transcript)
        XCTAssertTrue(
            crypto.verify(
                publicKey: vectors.keys.devicePub.hexData,
                message: deviceMsg,
                signature: (
                    try PairingVectorLoader.load()
                ).payloads.REVEAL.hexData.suffix(64)
            )
        )
    }

    func testSASLeadingZeros() {
        XCTAssertEqual(PairingCrypto.formatSAS(42), "000 042")
        XCTAssertTrue(PairingCrypto.sasMatches(typed: "000042", expected: 42))
        XCTAssertTrue(PairingCrypto.sasMatches(typed: "000 042", expected: 42))
        XCTAssertFalse(PairingCrypto.sasMatches(typed: "000043", expected: 42))
    }

    func testNormalizeArabicIndicDigits() {
        // Arabic-Indic ٠١٢٣٤٥ → 012345
        let arabic = "٠١٢٣٤٥"
        XCTAssertEqual(PairingCrypto.normalizeSasDigits(arabic), "012345")
        XCTAssertTrue(PairingCrypto.sasMatches(typed: arabic, expected: 12_345))

        // Extended Arabic-Indic ۰۱۲۳۴۵
        let extended = "۰۱۲۳۴۵"
        XCTAssertEqual(PairingCrypto.normalizeSasDigits(extended), "012345")

        // Mixed ASCII + Arabic-Indic with spaces
        XCTAssertEqual(PairingCrypto.normalizeSasDigits("٠٠٠ ٠٤٢"), "000042")
        XCTAssertTrue(PairingCrypto.sasMatches(typed: "٠٠٠ ٠٤٢", expected: 42))

        // Letters / unmapped → nil (clean reject)
        XCTAssertNil(PairingCrypto.normalizeSasDigits("12ab45"))
        XCTAssertNil(PairingCrypto.normalizeSasDigits("12④⑤67"))
        XCTAssertFalse(PairingCrypto.sasMatches(typed: "abcdef", expected: 42))
    }
}
