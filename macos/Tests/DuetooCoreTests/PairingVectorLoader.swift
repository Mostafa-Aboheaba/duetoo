import Foundation

struct PairingVectors: Decodable {
    struct Keys: Decodable {
        var devicePriv: String
        var devicePub: String
        var hostPriv: String
        var hostPub: String
        var ephCPriv: String
        var ephCPub: String
        var ephHPriv: String
        var ephHPub: String
    }

    struct Ids: Decodable {
        var deviceId: String
        var hostId: String
        var nonceC: String
        var nonceH: String
        var name: String
        var hostName: String
    }

    struct Derived: Decodable {
        var commit: String
        var transcript: String
        var ecdhZ: String
        var sessionKeyK: String
        var sas: UInt32
        var sasFormatted: String
        var acceptMac: String
    }

    struct Frames: Decodable {
        var IDENT: String
        var OFFER: String
        var REVEAL: String
        var ACCEPT: String
        var CHALLENGE: String
        var PROOF: String
        var AUTH_OK: String
        var PERMISSION_UPDATE: String
        var SESSION_END: String
        var ABORT: String
    }

    struct Payloads: Decodable {
        var IDENT: String
        var OFFER: String
        var REVEAL: String
        var ACCEPT: String
        var CHALLENGE: String
        var PROOF: String
        var AUTH_OK: String
        var PERMISSION_UPDATE: String
        var SESSION_END: String
        var ABORT: String
    }

    var keys: Keys
    var ids: Ids
    var derived: Derived
    var frames: Frames
    var payloads: Payloads
}

enum PairingVectorLoader {
    static func load() throws -> PairingVectors {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<8 {
            let candidate = dir.appendingPathComponent(
                "protocol/fixtures/pairing-v2.json"
            )
            if FileManager.default.fileExists(atPath: candidate.path) {
                let data = try Data(contentsOf: candidate)
                return try JSONDecoder().decode(PairingVectors.self, from: data)
            }
            let parent = dir.deletingLastPathComponent()
            if parent.path == dir.path { break }
            dir = parent
        }
        throw NSError(
            domain: "PairingVectorLoader",
            code: 1,
            userInfo: [
                NSLocalizedDescriptionKey: "pairing-v2.json not found from \(#filePath)"
            ]
        )
    }
}

extension String {
    var hexData: Data {
        var data = Data(capacity: count / 2)
        var index = startIndex
        while index < endIndex {
            let next = self.index(index, offsetBy: 2)
            let byte = self[index..<next]
            data.append(UInt8(byte, radix: 16)!)
            index = next
        }
        return data
    }
}
