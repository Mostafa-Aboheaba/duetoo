package com.dutoo.dutoo.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.json.JSONObject
import java.io.File

class PairingVectorTest {
    private fun load(): JSONObject {
        var dir = File("").absoluteFile
        // Walk up from android/ or cwd to repo root.
        repeat(8) {
            val candidate = File(dir, "protocol/fixtures/pairing-v2.json")
            if (candidate.exists()) {
                return JSONObject(candidate.readText())
            }
            dir = dir.parentFile ?: return@repeat
        }
        // Fallback: relative from module
        val alt = File("../protocol/fixtures/pairing-v2.json")
        if (alt.exists()) return JSONObject(alt.readText())
        val alt2 = File("../../protocol/fixtures/pairing-v2.json")
        require(alt2.exists()) { "pairing-v2.json not found" }
        return JSONObject(alt2.readText())
    }

    private fun hex(s: String): ByteArray {
        val out = ByteArray(s.length / 2)
        for (i in out.indices) {
            out[i] = s.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
        return out
    }

    @Test
    fun knownAnswerDerivationsMatchSwiftVectors() {
        val v = load()
        val keys = v.getJSONObject("keys")
        val ids = v.getJSONObject("ids")
        val derived = v.getJSONObject("derived")
        val payloads = v.getJSONObject("payloads")

        val commit = PairingCrypto.commitment(
            hex(ids.getString("deviceId")),
            hex(keys.getString("devicePub")),
            hex(ids.getString("nonceC")),
            ids.getString("name"),
            hex(keys.getString("ephCPub"))
        )
        assertArrayEquals(hex(derived.getString("commit")), commit)

        val transcript = PairingCrypto.transcript(
            hex(payloads.getString("IDENT")),
            hex(payloads.getString("OFFER")),
            hex(keys.getString("ephCPub"))
        )
        assertArrayEquals(hex(derived.getString("transcript")), transcript)

        val z = PairingCrypto.ecdh(
            hex(keys.getString("ephCPriv")),
            hex(keys.getString("ephHPub"))
        )
        assertArrayEquals(hex(derived.getString("ecdhZ")), z)

        val k = PairingCrypto.sessionKey(
            z,
            hex(ids.getString("nonceC")),
            hex(ids.getString("nonceH"))
        )
        assertArrayEquals(hex(derived.getString("sessionKeyK")), k)

        val sas = PairingCrypto.sasDigits(transcript)
        assertEquals(derived.getInt("sas"), sas)
        assertEquals(derived.getString("sasFormatted"), PairingCrypto.formatSas(sas))

        val mac = PairingCrypto.acceptMac(k, transcript, 0, true)
        assertArrayEquals(hex(derived.getString("acceptMac")), mac)
    }

    @Test
    fun dautFramesRoundTrip() {
        val v = load()
        val frames = v.getJSONObject("frames")
        val names = listOf(
            "IDENT" to AuthFrames.Type.IDENT,
            "OFFER" to AuthFrames.Type.OFFER,
            "REVEAL" to AuthFrames.Type.REVEAL,
            "ACCEPT" to AuthFrames.Type.ACCEPT,
            "CHALLENGE" to AuthFrames.Type.CHALLENGE,
            "PROOF" to AuthFrames.Type.PROOF,
            "AUTH_OK" to AuthFrames.Type.AUTH_OK,
            "PERMISSION_UPDATE" to AuthFrames.Type.PERMISSION_UPDATE,
            "SESSION_END" to AuthFrames.Type.SESSION_END,
            "ABORT" to AuthFrames.Type.ABORT
        )
        for ((name, type) in names) {
            val bytes = hex(frames.getString(name))
            val decoded = AuthFrames.decode(bytes) as AuthFrames.Decode.Ok
            assertEquals(type, decoded.frame.type)
            assertEquals(bytes.size, decoded.consumed)
            assertArrayEquals(bytes, AuthFrames.encode(decoded.frame))
        }
    }

    @Test
    fun verifyVectorDeviceSignature() {
        val v = load()
        val keys = v.getJSONObject("keys")
        val derived = v.getJSONObject("derived")
        val payloads = v.getJSONObject("payloads")
        val reveal = hex(payloads.getString("REVEAL"))
        val sig = reveal.copyOfRange(65, 129)
        val msg = PairingCrypto.DEVICE_SIG + hex(derived.getString("transcript"))
        assertTrue(
            PairingCrypto.verify(hex(keys.getString("devicePub")), msg, sig)
        )
    }
}
