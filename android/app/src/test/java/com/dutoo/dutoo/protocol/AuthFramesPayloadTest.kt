package com.dutoo.dutoo.protocol

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class AuthFramesPayloadTest {
    private fun load(): JSONObject {
        var dir = File("").absoluteFile
        repeat(8) {
            val candidate = File(dir, "protocol/fixtures/pairing-v2.json")
            if (candidate.exists()) return JSONObject(candidate.readText())
            dir = dir.parentFile ?: return@repeat
        }
        val alt = File("../../protocol/fixtures/pairing-v2.json")
        require(alt.exists()) { "pairing-v2.json not found" }
        return JSONObject(alt.readText())
    }

    private fun hex(s: String): ByteArray {
        val out = ByteArray(s.length / 2)
        for (i in out.indices) {
            out[i] = s.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
        return out
    }

    @Test
    fun payloadDecodersMatchVectors() {
        val v = load()
        val payloads = v.getJSONObject("payloads")
        val ids = v.getJSONObject("ids")
        val keys = v.getJSONObject("keys")
        val derived = v.getJSONObject("derived")

        val ident = AuthFrames.Ident.decode(hex(payloads.getString("IDENT")))
        assertNotNull(ident)
        assertArrayEquals(hex(ids.getString("deviceId")), ident!!.deviceId)
        assertArrayEquals(hex(keys.getString("devicePub")), ident.devicePub)
        assertEquals(ids.getString("name"), ident.name)
        assertArrayEquals(hex(payloads.getString("IDENT")), ident.encode())

        val offer = AuthFrames.Offer.decode(hex(payloads.getString("OFFER")))
        assertNotNull(offer)
        assertArrayEquals(hex(ids.getString("hostId")), offer!!.hostId)
        assertArrayEquals(hex(keys.getString("hostPub")), offer.hostPub)
        assertEquals(ids.getString("hostName"), offer.hostName)

        val accept = AuthFrames.Accept.decode(hex(payloads.getString("ACCEPT")))
        assertNotNull(accept)
        assertArrayEquals(hex(derived.getString("acceptMac")), accept!!.mac)
        assertEquals(DevicePermission.VIEW_ONLY, accept.permission)
        assertTrue(accept.trusted)

        val challenge = AuthFrames.Challenge.decode(hex(payloads.getString("CHALLENGE")))
        assertNotNull(challenge)
        assertArrayEquals(hex(ids.getString("hostId")), challenge!!.hostId)
        assertArrayEquals(hex(ids.getString("nonceH")), challenge.nonceH)
    }

    @Test
    fun payloadDecodersRejectTruncated() {
        assertNull(AuthFrames.Ident.decode(ByteArray(10)))
        assertNull(AuthFrames.Offer.decode(ByteArray(10)))
        assertNull(AuthFrames.Accept.decode(ByteArray(10)))
        assertNull(AuthFrames.Challenge.decode(ByteArray(10)))
    }

    @Test
    fun herrMessagesCoverAllCodes() {
        val codes = listOf(
            AuthFrames.Herr.UNSUPPORTED_VERSION,
            AuthFrames.Herr.AUTH_REQUIRED,
            AuthFrames.Herr.PAIRING_CLOSED,
            AuthFrames.Herr.PAIRING_DENIED,
            AuthFrames.Herr.PAIRING_EXPIRED,
            AuthFrames.Herr.TOO_MANY_ATTEMPTS,
            AuthFrames.Herr.AUTH_FAILED,
            AuthFrames.Herr.BUSY,
            AuthFrames.Herr.RATE_LIMITED,
            999
        )
        for (code in codes) {
            assertTrue(AuthFrames.herrMessage(code).isNotBlank())
        }
    }
}
