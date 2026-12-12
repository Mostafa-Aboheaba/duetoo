package com.dutoo.dutoo.protocol

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

object AuthFrames {
    const val MAGIC = 0x44415554
    const val MAX_PAYLOAD = 512

    object Type {
        const val IDENT: Int = 0x01
        const val REVEAL: Int = 0x02
        const val PROOF: Int = 0x03
        const val ABORT: Int = 0x0F
        const val OFFER: Int = 0x11
        const val ACCEPT: Int = 0x12
        const val CHALLENGE: Int = 0x13
        const val AUTH_OK: Int = 0x14
        const val PERMISSION_UPDATE: Int = 0x15
        const val SESSION_END: Int = 0x16
    }

    object Herr {
        const val UNSUPPORTED_VERSION = 0x0001
        const val AUTH_REQUIRED = 0x0002
        const val PAIRING_CLOSED = 0x0003
        const val PAIRING_DENIED = 0x0004
        const val PAIRING_EXPIRED = 0x0005
        const val TOO_MANY_ATTEMPTS = 0x0006
        const val AUTH_FAILED = 0x0007
        const val BUSY = 0x0008
        const val RATE_LIMITED = 0x0009
    }

    data class Frame(val type: Int, val payload: ByteArray) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Frame) return false
            return type == other.type && payload.contentEquals(other.payload)
        }

        override fun hashCode(): Int = 31 * type + payload.contentHashCode()
    }

    sealed class Decode {
        object NeedMore : Decode()
        object Reject : Decode()
        data class Ok(val frame: Frame, val consumed: Int) : Decode()
    }

    fun encode(frame: Frame): ByteArray {
        require(frame.payload.size <= MAX_PAYLOAD)
        val buffer = ByteBuffer.allocate(7 + frame.payload.size).order(ByteOrder.BIG_ENDIAN)
        buffer.putInt(MAGIC)
        buffer.put(frame.type.toByte())
        buffer.putShort(frame.payload.size.toShort())
        buffer.put(frame.payload)
        return buffer.array()
    }

    fun decode(data: ByteArray): Decode {
        if (data.size < 4) return Decode.NeedMore
        val magic = ByteBuffer.wrap(data, 0, 4).order(ByteOrder.BIG_ENDIAN).int
        if (magic != MAGIC) return Decode.Reject
        if (data.size < 7) return Decode.NeedMore
        val type = data[4].toInt() and 0xFF
        val length = ((data[5].toInt() and 0xFF) shl 8) or (data[6].toInt() and 0xFF)
        if (length > MAX_PAYLOAD) return Decode.Reject
        if (data.size < 7 + length) return Decode.NeedMore
        if (type !in setOf(
                Type.IDENT, Type.REVEAL, Type.PROOF, Type.ABORT,
                Type.OFFER, Type.ACCEPT, Type.CHALLENGE, Type.AUTH_OK,
                Type.PERMISSION_UPDATE, Type.SESSION_END
            )
        ) {
            return Decode.Reject
        }
        val payload = data.copyOfRange(7, 7 + length)
        return Decode.Ok(Frame(type, payload), 7 + length)
    }

    data class Ident(
        val deviceId: ByteArray,
        val devicePub: ByteArray,
        val nonceC: ByteArray,
        val commit: ByteArray,
        val name: String
    ) {
        fun encode(): ByteArray {
            val nameBytes = name.toByteArray(StandardCharsets.UTF_8)
            require(deviceId.size == 16 && devicePub.size == 65)
            require(nonceC.size == 32 && commit.size == 32)
            require(nameBytes.size <= 32)
            return deviceId + devicePub + nonceC + commit +
                byteArrayOf(nameBytes.size.toByte()) + nameBytes
        }

        companion object {
            fun decode(payload: ByteArray): Ident? {
                if (payload.size < 16 + 65 + 32 + 32 + 1) return null
                var o = 0
                val deviceId = payload.copyOfRange(o, o + 16); o += 16
                val devicePub = payload.copyOfRange(o, o + 65); o += 65
                val nonceC = payload.copyOfRange(o, o + 32); o += 32
                val commit = payload.copyOfRange(o, o + 32); o += 32
                val nameLen = payload[o].toInt() and 0xFF; o += 1
                if (nameLen > 32 || payload.size != o + nameLen) return null
                val name = String(payload, o, nameLen, StandardCharsets.UTF_8)
                return Ident(deviceId, devicePub, nonceC, commit, name)
            }
        }
    }

    data class Offer(
        val hostId: ByteArray,
        val hostPub: ByteArray,
        val nonceH: ByteArray,
        val ephH: ByteArray,
        val ttlSec: Int,
        val hostName: String
    ) {
        companion object {
            fun decode(payload: ByteArray): Offer? {
                if (payload.size < 16 + 65 + 32 + 65 + 2) return null
                var o = 0
                val hostId = payload.copyOfRange(o, o + 16); o += 16
                val hostPub = payload.copyOfRange(o, o + 65); o += 65
                val nonceH = payload.copyOfRange(o, o + 32); o += 32
                val ephH = payload.copyOfRange(o, o + 65); o += 65
                val ttl = payload[o].toInt() and 0xFF; o += 1
                val nameLen = payload[o].toInt() and 0xFF; o += 1
                if (nameLen > 32 || payload.size != o + nameLen) return null
                val hostName = String(payload, o, nameLen, StandardCharsets.UTF_8)
                return Offer(hostId, hostPub, nonceH, ephH, ttl, hostName)
            }
        }
    }

    data class Accept(
        val mac: ByteArray,
        val hostSig: ByteArray,
        val permission: Int,
        val trusted: Boolean
    ) {
        companion object {
            fun decode(payload: ByteArray): Accept? {
                if (payload.size != 98) return null
                return Accept(
                    payload.copyOfRange(0, 32),
                    payload.copyOfRange(32, 96),
                    payload[96].toInt() and 0xFF,
                    payload[97].toInt() and 0xFF == 1
                )
            }
        }
    }

    data class Challenge(
        val hostId: ByteArray,
        val nonceH: ByteArray,
        val hostSig: ByteArray
    ) {
        companion object {
            fun decode(payload: ByteArray): Challenge? {
                if (payload.size != 112) return null
                return Challenge(
                    payload.copyOfRange(0, 16),
                    payload.copyOfRange(16, 48),
                    payload.copyOfRange(48, 112)
                )
            }
        }
    }

    fun herrMessage(code: Int): String = when (code) {
        Herr.UNSUPPORTED_VERSION ->
            "Duetoo versions don't match — update the older app"
        Herr.AUTH_REQUIRED ->
            "Update Duetoo on this tablet"
        Herr.PAIRING_CLOSED ->
            "On the Mac choose Pair New Device…"
        Herr.PAIRING_DENIED ->
            "The Mac declined"
        Herr.PAIRING_EXPIRED ->
            "Pairing code expired — try again"
        Herr.TOO_MANY_ATTEMPTS ->
            "Too many wrong codes — try again later"
        Herr.AUTH_FAILED ->
            "Authentication failed"
        Herr.BUSY ->
            "Another device is pairing — try again"
        Herr.RATE_LIMITED ->
            "Too many attempts — wait and try again"
        else -> "Mac rejected the handshake (code $code)"
    }
}
