package com.dutoo.dutoo.protocol

import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPrivateKeySpec
import java.security.spec.ECPublicKeySpec
import java.security.spec.EllipticCurve
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

object PairingCrypto {
    val COMMIT_LABEL = "DUETOO-v2/commit".toByteArray()
    val TRANSCRIPT_LABEL = "DUETOO-v2/transcript".toByteArray()
    val SAS_LABEL = "DUETOO-v2/sas".toByteArray()
    val SESSION_INFO = "DUETOO-v2/session".toByteArray()
    val DEVICE_SIG = "DUETOO-v2/device-sig".toByteArray()
    val HOST_SIG = "DUETOO-v2/host-sig".toByteArray()
    val ACCEPT = "DUETOO-v2/accept".toByteArray()
    val HOST_REAUTH = "DUETOO-v2/host-reauth".toByteArray()
    val DEVICE_REAUTH = "DUETOO-v2/device-reauth".toByteArray()

    fun sha256(vararg parts: ByteArray): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        parts.forEach { digest.update(it) }
        return digest.digest()
    }

    fun hmacSha256(key: ByteArray, message: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(message)
    }

    fun hkdfSha256(
        ikm: ByteArray,
        salt: ByteArray,
        info: ByteArray,
        length: Int = 32
    ): ByteArray {
        val prk = hmacSha256(salt, ikm)
        var t = ByteArray(0)
        var okm = ByteArray(0)
        var counter = 1
        while (okm.size < length) {
            t = hmacSha256(prk, t + info + byteArrayOf(counter.toByte()))
            okm += t
            counter++
        }
        return okm.copyOf(length)
    }

    fun commitment(
        deviceId: ByteArray,
        devicePub: ByteArray,
        nonceC: ByteArray,
        name: String,
        ephC: ByteArray
    ): ByteArray {
        val nameBytes = name.toByteArray(Charsets.UTF_8)
        return sha256(
            COMMIT_LABEL,
            deviceId,
            devicePub,
            nonceC,
            byteArrayOf(nameBytes.size.toByte()),
            nameBytes,
            ephC
        )
    }

    fun transcript(
        identPayload: ByteArray,
        offerPayload: ByteArray,
        ephC: ByteArray
    ): ByteArray = sha256(TRANSCRIPT_LABEL, identPayload, offerPayload, ephC)

    fun sessionKey(z: ByteArray, nonceC: ByteArray, nonceH: ByteArray): ByteArray =
        hkdfSha256(z, nonceC + nonceH, SESSION_INFO, 32)

    fun sasDigits(transcript: ByteArray): Int {
        val digest = sha256(SAS_LABEL, transcript)
        val u32 = ByteBuffer.wrap(digest, 0, 4).order(ByteOrder.BIG_ENDIAN).int.toLong() and
            0xFFFFFFFFL
        return (u32 % 1_000_000L).toInt()
    }

    fun formatSas(digits: Int): String {
        val padded = digits.toString().padStart(6, '0')
        return padded.substring(0, 3) + " " + padded.substring(3)
    }

    /**
     * Map Arabic-Indic / Extended Arabic-Indic digits to ASCII 0–9; strip spaces.
     * Returns null when any non-digit remains (clean reject — do not burn attempts).
     */
    fun normalizeSasDigits(raw: String): String? {
        val out = StringBuilder(6)
        for (ch in raw) {
            when (ch) {
                ' ', '\u00A0', '\u2007', '\u202F' -> continue
                else -> {
                    val ascii = asciiDigit(ch) ?: return null
                    out.append(ascii)
                }
            }
        }
        return out.toString()
    }

    fun sasMatches(typed: String, expected: Int): Boolean {
        val normalized = normalizeSasDigits(typed) ?: return false
        if (normalized.length != 6) return false
        val value = normalized.toIntOrNull() ?: return false
        return value == expected
    }

    private fun asciiDigit(ch: Char): Char? {
        val v = ch.code
        return when (v) {
            in 0x30..0x39 -> ch
            in 0x0660..0x0669 -> ('0'.code + (v - 0x0660)).toChar()
            in 0x06F0..0x06F9 -> ('0'.code + (v - 0x06F0)).toChar()
            else -> null
        }
    }

    fun acceptMac(
        sessionKey: ByteArray,
        transcript: ByteArray,
        permission: Int,
        trusted: Boolean
    ): ByteArray = hmacSha256(
        sessionKey,
        ACCEPT + transcript + byteArrayOf(permission.toByte(), if (trusted) 1 else 0)
    )

    fun randomBytes(count: Int): ByteArray {
        val out = ByteArray(count)
        SecureRandom().nextBytes(out)
        return out
    }

    fun generateEphemeral(): Pair<ByteArray, ByteArray> {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        val pair = kpg.generateKeyPair()
        val priv = (pair.private as ECPrivateKey).s.toFixed(32)
        val pub = uncompressed(pair.public as ECPublicKey)
        return priv to pub
    }

    fun publicFromPrivate(privateScalar: ByteArray): ByteArray {
        val params = ecParams()
        val kf = KeyFactory.getInstance("EC")
        // Reconstruct public point by scalar-multiplying the generator (no BC dependency).
        val pubSpec = ECPublicKeySpec(multiplyG(privateScalar), params)
        return uncompressed(kf.generatePublic(pubSpec) as ECPublicKey)
    }

    fun ecdh(privateScalar: ByteArray, peerUncompressed: ByteArray): ByteArray {
        val params = ecParams()
        val kf = KeyFactory.getInstance("EC")
        val priv = kf.generatePrivate(
            ECPrivateKeySpec(BigInteger(1, privateScalar), params)
        )
        val peer = kf.generatePublic(
            ECPublicKeySpec(decodePoint(peerUncompressed), params)
        )
        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(priv)
        ka.doPhase(peer, true)
        return ka.generateSecret()
    }

    fun sign(privateScalar: ByteArray, message: ByteArray): ByteArray {
        val params = ecParams()
        val kf = KeyFactory.getInstance("EC")
        val priv = kf.generatePrivate(
            ECPrivateKeySpec(BigInteger(1, privateScalar), params)
        )
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(priv)
        sig.update(message)
        return derToRaw(sig.sign())
    }

    fun verify(publicUncompressed: ByteArray, message: ByteArray, rawSig: ByteArray): Boolean {
        return try {
            val params = ecParams()
            val kf = KeyFactory.getInstance("EC")
            val pub = kf.generatePublic(
                ECPublicKeySpec(decodePoint(publicUncompressed), params)
            )
            val sig = Signature.getInstance("SHA256withECDSA")
            sig.initVerify(pub)
            sig.update(message)
            sig.verify(rawToDer(rawSig))
        } catch (_: Exception) {
            false
        }
    }

    fun derToRaw(der: ByteArray): ByteArray {
        // Parse SEQUENCE { INTEGER r, INTEGER s }
        var i = 0
        require(der[i++] == 0x30.toByte())
        i++ // skip len (assume short form or handle)
        if (der[1].toInt() and 0x80 != 0) {
            val n = der[1].toInt() and 0x7F
            i = 2 + n
        }
        require(der[i++] == 0x02.toByte())
        val rLen = der[i++].toInt() and 0xFF
        var r = der.copyOfRange(i, i + rLen); i += rLen
        require(der[i++] == 0x02.toByte())
        val sLen = der[i++].toInt() and 0xFF
        var s = der.copyOfRange(i, i + sLen)
        if (r.size > 32) r = r.copyOfRange(r.size - 32, r.size)
        if (s.size > 32) s = s.copyOfRange(s.size - 32, s.size)
        return r.toFixed(32) + s.toFixed(32)
    }

    fun rawToDer(raw: ByteArray): ByteArray {
        require(raw.size == 64)
        val r = raw.copyOfRange(0, 32).stripLeadingZeros()
        val s = raw.copyOfRange(32, 64).stripLeadingZeros()
        val rEnc = encodeInt(r)
        val sEnc = encodeInt(s)
        val body = rEnc + sEnc
        return byteArrayOf(0x30, body.size.toByte()) + body
    }

    private fun encodeInt(value: ByteArray): ByteArray {
        val v = if (value.isNotEmpty() && value[0].toInt() and 0x80 != 0) {
            byteArrayOf(0) + value
        } else value
        return byteArrayOf(0x02, v.size.toByte()) + v
    }

    private fun ByteArray.stripLeadingZeros(): ByteArray {
        var i = 0
        while (i < size - 1 && this[i] == 0.toByte()) i++
        return copyOfRange(i, size)
    }

    private fun ByteArray.toFixed(size: Int): ByteArray {
        if (this.size == size) return this
        if (this.size > size) return copyOfRange(this.size - size, this.size)
        return ByteArray(size - this.size) + this
    }

    private fun uncompressed(pub: ECPublicKey): ByteArray {
        val point = pub.w
        return byteArrayOf(0x04) +
            point.affineX.toFixed(32) +
            point.affineY.toFixed(32)
    }

    private fun BigInteger.toFixed(size: Int): ByteArray {
        var bytes = toByteArray()
        if (bytes.size > size && bytes[0] == 0.toByte()) {
            bytes = bytes.copyOfRange(1, bytes.size)
        }
        return bytes.toFixed(size)
    }

    private fun decodePoint(uncompressed: ByteArray): ECPoint {
        require(uncompressed.size == 65 && uncompressed[0] == 0x04.toByte())
        val x = BigInteger(1, uncompressed.copyOfRange(1, 33))
        val y = BigInteger(1, uncompressed.copyOfRange(33, 65))
        return ECPoint(x, y)
    }

    private fun ecParams(): java.security.spec.ECParameterSpec {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        val kp = kpg.generateKeyPair()
        return (kp.public as ECPublicKey).params
    }

    /**
     * Scalar multiply generator. Uses a one-shot KeyAgreement trick is unavailable;
     * reconstruct via ECPrivateKey + provider-specific. For Android we use
     * algorithm: generate ephemeral and set — actually use `KeyFactory` with
     * sunEC-compatible point mul via repeating double-and-add on the curve.
     */
    private fun multiplyG(scalar: ByteArray): ECPoint {
        val params = ecParams()
        val curve = params.curve
        val g = params.generator
        var k = BigInteger(1, scalar).mod(params.order)
        var result: ECPoint? = null
        var addend = g
        while (k.signum() > 0) {
            if (k.testBit(0)) {
                result = if (result == null) addend else addPoints(curve, result, addend)
            }
            addend = addPoints(curve, addend, addend)
            k = k.shiftRight(1)
        }
        return result ?: ECPoint.POINT_INFINITY
    }

    private fun addPoints(curve: EllipticCurve, a: ECPoint, b: ECPoint): ECPoint {
        if (a == ECPoint.POINT_INFINITY) return b
        if (b == ECPoint.POINT_INFINITY) return a
        val p = curve.field.fieldSize.let {
            // Prime field
            (curve.field as java.security.spec.ECFieldFp).p
        }
        val x1 = a.affineX
        val y1 = a.affineY
        val x2 = b.affineX
        val y2 = b.affineY
        val lambda: BigInteger
        if (x1 == x2 && y1 == y2) {
            val num = x1.multiply(x1).multiply(BigInteger.valueOf(3)).add(curve.a).mod(p)
            val den = y1.multiply(BigInteger.valueOf(2)).modInverse(p)
            lambda = num.multiply(den).mod(p)
        } else {
            val num = y2.subtract(y1).mod(p)
            val den = x2.subtract(x1).modInverse(p)
            lambda = num.multiply(den).mod(p)
        }
        val x3 = lambda.multiply(lambda).subtract(x1).subtract(x2).mod(p)
        val y3 = lambda.multiply(x1.subtract(x3)).subtract(y1).mod(p)
        return ECPoint(x3, y3)
    }
}
