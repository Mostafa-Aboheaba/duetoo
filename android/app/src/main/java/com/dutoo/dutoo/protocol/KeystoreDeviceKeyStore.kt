package com.dutoo.dutoo.protocol

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

/**
 * Non-exportable ECDSA P-256 device key in Android Keystore (Spec 012 FR-020).
 * StrongBox requested when available; otherwise TEE/software Keystore.
 * No soft-key fallback — production must not silently downgrade trust.
 *
 * Keygen is deferred until first deviceId()/publicKey()/sign() call so
 * construction on the main thread (e.g. from NetworkClients.production) does
 * not block UI. Callers that connect on Dispatchers.IO keep StrongBox off main.
 */
class KeystoreDeviceKeyStore(
    context: Context,
    private val prefsName: String = "duetoo_device_v2"
) : DeviceKeyStore {
    private val prefs = context.applicationContext.getSharedPreferences(
        prefsName,
        Context.MODE_PRIVATE
    )
    private val alias = "duetoo.device.v2"
    private val lock = Any()

    @Volatile
    private var keyReady = false

    override fun deviceId(): ByteArray {
        ensureKey()
        return loadOrCreateDeviceId()
    }

    override fun publicKey(): ByteArray {
        ensureKey()
        val ks = KeyStore.getInstance("AndroidKeyStore").also { it.load(null) }
        val entry = ks.getCertificate(alias).publicKey as ECPublicKey
        val x = entry.w.affineX.toByteArray().toFixed(32)
        val y = entry.w.affineY.toByteArray().toFixed(32)
        return byteArrayOf(0x04) + x + y
    }

    override fun sign(message: ByteArray): ByteArray {
        ensureKey()
        val ks = KeyStore.getInstance("AndroidKeyStore").also { it.load(null) }
        val key = ks.getKey(alias, null)
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(key as java.security.PrivateKey)
        sig.update(message)
        return PairingCrypto.derToRaw(sig.sign())
    }

    private fun ensureKey() {
        if (keyReady) return
        synchronized(lock) {
            if (keyReady) return
            val ks = KeyStore.getInstance("AndroidKeyStore").also { it.load(null) }
            if (!ks.containsAlias(alias)) {
                generateKeyPair()
            }
            loadOrCreateDeviceId()
            keyReady = true
        }
    }

    private fun generateKeyPair() {
        val kpg = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_EC,
            "AndroidKeyStore"
        )
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(false)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                builder.setIsStrongBoxBacked(true)
                kpg.initialize(builder.build())
                kpg.generateKeyPair()
                return
            } catch (_: Exception) {
                // StrongBox unavailable — fall through to TEE/software Keystore.
            }
        }
        val fallback = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(false)
        kpg.initialize(fallback.build())
        kpg.generateKeyPair()
    }

    private fun loadOrCreateDeviceId(): ByteArray {
        val existing = prefs.getString("device_id_hex", null)
        if (existing != null) {
            return existing.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        }
        val id = PairingCrypto.randomBytes(16)
        prefs.edit().putString(
            "device_id_hex",
            id.joinToString("") { "%02x".format(it) }
        ).apply()
        return id
    }

    private fun ByteArray.toFixed(size: Int): ByteArray {
        var bytes = this
        if (bytes.size > size && bytes[0] == 0.toByte()) {
            bytes = bytes.copyOfRange(1, bytes.size)
        }
        if (bytes.size == size) return bytes
        if (bytes.size > size) return bytes.copyOfRange(bytes.size - size, bytes.size)
        return ByteArray(size - bytes.size) + bytes
    }
}
