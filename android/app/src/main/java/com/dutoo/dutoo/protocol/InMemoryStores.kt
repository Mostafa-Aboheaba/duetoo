package com.dutoo.dutoo.protocol

/** Test / fallback device key using software EC keys. */
class SoftDeviceKeyStore(
    private val deviceId: ByteArray = PairingCrypto.randomBytes(16),
    private val privateKey: ByteArray = PairingCrypto.generateEphemeral().first
) : DeviceKeyStore {
    private val pub: ByteArray = PairingCrypto.publicFromPrivate(privateKey)

    override fun deviceId(): ByteArray = deviceId
    override fun publicKey(): ByteArray = pub
    override fun sign(message: ByteArray): ByteArray =
        PairingCrypto.sign(privateKey, message)
}

class InMemoryHostPinStore : HostPinStore {
    private val pins = LinkedHashMap<String, Pair<ByteArray, String>>()

    private fun key(hostId: ByteArray) = hostId.joinToString("") { "%02x".format(it) }

    override fun pin(hostId: ByteArray, hostPub: ByteArray, hostName: String) {
        pins[key(hostId)] = hostPub to hostName
    }

    override fun lookup(hostId: ByteArray): Pair<ByteArray, String>? = pins[key(hostId)]

    override fun forget(hostId: ByteArray) {
        pins.remove(key(hostId))
    }

    override fun forgetAll() {
        pins.clear()
    }
}
