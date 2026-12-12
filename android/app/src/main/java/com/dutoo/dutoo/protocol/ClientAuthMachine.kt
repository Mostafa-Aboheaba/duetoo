package com.dutoo.dutoo.protocol

import com.dutoo.dutoo.Handshake
import com.dutoo.dutoo.HandshakeReply
import com.dutoo.dutoo.HelloMessage

interface DeviceKeyStore {
    fun deviceId(): ByteArray
    fun publicKey(): ByteArray
    fun sign(message: ByteArray): ByteArray
}

interface HostPinStore {
    fun pin(hostId: ByteArray, hostPub: ByteArray, hostName: String)
    fun lookup(hostId: ByteArray): Pair<ByteArray, String>?
    fun forget(hostId: ByteArray)
    fun forgetAll()
}

enum class ClientAuthState {
    Connecting,
    WaitingForMac,
    Code,
    Approved,
    Declined,
    Expired,
    TooManyAttempts,
    Failed
}

data class PairingUiState(
    val state: ClientAuthState = ClientAuthState.Connecting,
    val hostName: String = "",
    val hostAddress: String = "",
    val sasFormatted: String = "",
    val secondsLeft: Int = 60,
    val permission: Int = DevicePermission.VIEW_ONLY,
    val message: String = "",
    val showViewOnlyChip: Boolean = false
)

data class ClientAuthOutput(
    val framesToSend: List<ByteArray> = emptyList(),
    val ui: PairingUiState? = null,
    val configured: HandshakeReply.Config? = null,
    val abort: Boolean = false
)

/**
 * Tablet-side pairing / trusted-reconnect state machine (pure).
 */
class ClientAuthMachine(
    private val keys: DeviceKeyStore,
    private val pins: HostPinStore,
    private val deviceName: String,
    private val hostAddress: String,
    private val ephemeralFactory: () -> Pair<ByteArray, ByteArray> = {
        PairingCrypto.generateEphemeral()
    },
    private val nonceFactory: () -> ByteArray = { PairingCrypto.randomBytes(32) }
) {
    private var state = ClientAuthState.Connecting
    private var ephPriv: ByteArray? = null
    private var ephPub: ByteArray? = null
    private var nonceC: ByteArray? = null
    private var offer: AuthFrames.Offer? = null
    private var identPayload: ByteArray? = null
    private var transcript: ByteArray? = null
    private var sessionKey: ByteArray? = null
    private var permission: Int = DevicePermission.VIEW_ONLY
    private var helloSent = false
    private var macAuthenticated = false
    private var awaitingAuthOk = false

    fun start(hello: HelloMessage): ClientAuthOutput {
        val helloBytes = Handshake.encodeHello(hello.copy(version = 2))
        // Build IDENT with commitment to ephC.
        val (ephPriv, ephPub) = ephemeralFactory()
        this.ephPriv = ephPriv
        this.ephPub = ephPub
        val nonceC = nonceFactory()
        this.nonceC = nonceC
        val commit = PairingCrypto.commitment(
            keys.deviceId(),
            keys.publicKey(),
            nonceC,
            deviceName,
            ephPub
        )
        val ident = AuthFrames.Ident(
            keys.deviceId(),
            keys.publicKey(),
            nonceC,
            commit,
            deviceName
        )
        val payload = ident.encode()
        identPayload = payload
        helloSent = true
        state = ClientAuthState.WaitingForMac
        return ClientAuthOutput(
            framesToSend = listOf(
                helloBytes,
                AuthFrames.encode(AuthFrames.Frame(AuthFrames.Type.IDENT, payload))
            ),
            ui = PairingUiState(
                state = ClientAuthState.WaitingForMac,
                hostAddress = hostAddress,
                message = "Waiting for Mac…"
            )
        )
    }

    fun onControlFrame(frame: AuthFrames.Frame): ClientAuthOutput {
        return when (frame.type) {
            AuthFrames.Type.OFFER -> onOffer(frame.payload)
            AuthFrames.Type.CHALLENGE -> onChallenge(frame.payload)
            AuthFrames.Type.ACCEPT -> onAccept(frame.payload)
            AuthFrames.Type.AUTH_OK -> onAuthOk(frame.payload)
            AuthFrames.Type.PERMISSION_UPDATE -> {
                permission = frame.payload.firstOrNull()?.toInt()?.and(0xFF)
                    ?: DevicePermission.VIEW_ONLY
                ClientAuthOutput(
                    ui = PairingUiState(
                        state = ClientAuthState.Approved,
                        permission = permission,
                        showViewOnlyChip = permission == DevicePermission.VIEW_ONLY,
                        hostAddress = hostAddress,
                        hostName = offer?.hostName.orEmpty()
                    )
                )
            }
            AuthFrames.Type.SESSION_END -> {
                val reason = frame.payload.firstOrNull()?.toInt()?.and(0xFF) ?: 0
                val message = when (reason) {
                    2 -> "Removed from the Mac's trusted devices"
                    1 -> "Disconnected by the Mac"
                    else -> "Disconnected"
                }
                state = ClientAuthState.Failed
                ClientAuthOutput(
                    ui = PairingUiState(
                        state = ClientAuthState.Failed,
                        message = message
                    ),
                    abort = true
                )
            }
            else -> ClientAuthOutput()
        }
    }

    fun onHerr(code: Int): ClientAuthOutput {
        state = when (code) {
            AuthFrames.Herr.PAIRING_DENIED -> ClientAuthState.Declined
            AuthFrames.Herr.PAIRING_EXPIRED -> ClientAuthState.Expired
            AuthFrames.Herr.TOO_MANY_ATTEMPTS -> ClientAuthState.TooManyAttempts
            else -> ClientAuthState.Failed
        }
        return ClientAuthOutput(
            ui = PairingUiState(
                state = state,
                message = AuthFrames.herrMessage(code),
                hostAddress = hostAddress
            ),
            abort = true
        )
    }

    fun onHack(config: HandshakeReply.Config): ClientAuthOutput {
        if (!macAuthenticated) {
            return fail("HACK before Mac authentication")
        }
        state = ClientAuthState.Approved
        return ClientAuthOutput(
            configured = config,
            ui = PairingUiState(
                state = ClientAuthState.Approved,
                permission = permission,
                showViewOnlyChip = permission == DevicePermission.VIEW_ONLY,
                hostName = offer?.hostName.orEmpty(),
                hostAddress = hostAddress
            )
        )
    }

    fun cancel(): ClientAuthOutput {
        return ClientAuthOutput(
            framesToSend = listOf(
                AuthFrames.encode(
                    AuthFrames.Frame(AuthFrames.Type.ABORT, byteArrayOf(1))
                )
            ),
            abort = true,
            ui = PairingUiState(state = ClientAuthState.Failed, message = "Cancelled")
        )
    }

    val currentPermission: Int get() = permission

    private fun onOffer(payload: ByteArray): ClientAuthOutput {
        if (state != ClientAuthState.WaitingForMac) {
            return fail("OFFER out of state")
        }
        val offer = AuthFrames.Offer.decode(payload) ?: return fail("bad offer")
        val existing = pins.lookup(offer.hostId)
        if (existing != null && !existing.first.contentEquals(offer.hostPub)) {
            return fail("This is not the Mac you paired with")
        }
        this.offer = offer
        val ephPriv = ephPriv ?: return fail("no eph")
        val ephPub = ephPub ?: return fail("no eph")
        val identPayload = identPayload ?: return fail("no ident")
        val T = PairingCrypto.transcript(identPayload, payload, ephPub)
        val sigC = keys.sign(PairingCrypto.DEVICE_SIG + T)
        val z = PairingCrypto.ecdh(ephPriv, offer.ephH)
        val nonceC = nonceC ?: return fail("no nonce")
        val K = PairingCrypto.sessionKey(z, nonceC, offer.nonceH)
        val sas = PairingCrypto.sasDigits(T)
        this.transcript = T
        this.sessionKey = K
        state = ClientAuthState.Code
        val reveal = ephPub + sigC
        return ClientAuthOutput(
            framesToSend = listOf(
                AuthFrames.encode(AuthFrames.Frame(AuthFrames.Type.REVEAL, reveal))
            ),
            ui = PairingUiState(
                state = ClientAuthState.Code,
                hostName = offer.hostName,
                hostAddress = hostAddress,
                sasFormatted = PairingCrypto.formatSas(sas),
                secondsLeft = offer.ttlSec,
                message = "Enter this code on your Mac"
            )
        )
    }

    private fun onChallenge(payload: ByteArray): ClientAuthOutput {
        if (state != ClientAuthState.WaitingForMac) {
            return fail("CHALLENGE out of state")
        }
        val challenge = AuthFrames.Challenge.decode(payload) ?: return fail("bad challenge")
        val pinned = pins.lookup(challenge.hostId)
        if (pinned == null) {
            return fail("This is not the Mac you paired with")
        }
        val (hostPub, hostName) = pinned
        val nonceC = nonceC ?: return fail("no nonce")
        val message = PairingCrypto.HOST_REAUTH + nonceC + challenge.nonceH +
            keys.deviceId() + challenge.hostId
        if (!PairingCrypto.verify(hostPub, message, challenge.hostSig)) {
            return fail("This is not the Mac you paired with")
        }
        val proofMsg = PairingCrypto.DEVICE_REAUTH + nonceC + challenge.nonceH +
            keys.deviceId() + challenge.hostId
        val sig = keys.sign(proofMsg)
        offer = AuthFrames.Offer(
            challenge.hostId, hostPub, challenge.nonceH,
            ByteArray(65), 0, hostName
        )
        awaitingAuthOk = true
        return ClientAuthOutput(
            framesToSend = listOf(
                AuthFrames.encode(AuthFrames.Frame(AuthFrames.Type.PROOF, sig))
            ),
            ui = PairingUiState(
                state = ClientAuthState.WaitingForMac,
                hostName = hostName,
                hostAddress = hostAddress,
                message = "Reconnecting…"
            )
        )
    }

    private fun onAccept(payload: ByteArray): ClientAuthOutput {
        if (state != ClientAuthState.Code) {
            return fail("ACCEPT out of state")
        }
        val accept = AuthFrames.Accept.decode(payload) ?: return fail("bad accept")
        val T = transcript ?: return fail("no transcript")
        val K = sessionKey ?: return fail("no session key")
        val offer = offer ?: return fail("no offer")
        val expectedMac = PairingCrypto.acceptMac(
            K, T, accept.permission, accept.trusted
        )
        if (!expectedMac.contentEquals(accept.mac)) {
            return fail("MITM / bad MAC")
        }
        val hostMsg = PairingCrypto.HOST_SIG + T +
            byteArrayOf(accept.permission.toByte(), if (accept.trusted) 1 else 0)
        if (!PairingCrypto.verify(offer.hostPub, hostMsg, accept.hostSig)) {
            return fail("bad host signature")
        }
        permission = accept.permission
        if (accept.trusted) {
            val existing = pins.lookup(offer.hostId)
            if (existing != null) {
                if (!existing.first.contentEquals(offer.hostPub)) {
                    return fail("This is not the Mac you paired with")
                }
                // Never overwrite an existing pin.
            } else {
                pins.pin(offer.hostId, offer.hostPub, offer.hostName)
            }
        }
        macAuthenticated = true
        state = ClientAuthState.Approved
        return ClientAuthOutput(
            ui = PairingUiState(
                state = ClientAuthState.Approved,
                hostName = offer.hostName,
                hostAddress = hostAddress,
                permission = permission,
                showViewOnlyChip = permission == DevicePermission.VIEW_ONLY
            )
        )
    }

    private fun onAuthOk(payload: ByteArray): ClientAuthOutput {
        if (!awaitingAuthOk) {
            return fail("AUTH_OK before PROOF")
        }
        awaitingAuthOk = false
        if (payload.size >= 2) {
            permission = payload[0].toInt() and 0xFF
        }
        macAuthenticated = true
        state = ClientAuthState.Approved
        return ClientAuthOutput(
            ui = PairingUiState(
                state = ClientAuthState.Approved,
                permission = permission,
                showViewOnlyChip = permission == DevicePermission.VIEW_ONLY,
                hostName = offer?.hostName.orEmpty(),
                hostAddress = hostAddress
            )
        )
    }

    private fun fail(message: String): ClientAuthOutput {
        state = ClientAuthState.Failed
        return ClientAuthOutput(
            abort = true,
            ui = PairingUiState(
                state = ClientAuthState.Failed,
                message = message,
                hostAddress = hostAddress
            )
        )
    }
}
