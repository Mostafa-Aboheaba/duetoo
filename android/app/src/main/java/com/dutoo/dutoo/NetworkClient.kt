package com.dutoo.dutoo

import com.dutoo.dutoo.protocol.AuthFrames
import com.dutoo.dutoo.protocol.ClientAuthMachine
import com.dutoo.dutoo.protocol.DeviceKeyStore
import com.dutoo.dutoo.protocol.DevicePermission
import com.dutoo.dutoo.protocol.HostPinStore
import com.dutoo.dutoo.protocol.HostStreamParser
import com.dutoo.dutoo.protocol.PairingUiState
import com.dutoo.dutoo.protocol.PermissionPolicy
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * TCP client. Production call sites must pass Keystore + Prefs stores via
 * [com.dutoo.dutoo.protocol.NetworkClients.production]. Soft stores are test-only.
 */
class NetworkClient(
    private val hostAndPort: String,
    private val deviceKeys: DeviceKeyStore,
    private val hostPins: HostPinStore,
    private val deviceName: String
) {
    /** Expose store types for production-path assertions. */
    val deviceKeyStoreType: Class<out DeviceKeyStore> get() = deviceKeys.javaClass
    val hostPinStoreType: Class<out HostPinStore> get() = hostPins.javaClass

    private var socket: Socket? = null
    private var inputStream: DataInputStream? = null
    private var outputStream: DataOutputStream? = null
    private var auth: ClientAuthMachine? = null

    @Volatile
    private var isConnected = false

    @Volatile
    private var closed = false

    @Volatile
    var pairingUi: PairingUiState? = null
        private set

    suspend fun testConnection(): Boolean = withContext(Dispatchers.IO) {
        try {
            val (host, port) = parseHostPort()
            val testSocket = Socket()
            testSocket.connect(java.net.InetSocketAddress(host, port), 5000)
            testSocket.close()
            true
        } catch (e: Exception) {
            false
        }
    }

    suspend fun connect(
        hello: HelloMessage,
        onConfigured: (HandshakeReply.Config) -> Unit,
        onVideoFrame: (ByteArray) -> Unit,
        onPairingUi: (PairingUiState) -> Unit = {}
    ) = withContext(Dispatchers.IO) {
        val (host, port) = parseHostPort()

        val opened = Socket(host, port)
        if (closed) {
            opened.close()
            return@withContext
        }
        opened.tcpNoDelay = true
        val input = DataInputStream(opened.getInputStream())
        val output = DataOutputStream(opened.getOutputStream())
        synchronized(this) {
            if (closed) {
                opened.close()
                return@withContext
            }
            socket = opened
            inputStream = input
            outputStream = output
        }

        val machine = ClientAuthMachine(
            keys = deviceKeys,
            pins = hostPins,
            deviceName = deviceName,
            hostAddress = host
        )
        auth = machine
        val start = machine.start(hello.copy(version = 2))
        writeAll(start.framesToSend)
        start.ui?.let {
            pairingUi = it
            onPairingUi(it)
        }

        val parser = HostStreamParser()
        val chunk = ByteArray(64 * 1024)
        var configured = false
        while (!closed) {
            try {
                val count = inputStream!!.read(chunk)
                if (count < 0) break
                val demux = parser.append(chunk.copyOf(count))
                for (frame in demux.controlFrames) {
                    val out = machine.onControlFrame(frame)
                    writeAll(out.framesToSend)
                    out.ui?.let {
                        pairingUi = it
                        onPairingUi(it)
                    }
                    if (out.abort) {
                        disconnect()
                        return@withContext
                    }
                }
                when (val hs = demux.handshake) {
                    is HandshakeReply.Config -> {
                        val out = machine.onHack(hs)
                        out.ui?.let {
                            pairingUi = it
                            onPairingUi(it)
                        }
                        if (out.abort) {
                            disconnect()
                            return@withContext
                        }
                        if (!configured) {
                            configured = true
                            isConnected = true
                            onConfigured(hs)
                        }
                    }
                    is HandshakeReply.Error -> {
                        val out = machine.onHerr(hs.code)
                        out.ui?.let {
                            pairingUi = it
                            onPairingUi(it)
                        }
                        throw java.io.IOException(AuthFrames.herrMessage(hs.code))
                    }
                    null -> Unit
                }
                if (configured) {
                    for (video in demux.videoFrames) {
                        onVideoFrame(video)
                    }
                }
            } catch (e: Exception) {
                if (isConnected && !closed) {
                    throw e
                }
                break
            }
        }
    }

    private fun writeAll(frames: List<ByteArray>) {
        val out = outputStream ?: return
        for (frame in frames) {
            out.write(frame)
        }
        out.flush()
    }

    fun writeTouch(event: TouchEvent) {
        if (!isConnected || closed || outputStream == null) return
        val permission = auth?.currentPermission ?: DevicePermission.VIEW_ONLY
        if (!PermissionPolicy.shouldSendTouches(permission)) return

        try {
            val buffer = ByteBuffer.allocate(13)
            buffer.order(ByteOrder.BIG_ENDIAN)

            buffer.put(
                when (event.type) {
                    TouchEventType.DOWN -> 0
                    TouchEventType.MOVE -> 1
                    TouchEventType.UP -> 2
                    TouchEventType.SCROLL -> 3
                }
            )

            buffer.putFloat(event.x)
            buffer.putFloat(event.y)
            buffer.putFloat(event.pressure)

            outputStream?.write(buffer.array())
            outputStream?.flush()
        } catch (e: Exception) {
            // Ignore send errors
        }
    }

    @Synchronized
    fun disconnect() {
        closed = true
        isConnected = false

        try {
            inputStream?.close()
            outputStream?.close()
            socket?.close()
        } catch (_: Exception) {
            // Ignore close errors — disconnect is idempotent.
        }

        socket = null
        inputStream = null
        outputStream = null
    }

    private fun parseHostPort(): Pair<String, Int> {
        val parts = hostAndPort.split(":")
        val host = parts[0]
        val port = if (parts.size > 1) parts[1].toIntOrNull() ?: 7100 else 7100
        return Pair(host, port)
    }
}
