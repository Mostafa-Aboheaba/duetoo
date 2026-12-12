package com.dutoo.dutoo.protocol

import com.dutoo.dutoo.Handshake
import com.dutoo.dutoo.HandshakeReply

/**
 * Demux VIDF, DAUT, HACK and HERR from one TCP byte stream.
 * Bad magic is skipped one byte at a time.
 */
class HostStreamParser {
    private var data = ByteArray(0)

    data class Result(
        val videoFrames: List<ByteArray> = emptyList(),
        val controlFrames: List<AuthFrames.Frame> = emptyList(),
        val handshake: HandshakeReply? = null
    )

    fun append(chunk: ByteArray): Result {
        if (chunk.isEmpty()) return Result()
        data += chunk
        val video = ArrayList<ByteArray>()
        val control = ArrayList<AuthFrames.Frame>()
        var handshake: HandshakeReply? = null
        while (true) {
            if (data.size < 4) break
            val magic = readU32(0)
            when (magic) {
                VIDF -> {
                    if (data.size < 8) break
                    val size = readU32(4)
                    if (size <= 0 || size > MAX_FRAME) {
                        data = data.copyOfRange(1, data.size)
                        continue
                    }
                    val end = 8 + size
                    if (data.size < end) break
                    video.add(data.copyOfRange(8, end))
                    data = data.copyOfRange(end, data.size)
                }
                AuthFrames.MAGIC -> {
                    when (val decoded = AuthFrames.decode(data)) {
                        AuthFrames.Decode.NeedMore -> break
                        AuthFrames.Decode.Reject -> {
                            data = data.copyOfRange(1, data.size)
                        }
                        is AuthFrames.Decode.Ok -> {
                            control.add(decoded.frame)
                            data = data.copyOfRange(decoded.consumed, data.size)
                        }
                    }
                }
                HACK -> {
                    if (data.size < 13) break
                    handshake = Handshake.decodeReply(data.copyOfRange(0, 13))
                    data = data.copyOfRange(13, data.size)
                }
                HERR -> {
                    if (data.size < 8) break
                    handshake = Handshake.decodeReply(data.copyOfRange(0, 8))
                    data = data.copyOfRange(8, data.size)
                }
                else -> data = data.copyOfRange(1, data.size)
            }
        }
        return Result(video, control, handshake)
    }

    private fun readU32(offset: Int): Int {
        return ((data[offset].toInt() and 0xFF) shl 24) or
            ((data[offset + 1].toInt() and 0xFF) shl 16) or
            ((data[offset + 2].toInt() and 0xFF) shl 8) or
            (data[offset + 3].toInt() and 0xFF)
    }

    private companion object {
        const val VIDF = 0x56494446
        const val HACK = 0x4841434B
        const val HERR = 0x48455252
        const val MAX_FRAME = 10_000_000
    }
}
