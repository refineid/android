// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

import java.nio.BufferUnderflowException
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean

/** RAPP v26.12.28 section 9.4. The native output has the same disclosure boundary. */
internal class TravelFields(
    val mask: Int,
) {
    init {
        require(mask in 1..ALL)
    }

    val portrait get() = mask and PORTRAIT != 0
    val signature get() = mask and SIGNATURE != 0
    val name get() = mask and NAME != 0
    val number get() = mask and NUMBER != 0

    companion object {
        const val PORTRAIT = 1
        const val SIGNATURE = 2
        const val NAME = 4
        const val NUMBER = 8
        const val IMAGES = PORTRAIT or SIGNATURE
        const val ALL = IMAGES or NAME or NUMBER
    }
}

internal class TravelResult private constructor(
    val portrait: ByteArray?,
    val signature: ByteArray?,
    val name: String?,
    val number: String?,
) : AutoCloseable {
    override fun close() {
        portrait?.fill(0)
        signature?.fill(0)
    }

    companion object {
        private fun ByteBuffer.field(allowed: Boolean): ByteArray? {
            val size = short.toUShort().toInt()
            if (size == 0) return null
            require(allowed && size <= remaining())
            return ByteArray(size).also { get(it) }
        }

        fun decode(
            bytes: ByteArray,
            fields: TravelFields,
        ): TravelResult? =
            try {
                with(ByteBuffer.wrap(bytes)) {
                    val result =
                        TravelResult(
                            field(fields.portrait),
                            field(fields.signature),
                            field(fields.name)?.decodeToString(),
                            field(fields.number)?.decodeToString(),
                        )
                    require(!hasRemaining())
                    require(!fields.portrait || result.portrait != null)
                    require(!fields.name || !result.name.isNullOrBlank())
                    require(!fields.number || !result.number.isNullOrBlank())
                    result
                }
            } catch (_: BufferUnderflowException) {
                null
            } catch (_: IllegalArgumentException) {
                null
            } finally {
                bytes.fill(0)
            }
    }
}

/** JNI calls this on the transport owner thread, including for USB. */
internal class TravelObserver(
    private val current: () -> Boolean = { true },
    private val failed: () -> Unit = {},
    private val update: (Int, Int) -> Boolean,
) {
    private var last = -1

    fun isLive(): Boolean = current()

    fun validationFailed() = failed()

    fun progress(
        accepted: Int,
        total: Int,
    ): Boolean {
        if (!isLive()) return false
        val percent = (accepted.toLong() * FULL_PERCENT / total).toInt()
        if (percent == last) return true
        last = percent
        return update(accepted, total)
    }

    companion object {
        const val FULL_PERCENT = 100
    }
}

internal object NativeTravel {
    private const val VALIDATION_FAILED: Byte = 1

    fun read(
        can: ByteArray,
        identity: AuthenticationCardIdentity?,
        fields: TravelFields,
        exchange: NativeBlockExchange?,
        observer: TravelObserver,
    ): TravelResult? =
        try {
            if (!NativeCore.isLoaded) return null
            val bytes = readTravelNative(can, identity?.fingerprint(), fields.mask, exchange, observer)
            if (bytes.size == 1 && bytes.first() == VALIDATION_FAILED) observer.validationFailed()
            TravelResult.decode(bytes, fields)
        } catch (_: LinkageError) {
            null
        } finally {
            can.fill(0)
        }

    @JvmStatic
    private external fun readTravelNative(
        can: ByteArray,
        fingerprint: ByteArray?,
        fields: Int,
        exchange: Any?,
        observer: Any,
    ): ByteArray
}

/** One UI or remote approval, consumed once and cancellable during the read. */
internal class TravelScan(
    val identity: AuthenticationCardIdentity?,
    private val fields: TravelFields,
    private val entry: CanSubmission?,
    val onDetected: () -> Unit,
    private val onProgress: (Int, Int) -> Boolean,
    private val isAuthorized: () -> Boolean = { true },
    private val onInvalid: () -> Unit = {},
    private val onResult: (TravelResult?) -> Unit,
) : AutoCloseable {
    private val started = AtomicBoolean()
    private val cancelled = AtomicBoolean()

    val consumed: Boolean get() = started.get() || cancelled.get()

    fun run(
        exchange: NativeBlockExchange?,
        fallback: () -> ByteArray?,
        current: () -> Boolean,
    ) {
        if (!started.compareAndSet(false, true)) return

        fun live() = !cancelled.get() && current() && isAuthorized()
        if (!live()) return finish(null)
        if (exchange == null) onDetected()
        val can = entry?.copyBytes() ?: if (entry == null) fallback() else null
        entry?.close()
        val result =
            can?.let {
                NativeTravel.read(
                    it,
                    identity,
                    fields,
                    exchange,
                    TravelObserver(::live, onInvalid, onProgress),
                )
            }
        if (live()) {
            finish(result)
        } else {
            result?.close()
            finish(null)
        }
    }

    fun finish(result: TravelResult?) {
        entry?.close()
        if (cancelled.compareAndSet(false, true)) onResult(result) else result?.close()
    }

    override fun close() {
        cancelled.set(true)
        entry?.close()
    }
}
