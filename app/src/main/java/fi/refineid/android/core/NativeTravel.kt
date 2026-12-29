// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

import java.nio.BufferUnderflowException
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean

/** RAPP v26.12.29 section 9.4. The native output has the same disclosure boundary. */
internal class TravelFields(
    val mask: Int,
) {
    init {
        require(mask in 1..ALL)
    }

    val portrait get() = mask and PORTRAIT != 0
    val signature get() = mask and SIGNATURE != 0
    val surname get() = mask and SURNAME != 0
    val givenNames get() = mask and GIVEN_NAMES != 0
    val dateOfBirth get() = mask and DATE_OF_BIRTH != 0
    val sex get() = mask and SEX != 0
    val personalNumber get() = mask and PERSONAL_NUMBER != 0
    val nationality get() = mask and NATIONALITY != 0
    val issuingCountry get() = mask and ISSUING_COUNTRY != 0
    val documentType get() = mask and DOCUMENT_TYPE != 0
    val documentNumber get() = mask and DOCUMENT_NUMBER != 0
    val dateOfExpiry get() = mask and DATE_OF_EXPIRY != 0

    companion object {
        const val PORTRAIT = 1
        const val SIGNATURE = 2
        const val SURNAME = 4
        const val GIVEN_NAMES = 8
        const val DATE_OF_BIRTH = 16
        const val SEX = 32
        const val PERSONAL_NUMBER = 64
        const val NATIONALITY = 128
        const val ISSUING_COUNTRY = 256
        const val DOCUMENT_TYPE = 512
        const val DOCUMENT_NUMBER = 1024
        const val DATE_OF_EXPIRY = 2048
        const val IMAGES = PORTRAIT or SIGNATURE
        const val ALL = 4095
        const val DETAILS = ALL xor IMAGES
        const val BINDING = DOCUMENT_TYPE or ISSUING_COUNTRY or DOCUMENT_NUMBER
    }
}

internal class TravelResult private constructor(
    val portrait: ByteArray?,
    val signature: ByteArray?,
    val surname: String?,
    val givenNames: String?,
    val dateOfBirth: String?,
    val sex: String?,
    val personalNumber: String?,
    val nationality: String?,
    val issuingCountry: String?,
    val documentType: String?,
    val documentNumber: String?,
    val dateOfExpiry: String?,
) : AutoCloseable {
    /** The only fields retained to match a later read, independent of any names and image buffers. */
    class Binding(
        private val issuer: String,
        private val type: String,
        private val number: String,
    ) {
        fun matches(read: TravelResult) =
            issuer == read.issuingCountry && type == read.documentType && number == read.documentNumber
    }

    fun binding(): Binding? {
        return Binding(issuingCountry ?: return null, documentType ?: return null, documentNumber ?: return null)
    }

    val displayName: String? get() = surname?.let { listOfNotNull(it, givenNames).joinToString(" ") }

    override fun close() {
        portrait?.fill(0)
        signature?.fill(0)
    }

    companion object {
        private const val IMAGE_LIMIT = 1_048_576
        private const val TEXT_LIMIT = 39

        private fun ByteBuffer.field(
            allowed: Boolean,
            required: Boolean,
            limit: Int,
        ): ByteArray? {
            val size = int
            if (size == 0) {
                require(!required)
                return null
            }
            require(allowed && size in 1..limit && size <= remaining())
            return ByteArray(size).also { get(it) }
        }

        private fun ByteBuffer.text(
            allowed: Boolean,
            optional: Boolean = false,
        ): String? {
            val value = field(allowed, allowed && !optional, TEXT_LIMIT) ?: return null
            return try {
                require(value.all { it.toInt().toChar() in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -+" })
                value.decodeToString().also { require(it.isNotBlank()) }
            } finally {
                value.fill(0)
            }
        }

        fun decode(
            bytes: ByteArray,
            fields: TravelFields,
        ): TravelResult? {
            var portrait: ByteArray? = null
            var signature: ByteArray? = null
            return try {
                with(ByteBuffer.wrap(bytes)) {
                    portrait = field(fields.portrait, fields.portrait, IMAGE_LIMIT)
                    signature = field(fields.signature, false, IMAGE_LIMIT)
                    val result =
                        TravelResult(
                            portrait,
                            signature,
                            text(fields.surname),
                            text(fields.givenNames, optional = true),
                            text(fields.dateOfBirth),
                            text(fields.sex),
                            text(fields.personalNumber, optional = true),
                            text(fields.nationality),
                            text(fields.issuingCountry),
                            text(fields.documentType),
                            text(fields.documentNumber),
                            text(fields.dateOfExpiry),
                        )
                    require(!hasRemaining())
                    portrait = null
                    signature = null
                    result
                }
            } catch (_: BufferUnderflowException) {
                null
            } catch (_: IllegalArgumentException) {
                null
            } finally {
                portrait?.fill(0)
                signature?.fill(0)
                bytes.fill(0)
            }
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

    fun referenceDate(): Int {
        val today = java.time.LocalDate.now()
        return today.format(java.time.format.DateTimeFormatter.BASIC_ISO_DATE).toInt()
    }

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
