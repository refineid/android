// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

import fi.refineid.android.diagnostics.AppTrace
import uniffi.refineid_rapp.RappTravelField
import java.nio.BufferUnderflowException
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** Only Core assigns RAPP section 9.4 wire bits. */
internal data class TravelFields(
    val mask: Int,
) {
    init {
        require(mask != 0 && mask and ALL == mask)
    }

    constructor(field: RappTravelField) : this(field.value.toInt())

    operator fun contains(other: TravelFields) = mask and other.mask == other.mask

    private operator fun contains(field: RappTravelField) = mask and field.value.toInt() != 0

    val portrait get() = RappTravelField.PORTRAIT in this
    val signature get() = RappTravelField.SIGNATURE in this
    val surname get() = RappTravelField.SURNAME in this
    val givenNames get() = RappTravelField.GIVEN_NAMES in this
    val dateOfBirth get() = RappTravelField.DATE_OF_BIRTH in this
    val sex get() = RappTravelField.SEX in this
    val personalNumber get() = RappTravelField.PERSONAL_NUMBER in this
    val nationality get() = RappTravelField.NATIONALITY in this
    val issuingCountry get() = RappTravelField.ISSUING_COUNTRY in this
    val documentType get() = RappTravelField.DOCUMENT_TYPE in this
    val documentNumber get() = RappTravelField.DOCUMENT_NUMBER in this
    val dateOfExpiry get() = RappTravelField.DATE_OF_EXPIRY in this

    val hasBinding get() = mask and BINDING == BINDING

    /** Local read mode followed by the JNI reply slots, independent of wire bit values. */
    fun readerRequest(localCard: Boolean): BooleanArray {
        require(!localCard || this == text)
        return booleanArrayOf(
            localCard,
            portrait,
            signature,
            surname,
            givenNames,
            dateOfBirth,
            sex,
            personalNumber,
            nationality,
            issuingCountry,
            documentType,
            documentNumber,
            dateOfExpiry,
        )
    }

    companion object {
        val ALL = RappTravelField.entries.fold(0) { bits, field -> bits or field.value.toInt() }
        val PORTRAIT = RappTravelField.PORTRAIT.value.toInt()
        val SIGNATURE = RappTravelField.SIGNATURE.value.toInt()
        val IMAGES = PORTRAIT or SIGNATURE
        val DETAILS = ALL and IMAGES.inv()
        val BINDING =
            RappTravelField.DOCUMENT_TYPE.value.toInt() or
                RappTravelField.ISSUING_COUNTRY.value.toInt() or
                RappTravelField.DOCUMENT_NUMBER.value.toInt()

        val text = TravelFields(DETAILS)
        val complete = TravelFields(ALL)
        val boundPortrait = TravelFields(BINDING or PORTRAIT)
        val boundSignature = TravelFields(BINDING or SIGNATURE)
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
    verifiedCount: Int? = null,
    val signatureAbsent: Boolean = false,
    private val verifiedIdentity: AuthenticationCardIdentity? = null,
    private val verifiedFields: TravelFields? = null,
) : AutoCloseable {
    val boundToCard: Boolean get() = verifiedIdentity != null

    /** A final observed byte count matching exactly the verified foreground files. */
    var verifiedCount = verifiedCount
        private set

    fun invalidateCount() {
        verifiedCount = null
    }

    /** The only fields retained to match a later read, independent of any names and image buffers. */
    class Binding(
        private val issuer: String,
        private val type: String,
        private val number: String,
    ) {
        fun matches(read: TravelResult) =
            issuer == read.issuingCountry && type == read.documentType && number == read.documentNumber

        /** Only the original encoded image and its complete chip count survive the request. */
        inner class Image(
            read: TravelResult,
            val total: Int,
        ) : AutoCloseable {
            init {
                require(matches(read) && total > 0)
                require((read.portrait != null) != (read.signature != null))
            }

            private val portrait = read.portrait?.copyOf()
            private val signature = read.signature?.copyOf()

            fun copyForDelivery() =
                TravelResult(
                    portrait = portrait?.copyOf(),
                    signature = signature?.copyOf(),
                    surname = null,
                    givenNames = null,
                    dateOfBirth = null,
                    sex = null,
                    personalNumber = null,
                    nationality = null,
                    issuingCountry = issuer,
                    documentType = type,
                    documentNumber = number,
                    dateOfExpiry = null,
                )

            override fun close() {
                portrait?.fill(0)
                signature?.fill(0)
            }
        }
    }

    fun selectPassport(fields: TravelFields): TravelResult? {
        if (verifiedIdentity != null || documentType != "TD3") return null
        return project(fields)
    }

    /** Only the exact authentication leaf checked on the same channel as DG1 can select a card. */
    fun selectCard(
        identity: AuthenticationCardIdentity,
        fields: TravelFields,
    ): TravelResult? {
        if (verifiedIdentity != identity || documentType != "TD1" || binding() == null) return null
        val verified = verifiedFields ?: return null
        if (fields !in verified) return null
        return project(fields)
    }

    /** Project only the requested fields. Delivery owns and erases its own image buffers. */
    private fun project(fields: TravelFields): TravelResult? {
        if (verifiedCount == null) return null
        if (fields.portrait && portrait == null) return null
        if (fields.signature && signature == null && !signatureAbsent) return null
        return TravelResult(
            portrait = portrait?.takeIf { fields.portrait }?.copyOf(),
            signature = signature?.takeIf { fields.signature }?.copyOf(),
            surname = surname.takeIf { fields.surname },
            givenNames = givenNames.takeIf { fields.givenNames },
            dateOfBirth = dateOfBirth.takeIf { fields.dateOfBirth },
            sex = sex.takeIf { fields.sex },
            personalNumber = personalNumber.takeIf { fields.personalNumber },
            nationality = nationality.takeIf { fields.nationality },
            issuingCountry = issuingCountry.takeIf { fields.issuingCountry },
            documentType = documentType.takeIf { fields.documentType },
            documentNumber = documentNumber.takeIf { fields.documentNumber },
            dateOfExpiry = dateOfExpiry.takeIf { fields.dateOfExpiry },
            signatureAbsent = fields == TravelFields.text && signatureAbsent,
        )
    }

    fun binding(): Binding? {
        return Binding(issuingCountry ?: return null, documentType ?: return null, documentNumber ?: return null)
    }

    val displayName: String? get() = surname?.let { listOfNotNull(it, givenNames).joinToString(" ") }

    override fun close() {
        invalidateCount()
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

        private enum class Reply { SELECTED, PASSPORT, LOCAL_CARD, BOUND }

        fun decode(
            bytes: ByteArray,
            fields: TravelFields,
        ): TravelResult? = decode(bytes, fields, Reply.SELECTED)

        /** Native code compared this identity on the PACE channel before reading the travel files. */
        fun decodeCard(
            bytes: ByteArray,
            identity: AuthenticationCardIdentity,
            fields: TravelFields,
            automatic: Boolean,
        ): TravelResult? {
            val selection = if (automatic) TravelFields.complete else fields
            val reply = if (automatic) Reply.LOCAL_CARD else Reply.BOUND
            val result = decode(bytes, selection, reply, identity) ?: return null
            if (!automatic || (result.portrait == null && result.signature == null)) return result
            if (result.documentType == "TD1" && result.issuingCountry == "FIN") return result
            result.close()
            return null
        }

        fun decodePassport(
            bytes: ByteArray,
            extended: Boolean,
        ): TravelResult? {
            val fields = if (extended) TravelFields.complete else TravelFields.text
            val result = decode(bytes, fields, Reply.PASSPORT) ?: return null
            val hasImages = result.portrait != null || result.signature != null
            if (result.documentType == "TD3" && (!hasImages || result.issuingCountry == "FIN")) return result
            result.close()
            return null
        }

        private fun decode(
            bytes: ByteArray,
            fields: TravelFields,
            reply: Reply,
            identity: AuthenticationCardIdentity? = null,
        ): TravelResult? {
            var portrait: ByteArray? = null
            var signature: ByteArray? = null
            return try {
                with(ByteBuffer.wrap(bytes)) {
                    val count = if (reply != Reply.SELECTED) int.also { require(it >= 0) }.takeIf { it > 0 } else null
                    val foreground = reply == Reply.PASSPORT || reply == Reply.LOCAL_CARD
                    val inventory = foreground || fields == TravelFields.text
                    val absent = inventory && get().also { require(it.toInt() in 0..1) }.toInt() == 1
                    portrait = field(fields.portrait, fields.portrait && !foreground, IMAGE_LIMIT)
                    signature = field(fields.signature, false, IMAGE_LIMIT)
                    require(!absent || signature == null)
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
                            verifiedCount = count,
                            signatureAbsent = absent,
                            verifiedIdentity = identity,
                            verifiedFields = fields,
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

internal enum class TravelReadFailure { NO_SLOT, RETIRED, NO_ACCESS, BRIDGE, OPEN, BINDING, READ, VALIDATION }

internal object NativeTravel {
    private const val VALIDATION_FAILED: Byte = 1
    private const val OPEN_FAILED: Byte = 2
    private const val BINDING_FAILED: Byte = 3
    private const val READ_FAILED: Byte = 4

    fun read(
        can: ByteArray,
        identity: AuthenticationCardIdentity?,
        fields: TravelFields,
        exchange: NativeBlockExchange?,
        observer: TravelObserver,
        localCardDetails: Boolean,
    ): TravelResult? =
        try {
            if (!NativeCore.isLoaded) {
                AppTrace.travelReadFailed(TravelReadFailure.BRIDGE)
                return null
            }
            val local = localCardDetails && exchange != null && identity != null && fields == TravelFields.text
            val bytes = readTravelNative(can, identity?.fingerprint(), fields.readerRequest(local), exchange, observer)
            if (bytes.size <= 1) {
                val stage =
                    when (bytes.singleOrNull()) {
                        VALIDATION_FAILED -> TravelReadFailure.VALIDATION.also { observer.validationFailed() }
                        OPEN_FAILED -> TravelReadFailure.OPEN
                        BINDING_FAILED -> TravelReadFailure.BINDING
                        READ_FAILED -> TravelReadFailure.READ
                        else -> TravelReadFailure.BRIDGE
                    }
                AppTrace.travelReadFailed(stage)
                return null
            }
            val result =
                if (identity != null) {
                    TravelResult.decodeCard(bytes, identity, fields, local)
                } else {
                    TravelResult.decode(bytes, fields)
                }
            result.also {
                if (it == null) {
                    observer.validationFailed()
                    AppTrace.travelReadFailed(TravelReadFailure.VALIDATION)
                }
            }
        } catch (_: LinkageError) {
            AppTrace.travelReadFailed(TravelReadFailure.BRIDGE)
            null
        } finally {
            can.fill(0)
        }

    /** Core rejects non-opaque or incomplete rasters without writing to the display copy. */
    fun maskPortrait(
        pixels: IntArray,
        width: Int,
        height: Int,
    ): Boolean = NativeCore.isLoaded && maskPortraitNative(pixels, width, height)

    @JvmStatic
    private external fun maskPortraitNative(
        pixels: IntArray,
        width: Int,
        height: Int,
    ): Boolean

    @JvmStatic
    private external fun readTravelNative(
        can: ByteArray,
        fingerprint: ByteArray?,
        request: BooleanArray,
        exchange: Any?,
        observer: Any,
    ): ByteArray
}

/** Reader-owned access is offered only after the current scan has been authorized. */
internal interface TravelReadAccess {
    fun accept(
        candidate: ByteArray,
        read: TravelResult,
    ): Boolean

    fun reject()
}

/** A checked USB read may prime its own insertion only when the view accepts the complete result. */
internal class TravelReadConfirmation(
    private val current: () -> Boolean = { true },
    private val access: TravelReadAccess? = null,
    candidate: CanSubmission? = null,
    private val onInvalid: () -> Unit = {},
) : AutoCloseable {
    private val pending = AtomicReference(candidate)

    fun confirm(read: TravelResult): Boolean {
        if (!current()) return false
        if (access == null) return true
        val bytes = pending.getAndSet(null)?.transfer() ?: return false
        return try {
            when {
                !access.accept(bytes, read) -> {
                    onInvalid()
                    false
                }

                current() -> {
                    true
                }

                else -> {
                    // A revocation racing acceptance must not leave the candidate installed.
                    access.reject()
                    false
                }
            }
        } finally {
            bytes.fill(0)
        }
    }

    override fun close() {
        pending.getAndSet(null)?.close()
    }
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
    val localCardDetails: Boolean = false,
    private val onResult: (TravelResult?, TravelReadConfirmation) -> Unit,
) : AutoCloseable {
    private val started = AtomicBoolean()
    private val cancelled = AtomicBoolean()

    @Volatile
    private var completion: TravelReadConfirmation? = null

    val consumed: Boolean get() = started.get() || cancelled.get()

    fun run(
        exchange: NativeBlockExchange?,
        fallback: () -> ByteArray?,
        access: TravelReadAccess? = null,
        extendedNfc: Boolean = false,
        current: () -> Boolean,
    ) {
        if (!started.compareAndSet(false, true)) return

        fun live() = !cancelled.get() && current() && isAuthorized()
        if (!live()) return unavailable(TravelReadFailure.RETIRED)
        if (exchange == null) onDetected()
        val can = entry?.copyBytes() ?: if (entry == null) fallback() else null
        entry?.close()
        if (can == null) return unavailable(TravelReadFailure.NO_ACCESS)
        try {
            var invalid = false
            val observer =
                TravelObserver(::live, {
                    invalid = true
                    onInvalid()
                }, onProgress)
            val result =
                NativeTravel.read(
                    if (access == null) can else can.copyOf(),
                    identity,
                    fields,
                    exchange,
                    observer,
                    localCardDetails = localCardDetails && extendedNfc && access == null,
                )
            when {
                !live() -> {
                    result?.close()
                    finish(null)
                }

                result == null -> {
                    // Bad document data does not invalidate independently verified access.
                    if (!invalid) access?.reject()
                    finish(null)
                }

                else -> {
                    val confirmation =
                        TravelReadConfirmation(
                            current = { current() && isAuthorized() },
                            access = access,
                            candidate = access?.let { CanSubmission.fromOwnedBytes(can.copyOf()) },
                            onInvalid = onInvalid,
                        )
                    completion = confirmation
                    finish(result, confirmation)
                }
            }
        } finally {
            can.fill(0)
        }
    }

    fun unavailable(reason: TravelReadFailure) {
        AppTrace.travelReadFailed(reason)
        finish(null)
    }

    fun finish(
        result: TravelResult?,
        confirmation: TravelReadConfirmation = TravelReadConfirmation(),
    ) {
        entry?.close()
        if (cancelled.compareAndSet(false, true)) {
            onResult(result, confirmation)
        } else {
            confirmation.close()
            result?.close()
        }
    }

    override fun close() {
        cancelled.set(true)
        completion?.close()
        entry?.close()
    }
}
