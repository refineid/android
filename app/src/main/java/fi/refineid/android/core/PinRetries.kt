// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

/** ISO 7816-4 section 5.1.3, the counter of SW 63Cx. Null denotes an unknown counter. */
@JvmInline
internal value class PinRetries(
    val count: Int,
) : Comparable<PinRetries> {
    init {
        require(count in 0..MAX_PIN_RETRIES)
    }

    override fun compareTo(other: PinRetries) = count.compareTo(other.count)

    val blocked get() = count == 0
    val lastAttempt get() = count == 1

    /** The phone may offer another attempt only when at least one will remain. */
    fun canRetry(limit: PinRetries = fineidLimit) = count >= MINIMUM_REMAINING_ATTEMPTS && this <= limit

    /** At zero Core can ask the card for a definitive blocked answer without spending a try. */
    fun matchesFloor(scheme: NativePinReferenceScheme) = blocked || canRetry(scheme.pinTryLimit())

    companion object {
        val exhausted = PinRetries(0)
        val fineidLimit = PinRetries(FINEID_PIN_TRY_LIMIT)

        fun fromCounter(value: Int): PinRetries? = if (value in 0..MAX_PIN_RETRIES) PinRetries(value) else null

        /** Native verification and signing report a blocked PIN using a separate tag. */
        fun afterWrongPin(value: Int): PinRetries? = fromCounter(value)?.takeUnless { it.blocked }
    }
}
