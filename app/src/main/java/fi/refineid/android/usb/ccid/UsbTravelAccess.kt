// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.usb.ccid

import fi.refineid.android.core.CanSubmission
import fi.refineid.android.core.TravelReadAccess
import fi.refineid.android.core.TravelResult

/**
 * One uninterrupted USB insertion. A successful eID open or a verified travel read
 * may supply the CAN. A travel read never primes an eID or grants access to data.
 * A fresh scan still needs approval and reads only the selected fields.
 */
internal class UsbTravelAccess(
    monitorsRemoval: Boolean,
    private val inserted: () -> Boolean,
) {
    @Volatile
    var monitorsRemoval = monitorsRemoval
        private set

    private var generation = Any()
    private var entry: CanSubmission? = null
    private var issuer: String? = null
    private var type: String? = null
    private var number: String? = null

    val available: Boolean
        get() = synchronized(this) { inserted() && entry != null }

    @Synchronized
    fun checkout(): Read = Read(generation)

    @Synchronized
    fun clear() {
        generation = Any()
        entry?.close()
        entry = null
        issuer = null
        type = null
        number = null
    }

    /** Retire pending deliveries and allow only fresh, one-shot reads after a listener failure. */
    @Synchronized
    fun monitoringLost() {
        clear()
        monitorsRemoval = false
    }

    private fun compatible(
        known: String?,
        selected: String?,
    ): Boolean = known == null || selected == null || known == selected

    private fun sameDocument(read: TravelResult): Boolean =
        compatible(issuer, read.issuingCountry) &&
            compatible(type, read.documentType) &&
            compatible(number, read.documentNumber)

    /** Captured before enqueuing the read. Forgetting also retires work already on the wire. */
    inner class Read(
        private val token: Any,
    ) : TravelReadAccess {
        private fun current() = generation === token && inserted()

        fun live() = synchronized(this@UsbTravelAccess) { current() }

        fun fallback(): ByteArray? = synchronized(this@UsbTravelAccess) { if (current()) entry?.copyBytes() else null }

        fun rememberIdentity(candidate: ByteArray): Boolean =
            synchronized(this@UsbTravelAccess) {
                current() && (!monitorsRemoval || remember(candidate))
            }

        override fun accept(
            candidate: ByteArray,
            read: TravelResult,
        ): Boolean =
            synchronized(this@UsbTravelAccess) {
                if (!current()) return false
                // Polling can miss a swap between reads. Never retain identifiers or access there.
                if (!monitorsRemoval) return CanSubmission.isCompleteBytes(candidate)
                // Check every selected identifier without widening the holder's disclosure.
                if (!sameDocument(read)) {
                    clear()
                    return false
                }
                if (!remember(candidate)) return false
                issuer = read.issuingCountry ?: issuer
                type = read.documentType ?: type
                number = read.documentNumber ?: number
                true
            }

        private fun remember(candidate: ByteArray): Boolean {
            if (!CanSubmission.isCompleteBytes(candidate)) {
                clear()
                return false
            }
            entry?.close()
            entry = CanSubmission.fromOwnedBytes(candidate.copyOf())
            return true
        }

        override fun reject() {
            synchronized(this@UsbTravelAccess) {
                if (generation === token) clear()
            }
        }
    }
}
