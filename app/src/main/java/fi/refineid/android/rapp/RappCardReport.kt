// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.usb.ReaderConnectionStatus
import fi.refineid.android.usb.UsbReaderSnapshot
import uniffi.refineid_rapp.RappCardReader
import uniffi.refineid_rapp.RappSigningAvailability

/** USB insertion or NFC registration. Lifting a registered NFC card is not a new registration. */
internal sealed interface RappCardRoute {
    data class Usb(
        val generation: Int,
        val ready: Boolean,
    ) : RappCardRoute

    data class Nfc(
        val registration: Long,
    ) : RappCardRoute
}

/**
 * What `card.status` says on a session (RAPP v26.12.29 section 8.4 item 1):
 * the card this phone holds, and whether a card reader is connected to it.
 * A session is sent one right after `session.ready` and another whenever
 * either part changes.
 */
internal data class RappCardReport(
    val card: RappOfferedCard,
    val reader: RappCardReader,
    val travel: Boolean = false,
) {
    val signing: RappSigningAvailability
        get() = (card as? RappOfferedCard.Present)?.signing ?: RappSigningAvailability.UNAVAILABLE

    val identity by lazy { certificateWire()?.let(AuthenticationCardIdentity::of) }

    /** The authentication certificate the report names, in its wire form; null while no card is held. */
    fun certificateWire(): ByteArray? = (card as? RappOfferedCard.Present)?.certificate?.toWire()

    companion object {
        /**
         * Whether a card reader is connected to the phone, as the USB reader
         * controller last published it: any CCID reader, with or without a
         * card in it or the app's permission to use it. A phone reading
         * cards only over NFC has none.
         */
        fun readerOf(usb: UsbReaderSnapshot): RappCardReader =
            if (usb.status == ReaderConnectionStatus.NOT_CONNECTED) RappCardReader.ABSENT else RappCardReader.ATTACHED
    }
}

/**
 * RAPP section 8.4: a reader change ends the signing selection immediately.
 * The phone can still confirm the same authentication certificate through
 * the other reader while it checks that reader's signing eligibility.
 */
internal class RappReaderChange(
    private val from: RappCardRoute,
    private val to: RappCardRoute,
    private val previous: RappCertificate,
) {
    suspend fun beforeSigningCheck(readIdentity: suspend () -> RappOfferedCard): RappOfferedCard {
        val switching =
            when (to) {
                is RappCardRoute.Usb -> to.ready && from is RappCardRoute.Nfc
                is RappCardRoute.Nfc -> from is RappCardRoute.Usb && from.ready
            }
        if (!switching) return RappOfferedCard.Absent
        val current = readIdentity() as? RappOfferedCard.Present
        if (current?.certificate != previous) return RappOfferedCard.Absent
        return RappOfferedCard.Present(current.certificate, RappSigningAvailability.UNAVAILABLE)
    }
}

/** A return of the same card cannot revive a previous selection. */
internal class RappCardLifetime {
    class Insertion(
        val route: RappCardRoute,
    )

    @Volatile
    var current: Insertion? = null
        private set

    @Volatile
    private var published: Insertion? = null

    class Reader(
        val status: RappCardReader,
    )

    var reader: Reader? = null
        private set

    @Volatile
    var report: RappCardReport? = null
        private set

    /** Compare consecutive observations under the session lock, even while publication is suspended. */
    fun observeReader(status: RappCardReader): Reader =
        reader?.takeIf { it.status == status } ?: Reader(status).also { reader = it }

    /** Called under the session lock, before a suspending status read. */
    fun observe(route: RappCardRoute): Insertion =
        current?.takeIf { it.route == route } ?: Insertion(route).also { current = it }

    fun changeTo(insertion: Insertion): RappReaderChange? {
        val previous = published ?: return null
        val held = report?.card as? RappOfferedCard.Present ?: return null
        if (previous === insertion) return null
        return RappReaderChange(previous.route, insertion.route, held.certificate)
    }

    @Volatile
    private var scanner = Any()

    @Volatile
    private var binding = Any()

    /** A temporary withdrawal can end before a queued operation next checks the reader. */
    fun withdrawTravel() {
        scanner = Any()
    }

    /** A matching interim report belongs to the new insertion even if no frame changed. */
    fun publish(
        insertion: Insertion,
        update: RappCardReport,
        send: () -> Boolean,
    ): Boolean {
        if (current !== insertion) return false
        if (report != update) {
            if (!send() || current !== insertion) return false
            if (!update.travel) withdrawTravel()
            val previous = report
            if (previous != null && previous.identity != update.identity) binding = Any()
            report = update
        }
        published = insertion
        return true
    }

    fun reportedOn(insertion: Insertion): Boolean = published === insertion

    /** The request type and optional fingerprint are only known after waiting for the card. */
    inner class TravelAdmission(
        val source: Insertion,
        private val present: (AuthenticationCardIdentity?) -> Boolean,
    ) {
        private val offered = scanner
        private val leaf = binding

        fun live(
            route: RappCardRoute,
            identity: AuthenticationCardIdentity?,
        ): Boolean =
            present(identity) && travelSource(route, identity) === source &&
                offered === scanner && (identity == null || leaf === binding)
    }

    fun captureTravel(
        route: RappCardRoute,
        capture: (RappCardRoute) -> ((AuthenticationCardIdentity?) -> Boolean),
    ): TravelAdmission? = current?.takeIf { it.route == route }?.let { TravelAdmission(it, capture(route)) }

    /** The requester can only use the offer actually published for this insertion. */
    fun travelSource(
        route: RappCardRoute,
        identity: AuthenticationCardIdentity?,
    ): Insertion? {
        val source = current ?: return null
        if (source.route != route || !reportedOn(source)) return null
        val offered = report ?: return null
        if (!offered.travel || (identity != null && identity != offered.identity)) return null
        return source
    }

    fun endSession() {
        withdrawTravel()
        published = null
        report = null
    }
}

internal class RappSigningSelection(
    val insertion: RappCardLifetime.Insertion,
    val offer: RappOfferedCard.Present,
    val leaf: RappCertificate,
)
