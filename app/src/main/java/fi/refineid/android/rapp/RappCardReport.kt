// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import fi.refineid.android.TravelAvailability
import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.core.CardManagementResult
import fi.refineid.android.core.CredentialHealth
import fi.refineid.android.core.NativeAuthenticationCertificate
import fi.refineid.android.core.NativeCertificateReadResult
import fi.refineid.android.core.NativePinReferenceScheme
import fi.refineid.android.core.NativeQualifiedCertificate
import fi.refineid.android.usb.ReaderConnectionStatus
import fi.refineid.android.usb.UsbReaderSnapshot
import uniffi.refineid_rapp.RappCardReader
import uniffi.refineid_rapp.RappCardTravel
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

/** RAPP sections 8.4 and 9.4. A change to either travel capability requires a new report. */
internal data class RappCardReport(
    val card: RappOfferedCard,
    val reader: RappCardReader,
    val travel: Boolean = false,
    val cardTravel: RappCardTravel = RappCardTravel.UNAVAILABLE,
) {
    init {
        require(card is RappOfferedCard.Present || cardTravel == RappCardTravel.UNAVAILABLE)
    }

    fun withTravel(available: TravelAvailability): RappCardReport {
        val bound = available.card != null && available.card == identity
        return copy(
            travel = available.standalone,
            cardTravel = if (bound) RappCardTravel.AVAILABLE else RappCardTravel.UNAVAILABLE,
        )
    }

    fun permits(requested: AuthenticationCardIdentity?): Boolean =
        if (requested == null) travel else cardTravel == RappCardTravel.AVAILABLE && requested == identity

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
    fun observe(route: RappCardRoute): Insertion {
        val previous = current
        if (previous?.route == route) return previous
        // Changing the login registration does not replace the built-in scanner.
        if (previous?.route !is RappCardRoute.Nfc || route !is RappCardRoute.Nfc) scanner = null
        binding = null
        return Insertion(route).also { current = it }
    }

    fun changeTo(insertion: Insertion): RappReaderChange? {
        val previous = published ?: return null
        val held = report?.card as? RappOfferedCard.Present ?: return null
        if (previous === insertion) return null
        return RappReaderChange(previous.route, insertion.route, held.certificate)
    }

    @Volatile
    private var scanner: Any? = null

    @Volatile
    private var binding: Any? = null

    /** A temporary withdrawal can end before a queued operation next checks the reader. */
    fun withdrawTravel() {
        scanner = null
        binding = null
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
            val previous = report
            if (previous?.identity != update.identity) binding = null
            // The signing selection refers to the published offer. A concurrent recheck can
            // produce an equal offer while only the travel flags change.
            val sameReader = published === insertion && previous?.reader == update.reader
            report =
                if (sameReader && previous.card == update.card) {
                    update.copy(card = previous.card)
                } else {
                    update
                }
        }
        // An unavailable capability has no token to capture, including before the first report.
        scanner = if (update.travel) scanner ?: Any() else null
        binding = if (update.cardTravel == RappCardTravel.AVAILABLE) binding ?: Any() else null
        published = insertion
        return true
    }

    fun reportedOn(insertion: Insertion): Boolean = published === insertion

    /** The request type and optional fingerprint are only known after waiting for the card. */
    inner class TravelAdmission(
        val source: Insertion,
        private val present: (AuthenticationCardIdentity?) -> Boolean,
    ) {
        private val offered = scanner?.takeIf { present(null) }
        private val leaf = binding?.takeIf { report?.identity?.let(present) == true }

        fun live(
            route: RappCardRoute,
            identity: AuthenticationCardIdentity?,
        ): Boolean {
            if (!present(identity)) return false
            val live = travelSource(route, identity) ?: return false
            return if (identity == null) {
                offered != null && offered === scanner
            } else {
                leaf != null && leaf === binding && live === source
            }
        }
    }

    fun captureTravel(
        route: RappCardRoute,
        capture: (RappCardRoute) -> ((AuthenticationCardIdentity?) -> Boolean),
    ): TravelAdmission? {
        val source = current ?: return null
        if (source.route != route && !source.sameAntenna(route)) return null
        return TravelAdmission(source, capture(route))
    }

    private fun Insertion.sameAntenna(other: RappCardRoute): Boolean =
        route is RappCardRoute.Nfc && other is RappCardRoute.Nfc

    /** The requester can only use the offer actually published for this insertion. */
    fun travelSource(
        route: RappCardRoute,
        identity: AuthenticationCardIdentity?,
    ): Insertion? {
        val source = current ?: return null
        if (report?.permits(identity) != true) return null
        if (identity == null && source.sameAntenna(route)) return source.takeIf { scanner != null }
        if (source.route != route || !reportedOn(source)) return null
        return source
    }

    fun endSession() {
        withdrawTravel()
        published = null
        report = null
    }
}

/** A pending read has no authority to use PIN 2. Only a completed read selects a specific leaf. */
internal open class RappSigningRead(
    val insertion: RappCardLifetime.Insertion,
    val offer: RappOfferedCard.Present,
) {
    open val leaf: RappCertificate? get() = offer.qualified

    /** All observations must come from the same uninterrupted secure channel. */
    fun discover(
        authentication: NativeAuthenticationCertificate,
        profile: NativePinReferenceScheme,
        health: () -> CardManagementResult<CredentialHealth>,
        readLeaf: () -> NativeCertificateReadResult<NativeQualifiedCertificate>,
    ): RappSigningEvidence? {
        if (!offer.permitsRead(insertion.route) || offer.deferredProfile != profile ||
            !authentication.copyDer().contentEquals(offer.certificate.toWire())
        ) {
            return null
        }
        val result = health()
        if (result is CardManagementResult.Success && result.value.scheme != profile) return null
        val evidence = RappSigningEvidence.read(result, readLeaf)
        val der = evidence.qualified ?: return evidence
        val selected = leaf
        if (der.contentEquals(offer.certificate.toWire())) return RappSigningEvidence.rejectedLeaf()
        // A valid replacement ends this selection. A subsequent healthy registration may discover it.
        if (selected != null && !der.contentEquals(selected.toWire())) return RappSigningEvidence.unavailable()
        return evidence
    }
}

internal class RappSigningSelection(
    read: RappSigningRead,
    override val leaf: RappCertificate,
) : RappSigningRead(read.insertion, read.offer)
