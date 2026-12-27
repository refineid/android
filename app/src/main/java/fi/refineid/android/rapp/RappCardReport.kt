// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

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
 * What `card.status` says on a session (RAPP v26.12.27 section 8.4 item 1):
 * the card this phone holds, and whether a card reader is connected to it.
 * A session is sent one right after `session.ready` and another whenever
 * either part changes.
 */
internal data class RappCardReport(
    val card: RappOfferedCard,
    val reader: RappCardReader,
) {
    val signing: RappSigningAvailability
        get() = (card as? RappOfferedCard.Present)?.signing ?: RappSigningAvailability.UNAVAILABLE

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

/** A return of the same card cannot revive a previous selection. */
internal class RappCardLifetime {
    class Insertion(
        val route: RappCardRoute,
    )

    @Volatile
    var current: Insertion? = null
        private set

    /** Called under the session lock, before a suspending status read. */
    fun observe(route: RappCardRoute): Insertion =
        current?.takeIf { it.route == route } ?: Insertion(route).also { current = it }
}

internal class RappSigningSelection(
    val insertion: RappCardLifetime.Insertion,
    val offer: RappOfferedCard.Present,
    val leaf: RappCertificate,
)
