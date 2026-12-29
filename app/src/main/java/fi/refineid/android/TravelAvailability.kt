// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android

import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.core.NativePinReferenceScheme
import fi.refineid.android.core.NfcCardKind
import fi.refineid.android.nfc.NfcReaderSnapshot
import fi.refineid.android.usb.CardPresence
import fi.refineid.android.usb.ReaderConnectionStatus
import fi.refineid.android.usb.UsbReaderSnapshot

/** RAPP section 9.4. The standalone reader and the eligible identity are independent. */
internal class TravelAvailability(
    val standalone: Boolean,
    val card: AuthenticationCardIdentity?,
) {
    fun permits(identity: AuthenticationCardIdentity?): Boolean = if (identity == null) standalone else identity == card
}

/** A USB insertion owns the remote route even when the phone also has an NFC antenna. */
internal fun travelAvailability(
    usb: UsbReaderSnapshot,
    tap: NfcReaderSnapshot,
    scannerEnabled: Boolean,
): TravelAvailability {
    if (usb.cardPresence == CardPresence.PRESENT) {
        val supported = usb.offersTravel
        val ready = supported && usb.status == ReaderConnectionStatus.READY
        return TravelAvailability(supported, if (ready) usb.cardDetails?.authenticationIdentity else null)
    }
    return TravelAvailability(scannerEnabled, if (scannerEnabled) tap.travelCard else null)
}

/** A separate passport tap does not use or replace the registered login card. */
internal val NfcReaderSnapshot.travelCard: AuthenticationCardIdentity?
    get() = travelIdentity?.takeIf { cardKind != NfcCardKind.ORGANIZATION && it == cardDetails?.authenticationIdentity }

private val UsbReaderSnapshot.offersTravel: Boolean
    get() =
        when (referenceScheme) {
            NativePinReferenceScheme.ORGANIZATIONAL,
            NativePinReferenceScheme.ESTONIAN,
            -> {
                false
            }

            NativePinReferenceScheme.CITIZEN -> {
                status == ReaderConnectionStatus.READY || status == ReaderConnectionStatus.ACTIVATION_REQUIRED
            }

            // A standalone passport can be waiting for its CAN. A CAN-opened card
            // awaiting activation may have no PIN reference information.
            null -> {
                status == ReaderConnectionStatus.ACCESS_NUMBER_REQUIRED ||
                    status == ReaderConnectionStatus.WRONG_ACCESS_NUMBER ||
                    (status == ReaderConnectionStatus.ACTIVATION_REQUIRED && awaitingActivationWithCan)
            }
        }
