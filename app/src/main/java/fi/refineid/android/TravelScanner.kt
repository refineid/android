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

/** A USB insertion owns the remote route even when the phone also has an NFC antenna. */
internal fun travelScannerAvailable(
    usb: UsbReaderSnapshot,
    tap: NfcReaderSnapshot,
    scannerEnabled: Boolean,
    identity: AuthenticationCardIdentity? = null,
): Boolean =
    if (usb.cardPresence == CardPresence.PRESENT) {
        val matches = usb.status == ReaderConnectionStatus.READY && identity == usb.cardDetails?.authenticationIdentity
        usb.offersTravel && (identity == null || matches)
    } else {
        scannerEnabled && tap.offersTravel(identity)
    }

/** A registered organization card can be selected before the first tap after startup. */
internal fun NfcReaderSnapshot.offersTravel(
    identity: AuthenticationCardIdentity?,
    localPassport: Boolean = false,
): Boolean {
    if (organizationRegistered || cardKind == NfcCardKind.ORGANIZATION) return false
    val known = cardDetails?.authenticationIdentity
    return if (identity == null) localPassport || known == null || canTravel else canTravel && identity == known
}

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
