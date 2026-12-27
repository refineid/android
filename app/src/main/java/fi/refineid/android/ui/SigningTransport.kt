// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.nfc.NfcReaderSnapshot
import fi.refineid.android.usb.UsbReaderSnapshot

/** A signing visit belongs to one insertion or NFC registration, even for the same certificate. */
internal sealed interface SigningTransport {
    data class Usb(
        val insertion: Int,
        val card: AuthenticationCardIdentity?,
    ) : SigningTransport

    data class Nfc(
        val registration: Long,
        val card: AuthenticationCardIdentity?,
    ) : SigningTransport
}

internal fun signingTransport(
    reader: UsbReaderSnapshot,
    nfc: NfcReaderSnapshot,
    usbGeneration: Int,
): SigningTransport? =
    when {
        reader.readyWithCard -> SigningTransport.Usb(usbGeneration, reader.cardDetails?.authenticationIdentity)
        reader.preferUsb(nfc.availableForTap) || !nfc.availableForTap || nfc.holderName == null -> null
        else -> SigningTransport.Nfc(nfc.registrationGeneration, nfc.cardDetails?.authenticationIdentity)
    }
