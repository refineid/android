// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import fi.refineid.android.R
import fi.refineid.android.core.NfcCardKind
import fi.refineid.android.core.NfcProfile
import fi.refineid.android.nfc.NfcReaderSnapshot
import fi.refineid.android.nfc.NfcReaderStatus
import fi.refineid.android.usb.CardPresence
import fi.refineid.android.usb.ReaderConnectionStatus
import fi.refineid.android.usb.UsbReaderSnapshot

internal fun NfcReaderSnapshot.readLabel(): Int =
    when (cardKind) {
        NfcCardKind.ORGANIZATION -> {
            R.string.read_organisation_card
        }

        NfcCardKind.PERSONAL -> {
            when (observation?.profile) {
                NfcProfile.PASSPORT -> R.string.read_passport
                NfcProfile.IDENTITY_CARD, NfcProfile.CITIZEN_CAN -> R.string.read_identity_card
                NfcProfile.UNKNOWN, NfcProfile.ORGANIZATION_PIN1, null -> R.string.read_document
            }
        }

        null -> {
            R.string.read_document
        }
    }

/** Render the registry offer only while this presentation is idle. */
internal fun NfcReaderSnapshot.offersEntryOnTap(): Boolean {
    if (status != NfcReaderStatus.CARD_RECOGNIZED || isPrimed || isPrimedOpening || awaitingCard) return false
    return when (observation?.profile) {
        NfcProfile.CITIZEN_CAN, NfcProfile.PASSPORT -> cardKind == NfcCardKind.PERSONAL
        NfcProfile.ORGANIZATION_PIN1 -> cardKind == NfcCardKind.ORGANIZATION
        NfcProfile.IDENTITY_CARD, NfcProfile.UNKNOWN, null -> false
    }
}

internal val NfcReaderSnapshot.availableForTap: Boolean
    get() = status != NfcReaderStatus.NOT_AVAILABLE && status != NfcReaderStatus.TURNED_OFF

internal val UsbReaderSnapshot.readyWithCard: Boolean
    get() = status == ReaderConnectionStatus.READY && cardPresence == CardPresence.PRESENT

/** An empty slot can yield to NFC. Pending probes and errors cannot establish absence. */
internal fun UsbReaderSnapshot.preferUsb(nfcAvailable: Boolean): Boolean =
    status != ReaderConnectionStatus.NOT_CONNECTED &&
        !(nfcAvailable && confirmedEmpty)

/** A matching authentication leaf collapses the display only. Each session retains its own lifetime. */
internal fun UsbReaderSnapshot.showNfcIdentity(nfc: NfcReaderSnapshot): Boolean {
    if (nfc.status == NfcReaderStatus.ACTIVATION_REQUIRED) return true
    if (nfc.holderName == null && nfc.status != NfcReaderStatus.CARD_READY && !nfc.isPrimed) return false
    val wiredIdentity = cardDetails?.authenticationIdentity
    return !readyWithCard || wiredIdentity == null || wiredIdentity != nfc.cardDetails?.authenticationIdentity
}

internal enum class IdentityRowAction {
    REQUEST_USB_CAN,

    /**
     * Neither NFC nor a reader can read a card here: the row asks for a
     * card in a reader and offers no tap. Such a device pairs from its
     * Remote Access row instead.
     */
    CONNECT_CARD,
    ASK_NFC_READ,

    /** The card awaits activation: the row opens the activation form. */
    ACTIVATE_CARD,
    NOTHING,
}

/**
 * What tapping the identity row does. A card awaiting activation opens the
 * activation form whoever holds it. A known holder opens details when available. An empty
 * reader leaves NFC available for a new read.
 */
internal fun identityRowAction(
    hasHolder: Boolean,
    usbCanRequested: Boolean,
    hasNfc: Boolean,
    preferUsb: Boolean,
    activationRequired: Boolean = false,
): IdentityRowAction =
    when {
        activationRequired -> IdentityRowAction.ACTIVATE_CARD
        hasHolder -> IdentityRowAction.NOTHING
        usbCanRequested -> IdentityRowAction.REQUEST_USB_CAN
        !hasNfc -> IdentityRowAction.CONNECT_CARD
        preferUsb -> IdentityRowAction.NOTHING
        else -> IdentityRowAction.ASK_NFC_READ
    }
