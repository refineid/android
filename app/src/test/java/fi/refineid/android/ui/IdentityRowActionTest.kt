// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import fi.refineid.android.core.FINEID_PIN_TRY_LIMIT
import fi.refineid.android.core.NfcCardKind
import fi.refineid.android.core.NfcProfile
import fi.refineid.android.core.PinRetries
import fi.refineid.android.nfc.IsoDepTechnology
import fi.refineid.android.nfc.NfcObservation
import fi.refineid.android.nfc.NfcReaderSnapshot
import fi.refineid.android.nfc.NfcReaderStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class IdentityRowActionTest {
    @Test
    fun onlyAConfirmedRestingCardCanOfferEntry() {
        val citizen =
            NfcReaderSnapshot(
                status = NfcReaderStatus.CARD_RECOGNIZED,
                observation = NfcObservation(IsoDepTechnology.A, NfcProfile.CITIZEN_CAN, paceEntries = 1),
                cardKind = NfcCardKind.PERSONAL,
            )
        assertTrue(citizen.offersEntryOnTap())
        assertFalse(citizen.copy(isPrimed = true).offersEntryOnTap())
        assertFalse(citizen.copy(awaitingCard = true).offersEntryOnTap())
        assertFalse(citizen.copy(status = NfcReaderStatus.ACTIVATION_REQUIRED).offersEntryOnTap())
        assertFalse(citizen.copy(cardKind = null).offersEntryOnTap())
        val mismatch =
            citizen.copy(
                cardKind = NfcCardKind.ORGANIZATION,
                pin1AttemptsLeft = PinRetries(FINEID_PIN_TRY_LIMIT),
            )
        assertFalse(mismatch.offersEntryOnTap())
        val org =
            citizen.copy(
                observation = NfcObservation(IsoDepTechnology.A, NfcProfile.UNKNOWN, paceEntries = 1),
                cardKind = NfcCardKind.ORGANIZATION,
            )
        assertFalse(org.offersEntryOnTap())
        val offer =
            org.copy(
                observation = NfcObservation(IsoDepTechnology.A, NfcProfile.ORGANIZATION_PIN1, paceEntries = 1),
            )
        assertTrue(offer.offersEntryOnTap())
        assertFalse(offer.copy(cardKind = NfcCardKind.PERSONAL).offersEntryOnTap())
    }

    @Test
    fun identityRowOpensActivationWhateverElseHolds() {
        assertEquals(
            IdentityRowAction.ACTIVATE_CARD,
            identityRowAction(
                hasHolder = true,
                usbCanRequested = true,
                hasNfc = true,
                preferUsb = true,
                activationRequired = true,
            ),
        )
    }

    @Test
    fun identityRowOffersNoTapWithHolder() {
        assertEquals(
            IdentityRowAction.NOTHING,
            identityRowAction(
                hasHolder = true,
                usbCanRequested = true,
                hasNfc = true,
                preferUsb = true,
            ),
        )
    }

    @Test
    fun identityRowRequestsUsbCanWithoutHolder() {
        assertEquals(
            IdentityRowAction.REQUEST_USB_CAN,
            identityRowAction(
                hasHolder = false,
                usbCanRequested = true,
                hasNfc = true,
                preferUsb = true,
            ),
        )
    }

    @Test
    fun identityRowAsksForACardWithoutNfc() {
        assertEquals(
            IdentityRowAction.CONNECT_CARD,
            identityRowAction(
                hasHolder = false,
                usbCanRequested = false,
                hasNfc = false,
                preferUsb = false,
            ),
        )
    }

    @Test
    fun identityRowWaitsWhileReaderIsChecking() {
        assertEquals(
            IdentityRowAction.NOTHING,
            identityRowAction(
                hasHolder = false,
                usbCanRequested = false,
                hasNfc = true,
                preferUsb = true,
            ),
        )
    }

    @Test
    fun identityRowAsksNfcReadWithoutReader() {
        assertEquals(
            IdentityRowAction.ASK_NFC_READ,
            identityRowAction(
                hasHolder = false,
                usbCanRequested = false,
                hasNfc = true,
                preferUsb = false,
            ),
        )
    }
}
