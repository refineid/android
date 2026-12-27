// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.core.PersonCardDetails
import fi.refineid.android.nfc.NfcReaderSnapshot
import fi.refineid.android.nfc.NfcReaderStatus
import fi.refineid.android.usb.CardPresence
import fi.refineid.android.usb.ReaderConnectionStatus
import fi.refineid.android.usb.UsbReaderSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SigningTransportLatchTest {
    private val leaf = AuthenticationCardIdentity.of("first leaf".encodeToByteArray())
    private val details = PersonCardDetails("Test", "Test", authenticationIdentity = leaf)
    private val reader =
        UsbReaderSnapshot(
            status = ReaderConnectionStatus.READY,
            cardPresence = CardPresence.PRESENT,
            cardDetails = details,
        )
    private val nfc =
        NfcReaderSnapshot(
            status = NfcReaderStatus.WAITING_FOR_CARD,
            isPrimed = true,
            holderName = details.holderName,
            cardDetails = details,
        )
    private val empty = reader.copy(cardPresence = CardPresence.NOT_PRESENT, cardDetails = null)

    @Test
    fun newVisitPrefersTheInsertedCard() {
        assertEquals(SigningTransport.Usb(1, leaf), signingTransport(reader, nfc, 1))
    }

    @Test
    fun newVisitAcceptsNfcWithEmptyOrDetachedReader() {
        assertEquals(SigningTransport.Nfc(0L, leaf), signingTransport(empty, nfc, 1))
        assertEquals(SigningTransport.Nfc(0L, leaf), signingTransport(UsbReaderSnapshot(), nfc, 1))
    }

    @Test
    fun noRouteWithoutAnAvailableCard() {
        assertNull(signingTransport(empty, NfcReaderSnapshot(), 1))
        assertNull(signingTransport(empty, nfc.copy(status = NfcReaderStatus.TURNED_OFF), 1))
        assertNull(signingTransport(empty, nfc.copy(holderName = null), 1))
    }

    @Test
    fun readerProbeDoesNotSwitchToNfc() {
        assertNull(signingTransport(reader.copy(status = ReaderConnectionStatus.CHECKING), nfc, 1))
        assertNull(signingTransport(reader.copy(status = ReaderConnectionStatus.ACTIVATION_REQUIRED), nfc, 1))
    }

    @Test
    fun removalNeverCarriesTheSigningVisitToNfc() {
        val selected = signingTransport(reader, nfc, 1)
        assertNotEquals(selected, signingTransport(empty, nfc, 1))
        assertNotEquals(selected, signingTransport(UsbReaderSnapshot(), nfc, 1))
    }

    @Test
    fun sameCardReinsertedIsANewVisit() {
        assertNotEquals(signingTransport(reader, nfc, 1), signingTransport(reader, nfc, 2))
    }

    @Test
    fun changedCertificateBreaksTheSelectionEvenIfNamesAreIdentical() {
        val next =
            details.copy(
                authenticationIdentity = AuthenticationCardIdentity.of("other leaf".encodeToByteArray()),
            )
        assertNotEquals(signingTransport(reader, nfc, 1), signingTransport(reader.copy(cardDetails = next), nfc, 1))
        assertNotEquals(signingTransport(empty, nfc, 1), signingTransport(empty, nfc.copy(cardDetails = next), 1))
    }

    @Test
    fun nfcVisitSurvivesATapButNotARegistrationChange() {
        val selected = signingTransport(empty, nfc, 1)
        assertEquals(selected, signingTransport(empty, nfc.copy(tagGeneration = 1), 1))
        assertNotEquals(selected, signingTransport(empty, nfc.copy(registrationGeneration = 1L), 1))
    }

    @Test
    fun insertingUsbDoesNotInheritAnNfcVisit() {
        assertNotEquals(signingTransport(empty, nfc, 1), signingTransport(reader, nfc, 1))
    }
}
