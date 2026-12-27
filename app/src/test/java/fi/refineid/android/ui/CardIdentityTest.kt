// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import fi.refineid.android.core.PersonCardDetails
import fi.refineid.android.nfc.NfcReaderSnapshot
import fi.refineid.android.nfc.NfcReaderStatus
import fi.refineid.android.testutil.TestCertificates
import fi.refineid.android.usb.CardPresence
import fi.refineid.android.usb.ReaderConnectionStatus
import fi.refineid.android.usb.UsbReaderSnapshot
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CardIdentityTest {
    private val usb = UsbReaderSnapshot(status = ReaderConnectionStatus.READY, cardPresence = CardPresence.PRESENT)
    private val remembered = NfcReaderSnapshot(status = NfcReaderStatus.WAITING_FOR_CARD, isPrimed = true)

    @Test
    fun sameLeafRestoredFromStorageAndReadFromUsbAppearsOnce() {
        val der = newIdentity()
        val reader = usb.copy(cardDetails = requireNotNull(PersonCardDetails.fromDer(der)))
        val nfc = remembered.copy(cardDetails = requireNotNull(PersonCardDetails.fromDer(der.copyOf())))
        assertFalse(reader.showNfcIdentity(nfc))
        assertFalse(reader.showNfcIdentity(nfc.copy(status = NfcReaderStatus.CARD_READY)))
        assertTrue(reader.copy(cardPresence = CardPresence.NOT_PRESENT).showNfcIdentity(nfc))
        assertTrue(UsbReaderSnapshot().showNfcIdentity(nfc))
        assertFalse(reader.showNfcIdentity(nfc))
    }

    @Test
    fun identicalNamesAndDifferentOrMissingLeavesStaySeparate() {
        val reader = usb.copy(cardDetails = requireNotNull(PersonCardDetails.fromDer(newIdentity())))
        val nfc = remembered.copy(cardDetails = requireNotNull(PersonCardDetails.fromDer(newIdentity())))
        assertTrue(reader.showNfcIdentity(nfc))
        assertTrue(reader.showNfcIdentity(nfc.copy(cardDetails = PersonCardDetails.fromHolderName(HOLDER))))
        assertTrue(usb.showNfcIdentity(remembered))
        assertFalse(usb.showNfcIdentity(NfcReaderSnapshot()))
    }

    @Test
    fun activationIsNeverCollapsedIntoAnAvailableIdentity() {
        val details = requireNotNull(PersonCardDetails.fromDer(newIdentity()))
        val reader = usb.copy(cardDetails = details)
        val nfc = remembered.copy(cardDetails = details)
        assertTrue(reader.showNfcIdentity(nfc.copy(status = NfcReaderStatus.ACTIVATION_REQUIRED)))
        assertTrue(reader.copy(status = ReaderConnectionStatus.ACTIVATION_REQUIRED).showNfcIdentity(nfc))
    }

    @Test
    fun onlyAConfirmedEmptyReaderOrDisconnectYieldsToNfc() {
        val empty = usb.copy(cardPresence = CardPresence.NOT_PRESENT)
        assertTrue(usb.preferUsb(nfcAvailable = true))
        assertTrue(usb.copy(cardPresence = null).preferUsb(nfcAvailable = true))
        assertTrue(empty.copy(status = ReaderConnectionStatus.CHECKING).preferUsb(nfcAvailable = true))
        assertTrue(empty.copy(status = ReaderConnectionStatus.TRANSPORT_ERROR).preferUsb(nfcAvailable = true))
        assertTrue(empty.preferUsb(nfcAvailable = false))
        assertFalse(empty.preferUsb(nfcAvailable = true))
        assertFalse(UsbReaderSnapshot().preferUsb(nfcAvailable = true))
    }

    private fun newIdentity(): ByteArray {
        val key = TestCertificates.keyPair()
        return TestCertificates.certificate(
            subjectCommonName = HOLDER,
            subjectKey = key,
            issuerCommonName = HOLDER,
            issuerKey = key,
            serialNumber = 1,
            notBefore = "20260101000000Z",
            notAfter = "20280101000000Z",
            certificateAuthority = false,
        )
    }

    private companion object {
        const val HOLDER = "Test Holder"
    }
}
