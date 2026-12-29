// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android

import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.core.NativePinReferenceScheme
import fi.refineid.android.core.NfcCardKind
import fi.refineid.android.core.PersonCardDetails
import fi.refineid.android.core.TravelFields
import fi.refineid.android.nfc.NfcReaderSnapshot
import fi.refineid.android.nfc.NfcReaderStatus
import fi.refineid.android.rapp.TravelApproval
import fi.refineid.android.ui.CardIdentityItem
import fi.refineid.android.ui.travelView
import fi.refineid.android.usb.CardPresence
import fi.refineid.android.usb.ReaderConnectionStatus
import fi.refineid.android.usb.UsbReaderSnapshot
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TravelScannerTest {
    private val identity = checkNotNull(AuthenticationCardIdentity.of("synthetic".encodeToByteArray()))
    private val details = PersonCardDetails("Test", "Test", authenticationIdentity = identity)
    private val empty = UsbReaderSnapshot()
    private val scanner = NfcReaderSnapshot(status = NfcReaderStatus.WAITING_FOR_CARD)
    private val phone = scanner.copy(cardDetails = details, isPrimed = true, travelIdentity = identity)
    private val wired = UsbReaderSnapshot(ReaderConnectionStatus.READY, CardPresence.PRESENT, cardDetails = details)

    private fun request(
        binding: AuthenticationCardIdentity?,
        authorized: () -> Boolean = { true },
    ) = TravelApproval(
        "test",
        "Computer",
        binding,
        TravelFields(TravelFields.DETAILS),
        authorized = authorized,
        shown = { error("unexpected consent") },
        approve = { error("unexpected approval") },
        progress = { _, _ -> error("unexpected scan") },
        complete = { error("unexpected delivery") },
    )

    private fun unavailable(
        usb: UsbReaderSnapshot,
        nfc: NfcReaderSnapshot,
    ) {
        assertFalse(travelAvailability(usb, nfc, scannerEnabled = true).standalone)
        for (binding in listOf(identity, null)) {
            val view = travelView(null, request(binding), usb, nfc)
            assertFalse(view.canRead)
            assertFalse(view.needsEntry)
        }
    }

    @Test
    fun unknownContactActivationCannotBorrowEvidenceFromThePhoneOrTheAccessCache() {
        val activation = UsbReaderSnapshot(ReaderConnectionStatus.ACTIVATION_REQUIRED, CardPresence.PRESENT)
        unavailable(activation, phone)
        unavailable(activation.copy(accessKnown = true), phone)
        val opened = activation.copy(awaitingActivationWithCan = true)
        assertTrue(travelAvailability(opened, phone, true).standalone)
        assertFalse(travelAvailability(opened, phone, true).permits(identity))
        unavailable(opened.copy(referenceScheme = NativePinReferenceScheme.ORGANIZATIONAL), phone)
    }

    @Test
    fun standaloneRemoteReadCannotAcquireTheLocalNameOrIdentity() {
        val local = CardIdentityItem("test", details.holderName, "NFC", details = details)
        val view = travelView(local, request(null), empty, phone)
        assertTrue(view.canRead)
        assertTrue(view.needsEntry)
        assertNull(view.title)
        assertNull(view.identity)
    }

    @Test
    fun onlyAnIndependentRemoteScanKeepsItsViewAcrossRegistrationChanges() {
        val standalone = request(null)
        val view = travelView(null, standalone, empty, phone)
        val replaced = phone.copy(registrationGeneration = phone.registrationGeneration + 1)
        assertTrue(view.stillAvailable(empty, replaced))
        assertFalse(travelView(null, request(identity), empty, phone).stillAvailable(empty, replaced))
        standalone.bindToRegistration()
        assertFalse(view.stillAvailable(empty, replaced))
    }

    @Test
    fun independentPassportScanDoesNotDependOnTravelSupportOfARememberedPersonalCard() {
        val unsupported = phone.copy(travelIdentity = null)
        assertTrue(travelView(null, request(null), empty, unsupported).canRead)
        val view = travelView(null, null, empty, unsupported)
        assertTrue(view.canRead)
        assertTrue(view.needsEntry)
        assertFalse(travelAvailability(empty, unsupported, true).permits(identity))
        assertFalse(travelView(null, request(identity), empty, unsupported).canRead)
        assertTrue(view.stillAvailable(empty, unsupported.copy(cardKind = NfcCardKind.ORGANIZATION)))
        assertFalse(view.stillAvailable(wired.copy(referenceScheme = NativePinReferenceScheme.CITIZEN), unsupported))
    }

    @Test
    fun remoteWithdrawalPreventsAnInitialOrLaterAccessPrompt() {
        val candidate = UsbReaderSnapshot(ReaderConnectionStatus.ACCESS_NUMBER_REQUIRED, CardPresence.PRESENT)
        var live = true
        val remote = request(null) { live }
        val view = travelView(null, remote, candidate, phone, usbAccess = true)
        assertTrue(view.stillAvailable(candidate, phone))
        live = false
        assertFalse(view.stillAvailable(candidate, phone))
        assertTrue(view.waitForAccess(null, typed = false, cached = false))
        assertFalse(view.needsEntry)
        assertFalse(travelView(null, remote, candidate, phone).needsEntry)
    }

    @Test
    fun openDocumentPageRechecksReaderEvidenceEvenIfTheTransportDidNotChange() {
        val candidate = UsbReaderSnapshot(ReaderConnectionStatus.ACCESS_NUMBER_REQUIRED, CardPresence.PRESENT)
        val employee = wired.copy(referenceScheme = NativePinReferenceScheme.ORGANIZATIONAL)
        val citizen = wired.copy(referenceScheme = NativePinReferenceScheme.CITIZEN)
        for (remote in listOf(null, request(null))) {
            val view = travelView(null, remote, candidate, phone)
            assertTrue(view.stillAvailable(candidate, phone))
            assertTrue(view.stillAvailable(citizen, phone))
            assertFalse(view.stillAvailable(employee, phone))
            assertFalse(view.stillAvailable(empty, phone))
        }
        val local = travelView(null, null, candidate, phone, usbAccess = true)
        local.inserted = { false }
        assertFalse(local.stillAvailable(candidate, phone))
        assertTrue(local.waitForAccess(null, typed = false, cached = false))
        assertFalse(local.needsEntry)
        val bound = travelView(null, request(identity), citizen, phone)
        assertTrue(bound.stillAvailable(citizen, phone))
        assertFalse(bound.stillAvailable(citizen.copy(cardDetails = null), phone))
        val registered = travelView(null, request(identity), empty, phone)
        assertTrue(registered.stillAvailable(empty, phone))
        assertFalse(registered.stillAvailable(empty, phone.copy(travelIdentity = null)))
    }

    @Test
    fun remoteFingerprintMustMatchTheSelectedReader() {
        val citizen = wired.copy(referenceScheme = NativePinReferenceScheme.CITIZEN)
        val other = checkNotNull(AuthenticationCardIdentity.of("another".encodeToByteArray()))
        assertTrue(travelAvailability(citizen, phone, true).permits(identity))
        assertFalse(travelAvailability(citizen, phone, true).permits(other))
        assertFalse(travelAvailability(empty, phone, true).permits(other))
        val conflicting = citizen.copy(cardDetails = details.copy(authenticationIdentity = other))
        assertFalse(travelView(null, request(identity), conflicting, phone).canRead)
    }

    @Test
    fun selectedUsbOrganizationCardBlocksTheBackgroundScannerEvenBeforeActivation() {
        val employee = wired.copy(referenceScheme = NativePinReferenceScheme.ORGANIZATIONAL)
        unavailable(employee, phone)
        unavailable(employee.copy(status = ReaderConnectionStatus.ACCESS_NUMBER_REQUIRED), phone)
        unavailable(employee.copy(status = ReaderConnectionStatus.ACTIVATION_REQUIRED, cardDetails = null), phone)
        unavailable(employee.copy(status = ReaderConnectionStatus.CARD_ERROR, referenceScheme = null), phone)
    }

    @Test
    fun aRegisteredOrRecognizedOrganizationDoesNotPreventASeparatePassportTap() {
        val employee = phone.copy(travelIdentity = null)
        val recognized = scanner.copy(cardKind = NfcCardKind.ORGANIZATION)
        for (tap in listOf(employee, recognized, phone.copy(cardKind = NfcCardKind.ORGANIZATION))) {
            val available = travelAvailability(empty, tap, scannerEnabled = true)
            assertTrue(available.standalone)
            assertNull(available.card)
            val standalone = travelView(null, request(null), empty, tap)
            assertTrue(standalone.canRead)
            assertTrue(standalone.needsEntry)
            assertNull(standalone.identity)
            assertFalse(travelView(null, request(identity), empty, tap).canRead)
        }
    }

    @Test
    fun boundNfcRequiresTheCurrentProfileAndTheExactRegisteredLeaf() {
        val other = checkNotNull(AuthenticationCardIdentity.of("another".encodeToByteArray()))
        for (tap in listOf(phone.copy(travelIdentity = other), phone.copy(cardDetails = null))) {
            assertNull(travelAvailability(empty, tap, scannerEnabled = true).card)
        }
        assertNull(travelAvailability(empty, phone, scannerEnabled = false).card)
        assertTrue(travelAvailability(empty, phone, scannerEnabled = true).permits(identity))
    }

    @Test
    fun citizenAndStandaloneDocumentsKeepTheSelectedReaderRegardlessOfAnotherRegistration() {
        val employee = phone.copy(travelIdentity = null)
        val citizen = wired.copy(referenceScheme = NativePinReferenceScheme.CITIZEN)
        val factory = citizen.copy(status = ReaderConnectionStatus.ACTIVATION_REQUIRED, cardDetails = null)
        val passport = UsbReaderSnapshot(ReaderConnectionStatus.ACCESS_NUMBER_REQUIRED, CardPresence.PRESENT)
        for (selected in listOf(citizen, factory, passport)) {
            assertTrue(travelAvailability(selected, employee, scannerEnabled = false).standalone)
            assertTrue(travelView(null, null, selected, employee).canRead)
        }
        val activating = scanner.copy(status = NfcReaderStatus.ACTIVATION_REQUIRED)
        assertTrue(travelAvailability(empty, activating, true).standalone)
        assertTrue(travelAvailability(empty, scanner, true).standalone)
        assertTrue(travelAvailability(empty, phone, true).standalone)
        assertFalse(travelAvailability(empty, scanner, false).standalone)
    }
}
