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
    private val phone = scanner.copy(cardDetails = details, isPrimed = true, canTravel = true)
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
        assertFalse(travelScannerAvailable(usb, nfc, scannerEnabled = true))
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
        assertTrue(travelScannerAvailable(opened, phone, true))
        assertFalse(travelScannerAvailable(opened, phone, true, identity))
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
    fun independentPassportScanDoesNotDependOnTravelSupportOfARememberedPersonalCard() {
        val unsupported = phone.copy(canTravel = false)
        unavailable(empty, unsupported)
        val view = travelView(null, null, empty, unsupported)
        assertTrue(view.canRead)
        assertTrue(view.needsEntry)
        assertFalse(travelScannerAvailable(empty, unsupported, true, identity))
        assertFalse(travelView(null, request(identity), empty, unsupported).canRead)
        assertFalse(view.stillAvailable(empty, unsupported.copy(organizationRegistered = true)))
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
        assertFalse(registered.stillAvailable(empty, phone.copy(canTravel = false)))
    }

    @Test
    fun remoteFingerprintMustMatchTheSelectedReader() {
        val citizen = wired.copy(referenceScheme = NativePinReferenceScheme.CITIZEN)
        val other = checkNotNull(AuthenticationCardIdentity.of("another".encodeToByteArray()))
        assertTrue(travelScannerAvailable(citizen, phone, true, identity))
        assertFalse(travelScannerAvailable(citizen, phone, true, other))
        assertFalse(travelScannerAvailable(empty, phone, true, other))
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
    fun organizationOnTheAntennaOrRegisteredBeforeTheFirstTapRefusesBothRequestForms() {
        unavailable(empty, scanner.copy(cardKind = NfcCardKind.ORGANIZATION))
        unavailable(empty, phone.copy(organizationRegistered = true))
        unavailable(empty, phone.copy(cardKind = NfcCardKind.ORGANIZATION))
    }

    @Test
    fun citizenAndStandaloneDocumentsKeepTheSelectedReaderRegardlessOfAnotherRegistration() {
        val employee = scanner.copy(organizationRegistered = true)
        val citizen = wired.copy(referenceScheme = NativePinReferenceScheme.CITIZEN)
        val factory = citizen.copy(status = ReaderConnectionStatus.ACTIVATION_REQUIRED, cardDetails = null)
        val passport = UsbReaderSnapshot(ReaderConnectionStatus.ACCESS_NUMBER_REQUIRED, CardPresence.PRESENT)
        for (selected in listOf(citizen, factory, passport)) {
            assertTrue(travelScannerAvailable(selected, employee, scannerEnabled = false))
            assertTrue(travelView(null, null, selected, employee).canRead)
        }
        assertTrue(travelScannerAvailable(empty, scanner.copy(status = NfcReaderStatus.ACTIVATION_REQUIRED), true))
        assertTrue(travelScannerAvailable(empty, scanner, true))
        assertTrue(travelScannerAvailable(empty, phone, true))
        assertFalse(travelScannerAvailable(empty, scanner, false))
    }
}
