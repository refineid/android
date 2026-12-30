// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import fi.refineid.android.R
import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.core.CanSubmission
import fi.refineid.android.core.ForegroundDocumentRead
import fi.refineid.android.core.NativePinReferenceScheme
import fi.refineid.android.core.NfcCardKind
import fi.refineid.android.core.PersonCardDetails
import fi.refineid.android.core.TravelFields
import fi.refineid.android.core.TravelResult
import fi.refineid.android.nfc.NfcReaderSnapshot
import fi.refineid.android.nfc.NfcReaderStatus
import fi.refineid.android.rapp.RappCardFailure
import fi.refineid.android.rapp.TravelApproval
import fi.refineid.android.usb.CardPresence
import fi.refineid.android.usb.ReaderConnectionStatus
import fi.refineid.android.usb.UsbReaderSnapshot
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.refineid_rapp.RappTravelField

class TravelViewTest {
    private val details =
        PersonCardDetails(
            "Synthetic",
            "Synthetic",
            authenticationIdentity = AuthenticationCardIdentity.of("first leaf".encodeToByteArray()),
        )
    private val card = CardIdentityItem("test", details.holderName, "NFC", details = details)
    private val tap =
        NfcReaderSnapshot(
            status = NfcReaderStatus.WAITING_FOR_CARD,
            cardDetails = details,
            travelIdentity = details.authenticationIdentity,
        )
    private val wired =
        UsbReaderSnapshot(
            status = ReaderConnectionStatus.READY,
            cardPresence = CardPresence.PRESENT,
            referenceScheme = NativePinReferenceScheme.CITIZEN,
            cardDetails = details,
        )

    @Test
    fun detailNameKeepsEveryNameAndItsSeparatorsWithoutGuessingMissingText() {
        assertEquals("Two Names Example", travelDetailName("TWO NAMES", "EXAMPLE"))
        assertEquals("Example", travelDetailName(null, "EXAMPLE"))
        assertEquals("Example", travelDetailName("EXAMPLE", null))
        assertEquals("", travelDetailName(null, null))
        assertEquals(
            "\u00C4nne-\u00D6ne E\u0301cho D\u2019\u00C9xample",
            travelDetailName("\u00C4NNE-\u00D6NE E\u0301CHO", "D\u2019\u00C9XAMPLE"),
        )
    }

    @Test
    fun matchingReaderTakesPriorityWithoutStartingTheRead() {
        val view = travelView(card, null, wired, tap)
        assertTrue(view.canRead)
        assertTrue(view.usb)
        assertEquals(card.title, view.title)
        assertFalse(view.started)
        assertNull(view.details)
    }

    @Test
    fun onlyTheLocalNfcDetailsPageCanAskForAutomaticCardImages() {
        val empty = UsbReaderSnapshot()
        val view = travelView(card, null, empty, tap)
        assertTrue(view.opensLocalCard(null))
        for (picture in DocumentPicture.entries) assertFalse(view.opensLocalCard(picture))
        assertFalse(travelView(null, null, empty, tap).opensLocalCard(null))
        assertFalse(travelView(card, null, wired, tap).opensLocalCard(null))
    }

    @Test
    fun usbInsertionAccessRemovesOnlyTheEntryForLocalAndFreshRemoteRequests() {
        val held = wired.copy(accessKnown = true)
        assertTrue(travelView(card, null, wired, tap).needsEntry)
        assertFalse(travelView(card, null, held, tap).needsEntry)
        for (requester in listOf("Desktop", "Tablet")) {
            val request =
                TravelApproval(
                    "operation",
                    requester,
                    details.authenticationIdentity,
                    TravelFields(TravelFields.DETAILS),
                    shown = {},
                    approve = { error("unexpected approval") },
                    progress = { _, _ -> true },
                    complete = { error("unexpected delivery") },
                )
            val view = travelView(null, request, held, tap)
            assertFalse(travelView(null, request, UsbReaderSnapshot(), tap).opensLocalCard(null))
            assertTrue(view.canRead)
            assertTrue(view.usb)
            assertFalse(view.needsEntry)
            assertFalse(view.started)
            assertFalse(request.approved)
            assertNull(view.details)
            assertTrue(travelView(null, request, held, tap, usbAccess = false).needsEntry)
        }
    }

    @Test
    fun aPendingPhoneReadCannotInstallAPassportAfterUsbInsertionOrNewRegistration() {
        val original = tap.registrationGeneration
        val empty = UsbReaderSnapshot()
        val replaced = tap.copy(registrationGeneration = original + 1)
        for ((phone, usb) in listOf(tap to wired, replaced to empty)) {
            var current = true
            val read =
                ForegroundDocumentRead(
                    entry = CanSubmission.fromOwnedBytes(ByteArray(CanSubmission.CAN_DIGITS) { '0'.code.toByte() }),
                    current = { current },
                    update = { _, _ -> error("unexpected progress") },
                    complete = { error("unexpected result") },
                )
            assertTrue(tap.ownsDocument(original, empty))
            assertTrue(read.observer.isLive())
            current = phone.ownsDocument(original, usb)
            assertFalse(read.observer.isLive())
            val fields = TravelFields(TravelFields.SIGNATURE)
            read.finish(checkNotNull(TravelResult.decode(ByteArray(Int.SIZE_BYTES * FIELD_COUNT), fields)))
            assertNull(read.take())
        }
    }

    @Test
    fun verifiedStandaloneUsbAccessRestoresTheDocumentRowAfterAnEarlierWrongEntry() {
        val states = listOf(ReaderConnectionStatus.ACCESS_NUMBER_REQUIRED, ReaderConnectionStatus.WRONG_ACCESS_NUMBER)
        for (state in states) {
            val reader = UsbReaderSnapshot(state, CardPresence.PRESENT)
            assertTrue(reader.requestsAccess)
            assertFalse(reader.showsTravelDocument)
            val document = reader.copy(accessKnown = true)
            assertTrue(document.showsTravelDocument)
            assertFalse(document.readyWithCard)
            assertFalse(document.copy(cardPresence = CardPresence.NOT_PRESENT).showsTravelDocument)
        }
        assertFalse(wired.copy(accessKnown = true).showsTravelDocument)
    }

    @Test
    fun eachBuiltInViewExpiresWithItsOriginalRegistration() {
        val noUsb = UsbReaderSnapshot()
        val replaced = tap.copy(registrationGeneration = tap.registrationGeneration + 1)
        for (selected in listOf(card, null)) {
            val view = travelView(selected, null, noUsb, tap)
            assertFalse(view.usb)
            assertTrue(view.sameRegistration(tap))
            assertFalse(view.sameRegistration(replaced))
            assertEquals(selected == null, view.sameRegistration(tap.copy(travelRevision = tap.travelRevision + 1)))
        }
        assertTrue(travelView(card, null, wired, tap).sameRegistration(replaced))
    }

    @Test
    fun aReaderWithoutReusableAccessAsksOnlyWhenALocalImageIsSelected() {
        val view = travelView(card, null, wired, tap)
        assertTrue(view.needsEntry)
        view.begin(null)
        view.started = false
        for (picture in DocumentPicture.entries) {
            assertFalse(view.needsEntry)
            assertTrue(view.waitForAccess(picture, typed = false, cached = false))
            assertTrue(view.needsEntry)
            assertEquals(picture, view.requestedPicture)
            assertFalse(view.waitForAccess(picture, typed = true, cached = false))
            view.begin(view.requestedPicture)
            assertNull(view.requestedPicture)
            assertEquals(picture, view.loading)
            view.started = false
        }
    }

    @Test
    fun aRejectedCachedReadCanAskAgainInTheSameView() {
        val view = travelView(card, null, wired.copy(accessKnown = true), tap)
        assertFalse(view.needsEntry)
        assertFalse(view.waitForAccess(null, typed = false, cached = true))
        view.begin(null)
        view.started = false
        view.failed = true
        view.requireAccess(null)
        assertTrue(view.needsEntry)
        assertNull(view.requestedPicture)
        view.begin(null)
        assertFalse(view.failed)
        assertFalse(view.needsEntry)
    }

    @Test
    fun anotherLeafWithSameDisplayedNameLeavesTheSelectedIdentityOnNfc() {
        val other =
            details.copy(
                authenticationIdentity = AuthenticationCardIdentity.of("other leaf".encodeToByteArray()),
            )
        val view = travelView(card, null, wired.copy(cardDetails = other), tap)
        assertTrue(view.canRead)
        assertFalse(view.usb)
        assertFalse(view.needsEntry)
        assertEquals(details.authenticationIdentity, view.identity)
    }

    @Test
    fun noImageActionForOrganizationOrUnboundIdentity() {
        val none = UsbReaderSnapshot()
        val organization = tap.copy(cardKind = NfcCardKind.ORGANIZATION)
        assertFalse(travelView(card, null, none, organization).canRead)
        assertFalse(travelView(card.copy(details = null), null, wired, tap).canRead)
        val employee = wired.copy(referenceScheme = NativePinReferenceScheme.ORGANIZATIONAL)
        assertFalse(travelView(card, null, employee, tap).canRead)
    }

    @Test
    fun explicitStandaloneScanUsesNoRegisteredIdentity() {
        val view = travelView(null, null, UsbReaderSnapshot(), tap)
        assertTrue(view.canRead)
        assertTrue(view.needsEntry)
        assertNull(view.identity)
    }

    @Test
    fun approvalNamesExactlyTheSelectedFieldsInDocumentOrder() {
        val labels =
            listOf(
                R.string.travel_portrait,
                R.string.travel_signature,
                R.string.travel_surname,
                R.string.travel_given_names,
                R.string.travel_birth,
                R.string.travel_sex,
                R.string.travel_personal_number,
                R.string.travel_nationality,
                R.string.travel_issuer,
                R.string.travel_type,
                R.string.travel_number,
                R.string.travel_expiry,
            )
        val firstUnknown = 1 shl labels.size
        assertEquals(firstUnknown - 1, TravelFields.ALL)
        for (mask in 1 until firstUnknown) {
            val selected = labels.filterIndexed { index, _ -> mask and (1 shl index) != 0 }
            assertEquals(selected, travelDisclosureLabels(TravelFields(mask)))
        }
    }

    @Test
    fun withdrawalIsFinalEvenWhenAResultArrivesLate() {
        var cancellations = 0
        val optional = TravelFields(TravelFields.SIGNATURE)
        val approval =
            TravelApproval(
                "operation",
                "Computer",
                null,
                optional,
                shown = {},
                approve = { true },
                progress = { _, _ -> true },
                complete = {
                    assertNull(it)
                    cancellations++
                },
            )
        approval.revoke()
        approval.revoke()
        assertFalse(approval.active)
        val allEmpty = ByteArray(Int.SIZE_BYTES * FIELD_COUNT)
        approval.finish(checkNotNull(TravelResult.decode(allEmpty, optional)))
        assertEquals(1, cancellations)
    }

    @Test
    fun cardLossWaitsForStatusAndDiffersFromDecliningOrInvalidData() =
        runBlocking {
            var answers = 0

            fun newRequest() =
                TravelApproval(
                    "test",
                    "Computer",
                    null,
                    TravelFields(RappTravelField.SURNAME),
                    shown = {},
                    approve = { true },
                    progress = { _, _ -> true },
                    complete = { answers++ },
                )
            val loss = newRequest()
            loss.withdraw()
            loss.revoke()
            assertFalse(loss.active)
            assertEquals(0, answers)
            loss.reported()
            loss.reported()
            assertEquals(1, answers)
            assertEquals(RappCardFailure.CARD_ERROR, loss.failure())
            val invalid = newRequest()
            invalid.validationFailed()
            assertEquals(RappCardFailure.OPERATION_FAILED, invalid.failure())
            val decline = newRequest()
            decline.revoke()
            assertEquals(RappCardFailure.USER_CANCELLED, decline.failure())
        }

    @Test
    fun dismissalAbortsAStalledTransportBeforeACompletionCanEscape() =
        runBlocking {
            var aborted = false
            val prompt =
                TravelApproval(
                    "test",
                    "Computer",
                    null,
                    TravelFields(RappTravelField.SURNAME),
                    shown = {},
                    approve = { true },
                    progress = { _, _ -> true },
                    complete = {},
                )
            val delivery = prompt.prepareDelivery()
            delivery.onAbort { aborted = true }
            val answer = async(start = CoroutineStart.UNDISPATCHED) { delivery.await() }
            prompt.revoke()
            assertTrue(aborted)
            delivery.finish(true)
            assertFalse(answer.await())
        }

    @Test
    fun anUndecodableImageRejectsTheWholeResult() {
        val fields = TravelFields(TravelFields.SIGNATURE or RappTravelField.SURNAME.value.toInt())
        val invalid =
            java.nio.ByteBuffer
                .allocate(Int.SIZE_BYTES * FIELD_COUNT + 2)
                .putInt(0)
                .putInt(1)
                .put(0)
                .putInt(1)
                .put('X'.code.toByte())
                .array()
        val result = checkNotNull(TravelResult.decode(invalid, fields))
        assertNull(TravelDetails.validated(result))
    }

    private companion object {
        const val FIELD_COUNT = 12
    }
}
