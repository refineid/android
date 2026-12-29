// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import fi.refineid.android.R
import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.core.NfcCardKind
import fi.refineid.android.core.PersonCardDetails
import fi.refineid.android.core.TravelFields
import fi.refineid.android.core.TravelResult
import fi.refineid.android.nfc.NfcReaderSnapshot
import fi.refineid.android.nfc.NfcReaderStatus
import fi.refineid.android.rapp.RappCardFailure
import fi.refineid.android.rapp.TravelApproval
import fi.refineid.android.rapp.TravelDelivery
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
            canTravel = true,
        )
    private val wired =
        UsbReaderSnapshot(
            status = ReaderConnectionStatus.READY,
            cardPresence = CardPresence.PRESENT,
            citizen = true,
            cardDetails = details,
        )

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
        assertFalse(travelView(card, null, wired.copy(citizen = false), tap).canRead)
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
        for (mask in 1..TravelFields.ALL) {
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
                    TravelFields(TravelFields.SURNAME),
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
                    TravelFields(TravelFields.SURNAME),
                    shown = {},
                    approve = { true },
                    progress = { _, _ -> true },
                    complete = {},
                )
            val delivery = TravelDelivery { prompt.active }
            delivery.onAbort { aborted = true }
            val answer = async(start = CoroutineStart.UNDISPATCHED) { prompt.deliver(delivery) }
            prompt.revoke()
            assertTrue(aborted)
            delivery.finish(true)
            assertFalse(answer.await())
        }

    @Test
    fun anUndecodableImageRejectsTheWholeResult() {
        val fields = TravelFields(TravelFields.SIGNATURE or TravelFields.SURNAME)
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
