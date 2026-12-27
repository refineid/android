// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import fi.refineid.android.core.CardActivationNeeds
import fi.refineid.android.core.CardManagementResult
import fi.refineid.android.core.CardManagementScheme
import fi.refineid.android.core.CredentialHealth
import fi.refineid.android.core.NativeCertificateReadFailure
import fi.refineid.android.core.NativeCertificateReadResult
import fi.refineid.android.core.NativePin1State
import fi.refineid.android.core.NativePin2State
import fi.refineid.android.core.NativePinReferenceScheme
import fi.refineid.android.prime.needsRegistration
import fi.refineid.android.usb.CardPresence
import fi.refineid.android.usb.ReaderConnectionStatus
import fi.refineid.android.usb.UsbReaderSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Test
import uniffi.refineid_rapp.RappCardReader
import uniffi.refineid_rapp.RappSigningAvailability

/** Whether `card.status` reports a card reader on the phone (RAPP v26.11.2 section 8.4 item 1). */
class RappCardReportTest {
    private val ready =
        CredentialHealth(
            pin1State = NativePin1State.NoInformation,
            pin2State = NativePin2State.Remaining(RappCardAnswer.MINIMUM_REMAINING_ATTEMPTS),
            pukState = NativePin1State.NoInformation,
            scheme = NativePinReferenceScheme.ESTONIAN,
            pin2ChangeKnown = true,
            activationScheme = CardManagementScheme.UNKNOWN,
            activationNeeds = CardActivationNeeds(pin1 = false, pin2 = false),
        )

    @Test
    fun firstUseAndLastAttemptDoNotReadASigningLeaf() {
        val first = ready.copy(pin2RequiresChangeBeforeSigning = true)
        val last = ready.copy(pin2State = NativePin2State.Remaining(RappCardAnswer.MINIMUM_REMAINING_ATTEMPTS - 1))
        val inactive = ready.copy(activationNeeds = CardActivationNeeds(pin1 = true, pin2 = true))
        val unknown = ready.copy(pin2State = NativePin2State.NoInformation)

        fun status(health: CredentialHealth) =
            RappSigningEvidence
                .read(
                    CardManagementResult.Success(health),
                ) { error("unexpected certificate read") }
                .availability
        assertEquals(RappSigningAvailability.PIN2_CHANGE_REQUIRED, status(first))
        for (health in listOf(
            last,
            last.copy(pin2RequiresChangeBeforeSigning = true),
            inactive,
            unknown,
            ready.copy(pin2ChangeKnown = false),
            ready.copy(scheme = NativePinReferenceScheme.CITIZEN),
        )) {
            assertEquals(RappSigningAvailability.UNAVAILABLE, status(health))
        }
    }

    @Test
    fun twoAttemptsPermitDiscoveryButMissingLeafDoesNotPermitSigning() {
        var read = false
        val evidence =
            RappSigningEvidence.read(CardManagementResult.Success(ready)) {
                read = true
                NativeCertificateReadResult.Failure(NativeCertificateReadFailure.REJECTED)
            }
        assertEquals(true, read)
        assertEquals(RappSigningAvailability.UNAVAILABLE, evidence.availability)
        assertNull(evidence.qualified)
    }

    @Test
    fun fieldLossGivesNoRestrictionButKnownRestrictionsWithdrawSigning() {
        val interrupted =
            RappSigningEvidence.read(CardManagementResult.Success(ready)) {
                NativeCertificateReadResult.Failure(NativeCertificateReadFailure.TRANSPORT_ERROR)
            }
        assertEquals(true, interrupted.interrupted)
        assertNull(RappSigningEvidence.restriction(RappCardFailure.CARD_ERROR))
        for (failure in listOf(RappCardFailure.RETRY_FLOOR, RappCardFailure.PIN2_BLOCKED)) {
            assertEquals(RappSigningAvailability.UNAVAILABLE, RappSigningEvidence.restriction(failure)?.availability)
        }
        assertEquals(
            RappSigningAvailability.PIN2_CHANGE_REQUIRED,
            RappSigningEvidence.restriction(RappCardFailure.PIN2_CHANGE_REQUIRED)?.availability,
        )
    }

    @Test
    fun aColdTapOfTheRegisteredCardDoesNotReplaceSigningEvidence() {
        val auth = "synthetic authentication certificate".encodeToByteArray()
        assertEquals(false, needsRegistration(true, auth, auth.copyOf()))
        assertEquals(true, needsRegistration(false, auth, auth.copyOf()))
        assertEquals(true, needsRegistration(true, null, auth))
        assertEquals(true, needsRegistration(true, auth, "replacement".encodeToByteArray()))
    }

    @Test
    fun aFastReturnOfTheSamePhoneCardInvalidatesTheEarlierRead() {
        val routes = RappCardLifetime()
        val usb = RappCardRoute.Usb(1, ready = true)
        val first = routes.observe(usb)
        assertEquals(first, routes.observe(usb))
        val registration = routes.observe(RappCardRoute.Nfc(1L))
        assertNotEquals(first, routes.observe(usb))
        assertNotEquals(registration, routes.observe(RappCardRoute.Nfc(1L)))
        assertNotEquals(routes.current, routes.observe(RappCardRoute.Nfc(2L)))
    }

    @Test
    fun aDetachedOrMissingReaderIsAbsent() {
        assertEquals(RappCardReader.ABSENT, RappCardReport.readerOf(UsbReaderSnapshot()))
    }

    @Test
    fun anyConnectedReaderIsAttachedWithOrWithoutACard() {
        for (status in ReaderConnectionStatus.entries - ReaderConnectionStatus.NOT_CONNECTED) {
            for (presence in listOf(null, CardPresence.PRESENT, CardPresence.NOT_PRESENT)) {
                assertEquals(
                    "$status $presence",
                    RappCardReader.ATTACHED,
                    RappCardReport.readerOf(UsbReaderSnapshot(status, presence)),
                )
            }
        }
    }

    @Test
    fun theReaderAloneChangingIsAChangeToReport() {
        assertNotEquals(
            RappCardReport(RappOfferedCard.Absent, RappCardReader.ATTACHED),
            RappCardReport(RappOfferedCard.Absent, RappCardReader.ABSENT),
        )
        assertEquals(
            RappCardReport(RappOfferedCard.Absent, RappCardReader.ABSENT),
            RappCardReport(RappOfferedCard.Absent, RappCardReader.ABSENT),
        )
    }

    @Test
    fun anAbsentCardNamesNoCertificate() {
        assertNull(RappCardReport(RappOfferedCard.Absent, RappCardReader.ATTACHED).certificateWire())
    }
}
