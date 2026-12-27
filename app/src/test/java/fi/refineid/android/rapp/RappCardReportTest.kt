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
import fi.refineid.android.testutil.TestCertificates
import fi.refineid.android.usb.CardPresence
import fi.refineid.android.usb.ReaderConnectionStatus
import fi.refineid.android.usb.UsbReaderSnapshot
import kotlinx.coroutines.runBlocking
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
    fun sameCardKeepsOnlyItsAuthenticationIdentityAcrossReaders() =
        runBlocking {
            val nfc = RappCardRoute.Nfc(1L)
            val usb = RappCardRoute.Usb(1, ready = true)
            val auth = certificate()
            val same = checkNotNull(RappCertificate.fromDer(auth.toWire()))
            val full = RappOfferedCard.Present(same, RappSigningAvailability.AVAILABLE, certificate())
            for ((from, to) in listOf(nfc to usb, usb to nfc)) {
                val interim = RappReaderChange(from, to, auth).beforeSigningCheck { full }
                assertEquals(RappOfferedCard.Present(auth, RappSigningAvailability.UNAVAILABLE), interim)
                assertNull((interim as RappOfferedCard.Present).qualified)
            }
        }

    @Test
    fun aDifferentCertificateWithTheSameNameOrNoCertificateEndsPresence() =
        runBlocking {
            val change = RappReaderChange(RappCardRoute.Nfc(1L), RappCardRoute.Usb(1, ready = true), certificate())
            val other = RappOfferedCard.Present(certificate(), RappSigningAvailability.UNAVAILABLE)
            assertEquals(RappOfferedCard.Absent, change.beforeSigningCheck { other })
            assertEquals(RappOfferedCard.Absent, change.beforeSigningCheck { RappOfferedCard.Absent })
        }

    @Test
    fun reinsertionRegistrationAndUnreadyReadersCannotInheritPresence() =
        runBlocking {
            val auth = certificate()
            val usb = RappCardRoute.Usb(1, ready = true)
            val nfc = RappCardRoute.Nfc(1L)
            val changes =
                listOf(
                    usb to usb.copy(generation = 2),
                    nfc to nfc.copy(registration = 2L),
                    nfc to usb.copy(ready = false),
                    usb.copy(ready = false) to nfc,
                )
            for ((from, to) in changes) {
                val change = RappReaderChange(from, to, auth)
                assertEquals(RappOfferedCard.Absent, change.beforeSigningCheck { error("unexpected read") })
            }
        }

    @Test
    fun returningToNfcBeforeUsbSigningIsReadyKeepsTheConfirmedIdentity() =
        runBlocking {
            val routes = RappCardLifetime()
            val auth = certificate()
            val card = RappOfferedCard.Present(auth, RappSigningAvailability.AVAILABLE, certificate())
            val ready = RappCardReport(card, RappCardReader.ATTACHED)
            val nfc = RappCardRoute.Nfc(1L)
            val first = routes.observe(nfc)
            assertEquals(true, routes.publish(first, ready) { true })
            val usb = routes.observe(RappCardRoute.Usb(1, ready = true))
            val interim = checkNotNull(routes.changeTo(usb)).beforeSigningCheck { card }
            val checking = RappCardReport(interim, ready.reader)
            assertEquals(true, routes.publish(usb, checking) { true })
            val back = routes.observe(nfc)
            val returned = checkNotNull(routes.changeTo(back)).beforeSigningCheck { card }
            assertEquals(RappOfferedCard.Present(auth, RappSigningAvailability.UNAVAILABLE), returned)
            assertEquals(false, routes.publish(usb, ready) { error("stale USB signing update") })
            assertEquals(true, routes.publish(back, checking) { error("duplicate frame") })
            assertEquals(true, routes.reportedOn(back))
            assertEquals(false, routes.reportedOn(first))
            assertEquals(true, routes.publish(back, ready) { true })
            routes.endSession()
            assertNull(routes.report)
            assertEquals(false, routes.reportedOn(back))
        }

    private fun certificate(): RappCertificate {
        val key = TestCertificates.keyPair()
        val der =
            TestCertificates.certificate(
                subjectCommonName = "Test Holder",
                subjectKey = key,
                issuerCommonName = "Test Holder",
                issuerKey = key,
                serialNumber = 1,
                notBefore = "20260101000000Z",
                notAfter = "20280101000000Z",
                certificateAuthority = false,
            )
        return checkNotNull(RappCertificate.fromDer(der))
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
