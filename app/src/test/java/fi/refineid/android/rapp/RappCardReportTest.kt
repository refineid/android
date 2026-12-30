// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import fi.refineid.android.TravelAvailability
import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.core.CardActivationNeeds
import fi.refineid.android.core.CardManagementResult
import fi.refineid.android.core.CardManagementScheme
import fi.refineid.android.core.CredentialHealth
import fi.refineid.android.core.MINIMUM_REMAINING_ATTEMPTS
import fi.refineid.android.core.NativeCertificateReadFailure
import fi.refineid.android.core.NativeCertificateReadResult
import fi.refineid.android.core.NativePin1State
import fi.refineid.android.core.NativePin2State
import fi.refineid.android.core.NativePinReferenceScheme
import fi.refineid.android.core.PinRetries
import fi.refineid.android.prime.needsRegistration
import fi.refineid.android.rapp.RappTestCertificate.certificate
import fi.refineid.android.usb.CardPresence
import fi.refineid.android.usb.ReaderConnectionStatus
import fi.refineid.android.usb.UsbReaderSnapshot
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.refineid_rapp.RappCardReader
import uniffi.refineid_rapp.RappCardTravel
import uniffi.refineid_rapp.RappSigningAvailability

/** Whether `card.status` reports a card reader on the phone (RAPP v26.11.2 section 8.4 item 1). */
class RappCardReportTest {
    private val ready =
        CredentialHealth(
            pin1State = NativePin1State.NoInformation,
            pin2State = NativePin2State.Remaining(PinRetries(MINIMUM_REMAINING_ATTEMPTS)),
            pukState = NativePin1State.NoInformation,
            scheme = NativePinReferenceScheme.ESTONIAN,
            pin2ChangeKnown = true,
            activationScheme = CardManagementScheme.UNKNOWN,
            activationNeeds = CardActivationNeeds(pin1 = false, pin2 = false),
        )

    @Test
    fun firstUseAndLastAttemptDoNotReadASigningLeaf() {
        val first = ready.copy(pin2RequiresChangeBeforeSigning = true)
        val last = ready.copy(pin2State = NativePin2State.Remaining(PinRetries(MINIMUM_REMAINING_ATTEMPTS - 1)))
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

    @Test
    fun travelWaitCannotFollowAReaderSwitchOrReturnToAnEarlierInsertion() {
        val routes = RappCardLifetime()
        val usb = RappCardRoute.Usb(1, ready = true)
        val first = routes.observe(usb)
        val card = RappOfferedCard.Present(certificate(), RappSigningAvailability.UNAVAILABLE)
        val report = RappCardReport(card, RappCardReader.ATTACHED, cardTravel = RappCardTravel.AVAILABLE)
        val identity = checkNotNull(AuthenticationCardIdentity.of(card.certificate.toWire()))
        assertNull(routes.travelSource(usb, identity))
        var continuous = true
        val beforeReport = checkNotNull(routes.captureTravel(usb) { { true } })
        assertFalse(beforeReport.live(usb, identity))
        routes.publish(first, report) { true }
        assertFalse(beforeReport.live(usb, identity))
        val queued = checkNotNull(routes.captureTravel(usb) { { continuous } })
        val beforeSwitch = checkNotNull(routes.captureTravel(usb) { { true } })
        assertTrue(queued.live(usb, identity))
        continuous = false
        assertFalse(queued.live(usb, identity))
        val waiting = checkNotNull(routes.travelSource(usb, identity))
        assertEquals(first, waiting)
        val nfc = RappCardRoute.Nfc(1L)
        assertNull(routes.travelSource(nfc, identity))
        routes.observe(nfc)
        val returned = routes.observe(usb)
        assertNull(routes.travelSource(usb, identity))
        routes.publish(returned, report) { true }
        assertEquals(returned, routes.travelSource(usb, identity))
        assertNotEquals(waiting, routes.travelSource(usb, identity))
        assertFalse(beforeSwitch.live(usb, identity))
    }

    @Test
    fun travelRequiresTheCurrentReportedFingerprintEvenWithoutARouteChange() {
        val routes = RappCardLifetime()
        val phone = RappCardRoute.Nfc(1L)
        val source = routes.observe(phone)
        val card = RappOfferedCard.Present(certificate(), RappSigningAvailability.UNAVAILABLE)
        val report = RappCardReport(card, RappCardReader.ABSENT, travel = true, cardTravel = RappCardTravel.AVAILABLE)
        val identity = checkNotNull(AuthenticationCardIdentity.of(card.certificate.toWire()))
        routes.publish(source, report) { true }
        assertEquals(source, routes.travelSource(phone, identity))
        val queued = checkNotNull(routes.captureTravel(phone) { { true } })
        routes.publish(source, RappCardReport(RappOfferedCard.Absent, report.reader, travel = true)) { true }
        assertNull(routes.travelSource(phone, identity))
        assertEquals(source, routes.travelSource(phone, null))
        routes.publish(source, report) { true }
        assertFalse(queued.live(phone, identity))
        assertTrue(queued.live(phone, null))
        val bound = checkNotNull(routes.captureTravel(phone) { { true } })
        routes.publish(source, report.copy(travel = false)) { true }
        assertNull(routes.travelSource(phone, null))
        assertTrue(bound.live(phone, identity))
        routes.publish(source, report) { true }
        assertFalse(queued.live(phone, null))
        val fresh = checkNotNull(routes.captureTravel(phone) { { true } })
        assertTrue(fresh.live(phone, identity))
        routes.withdrawTravel()
        assertFalse(fresh.live(phone, null))
        assertFalse(fresh.live(phone, identity))
    }

    @Test
    fun losingJustCardTravelRetiresBoundWorkEvenIfTheSameLeafReturns() {
        val routes = RappCardLifetime()
        val phone = RappCardRoute.Nfc(1L)
        val source = routes.observe(phone)
        val card = RappOfferedCard.Present(certificate(), RappSigningAvailability.UNAVAILABLE)
        val base = RappCardReport(card, RappCardReader.ABSENT)
        val identity = checkNotNull(base.identity)
        val both = base.withTravel(TravelAvailability(standalone = true, card = identity))
        val other = AuthenticationCardIdentity.of(certificate().toWire())
        val scanner = base.withTravel(TravelAvailability(standalone = true, card = other))
        assertEquals(RappCardTravel.UNAVAILABLE, scanner.cardTravel)
        assertEquals(RappCardTravel.AVAILABLE, both.cardTravel)
        routes.publish(source, both) { true }
        val pending = checkNotNull(routes.captureTravel(phone) { { true } })
        routes.publish(source, scanner) { true }
        assertNull(routes.travelSource(phone, identity))
        assertTrue(pending.live(phone, null))
        routes.publish(source, both) { true }
        assertTrue(pending.live(phone, null))
        assertFalse(pending.live(phone, identity))
    }

    @Test
    fun captureWhileUnavailableNeverGainsTheRestoredCapability() {
        val routes = RappCardLifetime()
        val phone = RappCardRoute.Nfc(1L)
        val source = routes.observe(phone)
        val card = RappOfferedCard.Present(certificate(), RappSigningAvailability.UNAVAILABLE)
        val both = RappCardReport(card, RappCardReader.ABSENT, travel = true, cardTravel = RappCardTravel.AVAILABLE)
        val identity = checkNotNull(both.identity)
        routes.publish(source, both) { true }
        var available = false
        val pendingWithdrawal = checkNotNull(routes.captureTravel(phone) { { available } })
        available = true
        assertFalse(pendingWithdrawal.live(phone, identity))
        assertFalse(pendingWithdrawal.live(phone, null))
        routes.publish(source, both.copy(cardTravel = RappCardTravel.UNAVAILABLE)) { true }
        val onlyScanner = checkNotNull(routes.captureTravel(phone) { { true } })
        routes.publish(source, both) { true }
        assertTrue(onlyScanner.live(phone, null))
        assertFalse(onlyScanner.live(phone, identity))
        routes.publish(source, both.copy(travel = false)) { true }
        val onlyBound = checkNotNull(routes.captureTravel(phone) { { true } })
        routes.publish(source, both) { true }
        assertFalse(onlyBound.live(phone, null))
        assertTrue(onlyBound.live(phone, identity))
    }

    @Test
    fun onlyAContinuousStandaloneScannerSurvivesANewLoginRegistration() {
        val routes = RappCardLifetime()
        val first = RappCardRoute.Nfc(1L)
        val next = RappCardRoute.Nfc(2L)
        val card = RappOfferedCard.Present(certificate(), RappSigningAvailability.UNAVAILABLE)
        val both = RappCardReport(card, RappCardReader.ABSENT, travel = true, cardTravel = RappCardTravel.AVAILABLE)
        val identity = checkNotNull(both.identity)
        routes.publish(routes.observe(first), both) { true }
        val queued = checkNotNull(routes.captureTravel(first) { { true } })
        assertTrue(queued.live(next, null))
        assertFalse(queued.live(next, identity))
        val replacement = routes.observe(next)
        assertTrue(queued.live(next, null))
        val scanner = RappCardReport(RappOfferedCard.Absent, both.reader, travel = true)
        routes.publish(replacement, scanner) { true }
        assertTrue(queued.live(next, null))
        routes.publish(replacement, both) { true }
        assertTrue(queued.live(next, null))
        assertFalse(queued.live(next, identity))
        routes.observe(RappCardRoute.Usb(1, ready = true))
        routes.publish(routes.observe(next), both) { true }
        assertFalse(queued.live(next, null))
    }

    @Test
    fun aTravelUpdateKeepsTheSigningSelectionWhenARecheckFindsTheSameOffer() {
        val routes = RappCardLifetime()
        val source = routes.observe(RappCardRoute.Nfc(1L))
        val selected = RappOfferedCard.Present(certificate(), RappSigningAvailability.AVAILABLE, certificate())
        val initial = RappCardReport(selected, RappCardReader.ABSENT, travel = true)
        routes.publish(source, initial) { true }
        val checked = RappOfferedCard.Present(selected.certificate, selected.signing, selected.qualified)
        val changed = initial.copy(card = checked, cardTravel = RappCardTravel.AVAILABLE)
        routes.publish(source, changed) { true }
        assertSame(selected, routes.report?.card)
        assertEquals(RappCardTravel.AVAILABLE, routes.report?.cardTravel)
        val restricted = RappOfferedCard.Present(selected.certificate, RappSigningAvailability.UNAVAILABLE)
        routes.publish(source, changed.copy(card = restricted)) { true }
        assertSame(restricted, routes.report?.card)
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
