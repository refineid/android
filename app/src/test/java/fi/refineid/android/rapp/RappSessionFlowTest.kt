// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import fi.refineid.android.core.TravelFields
import fi.refineid.android.usb.CardPresence
import fi.refineid.android.usb.ReaderConnectionStatus
import fi.refineid.android.usb.UsbReaderSnapshot
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import uniffi.refineid_rapp.RappBindingException
import uniffi.refineid_rapp.RappCardKeyProfile
import uniffi.refineid_rapp.RappCardReader
import uniffi.refineid_rapp.RappCardTravel
import uniffi.refineid_rapp.RappCloseReason
import uniffi.refineid_rapp.RappOperationBridge
import uniffi.refineid_rapp.RappPairRecord
import uniffi.refineid_rapp.RappProgressEvent
import uniffi.refineid_rapp.RappRequesterSessionEnd
import uniffi.refineid_rapp.RappSessionBridge
import uniffi.refineid_rapp.RappSignatureAlgorithm
import uniffi.refineid_rapp.RappSigningAvailability
import uniffi.refineid_rapp.RappTerminalReason
import uniffi.refineid_rapp.RappTravelDocument
import uniffi.refineid_rapp.RappTravelField
import uniffi.refineid_rapp.rappRandomByteCounts
import java.io.IOException
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * One RAPP v26.11.2 session between a requester and a custodian bridge,
 * read through the app's typed binding border: the custodian's ready, card
 * status, consent, reads, the retry floor, deadlines, liveness and the
 * pairing_revoked close either end sends.
 */
class RappSessionFlowTest {
    private companion object {
        const val NOW = 1_000UL
        const val WALL_MS = 1_700_000_000_000UL
        const val LIFETIME_MS = 120_000UL
        const val SHORT_LIFETIME_MS = 1_000UL

        /** Silence after which an endpoint pings, and after which the session ends (section 8.3). */
        const val PING_AFTER_SILENCE_MS = 5_000UL
        const val SESSION_SILENCE_LIMIT_MS = 30_000UL
        const val ORIGIN = "https://login.example.fi"
        const val DISPLAY_NAME = "Workstation"
        const val PLATFORM = "Windows"

        /** Sessions opened one after another, each told the card and the reader afresh. */
        const val SESSIONS = 2
        const val CHALLENGE_TEXT = "synthetic login challenge"
        const val DIGEST_ALGORITHM = "SHA-384"
        val PROFILES = listOf("fi.refineid.card-status", "fi.refineid.authentication", "fi.refineid.document-signing")
        val RANDOM_BYTE_COUNTS = rappRandomByteCounts()
    }

    @Before
    fun setUp() {
        RappNativeTestLibrary.require()
    }

    private val random = SecureRandom()

    private fun random(size: ULong) = ByteArray(size.toInt()).also(random::nextBytes)

    private class Pairing(
        val requester: RappPairRecord,
        val requesterVault: RappMemoryVault,
        val custodian: RappPairRecord,
        val custodianVault: RappMemoryVault,
    )

    private fun pairing(): Pairing {
        val (requester, custodian) = RappTestOffers.pairRecords(PROFILES, NOW)
        val pairing = Pairing(requester, RappMemoryVault(), custodian, RappMemoryVault())
        requester.persistDeviceOnly(pairing.requesterVault)
        custodian.persistDeviceOnly(pairing.custodianVault)
        return pairing
    }

    /** Both ends of one session after `Noise_KK`, authentication not yet entered. */
    private fun handshake(pairing: Pairing): Pair<RappSessionBridge, RappSessionBridge> {
        val requester =
            RappSessionBridge.beginRequester(pairing.requester, pairing.requesterVault, RappTestOffers.STREAM_PROFILE)
        val custodian =
            RappSessionBridge.beginProxy(pairing.custodian, pairing.custodianVault, RappTestOffers.STREAM_PROFILE)
        custodian.readHandshakeFrame(requester.writeHandshakeFrame())
        requester.readHandshakeFrame(custodian.writeHandshakeFrame())
        return requester to custodian
    }

    /** An established session: the custodian sent `session.ready` and the requester verified it. */
    private fun establish(pairing: Pairing = pairing()): Pair<RappOperationBridge, RappOperationBridge> {
        val (requester, custodian) = handshake(pairing)
        custodian.enterAuthentication()
        requester.enterAuthentication()
        return RappTestOffers.establish(requester, custodian, LIFETIME_MS, NOW)
    }

    /** Hands a sent frame to [peer] and types what it makes of it. */
    private fun RappBridgeOutcome.deliverTo(
        peer: RappOperationBridge,
        now: ULong = NOW,
    ): RappBridgeOutcome = RappBridgeOutcome.from(peer.receiveFrame((this as RappBridgeOutcome.Send).frame, now))

    private fun send(call: () -> uniffi.refineid_rapp.RappBridgeAction): RappBridgeOutcome =
        RappBridgeOutcome.from(call())

    private fun challengeDigest(): ByteArray =
        MessageDigest.getInstance(DIGEST_ALGORITHM).digest(CHALLENGE_TEXT.encodeToByteArray())

    /** Brings a browser authentication to the custodian's consent. */
    private fun consent(
        requester: RappOperationBridge,
        custodian: RappOperationBridge,
        operationId: RappOperationId,
        expiresAfterMs: ULong = LIFETIME_MS,
    ): RappBridgeOutcome {
        val request =
            send {
                requester.beginBrowserAuthentication(
                    operationId.toWire(),
                    ORIGIN,
                    RappCardKeyProfile.ECDSA_P384,
                    RappSignatureAlgorithm.ECDSA_SHA384,
                    challengeDigest(),
                    NOW,
                    expiresAfterMs,
                )
            }
        val admitted = request.deliverTo(custodian) as RappBridgeOutcome.Admitted
        assertEquals(operationId, admitted.operationId)
        return admitted
    }

    @Test
    fun anIncompatibleBootstrapIsDifferentFromANetworkOrInputFailure() {
        val reach = RappPairingSearch.Reach()
        assertEquals(RappPairingSearch.Outcome.VersionMismatch, reach.noneTried(incompatibleOffer = true))
        reach.record(RappPairingSearch.Attempt.NotOpened)
        assertEquals(RappPairingSearch.Outcome.Unreachable, reach.noneTried(incompatibleOffer = true))
        assertEquals(RappPairingSearch.Outcome.Unreachable, reach.noneTried())
        reach.record(RappPairingSearch.Attempt.Refused)
        assertEquals(RappPairingSearch.Outcome.NoneFound, reach.noneTried())
        reach.record(RappPairingSearch.Attempt.VersionMismatch)
        reach.record(RappPairingSearch.Attempt.NotOpened)
        assertEquals(RappPairingSearch.Outcome.VersionMismatch, reach.noneTried())
    }

    @Test
    fun scannerWithdrawalSendsBothFramesAndEndsOnlyTheOutstandingTravelRequest() {
        val (requester, custodian) = establish()
        val operation = RappOperationId.random(random)
        val id = operation.toWire()
        val nameOnly =
            RappTravelField.SURNAME.value
                .toInt()
                .toUShort()

        fun report(available: Boolean) =
            report(custodian, RappCardReport(RappOfferedCard.Absent, RappCardReader.ABSENT, travel = available))
        val initial = report(true).deliverTo(requester) as RappBridgeOutcome.CardStatus
        assertEquals(RappCardStatus.Absent(travel = true), initial.status)
        send { requester.beginReadTravelDocument(id, nameOnly, null, NOW, LIFETIME_MS) }.deliverTo(custodian)
        assertTrue(send { custodian.prerequisitesComplete(id, NOW) } is RappBridgeOutcome.AwaitApproval)
        val withdrawal = report(false) as RappBridgeOutcome.Send
        val responses = mutableListOf<RappBridgeOutcome>()
        withdrawal.transmit { responses.add(RappBridgeOutcome.from(requester.receiveFrame(it, NOW))) }
        val interrupted = checkNotNull(withdrawal.interrupted)
        assertEquals(operation, interrupted.operationId)
        val terminal = responses.filterIsInstance<RappBridgeOutcome.Terminal>().single()
        assertEquals(operation, terminal.operationId)
        assertEquals(interrupted.reason, terminal.reason)
        assertTrue(responses.any { it is RappBridgeOutcome.CardStatus })
    }

    @Test
    fun aBoundTravelReadSurvivesOnlyUnrelatedScannerChanges() {
        val (requester, custodian) = establish()
        val operation = RappOperationId.random(random)
        val id = operation.toWire()
        val der = "synthetic authentication leaf".encodeToByteArray()
        val fingerprint = MessageDigest.getInstance("SHA-256").digest(der)
        val nameOnly =
            RappTravelField.SURNAME.value
                .toInt()
                .toUShort()

        fun status(
            standalone: Boolean,
            bound: RappCardTravel,
        ) = send {
            custodian.reportCardStatus(
                der,
                RappCardReader.ATTACHED,
                RappSigningAvailability.UNAVAILABLE,
                standalone,
                bound,
            )
        }

        fun start(binding: ByteArray?) =
            send { requester.beginReadTravelDocument(id, nameOnly, binding, NOW, LIFETIME_MS) }
        val scan = status(true, RappCardTravel.UNAVAILABLE).deliverTo(requester) as RappBridgeOutcome.CardStatus
        assertTrue(scan.status.travel)
        assertEquals(RappCardTravel.UNAVAILABLE, (scan.status as RappCardStatus.Present).cardTravel)
        assertThrows(RappBindingException::class.java) { start(fingerprint) }
        val bound = status(false, RappCardTravel.AVAILABLE).deliverTo(requester) as RappBridgeOutcome.CardStatus
        assertFalse(bound.status.travel)
        assertEquals(RappCardTravel.AVAILABLE, (bound.status as RappCardStatus.Present).cardTravel)
        assertThrows(RappBindingException::class.java) { start(null) }
        assertTrue(start(fingerprint).deliverTo(custodian) is RappBridgeOutcome.Admitted)
        assertTrue(send { custodian.prerequisitesComplete(id, NOW) } is RappBridgeOutcome.AwaitApproval)
        for (standalone in listOf(true, false)) {
            val update = status(standalone, RappCardTravel.AVAILABLE) as RappBridgeOutcome.Send
            assertNull(update.interrupted)
            assertTrue(update.deliverTo(requester) is RappBridgeOutcome.CardStatus)
        }
        val withdrawal = status(true, RappCardTravel.UNAVAILABLE) as RappBridgeOutcome.Send
        assertEquals(operation, withdrawal.interrupted?.operationId)
        val responses = mutableListOf<RappBridgeOutcome>()
        withdrawal.transmit { responses.add(RappBridgeOutcome.from(requester.receiveFrame(it, NOW))) }
        assertTrue((responses.first() as RappBridgeOutcome.CardStatus).status.travel)
        assertEquals(operation, (responses.last() as RappBridgeOutcome.Terminal).operationId)
    }

    @Test
    fun standaloneTravelReadRequiresApprovalAndPublishesOnlyRequestedName() {
        val document = standaloneTravel(TravelFields(RappTravelField.SURNAME))
        assertEquals("TEST", document.surname)
        assertNull(document.documentNumber)
        assertNull(document.portrait)
        assertNull(document.signature)
        assertNull(document.signatureAvailable)
    }

    @Test
    fun fullTextReportsWhetherTheSignatureWasListedWithoutReadingItsImage() {
        for (absent in listOf(false, true)) {
            val document = standaloneTravel(TravelFields(TravelFields.DETAILS), signatureAbsent = absent)
            assertEquals(!absent, document.signatureAvailable)
            assertEquals("TD3", document.documentType)
            assertNull(document.portrait)
            assertNull(document.signature)
        }
    }

    private fun standaloneTravel(
        fields: TravelFields,
        signatureAbsent: Boolean = false,
    ): RappTravelDocument {
        val (requester, custodian) = establish()
        val id = RappOperationId.random(random).toWire()
        val fileSize = TEST_FILE_SIZE
        val scanner = RappCardReport(RappOfferedCard.Absent, RappCardReader.ABSENT, travel = true)
        report(custodian, scanner).deliverTo(requester)
        val admitted =
            send {
                requester.beginReadTravelDocument(id, fields.mask.toUShort(), null, NOW, LIFETIME_MS)
            }.deliverTo(custodian)
        assertTrue(admitted is RappBridgeOutcome.Admitted)
        val pending = send { custodian.prerequisitesComplete(id, NOW) } as RappBridgeOutcome.AwaitApproval
        val prompt = pending.request as RappRequest.ReadTravel
        assertEquals(fields.mask, prompt.fields.mask)
        assertNull(prompt.identity)
        send { custodian.reportProgress(id, RappProgressEvent.CONSENT_SHOWN) }.deliverTo(requester)
        val command = send { custodian.approve(id, NOW) } as RappBridgeOutcome.ExecuteCommand
        assertTrue(command.request is RappRequest.ReadTravel)
        send { custodian.reportProgress(id, RappProgressEvent.WAITING_FOR_CARD) }.deliverTo(requester)
        send { custodian.reportProgress(id, RappProgressEvent.CARD_WAIT_ENDED) }.deliverTo(requester)
        send { custodian.reportTravelProgress(id, fileSize, fileSize, NOW) }.deliverTo(requester)
        var action =
            testTravelDocument(prompt.fields, signatureAbsent = signatureAbsent).use { read ->
                custodian.completeTravel(id, read.toRappDocument(prompt.fields), NOW)
            }
        var result = requester.receiveFrame(checkNotNull(action.frame), NOW)
        while (action.moreTravelFrames) {
            assertNull(result.result)
            action = custodian.nextTravelFrame(id, NOW)
            result = requester.receiveFrame(checkNotNull(action.frame), NOW)
        }
        return checkNotNull(result.result?.travelDocument)
    }

    @Test
    fun cardStatusNamesThePresentCardByItsCertificateFingerprint() {
        val der = RappTestCertificate.der
        assumeTrue("OpenSSL makes the synthetic certificate", der != null)
        val certificate = checkNotNull(RappCertificate.fromDer(checkNotNull(der)))
        val (requester, custodian) = establish()

        val present =
            send {
                custodian.reportCardStatus(
                    certificate.toWire(),
                    RappCardReader.ABSENT,
                    RappSigningAvailability.AVAILABLE,
                    travel = false,
                    cardTravel = RappCardTravel.UNAVAILABLE,
                )
            }.deliverTo(requester)
        val status = (present as RappBridgeOutcome.CardStatus).status as RappCardStatus.Present
        assertEquals(RappCertificateFingerprint.of(certificate), status.fingerprint)
        assertEquals(RappSigningAvailability.AVAILABLE, status.signing)
        val deferred =
            send {
                custodian.reportCardStatus(
                    certificate.toWire(),
                    RappCardReader.ABSENT,
                    RappSigningAvailability.ON_DEMAND,
                    travel = false,
                    cardTravel = RappCardTravel.UNAVAILABLE,
                )
            }.deliverTo(requester)
        val pending = (deferred as RappBridgeOutcome.CardStatus).status as RappCardStatus.Present
        assertEquals(status.fingerprint, pending.fingerprint)
        assertEquals(RappSigningAvailability.ON_DEMAND, pending.signing)
        val restricted =
            send {
                custodian.reportCardStatus(
                    certificate.toWire(),
                    RappCardReader.ABSENT,
                    RappSigningAvailability.PIN2_CHANGE_REQUIRED,
                    travel = false,
                    cardTravel = RappCardTravel.UNAVAILABLE,
                )
            }.deliverTo(requester)
        val changed = (restricted as RappBridgeOutcome.CardStatus).status as RappCardStatus.Present
        assertEquals(status.fingerprint, changed.fingerprint)
        assertEquals(RappSigningAvailability.PIN2_CHANGE_REQUIRED, changed.signing)

        val absent =
            send {
                custodian.reportCardStatus(
                    null,
                    RappCardReader.ABSENT,
                    RappSigningAvailability.UNAVAILABLE,
                    travel = false,
                    cardTravel = RappCardTravel.UNAVAILABLE,
                )
            }.deliverTo(requester)
        assertEquals(RappCardStatus.Absent(travel = false), (absent as RappBridgeOutcome.CardStatus).status)
    }

    @Test
    fun movingTheSameCardToUsbKeepsTheIdentityWhileSigningIsRechecked() =
        runBlocking {
            val der = RappTestCertificate.der
            assumeTrue("OpenSSL makes the synthetic certificate", der != null)
            val certificate = checkNotNull(RappCertificate.fromDer(checkNotNull(der)))
            val (requester, custodian) = establish()
            val change = RappReaderChange(RappCardRoute.Nfc(1L), RappCardRoute.Usb(1, ready = true), certificate)
            val offered = RappOfferedCard.Present(certificate, RappSigningAvailability.AVAILABLE)
            val checking = change.beforeSigningCheck { offered }
            val states =
                listOf(offered, checking, offered).map { card ->
                    val frame = report(custodian, RappCardReport(card, RappCardReader.ATTACHED))
                    val update = frame.deliverTo(requester) as RappBridgeOutcome.CardStatus
                    val status = update.status as RappCardStatus.Present
                    assertEquals(RappCardReader.ATTACHED, update.reader)
                    assertEquals(RappCertificateFingerprint.of(certificate), status.fingerprint)
                    status.signing
                }
            assertEquals(
                listOf(
                    RappSigningAvailability.AVAILABLE,
                    RappSigningAvailability.UNAVAILABLE,
                    RappSigningAvailability.AVAILABLE,
                ),
                states,
            )
        }

    @Test
    fun aDetachedReaderIsReportedOnEverySessionWithItsCardGone() {
        val der = RappTestCertificate.der
        assumeTrue("OpenSSL makes the synthetic certificate", der != null)
        val certificate = checkNotNull(RappCertificate.fromDer(checkNotNull(der)))
        val inReader =
            RappCardReport(
                RappOfferedCard.Present(certificate, RappSigningAvailability.AVAILABLE),
                RappCardReport.readerOf(UsbReaderSnapshot(ReaderConnectionStatus.READY, CardPresence.PRESENT)),
            )
        // Detaching the reader publishes the controller's empty snapshot and
        // takes the card in it; this phone holds no NFC card.
        val detached = RappCardReport(RappOfferedCard.Absent, RappCardReport.readerOf(UsbReaderSnapshot()))
        assertNotEquals("a detachment is a change to report", inReader, detached)

        repeat(SESSIONS) {
            val (requester, custodian) = establish()
            val before = report(custodian, inReader).deliverTo(requester) as RappBridgeOutcome.CardStatus
            assertTrue(before.status is RappCardStatus.Present)
            assertEquals(RappCardReader.ATTACHED, before.reader)

            val after = report(custodian, detached).deliverTo(requester) as RappBridgeOutcome.CardStatus
            assertEquals(RappCardStatus.Absent(travel = false), after.status)
            assertEquals(RappCardReader.ABSENT, after.reader)
        }
    }

    @Test
    fun anNfcCardTheHolderAddedStaysPresentWhenTheReaderLeaves() {
        val der = RappTestCertificate.der
        assumeTrue("OpenSSL makes the synthetic certificate", der != null)
        val certificate = checkNotNull(RappCertificate.fromDer(checkNotNull(der)))
        val (requester, custodian) = establish()
        val offered = RappOfferedCard.Present(certificate, RappSigningAvailability.AVAILABLE)
        val added = RappCardReport(offered, RappCardReport.readerOf(UsbReaderSnapshot()))

        val status = report(custodian, added).deliverTo(requester) as RappBridgeOutcome.CardStatus
        assertEquals(
            RappCertificateFingerprint.of(certificate),
            (status.status as RappCardStatus.Present).fingerprint,
        )
        assertEquals(RappCardReader.ABSENT, status.reader)
    }

    /** Sends [report] as the dispatcher does: the certificate it names and the reader. */
    private fun report(
        custodian: RappOperationBridge,
        report: RappCardReport,
    ): RappBridgeOutcome =
        send {
            custodian.reportCardStatus(
                report.certificateWire(),
                report.reader,
                report.signing,
                report.travel,
                report.cardTravel,
            )
        }

    @Test
    fun aReadSkipsConsentAndAnswersWithTheCertificate() {
        val der = RappTestCertificate.der
        assumeTrue("OpenSSL makes the synthetic certificate", der != null)
        val certificate = checkNotNull(RappCertificate.fromDer(checkNotNull(der)))
        val (requester, custodian) = establish()
        val operationId = RappOperationId.random(random)

        val request =
            send {
                requester.beginReadCertificate(
                    operationId = operationId.toWire(),
                    signatureCertificate = false,
                    localStartMs = NOW,
                    expiresAfterMs = LIFETIME_MS,
                )
            }
        assertTrue(request.deliverTo(custodian) is RappBridgeOutcome.Admitted)
        val read = send { custodian.prerequisitesComplete(operationId.toWire(), NOW) } as RappBridgeOutcome.ExecuteRead
        assertSame(RappRequest.ReadAuthenticationCertificate, read.request)

        val completed =
            send { custodian.completeCertificate(operationId.toWire(), certificate.toWire()) }.deliverTo(requester)
        completed as RappBridgeOutcome.Completed
        assertEquals(operationId, completed.operationId)
        assertEquals(certificate, (completed.answer as RappAnswer.Certificate).certificate)
    }

    @Test
    fun anAuthenticationAwaitsConsentAndEndsAtTheRetryFloor() {
        val (requester, custodian) = establish()
        val operationId = RappOperationId.random(random)
        consent(requester, custodian, operationId)

        val shown =
            send {
                custodian.prerequisitesComplete(
                    operationId.toWire(),
                    NOW,
                )
            } as RappBridgeOutcome.AwaitApproval
        val asked = shown.request as RappRequest.BrowserAuthenticate
        assertEquals(ORIGIN, asked.origin)
        assertTrue(asked.digest.contentEquals(challengeDigest()))

        val command = send { custodian.approve(operationId.toWire(), NOW) } as RappBridgeOutcome.ExecuteCommand
        assertTrue(command.request is RappRequest.BrowserAuthenticate)
        val ended = send { custodian.retryFloor(operationId.toWire()) }.deliverTo(requester)
        assertEquals(RappTerminalReason.RETRY_FLOOR, (ended as RappBridgeOutcome.Terminal).reason)
    }

    @Test
    fun aDeclinedRequestEndsAsUserCancelledAndTheSessionStays() {
        val (requester, custodian) = establish()
        val first = RappOperationId.random(random)
        consent(requester, custodian, first)
        send { custodian.prerequisitesComplete(first.toWire(), NOW) }
        val ended = send { custodian.deny(first.toWire()) }.deliverTo(requester)
        assertEquals(RappTerminalReason.USER_CANCELLED, (ended as RappBridgeOutcome.Terminal).reason)

        consent(requester, custodian, RappOperationId.random(random))
    }

    @Test
    fun aRequestPastItsDeadlineIsCancelledBeforeConsent() {
        val (requester, custodian) = establish()
        val operationId = RappOperationId.random(random)
        consent(requester, custodian, operationId, expiresAfterMs = SHORT_LIFETIME_MS)

        val afterDeadline = NOW + SHORT_LIFETIME_MS + SHORT_LIFETIME_MS
        val cancelled = send { custodian.prerequisitesComplete(operationId.toWire(), afterDeadline) }
        assertTrue(cancelled is RappBridgeOutcome.Send)
        val ended = cancelled.deliverTo(requester, afterDeadline)
        assertEquals(RappTerminalReason.OPERATION_EXPIRED, (ended as RappBridgeOutcome.Terminal).reason)
    }

    @Test
    fun theSessionCarriesBothNamesIntoThePairRecords() {
        val pairing = pairing()
        establish(pairing)
        assertEquals(RappTestOffers.PHONE_NAME, pairing.requester.metadata().peerDisplayName)
        assertEquals(RappTestOffers.COMPUTER_NAME, pairing.custodian.metadata().peerDisplayName)
    }

    @Test
    fun aClosingEndpointWaitsForTheEchoAndAnswersNothingElse() {
        val (requester, custodian) = establish()
        val close = send { custodian.closeWithReason(RappCloseReason.SERVICE_WITHDRAWN) }
        assertTrue((close as RappBridgeOutcome.Send).close is RappSentClose.Own)
        assertSame(RappBridgeOutcome.Idle, send { custodian.closeWithReason(RappCloseReason.NORMAL) })

        val echo = close.deliverTo(requester)
        val echoed = (echo as RappBridgeOutcome.Send).close as RappSentClose.Echo
        assertEquals(RappRequesterSessionEnd.WITHDRAWN, echoed.end)
        val acknowledged = echo.deliverTo(custodian)
        assertEquals(RappCloseReason.SERVICE_WITHDRAWN, (acknowledged as RappBridgeOutcome.CloseAcknowledged).reason)
    }

    @Test
    fun crossingClosesAcknowledgeEachOther() {
        val (requester, custodian) = establish()
        val fromCustodian = send { custodian.closeWithReason(RappCloseReason.SERVICE_WITHDRAWN) }
        val fromRequester = send { requester.closeWithReason(RappCloseReason.NORMAL) }

        val atRequester = fromCustodian.deliverTo(requester)
        atRequester as RappBridgeOutcome.CloseAcknowledged
        assertEquals(RappCloseReason.SERVICE_WITHDRAWN, atRequester.reason)
        assertEquals(RappRequesterSessionEnd.WITHDRAWN, atRequester.end)
        val atCustodian = fromRequester.deliverTo(custodian)
        assertEquals(RappCloseReason.NORMAL, (atCustodian as RappBridgeOutcome.CloseAcknowledged).reason)
    }

    @Test
    fun forgettingDuringASessionClosesItAsRevoked() {
        val (requester, custodian) = establish()
        val close = send { custodian.closeWithReason(RappCloseReason.PAIRING_REVOKED) }
        val own = (close as RappBridgeOutcome.Send).close as RappSentClose.Own
        assertEquals(RappCloseReason.PAIRING_REVOKED, own.reason)
        val echo = close.deliverTo(requester)
        val echoed = (echo as RappBridgeOutcome.Send).close as RappSentClose.Echo
        assertEquals(RappCloseReason.PAIRING_REVOKED, echoed.reason)
        assertEquals(RappRequesterSessionEnd.REVOKED, echoed.end)
        val acknowledged = echo.deliverTo(custodian)
        assertEquals(RappCloseReason.PAIRING_REVOKED, (acknowledged as RappBridgeOutcome.CloseAcknowledged).reason)
    }

    @Test
    fun aComputerThatTurnsRemoteUseOffIsForgottenByItsClose() {
        val pairing = pairing()
        val catalog = RappPairCatalog(FakeSharedPreferences())
        val pairId = pairing.custodian.pairing().id
        catalog.savePair(pairId.toWire(), DISPLAY_NAME, PLATFORM, WALL_MS.toLong())
        val (requester, custodian) = establish(pairing)

        val close = send { requester.closeWithReason(RappCloseReason.PAIRING_REVOKED) }
        assertTrue((close as RappBridgeOutcome.Send).close is RappSentClose.Own)
        val echo = close.deliverTo(custodian)
        val echoed = (echo as RappBridgeOutcome.Send).close as RappSentClose.Echo
        assertEquals(RappCloseReason.PAIRING_REVOKED, echoed.reason)
        assertNull(echoed.end)
        assertTrue(echo.deliverTo(requester) is RappBridgeOutcome.CloseAcknowledged)

        val routed = RappStoredPair(catalog.listPairs().single(), pairing.custodian, pairing.custodian.pairing())
        RappPairRevocation.revoke(routed, catalog, pairing.custodianVault)
        assertTrue(catalog.allPairs().isEmpty())
        assertTrue(pairing.custodianVault.isRevoked(pairId.toWire()))
        assertTrue(RappStoredPairs.served(catalog, pairing.custodianVault).isEmpty())
    }

    @Test
    fun authenticatedRevocationStillDestroysThePairingWhenTheEchoCannotBeSent() {
        val pairing = pairing()
        val catalog = RappPairCatalog(FakeSharedPreferences())
        val pairId = pairing.custodian.pairing().id
        catalog.savePair(pairId.toWire(), DISPLAY_NAME, PLATFORM, WALL_MS.toLong())
        val (requester, custodian) = establish(pairing)
        val close = send { requester.closeWithReason(RappCloseReason.PAIRING_REVOKED) }
        val echo = close.deliverTo(custodian) as RappBridgeOutcome.Send
        val routed = RappStoredPair(catalog.listPairs().single(), pairing.custodian, pairing.custodian.pairing())
        val queued =
            echo.transmit(
                failed = { received ->
                    assertEquals(RappCloseReason.PAIRING_REVOKED, received?.reason)
                    RappPairRevocation.revoke(routed, catalog, pairing.custodianVault)
                },
                send = { throw IOException() },
            )
        assertFalse(queued)
        assertTrue(catalog.allPairs().isEmpty())
        assertTrue(pairing.custodianVault.isRevoked(pairId.toWire()))
    }

    @Test
    fun silenceIsPingedAndThenEndsTheSession() {
        val (_, custodian) = establish()
        val ping =
            send { custodian.pollLiveness(NOW + PING_AFTER_SILENCE_MS, random(RANDOM_BYTE_COUNTS.livenessChallenge)) }
        assertTrue(ping is RappBridgeOutcome.Send)
        val ended =
            send {
                custodian.pollLiveness(
                    NOW + SESSION_SILENCE_LIMIT_MS,
                    random(RANDOM_BYTE_COUNTS.livenessChallenge),
                )
            }
        assertTrue(ended is RappBridgeOutcome.Closed)
    }
}

private const val TEST_FILE_SIZE = 700UL
