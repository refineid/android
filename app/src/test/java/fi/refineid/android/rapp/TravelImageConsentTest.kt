// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.core.TravelFields
import fi.refineid.android.core.TravelResult
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.refineid_rapp.RappCardReader
import uniffi.refineid_rapp.RappCardTravel
import uniffi.refineid_rapp.RappSigningAvailability
import uniffi.refineid_rapp.RappTravelField

class TravelImageConsentTest {
    private val session = TravelCanSession()
    private val peer = TravelConnection()
    private val usb = RappCardLifetime.Insertion(RappCardRoute.Usb(0, true))
    private val leaf = AuthenticationCardIdentity.of("leaf".encodeToByteArray())
    private var inserted = true
    private var unlocked = true
    private val counts = mutableListOf<Pair<Int, Int>>()
    private var report: () -> Boolean = { true }

    private fun request(
        mask: Int,
        connection: TravelConnection = peer,
        source: RappCardLifetime.Insertion = usb,
        identity: AuthenticationCardIdentity? = null,
        monitored: Boolean = true,
        cached: Boolean = true,
        complete: (TravelResult?) -> Unit = { it?.close() },
    ): TravelApproval {
        lateinit var prompt: TravelApproval
        prompt =
            TravelApproval(
                "operation",
                "Computer",
                identity,
                TravelFields(mask),
                shown = {},
                approve = { unlocked },
                progress = { accepted, total ->
                    counts.add(accepted to total)
                    report()
                },
                authorized = { unlocked && prompt.liveIn(foreground = true) },
                access = session,
                complete = complete,
            )
        session.begin(prompt, source, connection)
        session.observeUsb(prompt, 0, cached, monitored) { inserted }
        return prompt
    }

    private suspend fun details(identity: AuthenticationCardIdentity? = null): TravelApproval {
        val text = request(TravelFields.DETAILS, identity = identity, cached = false)
        assertTrue(text.images?.includesImages == true)
        assertFalse(text.images?.covered == true)
        assertTrue(text.approve())
        assertTrue(text.finish(testTravelDocument(text.fields)))
        return text
    }

    private suspend fun deliverImage(
        mask: Int,
        total: Int,
        hit: Boolean = false,
        identity: AuthenticationCardIdentity? = null,
    ) {
        var result: TravelResult? = null
        val image = request(mask, identity = identity) { result = it }
        assertTrue(image.images?.covered == true)
        assertFalse(image.reuseImage { error("Before approval") })
        assertTrue(image.approve())
        counts.clear()
        var complete = false
        assertEquals(hit, image.reuseImage { complete = true })
        assertEquals(hit, complete)
        if (!hit) {
            assertTrue(counts.isEmpty())
            assertTrue(image.progress(total, total))
            assertTrue(image.finish(testTravelDocument(image.fields)))
        }
        assertEquals(listOf(total to total), counts)
        checkNotNull(result).use { read ->
            testTravelDocument(image.fields).use { expected ->
                assertArrayEquals(expected.portrait, read.portrait)
                assertArrayEquals(expected.signature, read.signature)
                assertTrue(expected.binding()?.matches(read) == true)
                assertNull(read.displayName)
            }
            val delivery = image.prepareDelivery()
            if (!hit) assertNull(session.copyImage(image))
            delivery.finish(true)
            assertTrue(delivery.await())
            image.delivered(read = read)
        }
    }

    @Test
    fun eachImageRetainsItsOwnBytesAndCompletedTotalOnlyAfterDelivery() =
        runBlocking {
            details(leaf).delivered()
            deliverImage(PORTRAIT, FACE_TOTAL, identity = leaf)
            deliverImage(SIGNATURE, MARK_TOTAL, identity = leaf)
            deliverImage(PORTRAIT, FACE_TOTAL, hit = true, identity = leaf)
            deliverImage(SIGNATURE, MARK_TOTAL, hit = true, identity = leaf)
            deliverImage(PORTRAIT, FACE_TOTAL, hit = true, identity = leaf)
            details(leaf).delivered()
            deliverImage(PORTRAIT, FACE_TOTAL, identity = leaf)
        }

    @Test
    fun missingSignatureAndIncompleteCountCannotSupplyAnotherRequest() =
        runBlocking {
            details().delivered()
            for (missing in listOf(true, false)) {
                var result: TravelResult? = null
                val image = request(SIGNATURE) { result = it }
                assertTrue(image.approve())
                assertFalse(image.reuseImage { error("Unverified image") })
                assertTrue(image.progress(if (missing) MARK_TOTAL else 0, MARK_TOTAL))
                val fields = if (missing) TravelFields(TravelFields.BINDING) else image.fields
                assertTrue(image.finish(testTravelDocument(fields)))
                checkNotNull(result).use { image.delivered(read = it) }
            }
            deliverImage(SIGNATURE, MARK_TOTAL)
        }

    @Test
    fun expiredIdleProofAndWithdrawnFingerprintCannotReviveOnTheSameRoute() =
        runBlocking {
            details().delivered()
            deliverImage(PORTRAIT, FACE_TOTAL)
            inserted = false
            session.checkAccess()
            inserted = true
            assertFalse(request(PORTRAIT).images?.covered == true)

            details(leaf).delivered()
            deliverImage(PORTRAIT, FACE_TOTAL, identity = leaf)
            session.checkAccess(RappCardReport(RappOfferedCard.Absent, RappCardReader.ATTACHED, travel = true))
            assertFalse(request(PORTRAIT, identity = leaf).images?.covered == true)
        }

    @Test
    fun onlyWithdrawalOfTheApprovedCapabilityRetiresItsImages() =
        runBlocking {
            val card = RappOfferedCard.Present(RappTestCertificate.certificate(), RappSigningAvailability.UNAVAILABLE)
            val bound = RappCardReport(card, RappCardReader.ATTACHED, cardTravel = RappCardTravel.AVAILABLE)
            val standalone = RappCardReport(card, RappCardReader.ATTACHED, travel = true)
            val identity = checkNotNull(bound.identity)
            for ((live, withdrawn) in listOf(bound to standalone, standalone to bound)) {
                val selection = if (live.travel) null else identity
                details(selection).delivered()
                deliverImage(PORTRAIT, FACE_TOTAL, identity = selection)
                session.checkAccess(live)
                deliverImage(PORTRAIT, FACE_TOTAL, hit = true, identity = selection)
                session.checkAccess(withdrawn)
                session.checkAccess(live)
                assertFalse(request(PORTRAIT, identity = selection).images?.covered == true)
            }
        }

    @Test
    fun lossOfCardTravelAbortsDeliveryEvenWhenStandaloneRemainsAvailable() =
        runBlocking {
            val card = RappOfferedCard.Present(RappTestCertificate.certificate(), RappSigningAvailability.UNAVAILABLE)
            val standalone = RappCardReport(card, RappCardReader.ATTACHED, travel = true)
            val identity = checkNotNull(standalone.identity)
            details(identity).delivered()
            deliverImage(PORTRAIT, FACE_TOTAL, identity = identity)
            val image = request(PORTRAIT, identity = identity)
            assertTrue(image.approve())
            assertTrue(image.reuseImage {})
            val delivery = image.prepareDelivery()
            var aborted = false
            delivery.onAbort { aborted = true }
            session.checkAccess(standalone)
            assertTrue(aborted)
            assertFalse(image.active)
            assertFalse(delivery.await())
            assertFalse(request(PORTRAIT, identity = identity).images?.covered == true)
        }

    @Test
    fun losingTheMonitorImmediatelyAbortsABlockedImageWriter() =
        runBlocking {
            details().delivered()
            deliverImage(PORTRAIT, FACE_TOTAL)
            val image = request(PORTRAIT)
            assertTrue(image.approve())
            assertTrue(image.reuseImage {})
            val delivery = image.prepareDelivery()
            var aborted = false
            delivery.onAbort { aborted = true }
            assertFalse(aborted)
            inserted = false
            session.checkAccess()
            assertTrue(aborted)
            assertFalse(image.active)
            assertFalse(delivery.await())
            inserted = true
            assertFalse(request(PORTRAIT).images?.covered == true)
        }

    @Test
    fun progressExceptionErasesTheGrantAndRetiresTheHit() =
        runBlocking {
            details().delivered()
            deliverImage(PORTRAIT, FACE_TOTAL)
            val image = request(PORTRAIT) { assertNull(it) }
            assertTrue(image.approve())
            report = { error("Lost connection") }
            assertThrows(IllegalStateException::class.java) { image.reuseImage {} }
            assertFalse(image.active)
            assertFalse(request(PORTRAIT).images?.covered == true)
        }

    @Test
    fun progressFailureOrRevocationDuringAHitCannotReleaseEitherImage() =
        runBlocking {
            for (cancel in listOf(false, true)) {
                details().delivered()
                deliverImage(PORTRAIT, FACE_TOTAL)
                deliverImage(SIGNATURE, MARK_TOTAL)
                val image = request(PORTRAIT) { assertNull(it) }
                assertTrue(image.approve())
                report = {
                    if (cancel) session.background()
                    cancel
                }
                assertTrue(image.reuseImage { error("Cancelled") })
                report = { true }
                assertFalse(request(SIGNATURE).images?.covered == true)
            }
        }

    @Test
    fun onlyExactImageAndBindingAreCoveredOnTheOriginalConnection() =
        runBlocking {
            details(leaf).delivered()
            for (selection in listOf(PORTRAIT, SIGNATURE)) {
                val image = request(selection, identity = leaf)
                assertTrue(image.images?.covered == true)
                assertTrue(image.approve())
                assertTrue(image.finish(testTravelDocument(image.fields)))
                val delivery = image.prepareDelivery()
                delivery.finish(true)
                assertTrue(delivery.await())
                image.delivered()
            }
            assertFalse(request(SIGNATURE).images?.covered == true)
        }

    @Test
    fun aNewDecisionDiscardsPreviousPermissionEvenWithTheSameRequesterName() =
        runBlocking {
            val changes =
                listOf(
                    { request(PORTRAIT, connection = TravelConnection()) },
                    { request(PORTRAIT, source = RappCardLifetime.Insertion(usb.route)) },
                    { request(PORTRAIT, identity = leaf) },
                    { request(PORTRAIT, monitored = false) },
                    { request(PORTRAIT, cached = false) },
                    { request(TravelFields.PORTRAIT) },
                    { request(PORTRAIT or TravelFields.SIGNATURE) },
                    { request(SIGNATURE or RappTravelField.SURNAME.value.toInt()) },
                )
            for (change in changes) {
                details().delivered()
                deliverImage(PORTRAIT, FACE_TOTAL)
                val next = change()
                assertFalse(next.images?.covered == true)
                next.revoke()
                assertFalse(request(SIGNATURE).images?.covered == true)
            }
        }

    @Test
    fun cachedCanPollingReaderAndNfcRegistrationCannotGrantImageAccess() =
        runBlocking {
            assertFalse(request(PORTRAIT).images?.covered == true)
            val polling = request(TravelFields.DETAILS, monitored = false)
            assertFalse(polling.images?.includesImages == true)
            assertTrue(polling.approve())
            assertTrue(polling.finish(testTravelDocument(polling.fields)))
            polling.delivered()
            assertFalse(request(PORTRAIT).images?.covered == true)
            val nfc = RappCardLifetime.Insertion(RappCardRoute.Nfc(0L))
            assertTrue(request(TravelFields.DETAILS, source = nfc).images == null)
        }

    @Test
    fun queuedExpiredCancelledOrLateDetailsCannotAuthorizeARead() =
        runBlocking {
            val endings =
                listOf<(TravelApproval) -> Unit>(
                    { it.prepareDelivery() },
                    { it.delivered(success = false) },
                    { it.withdraw() },
                    { it.revoke() },
                    { session.background() },
                    { session.clear() },
                )
            for (end in endings) {
                val text = details()
                end(text)
                val image = request(PORTRAIT)
                text.delivered()
                assertFalse(image.images?.covered == true)
                assertFalse(request(SIGNATURE).images?.covered == true)
            }
        }

    @Test
    fun lockAndRemovalBeforeTheLastSendPreventPermission() =
        runBlocking {
            val text = details()
            unlocked = false
            text.delivered()
            unlocked = true
            assertFalse(request(PORTRAIT).images?.covered == true)
            val next = details()
            inserted = false
            next.delivered()
            inserted = true
            assertFalse(request(PORTRAIT).images?.covered == true)
        }

    @Test
    fun everyExplicitUsbDecisionAndQueuedDeliveryRequireTheOriginalCheckout() =
        runBlocking {
            for (selection in listOf(TravelFields.BINDING, PORTRAIT)) {
                val waiting = request(selection)
                assertFalse(waiting.images?.covered == true)
                inserted = false
                assertFalse(waiting.approve())
                waiting.revoke()
                inserted = true
                val explicit = request(selection)
                assertTrue(explicit.approve())
                assertTrue(explicit.finish(testTravelDocument(explicit.fields)))
                val queued = explicit.prepareDelivery()
                inserted = false
                assertFalse(queued.live())
                queued.finish(true)
                assertFalse(queued.await())
                explicit.revoke()
                inserted = true
            }
        }

    @Test
    fun screenEventRetiresAnIdleGrantAndAnAlreadyQueuedImage() =
        runBlocking {
            details().delivered()
            session.background()
            assertFalse(request(PORTRAIT).images?.covered == true)

            details().delivered()
            deliverImage(SIGNATURE, MARK_TOTAL)
            val image = request(SIGNATURE)
            assertTrue(image.images?.covered == true)
            assertTrue(image.approve())
            assertTrue(image.reuseImage {})
            val queued = image.prepareDelivery()
            var aborted = false
            queued.onAbort { aborted = true }
            session.background()
            assertTrue(aborted)
            assertFalse(queued.await())
            assertFalse(request(PORTRAIT).images?.covered == true)
        }

    @Test
    fun differentVerifiedDocumentAndInterruptedTransferRevokeOutstandingAccess() =
        runBlocking {
            details().delivered()
            val replaced = request(PORTRAIT)
            assertTrue(replaced.images?.covered == true)
            assertTrue(replaced.approve())
            assertFalse(replaced.finish(testTravelDocument(replaced.fields, number = "OTHER")))
            assertFalse(request(SIGNATURE).images?.covered == true)

            details().delivered()
            val image = request(SIGNATURE)
            assertTrue(image.approve())
            assertTrue(image.finish(testTravelDocument(image.fields)))
            val queued = image.prepareDelivery()
            inserted = false
            assertFalse(queued.live())
            queued.finish(true)
            assertFalse(queued.await())
            image.revoke()
            inserted = true
            assertFalse(request(PORTRAIT).images?.covered == true)
        }

    private companion object {
        const val FACE_TOTAL = 8125
        const val MARK_TOTAL = 4621
        val PORTRAIT = TravelFields.BINDING or TravelFields.PORTRAIT
        val SIGNATURE = TravelFields.BINDING or TravelFields.SIGNATURE
    }
}
