// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.core.TravelFields
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TravelImageConsentTest {
    private val session = TravelCanSession()
    private val peer = TravelConnection()
    private val usb = RappCardLifetime.Insertion(RappCardRoute.Usb(0, true))
    private val leaf = AuthenticationCardIdentity.of("leaf".encodeToByteArray())
    private var inserted = true
    private var unlocked = true

    private fun request(
        mask: Int,
        connection: TravelConnection = peer,
        source: RappCardLifetime.Insertion = usb,
        identity: AuthenticationCardIdentity? = null,
        monitored: Boolean = true,
        cached: Boolean = true,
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
                progress = { _, _ -> true },
                authorized = { unlocked && prompt.liveIn(foreground = true) },
                access = session,
                complete = { it?.close() },
            )
        session.begin(prompt, source, connection)
        prompt.images?.observe(0, cached, monitored) { inserted }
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
                    { request(SIGNATURE or TravelFields.SURNAME) },
                )
            for (change in changes) {
                details().delivered()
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
            val image = request(SIGNATURE)
            assertTrue(image.images?.covered == true)
            assertTrue(image.approve())
            assertTrue(image.finish(testTravelDocument(image.fields)))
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
        const val PORTRAIT = TravelFields.BINDING or TravelFields.PORTRAIT
        const val SIGNATURE = TravelFields.BINDING or TravelFields.SIGNATURE
    }
}
