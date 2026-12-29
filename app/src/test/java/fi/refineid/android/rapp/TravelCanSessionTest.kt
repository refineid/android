// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.core.CanSubmission
import fi.refineid.android.core.TravelFields
import fi.refineid.android.core.TravelResult
import fi.refineid.android.nfc.NfcReaderSnapshot
import fi.refineid.android.nfc.NfcReaderStatus
import fi.refineid.android.ui.travelView
import fi.refineid.android.usb.UsbReaderSnapshot
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.refineid_rapp.RappCardReader
import java.nio.ByteBuffer

class TravelCanSessionTest {
    private val session = TravelCanSession()
    private val source = RappCardLifetime.Insertion(RappCardRoute.Nfc(0L))
    private val tap = NfcReaderSnapshot(status = NfcReaderStatus.WAITING_FOR_CARD)
    private var approvals = 0
    private var released = 0

    private fun request(
        mask: Int,
        insertion: RappCardLifetime.Insertion = source,
        identity: AuthenticationCardIdentity? = null,
    ): TravelApproval =
        TravelApproval(
            "operation",
            "Computer",
            identity,
            TravelFields(mask),
            shown = {},
            approve = {
                approvals++
                true
            },
            progress = { _, _ -> true },
            access = session,
            complete = {
                if (it != null) {
                    released++
                    it.close()
                }
            },
        ).also { session.begin(it, insertion) }

    private fun document(
        fields: TravelFields,
        issuer: String = "FIN",
        type: String = "TD3",
        number: String = "TEST",
    ): TravelResult {
        val values =
            listOf(
                if (fields.portrait) "face" else "",
                if (fields.signature) "mark" else "",
                if (fields.surname) "TEST" else "",
                "",
                if (fields.dateOfBirth) "1990-01-01" else "",
                if (fields.sex) "X" else "",
                "",
                if (fields.nationality) "FIN" else "",
                issuer,
                type,
                number,
                if (fields.dateOfExpiry) "2030-01-01" else "",
            ).map { it.encodeToByteArray() }
        val buffer = ByteBuffer.allocate(values.size * Int.SIZE_BYTES + values.sumOf { it.size })
        values.forEach { buffer.putInt(it.size).put(it) }
        return checkNotNull(TravelResult.decode(buffer.array(), fields))
    }

    private fun details(): CanSubmission {
        val initial = request(TravelFields.DETAILS)
        assertTrue(travelView(null, initial, UsbReaderSnapshot(), tap).needsEntry)
        runBlocking { assertTrue(initial.approve()) }
        val entry = CanSubmission.fromOwnedBytes(ByteArray(CanSubmission.CAN_DIGITS) { '0'.code.toByte() })
        checkNotNull(session.checkout(initial, entry)).close()
        initial.finish(document(initial.fields))
        initial.delivered()
        // The dispatcher and the UI both retire the prompt after the last frame.
        initial.revoke()
        return entry
    }

    @Test
    fun eachImageRequiresAnotherDecisionAndItsOwnFreshReadWithoutAnotherEntry() =
        runBlocking {
            val entry = details()
            for (selection in listOf(PORTRAIT, SIGNATURE)) {
                val image = request(selection)
                val view = travelView(null, image, UsbReaderSnapshot(), tap)
                assertFalse(view.needsEntry)
                assertFalse(view.started)
                assertNull(view.details)
                assertEquals(approvals, released)
                assertNull(session.checkout(image, null))
                assertTrue(image.approve())
                checkNotNull(session.checkout(image, null)).close()
                assertNull(session.checkout(image, null))
                image.finish(document(image.fields))
                image.delivered()
                image.revoke()
            }
            assertEquals(THREE_READS, approvals)
            assertEquals(THREE_READS, released)
            session.clear()
            assertNull(entry.copyBytes())
        }

    @Test
    fun everyIdentifierIsCheckedBeforeReleaseAndMismatchWipesTheEntry() {
        val fields = TravelFields(PORTRAIT)
        val replacements =
            listOf(
                document(fields, issuer = "UTO"),
                document(fields, type = "TD1"),
                document(fields, number = "OTHER"),
            )
        for (replacement in replacements) {
            val entry = details()
            val before = released
            val image = request(PORTRAIT)
            runBlocking { assertTrue(image.approve()) }
            checkNotNull(session.checkout(image, null)).close()
            image.finish(replacement)
            assertEquals(before, released)
            assertTrue(checkNotNull(replacement.portrait).all { it == 0.toByte() })
            assertNull(entry.copyBytes())
            assertFalse(session.available(request(SIGNATURE)))
        }
    }

    @Test
    fun newDocumentUnboundSelectionDifferentInsertionAndIdentityCannotReuse() {
        val changes =
            listOf(
                { request(TravelFields.DETAILS) },
                { request(TravelFields.PORTRAIT) },
                { request(PORTRAIT, RappCardLifetime.Insertion(source.route)) },
                { request(PORTRAIT, identity = AuthenticationCardIdentity.of("leaf".encodeToByteArray())) },
            )
        for (change in changes) {
            val entry = details()
            val next = change()
            assertFalse(session.available(next))
            runBlocking { assertTrue(next.approve()) }
            assertNull(session.checkout(next, null))
            assertNull(entry.copyBytes())
        }
    }

    @Test
    fun backgroundRevokesAnApprovedImageAndAbortsEvenAnAlreadyQueuedDelivery() =
        runBlocking {
            val entry = details()
            val image = request(PORTRAIT)
            assertTrue(image.liveIn(foreground = false))
            assertTrue(image.approve())
            assertFalse(image.liveIn(foreground = false))
            checkNotNull(session.checkout(image, null)).close()
            image.finish(document(image.fields))
            val delivery = image.prepareDelivery()
            var aborted = false
            delivery.onAbort { aborted = true }
            // The writer is queued but the dispatcher has not started waiting for it.
            session.background()
            assertTrue(aborted)
            assertFalse(image.liveIn(foreground = true))
            delivery.finish(true)
            assertFalse(delivery.await())
            image.delivered()
            assertNull(entry.copyBytes())
            assertFalse(session.available(request(SIGNATURE)))
        }

    @Test
    fun readerChangesAreObservedEvenBeforeTheFirstReportFinishes() {
        val routes = RappCardLifetime()
        val absent = routes.observeReader(RappCardReader.ABSENT)
        val attached = routes.observeReader(RappCardReader.ATTACHED)
        assertTrue(attached === routes.observeReader(RappCardReader.ATTACHED))
        val detached = routes.observeReader(RappCardReader.ABSENT)
        assertTrue(detached === routes.reader)
        assertFalse(absent === detached)
        assertFalse(attached === detached)
        assertNull(routes.report)
    }

    @Test
    fun declineWithdrawalFailedReadUnsentResponseAndBackgroundEachWipeAndRejectLateResults() {
        val endings =
            listOf<(TravelApproval) -> Unit>(
                { it.revoke() },
                { it.withdraw() },
                { it.finish(null) },
                {
                    it.finish(document(it.fields))
                    it.revoke()
                },
                { session.background() },
            )
        for (end in endings) {
            val entry = details()
            val image = request(PORTRAIT)
            runBlocking { assertTrue(image.approve()) }
            val pending = checkNotNull(session.checkout(image, null))
            end(image)
            assertNull(pending.copyBytes())
            assertNull(entry.copyBytes())
            val before = released
            image.finish(document(image.fields))
            image.delivered()
            assertEquals(before, released)
            assertFalse(session.available(request(SIGNATURE)))
        }
    }

    private companion object {
        const val PORTRAIT = TravelFields.BINDING or TravelFields.PORTRAIT
        const val SIGNATURE = TravelFields.BINDING or TravelFields.SIGNATURE
        const val THREE_READS = 3
    }
}
