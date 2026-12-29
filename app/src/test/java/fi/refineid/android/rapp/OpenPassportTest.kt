// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.core.TravelFields
import fi.refineid.android.core.TravelResult
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.refineid_rapp.RappCardReader
import java.nio.ByteBuffer

internal class OpenPassportTest {
    private val session = TravelCanSession()
    private val source = RappCardLifetime.Insertion(RappCardRoute.Nfc(0L))
    private var result: TravelResult? = null
    private var progress = 0

    private fun request(
        mask: Int,
        identity: AuthenticationCardIdentity? = null,
        connection: TravelConnection? = TravelConnection(),
        inserted: RappCardLifetime.Insertion = source,
    ): TravelApproval =
        TravelApproval(
            "operation",
            "Computer",
            identity,
            TravelFields(mask),
            shown = {},
            approve = { true },
            progress = { accepted, total ->
                assertEquals(TOTAL, accepted)
                assertEquals(accepted, total)
                progress++
                true
            },
            waiting = { error("unexpected card wait") },
            access = session,
            complete = { result = it },
        ).also { session.begin(it, inserted, connection) }

    @Test
    fun sendsOnlyRequestedFieldsAcrossAuthenticatedConnections() =
        runBlocking {
            val passport = document()
            val photo = request(TravelFields.PORTRAIT)
            assertTrue(photo.sharePassport(0L, passport) {})
            val first = checkNotNull(result)
            assertTrue(first.portrait.contentEquals(passport.portrait))
            assertNull(first.signature)
            assertNull(first.surname)
            assertNull(first.documentNumber)
            photo.delivered()
            first.close()
            assertTrue(checkNotNull(passport.portrait).any { it != 0.toByte() })

            val details = request(TravelFields.DETAILS)
            assertTrue(details.sharePassport(0L, passport) {})
            val second = checkNotNull(result)
            assertTrue(second.binding()?.matches(passport) == true)
            assertNull(second.portrait)
            assertNull(second.signature)
            assertEquals(2, progress)
            details.delivered()
            second.close()
            passport.close()
            assertFalse(request(TravelFields.ALL).sharePassport(0L, passport) {})
        }

    @Test
    fun onlyFullTextSharesTheSignatureInventoryEvenWhenTheImageIsOmitted() {
        for (listed in listOf(false, true)) {
            document(signatureListed = listed).use { passport ->
                for (mask in 1..TravelFields.ALL) {
                    val fields = TravelFields(mask)
                    checkNotNull(passport.selectPassport(fields)).use { selected ->
                        val response = selected.toRappDocument(fields)
                        val expected = if (mask == TravelFields.DETAILS) listed else null
                        assertEquals(expected, response.signatureAvailable)
                        assertSame(selected.portrait, response.portrait)
                        assertSame(selected.signature, response.signature)
                    }
                }
            }
        }
    }

    @Test
    fun requiresAnAuthenticatedStandaloneRequestOnTheSameScanner() =
        runBlocking {
            val passport = document()
            val mask = TravelFields.ALL
            val identity = AuthenticationCardIdentity.of("leaf".encodeToByteArray())
            val usb = RappCardLifetime.Insertion(RappCardRoute.Usb(0, true))
            assertFalse(request(mask, identity).sharePassport(0L, passport) {})
            assertFalse(request(mask, connection = null).sharePassport(0L, passport) {})
            assertFalse(request(mask, inserted = usb).sharePassport(0L, passport) {})
            assertFalse(request(mask).sharePassport(1L, passport) {})
            passport.invalidateCount()
            assertFalse(request(mask).sharePassport(0L, passport) {})
            assertNull(result)
            assertEquals(0, progress)
            passport.close()
        }

    @Test
    fun scannerChangesInvalidateBothPendingAndSelectedSingleFieldReads() =
        runBlocking {
            val passport = document()
            val first = request(TravelFields.PORTRAIT)
            assertTrue(session.keepStandaloneScan())
            assertFalse(first.sharePassport(0L, passport) {})
            val second = request(TravelFields.SURNAME)
            assertTrue(second.sharePassport(0L, passport) {})
            assertFalse(session.keepStandaloneScan())
            val selected = checkNotNull(result)
            assertNull(selected.portrait)
            assertNull(selected.documentNumber)
            val pending = second.prepareDelivery()
            var aborted = false
            pending.onAbort { aborted = true }
            session.checkAccess(RappCardReport(RappOfferedCard.Absent, RappCardReader.ABSENT, travel = false))
            assertTrue(aborted)
            assertFalse(second.liveIn(true))
            selected.close()
            passport.close()
        }

    @Test
    fun lockOrDismissalAbortsEvenAQueuedPassportDelivery() =
        runBlocking {
            val passport = document()
            for (lock in listOf(false, true)) {
                val request = request(TravelFields.SIGNATURE)
                assertTrue(request.sharePassport(0L, passport) {})
                val selected = checkNotNull(result)
                val delivery = request.prepareDelivery()
                var aborted = false
                delivery.onAbort { aborted = true }
                if (lock) session.background() else request.revoke()
                assertTrue(aborted)
                assertFalse(request.liveIn(true))
                selected.close()
            }
            passport.close()
        }

    private fun document(signatureListed: Boolean = true): TravelResult {
        val values =
            listOf(
                "face",
                if (signatureListed) "mark" else "",
                "TEST",
                "NAME",
                "1990-01-01",
                "X",
                "",
                "FIN",
                "FIN",
                "TD3",
                "TEST",
                "2030-01-01",
            ).map { it.encodeToByteArray() }
        val encoded = ByteBuffer.allocate(Int.SIZE_BYTES + 1 + values.size * Int.SIZE_BYTES + values.sumOf { it.size })
        val absent: Byte = if (signatureListed) 0 else 1
        encoded.putInt(TOTAL).put(absent)
        values.forEach { encoded.putInt(it.size).put(it) }
        return checkNotNull(TravelResult.decodePassport(encoded.array(), extended = true))
    }

    private companion object {
        const val TOTAL = 4096
    }
}
