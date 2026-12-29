// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer

class NativeTravelTest {
    private companion object {
        const val FIELD_COUNT = 12
        const val OUTSIDE_MASK = 4096
        const val TOTAL = 1000
        const val HALF = 500
        const val SAME_PERCENT = 501
        const val ALMOST_DONE = 999
    }

    private fun portrait(): ByteArray {
        val content = "synthetic".encodeToByteArray()
        val buffer = ByteBuffer.allocate(Int.SIZE_BYTES * FIELD_COUNT + content.size)
        buffer.putInt(content.size)
        buffer.put(content)
        return buffer.array()
    }

    @Test
    fun rejectsMissingAndUnrequestedFieldsAndInvalidSelection() {
        assertThrows(IllegalArgumentException::class.java) { TravelFields(0) }
        assertThrows(IllegalArgumentException::class.java) { TravelFields(OUTSIDE_MASK) }
        assertNull(TravelResult.decode(portrait(), TravelFields(TravelFields.SIGNATURE)))
        assertNull(TravelResult.decode(portrait(), TravelFields(TravelFields.ALL)))
        val fields = TravelFields(TravelFields.IMAGES)
        val valid = portrait()
        valid.indices.forEach { length -> assertNull(TravelResult.decode(valid.copyOf(length), fields)) }
        assertNull(TravelResult.decode(valid + valid, fields))
        val data = checkNotNull(TravelResult.decode(valid, fields))
        assertTrue(valid.all { it == 0.toByte() })
        assertNull(data.signature)
        assertArrayEquals("synthetic".encodeToByteArray(), data.portrait)
        data.close()
        assertTrue(checkNotNull(data.portrait).all { it == 0.toByte() })
    }

    @Test
    fun coalescesOnlyCountsInTheSamePercentageAndRetainsLastByte() {
        val seen = mutableListOf<Int>()
        val observer =
            TravelObserver { accepted, total ->
                assertEquals(TOTAL, total)
                seen.add(accepted)
                true
            }
        listOf(HALF, SAME_PERCENT, ALMOST_DONE, TOTAL).forEach { assertTrue(observer.progress(it, TOTAL)) }
        assertEquals(listOf(HALF, ALMOST_DONE, TOTAL), seen)
    }

    @Test
    fun cancellationIsCheckedInsideTheSameDisplayedPercentage() {
        var live = true
        val observer = TravelObserver(current = { live }) { _, _ -> true }
        assertTrue(observer.progress(HALF, TOTAL))
        live = false
        assertTrue(!observer.isLive())
        assertTrue(!observer.progress(SAME_PERCENT, TOTAL))
    }

    @Test
    fun cancelledScanNeverConsumesAResolutionOrPublishesLateContent() {
        val fields = TravelFields(TravelFields.IMAGES)
        val result = checkNotNull(TravelResult.decode(portrait(), fields))
        val scan =
            TravelScan(null, fields, null, { error("unexpected detection") }, { _, _ -> false }) { _, _ ->
                error("unexpected result")
            }
        scan.close()
        scan.run(null, { error("unexpected lookup") }) { true }
        scan.finish(result)
        assertTrue(checkNotNull(result.portrait).all { it == 0.toByte() })
    }

    private fun document(
        surname: String = "TEST FAMILY",
        format: String = "TD3",
        images: Boolean = true,
    ): ByteArray {
        val fields =
            listOf(
                if (images) "portrait" else "",
                if (images) "signature" else "",
                surname,
                "FIRST SECOND",
                "1983-05-04",
                "X",
                "",
                "FIN",
                "FIN",
                format,
                "TEST123",
                "2030-12-01",
            ).map { it.encodeToByteArray() }
        val buffer = ByteBuffer.allocate(FIELD_COUNT * Int.SIZE_BYTES + fields.sumOf { it.size })
        fields.forEach { buffer.putInt(it.size).put(it) }
        return buffer.array()
    }

    @Test
    fun fullReadKeepsEveryNameAndRejectsUnselectedAndMalformedText() {
        val all = TravelFields(TravelFields.ALL)
        checkNotNull(TravelResult.decode(document(), all)).use {
            assertEquals("TEST FAMILY FIRST SECOND", it.displayName)
            assertEquals("2030-12-01", it.dateOfExpiry)
            assertNull(it.personalNumber)
            assertEquals("TEST123", it.documentNumber)
        }
        assertNull(TravelResult.decode(document("TEST<FAMILY"), all))
        assertNull(TravelResult.decode(document(), TravelFields(TravelFields.ALL xor TravelFields.DATE_OF_EXPIRY)))
        assertNull(TravelResult.decode(document().also { ByteBuffer.wrap(it).putInt(Int.MAX_VALUE) }, all))
    }

    @Test
    fun passportRequiresExplicitReadAndCannotBecomeAnAuthenticationSession() {
        val tag = byteArrayOf(9)
        val passive = NativeContactlessOpenReply.decode(tag + document(images = false))
        assertTrue(passive is NativeContactlessOpenResult.Failure)
        val wrongFormat = tag + document(format = "TD1", images = false)
        val invalid = NativeContactlessOpenReply.decode(wrongFormat, allowPassport = true)
        assertTrue(invalid is NativeContactlessOpenResult.Failure)
        val eager = NativeContactlessOpenReply.decode(tag + document(), allowPassport = true)
        assertTrue(eager is NativeContactlessOpenResult.Failure)
        val buffer = tag + document(images = false)
        val accepted = NativeContactlessOpenReply.decode(buffer, allowPassport = true)
        (accepted as NativeContactlessOpenResult.Passport).document.use {
            assertEquals("TEST FAMILY FIRST SECOND", it.displayName)
        }
        assertTrue(buffer.all { it == 0.toByte() })
    }
}
