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
        const val FIELD_COUNT = 4
        const val OUTSIDE_MASK = 16
        const val TOTAL = 1000
        const val HALF = 500
        const val SAME_PERCENT = 501
        const val ALMOST_DONE = 999
    }

    private fun portrait(): ByteArray {
        val content = "synthetic".encodeToByteArray()
        val buffer = ByteBuffer.allocate(Short.SIZE_BYTES * FIELD_COUNT + content.size)
        buffer.putShort(content.size.toShort())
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
            TravelScan(null, fields, null, { error("unexpected detection") }, { _, _ -> false }) {
                error("unexpected result")
            }
        scan.close()
        scan.run(null, { error("unexpected lookup") }) { true }
        scan.finish(result)
        assertTrue(checkNotNull(result.portrait).all { it == 0.toByte() })
    }
}
