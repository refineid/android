// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.refineid_rapp.RappTravelField
import java.nio.ByteBuffer

class NativeTravelTest {
    private companion object {
        const val FIELD_COUNT = 12
        const val OUTSIDE_MASK = 4096
        const val TEXT_MASK = 4092
        const val TOTAL = 1000
        const val PASSPORT_TAG: Byte = 9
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
    fun onlyDefinedWireSelectionsReachTheReaderInReplyOrder() {
        for (mask in 1 until OUTSIDE_MASK) {
            val fields = TravelFields(mask)
            val expected = BooleanArray(FIELD_COUNT) { mask and (1 shl it) != 0 }
            assertArrayEquals(booleanArrayOf(false) + expected, fields.readerRequest(localCard = false))
        }
        // RAPP section 9.4. Only the complete text request can start a local card read.
        val request = TravelFields(TEXT_MASK).readerRequest(localCard = true)
        assertTrue(request.first())
        assertThrows(IllegalArgumentException::class.java) { TravelFields(1).readerRequest(localCard = true) }
        for (mask in listOf(-1, Int.MIN_VALUE, OUTSIDE_MASK or 1, Int.MAX_VALUE)) {
            assertThrows(IllegalArgumentException::class.java) { TravelFields(mask) }
        }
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
        issuer: String = "FIN",
        portrait: Boolean = images,
        signature: Boolean = images,
    ): ByteArray {
        val fields =
            listOf(
                if (portrait) "portrait" else "",
                if (signature) "signature" else "",
                surname,
                "FIRST SECOND",
                "1983-05-04",
                "X",
                "",
                "FIN",
                issuer,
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
        assertNull(
            TravelResult.decode(
                document(),
                TravelFields(TravelFields.ALL xor RappTravelField.DATE_OF_EXPIRY.value.toInt()),
            ),
        )
        assertNull(TravelResult.decode(document().also { ByteBuffer.wrap(it).putInt(Int.MAX_VALUE) }, all))
    }

    private val identity = checkNotNull(AuthenticationCardIdentity.of("first leaf".encodeToByteArray()))

    private fun decodeLocalCard(
        body: ByteArray,
        count: Int = 0,
    ): TravelResult? {
        val bytes =
            ByteBuffer
                .allocate(Int.SIZE_BYTES + body.size)
                .putInt(count)
                .put(body)
                .array()
        val decoded = TravelResult.decodeCard(bytes, identity, TravelFields(TravelFields.DETAILS), automatic = true)
        assertTrue(bytes.all { it == 0.toByte() })
        return decoded
    }

    @Test
    fun onlyACompleteBoundReadCanProjectTheSelectedFields() {
        val details = TravelFields(TravelFields.DETAILS)
        val other = checkNotNull(AuthenticationCardIdentity.of("another leaf".encodeToByteArray()))
        val body = byteArrayOf(0) + document(format = "TD1")
        assertNull(decodeLocalCard(body, -1))
        checkNotNull(decodeLocalCard(body)).use { assertNull(it.selectCard(identity, details)) }
        val card = checkNotNull(decodeLocalCard(body, TOTAL))
        card.use {
            assertEquals(TOTAL, it.verifiedCount)
            assertNull(it.selectCard(other, details))
            assertNull(it.selectPassport(details))
            checkNotNull(it.selectCard(identity, TravelFields(TravelFields.PORTRAIT))).use { photo ->
                assertArrayEquals(it.portrait, photo.portrait)
                assertNull(photo.signature)
                assertNull(photo.documentNumber)
                assertNull(photo.verifiedCount)
            }
            assertArrayEquals("portrait".encodeToByteArray(), it.portrait)
        }
        assertNull(card.selectCard(identity, details))
        val prefix =
            ByteBuffer
                .allocate(Int.SIZE_BYTES + 1)
                .putInt(TOTAL)
                .put(0)
                .array()
        val text = prefix + document(format = "TD1", images = false)
        checkNotNull(TravelResult.decodeCard(text, identity, details, automatic = false)).use {
            assertNull(it.selectCard(identity, TravelFields(TravelFields.PORTRAIT)))
            checkNotNull(it.selectCard(identity, details)).close()
        }
    }

    @Test
    fun localCardImagesAreIndependentAndCannotSupplyAnOpenPassport() {
        val details = TravelFields(TravelFields.DETAILS)
        for (portrait in listOf(false, true)) {
            for (signature in listOf(false, true)) {
                val bytes = byteArrayOf(0) + document(format = "TD1", portrait = portrait, signature = signature)
                val card = checkNotNull(decodeLocalCard(bytes))
                card.use {
                    assertEquals("TEST FAMILY FIRST SECOND", it.displayName)
                    assertEquals(portrait, it.portrait != null)
                    assertEquals(signature, it.signature != null)
                    assertNull(it.verifiedCount)
                    assertNull(it.selectPassport(details))
                }
                assertTrue(card.portrait?.all { it == 0.toByte() } != false)
                assertTrue(card.signature?.all { it == 0.toByte() } != false)
            }
        }
        assertNull(TravelResult.decode(document(format = "TD1"), details))
        assertNull(decodeLocalCard(byteArrayOf(0) + document()))
        assertNull(decodeLocalCard(byteArrayOf(0) + document(format = "TD1", issuer = "EST")))
        checkNotNull(
            decodeLocalCard(byteArrayOf(0) + document(format = "TD1", issuer = "EST", images = false)),
        ).close()
    }

    @Test
    fun inventoryDistinguishesAnAbsentSignatureFromAnInterruptedRead() {
        val fields = TravelFields(TravelFields.DETAILS)
        val basic = document(format = "TD1", images = false)
        val face = document(format = "TD1", signature = false)
        for (absent in listOf(false, true)) {
            val prefix = byteArrayOf(if (absent) 1 else 0)
            checkNotNull(TravelResult.decode(prefix + basic, fields)).use {
                assertEquals(absent, it.signatureAbsent)
            }
            checkNotNull(decodeLocalCard(prefix + face)).use {
                assertEquals(absent, it.signatureAbsent)
                assertNull(it.signature)
                assertNull(it.verifiedCount)
            }
        }
        assertNull(decodeLocalCard(byteArrayOf(1) + document(format = "TD1")))
        assertNull(decodeLocalCard(byteArrayOf(2) + face))
        assertNull(TravelResult.decode(byteArrayOf(2) + basic, fields))
    }

    @Test
    fun extendedForegroundImagesRequireAnExplicitFinnishPassportAndValidInventory() {
        fun reply(
            data: ByteArray,
            count: Int = TOTAL,
            absent: Byte = 0,
        ) = byteArrayOf(PASSPORT_TAG) +
            ByteBuffer
                .allocate(Int.SIZE_BYTES + 1)
                .putInt(count)
                .put(absent)
                .array() + data

        fun decode(bytes: ByteArray) =
            NativeContactlessOpenReply.decode(bytes, allowPassport = true, allowPassportImages = true)

        assertTrue(NativeContactlessOpenReply.decode(reply(document())) is NativeContactlessOpenResult.Failure)
        val basic = NativeContactlessOpenReply.decode(reply(document()), allowPassport = true)
        assertTrue(basic is NativeContactlessOpenResult.Failure)
        assertTrue(decode(reply(document(format = "TD1"))) is NativeContactlessOpenResult.Failure)
        assertTrue(decode(reply(document(issuer = "EST"))) is NativeContactlessOpenResult.Failure)
        assertTrue(decode(reply(document(), absent = 1)) is NativeContactlessOpenResult.Failure)
        assertTrue(decode(reply(document(), count = -1)) is NativeContactlessOpenResult.Failure)
        val bytes = reply(document())
        val both = (decode(bytes) as NativeContactlessOpenResult.Passport).document
        assertTrue(bytes.all { it == 0.toByte() })
        assertEquals(TOTAL, both.verifiedCount)
        assertTrue(!both.signatureAbsent)
        both.close()
        assertNull(both.verifiedCount)
        assertTrue(checkNotNull(both.portrait).all { it == 0.toByte() })
        assertTrue(checkNotNull(both.signature).all { it == 0.toByte() })

        val noMark = decode(reply(document(signature = false), absent = 1))
        (noMark as NativeContactlessOpenResult.Passport).document.use {
            assertEquals(TOTAL, it.verifiedCount)
            assertTrue(it.signatureAbsent)
            assertNull(it.signature)
            val projected = checkNotNull(it.selectPassport(TravelFields(TravelFields.DETAILS)))
            projected.use { details -> assertTrue(details.signatureAbsent) }
        }
        val partial = decode(reply(document(portrait = false), count = 0))
        (partial as NativeContactlessOpenResult.Passport).document.use {
            assertNull(it.verifiedCount)
            assertNull(it.portrait)
            assertArrayEquals("signature".encodeToByteArray(), it.signature)
        }
        assertNull(TravelResult.decode(document(portrait = false), TravelFields(TravelFields.ALL)))
    }

    @Test
    fun passportRequiresExplicitReadAndCannotBecomeAnAuthenticationSession() {
        val tag =
            byteArrayOf(PASSPORT_TAG) +
                ByteBuffer
                    .allocate(Int.SIZE_BYTES + 1)
                    .putInt(TOTAL)
                    .put(0)
                    .array()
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
            assertEquals(TOTAL, it.verifiedCount)
            val text = checkNotNull(it.selectPassport(TravelFields(RappTravelField.SURNAME)))
            assertEquals("TEST FAMILY", text.surname)
            assertNull(text.documentNumber)
            assertNull(it.selectPassport(TravelFields(TravelFields.PORTRAIT)))
            text.close()
        }
        assertTrue(buffer.all { it == 0.toByte() })
    }
}
