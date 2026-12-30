// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.usb.ccid

import fi.refineid.android.core.CanSubmission
import fi.refineid.android.core.TravelFields
import fi.refineid.android.core.TravelResult
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.refineid_rapp.RappTravelField
import java.nio.ByteBuffer

class UsbTravelAccessTest {
    private var present = true
    private val slot = UsbTravelAccess(monitorsRemoval = true) { present }
    private val can = ByteArray(CanSubmission.CAN_DIGITS) { '0'.code.toByte() }

    @Test
    fun pollingAllowsOneReadAndRetainsNoTravelCanOrBinding() {
        val polling = UsbTravelAccess(monitorsRemoval = false) { present }
        assertTrue(polling.checkout().rememberIdentity(can))
        assertFalse(polling.available)
        assertNull(polling.checkout().fallback())
        for (number in listOf("FIRST", "OTHER")) {
            document(number).use { assertTrue(polling.checkout().accept(can, it)) }
            assertFalse(polling.available)
            assertNull(polling.checkout().fallback())
        }
        present = false
        document().use { assertFalse(polling.checkout().accept(can, it)) }
    }

    @Test
    fun failedInterruptListenerRetiresEveryCheckoutAndFallsBackToOneShotReads() {
        val first = slot.checkout()
        document().use { assertTrue(first.accept(can, it)) }
        assertTrue(first.live())
        val queued = slot.checkout()
        slot.monitoringLost()
        assertFalse(slot.standaloneAvailable)
        assertFalse(slot.monitorsRemoval)
        assertFalse(slot.available)
        assertFalse(first.live())
        assertFalse(queued.live())
        assertNull(queued.fallback())
        document().use { assertFalse(queued.accept(can, it)) }
        document().use { assertTrue(slot.checkout().accept(can, it)) }
        assertFalse(slot.available)
    }

    @Test
    fun aContactCardGetsAccessOnlyAfterAFirstVerifiedReadAndEachApprovalUsesAFreshCopy() {
        val first = slot.checkout()
        assertFalse(slot.available)
        assertNull(first.fallback())
        val candidate = can.copyOf()
        document().use { assertTrue(first.accept(candidate, it)) }
        candidate.fill(0)
        assertTrue(slot.available)
        assertTrue(slot.standaloneAvailable)
        val local = checkNotNull(slot.checkout().fallback(forStandalone = true))
        assertArrayEquals(can, local)
        local.fill(0)
        val anotherPeer = slot.checkout()
        assertArrayEquals(can, anotherPeer.fallback())
        document().use { assertTrue(anotherPeer.accept(can, it)) }
    }

    @Test
    fun aContactlessIdentityOpenSuppliesTheFirstApprovedTravelRead() {
        assertTrue(slot.checkout().rememberIdentity(can))
        assertFalse(slot.standaloneAvailable)
        assertNull(slot.checkout().fallback(forStandalone = true))
        assertArrayEquals(can, slot.checkout().fallback())
        document().use { assertTrue(slot.checkout().accept(can, it)) }
        slot.checkout().reject()
        assertFalse(slot.available)
        assertNull(slot.checkout().fallback())
    }

    @Test
    fun aPartialSelectionCannotLoseTheDocumentBindingOrReturnAnotherDocument() {
        document().use { assertTrue(slot.checkout().accept(can, it)) }
        document(number = null).use { assertTrue(slot.checkout().accept(can, it)) }
        document(number = "OTHER").use { assertFalse(slot.checkout().accept(can, it)) }
        assertFalse(slot.available)
        assertNull(slot.checkout().fallback())
    }

    @Test
    fun evenOneConflictingSelectedIdentifierInvalidatesTheEntry() {
        document().use { assertTrue(slot.checkout().accept(can, it)) }
        val selection = TravelFields(RappTravelField.DOCUMENT_NUMBER)
        val fields = listOf("", "", "", "", "", "", "", "", "", "", "OTHER", "")
        decode(fields, selection).use { assertFalse(slot.checkout().accept(can, it)) }
        assertFalse(slot.available)
    }

    @Test
    fun partialReadsAccumulateOnlyIdentifiersActuallySelected() {
        val number = listOf("", "", "", "", "", "", "", "", "", "", "FIRST", "")
        val issuer = listOf("", "", "", "", "", "", "", "", "FIN", "", "", "")
        val format = listOf("", "", "", "", "", "", "", "", "", "TD3", "", "")
        val selections =
            listOf(
                number to TravelFields(RappTravelField.DOCUMENT_NUMBER),
                issuer to TravelFields(RappTravelField.ISSUING_COUNTRY),
                format to TravelFields(RappTravelField.DOCUMENT_TYPE),
            )
        for (fields in selections) {
            for ((content, selection) in selections) {
                decode(content, selection).use { assertTrue(slot.checkout().accept(can, it)) }
            }
            document(number = null).use { assertTrue(slot.checkout().accept(can, it)) }
            val replacement = fields.first.map { if (it.isEmpty()) it else "OTHER" }
            decode(replacement, fields.second).use { assertFalse(slot.checkout().accept(can, it)) }
            assertFalse(slot.available)
        }
    }

    @Test
    fun aNumberOnlyReadRejectsADifferentNumberInTheFirstFullRead() {
        val selection = TravelFields(RappTravelField.DOCUMENT_NUMBER)
        val fields = listOf("", "", "", "", "", "", "", "", "", "", "FIRST", "")
        decode(fields, selection).use { assertTrue(slot.checkout().accept(can, it)) }
        document(number = "OTHER").use { assertFalse(slot.checkout().accept(can, it)) }
        assertNull(slot.checkout().fallback())
    }

    @Test
    fun removalStopsCheckoutImmediatelyAndALateCompletionCannotSeedTheNextInsertion() {
        val old = slot.checkout()
        document().use { assertTrue(old.accept(can, it)) }
        present = false
        assertFalse(slot.available)
        assertFalse(old.live())
        assertNull(old.fallback())
        document().use { assertFalse(old.accept(can, it)) }
        slot.clear()
        present = true
        assertFalse(slot.available)
        document().use { assertFalse(old.accept(can, it)) }
        assertFalse(old.rememberIdentity(can))
        assertFalse(slot.available)
    }

    @Test
    fun forgettingWhileOnTheWireInvalidatesOnlyTheOldRead() {
        val old = slot.checkout()
        assertTrue(old.rememberIdentity(can))
        slot.clear()
        val fresh = ByteArray(CanSubmission.CAN_DIGITS) { '1'.code.toByte() }
        document(number = "FRESH").use { assertTrue(slot.checkout().accept(fresh, it)) }
        old.reject()
        document().use { assertFalse(old.accept(can, it)) }
        assertNull(old.fallback())
        assertArrayEquals(fresh, slot.checkout().fallback())
    }

    private fun document(number: String? = "TEST"): TravelResult {
        val selection = if (number == null) RappTravelField.SURNAME.value.toInt() else TravelFields.BINDING
        val content =
            if (number == null) {
                listOf("", "", "SAMPLE", "", "", "", "", "", "", "", "", "")
            } else {
                listOf("", "", "", "", "", "", "", "", "FIN", "TD3", number, "")
            }
        return decode(content, TravelFields(selection))
    }

    private fun decode(
        content: List<String>,
        selection: TravelFields,
    ): TravelResult {
        val bytes = ByteBuffer.allocate(content.size * Int.SIZE_BYTES + content.sumOf { it.length })
        content.forEach { bytes.putInt(it.length).put(it.encodeToByteArray()) }
        return checkNotNull(TravelResult.decode(bytes.array(), selection))
    }
}
