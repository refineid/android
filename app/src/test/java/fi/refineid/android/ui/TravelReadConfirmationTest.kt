// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import fi.refineid.android.core.CanSubmission
import fi.refineid.android.core.TravelFields
import fi.refineid.android.core.TravelReadConfirmation
import fi.refineid.android.core.TravelResult
import fi.refineid.android.core.TravelScan
import fi.refineid.android.usb.ccid.UsbTravelAccess
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.refineid_rapp.RappTravelField
import java.nio.ByteBuffer

class TravelReadConfirmationTest {
    private val reader = UsbTravelAccess(monitorsRemoval = true) { true }
    private val digits = ByteArray(CanSubmission.CAN_DIGITS) { '0'.code.toByte() }

    private fun text(): TravelDetails {
        val content = ByteBuffer.allocate(Int.SIZE_BYTES * FIELD_COUNT + 1)
        content
            .putInt(0)
            .putInt(0)
            .putInt(1)
            .put('X'.code.toByte())
        val result =
            checkNotNull(TravelResult.decode(content.array(), TravelFields(RappTravelField.SURNAME)))
        return checkNotNull(TravelDetails.validated(result))
    }

    private fun confirm(
        candidate: CanSubmission,
        authorized: () -> Boolean = { true },
    ): TravelReadConfirmation {
        val access = reader.checkout()
        return TravelReadConfirmation({ authorized() && access.live() }, access, candidate)
    }

    @Test
    fun malformedImageDoesNotPrimeOrEvictAccess() {
        for (verified in listOf(false, true)) {
            if (verified) assertTrue(reader.checkout().rememberIdentity(digits))
            val content = ByteBuffer.allocate(Int.SIZE_BYTES * FIELD_COUNT + 1)
            content.putInt(1).put(0)
            val read = checkNotNull(TravelResult.decode(content.array(), TravelFields(TravelFields.PORTRAIT)))
            val candidate = CanSubmission.fromOwnedBytes(ByteArray(CanSubmission.CAN_DIGITS) { '1'.code.toByte() })
            val result = confirm(candidate).forDelivery(TravelDetails.validated(read)) { true }
            read.close()
            assertNull(result)
            assertNull(candidate.copyBytes())
            if (verified) assertArrayEquals(digits, reader.checkout().fallback()) else assertFalse(reader.available)
        }
    }

    @Test
    fun staleViewOrLostApprovalCannotInstallTheCandidate() {
        for (visible in listOf(true, false)) {
            val candidate = CanSubmission.fromOwnedBytes(digits.copyOf())
            val queued = confirm(candidate) { !visible }
            assertNull(queued.forDelivery(text()) { visible })
            assertNull(candidate.copyBytes())
            assertFalse(reader.available)
        }
    }

    @Test
    fun losingAuthorizationDuringAcceptanceRetiresThatCheckout() {
        val candidate = CanSubmission.fromOwnedBytes(digits.copyOf())
        val queued = confirm(candidate) { !reader.available }
        assertNull(queued.forDelivery(text()) { true })
        assertNull(candidate.copyBytes())
        assertFalse(reader.available)
    }

    @Test
    fun aValidatedResultOnlyInstallsAccessAtDelivery() {
        val candidate = CanSubmission.fromOwnedBytes(digits.copyOf())
        val queued = confirm(candidate)
        val decoded = text()
        assertFalse(reader.available)
        assertNotNull(queued.forDelivery(decoded) { true })
        assertNull(candidate.copyBytes())
        assertArrayEquals(digits, reader.checkout().fallback())
        decoded.close()
    }

    @Test
    fun aRemovedUsbCheckoutCannotDeliverEvenBeforeTheScreenChanges() {
        val slot = UsbTravelAccess(monitorsRemoval = true) { true }
        val checkout = slot.checkout()
        val fields = TravelFields(TravelFields.SIGNATURE)
        val result = checkNotNull(TravelResult.decode(ByteArray(Int.SIZE_BYTES * FIELD_COUNT), fields))
        var queued: (() -> TravelDetails?)? = null
        val scan =
            TravelScan(null, fields, null, {}, { _, _ -> true }) { received, confirmation ->
                val decoded = checkNotNull(TravelDetails.validated(checkNotNull(received)))
                queued = { confirmation.forDelivery(decoded) { true } }
            }
        scan.finish(result, TravelReadConfirmation(current = checkout::live))
        slot.clear()
        assertTrue(slot.checkout().live())
        assertNull(checkNotNull(queued).invoke())
    }

    private companion object {
        const val FIELD_COUNT = 12
    }
}
