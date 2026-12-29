// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.core.NativePinReferenceScheme
import fi.refineid.android.prime.PrimedCanStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Test

class RegisteredTravelTest {
    private val preferences = FakeSharedPreferences()
    private val context =
        object : ContextWrapper(null) {
            override fun getApplicationContext(): Context = this

            override fun getSharedPreferences(
                name: String,
                mode: Int,
            ): SharedPreferences = preferences
        }

    /** Only presence markers. No stored credential or Keystore operation is needed for an offer. */
    private fun personalRegistration(): PrimedCanStore {
        preferences.data["can.iv"] = Unit
        preferences.data["can.ciphertext"] = Unit
        return PrimedCanStore(context)
    }

    @Test
    fun onlyThePreflightProfileOfThisRegistrationCanAuthorizeBoundTravel() {
        val der = RappTestCertificate.certificate().toWire()
        val identity = checkNotNull(AuthenticationCardIdentity.of(der))
        val store = personalRegistration()
        store.writeAuthCertificateDer(der)
        assertNull(store.travelIdentity)
        store.writeAuthCertificateDer(der, profile = NativePinReferenceScheme.ESTONIAN)
        assertNull(store.travelIdentity)
        store.writeAuthCertificateDer(der, profile = NativePinReferenceScheme.CITIZEN)
        assertEquals(identity, store.travelIdentity)
        store.writeAuthCertificateDer(der, RappSigningEvidence.unavailable())
        assertEquals(identity, PrimedCanStore(context).travelIdentity)
        store.writeAuthCertificateDer(RappTestCertificate.certificate().toWire())
        assertNull(store.travelIdentity)
    }

    @Test
    fun sameLeafProfileReplacementRetiresOnlyTravelEvidence() {
        val der = RappTestCertificate.certificate().toWire()
        val store = personalRegistration()
        store.writeAuthCertificateDer(der, profile = NativePinReferenceScheme.CITIZEN)
        val registration = store.registrationGeneration
        val initial = store.travelRevision
        store.writeAuthCertificateDer(der, RappSigningEvidence.unavailable())
        assertEquals(initial, store.travelRevision)
        store.writeAuthCertificateDer(der, profile = NativePinReferenceScheme.ESTONIAN)
        assertNotEquals(initial, store.travelRevision)
        assertNull(store.travelIdentity)
        val withdrawn = store.travelRevision
        store.writeAuthCertificateDer(der, profile = NativePinReferenceScheme.CITIZEN)
        assertNotEquals(withdrawn, store.travelRevision)
        assertNotEquals(initial, store.travelRevision)
        assertEquals(registration, store.registrationGeneration)
    }

    @Test
    fun missingAccessOrganizationAndForgettingCannotRetainCitizenEvidence() {
        val der = RappTestCertificate.certificate().toWire()
        val store = PrimedCanStore(context)
        store.writeAuthCertificateDer(der, profile = NativePinReferenceScheme.CITIZEN)
        assertNull(store.travelIdentity)
        personalRegistration().writeAuthCertificateDer(der, profile = NativePinReferenceScheme.CITIZEN)
        store.writeOrganization(der, null, null)
        assertNull(store.travelIdentity)
        store.clear()
        assertNull(store.travelIdentity)
    }
}
