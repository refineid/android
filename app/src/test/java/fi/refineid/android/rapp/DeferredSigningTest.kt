// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import fi.refineid.android.core.CardActivationNeeds
import fi.refineid.android.core.CardManagementFailure
import fi.refineid.android.core.CardManagementResult
import fi.refineid.android.core.CardManagementScheme
import fi.refineid.android.core.CredentialHealth
import fi.refineid.android.core.MINIMUM_REMAINING_ATTEMPTS
import fi.refineid.android.core.NativeAuthenticationCertificate
import fi.refineid.android.core.NativeCardKeyProfile
import fi.refineid.android.core.NativeCertificateReadFailure
import fi.refineid.android.core.NativeCertificateReadResult
import fi.refineid.android.core.NativePin1State
import fi.refineid.android.core.NativePin2State
import fi.refineid.android.core.NativePinReferenceScheme
import fi.refineid.android.core.NativeQualifiedCertificate
import fi.refineid.android.core.PinRetries
import fi.refineid.android.prime.PrimedCanStore
import fi.refineid.android.testutil.TestCertificates
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.refineid_rapp.RappSigningAvailability
import java.util.Base64

class DeferredSigningTest {
    private val preferences =
        FakeSharedPreferences().apply {
            // Presence markers only. No credential material is needed for a status report.
            data["can.iv"] = Unit
            data["can.ciphertext"] = Unit
        }
    private val context =
        object : ContextWrapper(null) {
            override fun getApplicationContext(): Context = this

            override fun getSharedPreferences(
                name: String,
                mode: Int,
            ): SharedPreferences = preferences
        }
    private val store = PrimedCanStore(context)
    private val auth = RappTestCertificate.certificate()
    private val profile = NativePinReferenceScheme.CITIZEN
    private val ready =
        CredentialHealth(
            pin1State = NativePin1State.NoInformation,
            pin2State = NativePin2State.Remaining(PinRetries(MINIMUM_REMAINING_ATTEMPTS)),
            pukState = NativePin1State.NoInformation,
            scheme = profile,
            activationScheme = CardManagementScheme.PUK,
            activationNeeds = CardActivationNeeds(pin1 = false, pin2 = false),
        )

    private fun prime(
        certificate: RappCertificate = auth,
        health: CredentialHealth = ready,
    ) {
        val evidence = RappSigningEvidence.forPriming(profile, CardManagementResult.Success(health))
        store.writeAuthCertificateDer(certificate.toWire(), evidence, profile)
    }

    private fun pending(): RappSigningRead {
        prime()
        val offer =
            RappOfferedCard.Present(auth, store.signingAvailability, deferredProfile = store.deferredSigningProfile)
        val route = RappCardRoute.Nfc(store.registrationGeneration)
        return RappSigningRead(RappCardLifetime().observe(route), offer)
    }

    private fun signingLeaf(notAfter: String = "20990101000000Z"): NativeQualifiedCertificate {
        val key = TestCertificates.keyPair()
        val der =
            TestCertificates.certificate(
                subjectCommonName = "Test Holder",
                subjectKey = key,
                issuerCommonName = "Test Holder",
                issuerKey = key,
                serialNumber = TEST_SERIAL,
                notBefore = "20200101000000Z",
                notAfter = notAfter,
                certificateAuthority = false,
                contentCommitment = true,
            )
        return NativeQualifiedCertificate(NativeCardKeyProfile.ECDSA_P256, der)
    }

    @Test
    fun onlyHealthyPersonalProfilesCanDefer() {
        val pending = pending()
        assertNull(pending.leaf)
        assertTrue(pending.offer.permitsRead(pending.insertion.route))
        assertFalse(pending.offer.permitsRead(RappCardRoute.Usb(1, ready = true)))
        assertEquals(RappSigningAvailability.ON_DEMAND, PrimedCanStore(context).signingAvailability)
        assertNull(store.readQualifiedCertificateDer())
        val estonian = NativePinReferenceScheme.ESTONIAN
        val healthy = ready.copy(scheme = estonian, activationScheme = CardManagementScheme.UNKNOWN)
        val result = CardManagementResult.Success(healthy)
        assertEquals(estonian, RappSigningEvidence.forPriming(estonian, result).deferredProfile)
        assertNull(RappSigningEvidence.forPriming(profile, result).deferredProfile)
        val organization = NativePinReferenceScheme.ORGANIZATIONAL
        val other = CardManagementResult.Success(ready.copy(scheme = organization))
        assertNull(RappSigningEvidence.forPriming(organization, other).deferredProfile)
        store.writeOrganization(auth.toWire(), null, null)
        assertEquals(RappSigningAvailability.UNAVAILABLE, store.signingAvailability)
    }

    @Test
    fun firstUseAndUnknownOrRestrictedCredentialsNeverOfferDiscovery() {
        prime(health = ready.copy(pin2RequiresChangeBeforeSigning = true))
        assertEquals(RappSigningAvailability.PIN2_CHANGE_REQUIRED, store.signingAvailability)
        val last = NativePin2State.Remaining(PinRetries(MINIMUM_REMAINING_ATTEMPTS - 1))
        for (restricted in listOf(
            ready.copy(pin2State = last),
            ready.copy(pin2State = NativePin2State.Locked, pin2RequiresChangeBeforeSigning = true),
            ready.copy(pin2State = NativePin2State.NoInformation),
            ready.copy(activationNeeds = CardActivationNeeds(pin1 = false, pin2 = true)),
            ready.copy(pin2ChangeKnown = false),
            ready.copy(activationScheme = CardManagementScheme.UNKNOWN),
        )) {
            prime(health = restricted)
            assertEquals(RappSigningAvailability.UNAVAILABLE, store.signingAvailability)
            assertNull(store.deferredSigningProfile)
        }
    }

    @Test
    fun aCheckedLeafSurvivesOnlyWithTheSameIdentityAndNoRestriction() {
        prime()
        val checked =
            RappSigningEvidence.read(CardManagementResult.Success(ready)) {
                NativeCertificateReadResult.Success(signingLeaf())
            }
        store.writeAuthCertificateDer(auth.toWire(), checked)
        prime()
        assertEquals(RappSigningAvailability.AVAILABLE, store.signingAvailability)
        assertArrayEquals(checked.qualified, store.readQualifiedCertificateDer())
        assertNull(store.deferredSigningProfile)
        prime(RappTestCertificate.certificate())
        assertEquals(RappSigningAvailability.ON_DEMAND, store.signingAvailability)
        assertNull(store.readQualifiedCertificateDer())
        store.writeAuthCertificateDer(auth.toWire(), checked)
        prime(health = ready.copy(pin2State = NativePin2State.Locked))
        assertEquals(RappSigningAvailability.UNAVAILABLE, store.signingAvailability)
        assertNull(store.readQualifiedCertificateDer())
    }

    @Test
    fun anExpiredCachedLeafCannotSuppressFreshDiscoveryOnTheSameCard() {
        prime()
        val checked =
            RappSigningEvidence.read(CardManagementResult.Success(ready)) {
                NativeCertificateReadResult.Success(signingLeaf())
            }
        store.writeAuthCertificateDer(auth.toWire(), checked)
        assertEquals(RappSigningAvailability.AVAILABLE, store.signingAvailability)
        // Simulate a certificate that expired while the registration remained stored.
        val expired = signingLeaf(notAfter = "20210101000000Z").use { it.copyDer() }
        preferences.data["qualified_cert_der"] = Base64.getEncoder().encodeToString(expired)
        assertEquals(RappSigningAvailability.UNAVAILABLE, store.signingAvailability)
        prime()
        assertEquals(RappSigningAvailability.ON_DEMAND, store.signingAvailability)
        assertNull(store.readQualifiedCertificateDer())
    }

    @Test
    fun liveAuthenticationAndEligibilityAreRequiredBeforeReadingTheLeaf() {
        val read = pending()

        fun noRead(): Nothing = error("Unexpected qualified read")
        val key = NativeCardKeyProfile.ECDSA_P256
        NativeAuthenticationCertificate(key, RappTestCertificate.certificate().toWire()).use {
            assertNull(read.discover(it, profile, { error("different identity") }, ::noRead))
        }
        NativeAuthenticationCertificate(key, auth.toWire()).use {
            assertNull(read.discover(it, NativePinReferenceScheme.ESTONIAN, { error("different profile") }, ::noRead))
            val restricted = CardManagementResult.Success(ready.copy(pin2State = NativePin2State.Locked))
            val blocked = read.discover(it, profile, { restricted }, ::noRead)
            assertEquals(RappSigningAvailability.UNAVAILABLE, blocked?.availability)
            val lost = CardManagementResult.Failure(CardManagementFailure.CARD_UNAVAILABLE)
            assertTrue(checkNotNull(read.discover(it, profile, { lost }, ::noRead)).interrupted)
        }
    }

    @Test
    fun theDeferredReadLeavesTheRegistrationUnchangedAndSelectsOnlyTheReturnedLeaf() {
        val read = pending()
        val selected =
            NativeAuthenticationCertificate(NativeCardKeyProfile.ECDSA_P256, auth.toWire()).use {
                read.discover(it, profile, { CardManagementResult.Success(ready) }) {
                    NativeCertificateReadResult.Success(signingLeaf())
                }
            }
        val leaf = checkNotNull(RappCertificate.fromDer(checkNotNull(selected?.qualified)))
        assertTrue(read.offer.admits(leaf))
        assertFalse(read.offer.admits(auth))
        val selection = RappSigningSelection(read, leaf)
        assertEquals(leaf, selection.leaf)
        assertEquals(RappSigningAvailability.ON_DEMAND, store.signingAvailability)
        assertNull(store.readQualifiedCertificateDer())
        assertNull(pending().leaf)
    }

    @Test
    fun aValidReplacementEndsTheSelectionAndAllowsANewReadAfterHealthyPriming() {
        val read = pending()
        val first = signingLeaf().use { checkNotNull(RappCertificate.fromDer(it.copyDer())) }
        val selection = RappSigningSelection(read, first)
        val replacement = signingLeaf().use { it.copyDer() }

        fun discover(request: RappSigningRead): RappSigningEvidence {
            val result =
                NativeAuthenticationCertificate(NativeCardKeyProfile.ECDSA_P256, auth.toWire()).use {
                    request.discover(it, profile, { CardManagementResult.Success(ready) }) {
                        NativeCertificateReadResult.Success(
                            NativeQualifiedCertificate(NativeCardKeyProfile.ECDSA_P256, replacement.copyOf()),
                        )
                    }
                }
            return checkNotNull(result)
        }

        val changed = discover(selection)
        assertEquals(RappSigningAvailability.UNAVAILABLE, changed.availability)
        assertNull(changed.qualified)
        assertFalse(changed.rejectedLeaf)
        store.writeAuthCertificateDer(auth.toWire(), changed)
        assertEquals(RappSigningAvailability.UNAVAILABLE, store.signingAvailability)
        val again = pending()
        assertEquals(RappSigningAvailability.ON_DEMAND, again.offer.signing)
        assertTrue(again.offer.restoresSigning(again.insertion.route, changed))
        assertFalse(again.offer.restoresSigning(again.insertion.route, RappSigningEvidence.rejectedLeaf()))
        assertArrayEquals(replacement, discover(again).qualified)
        assertNull(store.readQualifiedCertificateDer())
    }

    @Test
    fun fieldLossPreservesTheOfferButHealthAloneCannotRestoreAKnownMissingLeaf() {
        prime()
        store.writeAuthCertificateDer(auth.toWire(), RappSigningEvidence.interrupted())
        assertEquals(RappSigningAvailability.ON_DEMAND, store.signingAvailability)
        val missing =
            RappSigningEvidence.read(CardManagementResult.Success(ready)) {
                NativeCertificateReadResult.Failure(NativeCertificateReadFailure.REJECTED)
            }
        store.writeAuthCertificateDer(auth.toWire(), missing)
        prime()
        assertEquals(RappSigningAvailability.UNAVAILABLE, store.signingAvailability)
        prime(RappTestCertificate.certificate())
        assertEquals(RappSigningAvailability.ON_DEMAND, store.signingAvailability)
        store.clear()
        assertEquals(RappSigningAvailability.UNAVAILABLE, store.signingAvailability)
    }

    private companion object {
        const val TEST_SERIAL = 1
    }
}
