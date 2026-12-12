// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.

package fi.refineid.android.rapp

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The served set: the start-up sweep revokes every vault record no catalogue
 * entry names (RAPP section 4.3 item 4), and forgetting a pairing revokes it
 * immediately.
 */
class RappStoredPairsTest {
    @Test
    fun aRecordWithoutACatalogueEntryIsAnOrphan() {
        val orphans =
            RappStoredPairs.orphanPairIds(
                stored = listOf(CATALOGUED, ORPHAN),
                catalogued = listOf(CATALOGUED),
            )
        assertEquals(listOf(ORPHAN), orphans)
    }

    @Test
    fun catalogueEntriesMatchRecordsWhateverTheirCase() {
        val orphans =
            RappStoredPairs.orphanPairIds(
                stored = listOf(CATALOGUED),
                catalogued = listOf(CATALOGUED.uppercase()),
            )
        assertEquals(emptyList<String>(), orphans)
    }

    @Test
    fun revokingARecordRemovesItFromTheServedSetImmediately() {
        RappNativeTestLibrary.require()
        val (_, custodian) = RappTestOffers.pairRecords(PROFILES, NOW)
        val vault = RappMemoryVault()
        val catalog = RappPairCatalog(FakeSharedPreferences())
        custodian.persistDeviceOnly(vault)
        val pairing = custodian.pairing()
        catalog.savePair(pairing.id.toWire(), DISPLAY_NAME, PLATFORM, CREATED_AT_MS)
        custodian.close()

        val active = RappStoredPairs.served(catalog, vault)
        assertEquals(RappPairState.Active, active.single().pairing.state)
        RappPairRevocation.revoke(active.single(), catalog, vault)

        assertTrue(RappStoredPairs.served(catalog, vault).isEmpty())
        assertTrue(catalog.allPairs().isEmpty())
        assertTrue(vault.isRevoked(pairing.id.toWire()))
    }

    private companion object {
        const val CATALOGUED = "00112233445566778899aabbccddeeff"
        const val ORPHAN = "ffeeddccbbaa99887766554433221100"
        const val NOW = 1_000UL
        const val CREATED_AT_MS = 1_700_000_000_000L
        const val DISPLAY_NAME = "Laptop"
        const val PLATFORM = "macOS"
        val PROFILES = listOf("fi.refineid.card-status")
    }
}
