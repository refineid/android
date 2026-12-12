// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.

@file:Suppress("MagicNumber", "EmptyFunctionBlock", "MaxLineLength")
@file:OptIn(ExperimentalStdlibApi::class)

package fi.refineid.android.rapp

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RappProxyAndCatalogTest {
    @Test
    fun pairCatalogSavesAndRetrievesPeersWithAllFields() {
        val catalog = RappPairCatalog(FakeSharedPreferences())
        assertTrue(catalog.listPairs().isEmpty())

        val pairId = PAIR_ID_TEXT.encodeToByteArray()
        val pairIdHex = pairId.toHexString()
        val certDer = CERTIFICATE_TEXT.encodeToByteArray()
        catalog.savePair(
            pairId = pairId,
            displayName = DISPLAY_NAME,
            platform = PLATFORM,
            createdAtMs = CREATED_AT_MS,
            holderName = HOLDER_NAME,
        )

        val peer = catalog.listPairs().single()
        assertEquals(pairIdHex, peer.pairIdHex)
        assertEquals(DISPLAY_NAME, peer.displayName)
        assertEquals(PLATFORM, peer.platform)
        assertEquals(CREATED_AT_MS, peer.createdAtMs)
        assertEquals(HOLDER_NAME, peer.holderName)

        catalog.updateCertificateDer(pairIdHex, certDer)
        assertEquals(
            java.util.Base64
                .getEncoder()
                .encodeToString(certDer),
            catalog.listPairs().single().certificateDerBase64,
        )

        catalog.removePair(pairIdHex)
        assertTrue(catalog.allPairs().isEmpty())
    }

    @Test
    fun aPairingsLastUseStartsAtCreationAndFollowsItsSessions() {
        val catalog = RappPairCatalog(FakeSharedPreferences())
        val laptop = PAIR_ID_TEXT.encodeToByteArray()
        val desktop = OTHER_PAIR_ID_TEXT.encodeToByteArray()
        catalog.savePair(laptop, DISPLAY_NAME, PLATFORM, createdAtMs = CREATED_AT_MS)
        catalog.savePair(desktop, DISPLAY_NAME, PLATFORM, createdAtMs = OTHER_CREATED_AT_MS)
        assertEquals(CREATED_AT_MS, catalog.listPairs().first { it.pairIdHex == laptop.toHexString() }.lastUsedMs)
        catalog.markUsed(laptop.toHexString(), USED_AT_MS)
        val pairs = catalog.listPairs()
        assertEquals(USED_AT_MS, pairs.first { it.pairIdHex == laptop.toHexString() }.lastUsedMs)
        assertEquals(OTHER_CREATED_AT_MS, pairs.first { it.pairIdHex == desktop.toHexString() }.lastUsedMs)
    }

    @Test
    fun rappSettingsStartsOff() {
        assertFalse(RappSettings(FakeSharedPreferences()).isCardRemoteAccessEnabled)
    }

    @Test
    fun rappSettingsKeepsTheHoldersPosition() {
        val prefs = FakeSharedPreferences()
        RappSettings(prefs).isCardRemoteAccessEnabled = true
        assertTrue(RappSettings(prefs).isCardRemoteAccessEnabled)
        RappSettings(prefs).isCardRemoteAccessEnabled = false
        assertFalse(RappSettings(prefs).isCardRemoteAccessEnabled)
    }

    @Test
    fun requesterRemoteUseStartsOffAndKeepsTheHoldersPosition() {
        val prefs = FakeSharedPreferences()
        assertFalse(RappSettings(prefs).isRequesterRemoteUseEnabled)
        RappSettings(prefs).isRequesterRemoteUseEnabled = true
        assertTrue(RappSettings(prefs).isRequesterRemoteUseEnabled)
        RappSettings(prefs).isRequesterRemoteUseEnabled = false
        assertFalse(RappSettings(prefs).isRequesterRemoteUseEnabled)
    }

    private companion object {
        const val PAIR_ID_TEXT = "pair-identifier!"
        const val OTHER_PAIR_ID_TEXT = "other-identifier"
        const val CERTIFICATE_TEXT = "synthetic certificate"
        const val DISPLAY_NAME = "Laptop"
        const val PLATFORM = "macOS"
        const val HOLDER_NAME = "Holder"
        const val CREATED_AT_MS = 1_700_000_000_000L
        const val OTHER_CREATED_AT_MS = 1_700_000_001_000L
        const val USED_AT_MS = 1_700_000_005_000L
    }
}
