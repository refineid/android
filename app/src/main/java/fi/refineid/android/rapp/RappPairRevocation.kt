// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.

package fi.refineid.android.rapp

import uniffi.refineid_rapp.RappBindingException
import uniffi.refineid_rapp.RappPairRecord
import uniffi.refineid_rapp.RappPairVault

/**
 * Revokes stored pairings immediately by destroying their pair record in the
 * vault. A record the core no longer decodes is revoked through the vault,
 * since it can serve nothing.
 */
internal object RappPairRevocation {
    /** Destroys the record of [pairId] in [vault] at once. */
    fun revoke(
        pairId: RappPairId,
        vault: RappPairVault,
    ) {
        val record = load(pairId, vault)
        if (record == null) {
            vault.revokeDeviceOnly(pairId.toWire(), RappClock.wallMs())
            return
        }
        revoke(pairId, record, vault)
    }

    /**
     * Destroys the record of a served [pair] in [vault] at once, closes it,
     * and removes the pairing from [catalog].
     */
    fun revoke(
        pair: RappStoredPair,
        catalog: RappPairCatalog,
        vault: RappPairVault,
    ) {
        revoke(pair.pairing.id, pair.record, vault)
        catalog.removePair(pair.peer.pairIdHex)
    }

    /** Destroys a loaded [record] of [pairId] in [vault] at once and closes it. */
    fun revoke(
        pairId: RappPairId,
        record: RappPairRecord,
        vault: RappPairVault,
    ) {
        try {
            record.revoke(vault, RappClock.wallMs())
        } catch (_: RappBindingException) {
            vault.revokeDeviceOnly(pairId.toWire(), RappClock.wallMs())
        } finally {
            record.close()
        }
    }

    private fun load(
        pairId: RappPairId,
        vault: RappPairVault,
    ): RappPairRecord? =
        try {
            RappPairRecord.loadFromVault(pairId.toWire(), vault)
        } catch (_: RappBindingException) {
            null
        }
}
