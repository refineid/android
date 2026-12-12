// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.

package fi.refineid.android.settings

import fi.refineid.android.docsign.CoreDocuments
import uniffi.refineid_doc_sign_android.TimestampProbeOutcome

/**
 * Probes one draft timestamp authority over the shared signing transport and
 * clears any password copy immediately (`refineid-android#292`).
 */
internal fun probeConfiguredTimestampAuthority(configuration: TimestampAuthorityConfiguration): TimestampProbeOutcome {
    val authority = configuration.coreAuthority()
    return try {
        CoreDocuments.probeAuthority(authority)
    } finally {
        authority.login?.password?.fill(0)
    }
}

/**
 * Validates every draft authority before persisting; returns `null` when all
 * passed or the first failure verdict so the previous stored configuration
 * stays untouched (`refineid-android#292`).
 */
internal fun validateDraftTimestampAuthorities(
    configurations: List<TimestampAuthorityConfiguration>,
    probeAuthority: (TimestampAuthorityConfiguration) -> TimestampProbeOutcome,
): TimestampProbeOutcome? {
    for (configuration in configurations) {
        val verdict = probeAuthority(configuration)
        if (verdict != TimestampProbeOutcome.VERIFIED) {
            return verdict
        }
    }
    return null
}
