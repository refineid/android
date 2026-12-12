// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.

package fi.refineid.android.ui

import fi.refineid.android.settings.TimestampAuthorityConfiguration
import fi.refineid.android.settings.validateDraftTimestampAuthorities
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import uniffi.refineid_doc_sign_android.TimestampProbeOutcome

class TimestampAuthorityDraftValidationTest {
    @Test
    fun returnsNullOnlyWhenEveryDraftAuthorityVerifies() {
        val authorities =
            listOf(
                TimestampAuthorityConfiguration.copyOf("https://tsa-1.example/stamp", null, null),
                TimestampAuthorityConfiguration.copyOf("https://tsa-2.example/stamp", null, null),
            )
        try {
            val probed = mutableListOf<String>()
            val verdict =
                validateDraftTimestampAuthorities(authorities) { config ->
                    probed += config.address
                    TimestampProbeOutcome.VERIFIED
                }
            assertNull(verdict)
            assertEquals(listOf("https://tsa-1.example/stamp", "https://tsa-2.example/stamp"), probed)
        } finally {
            authorities.forEach(TimestampAuthorityConfiguration::close)
        }
    }

    @Test
    fun stopsAtFirstFailedProbeSoStoredConfigurationStaysIntact() {
        val authorities =
            listOf(
                TimestampAuthorityConfiguration.copyOf("https://tsa-1.example/stamp", null, null),
                TimestampAuthorityConfiguration.copyOf("https://tsa-2.example/stamp", null, null),
            )
        try {
            val probed = mutableListOf<String>()
            val verdict =
                validateDraftTimestampAuthorities(authorities) { config ->
                    probed += config.address
                    TimestampProbeOutcome.REFUSED_OR_SILENT
                }
            assertEquals(TimestampProbeOutcome.REFUSED_OR_SILENT, verdict)
            assertEquals(listOf("https://tsa-1.example/stamp"), probed)
        } finally {
            authorities.forEach(TimestampAuthorityConfiguration::close)
        }
    }
}
