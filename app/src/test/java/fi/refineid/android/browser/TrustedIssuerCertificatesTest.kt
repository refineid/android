// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.

package fi.refineid.android.browser

import org.junit.Assert.assertTrue
import org.junit.Test

class TrustedIssuerCertificatesTest {
    @Test
    fun malformedDerEntriesAreIgnoredWithoutThrowing() {
        val parsed =
            TrustedIssuerCertificates.parseX509Certificates(
                listOf(
                    ByteArray(0),
                    "not-a-certificate".encodeToByteArray(),
                ),
            )
        assertTrue(parsed.isEmpty())
    }
}
