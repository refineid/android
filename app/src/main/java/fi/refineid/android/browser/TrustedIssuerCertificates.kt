// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.

package fi.refineid.android.browser

import fi.refineid.android.core.NativeCardCa
import fi.refineid.android.docsign.CoreDocuments
import java.io.File
import java.security.GeneralSecurityException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/**
 * Loads intermediate issuer candidates for TLS client-certificate chain
 * building strictly offline: verified `CA/QC` certificates from the local
 * EU Trusted Lists cache plus any in-memory issuing CA read during the
 * current card presence. Performs zero network I/O.
 */
internal object TrustedIssuerCertificates {
    fun loadOffline(trustedListsDirectory: File): List<X509Certificate> {
        val cachedDers =
            runCatching { CoreDocuments.cachedCaAnchors(trustedListsDirectory) }.getOrDefault(emptyList())
        val inMemoryCardIssuer = NativeCardCa.readIntermediateCaCertificate()
        return parseX509Certificates(cachedDers + listOfNotNull(inMemoryCardIssuer))
    }

    internal fun parseX509Certificates(ders: List<ByteArray>): List<X509Certificate> {
        val factory =
            try {
                CertificateFactory.getInstance(X509_CERTIFICATE_TYPE)
            } catch (_: GeneralSecurityException) {
                return emptyList()
            }
        return ders.mapNotNull { der ->
            try {
                factory.generateCertificate(der.inputStream()) as? X509Certificate
            } catch (_: GeneralSecurityException) {
                null
            }
        }
    }

    private const val X509_CERTIFICATE_TYPE = "X.509"
}
