// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

/** Credential-free access to the qualified-signature certificate. */
internal interface QualifiedCertificateService {
    fun requestQualifiedCertificate(onResult: (NativeCertificateReadResult<NativeQualifiedCertificate>) -> Unit)
}
