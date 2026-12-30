// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

/** Core checks the exact DER and key profile. The browser validates the chain. */
internal fun primedAuthenticationCertificate(der: ByteArray): NativeAuthenticationCertificate? =
    NativeCore.parseCardCertificate(der, ::NativeAuthenticationCertificate)

internal fun primedQualifiedCertificate(der: ByteArray): NativeQualifiedCertificate? =
    NativeCore.parseCardCertificate(der, ::NativeQualifiedCertificate)
