// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Document signing and verification for Android over `refineid_doc_sign`.
//!
//! The core builds, checks and finishes every document and judges every
//! signature; this crate is the UniFFI surface the app drives it through.
//! The app brings two things the core has no platform for: the card in
//! this phone, as a [`signer::LocalCardSigner`] that signs the digests the
//! core hands it, and the network, as a [`network::HttpClient`] the core's
//! timestamp, revocation and verification fetches go through. The two
//! calls the app makes are [`sign::sign_documents`] and
//! [`verify::verify_document`].
//!
//! Every call blocks the thread it is made on and calls the app's signer
//! and client back on that thread, so the app makes them off its main
//! thread.

#![forbid(unsafe_code)]

pub mod lists;
pub mod network;
pub mod sign;
pub mod signer;
pub mod verify;

uniffi::setup_scaffolding!();

/// The EC key profiles supported by the Android card bridge.
#[derive(Clone, Copy, uniffi::Enum)]
pub enum EcdsaCurve {
    /// NIST P-256.
    P256,
    /// NIST P-384.
    P384,
}

impl EcdsaCurve {
    const fn coordinate_bytes(self) -> usize {
        const P256_BITS: usize = 256;
        const P384_BITS: usize = 384;
        let bits = match self {
            Self::P256 => P256_BITS,
            Self::P384 => P384_BITS,
        };
        bits / u8::BITS as usize
    }
}

/// RAPP prioritizes the fixed-width wire form, including when r begins with
/// a SEQUENCE tag. Only alternate DER inputs need Core's strict decoder.
#[uniffi::export]
pub fn card_ecdsa_raw(signature: Vec<u8>, curve: EcdsaCurve) -> Option<Vec<u8>> {
    let width = curve.coordinate_bytes();
    if signature.len() == width + width {
        return Some(signature);
    }
    refineid_doc_sign::xades::ecdsa_signature_to_xml(&signature, width)
}

/// Android signature providers require DER for the card's P-384 signature.
#[uniffi::export]
pub fn card_p384_der(raw: Vec<u8>) -> Option<Vec<u8>> {
    let width = EcdsaCurve::P384.coordinate_bytes();
    if raw.len() != width + width {
        return None;
    }
    refineid_doc_sign::cades::ecdsa_signature_to_cms(&raw)
}

/// A prehashed card signature selects one fixed Core verification profile.
#[derive(Clone, Copy, uniffi::Enum)]
pub enum CardRsaProfile {
    /// PKCS#1 v1.5 with SHA-256.
    Pkcs1Sha256,
    /// PKCS#1 v1.5 with SHA-384.
    Pkcs1Sha384,
    /// PKCS#1 v1.5 with SHA-512.
    Pkcs1Sha512,
    /// PSS with SHA-256.
    PssSha256,
    /// PSS with SHA-384.
    PssSha384,
    /// PSS with SHA-512.
    PssSha512,
}

/// Verify the precomputed digest exactly once, using the public key from
/// the selected certificate. Core enforces the encoding and signature width.
#[uniffi::export]
pub fn verify_card_rsa_prehash(
    spki: Vec<u8>,
    profile: CardRsaProfile,
    digest: Vec<u8>,
    signature: Vec<u8>,
) -> bool {
    use refineid_doc_sign::{
        container::Signature,
        digest::{Sha256, Sha384, Sha512},
        x509,
    };

    let Some(key) = x509::extract_rsa_public_key(&spki) else {
        return false;
    };
    match profile {
        CardRsaProfile::Pkcs1Sha256 => digest.as_slice().try_into().is_ok_and(|hash| {
            key.verify_pkcs1v15_sha256_digest(Sha256::from_bytes(hash), &Signature::new(signature))
                .is_ok()
        }),
        CardRsaProfile::Pkcs1Sha384 => digest.as_slice().try_into().is_ok_and(|hash| {
            key.verify_pkcs1v15_sha384_digest(Sha384::from_bytes(hash), &Signature::new(signature))
                .is_ok()
        }),
        CardRsaProfile::Pkcs1Sha512 => digest.as_slice().try_into().is_ok_and(|hash| {
            key.verify_pkcs1v15_sha512_digest(Sha512::from_bytes(hash), &Signature::new(signature))
                .is_ok()
        }),
        CardRsaProfile::PssSha256 => digest.as_slice().try_into().is_ok_and(|hash| {
            key.verify_pss_sha256_digest(Sha256::from_bytes(hash), &Signature::new(signature))
                .is_ok()
        }),
        CardRsaProfile::PssSha384 => digest.as_slice().try_into().is_ok_and(|hash| {
            key.verify_pss_sha384_digest(Sha384::from_bytes(hash), &Signature::new(signature))
                .is_ok()
        }),
        CardRsaProfile::PssSha512 => digest.as_slice().try_into().is_ok_and(|hash| {
            key.verify_pss_sha512_digest(Sha512::from_bytes(hash), &Signature::new(signature))
                .is_ok()
        }),
    }
}
