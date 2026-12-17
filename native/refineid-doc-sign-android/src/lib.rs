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
