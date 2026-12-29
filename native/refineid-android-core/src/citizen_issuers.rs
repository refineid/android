// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! One untrusted pair of public CA candidates for built-in NFC. The file
//! binds exactly two DER certificates to a previously observed authentication
//! fingerprint. It contains no leaf certificate or trust decision.

use std::fs::{self, File};
use std::io::Read;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use refineid_ber::{BerTlv, Sequence};
use refineid_card_ops::document::IssuerPath;
use refineid_cms::x509::OwnedCert;
use refineid_digest::{SHA256_LEN, Sha256};
use refineid_pkcs15::fs::MAX_OBJECT_BYTES;

const MAX_PAIR_BYTES: usize = SHA256_LEN + MAX_OBJECT_BYTES + MAX_OBJECT_BYTES;

fn current(certificate: &OwnedCert, now: Duration) -> bool {
    let view = certificate.view();
    view.not_before.unix_duration() <= now && now <= view.not_after.unix_duration()
}

pub(crate) fn current_ca(certificate: &OwnedCert, now: Duration) -> bool {
    current(certificate, now) && certificate.issuer_constraints().is_some()
}

/// Both the fixed files and the cache must link the exact live leaf through
/// the first candidate to the self-signed second candidate.
pub(crate) fn select_pair(leaf: &OwnedCert, candidates: &[OwnedCert]) -> Option<IssuerPath> {
    let [issuing_ca, root_ca] = candidates else {
        return None;
    };
    let path = IssuerPath::select(leaf, candidates);
    match path.complete() {
        Some((root, [issuer])) if issuer == issuing_ca && root == root_ca => Some(path),
        _ => None,
    }
}

pub(crate) struct CitizenIssuerCache {
    file: PathBuf,
}

impl CitizenIssuerCache {
    pub(crate) fn new(file: PathBuf) -> Self {
        Self { file }
    }

    pub(crate) fn load(&self, leaf: &OwnedCert) -> Option<IssuerPath> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
        if !current(leaf, now) {
            return None;
        }
        let mut bytes = Vec::new();
        // One byte of slack detects oversize input without trusting metadata.
        File::open(&self.file)
            .ok()?
            .take((MAX_PAIR_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .ok()?;
        let (binding, bytes) = bytes.split_at_checked(SHA256_LEN)?;
        if binding != Sha256::of(&leaf.to_der()).as_bytes() {
            return None;
        }
        let first = BerTlv::<Sequence>::parse(bytes).ok()?;
        let (issuer, root) = bytes.split_at_checked(first.size())?;
        if issuer.len() > MAX_OBJECT_BYTES || root.len() > MAX_OBJECT_BYTES {
            return None;
        }
        let pair = [
            OwnedCert::from_der(issuer).ok()?,
            OwnedCert::from_der(root).ok()?,
        ];
        if !pair.iter().all(|ca| current_ca(ca, now)) {
            return None;
        }
        select_pair(leaf, &pair)
    }

    /// Kotlin commits this candidate only after accepting the same live NFC open.
    pub(crate) fn stage(&self, leaf: &OwnedCert, path: &IssuerPath) {
        let Some((root, [issuer])) = path.complete() else {
            return;
        };
        let issuer = issuer.to_der();
        let root = root.to_der();
        if issuer.len() > MAX_OBJECT_BYTES || root.len() > MAX_OBJECT_BYTES {
            return;
        }
        let mut bytes = Sha256::of(&leaf.to_der()).as_bytes().to_vec();
        bytes.extend_from_slice(&issuer);
        bytes.extend_from_slice(&root);
        let pending = self.file.with_extension("pending");
        if fs::write(&pending, bytes).is_err() {
            let _ = fs::remove_file(pending);
        }
    }
}
