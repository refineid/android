// Copyright 2026 Petri Koistinen
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The EU trusted lists behind the core's disk cache, for signing,
//! verification, and TLS chain-building anchors.
//!
//! All fetching, ETSI TS 119 612 pivot walking, monotonic
//! `TSLSequenceNumber` rollback protection, per-list `NextUpdate`
//! freshness enforcement, and owner-only atomic disk caching live in
//! [`refineid_doc_sign::verification::trusted_list::cache`]. This module
//! adapts that core cache to Android's cache directory and registered
//! HTTP client. Every cached signature is verified again on every load;
//! the cache stores bytes, never trust.

use std::path::Path;
use std::sync::{Mutex, PoisonError};

use refineid_doc_sign::verification::TrustAnchors;
use refineid_doc_sign::verification::trusted_list::cache::{
    AnchorSource, ListCache, Refresh, certificate_issuing_ders, prefetching_get, run_anchors,
    timestamping_ders,
};
use refineid_doc_sign::verification::trusted_list::{fetch_over_http, lotl_signers};
use refineid_doc_sign::x509::DateTime;

/// Why verification has no anchors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListsFailure {
    /// Neither fetched nor cached lists read.
    Unavailable,
}

/// Serialises network refreshes against the shared disk cache so a
/// startup prefetch and a foreground sign/verify never duplicate
/// downloads. [`Refresh::CacheOnly`] reads never take this lock because
/// every list file is replaced atomically.
static CACHE_FETCH: Mutex<()> = Mutex::new(());

/// The lists' anchors at `now`: cached records when fresh, else fetched
/// in bulk over the app's HTTP transport and stored via the core's
/// [`ListCache`].
///
/// # Errors
/// [`ListsFailure::Unavailable`] when neither fetching nor the cache
/// yields a verified LOTL and national lists.
pub fn anchors(cache_directory: &Path, now: DateTime) -> Result<TrustAnchors, ListsFailure> {
    anchors_with_staleness(cache_directory, now).map(|(anchors, _stale)| anchors)
}

/// Like [`anchors`], also reporting whether the trusted lists fell back
/// to a stale cached record or passed their validity horizon.
///
/// # Errors
/// [`ListsFailure::Unavailable`] when neither fetching nor the cache
/// yields verified trusted lists.
pub fn anchors_with_staleness(
    cache_directory: &Path,
    now: DateTime,
) -> Result<(TrustAnchors, bool), ListsFailure> {
    load_anchors(cache_directory, now, Refresh::WhenDue)
}

/// Loads anchors from `cache_directory` under `refresh`.
fn load_anchors(
    cache_directory: &Path,
    now: DateTime,
    refresh: Refresh,
) -> Result<(TrustAnchors, bool), ListsFailure> {
    let _fetch_guard = match refresh {
        Refresh::CacheOnly => None,
        Refresh::WhenDue | Refresh::Now => {
            Some(CACHE_FETCH.lock().unwrap_or_else(PoisonError::into_inner))
        }
    };
    let cache = ListCache::at(cache_directory.to_path_buf());
    let signers = lotl_signers();
    let get = prefetching_get(&signers, fetch_over_http, &|_, _| {});
    let run = run_anchors(Some(&cache), now, refresh, &signers, get, &mut |_| {});
    match run.source {
        AnchorSource::Lists { stale, .. } => {
            let expired = run
                .anchors
                .lists_valid_until()
                .is_some_and(|until| until < now);
            Ok((run.anchors, stale || expired))
        }
        AnchorSource::Unavailable(_) => Err(ListsFailure::Unavailable),
    }
}

/// The certificate-issuing (`CA/QC`) anchor DER certificates currently
/// granted in the verified EU trusted lists, refreshing the cache when
/// due, or an empty list when the lists are unavailable.
#[uniffi::export]
pub fn trusted_list_ca_anchors(cache_directory: String) -> Vec<Vec<u8>> {
    let now = refineid_doc_sign::now_date_time();
    let Ok((anchors, _stale)) = load_anchors(Path::new(&cache_directory), now, Refresh::WhenDue)
    else {
        return Vec::new();
    };
    certificate_issuing_ders(&anchors, now)
}

/// The certificate-issuing (`CA/QC`) anchor DER certificates currently
/// granted in the offline EU trusted lists cache, performing zero
/// network I/O.
#[uniffi::export]
pub fn trusted_list_cached_ca_anchors(cache_directory: String) -> Vec<Vec<u8>> {
    let now = refineid_doc_sign::now_date_time();
    let Ok((anchors, _stale)) = load_anchors(Path::new(&cache_directory), now, Refresh::CacheOnly)
    else {
        return Vec::new();
    };
    certificate_issuing_ders(&anchors, now)
}

/// The timestamp-authority (`TSA/QTST`) anchor DER certificates
/// currently granted in the verified EU trusted lists, refreshing the
/// cache when due, or an empty list when the lists are unavailable.
#[uniffi::export]
pub fn trusted_list_timestamp_anchors(cache_directory: String) -> Vec<Vec<u8>> {
    let now = refineid_doc_sign::now_date_time();
    let Ok((anchors, _stale)) = load_anchors(Path::new(&cache_directory), now, Refresh::WhenDue)
    else {
        return Vec::new();
    };
    timestamping_ders(&anchors, now)
}

/// Refreshes the EU trusted lists cache in bulk when due, so signing,
/// verification, and offline TLS chain building have fresh verified
/// lists without fetching on card insertion.
#[uniffi::export]
pub fn refresh_trusted_lists(cache_directory: String) {
    let now = refineid_doc_sign::now_date_time();
    let _result = load_anchors(Path::new(&cache_directory), now, Refresh::WhenDue);
}

#[cfg(test)]
mod tests {
    use super::{
        ListsFailure, load_anchors, trusted_list_cached_ca_anchors, trusted_list_timestamp_anchors,
    };
    use refineid_doc_sign::verification::trusted_list::cache::Refresh;

    /// An empty cache yields no anchors offline and performs no network I/O.
    #[test]
    fn empty_cache_returns_unavailable_offline() {
        let dir = std::env::temp_dir().join(format!(
            "refineid-android-lists-empty-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");

        let now = refineid_doc_sign::now_date_time();
        assert_eq!(
            load_anchors(&dir, now, Refresh::CacheOnly).err(),
            Some(ListsFailure::Unavailable)
        );
        assert!(trusted_list_cached_ca_anchors(dir.to_string_lossy().into_owned()).is_empty());
        assert!(trusted_list_timestamp_anchors(dir.to_string_lossy().into_owned()).is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
