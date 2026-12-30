// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Export the pinned Core's retry limits to the Android bridge at build time.

use refineid_apdu::PinRetries;
use refineid_auth::{
    FlooredCredential, PinReferenceScheme, PinStatus, check_retry_floor_with_scheme,
};
use std::{fs, io, path::PathBuf};

fn main() -> io::Result<()> {
    use PinReferenceScheme::{Citizen, Estonian, Organizational};

    let directory = PathBuf::from(std::env::args_os().nth(1).expect("Kotlin output directory"));
    let permits = |scheme, credential, count| {
        let retries = PinRetries::from_nibble(count).expect("counter in range");
        check_retry_floor_with_scheme(credential, PinStatus::Remaining(retries), scheme).is_ok()
    };
    let floor = (1..=Citizen.pin_retry_limit())
        .find(|&n| permits(Citizen, FlooredCredential::Pin1, n))
        .expect("at least one safe PIN count");
    // Kotlin uses one last-attempt rule. Fail the build if Core's policy
    // becomes more specific, or ever permits spending the last attempt.
    assert!(floor > 1);
    assert_eq!(Citizen.pin_retry_limit(), Organizational.pin_retry_limit());
    for scheme in [Citizen, Organizational, Estonian] {
        for credential in [
            FlooredCredential::Pin1,
            FlooredCredential::Pin2,
            FlooredCredential::Puk,
        ] {
            for n in 0..=PinRetries::MAX {
                assert_eq!(
                    permits(scheme, credential, n),
                    n == 0 || (floor..=scheme.pin_retry_limit()).contains(&n)
                );
            }
        }
    }

    let kotlin = format!(
        "// Generated from refineid-apdu and refineid-auth.\n\
         package fi.refineid.android.core\n\n\
         internal const val MAX_PIN_RETRIES = {}\n\
         internal const val FINEID_PIN_TRY_LIMIT = {}\n\
         internal const val ESTONIAN_PIN_TRY_LIMIT = {}\n\
         internal const val MINIMUM_REMAINING_ATTEMPTS = {}\n",
        PinRetries::MAX,
        Citizen.pin_retry_limit(),
        Estonian.pin_retry_limit(),
        floor
    );
    fs::create_dir_all(&directory)?;
    fs::write(directory.join("PinRetryPolicy.kt"), kotlin)
}
