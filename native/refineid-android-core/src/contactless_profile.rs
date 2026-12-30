// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! A display hint only. Android NFC-A supplies the historical part of
//! the ATS. It cannot prove identity, capabilities or access rights.
use refineid_atr::fineid::FineidCardModel;

// Estonian eID 2025 GED24035_015 section 2.3.1, ATS HC1-HC15.
// Contactless service data is D8, while the contact ATR uses B8.
const EST_EID_2025: &[u8] = b"\x80\x31\xD8\x53eID\x64\xB0\x85\x05\x10\x12\x23\x3F";

#[repr(i32)]
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Profile {
    Unknown = 0,
    Passport = 1,
    IdentityCard = 2,
}

impl Profile {
    pub(super) fn from_history(history: &[u8]) -> Self {
        use FineidCardModel::{FinnishPassport, GemaltoMultiAppV4_2, ThalesMultiAppV5_0};
        if history.is_empty() {
            return Self::Unknown;
        }
        let passport = FinnishPassport
            .contactless_atrs()
            .iter()
            .any(|atr| atr.historical_bytes().as_bytes() == history);
        // The Finnish citizen profiles share the complete historical field
        // across interfaces, including the 2026 Thales revision. No ATS
        // header or PC/SC transport bytes are part of the comparison.
        let citizen = history == EST_EID_2025
            || [ThalesMultiAppV5_0, GemaltoMultiAppV4_2]
                .iter()
                .any(|model| {
                    model
                        .contact_atrs()
                        .iter()
                        .any(|atr| atr.historical_bytes().as_bytes() == history)
                });
        match (passport, citizen) {
            (true, false) => Self::Passport,
            (false, true) => Self::IdentityCard,
            _ => Self::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{FineidCardModel, Profile};

    #[test]
    fn estonian_issuer_and_country_must_match_the_complete_profile() {
        let history = super::EST_EID_2025;
        assert_eq!(Profile::from_history(history), Profile::IdentityCard);
        assert_eq!(
            Profile::from_history(&history[..history.len() - 1]),
            Profile::Unknown
        );
        assert_eq!(Profile::from_history(b"eID"), Profile::Unknown);
    }

    #[test]
    fn only_complete_known_histories_name_the_document() {
        let atrs = FineidCardModel::FinnishPassport.contactless_atrs();
        let history = atrs
            .first()
            .expect("passport fixture")
            .historical_bytes()
            .as_bytes();
        assert_eq!(Profile::from_history(history), Profile::Passport);
        for end in 0..history.len() {
            assert_eq!(Profile::from_history(&history[..end]), Profile::Unknown);
        }
        for model in [
            FineidCardModel::ThalesMultiAppV5_0,
            FineidCardModel::GemaltoMultiAppV4_2,
        ] {
            let atrs = model.contact_atrs();
            assert!(!atrs.is_empty());
            for atr in atrs {
                assert_eq!(
                    Profile::from_history(atr.historical_bytes().as_bytes()),
                    Profile::IdentityCard
                );
                assert_eq!(
                    Profile::from_history(&atr.to_wire_bytes()),
                    Profile::Unknown
                );
            }
        }
    }
}
