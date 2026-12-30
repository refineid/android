// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The reader receives explicit choices in JNI reply order. It never interprets RAPP bits.

use refineid_emrtd::TravelSelection;

/// One length word per field in the JNI reply.
const SLOT_COUNT: usize = 12;
/// The local-card mode precedes the field slots.
pub(super) const REQUEST_WIDTH: usize = SLOT_COUNT + 1;

/// Positions within this JNI reply, in the same order as Kotlin's decoder.
#[derive(Clone, Copy)]
pub(super) enum Slot {
    Portrait,
    Signature,
    Surname,
    GivenNames,
    DateOfBirth,
    Sex,
    PersonalNumber,
    Nationality,
    IssuingCountry,
    DocumentType,
    DocumentNumber,
    DateOfExpiry,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Disclosure([bool; SLOT_COUNT]);

impl Disclosure {
    pub(super) const ALL: Self = Self([true; SLOT_COUNT]);
    pub(super) const DETAILS: Self = {
        let mut slots = Self::ALL.0;
        slots[Slot::Portrait as usize] = false;
        slots[Slot::Signature as usize] = false;
        Self(slots)
    };

    pub(super) fn wants(self, slot: Slot) -> bool {
        self.0[slot as usize]
    }

    pub(super) fn images(self) -> TravelSelection {
        TravelSelection {
            portrait: self.wants(Slot::Portrait),
            signature: self.wants(Slot::Signature),
        }
    }

    pub(super) fn project(self, values: [(Slot, &[u8]); SLOT_COUNT]) -> [&[u8]; SLOT_COUNT] {
        let mut selected: [&[u8]; SLOT_COUNT] = [&[]; SLOT_COUNT];
        for (slot, bytes) in values {
            if self.wants(slot) {
                selected[slot as usize] = bytes;
            }
        }
        selected
    }
}

#[derive(Clone, Copy)]
pub(super) enum ReaderRequest {
    Selected(Disclosure),
    LocalCard,
}

impl ReaderRequest {
    pub(super) fn parse(flags: &[bool], bound: bool, usb: bool) -> Option<Self> {
        let (&local, slots) = flags.split_first()?;
        if !slots.contains(&true) {
            return None;
        }
        let fields = Disclosure(slots.try_into().ok()?);
        if local {
            return (bound && !usb && fields == Disclosure::DETAILS).then_some(Self::LocalCard);
        }
        Some(Self::Selected(fields))
    }

    pub(super) fn disclosure(self) -> Disclosure {
        match self {
            Self::Selected(fields) => fields,
            Self::LocalCard => Disclosure::ALL,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Disclosure, REQUEST_WIDTH, ReaderRequest, SLOT_COUNT, Slot};
    use crate::travel::Reply;

    #[test]
    fn reject_empty_short_and_overlong_requests() {
        assert!(ReaderRequest::parse(&[], true, false).is_none());
        assert!(ReaderRequest::parse(&[false; REQUEST_WIDTH], true, false).is_none());
        assert!(ReaderRequest::parse(&[true; REQUEST_WIDTH - 1], true, false).is_none());
        assert!(ReaderRequest::parse(&[true; REQUEST_WIDTH + 1], true, false).is_none());
    }

    #[test]
    fn only_bound_nfc_details_can_expand_the_reader_selection() {
        // Independent RAPP section 9.4 fixtures in JNI reply order.
        const DETAILS: usize = 4092;
        const PORTRAIT: usize = 1;
        const SIGNATURE: usize = 2;
        for mask in 1..(1 << SLOT_COUNT) {
            let mut flags = [false; REQUEST_WIDTH];
            for (index, slot) in flags[1..].iter_mut().enumerate() {
                *slot = mask & (1 << index) != 0;
            }
            let Some(ReaderRequest::Selected(fields)) = ReaderRequest::parse(&flags, true, false)
            else {
                panic!("ordinary selection must remain exact");
            };
            let slots = [
                Slot::Portrait,
                Slot::Signature,
                Slot::Surname,
                Slot::GivenNames,
                Slot::DateOfBirth,
                Slot::Sex,
                Slot::PersonalNumber,
                Slot::Nationality,
                Slot::IssuingCountry,
                Slot::DocumentType,
                Slot::DocumentNumber,
                Slot::DateOfExpiry,
            ];
            let projected = fields.project(slots.map(|slot| (slot, b"selected".as_slice())));
            for (index, slot) in slots.into_iter().enumerate() {
                let wanted = mask & (1 << index) != 0;
                assert_eq!(fields.wants(slot), wanted);
                assert_eq!(!projected[index].is_empty(), wanted);
            }

            assert_eq!(fields.images().portrait, mask & PORTRAIT != 0);
            assert_eq!(fields.images().signature, mask & SIGNATURE != 0);
            assert_eq!(Reply::Selected.includes_inventory(fields), mask == DETAILS);
            flags[0] = true;
            assert!(ReaderRequest::parse(&flags, false, false).is_none());
            assert!(ReaderRequest::parse(&flags, true, true).is_none());
            let local = ReaderRequest::parse(&flags, true, false);
            assert_eq!(local.is_some(), mask == DETAILS);
            if let Some(read) = local {
                assert!(read.disclosure() == Disclosure::ALL);
            }
        }
    }
}
