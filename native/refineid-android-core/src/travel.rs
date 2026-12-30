// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! One independently opened CAN session, shared by the fresh leaf check
//! (when requested) and the entire travel read. Nothing is registered.

use crate::card_certificate::read_authentication_certificate;
use crate::ccid_transport::with_dispatch_transport;
use crate::contactless::{abort_stale_secure_messaging, open_secure_channel};
use crate::{OwnedSecret, take_secret_bytes};
use jni::objects::{Global, JByteArray, JClass, JIntArray, JObject, JValue};
use jni::sys::{jboolean, jint};
use jni::{Env, JavaVM, NativeMethod};
use refineid_apdu::{CardTransport, CommandApdu, CredentialCommand, TransportOutcome};
use refineid_digest::Sha256;
use refineid_emrtd::{
    Date, EmrtdError, ForegroundDocument, MrzFormat, TravelDocument, TravelSelection,
    read_foreground_document, read_travel_document,
};

// RAPP v26.12.29 section 9.4. Also used for the local selection.
const PORTRAIT: jint = 1;
const SIGNATURE: jint = 2;
const SURNAME: jint = 4;
const GIVEN_NAMES: jint = 8;
const DATE_OF_BIRTH: jint = 16;
const SEX: jint = 32;
const PERSONAL_NUMBER: jint = 64;
const NATIONALITY: jint = 128;
const ISSUING_COUNTRY: jint = 256;
const DOCUMENT_TYPE: jint = 512;
const DOCUMENT_NUMBER: jint = 1024;
const DATE_OF_EXPIRY: jint = 2048;
const ALL: jint = 4095;
const PASSPORT_DETAILS: jint = ALL & !(PORTRAIT | SIGNATURE);

// Private JNI selector outside every valid RAPP mask. It still requires a live leaf match.
const LOCAL_CARD_DETAILS: jint = -1;

fn local_card_details(fields: jint, bound: bool, usb: bool) -> bool {
    fields == LOCAL_CARD_DETAILS && bound && !usb
}

fn image_selection(fields: jint) -> TravelSelection {
    TravelSelection {
        portrait: fields & PORTRAIT != 0,
        signature: fields & SIGNATURE != 0,
    }
}

// Successful replies contain twelve length words. Coarse local failure
// stages never enter RAPP. Only VALIDATION_FAILED changes the wire error.
const VALIDATION_FAILED: u8 = 1;
const OPEN_FAILED: u8 = 2;
const BINDING_FAILED: u8 = 3;
const READ_FAILED: u8 = 4;

enum Failure {
    Open,
    Binding,
    Card,
    Validation,
}

/// Gate every exchange, including the initial PACE handshake, certificate,
/// inventory and probes that take place before the first progress callback.
pub(crate) struct Guarded<T, F> {
    inner: T,
    live: F,
}

impl<T, F: Fn() -> bool> Guarded<T, F> {
    pub(crate) fn new(inner: T, live: F) -> Self {
        Self { inner, live }
    }

    pub(crate) fn into_inner(self) -> T {
        self.inner
    }
}

impl<T: CardTransport, F: Fn() -> bool> CardTransport for Guarded<T, F> {
    type Error = T::Error;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        if !(self.live)() {
            return Ok(TransportOutcome::NoCard);
        }
        self.inner.transmit(command)
    }

    fn transmit_credential(
        &mut self,
        command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        if !(self.live)() {
            return Ok(TransportOutcome::NoCard);
        }
        self.inner.transmit_credential(command)
    }
}

const _: NativeMethod = ::jni::native_method! {
    java_type = "fi.refineid.android.core.NativeTravel",
    static extern fn mask_portrait_native(pixels: [jint], width: jint, height: jint) -> jboolean,
};

fn mask_portrait_native<'local>(
    env: &mut Env<'local>,
    _class: JClass<'local>,
    pixels: JIntArray<'local>,
    width: jint,
    height: jint,
) -> Result<jboolean, jni::errors::Error> {
    crate::portrait::mask_portrait(env, &pixels, width, height)
}

const _: NativeMethod = ::jni::native_method! {
    java_type = "fi.refineid.android.core.NativeTravel",
    static extern fn read_travel_native(
        can: [jbyte], fingerprint: [jbyte], fields: jint, exchange: JObject, observer: JObject,
    ) -> [jbyte],
};

fn read_travel_native<'local>(
    env: &mut Env<'local>,
    _class: JClass<'local>,
    can: JByteArray<'local>,
    fingerprint: JByteArray<'local>,
    fields: jint,
    exchange: JObject<'local>,
    observer: JObject<'local>,
) -> Result<JByteArray<'local>, jni::errors::Error> {
    let can = OwnedSecret(take_secret_bytes(env, &can)?);
    let expected = if fingerprint.is_null() {
        None
    } else {
        let digest = env.convert_byte_array(&fingerprint)?;
        let Ok(value) = digest.try_into() else {
            return env.byte_array_from_slice(&[]);
        };
        Some(Sha256::from_bytes(value))
    };
    let usb = exchange.is_null();
    let bound = expected.is_some();
    let local_card = local_card_details(fields, bound, usb);
    if !local_card && !(1..=ALL).contains(&fields) {
        return env.byte_array_from_slice(&[]);
    }
    let reader = PassportReader::new(env, &observer, false)?;
    let mut completed = None;
    let result = with_dispatch_transport(env, exchange, |transport| {
        let transport = Guarded::new(transport, || reader.live());
        let Ok(mut secure) = open_secure_channel(transport, can.into_vec()) else {
            return (Err(Failure::Open), true);
        };
        let matches = expected.is_none_or(|fingerprint| {
            read_authentication_certificate(&mut secure)
                .is_ok_and(|cert| Sha256::of(&cert.to_der()) == fingerprint)
        });
        let document = if matches {
            let report = |p| reader.report(p, &mut completed);
            let read = if local_card {
                read_foreground_document(
                    &mut secure,
                    ForegroundDocument::IdentityCard,
                    report,
                    || reader.live(),
                )
            } else {
                read_travel_document(&mut secure, image_selection(fields), report)
            };
            read.map_err(|error| match error {
                EmrtdError::MalformedData | EmrtdError::EmptyFile => Failure::Validation,
                _ => Failure::Card,
            })
        } else {
            Err(Failure::Binding)
        };
        let failed = if local_card {
            // An optional image can interrupt the channel after DG1 was checked.
            // Discard the session and keep only Core's verified files.
            let (transport, _) = secure.into_parts();
            !reader.live() || transport.inner.bridge_failed()
        } else {
            // USB can keep the card powered for ordinary PKCS#15 operations.
            secure.into_inner().map_or(true, |mut transport| {
                (usb && abort_stale_secure_messaging(&mut transport).is_err())
                    || transport.inner.bridge_failed()
            })
        };
        (document, failed)
    });
    let fields = if local_card { ALL } else { fields };
    let mut reply = match result {
        Some((Ok(document), false)) => {
            let source = if bound {
                let count = verified_count(completed, document.verified_bytes());
                if local_card {
                    Reply::Foreground(count)
                } else {
                    Reply::Bound(count)
                }
            } else {
                Reply::Selected
            };
            encode(&document, fields, reader.reference, source)
                .unwrap_or_else(|| vec![VALIDATION_FAILED])
        }
        Some((Err(Failure::Validation), false)) => vec![VALIDATION_FAILED],
        Some((Err(Failure::Open), _)) => vec![OPEN_FAILED],
        Some((Err(Failure::Binding), _)) => vec![BINDING_FAILED],
        Some((Err(Failure::Card), _)) => vec![READ_FAILED],
        _ => Vec::new(),
    };
    let value = env.byte_array_from_slice(&reply);
    reply.fill(0);
    value
}

/// A foreground document read. Keep registration and RAPP authorization separate.
pub(crate) struct PassportReader {
    vm: JavaVM,
    observer: Global<JObject<'static>>,
    reference: Option<Date>,
    extended: bool,
}

impl PassportReader {
    pub(crate) fn new(
        env: &mut Env<'_>,
        observer: &JObject<'_>,
        extended: bool,
    ) -> jni::errors::Result<Self> {
        let today = env
            .call_method(
                observer,
                ::jni::jni_str!("referenceDate"),
                ::jni::jni_sig!(() -> jint),
                &[],
            )?
            .i()?;
        Ok(Self {
            vm: env.get_java_vm()?,
            observer: env.new_global_ref(observer)?,
            extended,
            reference: today
                .to_string()
                .as_bytes()
                .try_into()
                .ok()
                .and_then(|date| Date::from_yyyymmdd(date).ok()),
        })
    }

    pub(crate) fn live(&self) -> bool {
        self.vm
            .attach_current_thread(|env| {
                env.call_method(
                    self.observer.as_obj(),
                    ::jni::jni_str!("isLive"),
                    ::jni::jni_sig!(() -> jboolean),
                    &[],
                )?
                .z()
            })
            .unwrap_or(false)
    }

    fn report(
        &self,
        progress: refineid_emrtd::TravelProgress,
        completed: &mut Option<usize>,
    ) -> bool {
        let (Ok(accepted), Ok(total)) = (
            jint::try_from(progress.accepted()),
            jint::try_from(progress.total()),
        ) else {
            return false;
        };
        let live = self
            .vm
            .attach_current_thread(|env| {
                env.call_method(
                    self.observer.as_obj(),
                    ::jni::jni_str!("progress"),
                    ::jni::jni_sig!((jint,jint) -> jboolean),
                    &[JValue::Int(accepted), JValue::Int(total)],
                )?
                .z()
            })
            .unwrap_or(false);
        *completed = (live && accepted == total).then_some(progress.total());
        live
    }

    /// Only a TD3 document may replace a missing eID application. Never
    /// turn a failed ID card registration into a different identity.
    pub(crate) fn passport<T: CardTransport>(
        &self,
        secure: &mut refineid_pace::SmTransport<T, refineid_pace::OpenedByCan>,
    ) -> Option<Vec<u8>> {
        if !self.live() {
            return None;
        }
        // Core checks DG1 against this channel's SOD before it considers
        // either optional image on a Finnish TD3 passport.
        let mut completed = None;
        let report = |p| self.report(p, &mut completed);
        let document = if self.extended {
            read_foreground_document(secure, ForegroundDocument::Passport, report, || self.live())
        } else {
            read_travel_document(secure, image_selection(PASSPORT_DETAILS), report)
        }
        .ok()?;
        if document.mrz().format() != MrzFormat::Td3
            || !document.mrz().document_type().starts_with('P')
            || !self.live()
        {
            return None;
        }
        let fields = if self.extended { ALL } else { PASSPORT_DETAILS };
        let count = verified_count(completed, document.verified_bytes());
        encode(&document, fields, self.reference, Reply::Foreground(count))
    }
}

/// An image rejected after the last transfer must not count towards a reusable result.
fn verified_count(completed: Option<usize>, verified: usize) -> jint {
    completed
        .filter(|&count| count == verified)
        .and_then(|count| jint::try_from(count).ok())
        .unwrap_or_default()
}

/// Only an open foreground page can reuse a verified count. Bound replies
/// carry it even when a short reader selects text and pictures separately.
enum Reply {
    Selected,
    Bound(jint),
    Foreground(jint),
}

impl Reply {
    fn includes_inventory(&self, fields: jint) -> bool {
        matches!(self, Self::Foreground(_)) || fields == PASSPORT_DETAILS
    }
}

/// Twelve big-endian u32 lengths. An unselected field has no payload.
fn encode(
    doc: &TravelDocument,
    fields: jint,
    reference: Option<Date>,
    source: Reply,
) -> Option<Vec<u8>> {
    let mrz = doc.mrz();
    // Resolve fallible fields before copying either image into the reply.
    let birth = if fields & DATE_OF_BIRTH != 0 {
        mrz.display_birth_date(reference?).ok()?.to_string()
    } else {
        String::new()
    };
    let number = if fields & PERSONAL_NUMBER != 0 {
        mrz.display_personal_number(reference?).unwrap_or_default()
    } else {
        String::new()
    };
    let expiry = if fields & DATE_OF_EXPIRY != 0 {
        mrz.display_expiry_date().ok()?.to_string()
    } else {
        String::new()
    };
    let surname = mrz.display_surname();
    let given = mrz.display_given_names().unwrap_or_default();
    let format = match mrz.format() {
        MrzFormat::Td1 => b"TD1",
        MrzFormat::Td3 => b"TD3",
    };
    let nationality = mrz.display_nationality().unwrap_or_default();
    let issuer = mrz.display_issuing_country().unwrap_or_default();
    let values: [(jint, &[u8]); ALL.count_ones() as usize] = [
        (PORTRAIT, doc.portrait().map_or(&[], |i| i.as_bytes())),
        (SIGNATURE, doc.signature().map_or(&[], |i| i.as_bytes())),
        (SURNAME, surname.as_bytes()),
        (GIVEN_NAMES, given.as_bytes()),
        (DATE_OF_BIRTH, birth.as_bytes()),
        (SEX, mrz.display_sex().as_bytes()),
        (PERSONAL_NUMBER, number.as_bytes()),
        (NATIONALITY, nationality.as_bytes()),
        (ISSUING_COUNTRY, issuer.as_bytes()),
        (DOCUMENT_TYPE, format),
        (DOCUMENT_NUMBER, mrz.document_number.as_bytes()),
        (DATE_OF_EXPIRY, expiry.as_bytes()),
    ];
    let selected = values.map(|(bit, bytes)| if fields & bit == 0 { &[][..] } else { bytes });
    // Reserve room for the foreground passport discriminator, too. Never
    // reallocate a partially filled buffer or leave it unwiped on failure.
    let inventory = source.includes_inventory(fields);
    let prefix = usize::from(inventory)
        + if matches!(source, Reply::Selected) {
            0
        } else {
            size_of::<jint>()
        };
    let initial = size_of::<u8>() + prefix;
    let capacity = selected.iter().try_fold(initial, |size, field| {
        size.checked_add(size_of::<u32>())?.checked_add(field.len())
    })?;
    let mut reply = OwnedSecret(Vec::with_capacity(capacity));
    if let Reply::Foreground(count) | Reply::Bound(count) = source {
        reply.0.extend_from_slice(&count.to_be_bytes());
    }
    if inventory {
        reply.0.push(u8::from(!doc.signature_listed()));
    }
    for bytes in selected {
        let length = u32::try_from(bytes.len()).ok()?;
        reply.0.extend_from_slice(&length.to_be_bytes());
        reply.0.extend_from_slice(bytes);
    }
    Some(reply.into_vec())
}

#[cfg(test)]
mod tests {
    use super::{
        ALL, LOCAL_CARD_DETAILS, PASSPORT_DETAILS, image_selection, local_card_details,
        verified_count,
    };

    #[test]
    fn only_details_and_foreground_reads_carry_the_signature_inventory() {
        use super::Reply;
        for mask in 1..=ALL {
            assert_eq!(
                Reply::Selected.includes_inventory(mask),
                mask == PASSPORT_DETAILS
            );
        }
        assert!(Reply::Foreground(0).includes_inventory(ALL));
        assert!(Reply::Bound(0).includes_inventory(PASSPORT_DETAILS));
        assert!(!Reply::Bound(0).includes_inventory(ALL));
    }

    #[test]
    fn only_a_bound_nfc_open_can_request_local_card_details() {
        assert!(local_card_details(LOCAL_CARD_DETAILS, true, false));
        assert!(!local_card_details(LOCAL_CARD_DETAILS, false, false));
        assert!(!local_card_details(LOCAL_CARD_DETAILS, true, true));
        for selection in 1..=ALL {
            assert!(!local_card_details(selection, true, false));
        }
    }

    #[test]
    fn only_a_complete_count_matching_the_verified_files_survives() {
        const VERIFIED: usize = 30;
        const PARTIAL: usize = 20;
        assert_eq!(
            verified_count(Some(VERIFIED), VERIFIED),
            i32::try_from(VERIFIED).expect("small test count")
        );
        assert_eq!(verified_count(Some(VERIFIED), PARTIAL), 0);
        assert_eq!(verified_count(None, PARTIAL), 0);
        assert_eq!(verified_count(Some(usize::MAX), usize::MAX), 0);
    }

    #[test]
    fn basic_passports_skip_images_and_follow_up_reads_select_each_independently() {
        // RAPP v26.12.29 section 9.4. The ten DG1 fields exclude both image bits.
        const TEXT: i32 = 4092;
        const PORTRAIT: i32 = 1;
        const SIGNATURE: i32 = 2;
        assert_eq!(PASSPORT_DETAILS, TEXT);
        for (images, portrait, signature) in [
            (0, false, false),
            (PORTRAIT, true, false),
            (SIGNATURE, false, true),
            (PORTRAIT | SIGNATURE, true, true),
        ] {
            let selection = image_selection(TEXT | images);
            assert_eq!(selection.portrait, portrait);
            assert_eq!(selection.signature, signature);
        }
    }
}
