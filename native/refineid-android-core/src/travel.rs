// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! One independently opened CAN session, shared by the fresh leaf check
//! (when requested) and the entire travel read. Nothing is registered.

use crate::card_certificate::read_authentication_certificate;
use crate::ccid_transport::with_dispatch_transport;
use crate::contactless::{abort_stale_secure_messaging, open_secure_channel};
use crate::{OwnedSecret, take_secret_bytes};
use jni::objects::{JByteArray, JClass, JObject, JValue};
use jni::sys::jint;
use jni::{Env, NativeMethod, jni_sig, jni_str};
use refineid_apdu::{CardTransport, CommandApdu, CredentialCommand, TransportOutcome};
use refineid_digest::Sha256;
use refineid_emrtd::{EmrtdError, TravelDocument, TravelSelection, read_travel_document};

// RAPP v26.12.28 section 9.4. Also used for the local selection.
const PORTRAIT: jint = 1;
const SIGNATURE: jint = 2;
const NAME: jint = 4;
const NUMBER: jint = 8;
const ALL: jint = PORTRAIT | SIGNATURE | NAME | NUMBER;

// All successful replies contain four length words. An empty reply
// means a card failure, one byte distinguishes a failed document check.
const VALIDATION_FAILED: u8 = 1;

enum Failure {
    Card,
    Validation,
}

/// Gate every exchange, including the initial PACE handshake, certificate,
/// inventory and probes that take place before the first progress callback.
struct Guarded<T, F> {
    inner: T,
    live: F,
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

const _: NativeMethod = jni::native_method! {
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
    if !(1..=ALL).contains(&fields) {
        return env.byte_array_from_slice(&[]);
    }
    let selection = TravelSelection {
        portrait: fields & PORTRAIT != 0,
        signature: fields & SIGNATURE != 0,
    };
    let vm = env.get_java_vm()?;
    let observer = env.new_global_ref(observer)?;
    let usb = exchange.is_null();
    let result = with_dispatch_transport(env, exchange, |transport| {
        let transport = Guarded {
            inner: transport,
            live: || {
                vm.attach_current_thread(|env| {
                    env.call_method(
                        observer.as_obj(),
                        jni_str!("isLive"),
                        jni_sig!(() -> jboolean),
                        &[],
                    )?
                    .z()
                })
                .unwrap_or(false)
            },
        };
        let Ok(mut secure) = open_secure_channel(transport, can.into_vec()) else {
            return (Err(Failure::Card), true);
        };
        let matches = expected.is_none_or(|fingerprint| {
            read_authentication_certificate(&mut secure)
                .is_ok_and(|cert| Sha256::of(&cert.to_der()) == fingerprint)
        });
        let document = if matches {
            read_travel_document(&mut secure, selection, |progress| {
                let (Ok(accepted), Ok(total)) = (
                    jint::try_from(progress.accepted()),
                    jint::try_from(progress.total()),
                ) else {
                    return false;
                };
                vm.attach_current_thread(|env| {
                    env.call_method(
                        observer.as_obj(),
                        jni_str!("progress"),
                        jni_sig!((jint,jint) -> jboolean),
                        &[JValue::Int(accepted), JValue::Int(total)],
                    )?
                    .z()
                })
                .unwrap_or(false)
            })
            .map_err(|error| match error {
                EmrtdError::MalformedData | EmrtdError::EmptyFile => Failure::Validation,
                _ => Failure::Card,
            })
        } else {
            Err(Failure::Card)
        };
        // USB can keep the card powered for ordinary PKCS#15 operations.
        let failed = secure.into_inner().map_or(true, |mut transport| {
            (usb && abort_stale_secure_messaging(&mut transport).is_err())
                || transport.inner.bridge_failed()
        });
        (document, failed)
    });
    let mut reply = match result {
        Some((Ok(document), false)) => {
            encode(&document, fields).unwrap_or_else(|| vec![VALIDATION_FAILED])
        }
        Some((Err(Failure::Validation), false)) => vec![VALIDATION_FAILED],
        _ => Vec::new(),
    };
    let value = env.byte_array_from_slice(&reply);
    reply.fill(0);
    value
}

/// Four length-prefixed fields. Omitted values never cross the boundary.
fn encode(doc: &TravelDocument, fields: jint) -> Option<Vec<u8>> {
    let mut reply = Vec::new();
    let mut append = |data: &[u8]| {
        reply.extend_from_slice(&u16::try_from(data.len()).ok()?.to_be_bytes());
        reply.extend_from_slice(data);
        Some(())
    };
    append(doc.portrait().map_or(&[], |image| image.as_bytes()))?;
    append(doc.signature().map_or(&[], |image| image.as_bytes()))?;
    let mrz = doc.mrz();
    if fields & NAME != 0 {
        let name = format!(
            "{} {}",
            mrz.secondary_identifier.as_str(),
            mrz.primary_identifier.as_str()
        );
        append(name.trim().as_bytes())?;
    } else {
        append(&[])?;
    }
    append(if fields & NUMBER != 0 {
        mrz.document_number.as_bytes()
    } else {
        &[]
    })?;
    Some(reply)
}
