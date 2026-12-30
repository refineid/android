// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The JNI border of the organization card's contactless operations. Every
//! secret is cleared from its Java array here and owned by the operation; the
//! replies reuse the established vocabularies.

use jni::objects::{JByteArray, JClass, JObject};
use jni::sys::{jboolean, jint};
use jni::{Env, NativeMethod};
use refineid_auth::{PinSlot, UnvalidatedSecret};

use crate::apdu_transport::{ApduCardTransport, SingleBlockExchange};
use crate::authentication_signer::AuthenticationSignFailure;
use crate::card_certificate::CertificateReadFailure;
use crate::card_management::{
    MANAGEMENT_TAG_BRIDGE_ERROR, encode_credential_health_reply, encode_manage_outcome_reply,
};
use crate::contactless::{ContactlessOpenOutcome, ManagedPin};
use crate::jni_card_exchange::JniBlockExchange;
use crate::organization_card::{
    ChannelRefusal, OrganizationCredential, OrganizationOpenOutcome,
    organization_authenticate_and_sign, organization_change_pin1, organization_change_pin2,
    organization_credential_health, organization_open, organization_pin_preflight,
    organization_qualified_sign, organization_reset_pin, organization_verify_pin1,
    read_organization_counter,
};
use crate::pin_status::PinPreflightFailure;
use crate::{
    AUTHENTICATION_SIGNATURE_BRIDGE_ERROR, AUTHENTICATION_SIGNATURE_SUCCEEDED,
    CERTIFICATE_BRIDGE_ERROR, PIN_PREFLIGHT_BRIDGE_ERROR, QualifiedSignRequest,
    encode_authentication_signature_reply, encode_certificate_reply, encode_contactless_open_reply,
    encode_pin_preflight_reply, jni_authentication_sign_reply, jni_qualified_sign_reply,
    take_secret_bytes, take_secret_pair,
};

const _: NativeMethod = jni::native_method! {
    java_type = "fi.refineid.android.core.NativeOrganizationCard",
    static extern fn organization_activate_native(
        code: [jbyte], first: [jbyte], second: [jbyte], callback: JObject,
    ) -> [jbyte],
};

const _: NativeMethod = jni::native_method! {
    java_type = "fi.refineid.android.core.NativeOrganizationCard",
    static extern fn organization_pin1_counter_native(callback: JObject) -> [jbyte],
};

const _: NativeMethod = jni::native_method! {
    java_type = "fi.refineid.android.core.NativeOrganizationCard",
    static extern fn organization_pin2_counter_native(callback: JObject) -> [jbyte],
};

const _: NativeMethod = jni::native_method! {
    java_type = "fi.refineid.android.core.NativeOrganizationCard",
    static extern fn organization_health_native(callback: JObject) -> [jbyte],
};

const _: NativeMethod = jni::native_method! {
    java_type = "fi.refineid.android.core.NativeOrganizationCard",
    static extern fn organization_open_native(pin: [jbyte], callback: JObject) -> [jbyte],
};

const _: NativeMethod = jni::native_method! {
    java_type = "fi.refineid.android.core.NativeOrganizationCard",
    static extern fn organization_verify_pin1_native(pin: [jbyte], callback: JObject) -> [jbyte],
};

const _: NativeMethod = jni::native_method! {
    java_type = "fi.refineid.android.core.NativeOrganizationCard",
    static extern fn organization_authenticate_and_sign_native(
        request: jint,
        pin: [jbyte],
        message: [jbyte],
        callback: JObject,
    ) -> [jbyte],
};

const _: NativeMethod = jni::native_method! {
    java_type = "fi.refineid.android.core.NativeOrganizationCard",
    static extern fn organization_qualified_sign_native(
        algorithm: jint,
        pin: [jbyte],
        content: [jbyte],
        expected_certificate: [jbyte],
        read_ca_certificates: jboolean,
        callback: JObject,
    ) -> [jbyte],
};

const _: NativeMethod = jni::native_method! {
    java_type = "fi.refineid.android.core.NativeOrganizationCard",
    static extern fn organization_change_pin1_native(
        current_pin: [jbyte],
        new_pin: [jbyte],
        callback: JObject,
    ) -> [jbyte],
};

const _: NativeMethod = jni::native_method! {
    java_type = "fi.refineid.android.core.NativeOrganizationCard",
    static extern fn organization_change_pin2_native(
        current_pin: [jbyte],
        new_pin: [jbyte],
        callback: JObject,
    ) -> [jbyte],
};

const _: NativeMethod = jni::native_method! {
    java_type = "fi.refineid.android.core.NativeOrganizationCard",
    static extern fn organization_reset_pin1_native(
        puk: [jbyte],
        new_pin: [jbyte],
        callback: JObject,
    ) -> [jbyte],
};

const _: NativeMethod = jni::native_method! {
    java_type = "fi.refineid.android.core.NativeOrganizationCard",
    static extern fn organization_reset_pin2_native(
        puk: [jbyte],
        new_pin: [jbyte],
        callback: JObject,
    ) -> [jbyte],
};

/// A card transport over the Java callback, always at the APDU level: the
/// contactless interface carries whole commands.
fn apdu_transport<Exchange: SingleBlockExchange>(
    exchange: Exchange,
) -> ApduCardTransport<Exchange> {
    ApduCardTransport::new(exchange)
}

fn reply<'local>(
    env: &mut Env<'local>,
    mut bytes: Vec<u8>,
) -> Result<JByteArray<'local>, jni::errors::Error> {
    let java_reply = env.byte_array_from_slice(&bytes);
    bytes.fill(0);
    java_reply
}

fn organization_pin1_counter_native<'local>(
    env: &mut Env<'local>,
    _class: JClass<'local>,
    callback: JObject<'local>,
) -> Result<JByteArray<'local>, jni::errors::Error> {
    organization_counter_reply(env, callback, OrganizationCredential::Pin1, PinSlot::Pin1)
}

fn organization_pin2_counter_native<'local>(
    env: &mut Env<'local>,
    _class: JClass<'local>,
    callback: JObject<'local>,
) -> Result<JByteArray<'local>, jni::errors::Error> {
    organization_counter_reply(env, callback, OrganizationCredential::Pin2, PinSlot::Pin2)
}

fn organization_counter_reply<'local>(
    env: &mut Env<'local>,
    callback: JObject<'local>,
    credential: OrganizationCredential,
    slot: PinSlot,
) -> Result<JByteArray<'local>, jni::errors::Error> {
    let (result, bridge_failed) = {
        let exchange = JniBlockExchange::new(env, callback);
        let mut transport = apdu_transport(exchange);
        let result = read_organization_counter(&mut transport, credential);
        let exchange = transport.into_exchange();
        (result, exchange.bridge_failed())
    };
    let bytes = if bridge_failed {
        vec![PIN_PREFLIGHT_BRIDGE_ERROR]
    } else {
        encode_pin_preflight_reply(
            result
                .map(|status| organization_pin_preflight(slot, status))
                .map_err(counter_failure),
        )
    };
    reply(env, bytes)
}

const fn counter_failure(refusal: ChannelRefusal) -> PinPreflightFailure {
    match refusal {
        ChannelRefusal::CardUnavailable => PinPreflightFailure::CardUnavailable,
        ChannelRefusal::Bridge | ChannelRefusal::InvalidEntry => PinPreflightFailure::Bridge,
        ChannelRefusal::BelowFloor
        | ChannelRefusal::Blocked
        | ChannelRefusal::Wrong { .. }
        | ChannelRefusal::Rejected
        | ChannelRefusal::NotOrganizationCard
        | ChannelRefusal::Transport => PinPreflightFailure::Transport,
    }
}

fn organization_activate_native<'local>(
    env: &mut Env<'local>,
    _class: JClass<'local>,
    code: JByteArray<'local>,
    first: JByteArray<'local>,
    second: JByteArray<'local>,
    callback: JObject<'local>,
) -> Result<JByteArray<'local>, jni::errors::Error> {
    let code = match take_secret_bytes(env, &code) {
        Ok(value) => UnvalidatedSecret::from_owned_bytes(value),
        Err(error) => {
            crate::best_effort_clear_java_arrays(env, &[&first, &second]);
            return Err(error);
        }
    };
    let (first, second) = take_secret_pair(env, &first, &second)?;
    let (result, transport) = crate::organization_card::organization_activate(
        apdu_transport(JniBlockExchange::new(env, callback)),
        code,
        UnvalidatedSecret::from_owned_bytes(first),
        UnvalidatedSecret::from_owned_bytes(second),
    );
    let bridge_failed = transport.into_exchange().bridge_failed();
    // A failed exchange must not erase a reset already confirmed by the card.
    use crate::card_management::{
        ACTIVATION_SCHEME_PUK, MANAGEMENT_TAG_SUCCEEDED, MANAGEMENT_TAG_TRANSPORT_ERROR,
    };
    use crate::organization_card::OrganizationActivation;
    let interrupted = |first, second| {
        vec![
            MANAGEMENT_TAG_SUCCEEDED,
            ACTIVATION_SCHEME_PUK,
            first,
            0,
            second,
            0,
        ]
    };
    let bytes = match result {
        Ok(OrganizationActivation::Report(report)) => {
            crate::card_management::encode_activation_reply(Ok(report))
        }
        Ok(OrganizationActivation::Pin1Unconfirmed) => {
            interrupted(MANAGEMENT_TAG_TRANSPORT_ERROR, 0)
        }
        Ok(OrganizationActivation::Pin2Unconfirmed) => {
            interrupted(MANAGEMENT_TAG_SUCCEEDED, MANAGEMENT_TAG_TRANSPORT_ERROR)
        }
        Err(_) if bridge_failed => vec![MANAGEMENT_TAG_BRIDGE_ERROR],
        Err(failure) => crate::card_management::encode_activation_reply(Err(failure)),
    };
    reply(env, bytes)
}

fn organization_health_native<'local>(
    env: &mut Env<'local>,
    _class: JClass<'local>,
    callback: JObject<'local>,
) -> Result<JByteArray<'local>, jni::errors::Error> {
    let (result, bridge_failed) = {
        let exchange = JniBlockExchange::new(env, callback);
        let mut transport = apdu_transport(exchange);
        let result = organization_credential_health(&mut transport);
        let exchange = transport.into_exchange();
        (result, exchange.bridge_failed())
    };
    let bytes = if bridge_failed {
        vec![MANAGEMENT_TAG_BRIDGE_ERROR]
    } else {
        encode_credential_health_reply(result)
    };
    reply(env, bytes)
}

/// The open reply: `[OPEN_ANSWERED, identity length as four big-endian bytes,
/// contactless open reply, qualified-certificate reply]`, or `[OPEN_REFUSED,
/// the authentication-failure reply]`.
pub(crate) fn encode_organization_open_reply(outcome: OrganizationOpenOutcome) -> Vec<u8> {
    let (open, qualified) = match outcome {
        OrganizationOpenOutcome::Ready {
            certificate,
            preflight,
            qualified,
        } => (
            encode_contactless_open_reply(ContactlessOpenOutcome::Ready(certificate, preflight)),
            encode_certificate_reply(qualified),
        ),
        OrganizationOpenOutcome::Unreadable(failure) => (
            encode_certificate_reply(Err(failure)),
            encode_certificate_reply(Err(CertificateReadFailure::Rejected)),
        ),
        OrganizationOpenOutcome::Refused(failure) => {
            let mut bytes = vec![OPEN_REFUSED];
            bytes.extend_from_slice(&encode_authentication_signature_reply(Err(failure)));
            return bytes;
        }
    };
    let open_length = u32::try_from(open.len()).unwrap_or(u32::MAX).to_be_bytes();
    let mut bytes = Vec::with_capacity(OPEN_REPLY_HEADER_LENGTH + open.len() + qualified.len());
    bytes.push(OPEN_ANSWERED);
    bytes.extend_from_slice(&open_length);
    bytes.extend_from_slice(&open);
    bytes.extend_from_slice(&qualified);
    bytes
}

/// The open was answered: the identity and the qualified certificate follow.
const OPEN_ANSWERED: u8 = 0;
/// The channel did not open: an authentication-failure reply follows.
const OPEN_REFUSED: u8 = 1;
/// The tag and the identity's four-byte length.
const OPEN_REPLY_HEADER_LENGTH: usize = 5;

fn organization_open_native<'local>(
    env: &mut Env<'local>,
    _class: JClass<'local>,
    pin: JByteArray<'local>,
    callback: JObject<'local>,
) -> Result<JByteArray<'local>, jni::errors::Error> {
    let pin_bytes = take_secret_bytes(env, &pin)?;
    let (outcome, bridge_failed) = {
        let exchange = JniBlockExchange::new(env, callback);
        let (outcome, transport) = organization_open(apdu_transport(exchange), pin_bytes);
        let exchange = transport.into_exchange();
        (outcome, exchange.bridge_failed())
    };
    let bytes = if bridge_failed {
        vec![OPEN_REFUSED, CERTIFICATE_BRIDGE_ERROR]
    } else {
        encode_organization_open_reply(outcome)
    };
    reply(env, bytes)
}

fn organization_verify_pin1_native<'local>(
    env: &mut Env<'local>,
    _class: JClass<'local>,
    pin: JByteArray<'local>,
    callback: JObject<'local>,
) -> Result<JByteArray<'local>, jni::errors::Error> {
    let pin_bytes = take_secret_bytes(env, &pin)?;
    let (result, bridge_failed): (Result<(), AuthenticationSignFailure>, bool) = {
        let exchange = JniBlockExchange::new(env, callback);
        let (result, transport) = organization_verify_pin1(apdu_transport(exchange), pin_bytes);
        let exchange = transport.into_exchange();
        (result, exchange.bridge_failed())
    };
    let bytes = if bridge_failed {
        vec![AUTHENTICATION_SIGNATURE_BRIDGE_ERROR]
    } else {
        match result {
            Ok(()) => vec![AUTHENTICATION_SIGNATURE_SUCCEEDED],
            Err(failure) => encode_authentication_signature_reply(Err(failure)),
        }
    };
    reply(env, bytes)
}

fn organization_authenticate_and_sign_native<'local>(
    env: &mut Env<'local>,
    _class: JClass<'local>,
    request: jint,
    pin: JByteArray<'local>,
    message: JByteArray<'local>,
    callback: JObject<'local>,
) -> Result<JByteArray<'local>, jni::errors::Error> {
    jni_authentication_sign_reply(
        env,
        request,
        &pin,
        &message,
        callback,
        |transport, algorithm, pin_bytes, input| {
            let (result, transport) =
                organization_authenticate_and_sign(transport, algorithm, pin_bytes, input);
            let bridge_failed = transport.bridge_failed();
            (result, bridge_failed)
        },
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "the static JNI ABI carries five explicit request fields plus its environment, class, and callback"
)]
fn organization_qualified_sign_native<'local>(
    env: &mut Env<'local>,
    _class: JClass<'local>,
    algorithm: jint,
    pin: JByteArray<'local>,
    content: JByteArray<'local>,
    expected_certificate: JByteArray<'local>,
    read_ca_certificates: jboolean,
    callback: JObject<'local>,
) -> Result<JByteArray<'local>, jni::errors::Error> {
    let request = QualifiedSignRequest {
        algorithm,
        pin: &pin,
        content: &content,
        expected_certificate: &expected_certificate,
    };
    jni_qualified_sign_reply(
        env,
        request,
        callback,
        |transport, algorithm, pin_bytes, input, expected| {
            let (result, transport) = organization_qualified_sign(
                transport,
                algorithm,
                pin_bytes,
                input,
                expected,
                read_ca_certificates,
            );
            let bridge_failed = transport.bridge_failed();
            (result, bridge_failed)
        },
    )
}

/// The change of `pin` on the channel its current value opens.
fn change_reply<'local>(
    env: &mut Env<'local>,
    pin: ManagedPin,
    current_pin: JByteArray<'local>,
    new_pin: JByteArray<'local>,
    callback: JObject<'local>,
) -> Result<JByteArray<'local>, jni::errors::Error> {
    let (current, new) = take_secret_pair(env, &current_pin, &new_pin)?;
    let (result, bridge_failed) = {
        let exchange = JniBlockExchange::new(env, callback);
        let (result, transport) = match pin {
            ManagedPin::Pin1 => organization_change_pin1(apdu_transport(exchange), current, new),
            ManagedPin::Pin2 => organization_change_pin2(apdu_transport(exchange), current, new),
        };
        let exchange = transport.into_exchange();
        (result, exchange.bridge_failed())
    };
    let bytes = if bridge_failed {
        vec![MANAGEMENT_TAG_BRIDGE_ERROR]
    } else {
        encode_manage_outcome_reply(result)
    };
    reply(env, bytes)
}

fn organization_change_pin1_native<'local>(
    env: &mut Env<'local>,
    _class: JClass<'local>,
    current_pin: JByteArray<'local>,
    new_pin: JByteArray<'local>,
    callback: JObject<'local>,
) -> Result<JByteArray<'local>, jni::errors::Error> {
    change_reply(env, ManagedPin::Pin1, current_pin, new_pin, callback)
}

fn organization_change_pin2_native<'local>(
    env: &mut Env<'local>,
    _class: JClass<'local>,
    current_pin: JByteArray<'local>,
    new_pin: JByteArray<'local>,
    callback: JObject<'local>,
) -> Result<JByteArray<'local>, jni::errors::Error> {
    change_reply(env, ManagedPin::Pin2, current_pin, new_pin, callback)
}

fn reset_reply<'local>(
    env: &mut Env<'local>,
    pin: ManagedPin,
    puk: JByteArray<'local>,
    new_pin: JByteArray<'local>,
    callback: JObject<'local>,
) -> Result<JByteArray<'local>, jni::errors::Error> {
    let (puk_bytes, new) = take_secret_pair(env, &puk, &new_pin)?;
    let (result, bridge_failed) = {
        let exchange = JniBlockExchange::new(env, callback);
        let (result, transport) =
            organization_reset_pin(apdu_transport(exchange), pin, puk_bytes, new);
        let exchange = transport.into_exchange();
        (result, exchange.bridge_failed())
    };
    let bytes = if bridge_failed {
        vec![MANAGEMENT_TAG_BRIDGE_ERROR]
    } else {
        encode_manage_outcome_reply(result)
    };
    reply(env, bytes)
}

fn organization_reset_pin1_native<'local>(
    env: &mut Env<'local>,
    _class: JClass<'local>,
    puk: JByteArray<'local>,
    new_pin: JByteArray<'local>,
    callback: JObject<'local>,
) -> Result<JByteArray<'local>, jni::errors::Error> {
    reset_reply(env, ManagedPin::Pin1, puk, new_pin, callback)
}

fn organization_reset_pin2_native<'local>(
    env: &mut Env<'local>,
    _class: JClass<'local>,
    puk: JByteArray<'local>,
    new_pin: JByteArray<'local>,
    callback: JObject<'local>,
) -> Result<JByteArray<'local>, jni::errors::Error> {
    reset_reply(env, ManagedPin::Pin2, puk, new_pin, callback)
}
