// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! One-shot PIN1 verification and authentication-key signing.
//!
//! The input message is hashed in this boundary, then the counter-safe PIN1
//! preflight, the single credential transmission, and the MSE/PSO signing
//! chain run without releasing the card transport. The entered PIN is
//! reconstructed into the public core's non-clonable role type and consumed
//! by exactly one credential command.
//!
//! The retry rule is core's, for every credential: refused at one try
//! left or an unreadable counter, sent otherwise. At no tries left or blocked
//! the VERIFY goes out and the card's own answer reaches the holder. The
//! preflight resolves the numbering and finds a session already verified; the
//! VERIFY then reads the counter once more and floors on that reading itself.

use refineid_apdu::{CardTransport, StatusWord, TransportOutcome};
use refineid_auth::{
    AuthError, HeldPin1Use, Pin1, PinOps, PinSlot, UnvalidatedSecret, VerifyOutcome,
    pin1_status_permits_reusable_cache,
};
use refineid_digest::{Sha256, Sha384, Sha512, UnvalidatedDigest};
use refineid_sign::{SignError, SignOps, SignScheme};

use crate::pin_status::{PinPreflightFailure, PinState, map_auth_error, pin_preflight_of};

/// Browser-facing authentication-signature algorithms supported by the
/// reviewed card core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthenticationSigningAlgorithm {
    /// RSASSA-PKCS1-v1_5 with SHA-256 and an RSA-3072 authentication key.
    RsaPkcs1Sha256,
    /// RSASSA-PSS with SHA-256 and an RSA-3072 authentication key.
    RsaPssSha256,
    /// ECDSA with SHA-256 and a P-384 authentication key.
    EcdsaP384Sha256,
    /// ECDSA with SHA-384 and a P-384 authentication key.
    EcdsaP384Sha384,
    /// RSASSA-PKCS1-v1_5 with SHA-384 and an RSA-3072 authentication key.
    RsaPkcs1Sha384,
    /// RSASSA-PSS with SHA-384 and an RSA-3072 authentication key.
    RsaPssSha384,
    /// RSASSA-PKCS1-v1_5 with SHA-512 and an RSA-3072 authentication key.
    RsaPkcs1Sha512,
    /// RSASSA-PSS with SHA-512 and an RSA-3072 authentication key.
    RsaPssSha512,
}

/// Whether this boundary hashes a message or accepts a caller-asserted digest.
pub(crate) enum AuthenticationSigningInput<'a> {
    /// Hash these complete message bytes with the algorithm's named digest.
    Message(&'a [u8]),
    /// Use these bytes as an already-computed digest after exact-length validation.
    Prehashed(&'a [u8]),
    /// Only a live, continuously guarded card can process this request.
    Guarded(&'a [u8], &'a dyn Fn() -> bool, GuardedLogin),
}

/// Web eID binds the fingerprint to the digest, including when PIN 1 is held.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum GuardedLogin {
    EnteredWebEid,
    HeldWebEid,
    HeldDigest,
    HeldMessage,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PinSource {
    Entered,
    Held,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PreparedAuthenticationSigningInput {
    RsaPkcs1Sha256(Sha256),
    RsaPssSha256(Sha256),
    EcdsaP384Sha256(Sha256),
    EcdsaP384Sha384(Sha384),
    RsaPkcs1Sha384(Sha384),
    RsaPssSha384(Sha384),
    RsaPkcs1Sha512(Sha512),
    RsaPssSha512(Sha512),
}

/// Locally shaped signature returned by the card.
pub(crate) struct AuthenticationSignature {
    /// Algorithm that produced the bytes.
    pub(crate) algorithm: AuthenticationSigningAlgorithm,
    /// RSA modulus-wide bytes or raw ECDSA `r || s`.
    pub(crate) bytes: Vec<u8>,
}

impl core::fmt::Debug for AuthenticationSignature {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("AuthenticationSignature")
            .field("algorithm", &self.algorithm)
            .field("length", &self.bytes.len())
            .finish()
    }
}

impl Drop for AuthenticationSignature {
    fn drop(&mut self) {
        self.bytes.fill(0);
    }
}

/// Coarse one-shot failures safe to encode across JNI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthenticationSignFailure {
    /// The submitted PIN1 did not satisfy its local digit predicate.
    InvalidPin,
    /// The retry floor refused: one try left, or an unreadable counter.
    SafetyRefused,
    /// The card answered that PIN1 is blocked or became exhausted on this attempt.
    PinLocked,
    /// The card rejected the submitted PIN1 without exhausting it.
    WrongPin {
        /// Attempts the card reports remaining, at least one.
        retries_left: u8,
    },
    /// VERIFY returned a status outside the reviewed outcome vocabulary.
    VerificationRejected,
    /// The card rejected or malformed the signing chain.
    SigningRejected,
    /// Card or reader disappeared from the slot.
    CardUnavailable,
    /// Transport state became unusable or indeterminate.
    Transport,
    /// The contactless secure channel refused the CAN.
    PaceRejected,
    /// An impossible local shape reached the bridge.
    Bridge,
}

/// Gate every protected exchange, including the credential after its last public
/// counter probe. The inner transport may itself be a held secure channel.
struct LiveCard<'a, T> {
    inner: &'a mut T,
    live: &'a dyn Fn() -> bool,
}

impl<T: CardTransport> CardTransport for LiveCard<'_, T> {
    type Error = T::Error;

    fn transmit(
        &mut self,
        command: &refineid_apdu::CommandApdu,
    ) -> Result<TransportOutcome, Self::Error> {
        if !(self.live)() {
            return Ok(TransportOutcome::NoCard);
        }
        self.inner.transmit(command)
    }

    fn transmit_credential(
        &mut self,
        command: refineid_apdu::CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        if !(self.live)() {
            return Ok(TransportOutcome::NoCard);
        }
        self.inner.transmit_credential(command)
    }
}

/// Authenticate and sign one validated request. Never retry a held credential.
///
/// FINEID S1 v4.2 sections 3.5, 3.6, 3.7.2.3, and 3.8 govern the sequence:
/// header-only VERIFY preflight, credential VERIFY, MSE:SET DST, PSO:HASH,
/// and PSO:COMPUTE DIGITAL SIGNATURE. No operation may interleave after the
/// hash has been loaded.
pub(crate) fn authenticate_and_sign<T>(
    transport: &mut T,
    algorithm: AuthenticationSigningAlgorithm,
    pin_bytes: Vec<u8>,
    input: AuthenticationSigningInput<'_>,
) -> Result<AuthenticationSignature, AuthenticationSignFailure>
where
    T: CardTransport,
{
    let pin_input = UnvalidatedSecret::from_owned_bytes(pin_bytes);
    if let AuthenticationSigningInput::Guarded(bytes, live, mode) = input {
        let mut guarded = LiveCard {
            inner: transport,
            live,
        };
        let transport = &mut guarded;
        if matches!(mode, GuardedLogin::HeldMessage | GuardedLogin::HeldDigest) {
            let input = match mode {
                GuardedLogin::HeldMessage => AuthenticationSigningInput::Message(bytes),
                _ => AuthenticationSigningInput::Prehashed(bytes),
            };
            return sign_checked(
                transport,
                algorithm,
                pin_input,
                input,
                None,
                PinSource::Held,
            );
        }
        use crate::card_certificate::CardKeyProfile;
        let expected_profile = match algorithm {
            AuthenticationSigningAlgorithm::RsaPkcs1Sha256 => CardKeyProfile::Rsa3072,
            AuthenticationSigningAlgorithm::EcdsaP384Sha384 => CardKeyProfile::EcdsaP384,
            _ => return Err(AuthenticationSignFailure::Bridge),
        };
        let (expected, digest) = bytes
            .split_at_checked(refineid_digest::SHA256_LEN)
            .ok_or(AuthenticationSignFailure::Bridge)?;
        let leaf = crate::card_certificate::read_authentication_certificate_contact(transport)
            .map_err(|_| AuthenticationSignFailure::SafetyRefused)?;
        if leaf.profile() != expected_profile || Sha256::of(&leaf.to_der()).as_bytes() != expected {
            return Err(AuthenticationSignFailure::SafetyRefused);
        }
        return sign_checked(
            transport,
            algorithm,
            pin_input,
            AuthenticationSigningInput::Prehashed(digest),
            Some(leaf),
            if mode == GuardedLogin::EnteredWebEid {
                PinSource::Entered
            } else {
                PinSource::Held
            },
        );
    }
    sign_checked(
        transport,
        algorithm,
        pin_input,
        input,
        None,
        PinSource::Entered,
    )
}

fn sign_checked<T: CardTransport>(
    transport: &mut T,
    algorithm: AuthenticationSigningAlgorithm,
    pin_input: UnvalidatedSecret,
    input: AuthenticationSigningInput<'_>,
    web_card: Option<crate::card_certificate::CardCertificate>,
    source: PinSource,
) -> Result<AuthenticationSignature, AuthenticationSignFailure> {
    let prepared_input = prepare_signing_input(algorithm, input)?;
    let pin = Pin1::reconstruct(pin_input).map_err(|_| AuthenticationSignFailure::InvalidPin)?;
    let (numbering, status) = transport
        .pin1_status_and_scheme()
        .map_err(|error| map_preflight_failure(map_auth_error(error)))?;
    let preflight = pin_preflight_of(numbering, PinSlot::Pin1, status);
    if !preflight.retry_floor_permits
        || (source == PinSource::Held && !pin1_status_permits_reusable_cache(status, numbering))
    {
        return Err(AuthenticationSignFailure::SafetyRefused);
    }

    let scheme = SignScheme::from(preflight.scheme);

    if let Some(leaf) = web_card {
        require_active_web_card(transport, preflight.scheme, &leaf)?;
    } else if source == PinSource::Entered && preflight.state == PinState::Verified {
        match sign_prepared(transport, scheme, prepared_input) {
            Ok(bytes) => return Ok(AuthenticationSignature { algorithm, bytes }),
            Err(SignError::Status(_, StatusWord::SecurityNotSatisfied)) => {
                // The card security context lapsed or requires re-authentication; fall through.
            }
            Err(error) => return Err(map_sign_error(error)),
        }
    }

    let outcome = match source {
        PinSource::Entered => transport
            .verify_pin1_with_scheme(preflight.scheme, pin)
            .map_err(map_verify_error)?,
        PinSource::Held => match transport
            .use_held_pin1_with_scheme(preflight.scheme, pin)
            .map_err(map_verify_error)?
        {
            HeldPin1Use::Discard => return Err(AuthenticationSignFailure::SafetyRefused),
            HeldPin1Use::AlreadyVerified => VerifyOutcome::Ok,
            HeldPin1Use::Presented(answer) => answer,
        },
    };
    match outcome {
        VerifyOutcome::Ok => {}
        VerifyOutcome::WrongPin { retries_left } if retries_left.is_exhausted() => {
            return Err(AuthenticationSignFailure::PinLocked);
        }
        VerifyOutcome::WrongPin { retries_left } => {
            return Err(AuthenticationSignFailure::WrongPin {
                retries_left: retries_left.get(),
            });
        }
        VerifyOutcome::Locked => return Err(AuthenticationSignFailure::PinLocked),
        VerifyOutcome::Other(_) => {
            return Err(AuthenticationSignFailure::VerificationRejected);
        }
    }

    let bytes = sign_prepared(transport, scheme, prepared_input).map_err(map_sign_error)?;
    Ok(AuthenticationSignature { algorithm, bytes })
}

/// Verify one owned PIN1 without creating a signature (FINEID S1 section 3.5).
pub(crate) fn verify_authentication_pin<T: CardTransport>(
    transport: &mut T,
    pin_bytes: Vec<u8>,
) -> Result<(), AuthenticationSignFailure> {
    let pin = Pin1::reconstruct(UnvalidatedSecret::from_owned_bytes(pin_bytes))
        .map_err(|_| AuthenticationSignFailure::InvalidPin)?;
    // A status-only success cannot prove newly supplied digits. Always present
    // this candidate once, even when the card reports an authenticated session.
    // The one probe that resolves the numbering also serves the retry floor.
    match transport.verify_pin1(pin).map_err(map_verify_error)? {
        VerifyOutcome::Ok => Ok(()),
        VerifyOutcome::WrongPin { retries_left } if retries_left.is_exhausted() => {
            Err(AuthenticationSignFailure::PinLocked)
        }
        VerifyOutcome::WrongPin { retries_left } => Err(AuthenticationSignFailure::WrongPin {
            retries_left: retries_left.get(),
        }),
        VerifyOutcome::Locked => Err(AuthenticationSignFailure::PinLocked),
        VerifyOutcome::Other(_) => Err(AuthenticationSignFailure::VerificationRejected),
    }
}

/// RAPP section 9.2 requires positive activation evidence before a fresh VERIFY.
fn require_active_web_card<T: CardTransport>(
    transport: &mut T,
    numbering: refineid_auth::PinReferenceScheme,
    leaf: &crate::card_certificate::CardCertificate,
) -> Result<(), AuthenticationSignFailure> {
    use refineid_auth::{ActivationScheme, PinManageOps, PinReferenceScheme};
    match numbering {
        PinReferenceScheme::Estonian => Ok(()),
        PinReferenceScheme::Organizational => Err(AuthenticationSignFailure::SafetyRefused),
        PinReferenceScheme::Citizen => {
            let scheme = ActivationScheme::from_numbering_and_validity_start(
                numbering,
                leaf.validity_start_epoch_seconds(),
            )
            .ok_or(AuthenticationSignFailure::SafetyRefused)?;
            let needs = transport
                .activation_needs(scheme)
                .map_err(|_| AuthenticationSignFailure::SafetyRefused)?;
            if needs.any() {
                return Err(AuthenticationSignFailure::SafetyRefused);
            }
            Ok(())
        }
    }
}

pub(crate) fn prepare_signing_input(
    algorithm: AuthenticationSigningAlgorithm,
    input: AuthenticationSigningInput<'_>,
) -> Result<PreparedAuthenticationSigningInput, AuthenticationSignFailure> {
    match algorithm {
        AuthenticationSigningAlgorithm::RsaPkcs1Sha256 => {
            sha256_input(input).map(PreparedAuthenticationSigningInput::RsaPkcs1Sha256)
        }
        AuthenticationSigningAlgorithm::RsaPssSha256 => {
            sha256_input(input).map(PreparedAuthenticationSigningInput::RsaPssSha256)
        }
        AuthenticationSigningAlgorithm::EcdsaP384Sha256 => {
            sha256_input(input).map(PreparedAuthenticationSigningInput::EcdsaP384Sha256)
        }
        AuthenticationSigningAlgorithm::EcdsaP384Sha384 => {
            sha384_input(input).map(PreparedAuthenticationSigningInput::EcdsaP384Sha384)
        }
        AuthenticationSigningAlgorithm::RsaPkcs1Sha384 => {
            sha384_input(input).map(PreparedAuthenticationSigningInput::RsaPkcs1Sha384)
        }
        AuthenticationSigningAlgorithm::RsaPssSha384 => {
            sha384_input(input).map(PreparedAuthenticationSigningInput::RsaPssSha384)
        }
        AuthenticationSigningAlgorithm::RsaPkcs1Sha512 => {
            sha512_input(input).map(PreparedAuthenticationSigningInput::RsaPkcs1Sha512)
        }
        AuthenticationSigningAlgorithm::RsaPssSha512 => {
            sha512_input(input).map(PreparedAuthenticationSigningInput::RsaPssSha512)
        }
    }
}

fn sha256_input(
    input: AuthenticationSigningInput<'_>,
) -> Result<Sha256, AuthenticationSignFailure> {
    match input {
        AuthenticationSigningInput::Message(message) => Ok(Sha256::of(message)),
        AuthenticationSigningInput::Guarded(..) => Err(AuthenticationSignFailure::SafetyRefused),
        AuthenticationSigningInput::Prehashed(digest) => {
            let fixed: [u8; refineid_digest::SHA256_LEN] = digest
                .try_into()
                .map_err(|_| AuthenticationSignFailure::Bridge)?;
            if UnvalidatedDigest::new(&fixed).is_degenerate() {
                return Err(AuthenticationSignFailure::SigningRejected);
            }
            Ok(Sha256::from_bytes(fixed))
        }
    }
}

fn sha384_input(
    input: AuthenticationSigningInput<'_>,
) -> Result<Sha384, AuthenticationSignFailure> {
    match input {
        AuthenticationSigningInput::Message(message) => Ok(Sha384::of(message)),
        AuthenticationSigningInput::Guarded(..) => Err(AuthenticationSignFailure::SafetyRefused),
        AuthenticationSigningInput::Prehashed(digest) => {
            let fixed: [u8; refineid_digest::SHA384_LEN] = digest
                .try_into()
                .map_err(|_| AuthenticationSignFailure::Bridge)?;
            if UnvalidatedDigest::new(&fixed).is_degenerate() {
                return Err(AuthenticationSignFailure::SigningRejected);
            }
            Ok(Sha384::from_bytes(fixed))
        }
    }
}

fn sha512_input(
    input: AuthenticationSigningInput<'_>,
) -> Result<Sha512, AuthenticationSignFailure> {
    match input {
        AuthenticationSigningInput::Message(message) => Ok(Sha512::of(message)),
        AuthenticationSigningInput::Guarded(..) => Err(AuthenticationSignFailure::SafetyRefused),
        AuthenticationSigningInput::Prehashed(digest) => {
            let fixed: [u8; refineid_digest::SHA512_LEN] = digest
                .try_into()
                .map_err(|_| AuthenticationSignFailure::Bridge)?;
            if UnvalidatedDigest::new(&fixed).is_degenerate() {
                return Err(AuthenticationSignFailure::SigningRejected);
            }
            Ok(Sha512::from_bytes(fixed))
        }
    }
}

fn sign_prepared<T>(
    transport: &mut T,
    scheme: SignScheme,
    input: PreparedAuthenticationSigningInput,
) -> Result<Vec<u8>, SignError<T::Error>>
where
    T: CardTransport,
{
    match input {
        PreparedAuthenticationSigningInput::RsaPkcs1Sha256(digest) => transport
            .authentication_key(scheme)
            .sign_prehashed_sha256_rsa(digest)
            .map(|signature| signature.into_bytes()),
        PreparedAuthenticationSigningInput::RsaPssSha256(digest) => transport
            .authentication_key(scheme)
            .sign_prehashed_sha256_rsa_pss(digest)
            .map(|signature| signature.into_bytes()),
        PreparedAuthenticationSigningInput::EcdsaP384Sha256(digest) => transport
            .authentication_key(scheme)
            .sign_prehashed_sha256_ecdsa(digest)
            .map(|signature| signature.into_bytes()),
        PreparedAuthenticationSigningInput::EcdsaP384Sha384(digest) => transport
            .authentication_key(scheme)
            .sign_prehashed_sha384_ecdsa(digest)
            .map(|signature| signature.into_bytes()),
        PreparedAuthenticationSigningInput::RsaPkcs1Sha384(digest) => transport
            .authentication_key(scheme)
            .sign_prehashed_sha384_rsa(digest)
            .map(|signature| signature.into_bytes()),
        PreparedAuthenticationSigningInput::RsaPssSha384(digest) => transport
            .authentication_key(scheme)
            .sign_prehashed_sha384_rsa_pss(digest)
            .map(|signature| signature.into_bytes()),
        PreparedAuthenticationSigningInput::RsaPkcs1Sha512(digest) => transport
            .authentication_key(scheme)
            .sign_prehashed_sha512_rsa(digest)
            .map(|signature| signature.into_bytes()),
        PreparedAuthenticationSigningInput::RsaPssSha512(digest) => transport
            .authentication_key(scheme)
            .sign_prehashed_sha512_rsa_pss(digest)
            .map(|signature| signature.into_bytes()),
    }
}

/// The authentication key signs on a channel whose handshake already
/// presented PIN 1.
pub(crate) fn sign_prepared_or_failure<T: CardTransport>(
    transport: &mut T,
    scheme: SignScheme,
    input: PreparedAuthenticationSigningInput,
) -> Result<Vec<u8>, AuthenticationSignFailure> {
    sign_prepared(transport, scheme, input).map_err(map_sign_error)
}

/// A VERIFY the primitive refused under the floor, or could not carry out.
fn map_verify_error<E>(error: AuthError<E>) -> AuthenticationSignFailure {
    match error {
        AuthError::RetryFloor(_) => AuthenticationSignFailure::SafetyRefused,
        other => map_preflight_failure(map_auth_error(other)),
    }
}

fn map_preflight_failure(failure: PinPreflightFailure) -> AuthenticationSignFailure {
    match failure {
        PinPreflightFailure::CardUnavailable => AuthenticationSignFailure::CardUnavailable,
        PinPreflightFailure::Transport => AuthenticationSignFailure::Transport,
        PinPreflightFailure::Bridge => AuthenticationSignFailure::Bridge,
    }
}

fn map_sign_error<E>(error: SignError<E>) -> AuthenticationSignFailure {
    match error {
        SignError::Outcome(TransportOutcome::NoCard | TransportOutcome::ReaderRemoved) => {
            AuthenticationSignFailure::CardUnavailable
        }
        SignError::Transport(_)
        | SignError::Outcome(
            TransportOutcome::TimeoutUnknownState
            | TransportOutcome::CardReset
            | TransportOutcome::ProtocolDesync,
        ) => AuthenticationSignFailure::Transport,
        SignError::Status(_, _)
        | SignError::UnexpectedSignatureLength { .. }
        | SignError::MalformedSignature
        | SignError::DegenerateDigest
        | SignError::UnsupportedKey { .. } => AuthenticationSignFailure::SigningRejected,
        SignError::Outcome(TransportOutcome::Response(_)) | SignError::Command(_) => {
            AuthenticationSignFailure::Bridge
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use refineid_apdu::{
        CardTransport, CommandApdu, CredentialCommand, PinRetries, ResponseApdu, StatusWord,
        TransportOutcome,
    };
    use refineid_digest::SHA256_LEN;
    use refineid_sign::{ECDSA_P384_SIG_BYTES, RSA_3072_SIG_BYTES};

    use super::{
        AuthenticationSignFailure, AuthenticationSigningAlgorithm, AuthenticationSigningInput,
        GuardedLogin, authenticate_and_sign, verify_authentication_pin,
    };

    const SAFE_RETRIES: u8 = 3;
    const LOW_RETRIES: u8 = 1;
    const NO_RETRIES: u8 = 0;
    /// The preflight's header-only VERIFY, or the one that resolves the
    /// numbering of a standalone verification.
    const SINGLE_PROBE_CALLS: usize = 1;
    /// Standalone verification probes: the numbering/floor VERIFY plus two
    /// GET DATA PIN-container reads for the core activation gate.
    const STANDALONE_PROBES_BEFORE_PIN: usize = 3;
    /// The preflight's probe, the VERIFY primitive's floor probe, and two
    /// GET DATA PIN-container reads for the core activation gate.
    const PROBES_BEFORE_PIN: usize = 4;
    /// Those four probes, MSE:SET, PSO:HASH and PSO:CDS.
    const FULL_RSA_PUBLIC_CALLS: usize = 7;
    /// The preflight's probe, MSE:SET, PSO:HASH and PSO:CDS.
    const VERIFIED_RSA_PUBLIC_CALLS: usize = 4;
    const PSO_HASH_PUBLIC_COMMAND_INDEX: usize = 5;
    const VERIFY_INSTRUCTION: u8 = 0x20;
    /// ISO/IEC 7816-4 command header, INS follows CLA.
    const INSTRUCTION_OFFSET: usize = 1;
    /// High byte of the PIN changed tag (`DF 2F`, FINEID S1 v4.2 section 3.15.3).
    const PIN_CHANGED_TAG_HIGH: u8 = 0xDF;
    /// Low byte of the PIN changed tag (`DF 2F`, FINEID S1 v4.2 section 3.15.3).
    const PIN_CHANGED_TAG_LOW: u8 = 0x2F;
    /// Value length of the PIN changed tag (FINEID S1 v4.2 section 3.15.3).
    const PIN_CHANGED_LEN: u8 = 0x01;
    /// Changed-flag value of a PIN never changed since manufacture (FINEID S1
    /// v4.2 section 3.15.3).
    const PIN_CHANGED_FLAG_UNCHANGED: u8 = 0x00;
    /// Changed-flag value of a PIN already changed since manufacture (FINEID S1
    /// v4.2 section 3.15.3).
    const PIN_CHANGED_FLAG_CHANGED: u8 = 0x01;
    const CHANGED_PIN_CONTAINER: &[u8] = &[
        PIN_CHANGED_TAG_HIGH,
        PIN_CHANGED_TAG_LOW,
        PIN_CHANGED_LEN,
        PIN_CHANGED_FLAG_CHANGED,
    ];
    const UNCHANGED_PIN_CONTAINER: &[u8] = &[
        PIN_CHANGED_TAG_HIGH,
        PIN_CHANGED_TAG_LOW,
        PIN_CHANGED_LEN,
        PIN_CHANGED_FLAG_UNCHANGED,
    ];
    const SYNTHETIC_PIN: &[u8] = b"1357";
    const SYNTHETIC_MESSAGE: &[u8] = b"authentication request";
    const SYNTHETIC_DIGEST_FILL: u8 = 0x3C;
    const SYNTHETIC_SHA256_DIGEST: [u8; SHA256_LEN] = [SYNTHETIC_DIGEST_FILL; SHA256_LEN];
    const SINGLE_MISSING_BYTE_COUNT: usize = 1;
    const SIGNATURE_FILL: u8 = 0xA5;

    struct ScriptedTransport {
        public_responses: VecDeque<TransportOutcome>,
        public_commands: Vec<Vec<u8>>,
        credential_response: TransportOutcome,
        public_calls: usize,
        credential_calls: usize,
        expect_probe_first: bool,
    }

    impl ScriptedTransport {
        fn new(public_responses: Vec<TransportOutcome>, credential_status: StatusWord) -> Self {
            Self {
                public_responses: public_responses.into(),
                public_commands: Vec::new(),
                credential_response: response(credential_status, Vec::new()),
                public_calls: 0,
                credential_calls: 0,
                expect_probe_first: true,
            }
        }
    }

    impl CardTransport for ScriptedTransport {
        type Error = &'static str;

        fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
            self.public_calls += 1;
            self.public_commands.push(command.as_bytes().to_vec());
            if self.expect_probe_first && self.public_calls <= SINGLE_PROBE_CALLS {
                assert_eq!(
                    command.as_bytes().get(INSTRUCTION_OFFSET).copied(),
                    Some(VERIFY_INSTRUCTION)
                );
            }
            self.public_responses
                .pop_front()
                .ok_or("missing public response")
        }

        fn transmit_credential(
            &mut self,
            command: CredentialCommand,
        ) -> Result<TransportOutcome, Self::Error> {
            self.credential_calls += 1;
            command.expose_wire(|wire| {
                assert_eq!(
                    wire.get(INSTRUCTION_OFFSET).copied(),
                    Some(VERIFY_INSTRUCTION)
                );
            });
            Ok(self.credential_response.clone())
        }
    }

    fn retries(value: u8) -> PinRetries {
        PinRetries::from_nibble(value).expect("synthetic retry count fits")
    }

    fn status(retry_count: u8) -> StatusWord {
        StatusWord::PinIncorrect {
            retries: retries(retry_count),
        }
    }

    fn response(status: StatusWord, body: Vec<u8>) -> TransportOutcome {
        let [sw1, sw2] = status.as_u16().to_be_bytes();
        TransportOutcome::Response(ResponseApdu { body, sw1, sw2 })
    }

    fn changed_container() -> TransportOutcome {
        response(StatusWord::Success, CHANGED_PIN_CONTAINER.to_vec())
    }

    fn unchanged_container() -> TransportOutcome {
        response(StatusWord::Success, UNCHANGED_PIN_CONTAINER.to_vec())
    }

    fn rsa_success_script() -> ScriptedTransport {
        let safe = response(status(SAFE_RETRIES), Vec::new());
        ScriptedTransport::new(
            vec![
                safe.clone(),
                safe,
                changed_container(),
                changed_container(),
                response(StatusWord::Success, Vec::new()),
                response(StatusWord::Success, Vec::new()),
                response(
                    StatusWord::Success,
                    vec![SIGNATURE_FILL; RSA_3072_SIG_BYTES],
                ),
            ],
            StatusWord::Success,
        )
    }

    /// A status word the card gives for a blocked or exhausted PIN, with
    /// the same word for its counter probes and its answer to the VERIFY.
    const BLOCKED_ANSWERS: usize = 2;
    fn blocked_answers() -> [StatusWord; BLOCKED_ANSWERS] {
        [StatusWord::AuthenticationBlocked, status(NO_RETRIES)]
    }

    #[test]
    fn standalone_verification_issues_no_signing_commands() {
        let safe = response(status(SAFE_RETRIES), Vec::new());
        let mut transport = ScriptedTransport::new(
            vec![safe, changed_container(), changed_container()],
            StatusWord::Success,
        );
        assert_eq!(
            verify_authentication_pin(&mut transport, SYNTHETIC_PIN.to_vec()),
            Ok(())
        );
        assert_eq!(transport.credential_calls, 1);
        assert_eq!(transport.public_calls, STANDALONE_PROBES_BEFORE_PIN);
    }

    #[test]
    fn standalone_verification_proves_a_candidate_even_on_a_verified_session() {
        let verified = response(StatusWord::Success, Vec::new());
        let mut transport = ScriptedTransport::new(
            vec![verified, changed_container(), changed_container()],
            status(LOW_RETRIES),
        );
        assert_eq!(
            verify_authentication_pin(&mut transport, SYNTHETIC_PIN.to_vec()),
            Err(AuthenticationSignFailure::WrongPin {
                retries_left: LOW_RETRIES
            }),
        );
        assert_eq!(transport.credential_calls, 1);
    }

    #[test]
    fn standalone_verification_refuses_low_retry_state_without_presenting_digits() {
        let low = response(status(LOW_RETRIES), Vec::new());
        let mut transport = ScriptedTransport::new(vec![low], StatusWord::Success);
        assert_eq!(
            verify_authentication_pin(&mut transport, SYNTHETIC_PIN.to_vec()),
            Err(AuthenticationSignFailure::SafetyRefused),
        );
        assert_eq!(transport.credential_calls, 0);
    }

    #[test]
    fn standalone_verification_refuses_an_unreadable_counter_without_presenting_digits() {
        let unreadable = response(StatusWord::AuthenticationFailed, Vec::new());
        let mut transport = ScriptedTransport::new(vec![unreadable], StatusWord::Success);
        assert_eq!(
            verify_authentication_pin(&mut transport, SYNTHETIC_PIN.to_vec()),
            Err(AuthenticationSignFailure::SafetyRefused),
        );
        assert_eq!(transport.credential_calls, 0);
    }

    #[test]
    fn standalone_verification_of_a_blocked_pin_reaches_the_card_and_reports_blocked() {
        for blocked in blocked_answers() {
            let probe = response(blocked, Vec::new());
            let mut transport = ScriptedTransport::new(
                vec![probe, changed_container(), changed_container()],
                blocked,
            );
            assert_eq!(
                verify_authentication_pin(&mut transport, SYNTHETIC_PIN.to_vec()),
                Err(AuthenticationSignFailure::PinLocked),
            );
            assert_eq!(transport.credential_calls, 1);
        }
    }

    #[test]
    fn a_blocked_pin_reaches_the_card_and_its_answer_reports_blocked() {
        for blocked in blocked_answers() {
            let probe = response(blocked, Vec::new());
            let mut transport = ScriptedTransport::new(
                vec![
                    probe.clone(),
                    probe,
                    changed_container(),
                    changed_container(),
                ],
                blocked,
            );

            let result = authenticate_and_sign(
                &mut transport,
                AuthenticationSigningAlgorithm::RsaPkcs1Sha256,
                SYNTHETIC_PIN.to_vec(),
                AuthenticationSigningInput::Message(SYNTHETIC_MESSAGE),
            );

            assert!(matches!(result, Err(AuthenticationSignFailure::PinLocked)));
            assert_eq!(transport.credential_calls, 1);
            assert_eq!(transport.public_calls, PROBES_BEFORE_PIN);
        }
    }

    #[test]
    fn a_counter_that_falls_below_the_floor_after_the_preflight_is_refused_as_a_safety_refusal() {
        for second_probe in [status(LOW_RETRIES), StatusWord::AuthenticationFailed] {
            let safe = response(status(SAFE_RETRIES), Vec::new());
            let mut transport = ScriptedTransport::new(
                vec![safe, response(second_probe, Vec::new())],
                StatusWord::Success,
            );

            let result = authenticate_and_sign(
                &mut transport,
                AuthenticationSigningAlgorithm::RsaPkcs1Sha256,
                SYNTHETIC_PIN.to_vec(),
                AuthenticationSigningInput::Message(SYNTHETIC_MESSAGE),
            );

            assert!(matches!(
                result,
                Err(AuthenticationSignFailure::SafetyRefused)
            ));
            assert_eq!(transport.credential_calls, 0);
        }
    }

    #[test]
    fn one_submission_drives_one_verify_then_one_signature_chain() {
        let mut transport = rsa_success_script();

        let result = authenticate_and_sign(
            &mut transport,
            AuthenticationSigningAlgorithm::RsaPkcs1Sha256,
            SYNTHETIC_PIN.to_vec(),
            AuthenticationSigningInput::Message(SYNTHETIC_MESSAGE),
        )
        .expect("scripted authentication signature succeeds");

        assert_eq!(result.bytes.len(), RSA_3072_SIG_BYTES);
        assert_eq!(transport.credential_calls, 1);
        assert_eq!(transport.public_calls, FULL_RSA_PUBLIC_CALLS);
        assert!(transport.public_responses.is_empty());
    }

    #[test]
    fn an_invalid_submission_never_touches_the_card() {
        let mut transport = rsa_success_script();

        let result = authenticate_and_sign(
            &mut transport,
            AuthenticationSigningAlgorithm::RsaPkcs1Sha256,
            Vec::new(),
            AuthenticationSigningInput::Message(SYNTHETIC_MESSAGE),
        );

        assert!(matches!(result, Err(AuthenticationSignFailure::InvalidPin)));
        assert_eq!(transport.public_calls, 0);
        assert_eq!(transport.credential_calls, 0);
    }

    #[test]
    fn the_retry_floor_refuses_before_the_credential_path() {
        let low = response(status(LOW_RETRIES), Vec::new());
        let mut transport = ScriptedTransport::new(vec![low], StatusWord::Success);

        let result = authenticate_and_sign(
            &mut transport,
            AuthenticationSigningAlgorithm::RsaPkcs1Sha256,
            SYNTHETIC_PIN.to_vec(),
            AuthenticationSigningInput::Message(SYNTHETIC_MESSAGE),
        );

        assert!(matches!(
            result,
            Err(AuthenticationSignFailure::SafetyRefused)
        ));
        assert_eq!(transport.public_calls, SINGLE_PROBE_CALLS);
        assert_eq!(transport.credential_calls, 0);
    }

    #[test]
    fn a_wrong_pin_stops_before_mse_and_is_never_replayed() {
        let safe = response(status(SAFE_RETRIES), Vec::new());
        let mut transport = ScriptedTransport::new(
            vec![safe.clone(), safe, changed_container(), changed_container()],
            status(LOW_RETRIES),
        );

        let result = authenticate_and_sign(
            &mut transport,
            AuthenticationSigningAlgorithm::RsaPkcs1Sha256,
            SYNTHETIC_PIN.to_vec(),
            AuthenticationSigningInput::Message(SYNTHETIC_MESSAGE),
        );

        assert!(matches!(
            result,
            Err(AuthenticationSignFailure::WrongPin {
                retries_left: LOW_RETRIES
            })
        ));
        assert_eq!(transport.public_calls, PROBES_BEFORE_PIN);
        assert_eq!(transport.credential_calls, 1);
    }

    #[test]
    fn prehashed_input_reaches_the_card_without_being_hashed_again() {
        let mut transport = rsa_success_script();

        authenticate_and_sign(
            &mut transport,
            AuthenticationSigningAlgorithm::RsaPkcs1Sha256,
            SYNTHETIC_PIN.to_vec(),
            AuthenticationSigningInput::Prehashed(&SYNTHETIC_SHA256_DIGEST),
        )
        .expect("scripted prehashed authentication signature succeeds");

        assert!(
            transport.public_commands[PSO_HASH_PUBLIC_COMMAND_INDEX]
                .ends_with(&SYNTHETIC_SHA256_DIGEST)
        );
    }

    #[test]
    fn malformed_prehashed_input_never_touches_the_card() {
        let mut transport = rsa_success_script();
        let malformed_digest = [SYNTHETIC_DIGEST_FILL; SHA256_LEN - SINGLE_MISSING_BYTE_COUNT];

        let result = authenticate_and_sign(
            &mut transport,
            AuthenticationSigningAlgorithm::RsaPkcs1Sha256,
            SYNTHETIC_PIN.to_vec(),
            AuthenticationSigningInput::Prehashed(&malformed_digest),
        );

        assert!(matches!(result, Err(AuthenticationSignFailure::Bridge)));
        assert_eq!(transport.public_calls, 0);
        assert_eq!(transport.credential_calls, 0);
    }

    #[test]
    fn every_algorithm_has_a_fixed_signature_shape() {
        for (algorithm, signature_length) in [
            (
                AuthenticationSigningAlgorithm::RsaPkcs1Sha256,
                RSA_3072_SIG_BYTES,
            ),
            (
                AuthenticationSigningAlgorithm::RsaPssSha256,
                RSA_3072_SIG_BYTES,
            ),
            (
                AuthenticationSigningAlgorithm::EcdsaP384Sha256,
                ECDSA_P384_SIG_BYTES,
            ),
            (
                AuthenticationSigningAlgorithm::EcdsaP384Sha384,
                ECDSA_P384_SIG_BYTES,
            ),
            (
                AuthenticationSigningAlgorithm::RsaPkcs1Sha384,
                RSA_3072_SIG_BYTES,
            ),
            (
                AuthenticationSigningAlgorithm::RsaPssSha384,
                RSA_3072_SIG_BYTES,
            ),
            (
                AuthenticationSigningAlgorithm::RsaPkcs1Sha512,
                RSA_3072_SIG_BYTES,
            ),
            (
                AuthenticationSigningAlgorithm::RsaPssSha512,
                RSA_3072_SIG_BYTES,
            ),
        ] {
            let safe = response(status(SAFE_RETRIES), Vec::new());
            let mut transport = ScriptedTransport::new(
                vec![
                    safe.clone(),
                    safe,
                    changed_container(),
                    changed_container(),
                    response(StatusWord::Success, Vec::new()),
                    response(StatusWord::Success, Vec::new()),
                    response(StatusWord::Success, vec![SIGNATURE_FILL; signature_length]),
                ],
                StatusWord::Success,
            );

            let result = authenticate_and_sign(
                &mut transport,
                algorithm,
                SYNTHETIC_PIN.to_vec(),
                AuthenticationSigningInput::Message(SYNTHETIC_MESSAGE),
            )
            .expect("scripted algorithm succeeds");
            assert_eq!(result.algorithm, algorithm);
            assert_eq!(result.bytes.len(), signature_length);
            assert_eq!(transport.credential_calls, 1);
        }
    }

    /// Synthetic Estonian reference probes and an already verified card.
    fn web_script(state: StatusWord) -> (ScriptedTransport, Vec<u8>, usize) {
        use crate::card_certificate::{CardKeyProfile, test_certs::synthetic_certificate_der};
        const SERIAL: u8 = 1;
        const READ_CHUNK: usize = 0xDF;
        let der = synthetic_certificate_der(CardKeyProfile::Rsa3072, SERIAL);
        let mut bound = refineid_digest::Sha256::of(&der).as_bytes().to_vec();
        bound.extend_from_slice(&SYNTHETIC_SHA256_DIGEST);
        let ok = response(StatusWord::Success, Vec::new());
        let absent = response(StatusWord::ReferenceDataNotFound, Vec::new());
        let mut steps = vec![ok.clone(), ok.clone()];
        steps.extend(
            der.chunks(READ_CHUNK)
                .map(|part| response(StatusWord::Success, part.to_vec())),
        );
        steps.extend([
            absent.clone(),
            absent,
            response(state, Vec::new()),
            ok.clone(),
        ]);
        let before_verify = steps.len();
        steps.extend([
            ok.clone(),
            ok,
            response(
                StatusWord::Success,
                vec![SIGNATURE_FILL; RSA_3072_SIG_BYTES],
            ),
        ]);
        let mut transport = ScriptedTransport::new(steps, StatusWord::Success);
        transport.expect_probe_first = false;
        (transport, bound, before_verify)
    }

    fn web_request(
        transport: &mut ScriptedTransport,
        bound: &[u8],
        live: &dyn Fn() -> bool,
    ) -> bool {
        authenticate_and_sign(
            transport,
            AuthenticationSigningAlgorithm::RsaPkcs1Sha256,
            SYNTHETIC_PIN.to_vec(),
            AuthenticationSigningInput::Guarded(bound, live, GuardedLogin::EnteredWebEid),
        )
        .is_ok()
    }

    #[test]
    fn held_web_eid_checks_the_profile_counter_on_both_probes() {
        const REDUCED: u8 = 2;
        let full = status(SAFE_RETRIES);
        let reduced = status(REDUCED);
        let verified = StatusWord::Success;
        for (initial, last, allowed, presented) in [
            (verified, verified, true, false),
            (full, full, true, true),
            (reduced, full, false, false),
            (full, reduced, false, false),
            (verified, reduced, false, false),
        ] {
            let (mut transport, bound, before_verify) = web_script(initial);
            transport.public_responses[before_verify - 1] = response(last, Vec::new());
            let answer = authenticate_and_sign(
                &mut transport,
                AuthenticationSigningAlgorithm::RsaPkcs1Sha256,
                SYNTHETIC_PIN.to_vec(),
                AuthenticationSigningInput::Guarded(&bound, &|| true, GuardedLogin::HeldWebEid),
            );
            assert_eq!(answer.is_ok(), allowed);
            assert_eq!(transport.credential_calls, usize::from(presented));
        }
    }

    #[test]
    fn held_web_eid_never_uses_another_leaf_or_a_late_checkout() {
        use std::cell::Cell;
        for swap in [false, true] {
            let (mut transport, mut bound, before_verify) = web_script(status(SAFE_RETRIES));
            if swap {
                bound[0] ^= 1;
            }
            let budget = Cell::new(before_verify);
            let live = || {
                let left = budget.get();
                budget.set(left.saturating_sub(1));
                swap || left > 0
            };
            let answer = authenticate_and_sign(
                &mut transport,
                AuthenticationSigningAlgorithm::RsaPkcs1Sha256,
                SYNTHETIC_PIN.to_vec(),
                AuthenticationSigningInput::Guarded(&bound, &live, GuardedLogin::HeldWebEid),
            );
            assert!(answer.is_err());
            assert_eq!(transport.credential_calls, 0);
        }
    }

    #[test]
    fn web_eid_explicitly_verifies_even_an_already_verified_card() {
        let (mut transport, bound, _) = web_script(StatusWord::Success);
        assert!(web_request(&mut transport, &bound, &|| true));
        assert_eq!(transport.credential_calls, 1);
        assert!(transport.public_responses.is_empty());
    }

    #[test]
    fn web_eid_refuses_a_card_swap_or_low_counter_before_verify() {
        let (mut transport, mut bound, _) = web_script(StatusWord::Success);
        bound[0] ^= 1;
        assert!(!web_request(&mut transport, &bound, &|| true));
        assert_eq!(transport.credential_calls, 0);
        let (mut transport, bound, _) = web_script(status(LOW_RETRIES));
        assert!(!web_request(&mut transport, &bound, &|| true));
        assert_eq!(transport.credential_calls, 0);
    }

    #[test]
    fn web_eid_permits_two_but_refuses_the_last_try_even_on_the_final_probe() {
        const TWO_ATTEMPTS: u8 = 2;
        for attempts in [TWO_ATTEMPTS, LOW_RETRIES] {
            let (mut transport, bound, before_verify) = web_script(status(TWO_ATTEMPTS));
            transport.public_responses[before_verify - 1] = response(status(attempts), Vec::new());
            let allowed = attempts == TWO_ATTEMPTS;
            assert_eq!(web_request(&mut transport, &bound, &|| true), allowed);
            assert_eq!(transport.credential_calls, usize::from(allowed));
        }
    }

    #[test]
    fn web_eid_stops_before_verify_or_sign_when_cancelled() {
        use std::cell::Cell;
        for allowed in [0, 1] {
            let (mut transport, bound, before_verify) = web_script(StatusWord::Success);
            let budget = Cell::new(before_verify + allowed);
            assert!(!web_request(&mut transport, &bound, &|| {
                let left = budget.get();
                budget.set(left.saturating_sub(1));
                left > 0
            }));
            assert_eq!(transport.credential_calls, allowed);
            assert_eq!(transport.public_calls, before_verify);
        }
    }

    #[test]
    fn verified_session_skips_credential_verification_and_signs_directly() {
        let mut transport = ScriptedTransport::new(
            vec![
                response(StatusWord::Success, Vec::new()),
                response(StatusWord::Success, Vec::new()),
                response(StatusWord::Success, Vec::new()),
                response(
                    StatusWord::Success,
                    vec![SIGNATURE_FILL; RSA_3072_SIG_BYTES],
                ),
            ],
            StatusWord::Success,
        );

        let result = authenticate_and_sign(
            &mut transport,
            AuthenticationSigningAlgorithm::RsaPkcs1Sha256,
            SYNTHETIC_PIN.to_vec(),
            AuthenticationSigningInput::Message(SYNTHETIC_MESSAGE),
        )
        .expect("scripted authentication signature succeeds");

        assert_eq!(result.bytes.len(), RSA_3072_SIG_BYTES);
        assert_eq!(transport.credential_calls, 0);
        assert_eq!(transport.public_calls, VERIFIED_RSA_PUBLIC_CALLS);
        assert!(transport.public_responses.is_empty());
    }

    #[test]
    fn verified_session_falls_back_to_credential_verification_on_security_status_not_satisfied() {
        let mut transport = ScriptedTransport::new(
            vec![
                response(StatusWord::Success, Vec::new()),
                response(StatusWord::SecurityNotSatisfied, Vec::new()),
                response(StatusWord::Success, Vec::new()),
                changed_container(),
                changed_container(),
                response(StatusWord::Success, Vec::new()),
                response(StatusWord::Success, Vec::new()),
                response(
                    StatusWord::Success,
                    vec![SIGNATURE_FILL; RSA_3072_SIG_BYTES],
                ),
            ],
            StatusWord::Success,
        );

        let result = authenticate_and_sign(
            &mut transport,
            AuthenticationSigningAlgorithm::RsaPkcs1Sha256,
            SYNTHETIC_PIN.to_vec(),
            AuthenticationSigningInput::Message(SYNTHETIC_MESSAGE),
        )
        .expect("scripted authentication signature succeeds after fall-through");

        assert_eq!(result.bytes.len(), RSA_3072_SIG_BYTES);
        assert_eq!(transport.credential_calls, 1);
        assert_eq!(transport.public_calls, FULL_RSA_PUBLIC_CALLS + 1);
        assert!(transport.public_responses.is_empty());
    }

    #[test]
    fn degenerate_prehashed_input_never_touches_the_card() {
        let mut transport = ScriptedTransport::new(Vec::new(), StatusWord::Success);
        let degenerate = [0_u8; SHA256_LEN];

        let result = authenticate_and_sign(
            &mut transport,
            AuthenticationSigningAlgorithm::EcdsaP384Sha256,
            SYNTHETIC_PIN.to_vec(),
            AuthenticationSigningInput::Prehashed(&degenerate),
        );

        assert!(matches!(
            result,
            Err(AuthenticationSignFailure::SigningRejected)
        ));
        assert_eq!(transport.public_calls, 0);
        assert_eq!(transport.credential_calls, 0);
    }

    #[test]
    fn unsupported_key_and_degenerate_digest_map_to_signing_rejected() {
        assert_eq!(
            super::map_sign_error::<&str>(refineid_sign::SignError::UnsupportedKey {
                scheme: refineid_sign::SignScheme::Estonian,
                key: refineid_sign::KeyRef::Sign,
            }),
            AuthenticationSignFailure::SigningRejected
        );
        assert_eq!(
            super::map_sign_error::<&str>(refineid_sign::SignError::DegenerateDigest),
            AuthenticationSignFailure::SigningRejected
        );
    }

    #[test]
    fn activation_gate_refusals_stop_before_sending_pin1() {
        let safe = response(status(SAFE_RETRIES), Vec::new());

        let mut unactivated = ScriptedTransport::new(
            vec![safe.clone(), safe.clone(), unchanged_container()],
            StatusWord::Success,
        );
        assert!(matches!(
            authenticate_and_sign(
                &mut unactivated,
                AuthenticationSigningAlgorithm::RsaPkcs1Sha256,
                SYNTHETIC_PIN.to_vec(),
                AuthenticationSigningInput::Message(SYNTHETIC_MESSAGE),
            ),
            Err(AuthenticationSignFailure::Bridge)
        ));
        assert_eq!(unactivated.credential_calls, 0);

        let mut refused_channel = ScriptedTransport::new(
            vec![
                safe.clone(),
                safe,
                response(StatusWord::SecurityNotSatisfied, Vec::new()),
            ],
            StatusWord::Success,
        );
        assert!(matches!(
            authenticate_and_sign(
                &mut refused_channel,
                AuthenticationSigningAlgorithm::RsaPkcs1Sha256,
                SYNTHETIC_PIN.to_vec(),
                AuthenticationSigningInput::Message(SYNTHETIC_MESSAGE),
            ),
            Err(AuthenticationSignFailure::Transport)
        ));
        assert_eq!(refused_channel.credential_calls, 0);

        assert_eq!(
            super::map_verify_error::<&str>(refineid_auth::AuthError::ActivationChannelRefused),
            AuthenticationSignFailure::Transport
        );
        assert_eq!(
            super::map_verify_error::<&str>(refineid_auth::AuthError::ActivationRequired(
                refineid_auth::PinSlot::Pin1
            )),
            AuthenticationSignFailure::Bridge
        );
        assert_eq!(
            super::map_verify_error::<&str>(refineid_auth::AuthError::ActivationUnconfirmed),
            AuthenticationSignFailure::Bridge
        );
    }
}
