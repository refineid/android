// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The organization card on the contactless interface.
//!
//! The card has no Card Access Number: PACE takes PIN 1, PIN 2 or the PUK
//! as its password (FINEID S1 v4.0, organizational cards, section 2.1;
//! FINEID S4-2 v4.0 section 6), and before PACE the card answers nothing
//! but EF.CardAccess. Every operation here reads EF.CardAccess, refuses a
//! card that does not list the organization card's suites, and runs its
//! own PACE with the credential it spends; no channel outlives the call.
//!
//! The retry floor is `MSE:Set AT`'s answer, read before the first `GENERAL
//! AUTHENTICATE`: `run_pace` applies core's rule to it, and a channel keeps
//! that answer as its record. Nothing here sends the header-only VERIFY,
//! which this card does not answer with a counter over secure messaging.

use refineid_apdu::{CardTransport, PinRetries, StatusWord, TransportOutcome};
use refineid_auth::activation::{PinChangeRecord, pin_awaits_activation};
use refineid_auth::{
    ActivationReport, ActivationScheme, AuthError, CardActivationNeeds, CardPinLengths,
    ChannelProof, CredentialHealthReport, ManageOutcome, Pin1, Pin1PaceChannel as _,
    Pin1PaceChannelOps as _, Pin2, Pin2ChangeError, Pin2PaceChannelOps as _, PinManageOps as _,
    PinReferenceScheme, PinSlot, PinStatus, Puk, PukPaceChannelOps as _, UnvalidatedSecret,
};
use refineid_cms::x509::OwnedCert;
use refineid_pace::{
    CanCardType, CardAccess, OrganizationalPasswordSlot, PaceError, PacePassword, PaceSession,
    SmTransport, classify_contactless_card as core_classify_contactless_card,
    probe_organizational_password_status, run_pace,
};
use refineid_pkcs15::{Pkcs15Error, Pkcs15Ops as _};
use refineid_sign::{Pin2ChannelError, Pin2ChannelSignOps, SignScheme};

use crate::authentication_signer::{
    AuthenticationSignFailure, AuthenticationSignature, AuthenticationSigningAlgorithm,
    AuthenticationSigningInput, prepare_signing_input, sign_prepared_or_failure,
};
use crate::card_access::read_card_access_in_plain;
use crate::card_certificate::{
    CardCertificate, CertificateReadFailure, read_authentication_certificate,
    read_organization_qualified_certificate,
};
use crate::card_management::{CardManagementFailure, CredentialHealthAnswer};
use crate::contactless::{
    ManagedPin, clear_last_read_ca_certificates, read_on_card_ca_certificates,
    refresh_on_card_ca_certificates,
};
use crate::pin_status::{PinPreflight, pin_preflight_of};
use crate::qualified_signer::{
    QualifiedSignFailure, QualifiedSignature, QualifiedSigningAlgorithm, QualifiedSigningInput,
    map_certificate_failure, map_directory_error, prepared_qualified_digest,
    sign_with_qualified_key,
};

/// What opens a card on the contactless interface, as its EF.CardAccess and
/// counter-safe `MSE:Set AT` answers tell before any password is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ContactlessCardKind {
    /// Opens with the Card Access Number printed on the card.
    Personal,
    /// Opens with PIN 1, PIN 2 or the PUK.
    Organization,
}

/// Transport or local-encoding failure while classifying a contactless card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CardClassificationFailure {
    /// Card left the field or was never present.
    CardUnavailable,
    /// The exchange failed or left the card state uncertain.
    Transport,
    /// Local command-encoding failure that never touched the card.
    Bridge,
}

impl CardClassificationFailure {
    const fn into_channel_refusal(self) -> ChannelRefusal {
        match self {
            Self::CardUnavailable => ChannelRefusal::CardUnavailable,
            Self::Transport => ChannelRefusal::Transport,
            Self::Bridge => ChannelRefusal::Bridge,
        }
    }
}

fn pace_probe_failure<E>(error: PaceError<E>) -> CardClassificationFailure {
    match error {
        PaceError::Outcome(TransportOutcome::NoCard | TransportOutcome::ReaderRemoved) => {
            CardClassificationFailure::CardUnavailable
        }
        PaceError::Encoding | PaceError::Random(_) => CardClassificationFailure::Bridge,
        PaceError::Transport(_)
        | PaceError::Outcome(_)
        | PaceError::UnexpectedResponse(_)
        | PaceError::Status(_, _)
        | PaceError::Ber(_)
        | PaceError::CardAccess(_)
        | PaceError::CardAccessRead(_)
        | PaceError::NoSupportedSuite
        | PaceError::InvalidPoint
        | PaceError::ReflectedKey
        | PaceError::AuthMismatch
        | PaceError::RetryFloor(_)
        | PaceError::PasswordDeactivated
        | PaceError::WrongPin { .. }
        | PaceError::WrongPuk { .. } => CardClassificationFailure::Transport,
    }
}

/// Classify whether the card on `transport` opens with a Card Access Number
/// (`Personal`) or with an organizational PIN (`Organization`), delegating
/// directly to `refineid-pace::classify_contactless_card`.
pub(crate) fn classify_contactless_card<T: CardTransport>(
    transport: &mut T,
    card_access: &CardAccess,
) -> Result<Option<ContactlessCardKind>, CardClassificationFailure> {
    core_classify_contactless_card(transport, card_access)
        .map(|kind| {
            kind.map(|card_type| match card_type {
                CanCardType::Personal => ContactlessCardKind::Personal,
                CanCardType::Organisation => ContactlessCardKind::Organization,
            })
        })
        .map_err(pace_probe_failure)
}

/// Why an operation's channel did not open. No variant carries a value
/// entered by the holder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChannelRefusal {
    /// The entry is not a shape the credential's type accepts; nothing went
    /// to the card.
    InvalidEntry,
    /// The retry floor refused: one try left, an unreadable counter
    /// or a deactivated credential. Nothing followed `MSE:Set AT`.
    BelowFloor,
    /// The card answered that the credential is blocked.
    Blocked,
    /// The card refused the credential and reports these tries left.
    Wrong { retries_left: PinRetries },
    /// The card refused the handshake and no count could be read after it.
    Rejected,
    /// The card in the field does not list the organization card's suites;
    /// no password was named to it.
    NotOrganizationCard,
    /// The card left the field.
    CardUnavailable,
    /// The exchange failed or left the card's state unknown.
    Transport,
    /// A local fault that never reached the card.
    Bridge,
}

impl ChannelRefusal {
    const fn into_authentication(self) -> AuthenticationSignFailure {
        match self {
            Self::InvalidEntry => AuthenticationSignFailure::InvalidPin,
            Self::BelowFloor => AuthenticationSignFailure::SafetyRefused,
            Self::Blocked => AuthenticationSignFailure::PinLocked,
            Self::Wrong { retries_left } => AuthenticationSignFailure::WrongPin { retries_left },
            Self::Rejected => AuthenticationSignFailure::VerificationRejected,
            Self::NotOrganizationCard => AuthenticationSignFailure::PaceRejected,
            Self::CardUnavailable => AuthenticationSignFailure::CardUnavailable,
            Self::Transport => AuthenticationSignFailure::Transport,
            Self::Bridge => AuthenticationSignFailure::Bridge,
        }
    }

    const fn into_qualified(self) -> QualifiedSignFailure {
        match self {
            Self::InvalidEntry => QualifiedSignFailure::InvalidPin,
            Self::BelowFloor => QualifiedSignFailure::SafetyRefused,
            Self::Blocked => QualifiedSignFailure::PinLocked,
            Self::Wrong { retries_left } => QualifiedSignFailure::WrongPin { retries_left },
            Self::Rejected => QualifiedSignFailure::VerificationRejected,
            Self::NotOrganizationCard | Self::Transport => QualifiedSignFailure::Transport,
            Self::CardUnavailable => QualifiedSignFailure::CardUnavailable,
            Self::Bridge => QualifiedSignFailure::Bridge,
        }
    }

    /// The answer to a management operation: a refused credential is the
    /// card's own outcome, every other refusal a failure.
    fn into_management(self) -> Result<ManageOutcome, CardManagementFailure> {
        match self {
            Self::InvalidEntry => Err(CardManagementFailure::InvalidCredential),
            Self::BelowFloor => Err(CardManagementFailure::SafetyRefused),
            Self::Blocked => Ok(ManageOutcome::Locked),
            Self::Wrong { retries_left } => Ok(ManageOutcome::WrongCredential { retries_left }),
            Self::Rejected | Self::Transport => Err(CardManagementFailure::TransportError),
            Self::NotOrganizationCard => Err(CardManagementFailure::PaceRejected),
            Self::CardUnavailable => Err(CardManagementFailure::CardUnavailable),
            Self::Bridge => Err(CardManagementFailure::BridgeError),
        }
    }
}

/// The counter read after a refusal belongs to the password used in the handshake.
trait OrganizationPassword: PacePassword {
    const SLOT: OrganizationalPasswordSlot;
}

impl OrganizationPassword for Pin1 {
    const SLOT: OrganizationalPasswordSlot = OrganizationalPasswordSlot::Pin1;
}

impl OrganizationPassword for Pin2 {
    const SLOT: OrganizationalPasswordSlot = OrganizationalPasswordSlot::Pin2;
}

impl OrganizationPassword for Puk {
    const SLOT: OrganizationalPasswordSlot = OrganizationalPasswordSlot::Puk;
}

fn outcome_refusal(outcome: &TransportOutcome) -> ChannelRefusal {
    match outcome {
        TransportOutcome::NoCard | TransportOutcome::ReaderRemoved => {
            ChannelRefusal::CardUnavailable
        }
        TransportOutcome::TimeoutUnknownState
        | TransportOutcome::CardReset
        | TransportOutcome::ProtocolDesync
        | TransportOutcome::Response(_) => ChannelRefusal::Transport,
    }
}

fn pkcs15_refusal<E>(error: &Pkcs15Error<E>) -> ChannelRefusal {
    match error {
        Pkcs15Error::Outcome(outcome) => outcome_refusal(outcome),
        Pkcs15Error::Status(_)
        | Pkcs15Error::Transport(_)
        | Pkcs15Error::Empty
        | Pkcs15Error::TooLarge
        | Pkcs15Error::InvalidData(_) => ChannelRefusal::Transport,
        Pkcs15Error::Aid(_) | Pkcs15Error::Command(_) => ChannelRefusal::Bridge,
    }
}

/// EF.CardAccess read in plain, as core's `read_card_access` reads it; the
/// organization card refuses a SELECT of the MF before PACE, so none is sent.
/// A card that is not an organization card stops here, with nothing but these
/// reads sent to it.
fn organization_card_access<T: CardTransport>(
    transport: &mut T,
) -> Result<CardAccess, ChannelRefusal> {
    let card_access = read_card_access_in_plain(transport).map_err(|error| match error {
        PaceError::CardAccessRead(read) => pkcs15_refusal(&read),
        PaceError::Outcome(outcome) => outcome_refusal(&outcome),
        _ => ChannelRefusal::NotOrganizationCard,
    })?;
    match classify_contactless_card(transport, &card_access) {
        Ok(Some(ContactlessCardKind::Organization)) => Ok(card_access),
        Ok(Some(ContactlessCardKind::Personal) | None) => Err(ChannelRefusal::NotOrganizationCard),
        Err(failure) => Err(failure.into_channel_refusal()),
    }
}

/// `credential`'s state as `MSE:Set AT` reports it via `refineid-pace`, which
/// spends no try (BSI TR-03110-3 section B.14.1).
fn counter_from_mse<T: CardTransport>(
    transport: &mut T,
    card_access: &CardAccess,
    credential: OrganizationalPasswordSlot,
) -> Result<PinStatus, ChannelRefusal> {
    probe_organizational_password_status(transport, card_access, credential).map_err(|error| {
        match error {
            PaceError::NoSupportedSuite => ChannelRefusal::NotOrganizationCard,
            other => pace_probe_failure(other).into_channel_refusal(),
        }
    })
}

/// `credential`'s counter read in plain, with no secret and no try spent. A
/// card that is not an organization card is refused after its EF.CardAccess.
fn read_organization_counter<T: CardTransport>(
    transport: &mut T,
    credential: OrganizationalPasswordSlot,
) -> Result<PinStatus, ChannelRefusal> {
    let card_access = organization_card_access(transport)?;
    counter_from_mse(transport, &card_access, credential)
}

/// What a failed handshake comes to. A refusal that carries no count has the
/// counter read back, so a try the card took is never spent silently.
fn handshake_refusal<T: CardTransport>(
    transport: &mut T,
    card_access: &CardAccess,
    credential: OrganizationalPasswordSlot,
    error: PaceError<T::Error>,
) -> ChannelRefusal {
    match error {
        PaceError::RetryFloor(_) | PaceError::PasswordDeactivated => ChannelRefusal::BelowFloor,
        PaceError::WrongPin { retries_left } | PaceError::WrongPuk { retries_left } => {
            if retries_left.is_exhausted() {
                ChannelRefusal::Blocked
            } else {
                ChannelRefusal::Wrong { retries_left }
            }
        }
        PaceError::Status(
            "other PIN activation" | "MSE:Set AT",
            StatusWord::SecurityNotSatisfied | StatusWord::SmDataObjectsIncorrect,
        ) => ChannelRefusal::Transport,
        PaceError::Status("other PIN activation", _) => ChannelRefusal::Bridge,
        PaceError::Status(
            "MSE:Set AT",
            StatusWord::AuthenticationBlocked | StatusWord::ReferenceDataInvalidated,
        ) => ChannelRefusal::Blocked,
        PaceError::Status("MSE:Set AT", StatusWord::PinIncorrect { retries })
            if retries.is_exhausted() =>
        {
            ChannelRefusal::Blocked
        }
        PaceError::Status(_, StatusWord::AuthenticationBlocked) => ChannelRefusal::Blocked,
        PaceError::Status(_, _) | PaceError::AuthMismatch => {
            // `MSE:Set AT` starts the card's PACE afresh; the handshake that
            // failed left no channel to end first.
            match counter_from_mse(transport, card_access, credential) {
                Ok(PinStatus::Remaining(retries)) => ChannelRefusal::Wrong {
                    retries_left: retries,
                },
                Ok(PinStatus::Locked) => ChannelRefusal::Blocked,
                Ok(PinStatus::Verified | PinStatus::NoInfo | PinStatus::Other(_)) | Err(_) => {
                    ChannelRefusal::Rejected
                }
            }
        }
        PaceError::Outcome(outcome) => outcome_refusal(&outcome),
        PaceError::CardAccessRead(read) => pkcs15_refusal(&read),
        PaceError::Transport(_)
        | PaceError::Ber(_)
        | PaceError::UnexpectedResponse(_)
        | PaceError::InvalidPoint
        | PaceError::ReflectedKey
        | PaceError::CardAccess(_)
        | PaceError::NoSupportedSuite => ChannelRefusal::Transport,
        PaceError::Encoding | PaceError::Random(_) => ChannelRefusal::Bridge,
    }
}

/// One PACE with `password` on an organization card. The password goes
/// nowhere else: a card whose EF.CardAccess does not name it an organization
/// card gets no `MSE:Set AT`.
fn open_channel<T: CardTransport, P: OrganizationPassword>(
    mut transport: T,
    password: &P,
) -> Result<SmTransport<T, P::OpenedBy>, (ChannelRefusal, T)> {
    let card_access = match organization_card_access(&mut transport) {
        Ok(card_access) => card_access,
        Err(refusal) => return Err((refusal, transport)),
    };
    let handshake: Result<PaceSession<P::OpenedBy>, _> =
        run_pace(&mut transport, &card_access, password);
    match handshake {
        Ok(session) => Ok(SmTransport::new(transport, session)),
        Err(error) => {
            let refusal = handshake_refusal(&mut transport, &card_access, P::SLOT, error);
            Err((refusal, transport))
        }
    }
}

fn pin1_entry(bytes: Vec<u8>) -> Result<Pin1, ChannelRefusal> {
    Pin1::reconstruct(UnvalidatedSecret::from_owned_bytes(bytes))
        .map_err(|_shape| ChannelRefusal::InvalidEntry)
}

fn pin2_entry(bytes: Vec<u8>) -> Result<Pin2, ChannelRefusal> {
    Pin2::reconstruct(UnvalidatedSecret::from_owned_bytes(bytes))
        .map_err(|_shape| ChannelRefusal::InvalidEntry)
}

fn puk_entry(bytes: Vec<u8>) -> Result<Puk, ChannelRefusal> {
    Puk::reconstruct(UnvalidatedSecret::from_owned_bytes(bytes))
        .map_err(|_shape| ChannelRefusal::InvalidEntry)
}

/// Probe and interpret the same PIN slot. A PUK has no PIN preflight reply.
pub(crate) fn probe_organization_pin<T: CardTransport>(
    transport: &mut T,
    slot: PinSlot,
) -> Result<PinPreflight, ChannelRefusal> {
    let password = match slot {
        PinSlot::Pin1 => Pin1::SLOT,
        PinSlot::Pin2 => Pin2::SLOT,
    };
    read_organization_counter(transport, password)
        .map(|status| organization_pin_preflight(slot, status))
}

/// The counter-safe PIN reading the session keeps, from `MSE:Set AT`'s
/// answer or the channel's record of it.
fn organization_pin_preflight(slot: PinSlot, status: PinStatus) -> PinPreflight {
    pin_preflight_of(PinReferenceScheme::Organizational, slot, status)
}

/// What opening an organization card with PIN 1 came to.
pub(crate) enum OrganizationOpenOutcome {
    /// PIN 1 opened the channel: the certificates read through it, and the
    /// PIN 1 reading the floor served.
    Ready {
        certificate: CardCertificate,
        preflight: PinPreflight,
        qualified: Result<CardCertificate, CertificateReadFailure>,
    },
    /// The channel did not open, or the card did not answer through it.
    Refused(AuthenticationSignFailure),
    /// The channel opened and the authentication certificate did not read.
    Unreadable(CertificateReadFailure),
}

/// PACE with PIN 1, then the certificates through the channel. PIN 1 is spent
/// on this one handshake.
pub(crate) fn organization_open<T: CardTransport>(
    transport: T,
    pin_bytes: Vec<u8>,
) -> (OrganizationOpenOutcome, T) {
    let pin = match pin1_entry(pin_bytes) {
        Ok(pin) => pin,
        Err(refusal) => {
            return (
                OrganizationOpenOutcome::Refused(refusal.into_authentication()),
                transport,
            );
        }
    };
    let mut secure = match open_channel(transport, &pin) {
        Ok(secure) => secure,
        Err((refusal, transport)) => {
            return (
                OrganizationOpenOutcome::Refused(refusal.into_authentication()),
                transport,
            );
        }
    };
    let preflight = organization_pin_preflight(PinSlot::Pin1, secure.pin1_counter());
    clear_last_read_ca_certificates();
    if let Err(error) = secure.select_pkcs15_application() {
        return (
            OrganizationOpenOutcome::Refused(pkcs15_refusal(&error).into_authentication()),
            secure
                .into_inner()
                .unwrap_or_else(refineid_pace::PoisonedTransport::into_transport_for_reset),
        );
    }
    let outcome = match read_authentication_certificate(&mut secure) {
        Ok(certificate) => {
            match read_on_card_ca_certificates(&mut secure, certificate.certificate()) {
                Ok(()) => {
                    // Optional, so read last: a refused select of an absent file can
                    // leave another file current.
                    let qualified = read_organization_qualified_certificate(&mut secure);
                    OrganizationOpenOutcome::Ready {
                        certificate,
                        preflight,
                        qualified,
                    }
                }
                Err(failure) => OrganizationOpenOutcome::Unreadable(failure),
            }
        }
        Err(failure) => OrganizationOpenOutcome::Unreadable(failure),
    };
    (
        outcome,
        secure
            .into_inner()
            .unwrap_or_else(refineid_pace::PoisonedTransport::into_transport_for_reset),
    )
}

/// PACE with PIN 1 and nothing after it: a completed handshake is the card's
/// proof of the digits (FINEID S4-2 v4.0 section 6).
pub(crate) fn organization_verify_pin1<T: CardTransport>(
    transport: T,
    pin_bytes: Vec<u8>,
) -> (Result<(), AuthenticationSignFailure>, T) {
    let pin = match pin1_entry(pin_bytes) {
        Ok(pin) => pin,
        Err(refusal) => return (Err(refusal.into_authentication()), transport),
    };
    match open_channel(transport, &pin) {
        Ok(secure) => (
            Ok(()),
            secure
                .into_inner()
                .unwrap_or_else(refineid_pace::PoisonedTransport::into_transport_for_reset),
        ),
        Err((refusal, transport)) => (Err(refusal.into_authentication()), transport),
    }
}

/// One authentication signature: PACE with PIN 1 is the presentation, so the
/// application is selected and the key signs with no VERIFY.
pub(crate) fn organization_authenticate_and_sign<T: CardTransport>(
    transport: T,
    algorithm: AuthenticationSigningAlgorithm,
    pin_bytes: Vec<u8>,
    input: AuthenticationSigningInput<'_>,
) -> (
    Result<AuthenticationSignature, AuthenticationSignFailure>,
    T,
) {
    let pin_input = UnvalidatedSecret::from_owned_bytes(pin_bytes);
    let prepared = match prepare_signing_input(algorithm, input) {
        Ok(prepared) => prepared,
        Err(failure) => return (Err(failure), transport),
    };
    let pin = match Pin1::reconstruct(pin_input) {
        Ok(pin) => pin,
        Err(_shape) => return (Err(AuthenticationSignFailure::InvalidPin), transport),
    };
    let mut secure = match open_channel(transport, &pin) {
        Ok(secure) => secure,
        Err((refusal, transport)) => return (Err(refusal.into_authentication()), transport),
    };
    let result = match secure.select_pkcs15_application() {
        Ok(()) => sign_prepared_or_failure(&mut secure, SignScheme::Organizational, prepared)
            .map(|bytes| AuthenticationSignature { algorithm, bytes }),
        Err(error) => Err(pkcs15_refusal(&error).into_authentication()),
    };
    (
        result,
        secure
            .into_inner()
            .unwrap_or_else(refineid_pace::PoisonedTransport::into_transport_for_reset),
    )
}

/// One qualified signature: PACE with PIN 2 is the one presentation of that
/// signature (FINEID S4-1 v4.2 sections 4.1 and 8.1.7), which core's
/// `qualified_key_after_pin2_pace` spends, so no VERIFY goes out. The card's
/// certificate is compared with the one the signed content names first.
///
/// With `read_ca_certificates`, a made signature is followed on the same
/// channel by reads of the on-card root (EF.4334) and issuing CA (EF.4336),
/// which anchor the collection of the signature's long-term validation
/// material. They come after the signature, so no answer to them can touch it.
pub(crate) fn organization_qualified_sign<T: CardTransport>(
    transport: T,
    algorithm: QualifiedSigningAlgorithm,
    pin_input: UnvalidatedSecret,
    input: QualifiedSigningInput<'_>,
    expected_certificate: &OwnedCert,
    read_ca_certificates: bool,
) -> (Result<QualifiedSignature, QualifiedSignFailure>, T) {
    let digest = match prepared_qualified_digest(input) {
        Ok(digest) => digest,
        Err(failure) => return (Err(failure), transport),
    };
    let pin = match Pin2::reconstruct(pin_input) {
        Ok(pin) => pin,
        Err(_shape) => return (Err(QualifiedSignFailure::InvalidPin), transport),
    };
    let mut secure = match open_channel(transport, &pin) {
        Ok(secure) => secure,
        Err((refusal, transport)) => return (Err(refusal.into_qualified()), transport),
    };
    let result = sign_on_pin2_channel(&mut secure, algorithm, digest, expected_certificate);
    if read_ca_certificates && result.is_ok() {
        let _answers = refresh_on_card_ca_certificates(&mut secure);
    }
    (
        result,
        secure
            .into_inner()
            .unwrap_or_else(refineid_pace::PoisonedTransport::into_transport_for_reset),
    )
}

fn sign_on_pin2_channel<S: Pin2ChannelSignOps>(
    secure: &mut S,
    algorithm: QualifiedSigningAlgorithm,
    digest: refineid_digest::Sha384,
    expected_certificate: &OwnedCert,
) -> Result<QualifiedSignature, QualifiedSignFailure> {
    let certificate =
        read_organization_qualified_certificate(secure).map_err(map_certificate_failure)?;
    if certificate.certificate() != expected_certificate {
        return Err(QualifiedSignFailure::CertificateMismatch);
    }
    if !algorithm.accepts_profile(certificate.profile()) {
        return Err(QualifiedSignFailure::KeyProfileMismatch);
    }
    sign_on_handshake_presentation(secure, algorithm, digest)
}

/// The qualified key on the handshake's presentation of PIN 2: DF.ESIGN made
/// current, one signature, no VERIFY.
fn sign_on_handshake_presentation<S: Pin2ChannelSignOps>(
    secure: &mut S,
    algorithm: QualifiedSigningAlgorithm,
    digest: refineid_digest::Sha384,
) -> Result<QualifiedSignature, QualifiedSignFailure> {
    let key = secure
        .qualified_key_after_pin2_pace()
        .map_err(|error| match error {
            Pin2ChannelError::PresentationSpent(_) => QualifiedSignFailure::Bridge,
            Pin2ChannelError::Directory(directory) => map_directory_error(directory),
        })?;
    sign_with_qualified_key(key, algorithm, digest)
}

/// No PIN change record is available before PACE. Only the joint factory
/// pattern is an activation prompt. A single blocked PIN remains recovery.
fn organization_activation(
    pin1: PinStatus,
    pin2: PinStatus,
) -> Option<(ActivationScheme, CardActivationNeeds)> {
    let scheme = ActivationScheme::from_numbering_and_validity_start(
        PinReferenceScheme::Organizational,
        None,
    )?;
    let needs = CardActivationNeeds {
        pin1: pin_awaits_activation(scheme, PinChangeRecord::Unreadable, pin1),
        pin2: pin_awaits_activation(scheme, PinChangeRecord::Unreadable, pin2),
    };
    (needs.pin1 && needs.pin2).then_some((scheme, needs))
}

/// Read all three counters without presenting a credential.
pub(crate) fn organization_credential_health<T: CardTransport>(
    transport: &mut T,
) -> Result<CredentialHealthAnswer, CardManagementFailure> {
    let answer = |refusal: ChannelRefusal| match refusal.into_management() {
        Ok(_) => CardManagementFailure::TransportError,
        Err(failure) => failure,
    };
    let card_access = organization_card_access(transport).map_err(answer)?;
    let pin1_status = counter_from_mse(transport, &card_access, OrganizationalPasswordSlot::Pin1)
        .map_err(answer)?;
    let pin2_status = counter_from_mse(transport, &card_access, OrganizationalPasswordSlot::Pin2)
        .map_err(answer)?;
    let puk_status = counter_from_mse(transport, &card_access, OrganizationalPasswordSlot::Puk)
        .map_err(answer)?;
    let activation = organization_activation(pin1_status, pin2_status);
    Ok(CredentialHealthAnswer {
        pin2_change_unknown: false,
        report: CredentialHealthReport {
            pin1_status,
            pin2_status,
            puk_status,
            pin_reference_scheme: PinReferenceScheme::Organizational,
            activation_scheme: activation.map(|(scheme, _)| scheme),
            activation_needs: activation.map(|(_, needs)| needs),
            pin2_requires_change_before_signing: false,
        },
        lengths: Some(CardPinLengths::not_listed(
            PinReferenceScheme::Organizational,
        )),
    })
}

fn management_auth_failure<E>(error: AuthError<E>) -> CardManagementFailure {
    crate::card_management::map_auth_error(error)
}

/// The card's PIN and PUK lengths inside a channel, under the numbering the
/// channel's type fixes, so no header-only probe resolves it.
fn lengths_on_channel<S: CardTransport>(
    secure: &mut S,
) -> Result<CardPinLengths, CardManagementFailure> {
    secure
        .read_card_pin_lengths_with_scheme(PinReferenceScheme::Organizational)
        .map_err(management_auth_failure)
}

/// PIN 1 changed: PACE with the current PIN, then core's change on that
/// channel, floored on the channel's record. The card takes the change with
/// the current PIN presented again (doc/reference/pace.md in refineid-core).
pub(crate) fn organization_change_pin1<T: CardTransport>(
    transport: T,
    current_bytes: Vec<u8>,
    new_bytes: Vec<u8>,
) -> (Result<ManageOutcome, CardManagementFailure>, T) {
    let opening_bytes = current_bytes.clone();
    let entries = pin1_entry(opening_bytes).and_then(|opening| {
        let current = pin1_entry(current_bytes)?;
        let new = pin1_entry(new_bytes)?;
        Ok((opening, current, new))
    });
    let (opening, current, new) = match entries {
        Ok(entries) => entries,
        Err(refusal) => return (refusal.into_management(), transport),
    };
    let mut secure = match open_channel(transport, &opening) {
        Ok(secure) => secure,
        Err((refusal, transport)) => return (refusal.into_management(), transport),
    };
    let result = match secure.select_pkcs15_application() {
        Ok(()) => lengths_on_channel(&mut secure).and_then(|lengths| {
            secure
                .change_pin1_after_pin1_pace(&lengths, new, ChannelProof::PresentAgain(current))
                .map_err(management_auth_failure)
        }),
        Err(error) => pkcs15_refusal(&error).into_management(),
    };
    (
        result,
        secure
            .into_inner()
            .unwrap_or_else(refineid_pace::PoisonedTransport::into_transport_for_reset),
    )
}

/// PIN 2 changed: PACE with the current PIN, then core's change on that
/// channel, floored on the channel's record. Core makes DF.ESIGN current
/// itself, after every refusal that sends nothing, and presents the current
/// PIN again with the new one, as the PIN 1 change does.
pub(crate) fn organization_change_pin2<T: CardTransport>(
    transport: T,
    current_bytes: Vec<u8>,
    new_bytes: Vec<u8>,
) -> (Result<ManageOutcome, CardManagementFailure>, T) {
    let opening_bytes = current_bytes.clone();
    let entries = pin2_entry(opening_bytes).and_then(|opening| {
        let current = pin2_entry(current_bytes)?;
        let new = pin2_entry(new_bytes)?;
        Ok((opening, current, new))
    });
    let (opening, current, new) = match entries {
        Ok(entries) => entries,
        Err(refusal) => return (refusal.into_management(), transport),
    };
    let mut secure = match open_channel(transport, &opening) {
        Ok(secure) => secure,
        Err((refusal, transport)) => return (refusal.into_management(), transport),
    };
    let result = match secure.select_pkcs15_application() {
        Ok(()) => lengths_on_channel(&mut secure).and_then(|lengths| {
            secure
                .change_pin2_after_pin2_pace(&lengths, new, ChannelProof::PresentAgain(current))
                .or_else(|error| match error {
                    Pin2ChangeError::Auth(auth) => Err(management_auth_failure(auth)),
                    Pin2ChangeError::Directory(directory) => {
                        pkcs15_refusal(&directory).into_management()
                    }
                })
        }),
        Err(error) => pkcs15_refusal(&error).into_management(),
    };
    (
        result,
        secure
            .into_inner()
            .unwrap_or_else(refineid_pace::PoisonedTransport::into_transport_for_reset),
    )
}

/// A lost reply is not a skipped reset. PIN 2 starts only after PIN 1 succeeds.
#[derive(Debug)]
pub(crate) enum OrganizationActivation {
    Report(ActivationReport),
    Pin1Unconfirmed,
    Pin2Unconfirmed,
}

/// Recheck both targets on the same tag before presenting the activation
/// PUK. The PACE channel owns the entire operation, including DF.ESIGN.
/// No retry, reconnect or second presentation follows a failed command.
pub(crate) fn organization_activate<T: CardTransport>(
    mut transport: T,
    code: UnvalidatedSecret,
    first: UnvalidatedSecret,
    second: UnvalidatedSecret,
) -> (Result<OrganizationActivation, CardManagementFailure>, T) {
    use CardManagementFailure::{InvalidCredential, SafetyRefused};
    let entries = (
        Puk::reconstruct(code),
        Pin1::reconstruct(first),
        Pin2::reconstruct(second),
    );
    let (Ok(puk), Ok(pin1), Ok(pin2)) = entries else {
        return (Err(InvalidCredential), transport);
    };
    let health = match organization_credential_health(&mut transport) {
        Ok(answer) => answer.report,
        Err(error) => return (Err(error), transport),
    };
    let Some(scheme @ ActivationScheme::ActivationCodeIsPuk) = health.activation_scheme else {
        return (Err(CardManagementFailure::CardUnavailable), transport);
    };
    if refineid_auth::check_retry_floor_with_scheme(
        refineid_auth::FlooredCredential::Puk,
        health.puk_status,
        health.pin_reference_scheme,
    )
    .is_err()
    {
        return (Err(SafetyRefused), transport);
    }
    if puk.digit_count() != scheme.activation_entry_digit_count() {
        return (Err(InvalidCredential), transport);
    }
    let mut secure = match open_channel(transport, &puk) {
        Ok(secure) => secure,
        Err((refusal, transport)) => {
            let result = refusal.into_management().map(|outcome| ActivationReport {
                scheme,
                pin1: Some(outcome),
                pin2: None,
            });
            return (result.map(OrganizationActivation::Report), transport);
        }
    };
    let result = (|| {
        secure
            .select_pkcs15_application()
            .map_err(|_| CardManagementFailure::TransportError)?;
        let lengths = lengths_on_channel(&mut secure)?;
        // Validate both new PINs before the first irreversible command.
        lengths.check_pin1(&pin1).map_err(|_| InvalidCredential)?;
        lengths.check_pin2(&pin2).map_err(|_| InvalidCredential)?;
        let Ok(first) =
            secure.reset_pin1_after_puk_pace(&lengths, pin1, ChannelProof::PaceHandshake)
        else {
            return Ok(OrganizationActivation::Pin1Unconfirmed);
        };
        let second = if first == ManageOutcome::Ok && secure.select_esign_directory().is_ok() {
            let Ok(outcome) =
                secure.reset_pin2_after_puk_pace(&lengths, pin2, ChannelProof::PaceHandshake)
            else {
                return Ok(OrganizationActivation::Pin2Unconfirmed);
            };
            Some(outcome)
        } else {
            None
        };
        Ok(OrganizationActivation::Report(ActivationReport {
            scheme,
            pin1: Some(first),
            pin2: second,
        }))
    })();
    (
        result,
        secure
            .into_inner()
            .unwrap_or_else(refineid_pace::PoisonedTransport::into_transport_for_reset),
    )
}

/// A blocked PIN set: PACE with the PUK, then core's reset on that channel,
/// which carries only the new PIN and spends no PUK try (doc/reference/pace.md
/// in refineid-core). PIN 2 is local to DF.ESIGN, so that directory is made
/// current for its reset.
pub(crate) fn organization_reset_pin<T: CardTransport>(
    transport: T,
    pin: ManagedPin,
    puk_bytes: Vec<u8>,
    new_bytes: Vec<u8>,
) -> (Result<ManageOutcome, CardManagementFailure>, T) {
    let puk = match puk_entry(puk_bytes) {
        Ok(puk) => puk,
        Err(refusal) => return (refusal.into_management(), transport),
    };
    let new_entry = UnvalidatedSecret::from_owned_bytes(new_bytes);
    let mut secure = match open_channel(transport, &puk) {
        Ok(secure) => secure,
        Err((refusal, transport)) => return (refusal.into_management(), transport),
    };
    let result = match secure.select_pkcs15_application() {
        Ok(()) => lengths_on_channel(&mut secure).and_then(|lengths| match pin {
            ManagedPin::Pin1 => {
                let new = Pin1::reconstruct(new_entry)
                    .map_err(|_shape| CardManagementFailure::InvalidCredential)?;
                secure
                    .reset_pin1_after_puk_pace(&lengths, new, ChannelProof::PaceHandshake)
                    .map_err(management_auth_failure)
            }
            ManagedPin::Pin2 => {
                let new = Pin2::reconstruct(new_entry)
                    .map_err(|_shape| CardManagementFailure::InvalidCredential)?;
                secure
                    .select_esign_directory()
                    .map_err(|_directory| CardManagementFailure::TransportError)?;
                secure
                    .reset_pin2_after_puk_pace(&lengths, new, ChannelProof::PaceHandshake)
                    .map_err(management_auth_failure)
            }
        }),
        Err(error) => pkcs15_refusal(&error).into_management(),
    };
    (
        result,
        secure
            .into_inner()
            .unwrap_or_else(refineid_pace::PoisonedTransport::into_transport_for_reset),
    )
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use refineid_apdu::{
        ApduClass, CardTransport, CommandApdu, CredentialCommand, PinRetries, ResponseApdu,
        StatusWord, TransportOutcome,
    };
    use refineid_auth::{
        ManageOutcome, Pin1, PinReferenceScheme, PinSlot, PinStatus, UnvalidatedSecret,
    };
    use refineid_ber::{BerEncoder, tlv};
    use refineid_digest::Sha384;
    use refineid_pace::testkit::OrganizationalCard;
    use refineid_pace::{CardAccess, PASSWORD_REF_CAN, PaceDomain, UnvalidatedCardAccess};
    use refineid_sign::RSA_3072_SIG_BYTES;

    use super::{
        ChannelRefusal, ContactlessCardKind, OrganizationalPasswordSlot, classify_contactless_card,
        open_channel, organization_authenticate_and_sign, organization_change_pin1,
        organization_change_pin2, organization_credential_health, organization_open,
        organization_qualified_sign, organization_reset_pin, organization_verify_pin1,
        read_organization_counter, sign_on_handshake_presentation,
    };
    use crate::authentication_signer::{
        AuthenticationSignFailure, AuthenticationSigningAlgorithm, AuthenticationSigningInput,
    };
    use crate::card_management::CardManagementFailure;
    use crate::contactless::{
        CaReadAnswer, CaReadStep, ManagedPin, refresh_on_card_ca_certificates,
    };
    use crate::qualified_signer::{
        QualifiedSignFailure, QualifiedSigningAlgorithm, QualifiedSigningInput,
    };

    /// Synthetic credentials, ASCII digits within the organizational bounds.
    const SYNTHETIC_PIN1: &[u8] = b"1357";
    const SYNTHETIC_NEW_PIN1: &[u8] = b"2468";
    const SYNTHETIC_PIN2: &[u8] = b"135790";
    const SYNTHETIC_NEW_PIN2: &[u8] = b"246801";
    const SYNTHETIC_PUK: &[u8] = b"97531864";
    const SYNTHETIC_MESSAGE: &[u8] = b"synthetic message";
    const SYNTHETIC_CERT_SERIAL: u8 = 1;

    /// `id-PACE-ECDH-GM-AES-CBC-CMAC-256` (BSI TR-03110-3 section A.1.1.1).
    const ID_PACE_ECDH_GM_AES_CBC_CMAC_256: &[u8] =
        &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, 0x02, 0x04];
    /// `id-PACE-ECDH-IM-AES-CBC-CMAC-256`, which the organization card also
    /// lists (BSI TR-03110-3 section A.1.1.1).
    const ID_PACE_ECDH_IM_AES_CBC_CMAC_256: &[u8] =
        &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, 0x04, 0x04];
    const ORG_PIN1_REF: u8 = PinReferenceScheme::Organizational.reference(PinSlot::Pin1);
    const ORG_PUK_REF: u8 = PinReferenceScheme::Organizational.puk_reference();

    const fn is_recognized_org_pin_mse_status(status: StatusWord) -> bool {
        matches!(
            status,
            StatusWord::Success
                | StatusWord::PinIncorrect { .. }
                | StatusWord::AuthenticationBlocked
                | StatusWord::ReferenceDataInvalidated
                | SW_DEACTIVATED
        )
    }

    const fn is_recognized_org_puk_mse_status(status: StatusWord) -> bool {
        matches!(
            status,
            StatusWord::Success
                | StatusWord::PinIncorrect { .. }
                | StatusWord::AuthenticationBlocked
        )
    }
    const PACE_VERSION: u8 = 2;
    const TAG_OID: u8 = 0x06;
    const TAG_INTEGER: u8 = 0x02;
    const TAG_SEQUENCE: u8 = 0x30;
    const TAG_SET: u8 = 0x31;

    /// ISO/IEC 7816-4 SELECT FILE.
    const INS_SELECT: u8 = 0xA4;
    /// ISO/IEC 7816-4 READ BINARY.
    const INS_READ_BINARY: u8 = 0xB0;
    /// ISO/IEC 7816-4 MANAGE SECURITY ENVIRONMENT.
    const INS_MSE: u8 = 0x22;
    /// ISO/IEC 7816-4 GENERAL AUTHENTICATE.
    const INS_GENERAL_AUTHENTICATE: u8 = 0x86;
    /// ISO/IEC 7816-4 VERIFY.
    const INS_VERIFY: u8 = 0x20;
    /// ISO/IEC 7816-4 CHANGE REFERENCE DATA.
    const INS_CHANGE_REFERENCE_DATA: u8 = 0x24;
    /// ISO/IEC 7816-4 RESET RETRY COUNTER.
    const INS_RESET_RETRY_COUNTER: u8 = 0x2C;
    /// ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
    const INS_INDEX: usize = 1;
    /// ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
    const P1_INDEX: usize = 2;
    /// ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
    const P2_INDEX: usize = 3;
    /// ISO/IEC 7816-4 READ BINARY, short Le zero requests the full range.
    const LE_MAX_READ: usize = u8::MAX as usize + 1;
    const DATA_INDEX: usize = 5;
    /// The MF's file identifier, `3F00` (ISO/IEC 7816-4 section 7.1.1).
    const MF_IDENTIFIER: [u8; size_of::<u16>()] = [0x3F, 0x00];
    /// ISO/IEC 7816-4 SELECT FILE.
    const P1_SELECT_BY_NAME: u8 = 0x04;
    /// ISO/IEC 7816-4 response status bytes SW1 and SW2.
    const SW_CONDITIONS_NOT_SATISFIED: StatusWord = StatusWord::Other(0x6985);
    /// BSI TR-03110-3 section B.14.1, deactivated password.
    const SW_DEACTIVATED: StatusWord = StatusWord::Other(0x6283);
    const SW_FILE_NOT_FOUND: StatusWord = StatusWord::FileNotFound;
    /// EF.4334 and EF.4336, the on-card root and issuing CA (FINEID S4-1 section 8.1.16).
    const EF_ROOT_CA: [u8; size_of::<u16>()] = [0x43, 0x34];
    const EF_ISSUING_CA: [u8; size_of::<u16>()] = [0x43, 0x36];
    /// The CA reads' SELECTs that carry a file identifier, before the MF by name.
    const SELECTS_BY_IDENTIFIER: usize = 4;
    /// ISO/IEC 7816-4 response status bytes SW1 and SW2.
    const SW_NOT_SATISFIED_NO_COUNT: StatusWord = StatusWord::Other(0x6300);
    const SW_REFERENCE_NOT_FOUND: StatusWord = StatusWord::ReferenceDataNotFound;
    /// Password-reference object of `MSE:Set AT`, tag and length.
    const MSE_PASSWORD_HEADER: [u8; size_of::<u16>()] = [0x83, 0x01];
    /// More scripted successes than any one operation consumes.
    const ENOUGH_ANSWERS: usize = 8;
    /// An ordinary digest filler for the signature fixtures.
    const SIGNATURE_FILL: u8 = 0xC3;
    const DIGEST_FILL: u8 = 0x5A;
    const SHA256_DIGEST_LENGTH: usize = 32;
    const SHA384_DIGEST_LENGTH: usize = 48;

    const PRISTINE: u8 = 5;
    const AFTER_ONE: u8 = PRISTINE - 1;
    const AFTER_TWO: u8 = AFTER_ONE - 1;
    const AFTER_THREE: u8 = AFTER_TWO - 1;
    const TOO_SHORT_PIN: &[u8] = b"12";

    fn retries(count: u8) -> StatusWord {
        StatusWord::PinIncorrect {
            retries: PinRetries::from_nibble(count).expect("counter value"),
        }
    }

    fn pace_info(oid: &[u8], domain: PaceDomain) -> Vec<u8> {
        let mut fields = BerEncoder::default();
        fields.push_tlv(TAG_OID, oid).expect("the OID encodes");
        fields
            .push_tlv(TAG_INTEGER, &[PACE_VERSION])
            .expect("the version encodes");
        fields
            .push_tlv(TAG_INTEGER, &[domain.parameter_id()])
            .expect("the parameter encodes");
        tlv(TAG_SEQUENCE, &fields.finish()).expect("PACEInfo encodes")
    }

    fn card_access_file(infos: &[Vec<u8>]) -> Vec<u8> {
        tlv(TAG_SET, &infos.concat()).expect("the SET encodes")
    }

    /// The four entries the Idemia Cosmo X organization card lists
    /// (doc/reference/pace.md in refineid-core).
    fn organization_file() -> Vec<u8> {
        card_access_file(&[
            pace_info(ID_PACE_ECDH_GM_AES_CBC_CMAC_256, PaceDomain::NistP256),
            pace_info(ID_PACE_ECDH_IM_AES_CBC_CMAC_256, PaceDomain::NistP256),
            pace_info(ID_PACE_ECDH_GM_AES_CBC_CMAC_256, PaceDomain::NistP384),
            pace_info(ID_PACE_ECDH_IM_AES_CBC_CMAC_256, PaceDomain::NistP384),
        ])
    }

    /// The generic-mapping suite of the synthetic card, the one it runs.
    fn testkit_file() -> Vec<u8> {
        card_access_file(&[pace_info(
            ID_PACE_ECDH_GM_AES_CBC_CMAC_256,
            PaceDomain::NistP384,
        )])
    }

    fn citizen_file() -> Vec<u8> {
        card_access_file(&[pace_info(
            ID_PACE_ECDH_GM_AES_CBC_CMAC_256,
            PaceDomain::BrainpoolP384r1,
        )])
    }

    fn parsed(file: Vec<u8>) -> CardAccess {
        CardAccess::parse(UnvalidatedCardAccess::from_card_bytes(file)).expect("the fixture parses")
    }

    fn status(sw: StatusWord) -> ResponseApdu {
        let [sw1, sw2] = sw.as_u16().to_be_bytes();
        ResponseApdu {
            body: Vec::new(),
            sw1,
            sw2,
        }
    }

    fn answer(body: Vec<u8>) -> ResponseApdu {
        ResponseApdu {
            body,
            ..status(StatusWord::Success)
        }
    }

    fn successes() -> Vec<ResponseApdu> {
        vec![status(StatusWord::Success); ENOUGH_ANSWERS]
    }

    /// Serves SELECT and READ BINARY of `file` in the clear, as the card does
    /// before PACE, answers the counter-safe classification `MSE:Set AT`
    /// probes, and hands every other command to `inner`. Records the plain
    /// commands sent to `inner`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ClassificationPhase {
        AwaitingProbe,
        AwaitingPukProbe,
        AwaitingCanProbe,
        Done,
    }

    struct PlainFront<C> {
        file: Vec<u8>,
        plain: Vec<Vec<u8>>,
        can_status: StatusWord,
        org_pin1_probe_status: StatusWord,
        org_puk_probe_status: StatusWord,
        classification_phase: ClassificationPhase,
        classification_mse_refs: Vec<u8>,
        health_answers: VecDeque<StatusWord>,
        inner: C,
    }

    impl<C> PlainFront<C> {
        fn new(file: Vec<u8>, inner: C) -> Self {
            Self {
                file,
                plain: Vec::new(),
                can_status: SW_REFERENCE_NOT_FOUND,
                org_pin1_probe_status: StatusWord::Success,
                org_puk_probe_status: StatusWord::Success,
                classification_phase: ClassificationPhase::AwaitingProbe,
                classification_mse_refs: Vec::new(),
                health_answers: VecDeque::new(),
                inner,
            }
        }

        /// Mirrors real Idemia Cosmo X hardware, which answers `9000` to
        /// `MSE:Set AT` for CAN as well as organizational PIN and
        /// PUK.
        fn cosmo_x(file: Vec<u8>, inner: C) -> Self {
            Self {
                can_status: StatusWord::Success,
                ..Self::new(file, inner)
            }
        }

        fn accepting_can(file: Vec<u8>, inner: C) -> Self {
            Self {
                file,
                plain: Vec::new(),
                can_status: StatusWord::Success,
                org_pin1_probe_status: SW_REFERENCE_NOT_FOUND,
                org_puk_probe_status: SW_REFERENCE_NOT_FOUND,
                classification_phase: ClassificationPhase::AwaitingProbe,
                classification_mse_refs: Vec::new(),
                health_answers: VecDeque::new(),
                inner,
            }
        }

        fn rejecting_both(file: Vec<u8>, inner: C) -> Self {
            Self {
                file,
                plain: Vec::new(),
                can_status: SW_REFERENCE_NOT_FOUND,
                org_pin1_probe_status: SW_REFERENCE_NOT_FOUND,
                org_puk_probe_status: SW_REFERENCE_NOT_FOUND,
                classification_phase: ClassificationPhase::AwaitingProbe,
                classification_mse_refs: Vec::new(),
                health_answers: VecDeque::new(),
                inner,
            }
        }

        fn mse_password_ref(command: &[u8]) -> Option<u8> {
            command
                .windows(MSE_PASSWORD_HEADER.len() + 1)
                .find(|window| window[..MSE_PASSWORD_HEADER.len()] == MSE_PASSWORD_HEADER)
                .map(|window| window[MSE_PASSWORD_HEADER.len()])
        }

        fn sent(&self, instruction: u8) -> usize {
            self.plain
                .iter()
                .filter(|command| command.get(INS_INDEX) == Some(&instruction))
                .count()
        }
    }

    impl<C: CardTransport<Error = String>> CardTransport for PlainFront<C> {
        type Error = String;

        fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
            let bytes = command.as_bytes().to_vec();
            let plain = bytes.first() == Some(&ApduClass::Plain.as_byte());
            let instruction = bytes[INS_INDEX];
            if plain && instruction == INS_SELECT {
                // The organization card refuses a SELECT of the MF before PACE,
                // as observed on the phone.
                let selects_mf = bytes.get(DATA_INDEX..DATA_INDEX + MF_IDENTIFIER.len())
                    == Some(&MF_IDENTIFIER)
                    || bytes.get(P1_INDEX) == Some(&P1_SELECT_BY_NAME);
                self.plain.push(bytes);
                let word = if selects_mf {
                    SW_CONDITIONS_NOT_SATISFIED
                } else {
                    StatusWord::Success
                };
                return Ok(TransportOutcome::Response(status(word)));
            }
            if plain && instruction == INS_READ_BINARY {
                let offset =
                    (usize::from(bytes[P1_INDEX]) << u8::BITS) | usize::from(bytes[P2_INDEX]);
                let end = (offset + LE_MAX_READ).min(self.file.len());
                let body = self.file.get(offset..end).unwrap_or_default().to_vec();
                self.plain.push(bytes);
                self.classification_phase = ClassificationPhase::AwaitingProbe;
                return Ok(TransportOutcome::Response(answer(body)));
            }
            if plain && instruction == INS_MSE {
                let password_ref = Self::mse_password_ref(&bytes);
                if let Some(r) = password_ref
                    && self.classification_phase != ClassificationPhase::Done
                {
                    self.classification_mse_refs.push(r);
                }
                match (self.classification_phase, password_ref) {
                    (ClassificationPhase::AwaitingProbe, Some(ORG_PIN1_REF)) => {
                        self.classification_phase =
                            if is_recognized_org_pin_mse_status(self.org_pin1_probe_status) {
                                ClassificationPhase::AwaitingPukProbe
                            } else if self.org_pin1_probe_status
                                == StatusWord::ReferenceDataNotFound
                            {
                                ClassificationPhase::AwaitingCanProbe
                            } else {
                                ClassificationPhase::Done
                            };
                        return Ok(TransportOutcome::Response(status(
                            self.org_pin1_probe_status,
                        )));
                    }
                    (ClassificationPhase::AwaitingProbe, Some(PASSWORD_REF_CAN)) => {
                        self.classification_phase = ClassificationPhase::Done;
                        return Ok(TransportOutcome::Response(status(self.can_status)));
                    }
                    (ClassificationPhase::AwaitingPukProbe, Some(ORG_PUK_REF)) => {
                        self.classification_phase =
                            if is_recognized_org_puk_mse_status(self.org_puk_probe_status) {
                                ClassificationPhase::Done
                            } else if self.org_puk_probe_status == StatusWord::ReferenceDataNotFound
                            {
                                ClassificationPhase::AwaitingCanProbe
                            } else {
                                ClassificationPhase::Done
                            };
                        return Ok(TransportOutcome::Response(status(
                            self.org_puk_probe_status,
                        )));
                    }
                    (ClassificationPhase::AwaitingCanProbe, Some(PASSWORD_REF_CAN)) => {
                        self.classification_phase = ClassificationPhase::Done;
                        return Ok(TransportOutcome::Response(status(self.can_status)));
                    }
                    (ClassificationPhase::Done, _) => {
                        if let Some(word) = self.health_answers.pop_front() {
                            return Ok(TransportOutcome::Response(status(word)));
                        }
                        // Classification already finished; subsequent plain MSE:Set AT
                        // belongs to handshake or counter probing handled by `inner`.
                    }
                    _ => {}
                }
            }
            if bytes.first() != Some(&ApduClass::SecureMessaging.as_byte()) {
                self.plain.push(bytes);
            }
            self.inner.transmit(command)
        }

        fn transmit_credential(
            &mut self,
            command: CredentialCommand,
        ) -> Result<TransportOutcome, Self::Error> {
            self.inner.transmit_credential(command)
        }
    }

    /// Answers `MSE:Set AT` and `GENERAL AUTHENTICATE` from scripts; the
    /// handshake never completes against it.
    #[derive(Default)]
    struct Script {
        mse: VecDeque<StatusWord>,
        general_authenticate: VecDeque<StatusWord>,
    }

    impl Script {
        fn mse(words: &[StatusWord]) -> Self {
            Self {
                mse: words.iter().copied().collect(),
                general_authenticate: VecDeque::new(),
            }
        }

        fn then_general_authenticate(mut self, words: &[StatusWord]) -> Self {
            self.general_authenticate = words.iter().copied().collect();
            self
        }
    }

    impl CardTransport for Script {
        type Error = String;

        fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
            let word = match command.as_bytes().get(INS_INDEX) {
                Some(&INS_MSE) => self.mse.pop_front(),
                Some(&INS_GENERAL_AUTHENTICATE) => self.general_authenticate.pop_front(),
                _ => None,
            }
            .ok_or_else(|| "no scripted answer".to_owned())?;
            Ok(TransportOutcome::Response(status(word)))
        }

        fn transmit_credential(
            &mut self,
            _command: CredentialCommand,
        ) -> Result<TransportOutcome, Self::Error> {
            Err("no credential command is expected".to_owned())
        }
    }

    fn scripted(script: Script) -> PlainFront<Script> {
        PlainFront::new(organization_file(), script)
    }

    fn pin1_card(answers: Vec<ResponseApdu>) -> PlainFront<OrganizationalCard> {
        PlainFront::new(
            testkit_file(),
            OrganizationalCard::new(
                PinReferenceScheme::Organizational.reference(PinSlot::Pin1),
                SYNTHETIC_PIN1,
                answers,
            ),
        )
    }

    fn pin2_card(answers: Vec<ResponseApdu>) -> PlainFront<OrganizationalCard> {
        PlainFront::new(
            testkit_file(),
            OrganizationalCard::new(
                PinReferenceScheme::Organizational.reference(PinSlot::Pin2),
                SYNTHETIC_PIN2,
                answers,
            ),
        )
    }

    fn puk_card(answers: Vec<ResponseApdu>) -> PlainFront<OrganizationalCard> {
        PlainFront::new(
            testkit_file(),
            OrganizationalCard::new(
                PinReferenceScheme::Organizational.puk_reference(),
                SYNTHETIC_PUK,
                answers,
            ),
        )
    }

    /// No VERIFY of any shape reached the card over secure messaging.
    fn no_verify(card: &OrganizationalCard) -> bool {
        card.protected_commands()
            .iter()
            .all(|command| command.get(INS_INDEX) != Some(&INS_VERIFY))
    }

    fn verify_with(script: Script) -> (Result<(), AuthenticationSignFailure>, PlainFront<Script>) {
        organization_verify_pin1(scripted(script), SYNTHETIC_PIN1.to_vec())
    }

    #[test]
    fn the_card_access_file_and_mse_probe_name_the_kind() {
        let mut org = PlainFront::new(organization_file(), Script::default());
        assert_eq!(
            classify_contactless_card(&mut org, &parsed(organization_file())),
            Ok(Some(ContactlessCardKind::Organization))
        );
        assert_eq!(org.classification_mse_refs, vec![ORG_PIN1_REF, ORG_PUK_REF]);
        let mut cosmo_x = PlainFront::cosmo_x(organization_file(), Script::default());
        assert_eq!(
            classify_contactless_card(&mut cosmo_x, &parsed(organization_file())),
            Ok(Some(ContactlessCardKind::Organization))
        );
        assert_eq!(
            cosmo_x.classification_mse_refs,
            vec![ORG_PIN1_REF, ORG_PUK_REF],
            "Cosmo X classifies as Organization without probing CAN"
        );
        let mut citizen = PlainFront::new(citizen_file(), Script::default());
        assert_eq!(
            classify_contactless_card(&mut citizen, &parsed(citizen_file())),
            Ok(Some(ContactlessCardKind::Personal))
        );
        assert!(citizen.classification_mse_refs.is_empty());
        let mut estonian_nist = PlainFront::accepting_can(organization_file(), Script::default());
        assert_eq!(
            classify_contactless_card(&mut estonian_nist, &parsed(organization_file())),
            Ok(Some(ContactlessCardKind::Personal))
        );
        assert_eq!(
            estonian_nist.classification_mse_refs,
            vec![ORG_PIN1_REF, PASSWORD_REF_CAN]
        );
    }

    #[test]
    fn a_file_mixing_the_families_or_lacking_generic_mapping_classifies_by_probe() {
        let mixed = card_access_file(&[
            pace_info(ID_PACE_ECDH_GM_AES_CBC_CMAC_256, PaceDomain::NistP384),
            pace_info(
                ID_PACE_ECDH_GM_AES_CBC_CMAC_256,
                PaceDomain::BrainpoolP384r1,
            ),
        ]);
        let mut mixed_can = PlainFront::accepting_can(mixed.clone(), Script::default());
        assert_eq!(
            classify_contactless_card(&mut mixed_can, &parsed(mixed.clone())),
            Ok(Some(ContactlessCardKind::Personal))
        );
        let mut mixed_org = PlainFront::cosmo_x(mixed.clone(), Script::default());
        assert_eq!(
            classify_contactless_card(&mut mixed_org, &parsed(mixed.clone())),
            Ok(Some(ContactlessCardKind::Organization))
        );
        let mut mixed_unknown = PlainFront::rejecting_both(mixed.clone(), Script::default());
        assert_eq!(
            classify_contactless_card(&mut mixed_unknown, &parsed(mixed)),
            Ok(None)
        );
        let mut unknown_nist = PlainFront::rejecting_both(organization_file(), Script::default());
        assert_eq!(
            classify_contactless_card(&mut unknown_nist, &parsed(organization_file())),
            Ok(None)
        );
        let integrated_only = card_access_file(&[pace_info(
            ID_PACE_ECDH_IM_AES_CBC_CMAC_256,
            PaceDomain::NistP384,
        )]);
        let mut integrated = PlainFront::new(integrated_only.clone(), Script::default());
        assert_eq!(
            classify_contactless_card(&mut integrated, &parsed(integrated_only)),
            Ok(None)
        );
    }

    #[test]
    fn a_pin_is_never_named_to_an_estonian_nist_can_card() {
        let (outcome, card) = organization_verify_pin1(
            PlainFront::accepting_can(organization_file(), Script::default()),
            SYNTHETIC_PIN1.to_vec(),
        );
        assert_eq!(outcome, Err(AuthenticationSignFailure::PaceRejected));
        assert_eq!(card.sent(INS_MSE), 0, "no PIN MSE:Set AT reached inner");
        assert_eq!(card.sent(INS_GENERAL_AUTHENTICATE), 0);
    }

    #[test]
    fn non_6a88_org_pin1_refusal_stops_before_puk_and_can_probes() {
        /// ISO/IEC 7816-4 response status bytes SW1 and SW2.
        const SW_SECURITY_NOT_SATISFIED: StatusWord = StatusWord::Other(0x6982);
        /// ISO/IEC 7816-4 response status bytes SW1 and SW2.
        const SW_SM_DATA_INCORRECT: StatusWord = StatusWord::Other(0x6988);
        for pin1_refusal in [
            SW_SECURITY_NOT_SATISFIED,
            SW_CONDITIONS_NOT_SATISFIED,
            SW_SM_DATA_INCORRECT,
        ] {
            let mut card = PlainFront {
                file: organization_file(),
                plain: Vec::new(),
                can_status: StatusWord::Success,
                org_pin1_probe_status: pin1_refusal,
                org_puk_probe_status: StatusWord::Success,
                classification_phase: ClassificationPhase::AwaitingProbe,
                classification_mse_refs: Vec::new(),
                health_answers: VecDeque::new(),
                inner: Script::default(),
            };
            assert_eq!(
                classify_contactless_card(&mut card, &parsed(organization_file())),
                Ok(None)
            );
            assert_eq!(
                card.classification_mse_refs,
                vec![ORG_PIN1_REF],
                "no PUK or CAN probe should follow a non-6A88 org PIN 1 refusal"
            );
            assert_eq!(card.sent(INS_MSE), 0, "no extra MSE command reached inner");
        }
    }

    #[test]
    fn generic_tr03110_pin_card_without_fineid_puk_reference_names_no_kind() {
        for puk_status in [
            SW_REFERENCE_NOT_FOUND,
            StatusWord::ReferenceDataInvalidated,
            SW_DEACTIVATED,
        ] {
            let mut card = PlainFront {
                file: organization_file(),
                plain: Vec::new(),
                can_status: SW_REFERENCE_NOT_FOUND,
                org_pin1_probe_status: StatusWord::Success,
                org_puk_probe_status: puk_status,
                classification_phase: ClassificationPhase::AwaitingProbe,
                classification_mse_refs: Vec::new(),
                health_answers: VecDeque::new(),
                inner: Script::default(),
            };
            assert_eq!(
                classify_contactless_card(&mut card, &parsed(organization_file())),
                Ok(None)
            );
            let (outcome, card) = organization_verify_pin1(card, SYNTHETIC_PIN1.to_vec());
            assert_eq!(outcome, Err(AuthenticationSignFailure::PaceRejected));
            assert_eq!(card.sent(INS_GENERAL_AUTHENTICATE), 0);
        }
        // A non-6A88 PUK refusal (e.g. invalidated or deactivated) does not
        // fall through to CAN even if the card accepts the CAN reference.
        for puk_refusal in [StatusWord::ReferenceDataInvalidated, SW_DEACTIVATED] {
            let mut card = PlainFront {
                file: organization_file(),
                plain: Vec::new(),
                can_status: StatusWord::Success,
                org_pin1_probe_status: StatusWord::Success,
                org_puk_probe_status: puk_refusal,
                classification_phase: ClassificationPhase::AwaitingProbe,
                classification_mse_refs: Vec::new(),
                health_answers: VecDeque::new(),
                inner: Script::default(),
            };
            assert_eq!(
                classify_contactless_card(&mut card, &parsed(organization_file())),
                Ok(None)
            );
            assert_eq!(
                card.classification_mse_refs,
                vec![ORG_PIN1_REF, ORG_PUK_REF]
            );
            assert_eq!(card.sent(INS_MSE), 0, "no extra MSE command reached inner");
        }
    }

    #[test]
    fn recognized_organization_pin1_states_classify_as_organization() {
        const LAST_TRY: u8 = 1;
        for state in [
            StatusWord::Success,
            retries(LAST_TRY),
            SW_DEACTIVATED,
            StatusWord::AuthenticationBlocked,
            StatusWord::ReferenceDataInvalidated,
        ] {
            let mut card = PlainFront {
                file: organization_file(),
                plain: Vec::new(),
                can_status: StatusWord::Success,
                org_pin1_probe_status: state,
                org_puk_probe_status: StatusWord::Success,
                classification_phase: ClassificationPhase::AwaitingProbe,
                classification_mse_refs: Vec::new(),
                health_answers: VecDeque::new(),
                inner: Script::default(),
            };
            assert_eq!(
                classify_contactless_card(&mut card, &parsed(organization_file())),
                Ok(Some(ContactlessCardKind::Organization))
            );
        }
    }

    #[test]
    fn non_empty_mse_response_body_is_rejected_as_transport_fault() {
        use super::CardClassificationFailure;

        struct NonEmptyMseCard;

        impl CardTransport for NonEmptyMseCard {
            type Error = String;

            fn transmit(
                &mut self,
                _command: &CommandApdu,
            ) -> Result<TransportOutcome, Self::Error> {
                Ok(TransportOutcome::Response(answer(vec![DIGEST_FILL])))
            }

            fn transmit_credential(
                &mut self,
                _command: CredentialCommand,
            ) -> Result<TransportOutcome, Self::Error> {
                Err("no credential".to_owned())
            }
        }

        assert_eq!(
            classify_contactless_card(&mut NonEmptyMseCard, &parsed(organization_file())),
            Err(CardClassificationFailure::Transport)
        );
    }

    #[test]
    fn a_pin_is_never_named_to_a_citizen_card() {
        let (outcome, card) = organization_verify_pin1(
            PlainFront::new(citizen_file(), Script::default()),
            SYNTHETIC_PIN1.to_vec(),
        );
        assert_eq!(outcome, Err(AuthenticationSignFailure::PaceRejected));
        assert_eq!(card.sent(INS_MSE), 0, "no MSE:Set AT names a password");
        assert_eq!(card.sent(INS_GENERAL_AUTHENTICATE), 0);
    }

    #[test]
    fn no_credential_is_named_to_a_citizen_card_on_any_path() {
        let (_, card) = organization_open(
            PlainFront::new(citizen_file(), Script::default()),
            SYNTHETIC_PIN1.to_vec(),
        );
        assert_eq!(card.sent(INS_MSE), 0);

        let expected_certificate = crate::card_certificate::test_certs::synthetic_owned_cert(
            crate::card_certificate::CardKeyProfile::Rsa3072,
            SYNTHETIC_CERT_SERIAL,
        );
        let (outcome, card) = organization_qualified_sign(
            PlainFront::new(citizen_file(), Script::default()),
            QualifiedSigningAlgorithm::RsaPkcs1Sha384,
            UnvalidatedSecret::from_owned_bytes(SYNTHETIC_PIN2.to_vec()),
            QualifiedSigningInput::Message(SYNTHETIC_MESSAGE),
            &expected_certificate,
            false,
        );
        assert!(matches!(outcome, Err(QualifiedSignFailure::Transport)));
        assert_eq!(card.sent(INS_MSE), 0);

        let (outcome, card) = organization_reset_pin(
            PlainFront::new(citizen_file(), Script::default()),
            ManagedPin::Pin1,
            SYNTHETIC_PUK.to_vec(),
            SYNTHETIC_NEW_PIN1.to_vec(),
        );
        assert_eq!(outcome, Err(CardManagementFailure::PaceRejected));
        assert_eq!(card.sent(INS_MSE), 0);

        let mut card = PlainFront::new(citizen_file(), Script::default());
        assert_eq!(
            read_organization_counter(&mut card, OrganizationalPasswordSlot::Pin1),
            Err(ChannelRefusal::NotOrganizationCard)
        );
        assert_eq!(card.sent(INS_MSE), 0);
    }

    #[test]
    fn each_pin_preflight_queries_the_selected_counter_once() {
        for slot in [PinSlot::Pin1, PinSlot::Pin2] {
            let mut card = scripted(Script::mse(&[retries(AFTER_TWO)]));
            let reading = super::probe_organization_pin(&mut card, slot).expect("preflight");
            let expected = PinReferenceScheme::Organizational.reference(slot);
            assert_eq!(card.sent(INS_MSE), 1);
            assert_eq!(card.sent(INS_GENERAL_AUTHENTICATE), 0);
            let probe = card
                .plain
                .iter()
                .find(|command| command.get(INS_INDEX) == Some(&INS_MSE))
                .expect("counter probe");
            assert_eq!(
                PlainFront::<Script>::mse_password_ref(probe),
                Some(expected)
            );
            assert_eq!(
                reading.state,
                crate::pin_status::PinState::Remaining(
                    PinRetries::from_nibble(AFTER_TWO).expect("counter value")
                )
            );
        }
    }

    #[test]
    fn each_credential_is_named_by_its_own_reference() {
        for (credential, reference) in [
            (
                OrganizationalPasswordSlot::Pin1,
                PinReferenceScheme::Organizational.reference(PinSlot::Pin1),
            ),
            (
                OrganizationalPasswordSlot::Pin2,
                PinReferenceScheme::Organizational.reference(PinSlot::Pin2),
            ),
            (
                OrganizationalPasswordSlot::Puk,
                PinReferenceScheme::Organizational.puk_reference(),
            ),
        ] {
            let mut card = scripted(Script::mse(&[StatusWord::Success]));
            read_organization_counter(&mut card, credential).expect("the counter reads");
            let mse = card
                .plain
                .iter()
                .find(|command| command.get(INS_INDEX) == Some(&INS_MSE))
                .expect("one MSE:Set AT");
            let named: Vec<u8> = [MSE_PASSWORD_HEADER.as_slice(), &[reference]].concat();
            assert!(
                mse.windows(named.len()).any(|window| window == named),
                "MSE:Set AT names the credential's reference"
            );
        }
    }

    #[test]
    fn no_select_of_the_mf_is_sent_to_an_organization_card() {
        let (outcome, card) =
            organization_verify_pin1(pin1_card(Vec::new()), SYNTHETIC_PIN1.to_vec());
        assert_eq!(outcome, Ok(()));
        assert!(card.plain.iter().all(|command| {
            command.get(DATA_INDEX..DATA_INDEX + MF_IDENTIFIER.len()) != Some(&MF_IDENTIFIER)
        }));
    }

    #[test]
    fn a_counter_read_is_mse_alone_and_spends_nothing() {
        let mut card = scripted(Script::mse(&[retries(AFTER_TWO)]));
        assert_eq!(
            read_organization_counter(&mut card, OrganizationalPasswordSlot::Pin1),
            Ok(PinStatus::Remaining(
                PinRetries::from_nibble(AFTER_TWO).expect("counter value")
            ))
        );
        assert_eq!(card.sent(INS_MSE), 1);
        assert_eq!(card.sent(INS_GENERAL_AUTHENTICATE), 0);
        assert_eq!(card.sent(INS_VERIFY), 0);
    }

    #[test]
    fn the_counter_reads_the_mse_answers() {
        let five = PinRetries::from_nibble(PRISTINE).expect("counter value");
        for (word, expected) in [
            (StatusWord::Success, PinStatus::Remaining(five)),
            (retries(0), PinStatus::Locked),
            (StatusWord::AuthenticationBlocked, PinStatus::Locked),
            (SW_DEACTIVATED, PinStatus::Other(SW_DEACTIVATED)),
        ] {
            let mut card = scripted(Script::mse(&[word]));
            assert_eq!(
                read_organization_counter(&mut card, OrganizationalPasswordSlot::Pin2),
                Ok(expected)
            );
        }
    }

    #[test]
    fn only_two_blocked_organization_pins_offer_activation() {
        for (one, two, factory) in [
            (retries(0), retries(0), true),
            (retries(0), StatusWord::Success, false),
            (StatusWord::Success, retries(0), false),
            (retries(1), retries(0), false),
            (StatusWord::Success, StatusWord::Success, false),
        ] {
            let mut card = scripted(Script::mse(&[one, two, StatusWord::Success]));
            let report = organization_credential_health(&mut card)
                .expect("probe")
                .report;
            assert_eq!(
                report.activation_needs.is_some_and(|n| n.pin1 && n.pin2),
                factory
            );
            assert_eq!(
                report.activation_scheme == Some(super::ActivationScheme::ActivationCodeIsPuk),
                factory
            );
            assert_eq!(card.sent(INS_GENERAL_AUTHENTICATE), 0);
        }
    }

    fn activate_organization<T: CardTransport>(
        card: T,
    ) -> (
        Result<super::OrganizationActivation, CardManagementFailure>,
        T,
    ) {
        let entry = |bytes: &[u8]| super::UnvalidatedSecret::from_owned_bytes(bytes.to_vec());
        super::organization_activate(
            card,
            entry(SYNTHETIC_PUK),
            entry(SYNTHETIC_NEW_PIN1),
            entry(SYNTHETIC_NEW_PIN2),
        )
    }

    fn factory_card(answers: Vec<ResponseApdu>) -> PlainFront<OrganizationalCard> {
        let mut card = puk_card(answers);
        card.health_answers = [retries(0), retries(0), StatusWord::Success].into();
        card
    }

    #[test]
    fn activation_refuses_changed_state_or_last_puk_try_before_presentation() {
        for (counters, expected) in [
            (
                [StatusWord::Success, retries(0), StatusWord::Success],
                CardManagementFailure::CardUnavailable,
            ),
            (
                [retries(0), retries(0), retries(1)],
                CardManagementFailure::SafetyRefused,
            ),
        ] {
            let (answer, card) = activate_organization(scripted(Script::mse(&counters)));
            assert!(matches!(answer, Err(actual) if actual == expected));
            assert_eq!(card.sent(INS_GENERAL_AUTHENTICATE), 0);
        }
    }

    #[test]
    fn activation_stops_after_first_refused_reset() {
        let (_, control) = activate_organization(factory_card(successes()));
        let index = control
            .inner
            .protected_commands()
            .iter()
            .position(|cmd| cmd.get(INS_INDEX) == Some(&INS_RESET_RETRY_COUNTER))
            .expect("first reset");
        let mut answers = successes();
        *answers.get_mut(index).expect("first reset answer") =
            status(StatusWord::AuthenticationBlocked);
        let (answer, card) = activate_organization(factory_card(answers));
        let super::OrganizationActivation::Report(report) = answer.expect("refusal") else {
            panic!("expected both outcomes to be known")
        };
        assert_ne!(report.pin1, Some(ManageOutcome::Ok));
        assert_eq!(report.pin2, None);
        assert_eq!(card.inner.protected_commands().len(), index + 1);
    }

    #[test]
    fn failed_esign_selection_keeps_the_confirmed_first_reset() {
        let (_, control) = activate_organization(factory_card(successes()));
        let index = control
            .inner
            .protected_commands()
            .iter()
            .rposition(|cmd| cmd.get(INS_INDEX) == Some(&INS_SELECT))
            .expect("DF.ESIGN");
        let mut answers = successes();
        answers.truncate(index);
        let (answer, card) = activate_organization(factory_card(answers));
        let super::OrganizationActivation::Report(report) = answer.expect("selection failed")
        else {
            panic!("second reset was not attempted")
        };
        assert_eq!(report.pin1, Some(ManageOutcome::Ok));
        assert_eq!(report.pin2, None);
        assert_eq!(card.inner.protected_commands().len(), index + 1);
    }

    #[test]
    fn lost_reset_replies_are_not_skipped_or_replayed() {
        let (_, control) = activate_organization(factory_card(successes()));
        let resets = control
            .inner
            .protected_commands()
            .iter()
            .enumerate()
            .filter(|(_, cmd)| cmd.get(INS_INDEX) == Some(&INS_RESET_RETRY_COUNTER))
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        let [first, second] = resets.as_slice() else {
            panic!("two resets")
        };
        for index in [*first, *second] {
            let mut answers = successes();
            answers.truncate(index);
            let (answer, card) = activate_organization(factory_card(answers));
            if index == *first {
                assert!(matches!(
                    answer,
                    Ok(super::OrganizationActivation::Pin1Unconfirmed)
                ));
            } else {
                assert!(matches!(
                    answer,
                    Ok(super::OrganizationActivation::Pin2Unconfirmed)
                ));
            }
            assert_eq!(card.inner.protected_commands().len(), index + 1);
        }
    }

    #[test]
    fn organization_activation_uses_one_puk_channel_for_both_pins() {
        const ONE_RESET_PER_PIN: usize = 2;
        let (answer, card) = activate_organization(factory_card(successes()));
        let super::OrganizationActivation::Report(report) = answer.expect("fresh card") else {
            panic!("expected both outcomes to be known")
        };
        assert_eq!(report.pin1, Some(ManageOutcome::Ok));
        assert_eq!(report.pin2, Some(ManageOutcome::Ok));
        assert!(no_verify(&card.inner));
        let commands = card.inner.protected_commands();
        assert_eq!(
            commands
                .iter()
                .filter(|cmd| cmd.get(INS_INDEX) == Some(&INS_RESET_RETRY_COUNTER))
                .count(),
            ONE_RESET_PER_PIN
        );
    }

    #[test]
    fn health_reads_all_three_counters_with_no_secret() {
        let mut card = scripted(Script::mse(&[
            StatusWord::Success,
            retries(0),
            retries(AFTER_ONE),
        ]));
        let answer = organization_credential_health(&mut card).expect("the card answers");
        assert_eq!(answer.report.pin2_status, PinStatus::Locked);
        assert_eq!(
            answer.report.puk_status,
            PinStatus::Remaining(PinRetries::from_nibble(AFTER_ONE).expect("counter value"))
        );
        assert!(answer.lengths.is_some());
        assert_eq!(card.sent(INS_GENERAL_AUTHENTICATE), 0);
    }

    #[test]
    fn the_floor_refuses_at_one_try_left_with_nothing_after_mse() {
        let (outcome, card) = verify_with(Script::mse(&[StatusWord::Success, retries(1)]));
        assert_eq!(outcome, Err(AuthenticationSignFailure::SafetyRefused));
        assert_eq!(card.sent(INS_GENERAL_AUTHENTICATE), 0);
    }

    #[test]
    fn the_floor_refuses_a_deactivated_password_with_nothing_after_mse() {
        let (outcome, card) = verify_with(Script::mse(&[StatusWord::Success, SW_DEACTIVATED]));
        assert_eq!(outcome, Err(AuthenticationSignFailure::SafetyRefused));
        assert_eq!(card.sent(INS_GENERAL_AUTHENTICATE), 0);
    }

    #[test]
    fn an_unreadable_counter_sends_nothing_after_mse() {
        let (outcome, card) = verify_with(Script::mse(&[
            StatusWord::Success,
            SW_REFERENCE_NOT_FOUND,
            SW_REFERENCE_NOT_FOUND,
        ]));
        assert_eq!(
            outcome,
            Err(AuthenticationSignFailure::VerificationRejected)
        );
        assert_eq!(card.sent(INS_GENERAL_AUTHENTICATE), 0);
    }

    #[test]
    fn an_unactivated_partner_pin_stops_before_general_authenticate() {
        for partner_status in [StatusWord::AuthenticationBlocked, retries(0)] {
            let (outcome, card) = verify_with(Script::mse(&[partner_status]));
            assert_eq!(outcome, Err(AuthenticationSignFailure::Bridge));
            assert_eq!(card.sent(INS_GENERAL_AUTHENTICATE), 0);
            assert_eq!(card.sent(INS_MSE), 1);
        }
        for channel_refusal in [
            StatusWord::SecurityNotSatisfied,
            StatusWord::SmDataObjectsIncorrect,
        ] {
            let (partner_refusal, card) = verify_with(Script::mse(&[channel_refusal]));
            assert_eq!(partner_refusal, Err(AuthenticationSignFailure::Transport));
            assert_eq!(card.sent(INS_GENERAL_AUTHENTICATE), 0);

            let (selected_refusal, card) =
                verify_with(Script::mse(&[StatusWord::Success, channel_refusal]));
            assert_eq!(selected_refusal, Err(AuthenticationSignFailure::Transport));
            assert_eq!(card.sent(INS_GENERAL_AUTHENTICATE), 0);
        }
    }

    #[test]
    fn the_handshake_goes_out_at_five_four_and_three_tries_left() {
        for word in [StatusWord::Success, retries(AFTER_ONE), retries(AFTER_TWO)] {
            let (outcome, card) = verify_with(
                Script::mse(&[StatusWord::Success, word])
                    .then_general_authenticate(&[retries(AFTER_THREE)]),
            );
            assert_eq!(
                outcome,
                Err(AuthenticationSignFailure::WrongPin {
                    retries_left: PinRetries::from_nibble(AFTER_THREE).expect("counter value")
                })
            );
            assert_eq!(card.sent(INS_GENERAL_AUTHENTICATE), 1);
        }
    }

    #[test]
    fn at_no_tries_left_the_card_stops_at_mse_without_general_authenticate() {
        let (outcome, card) = verify_with(Script::mse(&[StatusWord::Success, retries(0)]));
        assert_eq!(outcome, Err(AuthenticationSignFailure::PinLocked));
        assert_eq!(card.sent(INS_GENERAL_AUTHENTICATE), 0);
    }

    #[test]
    fn a_refusal_without_a_count_reads_the_count_back() {
        let (outcome, card) = verify_with(
            Script::mse(&[StatusWord::Success, StatusWord::Success, retries(AFTER_ONE)])
                .then_general_authenticate(&[SW_NOT_SATISFIED_NO_COUNT]),
        );
        assert_eq!(
            outcome,
            Err(AuthenticationSignFailure::WrongPin {
                retries_left: PinRetries::from_nibble(AFTER_ONE).expect("counter value")
            })
        );
        const EXPECTED_MSE_CALLS: usize = 3;
        assert_eq!(card.sent(INS_MSE), EXPECTED_MSE_CALLS);
        assert_eq!(card.sent(INS_GENERAL_AUTHENTICATE), 1);
    }

    #[test]
    fn a_refusal_without_a_puk_count_queries_only_the_puk_after_the_attempt() {
        let (outcome, card) = organization_reset_pin(
            scripted(
                Script::mse(&[StatusWord::Success, retries(AFTER_ONE)])
                    .then_general_authenticate(&[SW_NOT_SATISFIED_NO_COUNT]),
            ),
            ManagedPin::Pin1,
            SYNTHETIC_PUK.to_vec(),
            SYNTHETIC_NEW_PIN1.to_vec(),
        );
        assert_eq!(
            outcome,
            Ok(ManageOutcome::WrongCredential {
                retries_left: PinRetries::from_nibble(AFTER_ONE).expect("counter value")
            })
        );
        let puk = PinReferenceScheme::Organizational.puk_reference();
        let probes: Vec<_> = card
            .plain
            .iter()
            .filter(|command| command.get(INS_INDEX) == Some(&INS_MSE))
            .map(|command| PlainFront::<Script>::mse_password_ref(command))
            .collect();
        assert_eq!(probes, [Some(puk), Some(puk)]);
        assert_eq!(card.sent(INS_GENERAL_AUTHENTICATE), 1);
    }

    #[test]
    fn a_wrong_puk_reports_its_own_count() {
        let (outcome, _) = organization_reset_pin(
            scripted(
                Script::mse(&[StatusWord::Success])
                    .then_general_authenticate(&[retries(AFTER_ONE)]),
            ),
            ManagedPin::Pin1,
            SYNTHETIC_PUK.to_vec(),
            SYNTHETIC_NEW_PIN1.to_vec(),
        );
        assert_eq!(
            outcome,
            Ok(ManageOutcome::WrongCredential {
                retries_left: PinRetries::from_nibble(AFTER_ONE).expect("counter value")
            })
        );
    }

    #[test]
    fn the_puk_floor_refuses_at_one_try_left() {
        let (outcome, card) = organization_reset_pin(
            scripted(Script::mse(&[retries(1)])),
            ManagedPin::Pin1,
            SYNTHETIC_PUK.to_vec(),
            SYNTHETIC_NEW_PIN1.to_vec(),
        );
        assert_eq!(outcome, Err(CardManagementFailure::SafetyRefused));
        assert_eq!(card.sent(INS_GENERAL_AUTHENTICATE), 0);
    }

    #[test]
    fn a_malformed_entry_reaches_no_card() {
        let (outcome, card) =
            organization_verify_pin1(scripted(Script::default()), TOO_SHORT_PIN.to_vec());
        assert_eq!(outcome, Err(AuthenticationSignFailure::InvalidPin));
        assert!(card.plain.is_empty());
    }

    #[test]
    fn pin1_opens_the_channel_with_no_verify_on_the_wire() {
        let (outcome, card) =
            organization_verify_pin1(pin1_card(Vec::new()), SYNTHETIC_PIN1.to_vec());
        assert_eq!(outcome, Ok(()));
        assert!(card.inner.protected_commands().is_empty());
    }

    #[test]
    fn the_channel_keeps_the_mse_answer_as_its_record() {
        use refineid_auth::Pin1PaceChannel as _;
        let card = PlainFront::new(
            testkit_file(),
            OrganizationalCard::new(
                PinReferenceScheme::Organizational.reference(PinSlot::Pin1),
                SYNTHETIC_PIN1,
                Vec::new(),
            )
            .answering_mse_with(retries(AFTER_TWO)),
        );
        let pin = Pin1::reconstruct(refineid_auth::UnvalidatedSecret::from_owned_bytes(
            SYNTHETIC_PIN1.to_vec(),
        ))
        .expect("valid PIN 1 fixture");
        let channel = open_channel(card, &pin)
            .map_err(|(refusal, _)| refusal)
            .expect("the channel opens");
        assert_eq!(
            channel.pin1_counter(),
            PinStatus::Remaining(PinRetries::from_nibble(AFTER_TWO).expect("counter value"))
        );
    }

    #[test]
    fn the_authentication_key_signs_on_the_handshake_with_no_verify() {
        let signature = vec![SIGNATURE_FILL; RSA_3072_SIG_BYTES];
        let digest = [DIGEST_FILL; SHA256_DIGEST_LENGTH];
        let (outcome, card) = organization_authenticate_and_sign(
            pin1_card(vec![
                status(StatusWord::Success),
                status(StatusWord::Success),
                answer(signature.clone()),
            ]),
            AuthenticationSigningAlgorithm::RsaPkcs1Sha256,
            SYNTHETIC_PIN1.to_vec(),
            AuthenticationSigningInput::Prehashed(&digest),
        );
        let signed = outcome.expect("the synthetic card signs");
        assert_eq!(signed.bytes, signature);
        assert!(no_verify(&card.inner));
        assert_eq!(card.inner.credential_commands(), 0);
    }

    #[test]
    fn the_qualified_key_signs_on_the_handshake_with_no_verify() {
        let signature = vec![SIGNATURE_FILL; RSA_3072_SIG_BYTES];
        let digest = Sha384::from_bytes([DIGEST_FILL; SHA384_DIGEST_LENGTH]);
        let card = pin2_card(vec![
            status(StatusWord::Success),
            status(StatusWord::Success),
            status(StatusWord::Success),
            answer(signature.clone()),
        ]);
        let pin = refineid_auth::Pin2::reconstruct(
            refineid_auth::UnvalidatedSecret::from_owned_bytes(SYNTHETIC_PIN2.to_vec()),
        )
        .expect("valid PIN 2 fixture");
        let mut channel = open_channel(card, &pin)
            .map_err(|(refusal, _)| refusal)
            .expect("the channel opens");
        let signed = sign_on_handshake_presentation(
            &mut channel,
            QualifiedSigningAlgorithm::RsaPkcs1Sha384,
            digest,
        )
        .expect("the synthetic card signs");
        assert_eq!(signed.bytes, signature);

        // One presentation, one signature: a second key takes a VERIFY.
        let second = sign_on_handshake_presentation(
            &mut channel,
            QualifiedSigningAlgorithm::RsaPkcs1Sha384,
            digest,
        );
        assert!(matches!(second, Err(QualifiedSignFailure::Bridge)));
        let card = channel
            .into_inner()
            .unwrap_or_else(refineid_pace::PoisonedTransport::into_transport_for_reset);
        assert!(no_verify(&card.inner));
        assert_eq!(card.inner.credential_commands(), 0);
    }

    #[test]
    fn an_unreadable_qualified_certificate_signs_nothing_and_reads_no_ca() {
        let expected_certificate = crate::card_certificate::test_certs::synthetic_owned_cert(
            crate::card_certificate::CardKeyProfile::Rsa3072,
            SYNTHETIC_CERT_SERIAL,
        );
        let (outcome, card) = organization_qualified_sign(
            pin2_card(successes()),
            QualifiedSigningAlgorithm::RsaPkcs1Sha384,
            UnvalidatedSecret::from_owned_bytes(SYNTHETIC_PIN2.to_vec()),
            QualifiedSigningInput::Message(SYNTHETIC_MESSAGE),
            &expected_certificate,
            true,
        );
        assert!(outcome.is_err());
        assert!(no_verify(&card.inner));
        assert_eq!(card.inner.credential_commands(), 0);
        assert!(card.inner.protected_commands().iter().all(|command| {
            let data = command.get(DATA_INDEX..DATA_INDEX + EF_ROOT_CA.len());
            data != Some(&EF_ROOT_CA) && data != Some(&EF_ISSUING_CA)
        }));
    }

    #[test]
    fn the_ca_reads_on_the_pin2_channel_name_the_refusing_command() {
        // SELECT MF, then the file under the current DF and, once more, by
        // its identifier alone; then SELECT MF for the issuing CA, by
        // identifier and once more by name.
        let card = pin2_card(vec![
            status(StatusWord::Success),
            status(SW_FILE_NOT_FOUND),
            status(SW_FILE_NOT_FOUND),
            status(SW_CONDITIONS_NOT_SATISFIED),
            status(SW_CONDITIONS_NOT_SATISFIED),
        ]);
        let pin = refineid_auth::Pin2::reconstruct(
            refineid_auth::UnvalidatedSecret::from_owned_bytes(SYNTHETIC_PIN2.to_vec()),
        )
        .expect("valid PIN 2 fixture");
        let mut channel = open_channel(card, &pin)
            .map_err(|(refusal, _)| refusal)
            .expect("the channel opens");
        let answers = refresh_on_card_ca_certificates(&mut channel);
        let card = channel
            .into_inner()
            .unwrap_or_else(refineid_pace::PoisonedTransport::into_transport_for_reset);
        assert_eq!(
            answers,
            [
                CaReadAnswer::Refused {
                    step: CaReadStep::SelectFile,
                    status: SW_FILE_NOT_FOUND.as_u16(),
                },
                CaReadAnswer::Refused {
                    step: CaReadStep::SelectMf,
                    status: SW_CONDITIONS_NOT_SATISFIED.as_u16(),
                },
            ]
        );
        let selected: Vec<Option<&[u8]>> = card
            .inner
            .protected_commands()
            .iter()
            .map(|command| command.get(DATA_INDEX..DATA_INDEX + MF_IDENTIFIER.len()))
            .take(SELECTS_BY_IDENTIFIER)
            .collect();
        assert_eq!(
            selected,
            vec![
                Some(&MF_IDENTIFIER[..]),
                Some(&EF_ROOT_CA[..]),
                Some(&EF_ROOT_CA[..]),
                Some(&MF_IDENTIFIER[..])
            ]
        );
        assert_eq!(card.inner.answers_left(), 0);
        assert!(no_verify(&card.inner));
    }

    #[test]
    fn pin1_is_changed_on_its_own_channel_presented_once_more() {
        let (outcome, card) = organization_change_pin1(
            pin1_card(successes()),
            SYNTHETIC_PIN1.to_vec(),
            SYNTHETIC_NEW_PIN1.to_vec(),
        );
        assert_eq!(outcome, Ok(ManageOutcome::Ok));
        assert_eq!(card.inner.credential_commands(), 1);
        assert!(no_verify(&card.inner));
        assert!(
            card.inner
                .protected_commands()
                .iter()
                .any(|command| command.get(INS_INDEX) == Some(&INS_CHANGE_REFERENCE_DATA))
        );
    }

    #[test]
    fn a_change_below_the_floor_never_opens_the_channel() {
        let (outcome, card) = organization_change_pin1(
            scripted(Script::mse(&[StatusWord::Success, retries(1)])),
            SYNTHETIC_PIN1.to_vec(),
            SYNTHETIC_NEW_PIN1.to_vec(),
        );
        assert_eq!(outcome, Err(CardManagementFailure::SafetyRefused));
        assert_eq!(card.sent(INS_GENERAL_AUTHENTICATE), 0);
    }

    /// The PIN 2 change on a synthetic card answering every protected command
    /// with `answers`.
    fn change_pin2_with(
        answers: Vec<ResponseApdu>,
    ) -> (
        Result<ManageOutcome, CardManagementFailure>,
        PlainFront<OrganizationalCard>,
    ) {
        organization_change_pin2(
            pin2_card(answers),
            SYNTHETIC_PIN2.to_vec(),
            SYNTHETIC_NEW_PIN2.to_vec(),
        )
    }

    /// Where the CHANGE REFERENCE DATA stands among the protected commands.
    fn change_position(card: &OrganizationalCard) -> usize {
        card.protected_commands()
            .iter()
            .position(|command| command.get(INS_INDEX) == Some(&INS_CHANGE_REFERENCE_DATA))
            .expect("one CHANGE REFERENCE DATA")
    }

    /// Successes for every protected command before the change, then `word`
    /// as the card's answer to the change.
    fn change_answered(word: StatusWord) -> Vec<ResponseApdu> {
        let (_, card) = change_pin2_with(successes());
        let mut answers = vec![status(StatusWord::Success); change_position(&card.inner)];
        answers.push(status(word));
        answers
    }

    #[test]
    fn pin2_is_changed_inside_df_esign_on_its_own_channel_presented_once_more() {
        let (outcome, card) = change_pin2_with(successes());
        assert_eq!(outcome, Ok(ManageOutcome::Ok));
        assert_eq!(card.inner.credential_commands(), 1);
        assert!(no_verify(&card.inner));
        let commands = card.inner.protected_commands();
        let change = change_position(&card.inner);
        assert_eq!(
            commands
                .get(change - 1)
                .and_then(|command| command.get(INS_INDEX)),
            Some(&INS_SELECT),
            "DF.ESIGN is selected right before the change"
        );
        let carried = |pin: &[u8]| {
            commands[change]
                .windows(pin.len())
                .any(|window| window == pin)
        };
        assert!(
            carried(SYNTHETIC_PIN2),
            "the change carries the current PIN 2"
        );
        assert!(
            carried(SYNTHETIC_NEW_PIN2),
            "the change carries the new PIN 2"
        );
    }

    #[test]
    fn a_wrong_current_pin2_in_the_change_reports_the_count() {
        let (outcome, _) = change_pin2_with(change_answered(retries(AFTER_TWO)));
        assert_eq!(
            outcome,
            Ok(ManageOutcome::WrongCredential {
                retries_left: PinRetries::from_nibble(AFTER_TWO).expect("counter value")
            })
        );
    }

    #[test]
    fn a_blocked_answer_to_the_pin2_change_is_the_card_s_word() {
        let (outcome, _) = change_pin2_with(change_answered(StatusWord::AuthenticationBlocked));
        assert_eq!(outcome, Ok(ManageOutcome::Locked));
    }

    #[test]
    fn a_wrong_current_pin2_at_the_handshake_reports_the_count() {
        let (outcome, card) = organization_change_pin2(
            scripted(
                Script::mse(&[StatusWord::Success, StatusWord::Success])
                    .then_general_authenticate(&[retries(AFTER_ONE)]),
            ),
            SYNTHETIC_PIN2.to_vec(),
            SYNTHETIC_NEW_PIN2.to_vec(),
        );
        assert_eq!(
            outcome,
            Ok(ManageOutcome::WrongCredential {
                retries_left: PinRetries::from_nibble(AFTER_ONE).expect("counter value")
            })
        );
        assert_eq!(card.sent(INS_GENERAL_AUTHENTICATE), 1);
    }

    #[test]
    fn a_blocked_pin2_at_the_handshake_is_the_card_s_word() {
        let (outcome, card) = organization_change_pin2(
            scripted(Script::mse(&[StatusWord::Success, retries(0)])),
            SYNTHETIC_PIN2.to_vec(),
            SYNTHETIC_NEW_PIN2.to_vec(),
        );
        assert_eq!(outcome, Ok(ManageOutcome::Locked));
        assert_eq!(card.sent(INS_GENERAL_AUTHENTICATE), 0);
    }

    #[test]
    fn a_pin2_change_below_the_floor_never_opens_the_channel() {
        let (outcome, card) = organization_change_pin2(
            scripted(Script::mse(&[StatusWord::Success, retries(1)])),
            SYNTHETIC_PIN2.to_vec(),
            SYNTHETIC_NEW_PIN2.to_vec(),
        );
        assert_eq!(outcome, Err(CardManagementFailure::SafetyRefused));
        assert_eq!(card.sent(INS_GENERAL_AUTHENTICATE), 0);
    }

    #[test]
    fn a_malformed_pin2_entry_reaches_no_card() {
        let (outcome, card) = organization_change_pin2(
            scripted(Script::default()),
            SYNTHETIC_PIN2.to_vec(),
            TOO_SHORT_PIN.to_vec(),
        );
        assert_eq!(outcome, Err(CardManagementFailure::InvalidCredential));
        assert!(card.plain.is_empty());
    }

    #[test]
    fn a_blocked_pin_is_set_on_the_puk_channel_with_only_the_new_pin() {
        for (pin, new_pin) in [
            (ManagedPin::Pin1, SYNTHETIC_NEW_PIN1),
            (ManagedPin::Pin2, SYNTHETIC_NEW_PIN2),
        ] {
            let (outcome, card) = organization_reset_pin(
                puk_card(successes()),
                pin,
                SYNTHETIC_PUK.to_vec(),
                new_pin.to_vec(),
            );
            assert_eq!(outcome, Ok(ManageOutcome::Ok));
            assert!(no_verify(&card.inner), "the PUK is not presented again");
            let reset = card
                .inner
                .protected_commands()
                .iter()
                .find(|command| command.get(INS_INDEX) == Some(&INS_RESET_RETRY_COUNTER))
                .expect("one RESET RETRY COUNTER");
            assert!(
                reset.windows(new_pin.len()).any(|window| window == new_pin),
                "the reset carries the new PIN"
            );
            assert!(
                !reset
                    .windows(SYNTHETIC_PUK.len())
                    .any(|window| window == SYNTHETIC_PUK),
                "the reset does not carry the PUK"
            );
        }
    }

    #[test]
    fn pin2_is_reset_inside_df_esign() {
        let (_, card) = organization_reset_pin(
            puk_card(successes()),
            ManagedPin::Pin2,
            SYNTHETIC_PUK.to_vec(),
            SYNTHETIC_NEW_PIN2.to_vec(),
        );
        let commands = card.inner.protected_commands();
        let reset = commands
            .iter()
            .position(|command| command.get(INS_INDEX) == Some(&INS_RESET_RETRY_COUNTER))
            .expect("one RESET RETRY COUNTER");
        assert_eq!(
            commands
                .get(reset - 1)
                .and_then(|command| command.get(INS_INDEX)),
            Some(&INS_SELECT),
            "DF.ESIGN is selected right before the reset"
        );
    }
}
