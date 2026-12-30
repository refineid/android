// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! One-shot contactless card operations behind the PACE secure channel.
//!
//! Each operation owns one raw ISO-DEP transport for its whole lifetime:
//! it runs the PACE handshake with a citizen card's card access number,
//! wraps the transport in secure messaging, selects the PKCS#15
//! application, and performs exactly one logical operation before
//! returning the exchange to the JNI border. No channel state survives
//! the call; the next operation runs PACE again. The secure-messaging
//! layer is itself a card transport, so the reviewed public operations
//! run unchanged above it (FINEID S4-2; BSI TR-03110).

use std::sync::Mutex;

use refineid_apdu::{CardTransport, TransportOutcome};
use refineid_card_ops::document::{IssuerPath, LeafSlot};
use refineid_cms::x509::OwnedCert;
use refineid_pace::{
    Can, OpenedByCan, PaceError, PaceSession, SmTransport, UnvalidatedCan, read_card_access,
    run_pace,
};
use refineid_pkcs15::{CertSlot, Pkcs15Error, Pkcs15Ops};
use refineid_x509::UnvalidatedCertificate;

use crate::authentication_signer::{
    AuthenticationSignFailure, AuthenticationSignature, AuthenticationSigningAlgorithm,
    AuthenticationSigningInput, authenticate_and_sign, verify_authentication_pin,
};
use crate::card_certificate::{
    CardCertificate, CertificateReadFailure, DiscoveredQualifiedCert, IntermediateCaCertificate,
    RootCaCertificate, map_pkcs15_error, read_authentication_certificate_with_discovery,
    read_qualified_certificate, read_qualified_certificate_with_discovery,
};
use crate::card_management::{
    CardManagementFailure, CredentialHealthAnswer, InitialProbe, PinLengthsRead, PinManageOp,
    RegistrationStatus, activate_card, manage_pin, probe_health_on_channel,
};
use crate::citizen_issuers::{CitizenIssuerCache, current_ca, select_pair};
use crate::organization_card::{
    CardClassificationFailure, ContactlessCardKind, classify_contactless_card,
};
use crate::pin_status::{PinPreflight, PinPreflightFailure, probe_pin_preflight};
use crate::qualified_signer::{
    QualifiedCertificateSource, QualifiedSignFailure, QualifiedSignature,
    QualifiedSigningAlgorithm, QualifiedSigningInput, qualified_sign,
};
use crate::travel::{Guarded, PassportReader};
use refineid_auth::{
    ActivationReport, ActivationScheme, CardActivationNeeds, ManageOutcome, PinSlot,
    UnvalidatedSecret,
};

/// Coarse failures of the secure-channel front door, before any
/// operation-specific vocabulary applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SecureChannelFailure {
    /// Card left the field during the handshake.
    CardUnavailable,
    /// The card refused the handshake; almost always a wrong CAN.
    PaceRejected,
    /// The exchange failed, desynchronized, or left state uncertain.
    Transport,
    /// A local shape or facility failure that never touched the card.
    Bridge,
    /// EF.CardAccess names an organization card, which has no CAN; the CAN
    /// was not named to it.
    OrganizationCard,
    /// EF.CardAccess names neither kind of card; no password was named to it.
    UnknownCard,
}

/// Which physical contactless transport owns a retained PACE session.
///
/// Phone NFC and USB CCID contactless readers keep independent slots so
/// opening, using, or closing one transport never invalidates the other
/// (`refineid-android#82`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ContactlessSessionOwner {
    /// Phone NFC (`IsoDep`) contactless transport.
    Nfc,
    /// USB CCID contactless reader (`CcidUsbSession`) transport.
    UsbCcid,
}

pub(crate) const SESSION_OWNER_NONE: i32 = -1;
pub(crate) const SESSION_OWNER_NFC: i32 = 0;
pub(crate) const SESSION_OWNER_USB_CCID: i32 = 1;

impl ContactlessSessionOwner {
    pub(crate) const fn from_wire(value: i32) -> Option<Self> {
        match value {
            SESSION_OWNER_NFC => Some(Self::Nfc),
            SESSION_OWNER_USB_CCID => Some(Self::UsbCcid),
            _ => None,
        }
    }
}

/// Independent held-session slots keyed by physical transport owner.
struct HeldSessions<S> {
    nfc: Option<S>,
    usb_ccid: Option<S>,
}

impl<S> HeldSessions<S> {
    const fn new() -> Self {
        Self {
            nfc: None,
            usb_ccid: None,
        }
    }

    fn slot_mut(&mut self, owner: ContactlessSessionOwner) -> &mut Option<S> {
        match owner {
            ContactlessSessionOwner::Nfc => &mut self.nfc,
            ContactlessSessionOwner::UsbCcid => &mut self.usb_ccid,
        }
    }

    fn store(&mut self, owner: ContactlessSessionOwner, session: S) {
        *self.slot_mut(owner) = Some(session);
    }

    fn take(&mut self, owner: ContactlessSessionOwner) -> Option<S> {
        self.slot_mut(owner).take()
    }

    fn clear(&mut self, owner: ContactlessSessionOwner) {
        *self.slot_mut(owner) = None;
    }
}

/// Only the next operation on the still-open field may reuse its leaf.
/// Closing, replacing or consuming the session drops the observation.
struct HeldCanSession {
    pace: PaceSession<OpenedByCan>,
    authentication: Option<CardCertificate>,
}

/// The host halves of live contactless secure-messaging sessions: the PACE
/// keys and the send-sequence counters, held between JNI calls for as long
/// as each transport keeps its RF field up. Phone NFC and USB CCID occupy
/// separate slots so closing or reconnecting one transport never clears the
/// other's live session.
static HELD_SESSIONS: Mutex<HeldSessions<HeldCanSession>> = Mutex::new(HeldSessions::new());

/// Adopt the live session for reuse by the next operation on `owner`'s
/// transport. A poisoned lock silently drops the session: the next operation
/// finds no session and the holder reconnects, which is the safe outcome.
fn store_held_session(owner: ContactlessSessionOwner, session: HeldCanSession) {
    if let Ok(mut slots) = HELD_SESSIONS.lock() {
        slots.store(owner, session);
    }
}

/// Take `owner`'s live session, leaving its slot empty. The caller either
/// rebuilds the channel and stores the advanced session back, or lets it
/// drop and the keys with it.
fn take_held_session(owner: ContactlessSessionOwner) -> Option<HeldCanSession> {
    HELD_SESSIONS
        .lock()
        .ok()
        .and_then(|mut slots| slots.take(owner))
}

/// Drop `owner`'s held session and the keys with it, leaving every other
/// transport's session untouched. Idempotent: closing an already-closed
/// slot is a no-op.
pub(crate) fn contactless_close(owner: ContactlessSessionOwner) {
    if let Ok(mut slots) = HELD_SESSIONS.lock() {
        slots.clear(owner);
    }
}

/// The root CA selected for the current card presence.
static LAST_READ_ROOT_CA: Mutex<Option<RootCaCertificate>> = Mutex::new(None);

/// The issuing CA selected for the current card presence.
static LAST_READ_INTERMEDIATE_CA: Mutex<Option<IntermediateCaCertificate>> = Mutex::new(None);

pub(crate) fn get_last_read_root_ca() -> Option<RootCaCertificate> {
    LAST_READ_ROOT_CA
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
}

pub(crate) fn set_last_read_root_ca(cert: Option<RootCaCertificate>) {
    if let Ok(mut guard) = LAST_READ_ROOT_CA.lock() {
        *guard = cert;
    }
}

pub(crate) fn get_last_read_intermediate_ca() -> Option<IntermediateCaCertificate> {
    LAST_READ_INTERMEDIATE_CA
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
}

pub(crate) fn set_last_read_intermediate_ca(cert: Option<IntermediateCaCertificate>) {
    if let Ok(mut guard) = LAST_READ_INTERMEDIATE_CA.lock() {
        *guard = cert;
    }
}

pub(crate) fn clear_last_read_ca_certificates() {
    set_last_read_root_ca(None);
    set_last_read_intermediate_ca(None);
}

/// Discover on-card CA certificates chaining `leaf` via core's shared
/// `EF.ODF`/`EF.CDF` + fixed-slot fallback (`IssuerPath::discover`), restore
/// the PKCS#15 application, and publish the direct issuing intermediate CA
/// (the first element of `IssuerPath::intermediates`, matching FINEID's
/// 3-tier hierarchy) and terminating root CA for this card presence.
///
/// Clears the in-memory CA cache up front and publishes discovered entries
/// only after PKCS#15 re-selection succeeds, so neither a prior card's CAs nor
/// a failed open can leak into the process-wide getters. Absent or malformed
/// optional CA files are skipped by `IssuerPath::discover`; fatal transport or
/// outcome errors propagate immediately so no further protected commands go
/// out.
pub(crate) fn read_on_card_ca_certificates<T: CardTransport + Pkcs15Ops>(
    secure: &mut T,
    leaf: &OwnedCert,
) -> Result<(), CertificateReadFailure> {
    clear_last_read_ca_certificates();
    let path = restore_after_discovery(secure, leaf, None)?;
    publish_issuers(&path);
    Ok(())
}

fn restore_after_discovery<T: CardTransport>(
    secure: &mut T,
    leaf: &OwnedCert,
    fixed: Option<IssuerPath>,
) -> Result<IssuerPath, CertificateReadFailure> {
    let path = match fixed {
        Some(path) => path,
        None => IssuerPath::discover(secure, leaf, LeafSlot::Authentication, &[])
            .map_err(map_pkcs15_error)?,
    };
    // Fixed files are under the MF and directory discovery can also leave
    // PKCS#15. Restore it even when no CAs are present (e.g. EstEID 2025).
    secure
        .select_pkcs15_application()
        .map_err(map_pkcs15_error)?;
    Ok(path)
}

/// Only a confirmed Finnish citizen profile on built-in NFC can use this
/// shortcut. The authentication read selected PKCS#15 and the activation
/// probes do not leave it, so a cache hit needs no further card commands.
fn registration_issuers<T: CardTransport>(
    secure: &mut T,
    leaf: &OwnedCert,
    owner: ContactlessSessionOwner,
    scheme: refineid_auth::PinReferenceScheme,
    cache: Option<&CitizenIssuerCache>,
) -> Result<IssuerPath, CertificateReadFailure> {
    if owner != ContactlessSessionOwner::Nfc || scheme != refineid_auth::PinReferenceScheme::Citizen
    {
        return restore_after_discovery(secure, leaf, None);
    }
    if let Some(path) = cache.and_then(|cache| cache.load(leaf)) {
        return Ok(path);
    }
    let fixed = citizen_issuers(secure, leaf)?;
    let path = restore_after_discovery(secure, leaf, fixed)?;
    if let Some(cache) = cache {
        cache.stage(leaf, &path);
    }
    Ok(path)
}

/// A cross-signed CA can verify the leaf but lead to a missing root.
/// Only a complete, current fixed pair can replace the directory search.
fn citizen_issuers<T: CardTransport>(
    secure: &mut T,
    leaf: &OwnedCert,
) -> Result<Option<IssuerPath>, CertificateReadFailure> {
    let Some(now) = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
    else {
        return Ok(None);
    };
    let mut candidates = Vec::new();
    for slot in [CertSlot::IssuingCaEcc, CertSlot::RootCa] {
        let raw = match secure.read_certificate(slot) {
            Ok(raw) => raw,
            Err(error @ (Pkcs15Error::Outcome(_) | Pkcs15Error::Transport(_))) => {
                return Err(map_pkcs15_error(error));
            }
            Err(_) => return Ok(None),
        };
        let Ok(candidate) = OwnedCert::from_der(raw.as_bytes()) else {
            return Ok(None);
        };
        if !current_ca(&candidate, now) {
            return Ok(None);
        }
        candidates.push(candidate);
    }
    Ok(select_pair(leaf, &candidates))
}

fn publish_issuers(path: &IssuerPath) {
    let root_ca = path
        .complete()
        .and_then(|(root, _)| RootCaCertificate::from_owned(root.clone()).ok());
    let intermediate_ca = path
        .intermediates()
        .first()
        .and_then(|ca| IntermediateCaCertificate::from_owned(ca.clone()).ok());
    set_last_read_root_ca(root_ca);
    set_last_read_intermediate_ca(intermediate_ca);
}

/// The command of a CA certificate read that the card answered last.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CaReadStep {
    SelectMf,
    SelectFile,
    ReadBinary,
    /// The bytes read are not a certificate this core admits.
    Certificate,
}

/// What the card answered to the read of one on-card CA certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CaReadAnswer {
    NotAsked,
    Read,
    /// A step ended with the card's status word.
    Refused {
        step: CaReadStep,
        status: u16,
    },
    /// A step ended without a status word: transport, empty or malformed data.
    Failed {
        step: CaReadStep,
    },
}

/// The answers to the last unconditional read of EF.4334 and EF.4336, in
/// that order.
static LAST_CA_READ_ANSWERS: Mutex<[CaReadAnswer; CA_SLOT_COUNT]> =
    Mutex::new([CaReadAnswer::NotAsked; CA_SLOT_COUNT]);

/// The two on-card CA certificates: the root (EF.4334) and the issuing CA (EF.4336).
pub(crate) const CA_SLOT_COUNT: usize = 2;
const ROOT_CA_ANSWER_INDEX: usize = 0;
const ISSUING_CA_ANSWER_INDEX: usize = 1;

pub(crate) fn last_ca_read_answers() -> [CaReadAnswer; CA_SLOT_COUNT] {
    LAST_CA_READ_ANSWERS
        .lock()
        .map_or([CaReadAnswer::NotAsked; CA_SLOT_COUNT], |guard| *guard)
}

fn set_last_ca_read_answers(answers: [CaReadAnswer; CA_SLOT_COUNT]) {
    if let Ok(mut guard) = LAST_CA_READ_ANSWERS.lock() {
        *guard = answers;
    }
}

fn ca_step_answer<E>(step: CaReadStep, error: &Pkcs15Error<E>) -> CaReadAnswer {
    match error {
        Pkcs15Error::Status(status) => CaReadAnswer::Refused {
            step,
            status: status.as_u16(),
        },
        _ => CaReadAnswer::Failed { step },
    }
}

/// One CA certificate under the MF, step by step so a refusal names its
/// command: SELECT MF, SELECT of the file, READ BINARY.
fn read_ca_slot<T: CardTransport + Pkcs15Ops>(
    secure: &mut T,
    slot: CertSlot,
) -> Result<UnvalidatedCertificate, CaReadAnswer> {
    secure
        .select_mf()
        .map_err(|error| ca_step_answer(CaReadStep::SelectMf, &error))?;
    secure
        .select_ef(slot.fid())
        .map_err(|error| ca_step_answer(CaReadStep::SelectFile, &error))?;
    secure
        .read_binary_der_object(slot.label())
        .map(UnvalidatedCertificate::new)
        .map_err(|error| ca_step_answer(CaReadStep::ReadBinary, &error))
}

/// Read EF.4334 and EF.4336 whatever is cached, keep each that parses as a
/// CA certificate as the last read, and record and return what the card
/// answered, root first. Used where the caller knows the cache holds no
/// chain for the card at hand.
pub(crate) fn refresh_on_card_ca_certificates<T: CardTransport + Pkcs15Ops>(
    secure: &mut T,
) -> [CaReadAnswer; CA_SLOT_COUNT] {
    let root = match read_ca_slot(secure, CertSlot::RootCa) {
        Ok(cert) => match RootCaCertificate::from_unvalidated(cert) {
            Ok(root_ca) => {
                set_last_read_root_ca(Some(root_ca));
                CaReadAnswer::Read
            }
            Err(_) => CaReadAnswer::Failed {
                step: CaReadStep::Certificate,
            },
        },
        Err(answer) => answer,
    };
    let issuing = match read_ca_slot(secure, CertSlot::IssuingCaEcc) {
        Ok(cert) => match IntermediateCaCertificate::from_unvalidated(cert) {
            Ok(issuing_ca) => {
                set_last_read_intermediate_ca(Some(issuing_ca));
                CaReadAnswer::Read
            }
            Err(_) => CaReadAnswer::Failed {
                step: CaReadStep::Certificate,
            },
        },
        Err(answer) => answer,
    };
    let mut answers = [CaReadAnswer::NotAsked; CA_SLOT_COUNT];
    answers[ROOT_CA_ANSWER_INDEX] = root;
    answers[ISSUING_CA_ANSWER_INDEX] = issuing;
    set_last_ca_read_answers(answers);
    answers
}

pub(crate) enum ContactlessOpenOutcome {
    Passport(Vec<u8>),
    Ready(CardCertificate, PinPreflight),
    /// The card still awaits activation: its scheme, and which PINs. Its
    /// certificate is read for the scheme alone and is not returned.
    ActivationRequired(ActivationScheme, CardActivationNeeds),
    Failure(CertificateReadFailure),
}

/// The authentication read selects its own application. Confirm
/// activation on that channel before discovering an issuer or returning
/// an identity. A failed probe cannot establish activation.
fn open_registration<T: CardTransport>(
    secure: &mut T,
    progress: impl FnMut(refineid_pkcs15::CertificateProgress),
    passport: impl FnOnce(&mut T) -> Option<Vec<u8>>,
) -> ContactlessOpenOutcome {
    let certificate = match read_authentication_certificate_with_discovery(secure, false, progress)
    {
        Ok(certificate) => certificate,
        // A missing eID application can leave the authenticated channel
        // usable for a TD3 passport. Never fall back after finding a leaf.
        Err(CertificateReadFailure::Rejected) => {
            return passport(secure).map_or(
                ContactlessOpenOutcome::Failure(CertificateReadFailure::Rejected),
                ContactlessOpenOutcome::Passport,
            );
        }
        Err(failure) => return ContactlessOpenOutcome::Failure(failure),
    };
    let status =
        InitialProbe::read(secure).and_then(|probe| probe.registration(secure, &certificate));
    let preflight = match status {
        Ok(RegistrationStatus::Confirmed(preflight)) => preflight,
        Ok(RegistrationStatus::ActivationRequired(scheme, needs)) => {
            return ContactlessOpenOutcome::ActivationRequired(scheme, needs);
        }
        Err(refineid_auth::AuthError::ActivationUnconfirmed) => {
            return ContactlessOpenOutcome::Failure(CertificateReadFailure::Rejected);
        }
        Err(error) => {
            return ContactlessOpenOutcome::Failure(open_preflight_failure(
                crate::pin_status::map_auth_error(error),
            ));
        }
    };
    ContactlessOpenOutcome::Ready(certificate, preflight)
}

/// The persistent-session opener. One PACE handshake, then the PKCS#15
/// selection, authentication-certificate read, and counter-safe PIN1
/// preflight inside the same secure-messaging session. On full success the
/// live secure-messaging session (keys and send-sequence counter) is
/// retained, so the operation that follows reuses this channel instead of
/// running PACE a second time. A failed open retains nothing and the holder
/// reconnects.
pub(crate) fn contactless_connect<T: CardTransport>(
    owner: ContactlessSessionOwner,
    transport: T,
    can_bytes: Vec<u8>,
    reader: Option<&PassportReader>,
    issuer_cache: Option<&CitizenIssuerCache>,
    progress: impl FnMut(refineid_pkcs15::CertificateProgress),
) -> (ContactlessOpenOutcome, T) {
    // A fresh connect supersedes any session a prior card left behind on this transport.
    contactless_close(owner);
    // Guard the underlying transport before PACE, through registration and
    // every protected read. Ordinary opens have no foreground observer.
    let live = || reader.is_none_or(PassportReader::live);
    let transport = Guarded::new(transport, live);
    let mut issuers = None;
    let (outcome, transport, session) = match open_secure_channel(transport, can_bytes) {
        Ok(mut secure) => {
            let mut outcome = open_registration(&mut secure, progress, |channel| {
                reader.and_then(|r| r.passport(channel))
            });
            if let ContactlessOpenOutcome::Ready(certificate, preflight) = &outcome {
                match registration_issuers(
                    &mut secure,
                    certificate.certificate(),
                    owner,
                    preflight.scheme,
                    issuer_cache,
                ) {
                    Ok(path) => issuers = Some(path),
                    Err(failure) => outcome = ContactlessOpenOutcome::Failure(failure),
                }
            }
            let (transport, session) = secure.into_parts();
            (outcome, transport, session)
        }
        Err((transport, failure)) => (
            ContactlessOpenOutcome::Failure(certificate_channel_failure(failure)),
            transport,
            None,
        ),
    };

    let transport = transport.into_inner();
    if !live() {
        if let ContactlessOpenOutcome::Passport(mut bytes) = outcome {
            bytes.fill(0);
        }
        return (
            ContactlessOpenOutcome::Failure(CertificateReadFailure::CardUnavailable),
            transport,
        );
    }

    // A cached pair never becomes visible through NativeCardCa before the
    // foreground observer has confirmed that this open is still current.
    if let Some(path) = issuers {
        publish_issuers(&path);
    }
    if let Some(pace) = session {
        let authentication = match &outcome {
            ContactlessOpenOutcome::Ready(leaf, _) => Some(leaf.clone()),
            ContactlessOpenOutcome::ActivationRequired(..) => None,
            ContactlessOpenOutcome::Passport(_) | ContactlessOpenOutcome::Failure(_) => {
                return (outcome, transport);
            }
        };
        store_held_session(
            owner,
            HeldCanSession {
                pace,
                authentication,
            },
        );
    }
    (outcome, transport)
}

/// One authentication signature inside `channel`. The PIN1 is zeroized on
/// every path that stops before the reviewed signer consumes it.
pub(crate) fn contactless_authenticate_and_sign<T: CardTransport>(
    transport: T,
    channel: ContactlessChannel,
    algorithm: AuthenticationSigningAlgorithm,
    mut pin_bytes: Vec<u8>,
    input: AuthenticationSigningInput<'_>,
) -> (
    Result<AuthenticationSignature, AuthenticationSignFailure>,
    T,
) {
    match open_contactless_channel(transport, channel) {
        Ok(mut open) => {
            let result = authenticate_and_sign(&mut open.secure, algorithm, pin_bytes, input);
            (result, close_contactless_channel(open))
        }
        Err((failure, transport)) => {
            pin_bytes.fill(0);
            let failure = match failure {
                ChannelOpenFailure::Handshake(failure) => sign_channel_failure(failure),
                ChannelOpenFailure::NoHeldSession => AuthenticationSignFailure::CardUnavailable,
                ChannelOpenFailure::Selection(error) => sign_selection_failure(error),
            };
            (Err(failure), transport)
        }
    }
}

/// Verify PIN1 on `owner`'s retained secure channel and preserve its
/// advanced state when secure messaging remained synchronized.
pub(crate) fn contactless_verify_pin1_on_session<T: CardTransport>(
    owner: ContactlessSessionOwner,
    transport: T,
    mut pin_bytes: Vec<u8>,
) -> (Result<(), AuthenticationSignFailure>, T) {
    let Some(session) = take_held_session(owner) else {
        pin_bytes.fill(0);
        return (Err(AuthenticationSignFailure::CardUnavailable), transport);
    };
    let mut secure = SmTransport::new(transport, session.pace);
    if let Err(error) = secure.select_pkcs15_application() {
        pin_bytes.fill(0);
        return (
            Err(sign_selection_failure(error)),
            secure
                .into_inner()
                .unwrap_or_else(refineid_pace::PoisonedTransport::into_transport_for_reset),
        );
    }
    let result = verify_authentication_pin(&mut secure, pin_bytes);
    let (transport, session) = secure.into_parts();
    if let Some(session) = session {
        store_held_session(
            owner,
            HeldCanSession {
                pace: session,
                authentication: None,
            },
        );
    }
    (result, transport)
}

/// Serve the qualified-certificate read across the PACE secure channel.
/// Secure messaging is itself a card transport, so the reviewed
/// EF.4332 read runs unchanged above it, exactly as on the wired path.
impl<T: CardTransport> QualifiedCertificateSource for SmTransport<T, OpenedByCan> {
    fn read_qualified_certificate_for_signing(
        &mut self,
    ) -> Result<CardCertificate, CertificateReadFailure> {
        read_qualified_certificate(self)
    }

    fn read_qualified_certificate_for_signing_with_discovery(
        &mut self,
    ) -> Result<DiscoveredQualifiedCert, CertificateReadFailure> {
        read_qualified_certificate_with_discovery(self, false)
    }
}

/// The qualified-certificate read inside `channel`. The read leaves
/// EF.4332 selected; the next operation re-selects the PKCS#15
/// application, so no authentication context has to be restored here.
pub(crate) fn contactless_read_qualified_certificate<T: CardTransport>(
    transport: T,
    channel: ContactlessChannel,
) -> (Result<CardCertificate, CertificateReadFailure>, T) {
    match open_for(transport, channel, ChannelUse::QualifiedFile) {
        Ok(mut open) => {
            let result = read_qualified_certificate(&mut open.secure);
            (result, close_contactless_channel(open))
        }
        Err((failure, transport)) => {
            let failure = match failure {
                ChannelOpenFailure::Handshake(failure) => certificate_channel_failure(failure),
                ChannelOpenFailure::NoHeldSession => CertificateReadFailure::CardUnavailable,
                ChannelOpenFailure::Selection(error) => map_pkcs15_error(error),
            };
            (Err(failure), transport)
        }
    }
}

/// The counter-safe PIN2 preflight inside `channel`. The session CAN was
/// proven at connect, so a channel refusal here folds to a transport
/// anomaly, not a CAN fault.
pub(crate) fn contactless_probe_pin2<T: CardTransport>(
    transport: T,
    channel: ContactlessChannel,
) -> (Result<PinPreflight, PinPreflightFailure>, T) {
    match open_contactless_channel(transport, channel) {
        Ok(mut open) => {
            let result = probe_pin_preflight(&mut open.secure, PinSlot::Pin2);
            (result, close_contactless_channel(open))
        }
        Err((failure, transport)) => {
            let failure = match failure {
                ChannelOpenFailure::Handshake(failure) => pin2_channel_failure(failure),
                ChannelOpenFailure::NoHeldSession => PinPreflightFailure::CardUnavailable,
                ChannelOpenFailure::Selection(error) => pin2_selection_failure(error),
            };
            (Err(failure), transport)
        }
    }
}

/// One qualified signature inside `channel`. The PIN2 is zeroized on
/// every path that stops before the reviewed signer consumes it.
pub(crate) fn contactless_qualified_sign<T: CardTransport>(
    transport: T,
    channel: ContactlessChannel,
    algorithm: QualifiedSigningAlgorithm,
    pin_input: UnvalidatedSecret,
    input: QualifiedSigningInput<'_>,
    expected_certificate: &OwnedCert,
) -> (Result<QualifiedSignature, QualifiedSignFailure>, T) {
    match open_contactless_channel(transport, channel) {
        Ok(mut open) => {
            let result = qualified_sign(
                &mut open.secure,
                algorithm,
                pin_input,
                input,
                expected_certificate,
            );
            (result, close_contactless_channel(open))
        }
        Err((failure, transport)) => {
            drop(pin_input);
            let failure = match failure {
                ChannelOpenFailure::Handshake(failure) => qualified_channel_failure(failure),
                ChannelOpenFailure::NoHeldSession => QualifiedSignFailure::CardUnavailable,
                ChannelOpenFailure::Selection(error) => qualified_selection_failure(error),
            };
            (Err(failure), transport)
        }
    }
}

/// The secure channel one contactless operation runs in.
pub(crate) enum ContactlessChannel {
    /// A fresh PACE handshake with this card access number, dropped after
    /// the operation.
    Pace(Vec<u8>),
    /// The session a prior `contactless_connect` left open for this
    /// transport owner, kept for the next operation under the same field.
    HeldSession(ContactlessSessionOwner),
}

/// A card access number not consumed by a handshake is wiped with the
/// channel.
impl Drop for ContactlessChannel {
    fn drop(&mut self) {
        if let Self::Pace(can_bytes) = self {
            can_bytes.fill(0);
        }
    }
}

/// Which PIN a change or unblock sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ManagedPin {
    Pin1,
    Pin2,
}

/// An open contactless channel, selected on the PKCS#15 application, and
/// the owner whose slot keeps its session after the operation.
struct OpenContactlessChannel<T: CardTransport> {
    secure: SmTransport<T, OpenedByCan>,
    session_owner: Option<ContactlessSessionOwner>,
    authentication: Option<CardCertificate>,
}

/// The error of the secure-messaging transport over `T`.
type SecureTransportError<T> = <SmTransport<T, OpenedByCan> as CardTransport>::Error;

/// Why a contactless channel did not open; each operation maps it onto
/// its own failure vocabulary.
enum ChannelOpenFailure<E> {
    /// The PACE handshake failed.
    Handshake(SecureChannelFailure),
    /// No session is held: never connected, or the field dropped.
    NoHeldSession,
    /// The PKCS#15 re-select inside the channel failed.
    Selection(Pkcs15Error<E>),
}

enum ChannelUse {
    Credential,
    Health,
    QualifiedFile,
}

impl ChannelUse {
    fn select<T: CardTransport>(
        self,
        secure: &mut T,
        owner: Option<ContactlessSessionOwner>,
        just_registered: bool,
    ) -> Result<(), Pkcs15Error<T::Error>> {
        if owner == Some(ContactlessSessionOwner::Nfc) {
            match self {
                // Issuer discovery restored PKCS#15 before releasing this
                // channel. Only the first consumer sees the observed leaf.
                Self::Health if just_registered => return Ok(()),
                // The signature slot starts by selecting MF and eSign.
                Self::QualifiedFile => return Ok(()),
                Self::Credential | Self::Health => {}
            }
        }
        secure.select_pkcs15_application()
    }
}

fn open_contactless_channel<T: CardTransport>(
    transport: T,
    channel: ContactlessChannel,
) -> Result<OpenContactlessChannel<T>, (ChannelOpenFailure<SecureTransportError<T>>, T)> {
    open_for(transport, channel, ChannelUse::Credential)
}

/// Open `channel` and establish the operation's file context inside it. Every
/// command of the operation then runs inside secure messaging: a card
/// opened under PACE refuses a plain command and ends its channel. A
/// failed re-select drops a held session so the holder reconnects. On
/// failure the transport is handed back so the JNI border can inspect it.
fn open_for<T: CardTransport>(
    transport: T,
    channel: ContactlessChannel,
    purpose: ChannelUse,
) -> Result<OpenContactlessChannel<T>, (ChannelOpenFailure<SecureTransportError<T>>, T)> {
    let mut channel = channel;
    let (mut secure, session_owner, authentication) = match &mut channel {
        ContactlessChannel::Pace(can_bytes) => {
            match open_secure_channel(transport, core::mem::take(can_bytes)) {
                Ok(secure) => (secure, None, None),
                Err((transport, failure)) => {
                    return Err((ChannelOpenFailure::Handshake(failure), transport));
                }
            }
        }
        ContactlessChannel::HeldSession(owner) => {
            let owner = *owner;
            let Some(session) = take_held_session(owner) else {
                return Err((ChannelOpenFailure::NoHeldSession, transport));
            };
            (
                SmTransport::new(transport, session.pace),
                Some(owner),
                session.authentication,
            )
        }
    };
    match purpose.select(&mut secure, session_owner, authentication.is_some()) {
        Ok(()) => Ok(OpenContactlessChannel {
            secure,
            session_owner,
            authentication,
        }),
        Err(error) => Err((
            ChannelOpenFailure::Selection(error),
            secure
                .into_inner()
                .unwrap_or_else(refineid_pace::PoisonedTransport::into_transport_for_reset),
        )),
    }
}

/// End the operation: keep a held session for the next operation under
/// the same field when secure messaging remained synchronized, drop a
/// one-shot one, and hand the transport back.
fn close_contactless_channel<T: CardTransport>(channel: OpenContactlessChannel<T>) -> T {
    let (transport, session) = channel.secure.into_parts();
    if let (Some(owner), Some(session)) = (channel.session_owner, session) {
        store_held_session(
            owner,
            HeldCanSession {
                pace: session,
                authentication: None,
            },
        );
    }
    transport
}

/// A channel that did not open, in the management vocabulary.
fn management_open_failure<E>(failure: ChannelOpenFailure<E>) -> CardManagementFailure {
    match failure {
        ChannelOpenFailure::Handshake(failure) => management_channel_failure(failure),
        ChannelOpenFailure::NoHeldSession => CardManagementFailure::CardUnavailable,
        ChannelOpenFailure::Selection(error) => management_selection_failure(error),
    }
}

/// The credential health probe inside `channel`, with the card's PIN and
/// PUK lengths when `lengths_read` asks for them.
pub(crate) fn contactless_probe_credential_health<T: CardTransport>(
    transport: T,
    channel: ContactlessChannel,
    lengths_read: PinLengthsRead,
) -> (Result<CredentialHealthAnswer, CardManagementFailure>, T) {
    match open_for(transport, channel, ChannelUse::Health) {
        Ok(mut open) => {
            let result = probe_health_on_channel(
                &mut open.secure,
                lengths_read,
                open.authentication.as_ref(),
            );
            (result, close_contactless_channel(open))
        }
        Err((failure, transport)) => (Err(management_open_failure(failure)), transport),
    }
}

/// Run `op` inside `channel`, presenting `first_bytes` and setting
/// `new_bytes`.
pub(crate) fn contactless_manage_pin<T: CardTransport>(
    transport: T,
    channel: ContactlessChannel,
    op: PinManageOp,
    mut first_bytes: Vec<u8>,
    mut new_bytes: Vec<u8>,
) -> (Result<ManageOutcome, CardManagementFailure>, T) {
    match open_contactless_channel(transport, channel) {
        Ok(mut open) => {
            let result = manage_pin(&mut open.secure, op, first_bytes, new_bytes);
            (result, close_contactless_channel(open))
        }
        Err((failure, transport)) => {
            first_bytes.fill(0);
            new_bytes.fill(0);
            (Err(management_open_failure(failure)), transport)
        }
    }
}

/// Card activation inside `channel`, under the scheme `scheme_byte` names.
pub(crate) fn contactless_activate_card<T: CardTransport>(
    transport: T,
    channel: ContactlessChannel,
    scheme_byte: u8,
    mut code_bytes: Vec<u8>,
    mut new_pin1_bytes: Option<Vec<u8>>,
    mut new_pin2_bytes: Option<Vec<u8>>,
) -> (Result<ActivationReport, CardManagementFailure>, T) {
    match open_contactless_channel(transport, channel) {
        Ok(mut open) => {
            let result = activate_card(
                &mut open.secure,
                scheme_byte,
                code_bytes,
                new_pin1_bytes,
                new_pin2_bytes,
            );
            (result, close_contactless_channel(open))
        }
        Err((failure, transport)) => {
            code_bytes.fill(0);
            for bytes in [new_pin1_bytes.as_mut(), new_pin2_bytes.as_mut()]
                .into_iter()
                .flatten()
            {
                bytes.fill(0);
            }
            (Err(management_open_failure(failure)), transport)
        }
    }
}

/// Reconstruct the typed CAN and run the PACE handshake. On failure the
/// transport is handed back so the JNI border can inspect it.
pub(crate) fn open_secure_channel<T: CardTransport>(
    mut transport: T,
    can_bytes: Vec<u8>,
) -> Result<SmTransport<T, OpenedByCan>, (T, SecureChannelFailure)> {
    let Some(can) = reconstruct_can(can_bytes) else {
        return Err((transport, SecureChannelFailure::Bridge));
    };
    if let Err(failure) = abort_stale_secure_messaging(&mut transport) {
        return Err((transport, failure));
    }
    // The PACE suite and its domain parameter come from EF.CardAccess in
    // the master file, read in plain before the handshake, and so does the
    // card's kind. The CAN is named only to a card that lists a citizen
    // card's suite: an organization card has no CAN reference to take it.
    let card_access = match read_card_access(&mut transport) {
        Ok(card_access) => card_access,
        Err(error) => {
            let failure = map_pace_error(&error);
            return Err((transport, failure));
        }
    };
    match classify_contactless_card(&mut transport, &card_access) {
        Ok(Some(ContactlessCardKind::Personal)) => {}
        Ok(Some(ContactlessCardKind::Organization)) => {
            return Err((transport, SecureChannelFailure::OrganizationCard));
        }
        Ok(None) => {
            return Err((transport, SecureChannelFailure::UnknownCard));
        }
        Err(failure) => {
            let mapped = match failure {
                CardClassificationFailure::CardUnavailable => SecureChannelFailure::CardUnavailable,
                CardClassificationFailure::Transport => SecureChannelFailure::Transport,
                CardClassificationFailure::Bridge => SecureChannelFailure::Bridge,
            };
            return Err((transport, mapped));
        }
    }
    // Every channel here is opened by the CAN, so the PIN commands on it
    // floor on the header-only VERIFY. An organization card's channels carry
    // their own counter record and live in `organization_card`.
    match run_pace(&mut transport, &card_access, &can) {
        Ok(session) => Ok(SmTransport::new(transport, session)),
        Err(error) => {
            let failure = map_pace_error(&error);
            Err((transport, failure))
        }
    }
}

/// Return a connection possibly left inside an earlier secure-messaging
/// session to plain state before the handshake.
///
/// ISO 7816-4 terminates a secure-messaging session when a plain APDU
/// arrives, and the card may reject that terminating command with a
/// status word (observed on the production FINEID card: the first plain
/// command after a completed session is refused, the next is processed
/// in plain). One replay-safe, credential-free SELECT MF absorbs that
/// termination deterministically; its status word is deliberately not
/// interpreted, and only transport-level faults stop the open.
pub(crate) fn abort_stale_secure_messaging<T: CardTransport>(
    transport: &mut T,
) -> Result<(), SecureChannelFailure> {
    match transport.select_mf() {
        Ok(()) | Err(Pkcs15Error::Status(_)) => Ok(()),
        Err(Pkcs15Error::Outcome(TransportOutcome::NoCard | TransportOutcome::ReaderRemoved)) => {
            Err(SecureChannelFailure::CardUnavailable)
        }
        Err(
            Pkcs15Error::Transport(_)
            | Pkcs15Error::Outcome(
                TransportOutcome::TimeoutUnknownState
                | TransportOutcome::CardReset
                | TransportOutcome::ProtocolDesync
                | TransportOutcome::Response(_),
            ),
        ) => Err(SecureChannelFailure::Transport),
        Err(
            Pkcs15Error::Aid(_)
            | Pkcs15Error::Command(_)
            | Pkcs15Error::Empty
            | Pkcs15Error::TooLarge
            | Pkcs15Error::InvalidData(_),
        ) => Err(SecureChannelFailure::Bridge),
    }
}

/// Rebuild the typed CAN from its owned digit bytes; the Kotlin entry
/// gate makes a local shape failure a bridge fault, not a card outcome.
fn reconstruct_can(can_bytes: Vec<u8>) -> Option<Can> {
    let text = match String::from_utf8(can_bytes) {
        Ok(text) => text,
        Err(error) => {
            let mut bytes = error.into_bytes();
            bytes.fill(0);
            return None;
        }
    };
    Can::reconstruct(UnvalidatedCan::from_owned_text(text)).ok()
}

fn map_pace_error<E>(error: &PaceError<E>) -> SecureChannelFailure {
    match error {
        PaceError::Outcome(TransportOutcome::NoCard | TransportOutcome::ReaderRemoved) => {
            SecureChannelFailure::CardUnavailable
        }
        PaceError::Status(_, _) | PaceError::AuthMismatch => SecureChannelFailure::PaceRejected,
        PaceError::Transport(_)
        | PaceError::Outcome(
            TransportOutcome::TimeoutUnknownState
            | TransportOutcome::CardReset
            | TransportOutcome::ProtocolDesync
            | TransportOutcome::Response(_),
        )
        | PaceError::Ber(_)
        | PaceError::UnexpectedResponse(_)
        | PaceError::InvalidPoint
        | PaceError::ReflectedKey => SecureChannelFailure::Transport,
        PaceError::CardAccessRead(error) => card_access_read_failure(error),
        PaceError::CardAccess(_) | PaceError::NoSupportedSuite => SecureChannelFailure::Transport,
        // The PIN and PUK outcomes answer a PIN or PUK password, which
        // this CAN channel never sends.
        PaceError::RetryFloor(_)
        | PaceError::PasswordDeactivated
        | PaceError::WrongPin { .. }
        | PaceError::WrongPuk { .. }
        | PaceError::Encoding
        | PaceError::Random(_) => SecureChannelFailure::Bridge,
    }
}

fn card_access_read_failure<E>(error: &Pkcs15Error<E>) -> SecureChannelFailure {
    match error {
        Pkcs15Error::Outcome(TransportOutcome::NoCard | TransportOutcome::ReaderRemoved) => {
            SecureChannelFailure::CardUnavailable
        }
        Pkcs15Error::Transport(_)
        | Pkcs15Error::Status(_)
        | Pkcs15Error::Empty
        | Pkcs15Error::TooLarge
        | Pkcs15Error::InvalidData(_)
        | Pkcs15Error::Outcome(
            TransportOutcome::TimeoutUnknownState
            | TransportOutcome::CardReset
            | TransportOutcome::ProtocolDesync
            | TransportOutcome::Response(_),
        ) => SecureChannelFailure::Transport,
        Pkcs15Error::Aid(_) | Pkcs15Error::Command(_) => SecureChannelFailure::Bridge,
    }
}

fn certificate_channel_failure(failure: SecureChannelFailure) -> CertificateReadFailure {
    match failure {
        SecureChannelFailure::CardUnavailable => CertificateReadFailure::CardUnavailable,
        SecureChannelFailure::PaceRejected => CertificateReadFailure::PaceRejected,
        SecureChannelFailure::Transport => CertificateReadFailure::Transport,
        SecureChannelFailure::Bridge => CertificateReadFailure::Bridge,
        SecureChannelFailure::OrganizationCard => CertificateReadFailure::OrganizationCard,
        SecureChannelFailure::UnknownCard => CertificateReadFailure::Rejected,
    }
}

/// Preflight failures inside the opened channel fold onto the open
/// reply's shared failure vocabulary.
fn open_preflight_failure(failure: PinPreflightFailure) -> CertificateReadFailure {
    match failure {
        PinPreflightFailure::CardUnavailable => CertificateReadFailure::CardUnavailable,
        PinPreflightFailure::Transport => CertificateReadFailure::Transport,
        PinPreflightFailure::Bridge => CertificateReadFailure::Bridge,
    }
}

fn sign_channel_failure(failure: SecureChannelFailure) -> AuthenticationSignFailure {
    match failure {
        SecureChannelFailure::CardUnavailable => AuthenticationSignFailure::CardUnavailable,
        SecureChannelFailure::PaceRejected => AuthenticationSignFailure::PaceRejected,
        SecureChannelFailure::Transport
        | SecureChannelFailure::OrganizationCard
        | SecureChannelFailure::UnknownCard => AuthenticationSignFailure::Transport,
        SecureChannelFailure::Bridge => AuthenticationSignFailure::Bridge,
    }
}

pub(crate) fn sign_selection_failure<E>(error: Pkcs15Error<E>) -> AuthenticationSignFailure {
    match error {
        Pkcs15Error::Outcome(TransportOutcome::NoCard | TransportOutcome::ReaderRemoved) => {
            AuthenticationSignFailure::CardUnavailable
        }
        Pkcs15Error::Aid(_) | Pkcs15Error::Command(_) => AuthenticationSignFailure::Bridge,
        Pkcs15Error::Status(_)
        | Pkcs15Error::Transport(_)
        | Pkcs15Error::Outcome(_)
        | Pkcs15Error::Empty
        | Pkcs15Error::TooLarge
        | Pkcs15Error::InvalidData(_) => AuthenticationSignFailure::Transport,
    }
}

/// The session CAN was proven at connect, so a PACE refusal on this
/// later probe is a transport anomaly rather than a holder-facing fault.
fn pin2_channel_failure(failure: SecureChannelFailure) -> PinPreflightFailure {
    match failure {
        SecureChannelFailure::CardUnavailable => PinPreflightFailure::CardUnavailable,
        SecureChannelFailure::PaceRejected
        | SecureChannelFailure::Transport
        | SecureChannelFailure::OrganizationCard
        | SecureChannelFailure::UnknownCard => PinPreflightFailure::Transport,
        SecureChannelFailure::Bridge => PinPreflightFailure::Bridge,
    }
}

fn pin2_selection_failure<E>(error: Pkcs15Error<E>) -> PinPreflightFailure {
    match error {
        Pkcs15Error::Outcome(TransportOutcome::NoCard | TransportOutcome::ReaderRemoved) => {
            PinPreflightFailure::CardUnavailable
        }
        Pkcs15Error::Aid(_) | Pkcs15Error::Command(_) => PinPreflightFailure::Bridge,
        Pkcs15Error::Status(_)
        | Pkcs15Error::Transport(_)
        | Pkcs15Error::Outcome(_)
        | Pkcs15Error::Empty
        | Pkcs15Error::TooLarge
        | Pkcs15Error::InvalidData(_) => PinPreflightFailure::Transport,
    }
}

fn management_channel_failure(failure: SecureChannelFailure) -> CardManagementFailure {
    match failure {
        SecureChannelFailure::CardUnavailable => CardManagementFailure::CardUnavailable,
        SecureChannelFailure::PaceRejected => CardManagementFailure::PaceRejected,
        SecureChannelFailure::Transport
        | SecureChannelFailure::OrganizationCard
        | SecureChannelFailure::UnknownCard => CardManagementFailure::TransportError,
        SecureChannelFailure::Bridge => CardManagementFailure::BridgeError,
    }
}

fn management_selection_failure<E>(error: Pkcs15Error<E>) -> CardManagementFailure {
    match error {
        Pkcs15Error::Outcome(TransportOutcome::NoCard | TransportOutcome::ReaderRemoved) => {
            CardManagementFailure::CardUnavailable
        }
        Pkcs15Error::Aid(_) | Pkcs15Error::Command(_) => CardManagementFailure::BridgeError,
        Pkcs15Error::Status(_)
        | Pkcs15Error::Transport(_)
        | Pkcs15Error::Outcome(_)
        | Pkcs15Error::Empty
        | Pkcs15Error::TooLarge
        | Pkcs15Error::InvalidData(_) => CardManagementFailure::TransportError,
    }
}

/// A channel refusal folds to a transport anomaly: qualified signing
/// carries no CAN-facing outcome, and the session CAN was already proven.
fn qualified_channel_failure(failure: SecureChannelFailure) -> QualifiedSignFailure {
    match failure {
        SecureChannelFailure::CardUnavailable => QualifiedSignFailure::CardUnavailable,
        SecureChannelFailure::PaceRejected
        | SecureChannelFailure::Transport
        | SecureChannelFailure::OrganizationCard
        | SecureChannelFailure::UnknownCard => QualifiedSignFailure::Transport,
        SecureChannelFailure::Bridge => QualifiedSignFailure::Bridge,
    }
}

fn qualified_selection_failure<E>(error: Pkcs15Error<E>) -> QualifiedSignFailure {
    match error {
        Pkcs15Error::Outcome(TransportOutcome::NoCard | TransportOutcome::ReaderRemoved) => {
            QualifiedSignFailure::CardUnavailable
        }
        Pkcs15Error::Aid(_) | Pkcs15Error::Command(_) => QualifiedSignFailure::Bridge,
        Pkcs15Error::Status(_)
        | Pkcs15Error::Transport(_)
        | Pkcs15Error::Outcome(_)
        | Pkcs15Error::Empty
        | Pkcs15Error::TooLarge
        | Pkcs15Error::InvalidData(_) => QualifiedSignFailure::Transport,
    }
}

#[cfg(test)]
mod tests {
    use refineid_apdu::{StatusWord, TransportOutcome};
    use refineid_pace::PaceError;
    use refineid_pkcs15::Pkcs15Error;

    use super::{
        ContactlessChannel, ContactlessOpenOutcome, ContactlessSessionOwner, HeldSessions,
        SESSION_OWNER_NFC, SESSION_OWNER_NONE, SESSION_OWNER_USB_CCID, SecureChannelFailure,
        contactless_activate_card, contactless_authenticate_and_sign, contactless_close,
        contactless_connect, contactless_manage_pin, contactless_probe_credential_health,
        contactless_probe_pin2, contactless_qualified_sign, contactless_read_qualified_certificate,
        map_pace_error, open_preflight_failure, pin2_channel_failure, qualified_channel_failure,
        reconstruct_can, sign_channel_failure, sign_selection_failure,
    };
    use crate::apdu_transport::{ApduCardTransport, SingleBlockExchange, SingleExchangeOutcome};
    use crate::authentication_signer::{
        AuthenticationSignFailure, AuthenticationSigningAlgorithm, AuthenticationSigningInput,
    };
    use crate::card_certificate::CertificateReadFailure;
    use crate::card_management::{
        ACTIVATION_SCHEME_PUK, CardManagementFailure, PinLengthsRead, PinManageOp,
    };
    use crate::pin_status::PinPreflightFailure;
    use crate::qualified_signer::{
        QualifiedSignFailure, QualifiedSigningAlgorithm, QualifiedSigningInput,
    };

    // A syntactically valid but meaningless CAN for shape tests only;
    // never a real card value.
    const SYNTHETIC_CAN_DIGITS: &[u8] = b"000000";
    const NON_DIGIT_CAN: &[u8] = b"00000A";
    const SHORT_CAN: &[u8] = b"00000";

    const SYNTHETIC_PIN1: &[u8] = b"1357";
    const SYNTHETIC_NEW_PIN1: &[u8] = b"2468";
    const SYNTHETIC_PUK: &[u8] = b"97531864";

    /// Counts every block it is asked to move and answers none.
    #[derive(Default)]
    struct CountingExchange {
        blocks: usize,
    }

    impl SingleBlockExchange for CountingExchange {
        fn exchange_public(&mut self, _block: &[u8]) -> SingleExchangeOutcome {
            self.blocks += 1;
            SingleExchangeOutcome::NoCard
        }

        fn exchange_credential(&mut self, _block: &[u8]) -> SingleExchangeOutcome {
            self.blocks += 1;
            SingleExchangeOutcome::NoCard
        }
    }

    fn transport() -> ApduCardTransport<CountingExchange> {
        ApduCardTransport::new(CountingExchange::default())
    }

    #[test]
    fn setup_skips_only_redundant_application_selections() {
        use super::ChannelUse;
        let nfc = Some(ContactlessSessionOwner::Nfc);
        let mut card = transport();
        ChannelUse::Health
            .select(&mut card, nfc, true)
            .expect("already selected");
        ChannelUse::QualifiedFile
            .select(&mut card, nfc, false)
            .expect("selects MF itself");
        assert_eq!(card.into_exchange().blocks, 0);

        for (purpose, owner, registered) in [
            (ChannelUse::Credential, nfc, true),
            (ChannelUse::Health, nfc, false),
            (ChannelUse::Health, None, false),
            (
                ChannelUse::Health,
                Some(ContactlessSessionOwner::UsbCcid),
                true,
            ),
            (ChannelUse::QualifiedFile, None, false),
        ] {
            let mut card = transport();
            assert!(purpose.select(&mut card, owner, registered).is_err());
            assert_eq!(card.into_exchange().blocks, 1);
        }
    }

    #[test]
    fn held_sessions_are_isolated_by_transport_owner() {
        const NFC_SESSION_ID: u32 = 101;
        const USB_SESSION_ID: u32 = 202;
        const USB_REOPENED_SESSION_ID: u32 = 303;

        let mut slots = HeldSessions::new();
        slots.store(ContactlessSessionOwner::Nfc, NFC_SESSION_ID);
        slots.store(ContactlessSessionOwner::UsbCcid, USB_SESSION_ID);

        // Operations on each owner take only its matching session.
        assert_eq!(
            slots.take(ContactlessSessionOwner::Nfc),
            Some(NFC_SESSION_ID)
        );
        slots.store(ContactlessSessionOwner::Nfc, NFC_SESSION_ID);
        assert_eq!(
            slots.take(ContactlessSessionOwner::UsbCcid),
            Some(USB_SESSION_ID)
        );
        slots.store(ContactlessSessionOwner::UsbCcid, USB_SESSION_ID);

        // Closing NFC must preserve an active USB CCID session.
        slots.clear(ContactlessSessionOwner::Nfc);
        assert_eq!(slots.take(ContactlessSessionOwner::Nfc), None);
        assert_eq!(
            slots.take(ContactlessSessionOwner::UsbCcid),
            Some(USB_SESSION_ID)
        );

        // Interleaved open/reopen/close on USB CCID must preserve NFC.
        slots.store(ContactlessSessionOwner::Nfc, NFC_SESSION_ID);
        slots.store(ContactlessSessionOwner::UsbCcid, USB_SESSION_ID);
        slots.store(ContactlessSessionOwner::UsbCcid, USB_REOPENED_SESSION_ID);
        slots.clear(ContactlessSessionOwner::UsbCcid);
        assert_eq!(slots.take(ContactlessSessionOwner::UsbCcid), None);
        assert_eq!(
            slots.take(ContactlessSessionOwner::Nfc),
            Some(NFC_SESSION_ID)
        );

        assert_eq!(
            ContactlessSessionOwner::from_wire(SESSION_OWNER_NFC),
            Some(ContactlessSessionOwner::Nfc)
        );
        assert_eq!(
            ContactlessSessionOwner::from_wire(SESSION_OWNER_USB_CCID),
            Some(ContactlessSessionOwner::UsbCcid)
        );
        assert_eq!(ContactlessSessionOwner::from_wire(SESSION_OWNER_NONE), None);
        assert_eq!(
            ContactlessSessionOwner::from_wire(SESSION_OWNER_USB_CCID + 1),
            None
        );
    }

    #[test]
    fn management_without_a_held_session_sends_nothing() {
        contactless_close(ContactlessSessionOwner::Nfc);
        contactless_close(ContactlessSessionOwner::UsbCcid);
        let unavailable = Err(CardManagementFailure::CardUnavailable);

        for owner in [
            ContactlessSessionOwner::Nfc,
            ContactlessSessionOwner::UsbCcid,
        ] {
            let (health, exchange) = contactless_probe_credential_health(
                transport(),
                ContactlessChannel::HeldSession(owner),
                PinLengthsRead::Read,
            );
            assert!(matches!(
                health,
                Err(CardManagementFailure::CardUnavailable)
            ));
            assert_eq!(exchange.into_exchange().blocks, 0);

            let (change, exchange) = contactless_manage_pin(
                transport(),
                ContactlessChannel::HeldSession(owner),
                PinManageOp::ChangePin1,
                SYNTHETIC_PIN1.to_vec(),
                SYNTHETIC_NEW_PIN1.to_vec(),
            );
            assert_eq!(change, unavailable);
            assert_eq!(exchange.into_exchange().blocks, 0);

            let (unblock, exchange) = contactless_manage_pin(
                transport(),
                ContactlessChannel::HeldSession(owner),
                PinManageOp::UnblockPin1,
                SYNTHETIC_PUK.to_vec(),
                SYNTHETIC_NEW_PIN1.to_vec(),
            );
            assert_eq!(unblock, unavailable);
            assert_eq!(exchange.into_exchange().blocks, 0);

            let (activation, exchange) = contactless_activate_card(
                transport(),
                ContactlessChannel::HeldSession(owner),
                ACTIVATION_SCHEME_PUK,
                SYNTHETIC_PUK.to_vec(),
                Some(SYNTHETIC_NEW_PIN1.to_vec()),
                None,
            );
            assert_eq!(activation, Err(CardManagementFailure::CardUnavailable));
            assert_eq!(exchange.into_exchange().blocks, 0);
        }
    }

    /// Answers EF.CardAccess with `file`, in the clear, and records every
    /// block. `MSE:Set AT` answers according to `can_status` and
    /// `org_pin1_status`; `GENERAL AUTHENTICATE` is refused so the test stops
    /// at the first handshake round.
    struct CardAccessExchange {
        file: Vec<u8>,
        can_status: [u8; size_of::<u16>()],
        org_pin1_status: [u8; size_of::<u16>()],
        blocks: Vec<Vec<u8>>,
    }

    /// ISO/IEC 7816-4 SELECT FILE.
    const INS_SELECT: u8 = 0xA4;
    /// ISO/IEC 7816-4 READ BINARY.
    const INS_READ_BINARY: u8 = 0xB0;
    /// ISO/IEC 7816-4 MANAGE SECURITY ENVIRONMENT.
    const INS_MSE: u8 = 0x22;
    /// ISO/IEC 7816-4 GENERAL AUTHENTICATE.
    const INS_GENERAL_AUTHENTICATE: u8 = 0x86;
    /// ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
    const INS_INDEX: usize = 1;
    /// ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
    const P1_INDEX: usize = 2;
    /// ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
    const P2_INDEX: usize = 3;
    /// ISO/IEC 7816-4 READ BINARY, short Le zero requests the full range.
    const LE_MAX_READ: usize = u8::MAX as usize + 1;
    const SW_SUCCESS: [u8; size_of::<u16>()] = StatusWord::Success.as_u16().to_be_bytes();
    const SW_REFERENCE_NOT_FOUND: [u8; size_of::<u16>()] =
        StatusWord::ReferenceDataNotFound.as_u16().to_be_bytes();
    const SW_FILE_NOT_FOUND: [u8; size_of::<u16>()] =
        StatusWord::FileNotFound.as_u16().to_be_bytes();
    const TAG_OID: u8 = 0x06;
    const TAG_INTEGER: u8 = 0x02;
    const TAG_SEQUENCE: u8 = 0x30;
    const TAG_SET: u8 = 0x31;
    const PACE_VERSION: u8 = 2;
    /// `id-PACE-ECDH-GM-AES-CBC-CMAC-256` (BSI TR-03110-3 section A.1.1.1).
    const ID_PACE_GM_256: &[u8] = &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, 0x02, 0x04];
    /// Password-reference object naming the CAN (BSI TR-03110-3 section B.14.1).
    const MSE_NAMES_CAN: &[u8] = &[0x83, 0x01, 0x02];
    /// Password-reference object naming organizational PIN 1 (FINEID S4-2 v4.0 section 4.2).
    const MSE_NAMES_ORG_PIN1: &[u8] = &[0x83, 0x01, 0x03];
    /// Password-reference object naming organizational PUK (FINEID S4-2 v4.0 section 4.3).
    const MSE_NAMES_ORG_PUK: &[u8] = &[0x83, 0x01, 0x12];

    impl SingleBlockExchange for CardAccessExchange {
        fn exchange_public(&mut self, block: &[u8]) -> SingleExchangeOutcome {
            self.blocks.push(block.to_vec());
            let mut reply = Vec::new();
            match block[INS_INDEX] {
                INS_SELECT => reply.extend_from_slice(&SW_SUCCESS),
                INS_READ_BINARY => {
                    let offset =
                        (usize::from(block[P1_INDEX]) << u8::BITS) | usize::from(block[P2_INDEX]);
                    let end = (offset + LE_MAX_READ).min(self.file.len());
                    reply.extend_from_slice(self.file.get(offset..end).unwrap_or_default());
                    reply.extend_from_slice(&SW_SUCCESS);
                }
                INS_MSE
                    if block
                        .windows(MSE_NAMES_CAN.len())
                        .any(|w| w == MSE_NAMES_CAN) =>
                {
                    reply.extend_from_slice(&self.can_status);
                }
                INS_MSE
                    if block
                        .windows(MSE_NAMES_ORG_PIN1.len())
                        .any(|w| w == MSE_NAMES_ORG_PIN1)
                        || block
                            .windows(MSE_NAMES_ORG_PUK.len())
                            .any(|w| w == MSE_NAMES_ORG_PUK) =>
                {
                    reply.extend_from_slice(&self.org_pin1_status);
                }
                _ => reply.extend_from_slice(&SW_REFERENCE_NOT_FOUND),
            }
            SingleExchangeOutcome::Response(reply)
        }

        fn exchange_credential(&mut self, block: &[u8]) -> SingleExchangeOutcome {
            self.blocks.push(block.to_vec());
            SingleExchangeOutcome::NoCard
        }
    }

    fn card_access_exchange(domain: refineid_pace::PaceDomain) -> CardAccessExchange {
        card_access_exchange_with_statuses(domain, SW_REFERENCE_NOT_FOUND, SW_SUCCESS)
    }

    fn card_access_exchange_with_statuses(
        domain: refineid_pace::PaceDomain,
        can_status: [u8; size_of::<u16>()],
        org_pin1_status: [u8; size_of::<u16>()],
    ) -> CardAccessExchange {
        let mut fields = refineid_ber::BerEncoder::default();
        fields
            .push_tlv(TAG_OID, ID_PACE_GM_256)
            .expect("the OID encodes");
        fields
            .push_tlv(TAG_INTEGER, &[PACE_VERSION])
            .expect("the version encodes");
        fields
            .push_tlv(TAG_INTEGER, &[domain.parameter_id()])
            .expect("the parameter encodes");
        let info = refineid_ber::tlv(TAG_SEQUENCE, &fields.finish()).expect("PACEInfo encodes");
        CardAccessExchange {
            file: refineid_ber::tlv(TAG_SET, &info).expect("the SET encodes"),
            can_status,
            org_pin1_status,
            blocks: Vec::new(),
        }
    }

    fn sent_mse(exchange: &CardAccessExchange) -> Vec<&Vec<u8>> {
        exchange
            .blocks
            .iter()
            .filter(|block| block[INS_INDEX] == INS_MSE)
            .collect()
    }

    fn sent_general_authenticate(exchange: &CardAccessExchange) -> Vec<&Vec<u8>> {
        exchange
            .blocks
            .iter()
            .filter(|block| block[INS_INDEX] == INS_GENERAL_AUTHENTICATE)
            .collect()
    }

    #[test]
    fn cancelled_foreground_open_stops_before_reading_card_access() {
        let exchange = card_access_exchange(refineid_pace::PaceDomain::BrainpoolP384r1);
        let live = std::cell::Cell::new(true);
        let guarded = super::Guarded::new(ApduCardTransport::new(exchange), || live.replace(false));
        let Err((guarded, failure)) =
            super::open_secure_channel(guarded, SYNTHETIC_CAN_DIGITS.to_vec())
        else {
            panic!("a cancelled read cannot open a channel");
        };
        assert_eq!(failure, SecureChannelFailure::CardUnavailable);
        let blocks = guarded.into_inner().into_exchange().blocks;
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0][INS_INDEX], INS_SELECT);
    }

    #[test]
    fn a_missing_eid_application_allows_only_a_live_passport_selection() {
        use refineid_emrtd::{EMRTD_APPLET_AID, select_emrtd_application};
        use refineid_pkcs15::PKCS15_AID;

        #[derive(Default)]
        struct Passport {
            requested_eid: bool,
            requested_passport: bool,
        }

        impl SingleBlockExchange for Passport {
            fn exchange_public(&mut self, block: &[u8]) -> SingleExchangeOutcome {
                assert_eq!(block[INS_INDEX], INS_SELECT);
                if block.ends_with(PKCS15_AID) {
                    self.requested_eid = true;
                    return SingleExchangeOutcome::Response(SW_FILE_NOT_FOUND.to_vec());
                }
                assert!(block.ends_with(&EMRTD_APPLET_AID));
                assert!(self.requested_eid);
                self.requested_passport = true;
                SingleExchangeOutcome::Response(SW_SUCCESS.to_vec())
            }

            fn exchange_credential(&mut self, _: &[u8]) -> SingleExchangeOutcome {
                panic!("passport selection uses no credential");
            }
        }

        for keep_reading in [true, false] {
            let live = std::cell::Cell::new(true);
            let card = ApduCardTransport::new(Passport::default());
            let mut channel = super::Guarded::new(card, || live.get());
            let outcome = super::open_registration(
                &mut channel,
                |_| {},
                |transport| {
                    live.set(keep_reading);
                    select_emrtd_application(transport).ok()?;
                    Some(Vec::new())
                },
            );
            let card = channel.into_inner().into_exchange();
            assert!(card.requested_eid);
            assert_eq!(card.requested_passport, keep_reading);
            assert_eq!(
                matches!(outcome, ContactlessOpenOutcome::Passport(_)),
                keep_reading
            );
        }
    }

    #[test]
    fn a_can_handshake_never_starts_against_an_organization_card() {
        for can_status in [SW_REFERENCE_NOT_FOUND, SW_SUCCESS] {
            for domain in [
                refineid_pace::PaceDomain::NistP384,
                refineid_pace::PaceDomain::NistP256,
            ] {
                let exchange = card_access_exchange_with_statuses(domain, can_status, SW_SUCCESS);
                let (outcome, exchange) = contactless_connect(
                    ContactlessSessionOwner::Nfc,
                    ApduCardTransport::new(exchange),
                    SYNTHETIC_CAN_DIGITS.to_vec(),
                    None,
                    None,
                    |_| {},
                );
                assert!(matches!(
                    outcome,
                    ContactlessOpenOutcome::Failure(CertificateReadFailure::OrganizationCard)
                ));
                assert!(
                    sent_general_authenticate(&exchange.into_exchange()).is_empty(),
                    "no PACE GENERAL AUTHENTICATE starts against an organization card"
                );
            }
        }
    }

    #[test]
    fn an_estonian_nist_card_accepting_can_starts_can_pace() {
        for domain in [
            refineid_pace::PaceDomain::NistP384,
            refineid_pace::PaceDomain::NistP256,
        ] {
            let exchange =
                card_access_exchange_with_statuses(domain, SW_SUCCESS, SW_REFERENCE_NOT_FOUND);
            let (outcome, exchange) = contactless_connect(
                ContactlessSessionOwner::Nfc,
                ApduCardTransport::new(exchange),
                SYNTHETIC_CAN_DIGITS.to_vec(),
                None,
                None,
                |_| {},
            );
            assert!(matches!(
                outcome,
                ContactlessOpenOutcome::Failure(CertificateReadFailure::PaceRejected)
            ));
            assert!(
                !sent_general_authenticate(&exchange.into_exchange()).is_empty(),
                "NIST personal card proceeds to CAN PACE handshake"
            );
        }
    }

    #[test]
    fn a_can_goes_to_a_citizen_card_under_the_can_reference_only() {
        let (outcome, exchange) = contactless_connect(
            ContactlessSessionOwner::Nfc,
            ApduCardTransport::new(card_access_exchange(
                refineid_pace::PaceDomain::BrainpoolP384r1,
            )),
            SYNTHETIC_CAN_DIGITS.to_vec(),
            None,
            None,
            |_| {},
        );
        assert!(matches!(
            outcome,
            ContactlessOpenOutcome::Failure(CertificateReadFailure::PaceRejected)
        ));
        let exchange = exchange.into_exchange();
        let mse = sent_mse(&exchange);
        assert_eq!(mse.len(), 1);
        assert!(
            mse[0]
                .windows(MSE_NAMES_CAN.len())
                .any(|window| window == MSE_NAMES_CAN),
            "MSE:Set AT names the CAN reference"
        );
    }

    #[test]
    fn a_card_naming_no_kind_starts_no_pace_handshake() {
        let mut exchange = card_access_exchange_with_statuses(
            refineid_pace::PaceDomain::NistP384,
            SW_REFERENCE_NOT_FOUND,
            SW_REFERENCE_NOT_FOUND,
        );
        let second = card_access_exchange(refineid_pace::PaceDomain::BrainpoolP384r1);
        let mixed = [&exchange.file, &second.file]
            .map(|file| {
                refineid_ber::BerTlv::<refineid_ber::Set>::parse_exact(file)
                    .expect("valid CardAccess SET")
                    .value()
            })
            .concat();
        exchange.file = refineid_ber::tlv(TAG_SET, &mixed).expect("the SET encodes");
        let (outcome, exchange) = contactless_connect(
            ContactlessSessionOwner::Nfc,
            ApduCardTransport::new(exchange),
            SYNTHETIC_CAN_DIGITS.to_vec(),
            None,
            None,
            |_| {},
        );
        assert!(matches!(
            outcome,
            ContactlessOpenOutcome::Failure(CertificateReadFailure::Rejected)
        ));
        assert!(sent_general_authenticate(&exchange.into_exchange()).is_empty());
    }

    #[test]
    fn read_on_card_ca_certificates_restores_pkcs15_when_ca_files_are_absent() {
        use refineid_pkcs15::PKCS15_AID;

        use super::{
            read_on_card_ca_certificates, set_last_read_intermediate_ca, set_last_read_root_ca,
        };

        /// MF file identifier (`3F00`, ISO/IEC 7816-4 section 7.1.1).
        const MF_FID: [u8; size_of::<u16>()] = [0x3F, 0x00];

        struct AbsentCaExchange {
            commands: Vec<Vec<u8>>,
            not_found_count: usize,
        }

        impl SingleBlockExchange for AbsentCaExchange {
            fn exchange_public(&mut self, block: &[u8]) -> SingleExchangeOutcome {
                self.commands.push(block.to_vec());
                let selects_pkcs15 = block.get(INS_INDEX) == Some(&INS_SELECT)
                    && block.windows(PKCS15_AID.len()).any(|w| w == PKCS15_AID);
                let selects_mf = block.get(INS_INDEX) == Some(&INS_SELECT)
                    && block.windows(MF_FID.len()).any(|w| w == MF_FID);
                let reply = if selects_pkcs15 || selects_mf {
                    SW_SUCCESS.to_vec()
                } else {
                    self.not_found_count += 1;
                    SW_FILE_NOT_FOUND.to_vec()
                };
                SingleExchangeOutcome::Response(reply)
            }

            fn exchange_credential(&mut self, _block: &[u8]) -> SingleExchangeOutcome {
                SingleExchangeOutcome::NoCard
            }
        }

        set_last_read_root_ca(None);
        set_last_read_intermediate_ca(None);
        let leaf = crate::card_certificate::test_certs::synthetic_owned_cert(
            crate::card_certificate::CardKeyProfile::EcdsaP384,
            SYNTHETIC_CERT_SERIAL,
        );
        let mut transport = ApduCardTransport::new(AbsentCaExchange {
            commands: Vec::new(),
            not_found_count: 0,
        });
        read_on_card_ca_certificates(&mut transport, &leaf)
            .expect("PKCS#15 re-select succeeds when CA files are absent");
        let exchange = transport.into_exchange();
        const EXPECTED_MISSING_CA_FILES: usize = 2;

        assert!(
            exchange.not_found_count >= EXPECTED_MISSING_CA_FILES,
            "both absent FINEID CA files must be answered with 6A82"
        );
        let last = exchange.commands.last().expect("at least one command sent");
        assert!(
            last.windows(PKCS15_AID.len()).any(|w| w == PKCS15_AID),
            "PKCS#15 application must be re-selected even when on-card CA files are absent"
        );
    }

    #[test]
    fn read_on_card_ca_certificates_propagates_pkcs15_restore_failure() {
        use super::{
            read_on_card_ca_certificates, set_last_read_intermediate_ca, set_last_read_root_ca,
        };

        const MF_FID: [u8; size_of::<u16>()] = [0x3F, 0x00];

        struct FailingRestoreExchange;

        impl SingleBlockExchange for FailingRestoreExchange {
            fn exchange_public(&mut self, block: &[u8]) -> SingleExchangeOutcome {
                let selects_mf = block.get(INS_INDEX) == Some(&INS_SELECT)
                    && block.windows(MF_FID.len()).any(|w| w == MF_FID);
                let reply = if selects_mf {
                    SW_SUCCESS.to_vec()
                } else {
                    SW_FILE_NOT_FOUND.to_vec()
                };
                SingleExchangeOutcome::Response(reply)
            }

            fn exchange_credential(&mut self, _block: &[u8]) -> SingleExchangeOutcome {
                SingleExchangeOutcome::NoCard
            }
        }

        set_last_read_root_ca(None);
        set_last_read_intermediate_ca(None);
        let leaf = crate::card_certificate::test_certs::synthetic_owned_cert(
            crate::card_certificate::CardKeyProfile::EcdsaP384,
            SYNTHETIC_CERT_SERIAL,
        );
        let mut transport = ApduCardTransport::new(FailingRestoreExchange);
        assert_eq!(
            read_on_card_ca_certificates(&mut transport, &leaf),
            Err(CertificateReadFailure::Rejected)
        );
    }

    #[test]
    fn read_on_card_ca_certificates_stops_immediately_on_transport_timeout() {
        use super::{
            read_on_card_ca_certificates, set_last_read_intermediate_ca, set_last_read_root_ca,
        };

        const MF_FID: [u8; size_of::<u16>()] = [0x3F, 0x00];
        const EF_ISSUING_CA_FID: [u8; size_of::<u16>()] = [0x43, 0x36];

        struct TimeoutOnIssuingCaExchange {
            commands: Vec<Vec<u8>>,
        }

        impl SingleBlockExchange for TimeoutOnIssuingCaExchange {
            fn exchange_public(&mut self, block: &[u8]) -> SingleExchangeOutcome {
                self.commands.push(block.to_vec());
                if block.get(INS_INDEX) == Some(&INS_SELECT)
                    && block
                        .windows(EF_ISSUING_CA_FID.len())
                        .any(|w| w == EF_ISSUING_CA_FID)
                {
                    return SingleExchangeOutcome::TimeoutUnknownState;
                }
                let selects_mf = block.get(INS_INDEX) == Some(&INS_SELECT)
                    && block.windows(MF_FID.len()).any(|w| w == MF_FID);
                let reply = if selects_mf {
                    SW_SUCCESS.to_vec()
                } else {
                    SW_FILE_NOT_FOUND.to_vec()
                };
                SingleExchangeOutcome::Response(reply)
            }

            fn exchange_credential(&mut self, _block: &[u8]) -> SingleExchangeOutcome {
                SingleExchangeOutcome::NoCard
            }
        }

        set_last_read_root_ca(None);
        set_last_read_intermediate_ca(None);
        let leaf = crate::card_certificate::test_certs::synthetic_owned_cert(
            crate::card_certificate::CardKeyProfile::EcdsaP384,
            SYNTHETIC_CERT_SERIAL,
        );
        let mut transport = ApduCardTransport::new(TimeoutOnIssuingCaExchange {
            commands: Vec::new(),
        });
        assert_eq!(
            read_on_card_ca_certificates(&mut transport, &leaf),
            Err(CertificateReadFailure::Transport)
        );
        let exchange = transport.into_exchange();
        let timeout_idx = exchange
            .commands
            .iter()
            .position(|cmd| {
                cmd.get(INS_INDEX) == Some(&INS_SELECT)
                    && cmd
                        .windows(EF_ISSUING_CA_FID.len())
                        .any(|w| w == EF_ISSUING_CA_FID)
            })
            .expect("issuing CA select was attempted");
        assert_eq!(
            exchange.commands.len(),
            timeout_idx + 1,
            "no further APDU should follow an uncertain timeout"
        );
    }

    #[test]
    fn only_a_current_pair_for_the_live_nfc_citizen_leaf_skips_issuer_commands() {
        use std::fs;

        use refineid_auth::PinReferenceScheme::{Citizen, Estonian, Organizational};
        use refineid_cms::testkit::{
            CertificateSpec, TestCurve, TestKey, ca_extensions, certificate,
        };
        use refineid_cms::x509::{DateTime, OwnedCert};
        use refineid_pkcs15::fs::MAX_OBJECT_BYTES;

        use super::ContactlessSessionOwner::{Nfc, UsbCcid};
        use super::{CitizenIssuerCache, IssuerPath, registration_issuers};

        const JANUARY: u8 = 1;
        const FIRST_DAY: u8 = 1;
        const START: u16 = 2020;
        const END: u16 = 2040;
        const EXPIRED: u16 = 2021;
        const FUTURE: u16 = 2039;
        let date = |year| DateTime::new(year, JANUARY, FIRST_DAY, 0, 0, 0).expect("date");
        let issue = |subject: &str,
                     issuer: &str,
                     key: &TestKey,
                     signer: &TestKey,
                     extensions: Vec<Vec<u8>>,
                     start,
                     end| {
            let der = certificate(
                &CertificateSpec {
                    serial: SYNTHETIC_CERT_SERIAL,
                    subject,
                    issuer,
                    not_before: date(start),
                    not_after: date(end),
                    extensions,
                },
                key,
                signer,
            );
            OwnedCert::from_der(&der).expect("synthetic certificate")
        };
        let root_key = TestKey::derive(TestCurve::P256, b"cache root");
        let issuer_key = TestKey::derive(TestCurve::P256, b"cache issuer");
        let leaf_key = TestKey::derive(TestCurve::P256, b"cache leaf");
        let other_key = TestKey::derive(TestCurve::P256, b"other issuer");
        let root = |start, end| {
            issue(
                "Root",
                "Root",
                &root_key,
                &root_key,
                ca_extensions(),
                start,
                end,
            )
        };
        let issuer = |start, end| {
            issue(
                "CA",
                "Root",
                &issuer_key,
                &root_key,
                ca_extensions(),
                start,
                end,
            )
        };
        let leaf = |signer, end| issue("Holder", "CA", &leaf_key, signer, Vec::new(), START, end);
        let live = leaf(&issuer_key, END);
        let ca = issuer(START, END);
        let anchor = root(START, END);
        let path = IssuerPath::select(&live, &[ca.clone(), anchor.clone()]);

        let directory = std::env::temp_dir().join(format!("nfc-issuers-{}", std::process::id()));
        fs::create_dir(&directory).expect("test directory");
        CitizenIssuerCache::new(directory.join("pair")).stage(&live, &path);
        fs::rename(directory.join("pair.pending"), directory.join("pair"))
            .expect("accept live pair");
        let mut files = fs::read_dir(&directory).expect("cache directory");
        let file = files.next().expect("pair").expect("file").path();
        assert!(files.next().is_none());
        let pair = [ca.to_der(), anchor.to_der()].concat();
        let stored = fs::read(&file).expect("public CAs with binding");
        assert_eq!(&stored[refineid_digest::SHA256_LEN..], pair);

        // A new instance has no in-memory state. Any APDU would fail.
        let cache = CitizenIssuerCache::new(directory.join("pair"));
        let mut card = transport();
        let hit = registration_issuers(&mut card, &live, Nfc, Citizen, Some(&cache));
        assert_eq!(hit, Ok(path));
        assert_eq!(card.into_exchange().blocks, 0);

        let miss = |leaf: &OwnedCert, owner, scheme| {
            let mut card = transport();
            let result = registration_issuers(&mut card, leaf, owner, scheme, Some(&cache));
            assert_eq!(result, Err(CertificateReadFailure::CardUnavailable));
            assert_eq!(card.into_exchange().blocks, 1);
        };
        miss(&live, UsbCcid, Citizen);
        miss(&live, Nfc, Estonian);
        miss(&live, Nfc, Organizational);
        miss(&leaf(&other_key, END), Nfc, Citizen);
        // Same signing key and issuer name could be cross-signed to a different root.
        let replacement = issue(
            "Replacement",
            "CA",
            &leaf_key,
            &issuer_key,
            Vec::new(),
            START,
            END,
        );
        miss(&replacement, Nfc, Citizen);
        miss(&leaf(&issuer_key, EXPIRED), Nfc, Citizen);

        // A same-name issuer without CA constraints cannot serve the leaf.
        let non_ca = issue("CA", "Root", &issuer_key, &root_key, Vec::new(), START, END);
        let mut corrupt = pair.clone();
        *corrupt.last_mut().expect("root signature") ^= 1;
        for invalid in [
            [issuer(START, EXPIRED).to_der(), anchor.to_der()].concat(),
            [issuer(FUTURE, END).to_der(), anchor.to_der()].concat(),
            [ca.to_der(), root(START, EXPIRED).to_der()].concat(),
            [ca.to_der(), root(FUTURE, END).to_der()].concat(),
            [non_ca.to_der(), anchor.to_der()].concat(),
            [anchor.to_der(), ca.to_der()].concat(),
            [pair, ca.to_der()].concat(),
            ca.to_der(),
            corrupt,
            vec![0; MAX_OBJECT_BYTES + MAX_OBJECT_BYTES + 1],
            Vec::new(),
        ] {
            let mut record = refineid_digest::Sha256::of(&live.to_der())
                .as_bytes()
                .to_vec();
            record.extend_from_slice(&invalid);
            fs::write(&file, record).expect("replace test pair");
            miss(&live, Nfc, Citizen);
        }
        fs::remove_dir_all(directory).expect("remove synthetic cache");
        miss(&live, Nfc, Citizen);
    }

    /// Reuse a scripted fixed pair. Losing the field exactly at PKCS#15
    /// restoration must fail the open and leave nothing for a later tap.
    fn check_cold_citizen_cache(
        card: impl refineid_apdu::CardTransport,
        leaf: &refineid_cms::x509::OwnedCert,
        reads: usize,
    ) {
        use std::{cell::Cell, fs};

        use refineid_auth::PinReferenceScheme::Citizen;

        use super::{CitizenIssuerCache, Guarded, registration_issuers};

        let directory = std::env::temp_dir().join(format!("cold-issuers-{}", std::process::id()));
        fs::create_dir(&directory).expect("test directory");
        let cache = CitizenIssuerCache::new(directory.join("pair"));
        let remaining = Cell::new(reads);
        let mut interrupted = Guarded::new(card, || {
            let count = remaining.get();
            remaining.set(count.saturating_sub(1));
            count > 0
        });
        let owner = ContactlessSessionOwner::Nfc;
        assert_eq!(
            registration_issuers(&mut interrupted, leaf, owner, Citizen, Some(&cache)),
            Err(CertificateReadFailure::CardUnavailable)
        );
        assert!(fs::read_dir(&directory).expect("empty").next().is_none());

        let mut connected = interrupted.into_inner();
        let path = registration_issuers(&mut connected, leaf, owner, Citizen, Some(&cache))
            .expect("restored channel");
        assert!(cache.load(leaf).is_none());
        fs::rename(directory.join("pair.pending"), directory.join("pair"))
            .expect("accept live pair");
        assert_eq!(cache.load(leaf), Some(path));
        fs::remove_dir_all(directory).expect("remove synthetic cache");
        registration_issuers(&mut connected, leaf, owner, Citizen, Some(&cache))
            .expect("unwritable cache cannot fail an open");
    }

    #[test]
    fn read_on_card_ca_certificates_discovers_rsa_issuer_via_odf_cdf_and_replaces_stale_cache() {
        use std::collections::BTreeMap;

        use refineid_apdu::FileId;
        use refineid_ber::{BerEncoder, tlv};
        use refineid_cms::testkit::{
            CertificateSpec, TestCurve, TestKey, ca_extensions, certificate,
        };
        use refineid_cms::x509::{DateTime, OwnedCert};
        use refineid_pkcs15::{CertSlot, EF_ODF_FID, PKCS15_AID};

        use super::{
            get_last_read_intermediate_ca, get_last_read_root_ca, read_on_card_ca_certificates,
            set_last_read_intermediate_ca, set_last_read_root_ca,
        };
        use crate::card_certificate::{IntermediateCaCertificate, RootCaCertificate};

        const TAG_SEQUENCE: u8 = 0x30;
        const TAG_OCTET_STRING: u8 = 0x04;
        const TAG_UTF8_STRING: u8 = 0x0C;
        const TAG_TYPE_ATTRIBUTES: u8 = 0xA1;
        const TAG_ODF_TRUSTED_CERTS: u8 = 0xA5;
        const CDF_TRUSTED_FID: FileId = FileId::new([0x44, 0x05]);
        const RSA_ISSUING_CA_FID: FileId = FileId::new([0x43, 0x39]);
        const ISSUE_YEAR: u16 = 2020;
        const EXPIRY_YEAR: u16 = 2040;
        const JAN: u8 = 1;
        const FIRST_DAY: u8 = 1;
        const SERIAL_ONE: u8 = 1;
        /// ISO/IEC 7816-4 SELECT FILE.
        const P1_SELECT_BY_AID: u8 = 0x04;
        /// ISO/IEC 7816-4 SELECT FILE.
        const P1_SELECT_BY_FID: u8 = 0x00;
        /// ISO/IEC 7816-4 SELECT FILE.
        const P1_SELECT_CHILD_EF: u8 = 0x02;
        /// ISO/IEC 7816-4 SELECT FILE.
        const P1_SELECT_PATH_FROM_MF: u8 = 0x08;
        /// ISO/IEC 7816-4 SELECT FILE.
        const P1_SELECT_PATH_FROM_DF: u8 = 0x09;
        /// ISO/IEC 7816-4 READ BINARY.
        const INS_READ_BINARY: u8 = 0xB0;
        /// ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
        const P1_INDEX: usize = 2;
        /// ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
        const P2_INDEX: usize = 3;
        const LC_OR_LE_INDEX: usize = 4;
        const DATA_START: usize = 5;
        const SHORT_READ_MAX: usize = 256;

        let make_cert = |subject: &str,
                         issuer: &str,
                         subj_key: &TestKey,
                         iss_key: &TestKey,
                         exts: Vec<Vec<u8>>|
         -> OwnedCert {
            let der = certificate(
                &CertificateSpec {
                    serial: SERIAL_ONE,
                    subject,
                    issuer,
                    not_before: DateTime::new(ISSUE_YEAR, JAN, FIRST_DAY, 0, 0, 0).expect("start"),
                    not_after: DateTime::new(EXPIRY_YEAR, JAN, FIRST_DAY, 0, 0, 0).expect("end"),
                    extensions: exts,
                },
                subj_key,
                iss_key,
            );
            OwnedCert::from_der(&der).expect("synthetic cert")
        };

        let encode_path = |fid: FileId| -> Vec<u8> {
            let mut inner = BerEncoder::default();
            inner
                .push_tlv(TAG_OCTET_STRING, fid.as_bytes())
                .expect("path");
            tlv(TAG_SEQUENCE, &inner.finish()).expect("seq")
        };
        let encode_cdf_entry = |label: &str, fid: FileId| -> Vec<u8> {
            let common = tlv(
                TAG_SEQUENCE,
                &tlv(TAG_UTF8_STRING, label.as_bytes()).expect("label"),
            )
            .expect("common");
            let class = tlv(
                TAG_SEQUENCE,
                &tlv(TAG_OCTET_STRING, &[SERIAL_ONE]).expect("id"),
            )
            .expect("class");
            let attrs = tlv(TAG_SEQUENCE, &encode_path(fid)).expect("attrs");
            let type_attrs = tlv(TAG_TYPE_ATTRIBUTES, &attrs).expect("type attrs");
            let mut body = common;
            body.extend_from_slice(&class);
            body.extend_from_slice(&type_attrs);
            tlv(TAG_SEQUENCE, &body).expect("entry")
        };

        let stale_key = TestKey::derive(TestCurve::P384, b"stale-citizen-ca");
        let stale_ca = make_cert(
            "Stale Citizen CA",
            "Stale Citizen CA",
            &stale_key,
            &stale_key,
            ca_extensions(),
        );
        set_last_read_root_ca(Some(
            RootCaCertificate::from_owned(stale_ca.clone()).expect("stale root"),
        ));
        set_last_read_intermediate_ca(Some(
            IntermediateCaCertificate::from_owned(stale_ca).expect("stale inter"),
        ));

        let org_root_key = TestKey::derive(TestCurve::P384, b"cosmo-root");
        let org_issuer_key = TestKey::derive(TestCurve::P384, b"cosmo-issuer");
        let org_leaf_key = TestKey::rsa_2048();
        let org_root = make_cert(
            "DVV Org Root",
            "DVV Org Root",
            &org_root_key,
            &org_root_key,
            ca_extensions(),
        );
        let org_issuer = make_cert(
            "DVV Org RSA CA",
            "DVV Org Root",
            &org_issuer_key,
            &org_root_key,
            ca_extensions(),
        );
        let org_leaf = make_cert(
            "Org Holder",
            "DVV Org RSA CA",
            &org_leaf_key,
            &org_issuer_key,
            Vec::new(),
        );

        struct OdfCosmoExchange {
            mf_files: BTreeMap<[u8; size_of::<u16>()], Vec<u8>>,
            pkcs15_files: BTreeMap<[u8; size_of::<u16>()], Vec<u8>>,
            in_pkcs15: bool,
            selected: Option<(bool, [u8; size_of::<u16>()])>,
            commands: Vec<Vec<u8>>,
        }

        impl SingleBlockExchange for OdfCosmoExchange {
            fn exchange_public(&mut self, block: &[u8]) -> SingleExchangeOutcome {
                self.commands.push(block.to_vec());
                let ins = block[INS_INDEX];
                let p1 = block[P1_INDEX];
                let p2 = block[P2_INDEX];
                match ins {
                    INS_SELECT => {
                        let lc = usize::from(*block.get(LC_OR_LE_INDEX).unwrap_or(&0));
                        let data = block
                            .get(DATA_START..DATA_START.saturating_add(lc))
                            .unwrap_or(&[]);
                        if p1 == P1_SELECT_BY_AID {
                            if data == PKCS15_AID {
                                self.in_pkcs15 = true;
                                self.selected = None;
                                return SingleExchangeOutcome::Response(SW_SUCCESS.to_vec());
                            }
                            return SingleExchangeOutcome::Response(SW_FILE_NOT_FOUND.to_vec());
                        }
                        if p1 == P1_SELECT_BY_FID && data == FileId::MF.as_bytes() {
                            self.in_pkcs15 = false;
                            self.selected = None;
                            return SingleExchangeOutcome::Response(SW_SUCCESS.to_vec());
                        }
                        let target_pkcs15 = if p1 == P1_SELECT_PATH_FROM_MF {
                            false
                        } else if p1 == P1_SELECT_BY_FID
                            || p1 == P1_SELECT_CHILD_EF
                            || p1 == P1_SELECT_PATH_FROM_DF
                        {
                            self.in_pkcs15
                        } else {
                            return SingleExchangeOutcome::Response(SW_FILE_NOT_FOUND.to_vec());
                        };
                        if let [hi, lo] = data {
                            let fid = [*hi, *lo];
                            let map = if target_pkcs15 {
                                &self.pkcs15_files
                            } else {
                                &self.mf_files
                            };
                            if map.contains_key(&fid) {
                                self.in_pkcs15 = target_pkcs15;
                                self.selected = Some((target_pkcs15, fid));
                                return SingleExchangeOutcome::Response(SW_SUCCESS.to_vec());
                            }
                        }
                        SingleExchangeOutcome::Response(SW_FILE_NOT_FOUND.to_vec())
                    }
                    INS_READ_BINARY => {
                        let Some((is_pkcs15, fid)) = self.selected else {
                            return SingleExchangeOutcome::Response(SW_FILE_NOT_FOUND.to_vec());
                        };
                        let file = if is_pkcs15 {
                            self.pkcs15_files.get(&fid)
                        } else {
                            self.mf_files.get(&fid)
                        };
                        let Some(file) = file else {
                            return SingleExchangeOutcome::Response(SW_FILE_NOT_FOUND.to_vec());
                        };
                        let offset = usize::from(u16::from_be_bytes([p1, p2]));
                        if offset >= file.len() {
                            return SingleExchangeOutcome::Response(
                                StatusWord::WrongParametersP1P2
                                    .as_u16()
                                    .to_be_bytes()
                                    .to_vec(),
                            );
                        }
                        let le = usize::from(*block.get(LC_OR_LE_INDEX).unwrap_or(&0));
                        let max_len = if le == 0 { SHORT_READ_MAX } else { le };
                        let end = offset.saturating_add(max_len).min(file.len());
                        let mut reply = file[offset..end].to_vec();
                        reply.extend_from_slice(&SW_SUCCESS);
                        SingleExchangeOutcome::Response(reply)
                    }
                    _ => SingleExchangeOutcome::Response(SW_FILE_NOT_FOUND.to_vec()),
                }
            }

            fn exchange_credential(&mut self, _block: &[u8]) -> SingleExchangeOutcome {
                SingleExchangeOutcome::NoCard
            }
        }

        // Same subject and same public key, but issued under a different
        // root. It can verify the leaf and still needs directory discovery.
        let cross_signed = make_cert(
            "DVV Org RSA CA",
            "Stale Citizen CA",
            &org_issuer_key,
            &stale_key,
            ca_extensions(),
        );
        for (candidate, matches) in [
            (&org_issuer, true),
            (&cross_signed, false),
            (&org_root, false),
        ] {
            let mut direct = ApduCardTransport::new(OdfCosmoExchange {
                mf_files: BTreeMap::from([
                    (*CertSlot::IssuingCaEcc.fid().as_bytes(), candidate.to_der()),
                    (*CertSlot::RootCa.fid().as_bytes(), org_root.to_der()),
                ]),
                pkcs15_files: BTreeMap::new(),
                in_pkcs15: true,
                selected: None,
                commands: Vec::new(),
            });
            let path = super::citizen_issuers(&mut direct, &org_leaf).expect("direct read");
            assert_eq!(path.is_some(), matches);
            let exchange = direct.into_exchange();
            const SELECTS_PER_FILE: usize = 2;
            const SHORT_READ_BYTES: usize = 223;
            let expected: usize = [candidate, &org_root]
                .iter()
                .map(|ca| SELECTS_PER_FILE + ca.to_der().len().div_ceil(SHORT_READ_BYTES))
                .sum();
            assert_eq!(exchange.commands.len(), expected);
            if matches {
                check_cold_citizen_cache(ApduCardTransport::new(exchange), &org_leaf, expected);
            }
        }
        let mut gone = transport();
        assert!(matches!(
            super::citizen_issuers(&mut gone, &org_leaf),
            Err(CertificateReadFailure::CardUnavailable)
        ));
        assert_eq!(gone.into_exchange().blocks, 1);

        let mut mf_files = BTreeMap::new();
        // The directory leads to the full chain despite a cross-signed EF.4336.
        mf_files.insert(
            *CertSlot::IssuingCaEcc.fid().as_bytes(),
            cross_signed.to_der(),
        );
        mf_files.insert(*CertSlot::RootCa.fid().as_bytes(), org_root.to_der());
        let mut pkcs15_files = BTreeMap::new();
        pkcs15_files.insert(
            *EF_ODF_FID.as_bytes(),
            tlv(TAG_ODF_TRUSTED_CERTS, &encode_path(CDF_TRUSTED_FID)).expect("odf"),
        );
        pkcs15_files.insert(
            *CDF_TRUSTED_FID.as_bytes(),
            encode_cdf_entry("DVV Org RSA CA", RSA_ISSUING_CA_FID),
        );
        pkcs15_files.insert(*RSA_ISSUING_CA_FID.as_bytes(), org_issuer.to_der());

        let mut transport = ApduCardTransport::new(OdfCosmoExchange {
            mf_files,
            pkcs15_files,
            in_pkcs15: true,
            selected: None,
            commands: Vec::new(),
        });
        read_on_card_ca_certificates(&mut transport, &org_leaf)
            .expect("ODF/CDF issuer discovery succeeds");
        assert_eq!(
            get_last_read_intermediate_ca().map(|ca| ca.to_der()),
            Some(org_issuer.to_der()),
            "discovered RSA issuing CA must replace stale citizen cache"
        );
        assert_eq!(
            get_last_read_root_ca().map(|ca| ca.to_der()),
            Some(org_root.to_der()),
            "discovered root CA must replace stale citizen cache"
        );
        let exchange = transport.into_exchange();
        let last = exchange.commands.last().expect("at least one command");
        assert!(
            last.windows(PKCS15_AID.len()).any(|w| w == PKCS15_AID),
            "PKCS#15 application must be re-selected after discovery"
        );

        // Subsequent tap of a card with no discoverable CAs clears both slots.
        let mut empty_card = ApduCardTransport::new(OdfCosmoExchange {
            mf_files: BTreeMap::new(),
            pkcs15_files: BTreeMap::new(),
            in_pkcs15: true,
            selected: None,
            commands: Vec::new(),
        });
        read_on_card_ca_certificates(&mut empty_card, &org_leaf)
            .expect("empty CA discovery succeeds");
        assert!(get_last_read_intermediate_ca().is_none());
        assert!(get_last_read_root_ca().is_none());
    }

    /// Synthetic ASCII stand-ins for the qualified-signature inputs.
    const SYNTHETIC_PIN2: &[u8] = b"135790";
    const SYNTHETIC_MESSAGE: &[u8] = b"synthetic message";
    const SYNTHETIC_CERT_SERIAL: u8 = 1;

    #[test]
    fn authentication_sign_through_contactless_channel_preserves_failure_mappings() {
        const SYNTHETIC_AUTH_PIN: &[u8] = b"aaaa";
        contactless_close(ContactlessSessionOwner::Nfc);

        let (missing_session, exchange) = contactless_authenticate_and_sign(
            transport(),
            ContactlessChannel::HeldSession(ContactlessSessionOwner::Nfc),
            AuthenticationSigningAlgorithm::EcdsaP384Sha256,
            SYNTHETIC_AUTH_PIN.to_vec(),
            AuthenticationSigningInput::Message(SYNTHETIC_MESSAGE),
        );
        assert_eq!(
            missing_session.err(),
            Some(AuthenticationSignFailure::CardUnavailable)
        );
        assert_eq!(exchange.into_exchange().blocks, 0);

        let (invalid_can, exchange) = contactless_authenticate_and_sign(
            transport(),
            ContactlessChannel::Pace(NON_DIGIT_CAN.to_vec()),
            AuthenticationSigningAlgorithm::EcdsaP384Sha256,
            SYNTHETIC_AUTH_PIN.to_vec(),
            AuthenticationSigningInput::Message(SYNTHETIC_MESSAGE),
        );
        assert_eq!(invalid_can.err(), Some(AuthenticationSignFailure::Bridge));
        assert_eq!(exchange.into_exchange().blocks, 0);

        let (pace_rejected, exchange) = contactless_authenticate_and_sign(
            ApduCardTransport::new(card_access_exchange(
                refineid_pace::PaceDomain::BrainpoolP384r1,
            )),
            ContactlessChannel::Pace(SYNTHETIC_CAN_DIGITS.to_vec()),
            AuthenticationSigningAlgorithm::EcdsaP384Sha256,
            SYNTHETIC_AUTH_PIN.to_vec(),
            AuthenticationSigningInput::Message(SYNTHETIC_MESSAGE),
        );
        assert_eq!(
            pace_rejected.err(),
            Some(AuthenticationSignFailure::PaceRejected)
        );
        assert_eq!(sent_mse(&exchange.into_exchange()).len(), 1);

        let (organization_card, exchange) = contactless_authenticate_and_sign(
            ApduCardTransport::new(card_access_exchange(refineid_pace::PaceDomain::NistP384)),
            ContactlessChannel::Pace(SYNTHETIC_CAN_DIGITS.to_vec()),
            AuthenticationSigningAlgorithm::EcdsaP384Sha256,
            SYNTHETIC_AUTH_PIN.to_vec(),
            AuthenticationSigningInput::Message(SYNTHETIC_MESSAGE),
        );
        assert_eq!(
            organization_card.err(),
            Some(AuthenticationSignFailure::Transport)
        );
        assert!(sent_general_authenticate(&exchange.into_exchange()).is_empty());

        assert_eq!(
            sign_channel_failure(SecureChannelFailure::CardUnavailable),
            AuthenticationSignFailure::CardUnavailable
        );
        assert_eq!(
            sign_channel_failure(SecureChannelFailure::PaceRejected),
            AuthenticationSignFailure::PaceRejected
        );
        assert_eq!(
            sign_channel_failure(SecureChannelFailure::UnknownCard),
            AuthenticationSignFailure::Transport
        );
        assert_eq!(
            sign_selection_failure::<&str>(Pkcs15Error::Outcome(TransportOutcome::NoCard)),
            AuthenticationSignFailure::CardUnavailable
        );
        assert_eq!(
            sign_selection_failure::<&str>(Pkcs15Error::Empty),
            AuthenticationSignFailure::Transport
        );
    }

    #[test]
    fn qualified_operations_without_a_held_session_send_nothing() {
        contactless_close(ContactlessSessionOwner::UsbCcid);

        let (certificate, exchange) = contactless_read_qualified_certificate(
            transport(),
            ContactlessChannel::HeldSession(ContactlessSessionOwner::UsbCcid),
        );
        assert!(matches!(
            certificate,
            Err(CertificateReadFailure::CardUnavailable)
        ));
        assert_eq!(exchange.into_exchange().blocks, 0);

        let (pin2, exchange) = contactless_probe_pin2(
            transport(),
            ContactlessChannel::HeldSession(ContactlessSessionOwner::UsbCcid),
        );
        assert!(matches!(pin2, Err(PinPreflightFailure::CardUnavailable)));
        assert_eq!(exchange.into_exchange().blocks, 0);

        let expected_certificate = crate::card_certificate::test_certs::synthetic_owned_cert(
            crate::card_certificate::CardKeyProfile::EcdsaP384,
            SYNTHETIC_CERT_SERIAL,
        );
        let (signature, exchange) = contactless_qualified_sign(
            transport(),
            ContactlessChannel::HeldSession(ContactlessSessionOwner::UsbCcid),
            QualifiedSigningAlgorithm::EcdsaP384Sha384,
            refineid_auth::UnvalidatedSecret::from_owned_bytes(SYNTHETIC_PIN2.to_vec()),
            QualifiedSigningInput::Message(SYNTHETIC_MESSAGE),
            &expected_certificate,
        );
        assert!(matches!(
            signature,
            Err(QualifiedSignFailure::CardUnavailable)
        ));
        assert_eq!(exchange.into_exchange().blocks, 0);
    }

    #[test]
    fn accepts_only_six_digit_can_shapes() {
        assert!(reconstruct_can(SYNTHETIC_CAN_DIGITS.to_vec()).is_some());
        assert!(reconstruct_can(NON_DIGIT_CAN.to_vec()).is_none());
        assert!(reconstruct_can(SHORT_CAN.to_vec()).is_none());
        assert!(reconstruct_can(Vec::new()).is_none());
    }

    #[test]
    fn maps_pace_errors_onto_channel_failures() {
        assert_eq!(
            map_pace_error::<&str>(&PaceError::Outcome(TransportOutcome::NoCard)),
            SecureChannelFailure::CardUnavailable
        );
        assert_eq!(
            map_pace_error::<&str>(&PaceError::AuthMismatch),
            SecureChannelFailure::PaceRejected
        );
        assert_eq!(
            map_pace_error::<&str>(&PaceError::Status(
                "mutual-auth",
                StatusWord::AuthenticationFailed,
            )),
            SecureChannelFailure::PaceRejected
        );
        assert_eq!(
            map_pace_error(&PaceError::Transport("backend")),
            SecureChannelFailure::Transport
        );
        assert_eq!(
            map_pace_error::<&str>(&PaceError::Outcome(TransportOutcome::ProtocolDesync)),
            SecureChannelFailure::Transport
        );
        assert_eq!(
            map_pace_error::<&str>(&PaceError::ReflectedKey),
            SecureChannelFailure::Transport
        );
        assert_eq!(
            map_pace_error::<&str>(&PaceError::Encoding),
            SecureChannelFailure::Bridge
        );
        assert_eq!(
            map_pace_error::<&str>(&PaceError::NoSupportedSuite),
            SecureChannelFailure::Transport
        );
        assert_eq!(
            map_pace_error::<&str>(&PaceError::PasswordDeactivated),
            SecureChannelFailure::Bridge
        );
    }

    #[test]
    fn maps_card_access_read_errors_onto_channel_failures() {
        assert_eq!(
            map_pace_error::<&str>(&PaceError::CardAccessRead(Pkcs15Error::Outcome(
                TransportOutcome::ReaderRemoved
            ))),
            SecureChannelFailure::CardUnavailable
        );
        assert_eq!(
            map_pace_error::<&str>(&PaceError::CardAccessRead(Pkcs15Error::Status(
                StatusWord::FileNotFound
            ))),
            SecureChannelFailure::Transport
        );
        assert_eq!(
            map_pace_error(&PaceError::CardAccessRead(Pkcs15Error::Transport(
                "backend"
            ))),
            SecureChannelFailure::Transport
        );
        assert_eq!(
            map_pace_error::<&str>(&PaceError::CardAccessRead(Pkcs15Error::Empty)),
            SecureChannelFailure::Transport
        );
    }

    #[test]
    fn folds_preflight_failures_onto_the_open_vocabulary() {
        assert_eq!(
            open_preflight_failure(PinPreflightFailure::CardUnavailable),
            CertificateReadFailure::CardUnavailable
        );
        assert_eq!(
            open_preflight_failure(PinPreflightFailure::Transport),
            CertificateReadFailure::Transport
        );
        assert_eq!(
            open_preflight_failure(PinPreflightFailure::Bridge),
            CertificateReadFailure::Bridge
        );
    }

    // The session CAN was proven at connect, so a later PACE refusal on
    // the qualified path is a transport anomaly, never a CAN outcome: the
    // PIN2 and qualified-sign vocabularies carry no PACE-rejected code.
    #[test]
    fn folds_channel_failures_onto_the_pin2_vocabulary() {
        assert_eq!(
            pin2_channel_failure(SecureChannelFailure::CardUnavailable),
            PinPreflightFailure::CardUnavailable
        );
        assert_eq!(
            pin2_channel_failure(SecureChannelFailure::PaceRejected),
            PinPreflightFailure::Transport
        );
        assert_eq!(
            pin2_channel_failure(SecureChannelFailure::Transport),
            PinPreflightFailure::Transport
        );
        assert_eq!(
            pin2_channel_failure(SecureChannelFailure::Bridge),
            PinPreflightFailure::Bridge
        );
    }

    #[test]
    fn folds_channel_failures_onto_the_qualified_vocabulary() {
        assert_eq!(
            qualified_channel_failure(SecureChannelFailure::CardUnavailable),
            QualifiedSignFailure::CardUnavailable
        );
        assert_eq!(
            qualified_channel_failure(SecureChannelFailure::PaceRejected),
            QualifiedSignFailure::Transport
        );
        assert_eq!(
            qualified_channel_failure(SecureChannelFailure::Transport),
            QualifiedSignFailure::Transport
        );
        assert_eq!(
            qualified_channel_failure(SecureChannelFailure::Bridge),
            QualifiedSignFailure::Bridge
        );
    }
}
