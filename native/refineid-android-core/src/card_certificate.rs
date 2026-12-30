// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Typed public-certificate reads and public-key classification.

use refineid_apdu::{Aid, CardTransport, StatusWord, TransportOutcome};
use refineid_cms::x509::{OwnedCert, PublicKeyAlgorithm};
use refineid_pkcs15::{CertSlot, PKCS15_AID, Pkcs15Error, Pkcs15Ops, QualifiedKeyReference};
use refineid_x509::{EcCurve, PublicKey, UnvalidatedCertificate};

use crate::certificate_validity::validity_start_of_certificate;

const RSA_2048_BITS: usize = 2_048;
const RSA_3072_BITS: usize = 3_072;

/// Supported key profile carried by a card certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CardKeyProfile {
    Rsa2048,
    Rsa3072,
    EcdsaP256,
    EcdsaP384,
}

/// Validated public certificate and its reconstructed key profile.
///
/// Holds the losslessly decoded [`OwnedCert`] and its classified key profile;
/// no raw input buffer survives admission. DER bytes are reconstructed only at
/// the JNI output boundary via [`CardCertificate::to_der`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CardCertificate {
    profile: CardKeyProfile,
    certificate: OwnedCert,
}

impl CardCertificate {
    /// Decode and validate a card certificate from unvalidated boundary bytes.
    pub(crate) fn from_unvalidated(
        certificate: UnvalidatedCertificate,
    ) -> Result<Self, CertificateReadFailure> {
        let owned = OwnedCert::from_der(certificate.as_bytes())
            .map_err(|_| CertificateReadFailure::InvalidCertificate)?;
        let public_key = PublicKey::from_certificate(certificate)
            .map_err(|_| CertificateReadFailure::InvalidCertificate)?;
        let profile = classify_public_key(&public_key)?;
        Ok(Self {
            profile,
            certificate: owned,
        })
    }

    /// The key profile of the certificate.
    #[must_use]
    pub(crate) const fn profile(&self) -> CardKeyProfile {
        self.profile
    }

    /// The decoded, validated certificate.
    #[must_use]
    pub(crate) const fn certificate(&self) -> &OwnedCert {
        &self.certificate
    }

    /// The certificate's `notBefore` in UTC epoch seconds, read directly from
    /// the decoded certificate without re-parsing DER.
    #[must_use]
    pub(crate) fn validity_start_epoch_seconds(&self) -> Option<i64> {
        validity_start_of_certificate(self.certificate.view())
    }

    /// Reconstruct canonical DER at the JNI output boundary.
    #[must_use]
    pub(crate) fn to_der(&self) -> Vec<u8> {
        self.certificate.to_der()
    }
}

/// An X.509 CA certificate whose schema, CA constraints, and public key have
/// been validated.
///
/// Holds only the decoded [`OwnedCert`]; no raw input bytes are retained past
/// admission. Construction rejects malformed or lossy DER, non-CA
/// certificates (missing `BasicConstraints.cA` or `keyCertSign`), and
/// unsupported key algorithms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ValidatedCaCertificate(OwnedCert);

impl ValidatedCaCertificate {
    /// Construct and validate a CA certificate from an unvalidated certificate.
    pub(crate) fn from_unvalidated(
        certificate: UnvalidatedCertificate,
    ) -> Result<Self, CertificateReadFailure> {
        let owned = OwnedCert::from_der(certificate.as_bytes())
            .map_err(|_| CertificateReadFailure::InvalidCertificate)?;
        Self::from_owned(owned)
    }

    /// Construct and validate a CA certificate from an already-admitted [`OwnedCert`].
    pub(crate) fn from_owned(owned: OwnedCert) -> Result<Self, CertificateReadFailure> {
        if owned.issuer_constraints().is_none() {
            return Err(CertificateReadFailure::InvalidCertificate);
        }
        let spki = owned.view().spki;
        let supported_key = match spki.algorithm() {
            PublicKeyAlgorithm::Rsa { .. } => spki.rsa_public_key().is_some(),
            PublicKeyAlgorithm::Ec(_) => spki.ec_public_key_point().is_some(),
            PublicKeyAlgorithm::Other => false,
        };
        if !supported_key {
            return Err(CertificateReadFailure::InvalidCertificate);
        }
        Ok(Self(owned))
    }

    /// Reconstruct canonical DER at the JNI output boundary.
    #[must_use]
    pub(crate) fn to_der(&self) -> Vec<u8> {
        self.0.to_der()
    }
}

/// Validated card Root CA certificate extracted from the card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RootCaCertificate(ValidatedCaCertificate);

impl RootCaCertificate {
    /// Validate and construct a Root CA certificate from an unvalidated certificate.
    pub(crate) fn from_unvalidated(
        certificate: UnvalidatedCertificate,
    ) -> Result<Self, CertificateReadFailure> {
        ValidatedCaCertificate::from_unvalidated(certificate).map(Self)
    }

    /// Validate and construct a Root CA certificate from an already-admitted [`OwnedCert`].
    pub(crate) fn from_owned(owned: OwnedCert) -> Result<Self, CertificateReadFailure> {
        ValidatedCaCertificate::from_owned(owned).map(Self)
    }

    /// Reconstruct canonical DER at the JNI output boundary.
    #[must_use]
    pub(crate) fn to_der(&self) -> Vec<u8> {
        self.0.to_der()
    }
}

/// Validated card Intermediate / Issuing CA certificate extracted from the card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IntermediateCaCertificate(ValidatedCaCertificate);

impl IntermediateCaCertificate {
    /// Validate and construct an Intermediate CA certificate from an unvalidated certificate.
    pub(crate) fn from_unvalidated(
        certificate: UnvalidatedCertificate,
    ) -> Result<Self, CertificateReadFailure> {
        ValidatedCaCertificate::from_unvalidated(certificate).map(Self)
    }

    /// Validate and construct an Intermediate CA certificate from an already-admitted [`OwnedCert`].
    pub(crate) fn from_owned(owned: OwnedCert) -> Result<Self, CertificateReadFailure> {
        ValidatedCaCertificate::from_owned(owned).map(Self)
    }

    /// Reconstruct canonical DER at the JNI output boundary.
    #[must_use]
    pub(crate) fn to_der(&self) -> Vec<u8> {
        self.0.to_der()
    }
}

/// Safe failure classes crossing the native boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CertificateReadFailure {
    CardUnavailable,
    Rejected,
    Transport,
    InvalidCertificate,
    /// The contactless secure channel refused the CAN.
    PaceRejected,
    Bridge,
    /// The card still awaits factory activation.
    #[allow(dead_code)]
    ActivationRequired,
    /// EF.CardAccess names an organization card, which has no CAN.
    OrganizationCard,
}

/// Qualified certificate read together with any ISO/IEC 7816-15 discovered
/// signing profile metadata (used on Estonian eID cards).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DiscoveredQualifiedCert {
    pub(crate) certificate: CardCertificate,
    pub(crate) key_reference: Option<QualifiedKeyReference>,
    pub(crate) application_aid: Option<Aid>,
}

const fn is_slot_absent<E>(error: &Pkcs15Error<E>) -> bool {
    matches!(
        error,
        Pkcs15Error::Status(StatusWord::FileNotFound | StatusWord::ReferenceDataNotFound)
    )
}

fn validate_certificate(
    certificate: UnvalidatedCertificate,
) -> Result<CardCertificate, CertificateReadFailure> {
    CardCertificate::from_unvalidated(certificate)
}

/// Read the authentication certificate (`EF.4331` on FINEID, falling back to
/// ISO/IEC 7816-15 discovery under `PKCS15_AID` for EstEID 2025 without
/// selecting MF so PACE channels stay intact) and reconstruct its public key.
pub(crate) fn read_authentication_certificate<T: CardTransport>(
    transport: &mut T,
) -> Result<CardCertificate, CertificateReadFailure> {
    read_authentication_certificate_with_discovery(transport, false, |_| {})
}

/// Read the authentication certificate on a plain contact transport, allowing
/// `EF.DIR` fallback when `EF.ODF` is not under the standard `PKCS15_AID`.
pub(crate) fn read_authentication_certificate_contact<T: CardTransport>(
    transport: &mut T,
) -> Result<CardCertificate, CertificateReadFailure> {
    read_authentication_certificate_with_discovery(transport, true, |_| {})
}

/// Read the authentication certificate (`EF.4331` on FINEID, falling back to
/// ISO/IEC 7816-15 discovery under `PKCS15_AID` for EstEID 2025).
///
/// EstEID 2025 authentication signing uses the scheme-aware key under
/// `PKCS15_AID`, so only the validated certificate is returned here; qualified
/// signing threads the discovered key reference and optional QSCD AID instead.
pub(crate) fn read_authentication_certificate_with_discovery<T: CardTransport>(
    transport: &mut T,
    allow_ef_dir_fallback: bool,
    progress: impl FnMut(refineid_pkcs15::CertificateProgress),
) -> Result<CardCertificate, CertificateReadFailure> {
    match refineid_pkcs15::read_certificate_with_progress(
        transport,
        CertSlot::Authentication,
        progress,
    ) {
        Ok(certificate) => validate_certificate(certificate),
        Err(error) if is_slot_absent(&error) => {
            let standard_aid =
                Aid::from_slice(PKCS15_AID).map_err(|_| CertificateReadFailure::Bridge)?;
            let profile = match transport.discover_authentication_profile(&standard_aid) {
                Ok(profile) => profile,
                Err(discover_err) if allow_ef_dir_fallback && is_slot_absent(&discover_err) => {
                    match transport.discover_estonian_authentication_profile() {
                        Ok(profile) => profile,
                        Err(err) => {
                            let _ = transport.select_pkcs15_application();
                            return Err(map_pkcs15_error(err));
                        }
                    }
                }
                Err(discover_err) => {
                    let _ = transport.select_pkcs15_application();
                    return Err(map_pkcs15_error(discover_err));
                }
            };
            let certificate_result = transport.read_certificate_at(profile.auth_cert_path());
            let reselect_result = transport.select_pkcs15_application();
            let certificate = certificate_result.map_err(map_pkcs15_error)?;
            reselect_result.map_err(map_pkcs15_error)?;
            validate_certificate(UnvalidatedCertificate::new(certificate.as_bytes().to_vec()))
        }
        Err(error) => Err(map_pkcs15_error(error)),
    }
}

/// Read the qualified certificate (`EF.4332` on FINEID, falling back to
/// ISO/IEC 7816-15 discovery under `PKCS15_AID` for EstEID 2025) and
/// reconstruct its public key before returning its DER.
pub(crate) fn read_qualified_certificate<T: CardTransport>(
    transport: &mut T,
) -> Result<CardCertificate, CertificateReadFailure> {
    read_qualified_certificate_with_discovery(transport, false).map(|found| found.certificate)
}

/// Read the qualified certificate on a plain contact transport, allowing
/// `EF.DIR` fallback when `EF.ODF` is not under the standard `PKCS15_AID`.
pub(crate) fn read_qualified_certificate_contact<T: CardTransport>(
    transport: &mut T,
) -> Result<CardCertificate, CertificateReadFailure> {
    read_qualified_certificate_with_discovery(transport, true).map(|found| found.certificate)
}

/// Read the qualified certificate together with any ISO/IEC 7816-15 discovered
/// signing key reference and application AID.
pub(crate) fn read_qualified_certificate_with_discovery<T: CardTransport>(
    transport: &mut T,
    allow_ef_dir_fallback: bool,
) -> Result<DiscoveredQualifiedCert, CertificateReadFailure> {
    match transport.read_certificate(CertSlot::Signature) {
        Ok(certificate) => Ok(DiscoveredQualifiedCert {
            certificate: validate_certificate(certificate)?,
            key_reference: None,
            application_aid: None,
        }),
        Err(error) if is_slot_absent(&error) => {
            let standard_aid =
                Aid::from_slice(PKCS15_AID).map_err(|_| CertificateReadFailure::Bridge)?;
            let profile = match transport.discover_qualified_signature_profile(&standard_aid) {
                Ok(profile) => profile,
                Err(discover_err) if allow_ef_dir_fallback && is_slot_absent(&discover_err) => {
                    match transport.discover_estonian_qualified_signature_profile() {
                        Ok(profile) => profile,
                        Err(err) => {
                            let _ = transport.select_pkcs15_application();
                            return Err(map_pkcs15_error(err));
                        }
                    }
                }
                Err(discover_err) => {
                    let _ = transport.select_pkcs15_application();
                    return Err(map_pkcs15_error(discover_err));
                }
            };
            let certificate_result = transport.read_certificate_at(profile.sign_cert_path());
            let reselect_result = transport.select_pkcs15_application();
            let certificate = certificate_result.map_err(map_pkcs15_error)?;
            reselect_result.map_err(map_pkcs15_error)?;
            let application_aid = (profile.application_aid().as_bytes() != PKCS15_AID)
                .then(|| profile.application_aid().clone());
            Ok(DiscoveredQualifiedCert {
                certificate: validate_certificate(UnvalidatedCertificate::new(
                    certificate.as_bytes().to_vec(),
                ))?,
                key_reference: Some(profile.sign_key_reference()),
                application_aid,
            })
        }
        Err(error) => Err(map_pkcs15_error(error)),
    }
}

/// The qualified certificate of an organization card, from either of the
/// card's two qualified-signature slots.
pub(crate) fn read_organization_qualified_certificate<T: CardTransport>(
    transport: &mut T,
) -> Result<CardCertificate, CertificateReadFailure> {
    read_card_certificate(transport, CertSlot::Signature)
        .or_else(|_absent| read_card_certificate(transport, CertSlot::SignatureAlt))
}

fn read_card_certificate<T: CardTransport>(
    transport: &mut T,
    slot: CertSlot,
) -> Result<CardCertificate, CertificateReadFailure> {
    let certificate = transport.read_certificate(slot).map_err(map_pkcs15_error)?;
    validate_certificate(certificate)
}

fn classify_public_key(public_key: &PublicKey) -> Result<CardKeyProfile, CertificateReadFailure> {
    match public_key {
        PublicKey::Rsa(rsa) => match rsa.modulus().bit_length() {
            RSA_2048_BITS => Ok(CardKeyProfile::Rsa2048),
            RSA_3072_BITS => Ok(CardKeyProfile::Rsa3072),
            _ => Err(CertificateReadFailure::InvalidCertificate),
        },
        PublicKey::Ecdsa(ec) => match ec.curve() {
            EcCurve::P256 => Ok(CardKeyProfile::EcdsaP256),
            EcCurve::P384 => Ok(CardKeyProfile::EcdsaP384),
        },
    }
}

pub(crate) fn map_pkcs15_error<E>(error: Pkcs15Error<E>) -> CertificateReadFailure {
    match error {
        Pkcs15Error::Outcome(TransportOutcome::NoCard | TransportOutcome::ReaderRemoved) => {
            CertificateReadFailure::CardUnavailable
        }
        Pkcs15Error::Status(_) => CertificateReadFailure::Rejected,
        Pkcs15Error::Transport(_)
        | Pkcs15Error::Outcome(
            TransportOutcome::TimeoutUnknownState
            | TransportOutcome::CardReset
            | TransportOutcome::ProtocolDesync,
        ) => CertificateReadFailure::Transport,
        Pkcs15Error::Empty | Pkcs15Error::TooLarge | Pkcs15Error::InvalidData(_) => {
            CertificateReadFailure::InvalidCertificate
        }
        Pkcs15Error::Outcome(TransportOutcome::Response(_))
        | Pkcs15Error::Aid(_)
        | Pkcs15Error::Command(_) => CertificateReadFailure::Bridge,
    }
}

#[cfg(test)]
pub(crate) mod test_certs {
    use std::time::Duration;

    use refineid_cms::oid::known;
    use refineid_cms::testkit::{
        CONTEXT_0, CertificateSpec, INTEGER, NULL, OBJECT_IDENTIFIER, SEQUENCE, TestCurve, TestKey,
        UTC_TIME, X509_VERSION_3, bit_string, ca_extensions, certificate, name, positive_integer,
        signed, tlv,
    };
    use refineid_cms::x509::{DateTime, OwnedCert};
    use refineid_x509::UnvalidatedCertificate;

    use super::{CardCertificate, CardKeyProfile, RSA_3072_BITS};

    const BITS_PER_OCTET: usize = 8;
    const RSA_3072_MODULUS_BYTES: usize = RSA_3072_BITS / BITS_PER_OCTET;
    /// Highest bit set so the big-endian modulus has exact bit length 3072.
    const RSA_MODULUS_TOP_BIT: u8 = 0x80;
    /// Odd least-significant octet required by RFC 8017 section 3.1.
    const RSA_MODULUS_ODD_TAIL: u8 = 0x01;
    /// Synthetic non-zero interior octet for the test modulus.
    const RSA_MODULUS_BODY_FILL: u8 = 0x55;
    /// Standard Fermat prime public exponent F4 = 65537 (RFC 8017).
    const RSA_PUBLIC_EXPONENT_F4: &[u8] = &[0x01, 0x00, 0x01];
    /// 1 January 2026 00:00:00 UTC.
    const SYNTHETIC_NOT_BEFORE_SECS: u64 = 1_767_225_600;
    /// 1 January 2027 00:00:00 UTC.
    const SYNTHETIC_NOT_AFTER_SECS: u64 = 1_798_761_600;
    /// RFC 5280 section 4.1.2.5.1 requires UTCTime for dates through 2049.
    const SYNTHETIC_NOT_BEFORE_UTC: &[u8] = b"260101000000Z";
    const SYNTHETIC_NOT_AFTER_UTC: &[u8] = b"270101000000Z";
    const SYNTHETIC_SUBJECT: &str = "Synthetic RefineID Test Certificate";
    const SYNTHETIC_P256_SEED: &[u8] = b"refineid-android-test-p256";
    const SYNTHETIC_P384_SEED: &[u8] = b"refineid-android-test-p384";

    fn synthetic_rsa_3072_certificate_der(serial: u8) -> Vec<u8> {
        assert_ne!(serial, 0, "X.509 certificate serial must be positive");
        let issuer_key = TestKey::rsa_2048();
        let mut modulus = vec![RSA_MODULUS_BODY_FILL; RSA_3072_MODULUS_BYTES];
        modulus[0] = RSA_MODULUS_TOP_BIT;
        modulus[RSA_3072_MODULUS_BYTES - 1] = RSA_MODULUS_ODD_TAIL;
        let rsa_public_key = tlv(
            SEQUENCE,
            &[
                positive_integer(&modulus),
                positive_integer(RSA_PUBLIC_EXPONENT_F4),
            ]
            .concat(),
        );
        let spki_algorithm = tlv(
            SEQUENCE,
            &[
                tlv(OBJECT_IDENTIFIER, known::RSA_ENCRYPTION.as_bytes()),
                tlv(NULL, &[]),
            ]
            .concat(),
        );
        let spki = tlv(
            SEQUENCE,
            &[spki_algorithm, bit_string(&rsa_public_key)].concat(),
        );
        let version = tlv(CONTEXT_0, &tlv(INTEGER, &[X509_VERSION_3]));
        let serial_tlv = positive_integer(&[serial]);
        let algorithm = issuer_key.algorithm_identifier();
        let issuer = name(SYNTHETIC_SUBJECT);
        let validity = tlv(
            SEQUENCE,
            &[
                tlv(UTC_TIME, SYNTHETIC_NOT_BEFORE_UTC),
                tlv(UTC_TIME, SYNTHETIC_NOT_AFTER_UTC),
            ]
            .concat(),
        );
        let subject = name(SYNTHETIC_SUBJECT);
        let tbs = tlv(
            SEQUENCE,
            &[
                version, serial_tlv, algorithm, issuer, validity, subject, spki,
            ]
            .concat(),
        );
        signed(&tbs, &issuer_key)
    }

    /// Build raw canonical DER for a synthetic certificate matching `profile`
    /// and `serial` (without bypassing production admission).
    pub(crate) fn synthetic_certificate_der(profile: CardKeyProfile, serial: u8) -> Vec<u8> {
        match profile {
            CardKeyProfile::Rsa3072 => synthetic_rsa_3072_certificate_der(serial),
            CardKeyProfile::Rsa2048 | CardKeyProfile::EcdsaP256 | CardKeyProfile::EcdsaP384 => {
                let key = match profile {
                    CardKeyProfile::Rsa2048 => TestKey::rsa_2048(),
                    CardKeyProfile::EcdsaP256 => {
                        TestKey::derive(TestCurve::P256, SYNTHETIC_P256_SEED)
                    }
                    CardKeyProfile::EcdsaP384 => {
                        TestKey::derive(TestCurve::P384, SYNTHETIC_P384_SEED)
                    }
                    CardKeyProfile::Rsa3072 => unreachable!(),
                };
                let spec = CertificateSpec {
                    serial,
                    subject: SYNTHETIC_SUBJECT,
                    issuer: SYNTHETIC_SUBJECT,
                    not_before: DateTime::from_unix_duration(Duration::from_secs(
                        SYNTHETIC_NOT_BEFORE_SECS,
                    ))
                    .expect("synthetic notBefore fits DateTime"),
                    not_after: DateTime::from_unix_duration(Duration::from_secs(
                        SYNTHETIC_NOT_AFTER_SECS,
                    ))
                    .expect("synthetic notAfter fits DateTime"),
                    extensions: Vec::new(),
                };
                certificate(&spec, &key, &key)
            }
        }
    }

    /// Build raw canonical DER for a synthetic CA certificate with
    /// `BasicConstraints.cA = true` and `keyCertSign`.
    pub(crate) fn synthetic_ca_certificate_der(serial: u8) -> Vec<u8> {
        let key = TestKey::rsa_2048();
        let spec = CertificateSpec {
            serial,
            subject: SYNTHETIC_SUBJECT,
            issuer: SYNTHETIC_SUBJECT,
            not_before: DateTime::from_unix_duration(Duration::from_secs(
                SYNTHETIC_NOT_BEFORE_SECS,
            ))
            .expect("synthetic notBefore fits DateTime"),
            not_after: DateTime::from_unix_duration(Duration::from_secs(SYNTHETIC_NOT_AFTER_SECS))
                .expect("synthetic notAfter fits DateTime"),
            extensions: ca_extensions(),
        };
        certificate(&spec, &key, &key)
    }

    /// Build a real DER-encoded X.509 certificate matching `profile` and
    /// `serial` and admit it through [`CardCertificate::from_unvalidated`].
    pub(crate) fn synthetic_card_certificate(
        profile: CardKeyProfile,
        serial: u8,
    ) -> CardCertificate {
        let der = synthetic_certificate_der(profile, serial);
        let admitted = CardCertificate::from_unvalidated(UnvalidatedCertificate::new(der))
            .expect("synthetic certificate satisfies production validation");
        assert_eq!(admitted.profile(), profile);
        admitted
    }

    /// Build a real validated [`OwnedCert`] for test inputs.
    pub(crate) fn synthetic_owned_cert(profile: CardKeyProfile, serial: u8) -> OwnedCert {
        synthetic_card_certificate(profile, serial)
            .certificate()
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use refineid_apdu::{ResponseApdu, StatusWord, TransportOutcome};
    use refineid_pkcs15::Pkcs15Error;
    use refineid_x509::UnvalidatedCertificate;

    use super::test_certs::{
        synthetic_ca_certificate_der, synthetic_card_certificate, synthetic_certificate_der,
    };
    use super::{
        CardCertificate, CardKeyProfile, CertificateReadFailure, IntermediateCaCertificate,
        RootCaCertificate, map_pkcs15_error,
    };
    use crate::apdu_transport::AndroidTransportError;

    const SYNTHETIC_SERIAL: u8 = 1;
    /// High-bit serial (128) verifying positive DER INTEGER sign padding.
    const HIGH_BIT_SYNTHETIC_SERIAL: u8 = 0x80;
    const SYNTHETIC_DER_SEQUENCE_TAG: u8 = 0x30;
    const SYNTHETIC_DER_EMPTY_LENGTH: u8 = 0x00;
    const SYNTHETIC_DER_OCTET_STRING_TAG: u8 = 0x04;
    const SYNTHETIC_DER_TRAILING_GARBAGE: u8 = 0xFF;

    #[test]
    fn admission_rejects_malformed_truncated_and_trailing_garbage_der() {
        let valid_der =
            synthetic_card_certificate(CardKeyProfile::Rsa2048, SYNTHETIC_SERIAL).to_der();
        let mut with_trailing_garbage = valid_der.clone();
        with_trailing_garbage.push(SYNTHETIC_DER_TRAILING_GARBAGE);

        for invalid in [
            Vec::new(),
            vec![SYNTHETIC_DER_SEQUENCE_TAG, SYNTHETIC_DER_EMPTY_LENGTH],
            vec![SYNTHETIC_DER_OCTET_STRING_TAG, SYNTHETIC_DER_EMPTY_LENGTH],
            valid_der.split_at(valid_der.len().midpoint(0)).0.to_vec(),
            with_trailing_garbage,
        ] {
            assert_eq!(
                CardCertificate::from_unvalidated(UnvalidatedCertificate::new(invalid.clone())),
                Err(CertificateReadFailure::InvalidCertificate)
            );
            assert_eq!(
                RootCaCertificate::from_unvalidated(UnvalidatedCertificate::new(invalid)),
                Err(CertificateReadFailure::InvalidCertificate)
            );
        }
    }

    #[test]
    fn card_certificate_round_trips_canonical_der_for_every_supported_profile() {
        for profile in [
            CardKeyProfile::Rsa2048,
            CardKeyProfile::Rsa3072,
            CardKeyProfile::EcdsaP256,
            CardKeyProfile::EcdsaP384,
        ] {
            let original_der = synthetic_certificate_der(profile, SYNTHETIC_SERIAL);
            let cert = CardCertificate::from_unvalidated(UnvalidatedCertificate::new(
                original_der.clone(),
            ))
            .expect("synthetic certificate admits");
            assert_eq!(cert.profile(), profile);
            assert!(cert.validity_start_epoch_seconds().is_some());
            assert_eq!(cert.to_der(), original_der);
        }
        let high_serial_der =
            synthetic_certificate_der(CardKeyProfile::Rsa3072, HIGH_BIT_SYNTHETIC_SERIAL);
        let high_serial_cert =
            CardCertificate::from_unvalidated(UnvalidatedCertificate::new(high_serial_der.clone()))
                .expect("high-bit serial RSA-3072 certificate admits");
        assert_eq!(high_serial_cert.to_der(), high_serial_der);
    }

    #[test]
    fn ca_certificate_admission_requires_ca_constraints_and_round_trips_der() {
        let leaf_der = synthetic_certificate_der(CardKeyProfile::Rsa2048, SYNTHETIC_SERIAL);
        assert_eq!(
            RootCaCertificate::from_unvalidated(UnvalidatedCertificate::new(leaf_der.clone())),
            Err(CertificateReadFailure::InvalidCertificate)
        );
        assert_eq!(
            IntermediateCaCertificate::from_unvalidated(UnvalidatedCertificate::new(leaf_der)),
            Err(CertificateReadFailure::InvalidCertificate)
        );

        let ca_der = synthetic_ca_certificate_der(SYNTHETIC_SERIAL);
        let root = RootCaCertificate::from_unvalidated(UnvalidatedCertificate::new(ca_der.clone()))
            .expect("CA certificate admits as root");
        assert_eq!(root.to_der(), ca_der);
        let intermediate = IntermediateCaCertificate::from_unvalidated(
            UnvalidatedCertificate::new(ca_der.clone()),
        )
        .expect("CA certificate admits as intermediate");
        assert_eq!(intermediate.to_der(), ca_der);
    }

    #[test]
    fn maps_card_and_transport_failures_without_details() {
        let [success_sw1, success_sw2] = StatusWord::Success.as_u16().to_be_bytes();
        assert_eq!(
            map_pkcs15_error::<AndroidTransportError>(Pkcs15Error::Outcome(
                TransportOutcome::NoCard
            )),
            CertificateReadFailure::CardUnavailable
        );
        assert_eq!(
            map_pkcs15_error::<AndroidTransportError>(Pkcs15Error::Status(
                StatusWord::FileNotFound
            )),
            CertificateReadFailure::Rejected
        );
        assert_eq!(
            map_pkcs15_error(Pkcs15Error::Transport(AndroidTransportError::Backend)),
            CertificateReadFailure::Transport
        );
        assert_eq!(
            map_pkcs15_error::<AndroidTransportError>(Pkcs15Error::InvalidData(
                "synthetic certificate"
            )),
            CertificateReadFailure::InvalidCertificate
        );
        assert_eq!(
            map_pkcs15_error::<AndroidTransportError>(Pkcs15Error::Outcome(
                TransportOutcome::Response(ResponseApdu {
                    body: Vec::new(),
                    sw1: success_sw1,
                    sw2: success_sw2,
                })
            )),
            CertificateReadFailure::Bridge
        );
    }

    struct DiscoveryRestoreTransport {
        responses: std::collections::VecDeque<TransportOutcome>,
        commands: Vec<Vec<u8>>,
    }

    impl DiscoveryRestoreTransport {
        fn new(statuses: &[StatusWord]) -> Self {
            Self {
                responses: statuses
                    .iter()
                    .copied()
                    .map(|status| {
                        let [sw1, sw2] = status.as_u16().to_be_bytes();
                        TransportOutcome::Response(ResponseApdu {
                            body: Vec::new(),
                            sw1,
                            sw2,
                        })
                    })
                    .collect(),
                commands: Vec::new(),
            }
        }
    }

    impl refineid_apdu::CardTransport for DiscoveryRestoreTransport {
        type Error = &'static str;

        fn transmit(
            &mut self,
            command: &refineid_apdu::CommandApdu,
        ) -> Result<TransportOutcome, Self::Error> {
            self.commands.push(command.as_bytes().to_vec());
            self.responses
                .pop_front()
                .ok_or("missing scripted response")
        }

        fn transmit_credential(
            &mut self,
            _command: refineid_apdu::CredentialCommand,
        ) -> Result<TransportOutcome, Self::Error> {
            Err("certificate read must not send credentials")
        }
    }

    #[test]
    fn failed_contactless_discovery_restores_pkcs15_application() {
        // 1. read_certificate -> SELECT PKCS15_AID (9000), SELECT EF (P1=02 -> 6A82, P1=00 -> 6A82)
        // 2. discover_*_profile(&PKCS15_AID) -> SELECT PKCS15_AID (9000), SELECT EF.ODF (P1=02 -> 6982, P1=00 -> 6982)
        // 3. best-effort select_pkcs15_application() -> 9000
        // Authentication slot lives under PKCS15_AID (1 SELECT); Signature slot lives
        // under DF.ESIGN (SELECT MF + SELECT DF.ESIGN = 2 SELECTs).
        let auth_script = [
            StatusWord::Success,
            StatusWord::FileNotFound,
            StatusWord::FileNotFound,
            StatusWord::Success,
            StatusWord::SecurityNotSatisfied,
            StatusWord::SecurityNotSatisfied,
            StatusWord::Success,
        ];
        let mut auth_transport = DiscoveryRestoreTransport::new(&auth_script);
        let auth_result = super::read_authentication_certificate(&mut auth_transport);
        assert_eq!(auth_result, Err(CertificateReadFailure::Rejected));
        let last_auth = auth_transport.commands.last().expect("reselect sent");
        assert!(last_auth.ends_with(refineid_pkcs15::PKCS15_AID));

        let sign_script = [
            StatusWord::Success,
            StatusWord::Success,
            StatusWord::FileNotFound,
            StatusWord::FileNotFound,
            StatusWord::Success,
            StatusWord::SecurityNotSatisfied,
            StatusWord::SecurityNotSatisfied,
            StatusWord::Success,
        ];
        let mut sign_transport = DiscoveryRestoreTransport::new(&sign_script);
        let sign_result = super::read_qualified_certificate(&mut sign_transport);
        assert_eq!(sign_result, Err(CertificateReadFailure::Rejected));
        let last_sign = sign_transport.commands.last().expect("reselect sent");
        assert!(last_sign.ends_with(refineid_pkcs15::PKCS15_AID));

        // Even when the best-effort PKCS15 reselect fails, the original error is preserved.
        let mut restore_fail_script = auth_script;
        *restore_fail_script.last_mut().expect("restore step") = StatusWord::FileNotFound;
        let mut restore_fail_transport = DiscoveryRestoreTransport::new(&restore_fail_script);
        assert_eq!(
            super::read_authentication_certificate(&mut restore_fail_transport),
            Err(CertificateReadFailure::Rejected)
        );
    }
}
