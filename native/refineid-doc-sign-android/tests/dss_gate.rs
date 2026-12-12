// Copyright 2026 Petri Koistinen
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Independent EU DSS 6.5.1 validation gate over Android's `sign_documents`
//! release completion path (`security-review#63` A15).
//!
//! Signs both `ASiC-E` (`XAdES-BASELINE-LTA`) and `PAdES` (`PAdES-BASELINE-LTA`)
//! through Android's exact UniFFI surface (`sign_documents`, `LocalCardSigner`,
//! `set_http_client`) against offline synthetic authorities and requires EU DSS
//! 6.5.1 to return `TOTAL_PASSED` at `B-LTA` (and `container=ASiC-E` for the
//! container). Run via `sh tools/dss-gate.sh`.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use refineid_cms::oid::known;
use refineid_cms::x509::{DateTime, OwnedCert};
use refineid_doc_sign::digest::Sha1;
use refineid_doc_sign::now_date_time;
use refineid_doc_sign::oids::{AUTHORITY_KEY_IDENTIFIER, SUBJECT_KEY_IDENTIFIER};
use refineid_doc_sign::testkit::{
    CONTEXT_0_PRIMITIVE, CertIdAlgorithm, CertificateSpec, CmsParts, INTEGER,
    KEY_USAGE_NON_REPUDIATION, KEY_USAGE_NON_REPUDIATION_UNUSED, OBJECT_IDENTIFIER, OCTET_STRING,
    OcspSpec, ResponderName, SEQUENCE, TEST_POLICY, TST_INFO_VERSION, TestCurve, TestKey,
    attribute_set, ca_extensions, certificate, cms, content_attributes, crl,
    crl_distribution_points, extension, generalized_time, key_usage, minimal_pdf, ocsp_response,
    positive_integer, signing_certificate_v2, timestamping_extensions, tlv,
};
use refineid_doc_sign::verification::{
    AnchorRole, DocumentFile, GrantedPeriod, SignatureOutcome, TimestampReport, TrustAnchor,
    TrustAnchors, verify,
};
use refineid_doc_sign_android::network::{HttpClient, HttpFailure, set_http_client};
use refineid_doc_sign_android::sign::{
    DocumentFormat, DocumentOutcome, TimestampAuthority, sign_documents,
};
use refineid_doc_sign_android::signer::{CardSignRefusal, DigestBatch, LocalCardSigner};

type TestResult = Result<(), Box<dyn core::error::Error>>;

const PKI_HOST: &str = "pki.android-dss-gate.test";
const ISSUER_URL: &str = "http://pki.android-dss-gate.test/issuing-ca.der";
const OCSP_URL: &str = "http://pki.android-dss-gate.test/ocsp";
const ROOT_CRL_URL: &str = "http://pki.android-dss-gate.test/root.crl";
const TSA_URL: &str = "http://pki.android-dss-gate.test/tsa";
const UNCONTACTED_PUBLIC_ADDRESS: &str = "1.1.1.1";

const ROOT_NAME: &str = "Android DSS Gate Test Root CA";
const ISSUING_NAME: &str = "Android DSS Gate Test Signature CA";
const TSA_NAME: &str = "Android DSS Gate Test Timestamp Authority";
const HOLDER_NAME: &str = "Android DSS Gate Test Holder";

const ROOT_SERIAL: u8 = 1;
const ISSUING_SERIAL: u8 = 2;
const TSA_SERIAL: u8 = 3;
const HOLDER_SERIAL: u8 = 4;

const VALIDITY_MARGIN: Duration = Duration::from_secs(24 * 60 * 60 * 365);
const STATUS_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);
const CRL_AGE: Duration = Duration::from_secs(60 * 60);

const PKI_STATUS_GRANTED: u8 = 0;
const OCSP_NONCE_OID: const_oid::ObjectIdentifier =
    const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.2");
const REQUEST_EXTENSIONS: u8 = 0xA2;
const LONG_FORM: u8 = 0x80;

const TEXT: &[u8] = b"terms agreed under the Android DSS gate";
const LOCALE: &str = "en_US";

const JAVA_VARIABLE: &str = "REFINEID_DSS_JAVA";
const CLASSPATH_VARIABLE: &str = "REFINEID_DSS_CLASSPATH";
const VALIDATOR_CLASS: &str = "DssGate";
const TOTAL_PASSED: &str = "TOTAL_PASSED";
const ASIC_E: &str = "ASiC-E";

struct Pki {
    root_key: TestKey,
    root: Vec<u8>,
    issuing_key: TestKey,
    issuing: Vec<u8>,
    tsa_key: TestKey,
    tsa: Vec<u8>,
    holder_key: TestKey,
    holder: Vec<u8>,
    token_serial: AtomicU8,
}

fn shifted(now: DateTime, offset: Duration, forward: bool) -> DateTime {
    let base = now.unix_duration();
    let moved = if forward {
        base.saturating_add(offset)
    } else {
        base.saturating_sub(offset)
    };
    DateTime::from_unix_duration(moved).unwrap_or(now)
}

fn authority_info_access(ocsp: &str, issuer: &str) -> Vec<u8> {
    const GENERAL_NAME_URI: u8 = 0x86;
    let mut descriptions = Vec::new();
    for (method, url) in [(known::AD_OCSP, ocsp), (known::AD_CA_ISSUERS, issuer)] {
        let mut description = tlv(OBJECT_IDENTIFIER, method.as_bytes());
        description.extend_from_slice(&tlv(GENERAL_NAME_URI, url.as_bytes()));
        descriptions.extend_from_slice(&tlv(SEQUENCE, description));
    }
    extension(
        known::AUTHORITY_INFO_ACCESS,
        false,
        &tlv(SEQUENCE, descriptions),
    )
}

fn key_identifier(key: &TestKey) -> Vec<u8> {
    let spki = key.spki();
    refineid_cms::x509::SpkiDer::try_from(spki.as_slice()).map_or_else(
        |_| Vec::new(),
        |typed| {
            Sha1::of(typed.subject_public_key_bits())
                .as_bytes()
                .to_vec()
        },
    )
}

fn key_identifiers(subject: &TestKey, issuer: Option<&TestKey>) -> Vec<Vec<u8>> {
    let mut extensions = vec![extension(
        SUBJECT_KEY_IDENTIFIER,
        false,
        &tlv(OCTET_STRING, key_identifier(subject)),
    )];
    if let Some(issuer) = issuer {
        extensions.push(extension(
            AUTHORITY_KEY_IDENTIFIER,
            false,
            &tlv(SEQUENCE, tlv(CONTEXT_0_PRIMITIVE, key_identifier(issuer))),
        ));
    }
    extensions
}

impl Pki {
    fn new() -> Self {
        let now = now_date_time();
        let not_before = shifted(now, VALIDITY_MARGIN, false);
        let not_after = shifted(now, VALIDITY_MARGIN, true);
        let root_key = TestKey::derive(TestCurve::P384, b"android-dss-gate-root");
        let issuing_key = TestKey::derive(TestCurve::P384, b"android-dss-gate-issuing");
        let tsa_key = TestKey::derive(TestCurve::P256, b"android-dss-gate-tsa");
        let holder_key = TestKey::derive(TestCurve::P384, b"android-dss-gate-holder");
        let spec = |serial, subject, issuer, extensions| CertificateSpec {
            serial,
            subject,
            issuer,
            not_before,
            not_after,
            extensions,
        };
        let mut root_extensions = ca_extensions();
        root_extensions.extend(key_identifiers(&root_key, None));
        let root = certificate(
            &spec(ROOT_SERIAL, ROOT_NAME, ROOT_NAME, root_extensions),
            &root_key,
            &root_key,
        );
        let mut issuing_extensions = ca_extensions();
        issuing_extensions.extend(key_identifiers(&issuing_key, Some(&root_key)));
        issuing_extensions.push(crl_distribution_points(&[ROOT_CRL_URL]));
        let issuing = certificate(
            &spec(ISSUING_SERIAL, ISSUING_NAME, ROOT_NAME, issuing_extensions),
            &issuing_key,
            &root_key,
        );
        let mut tsa_extensions = timestamping_extensions();
        tsa_extensions.extend(key_identifiers(&tsa_key, Some(&root_key)));
        tsa_extensions.push(crl_distribution_points(&[ROOT_CRL_URL]));
        let tsa = certificate(
            &spec(TSA_SERIAL, TSA_NAME, ROOT_NAME, tsa_extensions),
            &tsa_key,
            &root_key,
        );
        let mut holder_extensions = vec![
            key_usage(KEY_USAGE_NON_REPUDIATION_UNUSED, KEY_USAGE_NON_REPUDIATION),
            authority_info_access(OCSP_URL, ISSUER_URL),
        ];
        holder_extensions.extend(key_identifiers(&holder_key, Some(&issuing_key)));
        let holder = certificate(
            &spec(HOLDER_SERIAL, HOLDER_NAME, ISSUING_NAME, holder_extensions),
            &holder_key,
            &issuing_key,
        );
        Self {
            root_key,
            root,
            issuing_key,
            issuing,
            tsa_key,
            tsa,
            holder_key,
            holder,
            token_serial: AtomicU8::new(1),
        }
    }

    fn root_crl(&self) -> Vec<u8> {
        let now = now_date_time();
        let issued = shifted(now, CRL_AGE, false);
        crl(
            ROOT_NAME,
            &self.root_key,
            issued,
            Some(shifted(now, STATUS_LIFETIME, true)),
            &[],
            issued,
        )
    }

    fn ocsp(&self, request: &[u8]) -> Result<Vec<u8>, HttpFailure> {
        let issuer = OwnedCert::from_der(&self.issuing)
            .map_err(|_| HttpFailure::Transport { retryable: false })?;
        let now = now_date_time();
        let nonce =
            ocsp_nonce_extension(request).ok_or(HttpFailure::Transport { retryable: false })?;
        Ok(ocsp_response(&OcspSpec {
            responder_key: &self.issuing_key,
            responder: ResponderName::ByName(ISSUING_NAME),
            issuer: &issuer,
            serial: HOLDER_SERIAL,
            revoked: None,
            revocation_reason: None,
            produced_at: now,
            this_update: now,
            next_update: Some(shifted(now, STATUS_LIFETIME, true)),
            embedded: Vec::new(),
            cert_id: CertIdAlgorithm::Sha1,
            response_extensions: vec![nonce],
        }))
    }

    fn timestamp(&self, request: &[u8]) -> Result<Vec<u8>, HttpFailure> {
        let fields = content(request)
            .and_then(children)
            .ok_or(HttpFailure::Transport { retryable: false })?;
        let [_version, imprint, rest @ ..] = fields.as_slice() else {
            return Err(HttpFailure::Transport { retryable: false });
        };
        let mut tst_info = tlv(INTEGER, [TST_INFO_VERSION]);
        tst_info.extend_from_slice(&tlv(OBJECT_IDENTIFIER, TEST_POLICY.as_bytes()));
        tst_info.extend_from_slice(imprint);
        let serial = self.token_serial.fetch_add(1, Ordering::Relaxed);
        tst_info.extend_from_slice(&positive_integer(&[serial]));
        tst_info.extend_from_slice(&generalized_time(now_date_time()));
        if let Some(nonce) = rest.iter().find(|field| field.first() == Some(&INTEGER)) {
            tst_info.extend_from_slice(nonce);
        }
        let tst_info = tlv(SEQUENCE, tst_info);
        let mut attributes = content_attributes(known::TST_INFO, self.tsa_key.hash(), &tst_info);
        attributes.push(signing_certificate_v2(&self.tsa));
        let mut parts = CmsParts::attached(&self.tsa_key, &self.tsa, &tst_info);
        parts.econtent_type = known::TST_INFO;
        parts.signed_attributes = Some(attribute_set(&attributes));
        parts.certificates.push(self.root.clone());
        let token = cms(&parts);
        let mut response = tlv(SEQUENCE, tlv(INTEGER, [PKI_STATUS_GRANTED]));
        response.extend_from_slice(&token);
        Ok(tlv(SEQUENCE, response))
    }
}

fn content(der: &[u8]) -> Option<&[u8]> {
    let (header, length) = header(der)?;
    der.get(header..header.checked_add(length)?)
}

fn header(der: &[u8]) -> Option<(usize, usize)> {
    let first = *der.get(1)?;
    if first < LONG_FORM {
        return Some((2, usize::from(first)));
    }
    let count = usize::from(first & !LONG_FORM);
    let bytes = der.get(2..2_usize.checked_add(count)?)?;
    let length = bytes.iter().try_fold(0_usize, |length, byte| {
        length.checked_mul(256)?.checked_add(usize::from(*byte))
    })?;
    Some((2_usize.checked_add(count)?, length))
}

fn children(mut value: &[u8]) -> Option<Vec<&[u8]>> {
    let mut found = Vec::new();
    while !value.is_empty() {
        let (header, length) = header(value)?;
        let end = header.checked_add(length)?;
        found.push(value.get(..end)?);
        value = value.get(end..)?;
    }
    Some(found)
}

fn ocsp_nonce_extension(request: &[u8]) -> Option<Vec<u8>> {
    let tbs = children(content(request)?)?.into_iter().next()?;
    let extensions = children(content(tbs)?)?
        .into_iter()
        .find(|field| field.first() == Some(&REQUEST_EXTENSIONS))?;
    let list = content(content(extensions)?)?;
    let nonce_oid = tlv(OBJECT_IDENTIFIER, OCSP_NONCE_OID.as_bytes());
    children(list)?
        .into_iter()
        .find(|extension| content(extension).is_some_and(|body| body.starts_with(&nonce_oid)))
        .map(<[u8]>::to_vec)
}

struct SyntheticAndroidHttpClient(&'static Pki);

impl HttpClient for SyntheticAndroidHttpClient {
    fn resolve(&self, host: String) -> Result<Vec<String>, HttpFailure> {
        if host == PKI_HOST {
            Ok(vec![UNCONTACTED_PUBLIC_ADDRESS.to_owned()])
        } else {
            Err(HttpFailure::Transport { retryable: false })
        }
    }

    fn get(
        &self,
        url: String,
        _addresses: Vec<String>,
        _max_bytes: u64,
    ) -> Result<Vec<u8>, HttpFailure> {
        match url.as_str() {
            ISSUER_URL => Ok(self.0.issuing.clone()),
            ROOT_CRL_URL => Ok(self.0.root_crl()),
            _ => Err(HttpFailure::Status { code: 404 }),
        }
    }

    fn post(
        &self,
        url: String,
        _addresses: Vec<String>,
        _content_type: String,
        body: Vec<u8>,
        _max_bytes: u64,
    ) -> Result<Vec<u8>, HttpFailure> {
        match url.as_str() {
            OCSP_URL => self.0.ocsp(&body),
            _ => Err(HttpFailure::Status { code: 404 }),
        }
    }

    fn post_authority(
        &self,
        url: String,
        _content_type: String,
        body: Vec<u8>,
        _max_bytes: u64,
        _authorization: Option<String>,
    ) -> Result<Vec<u8>, HttpFailure> {
        match url.as_str() {
            TSA_URL => self.0.timestamp(&body),
            _ => Err(HttpFailure::Status { code: 404 }),
        }
    }
}

struct SyntheticAndroidCard(&'static Pki);

impl LocalCardSigner for SyntheticAndroidCard {
    fn signature_certificate(&self) -> Result<Vec<u8>, CardSignRefusal> {
        Ok(self.0.holder.clone())
    }

    fn sign(&self, batch: DigestBatch) -> Result<Vec<Vec<u8>>, CardSignRefusal> {
        Ok(batch
            .documents
            .iter()
            .map(|document| self.0.holder_key.sign_digest_raw(&document.digest))
            .collect())
    }
}

fn pki() -> &'static Pki {
    static PKI: OnceLock<&'static Pki> = OnceLock::new();
    PKI.get_or_init(|| {
        let pki: &'static Pki = Box::leak(Box::new(Pki::new()));
        set_http_client(Arc::new(SyntheticAndroidHttpClient(pki)));
        pki
    })
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> io::Result<Self> {
        let path = std::env::temp_dir().join(format!(
            "refineid-android-dss-gate-{label}-{}",
            std::process::id()
        ));
        if path.exists() {
            std::fs::remove_dir_all(&path)?;
        }
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn write(&self, name: &str, bytes: &[u8]) -> io::Result<PathBuf> {
        let path = self.0.join(name);
        std::fs::write(&path, bytes)?;
        Ok(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ignored = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug)]
struct DssVerdict {
    format: String,
    indication: String,
    subindication: String,
    container: String,
    transcript: String,
}

fn dss(signed: &Path, root: &Path) -> Result<DssVerdict, String> {
    let java = std::env::var(JAVA_VARIABLE).map_err(|_| {
        format!("{JAVA_VARIABLE} is not set: run the gate through tools/dss-gate.sh")
    })?;
    let classpath = std::env::var(CLASSPATH_VARIABLE).map_err(|_| {
        format!("{CLASSPATH_VARIABLE} is not set: run the gate through tools/dss-gate.sh")
    })?;
    let output = Command::new(java)
        .arg("-cp")
        .arg(classpath)
        .arg(VALIDATOR_CLASS)
        .arg("--anchor")
        .arg(root)
        .arg(signed)
        .output()
        .map_err(|error| format!("cannot run DSS: {error}"))?;
    let transcript = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if !output.status.success() {
        return Err(format!("DSS failed ({}):\n{transcript}", output.status));
    }
    let signatures: Vec<&str> = transcript
        .lines()
        .filter(|line| line.starts_with("signature "))
        .collect();
    let [line] = signatures.as_slice() else {
        return Err(format!("DSS found no single signature:\n{transcript}"));
    };
    let field = |name: &str| {
        line.split_whitespace()
            .find_map(|word| word.strip_prefix(name))
            .unwrap_or_default()
            .to_owned()
    };
    let container = transcript
        .lines()
        .find_map(|line| line.strip_prefix("container="))
        .unwrap_or_default()
        .to_owned();
    Ok(DssVerdict {
        format: field("format="),
        indication: field("indication="),
        subindication: field("subindication="),
        container,
        transcript,
    })
}

fn anchors(pki: &Pki) -> Result<TrustAnchors, Box<dyn core::error::Error>> {
    let root = || OwnedCert::from_der(&pki.root);
    Ok(TrustAnchors::new(vec![
        TrustAnchor::new(
            root()?,
            AnchorRole::CertificateIssuing,
            vec![GrantedPeriod::unbounded()],
        )
        .map_err(|error| format!("{error:?}"))?,
        TrustAnchor::new(
            root()?,
            AnchorRole::TimeStamping,
            vec![GrantedPeriod::unbounded()],
        )
        .map_err(|error| format!("{error:?}"))?,
    ]))
}

const fn anchored(report: &TimestampReport) -> bool {
    matches!(report, TimestampReport::Anchored { .. })
}

fn own_verifier_agrees(pki: &Pki, signed: &[u8]) -> Result<(), String> {
    let anchors = anchors(pki).map_err(|error| error.to_string())?;
    let file = DocumentFile::from_file(signed.to_vec()).map_err(|error| error.to_string())?;
    let report = verify(&file, &anchors, now_date_time()).map_err(|error| error.to_string())?;
    let [row] = report.rows() else {
        return Err(format!("{} signatures, one expected", report.rows().len()));
    };
    let SignatureOutcome::Judged(judged) = row.outcome() else {
        return Err("signature not judged".to_owned());
    };
    if !judged.is_valid() {
        return Err(format!("verdict {:?}", judged.verdict()));
    }
    if !judged.timestamps().iter().any(anchored) {
        return Err("no anchored signature timestamp".to_owned());
    }
    let archived = judged
        .archive_timestamps()
        .iter()
        .any(|archive| anchored(archive.timestamp()))
        || judged
            .covering_document_timestamps()
            .iter()
            .any(|document| anchored(document.timestamp()));
    if archived {
        Ok(())
    } else {
        Err("no anchored archive timestamp".to_owned())
    }
}

fn gate(
    format: DocumentFormat,
    label: &str,
    expected: &str,
    container: Option<&str>,
) -> TestResult {
    let pki = pki();
    let scratch = Scratch::new(label)?;
    let out = scratch.0.join("out");
    std::fs::create_dir_all(&out)?;
    let (name, content) = match format {
        DocumentFormat::Pades => ("document.pdf", minimal_pdf()),
        DocumentFormat::AsicE => ("document.txt", TEXT.to_vec()),
    };
    let input = scratch.write(name, &content)?;
    let root = scratch.write("root.der", &pki.root)?;

    let outcomes = sign_documents(
        Arc::new(SyntheticAndroidCard(pki)),
        vec![input.to_string_lossy().into_owned()],
        out.to_string_lossy().into_owned(),
        format,
        LOCALE.to_owned(),
        vec![TimestampAuthority {
            url: TSA_URL.to_owned(),
            login: None,
        }],
        vec![pki.root.clone()],
        vec![pki.root.clone()],
    )
    .map_err(|error| format!("{label}: Android sign_documents refused B-LTA: {error}"))?;

    let [DocumentOutcome::Signed { document }] = outcomes.as_slice() else {
        return Err(format!("{label}: unexpected outcomes: {outcomes:?}").into());
    };
    let signed_path = PathBuf::from(&document.path);

    let verdict = dss(&signed_path, &root).map_err(|error| format!("{label}: {error}"))?;
    let reached = verdict.format == expected
        && verdict.indication == TOTAL_PASSED
        && container.is_none_or(|kind| verdict.container == kind);
    if !reached {
        return Err(format!(
            "{label}: DSS reports {} {} {} in container {}, required {expected} {TOTAL_PASSED}{}\n{}",
            verdict.format,
            verdict.indication,
            verdict.subindication,
            verdict.container,
            container.map_or_else(String::new, |kind| format!(" in {kind}")),
            verdict.transcript
        )
        .into());
    }

    let signed_bytes = std::fs::read(&signed_path)?;
    own_verifier_agrees(pki, &signed_bytes)
        .map_err(|error| format!("{label}: DSS passed it, but our verifier: {error}"))?;
    Ok(())
}

#[test]
#[ignore = "run via tools/dss-gate.sh"]
fn android_asic_e_reaches_xades_b_lta_in_dss() -> TestResult {
    gate(
        DocumentFormat::AsicE,
        "android-asic-e",
        "XAdES-BASELINE-LTA",
        Some(ASIC_E),
    )
}

#[test]
#[ignore = "run via tools/dss-gate.sh"]
fn android_pades_reaches_pades_b_lta_in_dss() -> TestResult {
    gate(
        DocumentFormat::Pades,
        "android-pades",
        "PAdES-BASELINE-LTA",
        None,
    )
}
