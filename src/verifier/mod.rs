//! # Verifier
//!
//! The `verifier` module provides building blocks for building a Verifier according to the following general architecture diagram.
//! Specifically, it contains APIs for parsing Evidence in a standardized format, evaluating it against a given Appraisal Policy, and producing an Attestation Result.
//! The Appraisal Policy can include a range of different types of information, including the cryptographic Trust Anchors to use for evaluating the signatures on Evidence, as well as Reference Values against which to evaluate the claims.
//!
//!
//! ~~~text
//! +-----------------------------+
//! |  Attester (HSM)             |
//! |                             |
//! |      +------------------+   |
//! |      | Target           |   |
//! |      | Environment      |   |
//! |      | (Elements &      |   |
//! |      |  values)         |   |
//! |      +-------+----------+   |
//! |              |              |
//! |              | Collect      |
//! |              | Claims(3)    |
//! |              v              |
//! |      +------------------+   |
//! |      | Attesting        |   |
//! |      | Environment      |   |
//! |      +--------+---------+   |
//! |            ^  |             |
//! |            |  |             |
//! +------------+--+-------------+
//!              |  |
//!  Attestation |  |   Evidence(4)
//!  Request(2)  |  |
//!              |  v
//!      +----------------+   Nonce(1)  +------------+
//!      |                |<------------|            |
//!      |    Presenter   |             |  Verifier  |
//!      |                |------------>|            |
//!      +----------------+ Evidence(5) +------------+
//!                                       ^       |
//!                                       |       |
//!                                  Appraisal    |
//!                                  Policy       |
//!                                               V
//!                                           Attestation
//!                                           Result
//! ~~~
//!
//! [`Verifier`] currently supports PKIX Evidence only, in the draft's CMS envelope
//! ([`SupportedFormat::PkixAttestCms`], see [`crate::formats::pkixattest_cms`]) and in its earlier one
//! ([`SupportedFormat::PkixAttest`]). It checks canonical DER structure, signatures, signer identity, AK certificate
//! key usage and EKU, and certification paths. It does not evaluate nonces or appraise claims, and does not check
//! revocation (CRL or OCSP).
//!
//! The `id-kp-attestationKey` EKU is still a placeholder OID (see
//! [`crate::formats::pkixattest_cms`]), which limits interoperability until the draft assigns it.
//!
//! ## Decoding
//!
//! [`Verifier::new`] is Strict: an element, claim or CMS attribute that it does not recognize is an error. With the
//! `allow_lenient_parsing` feature, `Verifier::new_with` takes a `Strictness` and can accept such items instead; the
//! [`VerificationReport`] then records the mode and lists them. Also with the feature, `None` as the format sniffs
//! it.
//!
//! ## Claims
//!
//! [`Verifier::verify`] says whether the Evidence passes. To act on the claims of CMS Evidence, use
//! [`Verifier::verify_with_data`] instead, which hands out the Evidence that was verified. Don't decode the input a
//! second time to read its claims.
//!
//! ## Countersignatures
//!
//! CMS Evidence may be countersigned, for example by an Endorser, with an EK. Countersignatures are listed in the
//! report, and verified once any EK trust is configured with [`Verifier::add_ek_key`],
//! [`Verifier::add_ek_certificates`] or [`Verifier::add_ek_trust_anchors`]. **They never affect whether the Evidence
//! passes**: which ones are required is the caller's policy. EK trust and AK trust never stand in for each other.

pub mod attestation_results;
#[cfg(feature = "allow_lenient_parsing")]
mod lenient;
mod pkixattest_conversion;

use std::fmt;

use crate::crypto::{CryptoError, PublicKey};
use crate::formats::{EvidenceFormat, FormatError, SupportedFormat};
use crate::formats::pkixattest::SignedPkixEvidence;
use crate::formats::pkixattest_cms::{EkTrust, PkixEvidence, Unverified, Verified};
pub use crate::crypto::key_resolver::{KeyIdResolver, ResolvedKey};
use bouncycastle_utils::ct;

pub use attestation_results::{
    CountersignatureReport, ResultEncoding, SignatureReport, SignatureStatus, UnrecognizedItem, VerificationReport,
};
#[cfg(feature = "allow_lenient_parsing")]
use lenient::resolve_format;
#[cfg(feature = "allow_lenient_parsing")]
pub use crate::formats::Strictness;
use crate::crypto::x509::{public_key_spki_der, Certificate, TrustedKeysAndCerts, SubjectPublicKey};

#[non_exhaustive]
#[derive(Debug)]
pub enum VerifierError {
    UnsupportedFormat,
    /// No format was given, and this build cannot sniff one: the `allow_lenient_parsing` feature is off. Pass
    /// `Some(format)`.
    FormatRequired,
    /// The Evidence could not be decoded. The [`FormatError`] says why.
    Decode(FormatError),
    InvalidAkKey(CryptoError),
    /// The key given to [`Verifier::add_ek_key`] is not a usable public key.
    InvalidEkKey(CryptoError),
}

impl fmt::Display for VerifierError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedFormat => formatter.write_str("only PKIX Evidence verification is supported"),
            Self::FormatRequired => formatter.write_str(
                "the Evidence format must be given: this build has no format sniffer (the allow_lenient_parsing feature is off)",
            ),
            Self::Decode(error) => write!(formatter, "{error}"),
            Self::InvalidAkKey(error) => write!(formatter, "invalid AK public key: {error}"),
            Self::InvalidEkKey(error) => write!(formatter, "invalid EK public key: {error}"),
        }
    }
}

impl std::error::Error for VerifierError {}

enum ParsedEvidence {
    PkixAttest(SignedPkixEvidence<'static>),
    PkixAttestCms(PkixEvidence<'static, Unverified>),
}

/// Evidence that passed verification, as [`Verifier::verify_with_data`] hands it out. Only CMS Evidence has this
/// form.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub enum VerifiedAttestationData {
    /// The claims are its [`elements`](PkixEvidence::elements), and its
    /// [`report`](PkixEvidence::report) is the format's own report of the verification.
    PkixEvidenceCms(PkixEvidence<'static, Verified>),
}

pub struct Verifier {
    evidence: ParsedEvidence,
    ak_keys: Vec<SubjectPublicKey>,
    ak_certificates: Vec<Certificate>,
    trust_anchors: Vec<Certificate>,
    ek_keys: Vec<SubjectPublicKey>,
    ek_certificates: Vec<Certificate>,
    ek_trust_anchors: Vec<Certificate>,
    key_id_resolver: Option<Box<KeyIdResolver>>,
    verification_time: u64,
}

impl Verifier {
    /// Parse one signed PKIX Evidence value, DER or PEM (input that decodes as PEM is PEM). This is
    /// Strict: an element or claim that the built-in registries do not recognize is an error, and so, in CMS
    /// Evidence, is an attribute that the draft's profile does not list.
    ///
    /// With no format provided, what happens depends on the `allow_lenient_parsing` feature. With it, the format
    /// is sniffed from `bytes`, and then decoded Strict. Without it there is no sniffer, and the result is
    /// [`VerifierError::FormatRequired`]. This is the one ungated function whose result depends on the feature,
    /// because the format sniffer is a lenient parser.
    pub fn new(bytes: Vec<u8>, format: Option<SupportedFormat>) -> Result<Self, VerifierError> {
        let format = resolve_format(&bytes, format)?;
        let parsed = match format {
            SupportedFormat::PlainJSON => return Err(VerifierError::UnsupportedFormat),
            SupportedFormat::PkixAttest => {
                ParsedEvidence::PkixAttest(SignedPkixEvidence::decode(&bytes).map_err(VerifierError::Decode)?)
            }
            SupportedFormat::PkixAttestCms => {
                ParsedEvidence::PkixAttestCms(PkixEvidence::decode(&bytes).map_err(VerifierError::Decode)?)
            }
        };
        Ok(Self::from_evidence(parsed))
    }

    /// A Verifier for decoded Evidence, with no trust configured.
    fn from_evidence(evidence: ParsedEvidence) -> Self {
        Self {
            evidence,
            ak_keys: Vec::new(),
            ak_certificates: Vec::new(),
            trust_anchors: Vec::new(),
            ek_keys: Vec::new(),
            ek_certificates: Vec::new(),
            ek_trust_anchors: Vec::new(),
            key_id_resolver: None,
            verification_time: now_unix_seconds(),
        }
    }

    /// Pins a bare AK public key (DER SubjectPublicKeyInfo or PEM `PUBLIC KEY`; certificates are
    /// rejected). A signer using this key is trusted without path validation, whether the Evidence
    /// identifies it by keyId, by SPKI or by a certificate for the key (whose KU/EKU are still
    /// checked). CMS Evidence identifies an uncertified signer by a key ID alone, which a pinned key
    /// matches when the ID is derived from it (see [`PkixEvidence::verify`]); for another key ID, use
    /// [`Self::set_key_id_resolver`].
    pub fn add_ak_key(&mut self, key: Vec<u8>) -> Result<(), VerifierError> {
        pin_key(&mut self.ak_keys, &key).map_err(VerifierError::InvalidAkKey)
    }

    /// Adds AK certificates supplied out of band. This trusts none of them: an AK certificate is
    /// untrusted unless it chains to a certificate added with [`Self::add_trust_anchors`]. That
    /// includes a self-signed one, which is trusted only if it is itself added there.
    /// Not necessary for verifying Evidence that carries AK certificates in the Evidence. For when one of them takes
    /// the place of an included certificate in CMS Evidence, see [`PkixEvidence::verify`].
    pub fn add_ak_certificates(&mut self, certificates: Vec<Certificate>) {
        add_distinct(&mut self.ak_certificates, certificates);
    }

    /// Adds CA certificates used for path building. Every certificate is accepted as a trust anchor
    /// for AK certificates carried in the Evidence or supplied with [`Self::add_ak_certificates`].
    /// They are never trust anchors for EK certificates.
    pub fn add_trust_anchors(&mut self, certificates: Vec<Certificate>) {
        add_distinct(&mut self.trust_anchors, certificates);
    }

    /// Pins a bare EK public key (DER SubjectPublicKeyInfo or PEM `PUBLIC KEY`; certificates are rejected), for
    /// countersignatures on CMS Evidence. A countersigner using it is trusted without path validation; see
    /// [`EkTrust::ek_keys`].
    ///
    /// Any EK setting makes [`Self::verify`] check countersignatures rather than only list them.
    pub fn add_ek_key(&mut self, key: Vec<u8>) -> Result<(), VerifierError> {
        pin_key(&mut self.ek_keys, &key).map_err(VerifierError::InvalidEkKey)
    }

    /// Adds EK certificates supplied out of band: for countersigners whose certificates are not in the Evidence, and
    /// intermediates for path building. This trusts none of them: see [`Self::add_ek_trust_anchors`].
    pub fn add_ek_certificates(&mut self, certificates: Vec<Certificate>) {
        add_distinct(&mut self.ek_certificates, certificates);
    }

    /// Adds trust anchors for EK certificates. They are never trust anchors for AK certificates.
    pub fn add_ek_trust_anchors(&mut self, certificates: Vec<Certificate>) {
        add_distinct(&mut self.ek_trust_anchors, certificates);
    }

    /// Installs a [`KeyIdResolver`] used for signers identified only by a key ID. Without one, such a
    /// signer is reported as malformed, unless, in CMS Evidence, a key pinned with [`Self::add_ak_key`]
    /// is there to match the ID against. Replaces any previous resolver.
    /// See [`KeyIdResolver`] for the trust implications: **returned keys are trusted as-is**.
    pub fn set_key_id_resolver<F>(&mut self, resolver: F)
    where
        F: Fn(&[u8]) -> Option<ResolvedKey> + Send + Sync + 'static,
    {
        self.key_id_resolver = Some(Box::new(resolver));
    }

    pub fn set_verification_time(&mut self, unix_seconds: u64) {
        self.verification_time = unix_seconds;
    }

    /// Verifies the Evidence against the trust configured here, and says whether it passes. It passes only if every
    /// AK signature does (CMS Evidence has one); countersignatures do not count.
    ///
    /// This gives no claims: see [`Self::verify_with_data`].
    pub fn verify(&self) -> (bool, VerificationReport) {
        let (report, _) = self.verify_with_data();
        (report.success, report)
    }

    /// Like [`Self::verify`], and for CMS Evidence that passes also returns it as verified, with its claims.
    ///
    /// The data is `None` if the Evidence does not pass, so there are no claims to act on by mistake. It is also
    /// `None` for [`SupportedFormat::PkixAttest`] Evidence, which has no verified form: check
    /// [`VerificationReport::passed`] for the verdict.
    pub fn verify_with_data(&self) -> (VerificationReport, Option<VerifiedAttestationData>) {
        let trust = TrustedKeysAndCerts {
            ak_keys: &self.ak_keys,
            ak_certificates: &self.ak_certificates,
            trust_anchors: &self.trust_anchors,
        };
        match &self.evidence {
            ParsedEvidence::PkixAttest(evidence) => {
                let (verified, signature_reports) =
                    evidence.verify(&trust, self.key_id_resolver.as_deref(), self.verification_time);
                let signatures = signature_reports.into_iter().map(pkixattest_conversion::signature_report).collect();

                (self.report(verified, signatures, Vec::new()), None)
            }
            ParsedEvidence::PkixAttestCms(evidence) => {
                let ek_trust = EkTrust {
                    ek_keys: &self.ek_keys,
                    ek_certificates: &self.ek_certificates,
                    trust_anchors: &self.ek_trust_anchors,
                };
                let result = evidence.clone().verify(
                    &trust,
                    self.key_id_resolver.as_deref(),
                    Some(&ek_trust),
                    self.verification_time,
                );
                let (success, report, data) = match result {
                    Ok(verified) => {
                        let report = verified.report().clone();
                        (true, report, Some(VerifiedAttestationData::PkixEvidenceCms(verified)))
                    }
                    Err(failed) => (false, failed.report, None),
                };
                (self.report(success, vec![report.signature], report.countersignatures), data)
            }
        }
    }

    /// The report of a verification of this Verifier's Evidence.
    #[cfg(not(feature = "allow_lenient_parsing"))]
    fn report(
        &self,
        success: bool,
        signatures: Vec<SignatureReport>,
        countersignatures: Vec<CountersignatureReport>,
    ) -> VerificationReport {
        VerificationReport { success, signatures, countersignatures }
    }
}

/// Parses a public key to pin, and adds it to `keys` unless it is there.
fn pin_key(keys: &mut Vec<SubjectPublicKey>, key: &[u8]) -> Result<(), CryptoError> {
    let spki_der = public_key_spki_der(key)?;
    let public_key = PublicKey::from_spki_der(&spki_der)?;
    // Compare against every key, rather than stopping at the first match.
    let already_pinned =
        keys.iter().fold(false, |found, existing| found | ct::ct_eq_bytes(&existing.spki_der, &spki_der));
    if !already_pinned {
        keys.push(SubjectPublicKey { spki_der, public_key });
    }
    Ok(())
}

/// Adds those of `certificates` that are not in `list` yet.
fn add_distinct(list: &mut Vec<Certificate>, certificates: Vec<Certificate>) {
    for certificate in certificates {
        // Compared against every certificate, rather than stopping at the first match.
        if !list.iter().fold(false, |found, existing| found | ct::ct_eq_bytes(existing.der(), certificate.der())) {
            list.push(certificate);
        }
    }
}

/// The format to decode `bytes` as: the one given. Without the `allow_lenient_parsing` feature there is no sniffer
/// to find one.
#[cfg(not(feature = "allow_lenient_parsing"))]
fn resolve_format(_bytes: &[u8], format: Option<SupportedFormat>) -> Result<SupportedFormat, VerifierError> {
    format.ok_or(VerifierError::FormatRequired)
}

fn now_unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
