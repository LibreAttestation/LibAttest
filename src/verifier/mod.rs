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
//! [`Verifier`] currently supports PKIX Evidence only. It checks canonical DER structure, signatures,
//! signer identity, AK certificate key usage and EKU, and certification paths. It does not evaluate
//! nonces or appraise claims, and does not check revocation (CRL or OCSP).
//!
//! The `id-kp-attestationKey` EKU is still a placeholder OID (see
//! [`crate::formats::pkixattest`]), which limits interoperability until the draft assigns it.

pub mod attestation_results;
#[cfg(feature = "allow_lenient_parsing")]
mod lenient;

use std::fmt;

use crate::crypto::{CryptoError, PublicKey};
use crate::formats::{EvidenceFormat, FormatError, SupportedFormat};
use crate::formats::pkixattest::SignedPkixEvidence;
pub use crate::crypto::key_resolver::{KeyIdResolver, ResolvedKey};
use bouncycastle_utils::ct;

pub use attestation_results::{ResultEncoding, SignatureStatus, VerificationReport};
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
}

impl fmt::Display for VerifierError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedFormat => formatter.write_str("only PkixAttest Evidence verification is supported"),
            Self::FormatRequired => formatter.write_str(
                "the Evidence format must be given: this build has no format sniffer (the allow_lenient_parsing feature is off)",
            ),
            Self::Decode(error) => write!(formatter, "{error}"),
            Self::InvalidAkKey(error) => write!(formatter, "invalid AK public key: {error}"),
        }
    }
}

impl std::error::Error for VerifierError {}

enum ParsedEvidence {
    PkixAttest(SignedPkixEvidence<'static>),
}

pub struct Verifier {
    evidence: ParsedEvidence,
    ak_keys: Vec<SubjectPublicKey>,
    ak_certificates: Vec<Certificate>,
    trust_anchors: Vec<Certificate>,
    key_id_resolver: Option<Box<KeyIdResolver>>,
    verification_time: u64,
}

impl Verifier {
    /// Parse one PkixAttest Evidence value, DER or PEM (input that decodes as PEM is PEM). This is
    /// Strict: an element or claim that the built-in registries do not recognize is an error.
    ///
    /// With no format provided, what happens depends on the `allow_lenient_parsing` feature. With it, the format
    /// is sniffed from `bytes`, and then decoded Strict. Without it there is no sniffer, and the result is
    /// [`VerifierError::FormatRequired`]. This is the one ungated function whose result depends on the feature,
    /// because the format sniffer is a lenient parser.
    pub fn new(bytes: Vec<u8>, format: Option<SupportedFormat>) -> Result<Self, VerifierError> {
        let format = resolve_format(&bytes, format)?;
        if matches!(format, SupportedFormat::PlainJSON) {
            return Err(VerifierError::UnsupportedFormat);
        }
        let parsed = SignedPkixEvidence::decode(&bytes).map_err(VerifierError::Decode)?;
        Ok(Self::from_evidence(ParsedEvidence::PkixAttest(parsed)))
    }

    /// A Verifier for decoded Evidence, with no trust configured.
    fn from_evidence(evidence: ParsedEvidence) -> Self {
        Self {
            evidence,
            ak_keys: Vec::new(),
            ak_certificates: Vec::new(),
            trust_anchors: Vec::new(),
            key_id_resolver: None,
            verification_time: now_unix_seconds(),
        }
    }

    /// Pins a bare AK public key (DER SubjectPublicKeyInfo or PEM `PUBLIC KEY`; certificates are
    /// rejected). A signer using this key is trusted without path validation, whether the Evidence
    /// identifies it by keyId, by SPKI or by a certificate for the key (whose KU/EKU are still
    /// checked). Cannot be combined with trust anchors or AK certificates.
    pub fn add_ak_key(&mut self, key: Vec<u8>) -> Result<(), VerifierError> {
        let spki_der = public_key_spki_der(&key).map_err(VerifierError::InvalidAkKey)?;
        let public_key = PublicKey::from_spki_der(&spki_der).map_err(VerifierError::InvalidAkKey)?;
        // Compare against every key, rather than stopping at the first match.
        let already_pinned =
            self.ak_keys.iter().fold(false, |found, existing| found | ct::ct_eq_bytes(&existing.spki_der, &spki_der));
        if !already_pinned {
            self.ak_keys.push(SubjectPublicKey { spki_der, public_key });
        }
        Ok(())
    }

    /// Adds AK certificates supplied out of band. This trusts none of them: an AK certificate is
    /// untrusted unless it chains to a certificate added with [`Self::add_trust_anchors`]. That
    /// includes a self-signed one, which is trusted only if it is itself added there.
    /// Not necessary for verifying Evidence that carries AK certificates in the Evidence.
    pub fn add_ak_certificates(&mut self, certificates: Vec<Certificate>) {
        for certificate in certificates {
            // Don't re-add duplicates.
            if self.ak_certificates.iter().fold(false, |found, existing| {
                found | ct::ct_eq_bytes(existing.der(), certificate.der())
            }) {
                continue;
            }
            self.ak_certificates.push(certificate);
        }
    }

    /// Adds CA certificates used for path building. Every certificate is accepted as a trust anchor
    /// for AK certificates carried in the Evidence or supplied with [`Self::add_ak_certificates`].
    /// Cannot be combined with [`Self::add_ak_key`].
    pub fn add_trust_anchors(&mut self, certificates: Vec<Certificate>) {
        for certificate in certificates {
            if !self.trust_anchors.iter().fold(false, |found, existing| {
                found | ct::ct_eq_bytes(existing.der(), certificate.der())
            }) {
                self.trust_anchors.push(certificate);
            }
        }
    }

    /// Installs a [`KeyIdResolver`] used for SignatureBlocks that identify their signer only by
    /// `keyId`. Without one, such blocks are reported as malformed. Replaces any previous resolver.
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

    pub fn verify(&self) -> (bool, VerificationReport) {
        match &self.evidence {
            ParsedEvidence::PkixAttest(pkix_evidence) => {
                let (verified, signature_reports) = pkix_evidence.verify(
                    &TrustedKeysAndCerts {
                        ak_keys: &self.ak_keys,
                        ak_certificates: &self.ak_certificates,
                        trust_anchors: &self.trust_anchors,
                    },
                    self.key_id_resolver.as_deref(),
                    self.verification_time,
                );

                (verified, self.report(verified, signature_reports))
            }
        }
    }

    /// The report of a verification of this Verifier's Evidence.
    #[cfg(not(feature = "allow_lenient_parsing"))]
    fn report(&self, success: bool, signatures: Vec<attestation_results::SignatureReport>) -> VerificationReport {
        VerificationReport { success, signatures }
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
