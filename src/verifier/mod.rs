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

use std::fmt;

use crate::crypto::{CryptoError, PublicKey};
use crate::formats::{EvidenceFormat, FormatError, SupportedFormat};
use crate::formats::pkixattest::{ParseError, SignedPkixEvidence};
pub use crate::formats::pkixattest::KeyIdResolver;

pub use attestation_results::{ResultEncoding, SignatureStatus, VerificationReport};
use crate::crypto::x509::{public_key_spki_der, Certificate, TrustedKeysAndCerts, SubjectPublicKey};

#[derive(Debug)]
pub enum VerifierError {
    UnsupportedFormat,
    Parse(ParseError),
    /// Any other failure to decode the Evidence.
    Decode(FormatError),
    InvalidAkKey(CryptoError),
}

impl fmt::Display for VerifierError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedFormat => formatter.write_str("only PkixAttest Evidence verification is supported"),
            Self::Parse(error) => write!(formatter, "{error}"),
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
    /// Parse one PkixAttest Evidence value. With no format provided, PkixAttest is assumed; no
    /// format sniffing or fallback parser is attempted.
    pub fn new(bytes: Vec<u8>, format: Option<SupportedFormat>) -> Result<Self, VerifierError> {
        if matches!(format, Some(SupportedFormat::PlainJSON)) {
            return Err(VerifierError::UnsupportedFormat);
        }
        let parsed = <SignedPkixEvidence<'static> as EvidenceFormat>::decode(&bytes).map_err(|error| match error {
            FormatError::PkixParseError(parse_error) => VerifierError::Parse(parse_error),
            other => VerifierError::Decode(other),
        })?;
        Ok(Self {
            evidence: ParsedEvidence::PkixAttest(parsed),
            ak_keys: Vec::new(),
            ak_certificates: Vec::new(),
            trust_anchors: Vec::new(),
            key_id_resolver: None,
            verification_time: now_unix_seconds(),
        })
    }

    /// Pins a bare AK public key (DER SubjectPublicKeyInfo or PEM `PUBLIC KEY`; certificates are
    /// rejected). A signer using this key is trusted without path validation, whether the Evidence
    /// identifies it by keyId, by SPKI or by a certificate for the key (whose KU/EKU are still
    /// checked). Cannot be combined with trust anchors or AK certificates.
    pub fn add_ak_key(&mut self, key: Vec<u8>) -> Result<(), VerifierError> {
        let spki_der = public_key_spki_der(&key).map_err(VerifierError::InvalidAkKey)?;
        let public_key = PublicKey::from_spki_der(&spki_der).map_err(VerifierError::InvalidAkKey)?;
        if !self.ak_keys.iter().any(|existing| existing.spki_der == spki_der) {
            self.ak_keys.push(SubjectPublicKey { spki_der, public_key });
        }
        Ok(())
    }

    /// Adds AK certificates supplied out of band. A self-signed AK
    /// certificate is its own trust anchor; any other AK certificate is untrusted unless it chains
    /// to a certificate added with [`Self::add_trust_anchors`].
    /// Not necessary for verifying Evidence that carries AK certificates in the Evidence.
    pub fn add_ak_certificates(&mut self, certificates: Vec<Certificate>) {
        for certificate in certificates {
            // Don't re-add duplicates.
            if self
                .ak_certificates
                .iter()
                .any(|existing| existing.der() == certificate.der())
            {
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
            if !self
                .trust_anchors
                .iter()
                .any(|existing| existing.der() == certificate.der())
            {
                self.trust_anchors.push(certificate);
            }
        }
    }

    /// Installs a [`KeyIdResolver`] used for SignatureBlocks that identify their signer only by
    /// `keyId`. Without one, such blocks are reported as malformed. Replaces any previous resolver.
    /// See [`KeyIdResolver`] for the trust implications: **returned keys are trusted as-is**.
    pub fn set_key_id_resolver<F>(&mut self, resolver: F)
    where
        F: Fn(&[u8]) -> (Option<PublicKey>, Option<Certificate>) + 'static,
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

                (verified, VerificationReport {
                    success: verified,
                    signatures: signature_reports,
                })
            }
        }


    }
}

fn now_unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
