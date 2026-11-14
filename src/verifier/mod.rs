mod pkixattest;
pub mod results;

use std::fmt;

use crate::crypto::{Certificate, CryptoError, PublicKey, public_key_spki_der};
use crate::formats::SupportedFormat;
use crate::formats::pkixattest::parser::{ParseError, ParsedEvidence, parse_evidence};

pub use results::{FailReason, ResultEncoding, SignatureStatus, VerificationReport};

pub struct Verifier {
    parsed: ParsedEvidence,
    trust_anchors: Vec<Certificate>,
    ak_certificates: Vec<pkixattest::AkCertificate>,
    ak_keys: Vec<pkixattest::AkKey>,
    verification_time: u64,
}

#[derive(Debug)]
pub enum VerifierError {
    UnsupportedFormat,
    Parse(ParseError),
    InvalidAkKey(CryptoError),
    InvalidAkCertificate(CryptoError),
    /// Pinned AK keys cannot be combined with AK certificates or trust anchors.
    ConflictingTrustInputs,
    ResultEncoding(String),
}

impl fmt::Display for VerifierError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedFormat => formatter.write_str("only PkixAttest Evidence verification is supported"),
            Self::Parse(error) => write!(formatter, "{error}"),
            Self::InvalidAkKey(error) => write!(formatter, "invalid AK public key: {error}"),
            Self::InvalidAkCertificate(error) => write!(formatter, "invalid AK certificate: {error}"),
            Self::ConflictingTrustInputs => {
                formatter.write_str("pinned AK keys cannot be combined with AK certificates or CA certificates")
            }
            Self::ResultEncoding(error) => write!(formatter, "failed to encode verification result: {error}"),
        }
    }
}

impl std::error::Error for VerifierError {}

impl Verifier {
    /// Parse one PkixAttest Evidence value. With no format provided, PkixAttest is assumed; no
    /// format sniffing or fallback parser is attempted.
    pub fn new(bytes: Vec<u8>, format: Option<SupportedFormat>) -> Result<Self, VerifierError> {
        if matches!(format, Some(SupportedFormat::PlainJSON)) {
            return Err(VerifierError::UnsupportedFormat);
        }
        let parsed = parse_evidence(&bytes).map_err(VerifierError::Parse)?;
        Ok(Self {
            parsed,
            trust_anchors: Vec::new(),
            ak_certificates: Vec::new(),
            ak_keys: Vec::new(),
            verification_time: now_unix_seconds(),
        })
    }

    /// Adds CA certificates used for path building. Every certificate is accepted as a trust anchor
    /// for AK certificates carried in the Evidence or supplied with [`Self::add_ak_certificates`].
    /// Cannot be combined with [`Self::add_ak_key`].
    pub fn add_trust_anchors(&mut self, certificates: Vec<Certificate>) -> Result<(), VerifierError> {
        if !self.ak_keys.is_empty() && !certificates.is_empty() {
            return Err(VerifierError::ConflictingTrustInputs);
        }
        for certificate in certificates {
            if !self
                .trust_anchors
                .iter()
                .any(|existing| existing.der() == certificate.der())
            {
                self.trust_anchors.push(certificate);
            }
        }
        Ok(())
    }

    /// Adds AK certificates supplied out of band. They identify signers that carry only a keyId or
    /// a bare public key in the Evidence, and are validated exactly like a certificate carried in
    /// the Evidence: Key Usage, Extended Key Usage, and a path to a trust anchor. A self-signed AK
    /// certificate is its own trust anchor; any other AK certificate is untrusted unless it chains
    /// to a certificate added with [`Self::add_trust_anchors`]. Cannot be combined with
    /// [`Self::add_ak_key`].
    pub fn add_ak_certificates(&mut self, certificates: Vec<Certificate>) -> Result<(), VerifierError> {
        if !self.ak_keys.is_empty() && !certificates.is_empty() {
            return Err(VerifierError::ConflictingTrustInputs);
        }
        for certificate in certificates {
            if self
                .ak_certificates
                .iter()
                .any(|existing| existing.certificate.der() == certificate.der())
            {
                continue;
            }
            let spki_der = certificate
                .subject_public_key_info_der()
                .map_err(VerifierError::InvalidAkCertificate)?;
            let public_key = PublicKey::from_spki_der(&spki_der).map_err(VerifierError::InvalidAkCertificate)?;
            self.ak_certificates.push(pkixattest::AkCertificate {
                certificate,
                spki_der,
                public_key,
            });
        }
        Ok(())
    }

    /// Pins a bare AK public key (DER SubjectPublicKeyInfo or PEM `PUBLIC KEY`; certificates are
    /// rejected). A signer using this key is trusted without path validation, whether the Evidence
    /// identifies it by keyId, by SPKI or by a certificate for the key (whose KU/EKU are still
    /// checked). Cannot be combined with trust anchors or AK certificates.
    pub fn add_ak_key(&mut self, key: Vec<u8>) -> Result<(), VerifierError> {
        if !self.trust_anchors.is_empty() || !self.ak_certificates.is_empty() {
            return Err(VerifierError::ConflictingTrustInputs);
        }
        let spki_der = public_key_spki_der(&key).map_err(VerifierError::InvalidAkKey)?;
        let public_key = PublicKey::from_spki_der(&spki_der).map_err(VerifierError::InvalidAkKey)?;
        if !self.ak_keys.iter().any(|existing| existing.spki_der == spki_der) {
            self.ak_keys.push(pkixattest::AkKey { spki_der, public_key });
        }
        Ok(())
    }

    pub fn set_verification_time(&mut self, unix_seconds: u64) {
        self.verification_time = unix_seconds;
    }

    pub fn verify(&self) -> VerificationReport {
        pkixattest::verify(
            &self.parsed,
            &pkixattest::TrustInputs {
                trust_anchors: &self.trust_anchors,
                ak_certificates: &self.ak_certificates,
                ak_keys: &self.ak_keys,
            },
            self.verification_time,
        )
    }

    pub fn get_results(&self, encoding: ResultEncoding) -> Result<Vec<u8>, VerifierError> {
        self.verify()
            .encode(encoding)
            .map_err(|error| VerifierError::ResultEncoding(error.to_string()))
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
