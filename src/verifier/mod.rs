mod pkixattest;
pub mod results;

use std::fmt;

use crate::crypto::{Certificate, CryptoError, PublicKey};
use crate::formats::SupportedFormat;
use crate::formats::pkixattest::parser::{ParseError, ParsedEvidence, parse_evidence};

pub use results::{FailReason, ResultEncoding, SignatureStatus, VerificationReport};

pub struct Verifier {
    parsed: ParsedEvidence,
    trust_anchors: Vec<Certificate>,
    ak_certificates: Vec<pkixattest::AkCertificate>,
    verification_time: u64,
}

#[derive(Debug)]
pub enum VerifierError {
    UnsupportedFormat,
    Parse(ParseError),
    InvalidAkKey(CryptoError),
    InvalidAkCertificate(CryptoError),
    ResultEncoding(String),
}

impl fmt::Display for VerifierError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedFormat => formatter.write_str("only PkixAttest Evidence verification is supported"),
            Self::Parse(error) => write!(formatter, "{error}"),
            Self::InvalidAkKey(error) => write!(formatter, "invalid AK public key: {error}"),
            Self::InvalidAkCertificate(error) => write!(formatter, "invalid AK certificate: {error}"),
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
            verification_time: now_unix_seconds(),
        })
    }

    /// Adds CA certificates used for path building. Every certificate is accepted as a trust anchor
    /// for AK certificates carried in the Evidence or supplied with [`Self::add_ak_certificates`].
    /// Cannot be combined with [`Self::add_ak_key`].
    pub fn add_trust_anchors(&mut self, certificates: Vec<Certificate>) -> Result<(), VerifierError> {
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

    /// Adds AK certificates supplied out of band. A self-signed AK
    /// certificate is its own trust anchor; any other AK certificate is untrusted unless it chains
    /// to a certificate added with [`Self::add_trust_anchors`].
    /// Not necessary for verifying Evidence that carries AK certificates in the Evidence.
    pub fn add_ak_certificates(&mut self, certificates: Vec<Certificate>) -> Result<(), VerifierError> {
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

    pub fn set_verification_time(&mut self, unix_seconds: u64) {
        self.verification_time = unix_seconds;
    }

    pub fn verify(&self) -> VerificationReport {
        pkixattest::verify(
            &self.parsed,
            &pkixattest::TrustedCerts {
                trust_anchors: &self.trust_anchors,
                ak_certificates: &self.ak_certificates,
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
