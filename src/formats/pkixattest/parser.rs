use rasn::prelude::ObjectIdentifier;
use rasn_pkix::Certificate as RasnCertificate;
use std::fmt;

use crate::crypto::x509::Certificate;

use super::{KNOWN_CLAIMS, KNOWN_ELEMENTS, asn1};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPkixEvidence {
    pub evidence: asn1::Evidence,
    tbs_der: Vec<u8>,
    pub unrecognized: Vec<UnrecognizedItem>,
    intermediates: Vec<Certificate>,
}

impl ParsedPkixEvidence {
    pub fn tbs_der(&self) -> &[u8] {
        &self.tbs_der
    }

    pub fn intermediates(&self) -> &[Certificate] {
        &self.intermediates
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnrecognizedItem {
    Element(ObjectIdentifier),
    Claim {
        element_type: ObjectIdentifier,
        claim_type: ObjectIdentifier,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    Der(String),
    NonCanonicalDer,
    TrailingData,
    Validation(asn1::EvidenceValidationError),
    InvalidCertificate(usize),
}

impl fmt::Display for ParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Der(error) => write!(formatter, "invalid PKIX Evidence DER: {error}"),
            Self::NonCanonicalDer => formatter.write_str("PKIX Evidence is not canonical DER"),
            Self::TrailingData => formatter.write_str("trailing data after PKIX Evidence"),
            Self::Validation(error) => write!(formatter, "invalid PKIX Evidence: {error:?}"),
            Self::InvalidCertificate(index) => {
                write!(
                    formatter,
                    "intermediate certificate {index} is invalid or non-canonical"
                )
            }
        }
    }
}

impl std::error::Error for ParseError {}

pub fn parse_evidence(der: &[u8]) -> Result<ParsedPkixEvidence, ParseError> {
    let (evidence, remainder) =
        rasn::der::decode_with_remainder::<asn1::Evidence>(der).map_err(|error| ParseError::Der(error.to_string()))?;
    if !remainder.is_empty() {
        return Err(ParseError::TrailingData);
    }

    let canonical = rasn::der::encode(&evidence).map_err(|error| ParseError::Der(error.to_string()))?;
    if canonical != der {
        return Err(ParseError::NonCanonicalDer);
    }

    evidence.validate().map_err(ParseError::Validation)?;

    let mut intermediates = Vec::new();
    if let Some(certificates) = &evidence.intermediate_certificates {
        intermediates.reserve(certificates.len());
        for (index, certificate) in certificates.iter().enumerate() {
            let certificate_der =
                rasn::der::encode::<RasnCertificate>(certificate).map_err(|_| ParseError::InvalidCertificate(index))?;
            let certificate = Certificate::from_der(&certificate_der)
                .map_err(|_| ParseError::InvalidCertificate(index))?;
            intermediates.push(certificate);
        }
    }

    let mut unrecognized = Vec::new();
    for element in &evidence.tbs.reported_elements {
        if !KNOWN_ELEMENTS.iter().any(|known| known.oid == element.element_type) {
            unrecognized.push(UnrecognizedItem::Element(element.element_type.clone()));
            continue;
        }
        for claim in &element.claims {
            if !KNOWN_CLAIMS.iter().any(|known| known.oid == claim.claim_type) {
                unrecognized.push(UnrecognizedItem::Claim {
                    element_type: element.element_type.clone(),
                    claim_type: claim.claim_type.clone(),
                });
            }
        }
    }

    let tbs_der = rasn::der::encode(&evidence.tbs).map_err(|error| ParseError::Der(error.to_string()))?;
    Ok(ParsedPkixEvidence {
        evidence,
        tbs_der,
        unrecognized,
        intermediates,
    })
}

#[cfg(test)]
#[path = "tests/parser_tests.rs"]
mod tests;
