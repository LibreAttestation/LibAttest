//! Errors and report types for decoding received PKIX Evidence, which is done by
//! [`SignedPkixEvidence::from_der`](super::SignedPkixEvidence::from_der).

use rasn::prelude::ObjectIdentifier;
use std::fmt;

use super::asn1;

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

#[cfg(test)]
#[path = "tests/parser_tests.rs"]
mod tests;
