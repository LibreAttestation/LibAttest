//! # Formats
//!
//! Encoders and decoders for the supported attestation data formats, shared by every other module.
//! Each format implements [`EvidenceFormat`].
//!
//! - [`pkixattest`]: PKIX Key Attestation Evidence (draft-ietf-rats-pkix-key-attestation).
//! - [`plainjson`]: a format proprietary to this library, for debugging and testing.
//!
//! [`format_sniffer`] decodes input whose format isn't known in advance.

// TODO: compile formats out with Cargo features (conditional compilation) rather than making each one
// a separate crate. Probably wants a string-factory pattern, so that callers aren't hard-coded
// against details of this library that might be compiled out.
//
// Formats that could be implemented:
// - Entity Attestation Token (EAT), draft-ietf-rats-eat
// - Conceptual Message Wrapper (CMW), draft-ietf-rats-msg-wrap
// - Crypto4A QASM Attest
// - nShield Warrants
// - CSR Attestation, draft-ietf-lamps-csr-attestation
// - tpm2_attest_certify, per the TPM2 spec
// - WebAuthn, a framework whose proprietary payload formats also need support: Android, Passkey, Yubico
// - Windows Hello
// - AR4SI, draft-ietf-rats-ar4si-08

use std::error::Error;
use std::fmt;
use std::fmt::{Display, Formatter};
use crate::formats::pkixattest::{ParseError, PkixAttestError, PkixEvidenceBuilder, SignedPkixEvidence};
use crate::formats::plainjson::PlainJsonBlob;

pub mod pkixattest;
pub mod plainjson;
pub mod format_sniffer;

/// A format for representing Evidence.
pub trait EvidenceFormat: Sized {
    /// Constructor from a structured JSON representation.
    fn from_json(json_blob: &str) -> Result<Self, FormatError>;

    /// Output a JSON representation.
    fn to_json(&self) -> Result<String, FormatError>;

    /// Encode to this format's default wire encoding.
    ///
    /// May fail if the content cannot be represented (for example, PKIX evidence with no elements).
    fn encode(&self) -> Result<Vec<u8>, FormatError>;

    /// Decode from this format's default wire encoding; the inverse of [`EvidenceFormat::encode`].
    fn decode(data: &[u8]) -> Result<Self, FormatError>;

    /// Any X.509 extensions that must be in a CSR for an AK certificate, if that certificate
    /// is to be allowed to sign this evidence format.
    fn x509_ak_extensions() -> crate::crypto::ExtensionRequests;

    /// Get the metadata for this format.
    fn format_metadata() -> FormatMetadata<'static>;
}

#[derive(Debug, Eq, PartialEq)]
pub enum FormatError {
    EncodingError(String),
    PkixAttestError(PkixAttestError),
    /// Received PKIX Evidence could not be parsed.
    PkixParseError(ParseError),
}

impl From<PkixAttestError> for FormatError {
    fn from(error: PkixAttestError) -> Self {
        Self::PkixAttestError(error)
    }
}

impl Display for FormatError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EncodingError(msg) => write!(f, "encoding error: {msg}"),
            Self::PkixAttestError(e) => write!(f, "{e}"),
            Self::PkixParseError(e) => write!(f, "{e}"),
        }
    }
}

impl Error for FormatError {}

/// An attestation wire format, selected when encoding or decoding evidence, or (as a set) when
/// creating keys, CSRs or certificates; see [`EvidenceFormat::x509_ak_extensions`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SupportedFormat {
    PlainJSON,
    PkixAttest,
}

/// A container for holding data in any supported format.
/// 
/// Marked `#[non_exhaustive]` because this list will grow over time as more supported formats
/// are added.
#[non_exhaustive]
pub enum AttestationData<'a> {
    PlainJSON(PlainJsonBlob),
    PkixEvidence(PkixEvidenceBuilder<'a, 'a>),
    SignedPkixEvidence(SignedPkixEvidence<'a>),
}

impl<'a> AttestationData<'a> {
    /// Metadata describing the format of this data.
    pub fn format_metadata(&self) -> FormatMetadata<'static> {
        match self {
            Self::PlainJSON(_) => <PlainJsonBlob as EvidenceFormat>::format_metadata(),
            Self::PkixEvidence(_) => <PkixEvidenceBuilder<'a, 'a> as EvidenceFormat>::format_metadata(),
            Self::SignedPkixEvidence(_) => <SignedPkixEvidence<'a> as EvidenceFormat>::format_metadata(),
        }
    }

    /// The JSON representation of the contained data; see [`EvidenceFormat::to_json`].
    pub fn to_json(&self) -> Result<String, FormatError> {
        match self {
            Self::PlainJSON(data) => data.to_json(),
            Self::PkixEvidence(data) => data.to_json(),
            Self::SignedPkixEvidence(data) => data.to_json(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    pub t: ClaimType,
    pub v: ClaimValue,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimType {
    String(String),
    PkixClaim(rasn::types::ObjectIdentifier),
}

/// General abstract data types supported by attestation formats.
/// Not all types will be supported by all
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimValue {
    String(String),
    Bytes(Vec<u8>),
    Bool(bool),
    Int(i64),

    /// unix time -- is there a more rust-native way to handle time?
    Time(u64),

    Array(Vec<ClaimValue>),

    /// A measurement value of NULL means that this measurement carries no value;
    /// IE it is a flag.
    /// The exact semantic will vary depending on the format being encoded.
    Null,
}

pub struct FormatMetadata<'a> {
    /// The name of the format, to be used programatically.
    pub name: &'a str,

    /// Human-readable description.
    pub description: &'a str,
}

impl FormatMetadata<'_> {
    /// A JSON object with the `name` and `description` of the format.
    pub fn to_json(&self) -> String {
        serde_json::json!({ "name": self.name, "description": self.description }).to_string()
    }
}

