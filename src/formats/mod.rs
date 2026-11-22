// TODO: remove this as the code matures
// An attribute to hide warnings for unused code.
#![allow(dead_code)]
#![allow(unused_imports)]
#![allow(unused_variables)]

use std::error::Error;
use std::fmt;
use std::fmt::{Display, Formatter};
use std::io;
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
    FormatNotSupportedError,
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
            Self::FormatNotSupportedError => write!(f, "format not supported"),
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
    PkixEvidence(PkixEvidenceBuilder<'a>),
    SignedPkixEvidence(SignedPkixEvidence<'a>),
}

impl AttestationData<'static> {
    /// Metadata describing the format of this data.
    pub fn format_metadata(&self) -> FormatMetadata<'static> {
        match self {
            Self::PlainJSON(_) => <PlainJsonBlob as EvidenceFormat>::format_metadata(),
            Self::PkixEvidence(_) => <PkixEvidenceBuilder<'static> as EvidenceFormat>::format_metadata(),
            Self::SignedPkixEvidence(_) => <SignedPkixEvidence<'static> as EvidenceFormat>::format_metadata(),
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
    BinTag(Vec<u8>),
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

