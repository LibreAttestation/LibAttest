// TODO: remove this as the code matures
// An attribute to hide warnings for unused code.
#![allow(dead_code)]
#![allow(unused_imports)]
#![allow(unused_variables)]

use std::fmt;

use std::io;
use crate::formats::pkixattest::PkixAttestErrorCode;

pub mod eat;
pub mod pkixattest;
pub mod plainjson;
// pub mod format_sniffer;

struct FormatVerificationError {
    reason: String,
}

/// A format profile a caller selects when creating keys, CSRs or certificates. Distinct values can
/// be combined, so each future format adds a variant rather than a boolean.
///
/// This enum is `#[non_exhaustive]`: downstream matches must include a wildcard arm, so new
/// profiles can be added without breaking them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FormatProfile {
    PkixAttest,
}

/// The extensions required by the selected profiles. Repeated entries do not duplicate extensions;
/// with no profiles nothing is requested. Rules for resolving conflicts between different profiles
/// are deferred until a second profile exists.
pub fn extension_requests(profiles: &[FormatProfile]) -> crate::crypto::ExtensionRequests {
    let mut requests = crate::crypto::ExtensionRequests::default();
    for profile in profiles {
        match profile {
            FormatProfile::PkixAttest => requests.add(&pkixattest::extension_requests()),
        }
    }
    requests
}

#[derive(Clone, Debug)]
pub enum SupportedFormat {
    PlainJSON,
    PkixAttest,
}

pub trait AttestationFormat {
    fn metadata() -> FormatMetadata<'static>;

    /// Encode to the default encoding.
    /// May return io::Error of type io::ErrorKind::InvalidData if the underlying encode operation
    /// fails.
    fn encode(&self) -> Result<Vec<u8>, io::Error>;

    /// Encode to the specified encoding.
    /// May return io::Error of type io::ErrorKind::Unsupported if the requested encoding is
    /// not supported for this format.
    /// May return io::Error of type io::ErrorKind::InvalidData if the underlying encode operation
    /// fails.
    fn encode_as(&self, encoding: SupportedEncoding) -> Result<Vec<u8>, io::Error>;

    /* Looks like you can't have non-method trait functions -- hunh

     /// Decode from the default encoding.
     /// May return io::Error of type io::ErrorKind::InvalidData if the underlying decode operation
     /// fails.
     fn decode(bytes: &Vec<u8>) -> Result<Self, io::Error> where Self: Sized;


     /// Decode from the specified encoding.
     /// May return io::Error of type io::ErrorKind::Unsupported if the requested encoding is
     /// not supported for this format.
     /// May return io::Error of type io::ErrorKind::InvalidData if the underlying decode operation
     /// fails.
     fn decode_as(bytes: &Vec<u8>, encoding: SupportedEncoding) -> Result<Self, io::Error> where Self: Sized;
    */

    /*
    /// Perform a cryptographic verification.
    /// Formats may specify required setup before calling this, such as setting a verification public key.
    fn verify() -> Result<bool, FormatVerificationError>;
    */
}

#[derive(Clone, Debug)]
pub enum SupportedEncoding {
    Raw,
    Der,
    Json,
    Cbor,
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
    PkixElement(pkixattest::Element), // this is not right. Needs something that holds a list of claims.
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

    /// A list of input / output encodings that this format supports
    pub supported_encodings: &'a [SupportedEncoding],
}

#[derive(Debug)]
pub enum FormatError {
    FormatNotSupportedError,
    EncodingError(String),
    PkixAttestError(PkixAttestErrorCode),
}

impl From<PkixAttestErrorCode> for FormatError {
    fn from(error: PkixAttestErrorCode) -> Self {
        Self::PkixAttestError(error)
    }
}
