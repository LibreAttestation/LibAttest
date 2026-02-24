// TODO: remove this as the code matures
// An attribute to hide warnings for unused code.
#![allow(dead_code)]
#![allow(unused_imports)]
#![allow(unused_variables)]

use std::fmt;

use std::io;

pub mod csrattest;
pub mod eat;
pub mod pkixattest;
pub mod plainjson;
// pub mod format_sniffer;

struct FormatVerificationError {
    reason: String,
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

pub enum SupportedEncoding {
    Raw,
    Der,
    Json,
    Cbor,
}

impl fmt::Display for SupportedEncoding {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            SupportedEncoding::Raw => write!(f, "{}", "Raw"),
            SupportedEncoding::Der => write!(f, "{}", "DER"),
            SupportedEncoding::Json => write!(f, "{}", "JSON"),
            SupportedEncoding::Cbor => write!(f, "{}", "CBOR"),
        }
    }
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
}

/** TESTS **/

#[cfg(test)]
mod tests {
    use super::*;

    /// This is really just for my learning how to code / decode DER.
    #[test]
    fn supported_format_display() {
        let raw = SupportedEncoding::Raw;
        assert_eq!(format!("{}", raw), "Raw");

        let der = SupportedEncoding::Der;
        assert_eq!(format!("{}", der), "DER");

        let json = SupportedEncoding::Json;
        assert_eq!(format!("{}", json), "JSON");

        let cbor = SupportedEncoding::Cbor;
        assert_eq!(format!("{}", cbor), "CBOR");
    }
}
