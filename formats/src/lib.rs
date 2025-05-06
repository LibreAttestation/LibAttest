// TODO: remove this as the code matures
#![allow(dead_code)]


use std::fmt;

use std::io;

// mod format_sniffer;
pub mod dummyattest;
// pub mod pkixattest;


pub enum SupportedFormats {
  DummyAttest(dummyattest::DummyAttest)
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
      SupportedEncoding::Cbor => write!(f, "{}", "CBOR")
    }
  }
}

pub struct FormatMetadata<'a> {
  
  /// The name of the format, to be used programatically.
  name: &'a str,

  /// Human-readable description.
  description: &'a str,

  /// A list of input / output encodings that this format supports
  supported_encodings: &'a [SupportedEncoding],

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