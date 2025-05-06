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

  // TODO: would this be better using the built-in ::from trait? Figure out how to do that.
  ///// Attempts to decode using default assumptions about the format.
  // fn decode(bytes: &[u8]) -> &Self;

  // fn decode_as(bytes: &[u8], encoding: &SupportedEncoding) -> &Self;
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

/*
/// Factory function for creating an instance of a format.
/// Takes a String to isolate the caller from specific code in the
/// Formats module that might be compiled out with conditional compilation flags.
/// See documentation for supported formats.
pub fn Factory(format: &String) -> Format {
    match format {
        "PkixAttestation" => {
            // TODO: construct a PkixAttestation object
        }
    }
}
*/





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