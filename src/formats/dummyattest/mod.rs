use crate::formats::AttestationFormat;
use crate::formats::FormatMetadata;
use crate::formats::SupportedEncoding;

use std::io;
use std::time::SystemTime;

use der::{Sequence, Decode, Encode};
use der::asn1::{OctetString, GeneralizedTime};


const METADATA: FormatMetadata = FormatMetadata {
  name: "DummyAttest",
  description: "A dummy attestation object for testing.",
  supported_encodings: &[SupportedEncoding::Der]
};


#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
#[allow(missing_docs)]
pub struct DummyAttest {
  pub vendor: String,
  pub model: String,
  pub secure_boot: bool,
  pub timestamp: GeneralizedTime,

  /// For dummy testing purposes, b"0000" is a valid signature,
  /// all other values (including empty OctetString) is an
  /// invalid signature (but not malformed).
  pub signature: OctetString
}

impl Default for DummyAttest {
  fn default() -> DummyAttest {
    DummyAttest {
      vendor: String::from(""),
      model: String::from(""),
      secure_boot: false,
      timestamp: GeneralizedTime::from_system_time(SystemTime::now()).expect("Could not decode SystemTime::now()"),
      signature: OctetString::new(b"").unwrap()
    }
  }
}

impl DummyAttest {

  pub fn new() -> Self {
    Default::default()
  }

  /// Decode from the default encoding.
  /// May return io::Error of type io::ErrorKind::InvalidData if the underlying decode operation
  /// fails.
  pub fn decode(bytes: &Vec<u8>) -> Result<Self, io::Error> where Self: Sized {
    Self::decode_as(bytes, SupportedEncoding::Der)
  }
  

  /// Decode from the specified encoding.
  /// May return io::Error of type io::ErrorKind::Unsupported if the requested encoding is
  /// not supported for this format.
  /// May return io::Error of type io::ErrorKind::InvalidData if the underlying decode operation
  /// fails.
  pub fn decode_as(bytes: &Vec<u8>, encoding: SupportedEncoding) -> Result<Self, io::Error> where Self: Sized {
    if let SupportedEncoding::Der = encoding {
      Self::from_der(bytes).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, format!("{err:?}")))
    } else {
      Err(io::Error::new(io::ErrorKind::Unsupported, format!("{} encoding not supported for {}", encoding, METADATA.name)))
    }
  }

  pub fn sign(&mut self) {
    match OctetString::new([00u8, 00u8, 00u8, 00u8]) {
      Ok(sig) => self.signature = sig,
      Err(_) => {
        eprintln!("Error parsing String");
        return
      }
    };
  }
}


impl AttestationFormat for DummyAttest {
  fn metadata() -> FormatMetadata<'static> {
    METADATA
  }


  /// Encode to the default encoding.
  /// May return io::Error of type io::ErrorKind::InvalidData if the underlying encode operation
  /// fails.
  fn encode(&self) -> Result<Vec<u8>, io::Error>{
    self.encode_as(SupportedEncoding::Der)
  }


  
  /// May return io::Error of type io::ErrorKind::Unsupported if the requested encoding is
  /// not supported for this format.
  /// May return io::Error of type io::ErrorKind::InvalidData if the underlying encode operation
  /// fails.
  fn encode_as(&self, encoding: SupportedEncoding) -> Result<Vec<u8>, io::Error> {
    if let SupportedEncoding::Der = encoding {
      self.to_der().map_err(|err| io::Error::new(io::ErrorKind::InvalidData, format!{"{err:?}"} ) )
    } else {
      Err(io::Error::new(io::ErrorKind::Unsupported, format!("{} encoding not supported for {}", encoding, METADATA.name)))
    }
  }
}




/** TESTS **/



#[cfg(test)]
mod tests {
    use super::*;

    use base64::prelude::*;

    /// This is really just for my learning how to code / decode DER.
    #[test]
    fn create_dummy_manual_der() {
      
      // let mut attr = DummyAttest {
      //   vendor: String::from("Dummy Corp"),
      //   model: String::from("Dummy Device 2000"),
      //   secure_boot: false,
      //   timestamp: from_system_time(SystemTime::now()).unwrap(),
      //   signature: OctetString::new(b"").unwrap()
      // };
      let mut attr = DummyAttest::new();
      attr.vendor = String::from("Dummy Corp");
      attr.model = String::from("Dummy Device 2000");
      attr.sign();

      let der_bin = attr.to_der().unwrap();

      println!("{}", BASE64_STANDARD.encode( der_bin.as_slice() ));
      
      assert_eq!(attr.vendor, String::from("Dummy Corp"));

      
      // Now try decoding
      let attr1 = DummyAttest::from_der(&der_bin).unwrap();
      
      assert_eq!(attr1.vendor, String::from("Dummy Corp"));
    }

    #[test]
    fn dummy_encode_decode() -> Result<(), io::Error> {
      let mut attr = DummyAttest {
        vendor: String::from("Dummy Corp"),
        model: String::from("Dummy Device 2000"),
        secure_boot: false,
        signature: OctetString::new(b"").unwrap()
      };

      attr.sign();

      let der_bytes = AttestationFormat::encode(&attr)?;

      let attr1 = AttestationFormat::decode(&der_bytes).unwrap();

      assert_eq!(attr, attr1);
      Ok(())
    }

    /// Success case for .encode() with a known answer test
    #[test]
    fn create_dummy_encode_kat() -> Result<(), io::Error> {
      let mut attr = DummyAttest {
        vendor: String::from("Dummy Corp"),
        model: String::from("Dummy Device 2000"),
        secure_boot: false,
        signature: OctetString::new(b"").unwrap()
      };

      attr.sign();

      let der_bytes = AttestationFormat::encode(&attr)?;

      assert_eq!(der_bytes, BASE64_STANDARD.decode("MCgMCkR1bW15IENvcnAMEUR1bW15IERldmljZSAyMDAwAQEABAQAAAAA").unwrap());
      Ok(())
    }


    /// Success case for .decode() with a known answer test
    #[test]
    fn create_dummy_decode_kat() -> Result<(), io::Error> {
      let mut attr = DummyAttest {
        vendor: String::from("Dummy Corp"),
        model: String::from("Dummy Device 2000"),
        secure_boot: false,
        signature: OctetString::new(b"").unwrap()
      };

      attr.sign();

      let attr1 = AttestationFormat::decode(&BASE64_STANDARD.decode("MCgMCkR1bW15IENvcnAMEUR1bW15IERldmljZSAyMDAwAQEABAQAAAAA").unwrap()).unwrap();

      assert_eq!(attr, attr1);
      Ok(())
    }
    
    /// Success case for .encode_as()
    #[test]
    fn create_dummy_encode_as_der() -> Result<(), io::Error> {
        let mut attr = DummyAttest {
          vendor: String::from("Dummy Corp"),
          model: String::from("Dummy Device 2000"),
          secure_boot: false,
          signature: OctetString::new(b"").unwrap()
        };
  
        attr.sign();
  
        let der_bytes = attr.encode_as(SupportedEncoding::Der)?;

        assert_eq!(der_bytes, BASE64_STANDARD.decode("MCgMCkR1bW15IENvcnAMEUR1bW15IERldmljZSAyMDAwAQEABAQAAAAA").unwrap());
        Ok(())
    }

    /// Failure case for .encode()
    #[test]
    fn create_dummy_encode_as_cbor() -> Result<(), String> {
        let mut attr = DummyAttest {
          vendor: String::from("Dummy Corp"),
          model: String::from("Dummy Device 2000"),
          secure_boot: false,
          signature: OctetString::new(b"").unwrap()
        };
  
        attr.sign();
  
        match AttestationFormat::encode_as(&attr, SupportedEncoding::Cbor) {
          Err(e) => {
           assert_eq!(e.kind(), io::ErrorKind::Unsupported);
           Ok(())
          }
          Ok(_) => {
            Err(String::from("This should have returned an error."))
          }
    }
  }

}