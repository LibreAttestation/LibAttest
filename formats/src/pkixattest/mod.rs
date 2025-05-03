// TODO: remove this as the code matures
// An attribute to hide warnings for unused code.
#![allow(dead_code)]
#![allow(unused_imports)]


// Implements draft-ietf-rats-pkix-key-attestation-00


use der::{Sequence, Decode, Encode};
use der::asn1::{BitString, OctetString};
use der::Error;



/*
 * ASN.1 from the draft
 * ---------------------
 * 
 * PkixAttestation ::= SEQUENCE {
 *   tbs TbsPkixAttestation,
 *   signatures SEQUENCE SIZE (0..MAX) of SignatureBlock
 * }
 *
 * TbsPkixAttestation ::= SEQUENCE {
 *   version INTEGER,
 *   reportedEntities SEQUENCE SIZE (1..MAX) OF ReportedEntity
 * }
 *
 * SignatureBlock ::= SEQUENCE {
 *   certChain SEQUENCE of Certificate,
 *   signatureAlgorithm AlgorithmIdentifier,
 *   signatureValue OCTET STRING
 * }
 * 
 * ReportedEntity ::= SEQUENCE {
 *   entityType         OBJECT IDENTIFIER,
 *   reportedAttributes SEQUENCE SIZE (1..MAX) OF ReportedAttribute
 * }
 **/


/// Maximum size of ASN.1 SEQUENCEs
/// This is a compiled constant to facilitate fixed-size
/// memory allocation.
/// Intentionally not runtime-configurable and requires re-compile to change.
const ASN1MAX: usize = 32;


#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
#[allow(missing_docs)]
pub struct DummyAttest {
  vendor: String,
  model: String,
  secure_boot: bool,
  signature: OctetString
}

impl Default for DummyAttest {
  fn default() -> DummyAttest {
    DummyAttest {
      vendor: String::from(""),
      model: String::from(""),
      secure_boot: false,
      signature: OctetString::new(b"").unwrap()
    }
  }
}
impl DummyAttest {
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


struct PkixAttestation {
  tbs: TbsPkixAttestation,
  signatures: [SignatureBlock; ASN1MAX],
}

struct TbsPkixAttestation {
  version: u32,
  reported_entities: [ReportedEntity; ASN1MAX],
}

struct SignatureBlock {
  cert_chain: [Certificate; ASN1MAX],
  signature_algorithm: AlgorithmIdentifier,
  signature_value: Vec<u8>,
}

struct ReportedEntity {

}




// Surely there are already a classes for these that I can import
struct Certificate{

}

struct AlgorithmIdentifier {

}



use base64::prelude::*;


#[cfg(test)]
mod tests {
    use super::*;

    /// This is really just for my learning how to code / decode DER.
    #[test]
    fn create_dummy() {



      let attr: DummyAttest;
      
      {
        let mut attrmut = DummyAttest {
          vendor: String::from("Dummy Corp"),
          model: String::from("Dummy Device 2000"),
          secure_boot: false,
          signature: OctetString::new(b"").unwrap()
        };

        attrmut.sign();

        attr = attrmut;
      }

      let der_bin = attr.to_der().unwrap();

      println!("{}", BASE64_STANDARD.encode( der_bin.as_slice() ));
      
      assert_eq!(attr.vendor, String::from("Dummy Corp"));

      
      // Now try decoding
      let attr1 = DummyAttest::from_der(&der_bin).unwrap();
      
      assert_eq!(attr1.vendor, String::from("Dummy Corp"));


    }
}