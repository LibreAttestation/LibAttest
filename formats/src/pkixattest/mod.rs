
// An attribute to hide warnings for unused code.
#![allow(dead_code)]


// Implements draft-ietf-rats-pkix-key-attestation-00


use der::{Sequence, Encode};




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
struct DummyAttest {
  vendor: String,
  model: String,
  secure_boot: bool,
  signature: Option<Vec<u8>>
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


    #[test]
    fn create_dummy() {
        let attr = DummyAttest {
          vendor: String::from("Dummy Corp"),
          model:String::from("Dummy Device 2000"),
          secure_boot: false,
          signature: Some(vec![00u8])
        };

        println!("{}", BASE64_STANDARD.encode( attr.to_der().unwrap().as_slice() ));
        
        assert_eq!(attr.vendor, String::from("Dummy Corp"));
    }
}