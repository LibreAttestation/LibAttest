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




