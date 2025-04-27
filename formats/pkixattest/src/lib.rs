// An attribute to hide warnings for unused code.
#![allow(dead_code)]


// Implements draft-ietf-rats-pkix-key-attestation-00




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
const SEQMAX: usize = 256;
// TODO: figure out how to write a setter for a global

/// Maximum size of Signature value byte arrays
const SIGMAX: usize = 10000;


struct PkixAttestation {
  tbs: TbsPkixAttestation,
  signatures: [SignatureBlock; SEQMAX],
}

struct TbsPkixAttestation {
  version: u32,
  reported_entities: [ReportedEntity; SEQMAX],
}

struct SignatureBlock {
  cert_chain: [Certificate; SEQMAX],
  signature_algorithm: AlgorithmIdentifier,
  signature_value: [u8; SIGMAX],
}

struct ReportedEntity {

}




// Surely there are already a classes for these that I can import
struct Certificate{

}

struct AlgorithmIdentifier {

}