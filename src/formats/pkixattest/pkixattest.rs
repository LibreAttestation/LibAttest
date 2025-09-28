// TODO: remove this as the code matures
// An attribute to hide warnings for unused code.
#![allow(dead_code)]
#![allow(unused_imports)]


// Implements draft-ietf-rats-pkix-key-attestation-01


use der::{Sequence, Decode, Encode};
use der::asn1::{BitString, OctetString};
use der::{oid, Error};

use reportedattributes::*
use reportedentities::*


/*
 * ASN.1 from the draft
 * ---------------------
 * 
 * PkixEvidence ::= SEQUENCE {
 *   tbs                           TbsPkixEvidence,
 *   signatures                    SEQUENCE SIZE (0..MAX) of SignatureBlock,
 *   intermediateCertificates  [0] IMPLICIT SEQUENCE of Certificate OPTIONAL
 *                                 -- As defined in RFC 5280
 * }
 *
 * TbsPkixAttestation ::= SEQUENCE {
 *   version INTEGER,
 *   reportedEntities SEQUENCE SIZE (1..MAX) OF ReportedEntity
 * }
 *
 * SignatureBlock ::= SEQUENCE {
 *  sid                  SignerIdentifier,
 *  signatureAlgorithm   AlgorithmIdentifier,
 *  signatureValue       OCTET STRING
 * }
 * 
 *
 * SignerIdentifier ::= SEQUENCE {
 *  keyId                [0] EXPLICIT OCTET STRING OPTIONAL,
 *  subjectKeyIdentifier [1] EXPLICIT SubjectPublicKeyInfo OPTIONAL,
 *                           -- As defined in RFC 5280
 *  certificate          [2] EXPLICIT Certificate OPTIONAL
 *                           -- As defined in RFC 5280
 * }
 **/


/// Maximum size of ASN.1 SEQUENCEs
/// This is a compiled constant to facilitate fixed-size
/// memory allocation.
/// Intentionally not runtime-configurable and requires re-compile to change.
const ASN1MAX: usize = 32;


// struct PkixEvidence {
//   tbs: TbsPkixAttestation,
//   signatures: [SignatureBlock; ASN1MAX],
//   intermediateCertificates: [Certificate],
// }

// struct TbsPkixEvidence {
//   version: u32,
//   reported_entities: [ReportedEntity; ASN1MAX],
// }

// struct SignatureBlock {
//   cert_chain: [Certificate; ASN1MAX],
//   signature_algorithm: AlgorithmIdentifier,
//   signature_value: Vec<u8>,
// }

// struct ReportedEntity {

// }




// Surely there are already a classes for these that I can import
// UPDATE: yes, look in https://docs.rs/der/latest/der/index.html
struct Certificate{

}

struct AlgorithmIdentifier {

}


