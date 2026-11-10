//! ASN.1 structures for draft-ietf-rats-pkix-key-attestation-08.
//!
//! This module is public for callers that need direct access to the ASN.1 model.

use rasn::prelude::{Any, Integer, ObjectIdentifier, OctetString, SequenceOf};
use rasn::{AsnType, Decode, Decoder, Encode, Encoder};
use rasn_pkix::{AlgorithmIdentifier, Certificate, SubjectPublicKeyInfo};

/// Open-type claim value. The bytes contain the complete DER encoding of one value.
pub type ClaimDerValue = Any;
pub type AttributeValue = ClaimDerValue;
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
pub struct Evidence {
    pub tbs: TbsEvidence,
    #[rasn(size("1.."))]
    pub signatures: SequenceOf<SignatureBlock>,
    #[rasn(tag(explicit(context, 0)), identifier = "intermediateCertificates")]
    pub intermediate_certificates: Option<SequenceOf<Certificate>>,
}

impl Evidence {
    pub fn new(
        tbs: TbsEvidence,
        signatures: SequenceOf<SignatureBlock>,
        intermediate_certificates: Option<SequenceOf<Certificate>>,
    ) -> Self {
        Self {
            tbs,
            signatures,
            intermediate_certificates,
        }
    }

    pub fn validate(&self) -> Result<(), EvidenceValidationError> {
        self.validate_with_oid_root(&super::oids::ID_PKIX_EVIDENCE)
    }

    /// Validate using the `id-evidence` root agreed by the producer and verifier.
    pub fn validate_with_oid_root(&self, root: &ObjectIdentifier) -> Result<(), EvidenceValidationError> {
        self.tbs.validate_with_oid_root(root)?;
        if self.signatures.is_empty() {
            return Err(EvidenceValidationError::NoSignatures);
        }
        for signature in &self.signatures {
            if !signature.sid.has_identifier() {
                return Err(EvidenceValidationError::MissingSignerIdentifier);
            }
            if signature.signature_value.is_empty() {
                return Err(EvidenceValidationError::EmptySignature);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceValidationError {
    UnsupportedVersion,
    NoReportedElements,
    EmptyElement,
    InvalidObjectIdentifier,
    InvalidClaimValue,
    DuplicateElement,
    DuplicateClaim,
    MissingKeyIdentifier,
    DuplicateKeyIdentifier,
    NoSignatures,
    MissingSignerIdentifier,
    EmptySignature,
}

pub type PkixEvidence = Evidence;

#[doc = " Anonymous SEQUENCE OF member "]
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
#[rasn(delegate, identifier = "OBJECT_IDENTIFIER")]
pub struct AnonymousPkixEvidenceKeyCapabilities(pub ObjectIdentifier);

#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
pub struct ReportedClaim {
    #[rasn(identifier = "claimType")]
    pub claim_type: ObjectIdentifier,
    pub value: Any,
}
impl ReportedClaim {
    pub fn new(claim_type: ObjectIdentifier, value: Any) -> Self {
        Self { claim_type, value }
    }
}
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
pub struct ReportedElement {
    #[rasn(identifier = "elementType")]
    pub element_type: ObjectIdentifier,
    #[rasn(size("1.."))]
    pub claims: SequenceOf<ReportedClaim>,
}
impl ReportedElement {
    pub fn new(element_type: ObjectIdentifier, claims: SequenceOf<ReportedClaim>) -> Self {
        Self { element_type, claims }
    }
}

pub type ReportedAttribute = ReportedClaim;
pub type ReportedEntity = ReportedElement;
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
pub struct SignatureBlock {
    pub sid: SignerIdentifier,
    #[rasn(identifier = "signatureAlgorithm")]
    pub signature_algorithm: AlgorithmIdentifier,
    #[rasn(identifier = "signatureValue")]
    pub signature_value: OctetString,
}
impl SignatureBlock {
    pub fn new(sid: SignerIdentifier, signature_algorithm: AlgorithmIdentifier, signature_value: OctetString) -> Self {
        Self {
            sid,
            signature_algorithm,
            signature_value,
        }
    }
}
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
pub struct SignerIdentifier {
    #[rasn(tag(explicit(context, 0)), identifier = "keyId")]
    pub key_id: Option<OctetString>,
    #[rasn(tag(explicit(context, 1)), identifier = "subjectPublicKeyInfo")]
    pub subject_public_key_info: Option<SubjectPublicKeyInfo>,
    #[rasn(tag(explicit(context, 2)))]
    pub certificate: Option<Certificate>,
}
impl SignerIdentifier {
    pub fn new(
        key_id: Option<OctetString>,
        subject_public_key_info: Option<SubjectPublicKeyInfo>,
        certificate: Option<Certificate>,
    ) -> Self {
        Self {
            key_id,
            subject_public_key_info,
            certificate,
        }
    }

    pub fn has_identifier(&self) -> bool {
        self.key_id.is_some() || self.subject_public_key_info.is_some() || self.certificate.is_some()
    }
}
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
pub struct TbsEvidence {
    pub version: Integer,
    #[rasn(size("1.."), identifier = "reportedElements")]
    pub reported_elements: SequenceOf<ReportedElement>,
}
impl TbsEvidence {
    pub fn new(version: Integer, reported_elements: SequenceOf<ReportedElement>) -> Self {
        Self {
            version,
            reported_elements,
        }
    }

    pub fn validate(&self) -> Result<(), EvidenceValidationError> {
        self.validate_with_oid_root(&super::oids::ID_PKIX_EVIDENCE)
    }

    pub fn validate_with_oid_root(&self, root: &ObjectIdentifier) -> Result<(), EvidenceValidationError> {
        super::validate_tbs(self, root)
    }
}

pub type TbsPkixEvidence = TbsEvidence;

#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
#[rasn(delegate)]
pub struct KeyPurposes(pub SequenceOf<ObjectIdentifier>);
