//! ASN.1 structures for draft-ietf-rats-pkix-key-attestation-08.
//!
//! This module is public for callers that need direct access to the ASN.1 model.

use std::collections::HashSet;
use rasn::prelude::{Any, GeneralizedTime, Integer, ObjectIdentifier, OctetString, SequenceOf, Utf8String};
use rasn::{AsnType, Decode, Decoder, Encode, Encoder};
use rasn_pkix::{AlgorithmIdentifier, Certificate, SubjectPublicKeyInfo};
use crate::crypto::der_util::{decode_der_exact, is_canonical_der};
use crate::formats::pkixattest::{asn1, PkixAttestError, oids};
use crate::formats::pkixattest::pkix_evidence::ClaimValueType;
use crate::formats::pkixattest::known_claims::KNOWN_CLAIMS;
use crate::formats::pkixattest::oids::{valid_oid_arcs, ID_EVIDENCE_CLAIM_KEY_IDENTIFIER, ID_EVIDENCE_CLAIM_TRANSACTION_AK_SPKI, ID_EVIDENCE_ELEMENT_KEY, ID_EVIDENCE_ELEMENT_PLATFORM, ID_EVIDENCE_ELEMENT_TRANSACTION};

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
        self.tbs.validate()?;
        if self.signatures.is_empty() {
            return Err(EvidenceValidationError::NoSignatures);
        }
        for signature in &self.signatures {
            if !signature.sid.has_identifier() {
                return Err(EvidenceValidationError::MissingSignerIdentifier);
            }
            if signature.sid.key_id.as_ref().is_some_and(|key_id| key_id.as_ref().is_empty()) {
                return Err(EvidenceValidationError::EmptySignerKeyId);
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
    ClaimElementMismatch,
    InvalidFipsLevel,
    InvalidCcEalLevel,
    ContradictoryDeviceBound,
    DuplicateElement,
    DuplicateClaim,
    MissingKeyIdentifier,
    DuplicateKeyIdentifier,
    NoSignatures,
    MissingSignerIdentifier,
    EmptySignerKeyId,
    EmptySignature,
}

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

    /// Perform a structural validation of the TbsEvidence (not a cryptographic signature validation).
    pub fn validate(&self) -> Result<(), EvidenceValidationError> {
        use asn1::EvidenceValidationError as Error;

        if self.version != Integer::from(1) {
            return Err(Error::UnsupportedVersion);
        }
        if self.reported_elements.is_empty() {
            return Err(Error::NoReportedElements);
        }

        let transaction = ID_EVIDENCE_ELEMENT_TRANSACTION.clone();
        let platform = ID_EVIDENCE_ELEMENT_PLATFORM.clone();
        let key = ID_EVIDENCE_ELEMENT_KEY.clone();
        let identifier = ID_EVIDENCE_CLAIM_KEY_IDENTIFIER.clone();
        let ak_spki = ID_EVIDENCE_CLAIM_TRANSACTION_AK_SPKI.clone();
        let mut singleton_elements = HashSet::new();
        let mut previous_key_identifiers = HashSet::new();

        for element in &self.reported_elements {
            if !valid_oid_arcs(element.element_type.as_ref()) {
                return Err(Error::InvalidObjectIdentifier);
            }
            if element.claims.is_empty() {
                return Err(Error::EmptyElement);
            }
            if (element.element_type == transaction || element.element_type == platform)
                && !singleton_elements.insert(element.element_type.clone())
            {
                return Err(Error::DuplicateElement);
            }
            let mut seen_claims = HashSet::new();
            let mut key_identifiers = HashSet::new();
            let mut attestation_keys = HashSet::new();
            for claim in &element.claims {
                if !valid_oid_arcs(claim.claim_type.as_ref()) {
                    return Err(Error::InvalidObjectIdentifier);
                }
                let config = KNOWN_CLAIMS
                    .iter()
                    .find(|config| config.oid == claim.claim_type)
                    .copied();
                if let Some(config) = config {
                    if element.element_type != config.element_type {
                        return Err(Error::ClaimElementMismatch);
                    }
                    if !validate_claim_der(&config.valuetype, &claim.value) {
                        return Err(Error::InvalidClaimValue);
                    }
                    if !config.allow_duplicates && !seen_claims.insert(claim.claim_type.clone()) {
                        return Err(Error::DuplicateClaim);
                    }
                } else if decode_der_exact::<Any>(claim.value.as_bytes()).is_none() {
                    return Err(Error::InvalidClaimValue);
                }

                if element.element_type == key && claim.claim_type == identifier {
                    let id = decode_der_exact::<Utf8String>(claim.value.as_bytes()).ok_or(Error::InvalidClaimValue)?;
                    key_identifiers.insert(id);
                }
                if element.element_type == transaction
                    && claim.claim_type == ak_spki
                    && !attestation_keys.insert(claim.value.as_bytes().to_vec())
                {
                    return Err(Error::DuplicateClaim);
                }
            }
            if element.element_type == platform {
                let fips_level = element
                    .claims
                    .iter()
                    .find(|claim| claim.claim_type == *oids::ID_EVIDENCE_CLAIM_PLATFORM_FIPSLEVEL);
                if let Some(claim) = fips_level {
                    let value = decode_der_exact::<Integer>(claim.value.as_bytes()).ok_or(Error::InvalidClaimValue)?;
                    if value < Integer::from(1) || value > Integer::from(4) {
                        return Err(Error::InvalidFipsLevel);
                    }
                }

                let cc_scheme = element
                    .claims
                    .iter()
                    .find(|claim| claim.claim_type == *oids::ID_EVIDENCE_CLAIM_PLATFORM_CCSCHEME)
                    .and_then(|claim| decode_der_exact::<Utf8String>(claim.value.as_bytes()));
                let cc_eal_level = element
                    .claims
                    .iter()
                    .find(|claim| claim.claim_type == *oids::ID_EVIDENCE_CLAIM_PLATFORM_CCEALLEVEL)
                    .and_then(|claim| decode_der_exact::<Utf8String>(claim.value.as_bytes()));
                if cc_scheme.is_some_and(|scheme| {
                    let scheme = scheme.to_string();
                    (scheme.starts_with("ISO15408") || scheme.starts_with("CCRA") || scheme.starts_with("EUCC"))
                        && cc_eal_level.is_some_and(|level| !valid_cc_eal_level(&level.to_string()))
                }) {
                    return Err(Error::InvalidCcEalLevel);
                }
            }
            if element.element_type == key {
                if key_identifiers.is_empty() {
                    return Err(Error::MissingKeyIdentifier);
                }
                if key_identifiers.iter().any(|id| previous_key_identifiers.contains(id)) {
                    return Err(Error::DuplicateKeyIdentifier);
                }
                previous_key_identifiers.extend(key_identifiers);

                let mut device_bound = false;
                let mut local = None;
                let mut extractable = None;
                let mut never_extractable = None;
                for claim in &element.claims {
                    let target = if claim.claim_type == *oids::ID_EVIDENCE_CLAIM_KEY_DEVICE_BOUND {
                        Some(&mut device_bound)
                    } else if claim.claim_type == *oids::ID_EVIDENCE_CLAIM_KEY_LOCAL {
                        Some(local.get_or_insert(false))
                    } else if claim.claim_type == *oids::ID_EVIDENCE_CLAIM_KEY_EXTRACTABLE {
                        Some(extractable.get_or_insert(false))
                    } else if claim.claim_type == *oids::ID_EVIDENCE_CLAIM_KEY_NEVER_EXTRACTABLE {
                        Some(never_extractable.get_or_insert(false))
                    } else {
                        None
                    };
                    if let Some(target) = target {
                        *target = decode_der_exact::<bool>(claim.value.as_bytes()).ok_or(Error::InvalidClaimValue)?;
                    }
                }
                if device_bound
                    && (local.is_some_and(|value| !value)
                    || extractable.is_some_and(|value| value)
                    || never_extractable.is_some_and(|value| !value))
                {
                    return Err(Error::ContradictoryDeviceBound);
                }
            }
        }
        Ok(())
    }
}


fn valid_cc_eal_level(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 4 || &bytes[..3] != b"EAL" || !(b'1'..=b'7').contains(&bytes[3]) {
        return false;
    }
    if bytes.len() == 4 {
        return true;
    }
    if bytes.get(4) != Some(&b'+') {
        return false;
    }

    let mut index = 5;
    loop {
        if index + 7 > bytes.len()
            || !bytes[index..index + 3].iter().all(u8::is_ascii_uppercase)
            || bytes[index + 3] != b'_'
            || !bytes[index + 4..index + 7].iter().all(u8::is_ascii_uppercase)
            || bytes.get(index + 7) != Some(&b'.')
        {
            return false;
        }
        index += 8;
        let digits_start = index;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        if index == digits_start {
            return false;
        }
        if index == bytes.len() {
            return true;
        }
        if bytes[index] != b',' {
            return false;
        }
        index += 1;
    }
}

#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
#[rasn(delegate)]
pub struct KeyPurposes(pub SequenceOf<ObjectIdentifier>);


/*** Helper Functions ***/

pub(crate) fn validate_claim_der(value_type: &ClaimValueType, value: &Any) -> bool {
    let der = value.as_bytes();
    match value_type {
        ClaimValueType::Bytes => is_canonical_der::<OctetString>(der),
        ClaimValueType::Utf8String => is_canonical_der::<Utf8String>(der),
        ClaimValueType::Bool => is_canonical_der::<bool>(der),
        ClaimValueType::Time => is_canonical_der::<GeneralizedTime>(der),
        ClaimValueType::Int => is_canonical_der::<Integer>(der),
        ClaimValueType::Oid => is_canonical_der::<ObjectIdentifier>(der),
        ClaimValueType::KeyPurposes => is_canonical_der::<asn1::KeyPurposes>(der),
        ClaimValueType::SubjectPublicKeyInfo => is_canonical_der::<SubjectPublicKeyInfo>(der),
        ClaimValueType::Array => is_canonical_der::<Vec<Any>>(der),
        ClaimValueType::Null => der == [0x05, 0x00],
    }
}