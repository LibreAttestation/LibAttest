//! ASN.1 structures for the payload of draft-ietf-rats-pkix-key-attestation (`cms` branch): the
//! `PkixEvidence` that a CMS `SignedData` encapsulates, and the claims model.
//!
//! The CMS structures themselves are added in a later phase.

use std::collections::HashSet;
use bouncycastle_utils::ct;
use rasn::prelude::{Any, GeneralizedTime, Integer, ObjectIdentifier, OctetString, SequenceOf, Utf8String};
use rasn::{AsnType, Decode, Decoder, Encode};
use rasn_pkix::SubjectPublicKeyInfo;
use crate::codecs::der::{decode_der_exact, is_canonical_der};
use crate::formats::pkixattest_cms::{asn1, oids};
use crate::formats::pkixattest_cms::pkix_evidence::ClaimValueType;
use crate::formats::pkixattest_cms::known_claims::KNOWN_CLAIMS;
use crate::formats::pkixattest_cms::oids::{valid_oid_arcs, ID_EVIDENCE_CLAIM_KEY_IDENTIFIER, ID_EVIDENCE_ELEMENT_KEY, ID_EVIDENCE_ELEMENT_PLATFORM, ID_EVIDENCE_ELEMENT_TRANSACTION};

/// Whether `list` holds `value`, compared against every entry rather than stopping at the first match.
fn contains_bytes(list: &[Vec<u8>], value: &[u8]) -> bool {
    list.iter().fold(false, |found, entry| found | ct::ct_eq_bytes(entry, value))
}

/// Adds `value` to `list` unless it is already there; false if it was.
fn insert_bytes(list: &mut Vec<Vec<u8>>, value: &[u8]) -> bool {
    let new = !contains_bytes(list, value);
    if new {
        list.push(value.to_vec());
    }
    new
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
}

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

/// ASN.1 `PkixEvidence ::= SEQUENCE { version INTEGER (1), reportedElements SEQUENCE SIZE (1..MAX) OF
/// ReportedElement }`: the content that the CMS `SignedData` encapsulates.
///
/// It encodes byte-for-byte like `TbsEvidence` of the pre-CMS `pkixattest` module.
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
pub struct PkixEvidence {
    pub version: Integer,
    #[rasn(size("1.."), identifier = "reportedElements")]
    pub reported_elements: SequenceOf<ReportedElement>,
}
impl PkixEvidence {
    pub fn new(version: Integer, reported_elements: SequenceOf<ReportedElement>) -> Self {
        Self {
            version,
            reported_elements,
        }
    }

    /// Perform a structural validation of the PkixEvidence (not a cryptographic signature validation).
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
        let mut singleton_elements = HashSet::new();
        let mut previous_key_identifiers: Vec<Vec<u8>> = Vec::new();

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
            let mut key_identifiers: Vec<Vec<u8>> = Vec::new();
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
                } else if decode_der_exact::<Any>(claim.value.as_bytes()).is_err() {
                    return Err(Error::InvalidClaimValue);
                }

                if element.element_type == key && claim.claim_type == identifier {
                    let id = decode_der_exact::<Utf8String>(claim.value.as_bytes()).map_err(|_| Error::InvalidClaimValue)?;
                    insert_bytes(&mut key_identifiers, id.as_bytes());
                }
            }
            if element.element_type == platform {
                let fips_level = element
                    .claims
                    .iter()
                    .find(|claim| claim.claim_type == *oids::ID_EVIDENCE_CLAIM_PLATFORM_FIPSLEVEL);
                if let Some(claim) = fips_level {
                    let value = decode_der_exact::<Integer>(claim.value.as_bytes()).map_err(|_| Error::InvalidClaimValue)?;
                    if value < Integer::from(1) || value > Integer::from(4) {
                        return Err(Error::InvalidFipsLevel);
                    }
                }

                let cc_scheme = element
                    .claims
                    .iter()
                    .find(|claim| claim.claim_type == *oids::ID_EVIDENCE_CLAIM_PLATFORM_CCSCHEME)
                    .and_then(|claim| decode_der_exact::<Utf8String>(claim.value.as_bytes()).ok());
                let cc_eal_level = element
                    .claims
                    .iter()
                    .find(|claim| claim.claim_type == *oids::ID_EVIDENCE_CLAIM_PLATFORM_CCEALLEVEL)
                    .and_then(|claim| decode_der_exact::<Utf8String>(claim.value.as_bytes()).ok());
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
                // Compare every identifier against every previous one, rather than stopping at the first match.
                let mut duplicate = false;
                for id in &key_identifiers {
                    duplicate |= contains_bytes(&previous_key_identifiers, id);
                }
                if duplicate {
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
                        *target = decode_der_exact::<bool>(claim.value.as_bytes()).map_err(|_| Error::InvalidClaimValue)?;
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
        ClaimValueType::Null => ct::ct_eq_bytes(der, &[0x05, 0x00]),
    }
}

/// The payload is byte-for-byte what `pkixattest` calls `TbsEvidence`, so that the same claims
/// encode identically in both formats.
#[cfg(test)]
mod payload_equality_tests {
    use super::*;
    use crate::formats::pkixattest::{asn1 as pre_cms, PkixEvidenceBuilder as PreCmsBuilder};
    use crate::formats::pkixattest_cms::PkixEvidenceBuilder;

    const JSON: &str = r#"{
        "platform": { "vendor": "Acme", "hwmodel": "eA==", "fipslevel": 2, "cceallevel": "EAL4" },
        "transaction": { "nonce": "AAEC", "timestamp": 1763726400 },
        "key": [ { "key_identifier": "a", "key_spki": "MAowBAYCKgMDAgCq", "key_purpose": ["sign", "1.2.3.4"] },
                 { "key_identifier": "b", "key_device_bound": true } ] }"#;

    #[test]
    fn one_payload_encodes_identically_in_both_modules() {
        let ours = PkixEvidenceBuilder::from_json_with_types(JSON, None, None).unwrap().to_payload_evidence().unwrap();
        let theirs = PreCmsBuilder::from_json_with_types(JSON, None, None).unwrap().to_tbs_evidence().unwrap();
        let der = rasn::der::encode(&ours).unwrap();
        assert_eq!(der, rasn::der::encode(&theirs).unwrap());

        // Each module decodes the other's encoding and gets the same structure back.
        let as_theirs: pre_cms::TbsEvidence = rasn::der::decode(&der).unwrap();
        assert_eq!(as_theirs, theirs);
        let as_ours: PkixEvidence = rasn::der::decode(&rasn::der::encode(&theirs).unwrap()).unwrap();
        assert_eq!(as_ours, ours);
    }

    /// Unrecognized elements and claims travel through both unchanged.
    #[test]
    fn unrecognized_content_encodes_identically_too() {
        let unknown_claim = ReportedClaim::new(
            ObjectIdentifier::new(vec![1, 3, 6, 1, 4, 1, 99999, 2]).unwrap(),
            Any::new(vec![0x30, 0x06, 0x02, 0x01, 0x07, 0x04, 0x01, 0x55]),
        );
        let unknown_element = ObjectIdentifier::new(vec![1, 3, 6, 1, 4, 1, 99999, 1]).unwrap();
        let ours = PkixEvidence::new(Integer::from(1), vec![ReportedElement::new(unknown_element, vec![unknown_claim])]);
        let der = rasn::der::encode(&ours).unwrap();
        let theirs: pre_cms::TbsEvidence = rasn::der::decode(&der).unwrap();
        assert_eq!(rasn::der::encode(&theirs).unwrap(), der);
        assert_eq!(ours.validate(), Ok(()));
        assert_eq!(theirs.validate(), Ok(()));
    }
}
