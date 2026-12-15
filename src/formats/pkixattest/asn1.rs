//! ASN.1 structures for draft-ietf-rats-pkix-key-attestation-08.
//!
//! This module is public for callers that need direct access to the ASN.1 model.

use crate::codecs;
use std::collections::HashSet;
use std::fmt;
use bouncycastle_utils::ct;
use rasn::prelude::{Any, GeneralizedTime, Integer, ObjectIdentifier, OctetString, SequenceOf, Utf8String};
use rasn::{AsnType, Decode, Decoder, Encode, Encoder};
use rasn_pkix::{AlgorithmIdentifier, Certificate, SubjectPublicKeyInfo};
use crate::codecs::der::{decode_der_exact, is_canonical_der};
use crate::formats::pkixattest::{asn1, oids};
use crate::formats::pkixattest::pkix_evidence::ClaimValueType;
use crate::formats::pkixattest::known_claims::KNOWN_CLAIMS;
use crate::formats::pkixattest::oids::{valid_oid_arcs, ID_EVIDENCE_CLAIM_KEY_IDENTIFIER, ID_EVIDENCE_CLAIM_TRANSACTION_AK_SPKI, ID_EVIDENCE_ELEMENT_KEY, ID_EVIDENCE_ELEMENT_PLATFORM, ID_EVIDENCE_ELEMENT_TRANSACTION};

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

    /// The signature algorithm as "Name (OID)", for example `ML-DSA-44 (2.16.840.1.101.3.4.3.17)`,
    /// or `Unknown (OID)` for an algorithm this library does not know.
    pub fn algorithm_name(&self) -> String {
        let oid = self.signature_algorithm.algorithm.to_string();
        match crate::crypto::signature_algorithm_name(&oid) {
            Some(name) => format!("{name} ({oid})"),
            None => format!("Unknown ({oid})"),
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

    /// The AK public key, as DER `SubjectPublicKeyInfo`, that this identifier carries directly: the
    /// embedded SPKI, the certificate's SPKI, or, when both are present, their common value.
    ///
    /// `Ok(None)` means it carries neither (it may still have a `keyId`, which can only be resolved
    /// externally). It is an error for either to be malformed, or for the two to differ.
    pub fn embedded_spki_der(&self) -> Result<Option<Vec<u8>>, SignerIdentifierError> {
        let raw_spki_der = self
            .subject_public_key_info
            .as_ref()
            .map(|spki| codecs::der::encode(spki).map_err(|_| SignerIdentifierError::MalformedSpki))
            .transpose()?;
        let cert_spki_der = self
            .certificate
            .as_ref()
            .map(|cert| {
                codecs::der::encode(&cert.tbs_certificate.subject_public_key_info)
                    .map_err(|_| SignerIdentifierError::MalformedCertificate)
            })
            .transpose()?;
        match (raw_spki_der, cert_spki_der) {
            (Some(raw), Some(from_cert)) => {
                if ct::ct_eq_bytes(&raw, &from_cert) {
                    Ok(Some(raw))
                } else {
                    Err(SignerIdentifierError::SpkiCertificateMismatch)
                }
            }
            (Some(spki), None) | (None, Some(spki)) => Ok(Some(spki)),
            (None, None) => Ok(None),
        }
    }
}

/// Why [`SignerIdentifier::embedded_spki_der`] could not produce a public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerIdentifierError {
    /// The embedded `subjectPublicKeyInfo` could not be encoded.
    MalformedSpki,
    /// The embedded certificate could not be encoded.
    MalformedCertificate,
    /// The embedded SPKI and the certificate's SPKI are different keys.
    SpkiCertificateMismatch,
}

impl fmt::Display for SignerIdentifierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MalformedSpki => "Embedded AK SPKI is malformed",
            Self::MalformedCertificate => "Embedded AK Certificate is malformed",
            Self::SpkiCertificateMismatch => "Embedded AK SPKI and AK Certificate SPKI do not match",
        })
    }
}

impl std::error::Error for SignerIdentifierError {}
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
            let mut attestation_keys: Vec<Vec<u8>> = Vec::new();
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
                if element.element_type == transaction
                    && claim.claim_type == ak_spki
                    && !insert_bytes(&mut attestation_keys, claim.value.as_bytes())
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
#[cfg(test)]
mod signer_identifier_tests {
    /// Lifetime of the test certificates: long enough for any test run. They start 5 minutes in the past.
    const CERT_LIFETIME: std::time::Duration = std::time::Duration::from_secs(60 * 60);

    use super::*;
    use crate::crypto::x509::create_test_ca_certificate;
    use crate::crypto::{Signer, SigningAlg, SigningKey};

    /// An ECDSA key, its SPKI (DER), and a certificate for it.
    fn key_and_cert() -> (Vec<u8>, Certificate) {
        let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
        let cert = create_test_ca_certificate(&key, "CN=Test", CERT_LIFETIME).unwrap();
        (
            key.subject_public_key_info_der().unwrap(),
            rasn::der::decode(cert.der()).unwrap(),
        )
    }

    fn spki(der: &[u8]) -> SubjectPublicKeyInfo {
        rasn::der::decode(der).unwrap()
    }

    #[test]
    fn embedded_spki_der_returns_whichever_the_identifier_carries() {
        let (spki_der, cert) = key_and_cert();

        let only_spki = SignerIdentifier::new(None, Some(spki(&spki_der)), None);
        assert_eq!(only_spki.embedded_spki_der(), Ok(Some(spki_der.clone())));

        let only_cert = SignerIdentifier::new(None, None, Some(cert.clone()));
        assert_eq!(only_cert.embedded_spki_der(), Ok(Some(spki_der.clone())));

        let both = SignerIdentifier::new(None, Some(spki(&spki_der)), Some(cert));
        assert_eq!(both.embedded_spki_der(), Ok(Some(spki_der)));
    }

    #[test]
    fn embedded_spki_der_is_none_without_an_spki_or_certificate() {
        assert_eq!(SignerIdentifier::new(None, None, None).embedded_spki_der(), Ok(None));
        // A key ID alone is resolved externally, so it is not an embedded key.
        let key_id_only = SignerIdentifier::new(Some(vec![1, 2].into()), None, None);
        assert_eq!(key_id_only.embedded_spki_der(), Ok(None));
    }

    #[test]
    fn embedded_spki_and_certificate_must_be_the_same_key() {
        let (_, cert) = key_and_cert();
        let (other_spki_der, _) = key_and_cert();
        let mismatched = SignerIdentifier::new(None, Some(spki(&other_spki_der)), Some(cert));
        assert_eq!(
            mismatched.embedded_spki_der(),
            Err(SignerIdentifierError::SpkiCertificateMismatch)
        );
        assert_eq!(
            SignerIdentifierError::SpkiCertificateMismatch.to_string(),
            "Embedded AK SPKI and AK Certificate SPKI do not match"
        );
    }
}

#[cfg(test)]
mod signature_block_tests {
    use super::*;

    fn block(algorithm_der: &[u8]) -> SignatureBlock {
        let sid = SignerIdentifier::new(Some(vec![1].into()), None, None);
        SignatureBlock::new(sid, rasn::der::decode(algorithm_der).unwrap(), vec![0x55].into())
    }

    #[test]
    fn algorithm_name_is_the_name_and_the_dotted_oid() {
        // SEQUENCE { OID 2.16.840.1.101.3.4.3.17 }
        let ml_dsa_44 = block(&[0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11]);
        assert_eq!(ml_dsa_44.algorithm_name(), "ML-DSA-44 (2.16.840.1.101.3.4.3.17)");

        // SEQUENCE { OID 1.2.840.10045.4.3.2 }
        let ecdsa = block(&[0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]);
        assert_eq!(ecdsa.algorithm_name(), "ECDSA with SHA-256 (1.2.840.10045.4.3.2)");
    }

    #[test]
    fn algorithm_name_of_an_unknown_algorithm_still_gives_the_oid() {
        // SEQUENCE { OID 1.2.3 }
        let unknown = block(&[0x30, 0x04, 0x06, 0x02, 0x2a, 0x03]);
        assert_eq!(unknown.algorithm_name(), "Unknown (1.2.3)");
    }
}
