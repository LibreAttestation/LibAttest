//! ASN.1 structures for draft-ietf-rats-pkix-key-attestation-09: the `PkixEvidence` payload with its
//! claims model, and the light CMS model that carries it.
//!
//! # Regenerating this file
//!
//! This file is transcribed by hand from `pkix_key_attest_2026_self_contained.asn`, which is the
//! source of truth for the model. When the draft changes, update the `.asn` file first and validate
//! it with `dbg_tools/check_asn1.sh` (Glint). Then bring this file back in line, type by type:
//! every `rasn` type's doc comment names the ASN.1 type it implements, so the two can be compared
//! side by side. The transcription rules are:
//!
//! - the `.asn` module is `EXPLICIT TAGS`, so a `[n]` written without `IMPLICIT` is explicit:
//!   `tag(explicit(context, n))` here. A `[n] IMPLICIT` is `tag(context, n)`, which is `rasn`'s
//!   default for a tagged field;
//! - `OPTIONAL` is `Option<..>`, and `DEFAULT` is `#[rasn(default = "...")]`;
//! - `SET OF` is `SetOf<..>`, which `rasn` encodes in DER order (sorted by encoding). Decoding
//!   keeps the order it read, so a non-canonical order is caught by re-encoding and comparing (see
//!   [`PkixEvidence::from_der`](super::PkixEvidence::from_der));
//! - `Opaque` (the `.asn` file's `ANY`) is [`Any`]: the bytes of one TLV, kept and never decoded.
//!
//! The CMS types below are the profile's *model*, not RFC 5652: only what the profile allows is
//! defined, and every position where RFC 5652 permits more is an opaque [`Any`] slot, classified by
//! tag, OID or presence by `profile.rs` (see decision 3 of the implementation plan).

use std::collections::HashSet;
use bouncycastle_utils::ct;
use rasn::prelude::{Any, GeneralizedTime, Integer, ObjectIdentifier, OctetString, SequenceOf, SetOf, Utf8String};
use rasn::{AsnType, Decode, Decoder, Encode, Encoder};
use rasn_pkix::{AlgorithmIdentifier, SubjectPublicKeyInfo};
use chrono::Datelike;
use crate::codecs;
use crate::codecs::der::{decode_der_exact, encode_any, is_canonical_der};
use crate::formats::ClaimValue;
use crate::formats::pkixevidence::{asn1, oids};
use crate::formats::pkixevidence::errors::{EvidenceValidationError, PkixEvidenceError};
use crate::formats::pkixevidence::pkix_evidence::ClaimValueType;
use crate::formats::pkixevidence::known_claims::KNOWN_CLAIMS;
use crate::formats::pkixevidence::oids::{valid_oid_arcs, ID_EVIDENCE_CLAIM_KEY_IDENTIFIER, ID_EVIDENCE_ELEMENT_KEY, ID_EVIDENCE_ELEMENT_PLATFORM, ID_EVIDENCE_ELEMENT_TRANSACTION};

/// Whether `list` holds `value`, compared against every entry rather than stopping at the first
/// match.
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

/// ASN.1 `PkixEvidence ::= SEQUENCE { version INTEGER (1), reportedElements SEQUENCE SIZE (1..MAX)
/// OF ReportedElement }`: the content that the CMS `SignedData` encapsulates.
///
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

    /// Perform a structural validation of the PkixEvidence (not a cryptographic signature
    /// verification).
    pub fn validate(&self) -> Result<(), EvidenceValidationError> {
        use EvidenceValidationError as Error;

        if self.version != Integer::from(1) {
            return Err(Error::UnsupportedVersion);
        }
        if self.reported_elements.is_empty() {
            return Err(Error::NoReportedElements);
        }

        let transaction = &*ID_EVIDENCE_ELEMENT_TRANSACTION;
        let platform = &*ID_EVIDENCE_ELEMENT_PLATFORM;
        let key = &*ID_EVIDENCE_ELEMENT_KEY;
        let identifier = &*ID_EVIDENCE_CLAIM_KEY_IDENTIFIER;
        let mut singleton_elements = HashSet::new();
        let mut previous_key_identifiers: Vec<Vec<u8>> = Vec::new();

        for element in &self.reported_elements {
            if !valid_oid_arcs(element.element_type.as_ref()) {
                return Err(Error::InvalidObjectIdentifier);
            }
            if element.claims.is_empty() {
                return Err(Error::EmptyElement);
            }
            if (element.element_type == *transaction || element.element_type == *platform)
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

                if element.element_type == *key && claim.claim_type == *identifier {
                    let id = decode_der_exact::<Utf8String>(claim.value.as_bytes()).map_err(|_| Error::InvalidClaimValue)?;
                    insert_bytes(&mut key_identifiers, id.as_bytes());
                }
            }
            if element.element_type == *platform {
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
            if element.element_type == *key {
                if key_identifiers.is_empty() {
                    return Err(Error::MissingKeyIdentifier);
                }
                // Compare every identifier against every previous one, rather than stopping at the
                // first match.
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

/// True if `value` is a Common Criteria Evaluation Assurance Level in the syntax that the draft
/// (-08, §5.1.5) requires of the `cceallevel` platform claim: "When the value of ccscheme begins
/// with "ISO15408", "CCRA" or "EUCC", cceallevel describes the Evaluation Assurance Level achieved
/// (see \[CC2022P5\]) and MUST use the following syntax, expressed in EBNF:"
///
/// ```text
/// EAL_desc        = "EAL", Level, [ "+", SAR, { ",", SAR } ] ;
/// Level           = "1" | "2" | "3" | "4" | "5" | "6" | "7" ;
/// SAR             = Class_Code, "_", Family_Code, ".", Component_Level ;
/// Class_Code      = 3 * Upper ;
/// Family_Code     = 3 * Upper ;
/// Component_Level = Digit, { Digit } ;
/// Upper           = ? an uppercase letter from "A" to "Z" ? ;
/// Digit           = "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" ;
/// ```
///
/// "Valid examples are "EAL1", "EAL4+AVA_VAN.5" and "EAL4+AVA_VAN.5,ALC_FLR.3"." The `+` marks an
/// EAL augmented with further assurance components (SARs). Anything else is rejected, such as
/// lowercase (`EAL4+ava_van.5`), spaces, or a trailing `+` or `,`. Only the syntax is checked, not
/// whether a component exists in Common Criteria.
///
/// The caller applies this only when `ccscheme` begins with one of those three prefixes: the draft
/// gives no syntax for other schemes. A failure is [`EvidenceValidationError::InvalidCcEalLevel`].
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


/*** The CMS model ***/

/// ASN.1 `ContentInfo ::= SEQUENCE { contentType OBJECT IDENTIFIER, content [0] EXPLICIT ANY }`
/// (RFC 5652 section 3).
///
/// The profile allows only `id-signedData`, so `content` is a `SignedData`. It is an opaque slot,
/// so that the `contentType` is read and checked before the content is decoded.
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
pub struct ContentInfo {
    #[rasn(identifier = "contentType")]
    pub content_type: ObjectIdentifier,
    /// Opaque slot for RFC 5652's `content [0] EXPLICIT ANY DEFINED BY contentType`. Profile rule:
    /// a `SignedData`.
    #[rasn(tag(explicit(context, 0)))]
    pub content: Any,
}

/// ASN.1 `SignedData` (RFC 5652 section 5.1), restricted to what the profile allows.
///
/// Profile: `version` is 3 and there is exactly one `SignerInfo`.
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
pub struct SignedData {
    pub version: Integer,
    #[rasn(identifier = "digestAlgorithms")]
    pub digest_algorithms: SetOf<AlgorithmIdentifier>,
    #[rasn(identifier = "encapContentInfo")]
    pub encap_content_info: EncapsulatedContentInfo,
    /// Opaque slot for the elements of RFC 5652's `CertificateSet`, a `SET OF CertificateChoices`.
    /// Profile rule: only the `certificate` alternative, which is a universal SEQUENCE and is
    /// parsed by `crypto::x509`; the `[0]` to `[3]` alternatives are rejected, classified by tag.
    #[rasn(tag(context, 0))]
    pub certificates: Option<SetOf<Any>>,
    /// Opaque slot for the elements of RFC 5652's `RevocationInfoChoices`. Profile rule: absent.
    /// Its presence is the error.
    #[rasn(tag(context, 1))]
    pub crls: Option<SetOf<Any>>,
    #[rasn(identifier = "signerInfos")]
    pub signer_infos: SetOf<SignerInfo>,
}

/// ASN.1 `EncapsulatedContentInfo ::= SEQUENCE { eContentType OBJECT IDENTIFIER, eContent [0]
/// EXPLICIT OCTET STRING OPTIONAL }` (RFC 5652 section 5.2).
///
/// Profile: `eContentType` is `id-ct-pkixEvidence`, and `eContent` is present, holding exactly one
/// DER [`PkixEvidence`]. It is `OPTIONAL` here as in RFC 5652, so that its absence is a profile
/// violation and not a decoding failure.
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
pub struct EncapsulatedContentInfo {
    #[rasn(identifier = "eContentType")]
    pub e_content_type: ObjectIdentifier,
    #[rasn(tag(explicit(context, 0)), identifier = "eContent")]
    pub e_content: Option<OctetString>,
}

/// ASN.1 `SignerInfo` (RFC 5652 section 5.3).
///
/// Profile: `version` is 1 with `issuerAndSerialNumber` and 3 with `subjectKeyIdentifier`;
/// `signedAttrs` is present (it is `OPTIONAL` here so that its absence is a profile violation);
/// `unsignedAttrs` holds only `countersignature` attributes.
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
pub struct SignerInfo {
    pub version: Integer,
    pub sid: SignerIdentifier,
    #[rasn(identifier = "digestAlgorithm")]
    pub digest_algorithm: AlgorithmIdentifier,
    #[rasn(tag(context, 0), identifier = "signedAttrs")]
    pub signed_attrs: Option<SetOf<Attribute>>,
    #[rasn(identifier = "signatureAlgorithm")]
    pub signature_algorithm: AlgorithmIdentifier,
    pub signature: OctetString,
    #[rasn(tag(context, 1), identifier = "unsignedAttrs")]
    pub unsigned_attrs: Option<SetOf<Attribute>>,
}

/// ASN.1 `SignerIdentifier ::= CHOICE { issuerAndSerialNumber IssuerAndSerialNumber,
/// subjectKeyIdentifier [0] IMPLICIT OCTET STRING }` (RFC 5652 section 5.3).
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
#[rasn(choice)]
pub enum SignerIdentifier {
    #[rasn(identifier = "issuerAndSerialNumber")]
    IssuerAndSerialNumber(IssuerAndSerialNumber),
    #[rasn(tag(context, 0), identifier = "subjectKeyIdentifier")]
    SubjectKeyIdentifier(OctetString),
}

/// ASN.1 `IssuerAndSerialNumber ::= SEQUENCE { issuer ANY, serialNumber INTEGER }` (RFC 5652
/// section 10.2.4).
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
pub struct IssuerAndSerialNumber {
    /// Opaque slot for RFC 5280's `Name`, which the model does not define. Profile rule: it is
    /// compared byte for byte with the issuer DER of an included certificate.
    pub issuer: Any,
    #[rasn(identifier = "serialNumber")]
    pub serial_number: Integer,
}

/// ASN.1 `Attribute ::= SEQUENCE { attrType OBJECT IDENTIFIER, attrValues SET OF AttributeValue }`
/// (RFC 5652 section 5.3), for both signed and unsigned attributes.
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
pub struct Attribute {
    #[rasn(identifier = "attrType")]
    pub attr_type: ObjectIdentifier,
    /// Opaque slot for RFC 5652's `AttributeValue ::= ANY DEFINED BY attrType`. Profile rule:
    /// decoded only for the attributes the profile recognizes (`content-type`, `message-digest`,
    /// `signing-certificate-v2`); `countersignature` is recognized by its OID only. The values of
    /// any other attribute are never decoded.
    #[rasn(identifier = "attrValues")]
    pub attr_values: SetOf<Any>,
}

/// ASN.1 `SigningCertificateV2 ::= SEQUENCE { certs SEQUENCE OF ESSCertIDv2, policies ANY OPTIONAL
/// }` (RFC 5035 section 3), the value of the `signing-certificate-v2` attribute.
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
pub struct SigningCertificateV2 {
    pub certs: SequenceOf<EssCertIdV2>,
    /// Opaque slot for RFC 5035's `policies SEQUENCE OF PolicyInformation`. Profile rule: LibAttest
    /// never emits it; if present it is neither decoded nor checked, and verification reports its
    /// DER.
    pub policies: Option<Any>,
}

/// ASN.1 `ESSCertIDv2 ::= SEQUENCE { hashAlgorithm AlgorithmIdentifier DEFAULT sha256, certHash
/// OCTET STRING, issuerSerial ANY OPTIONAL }` (RFC 5035 section 4).
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
pub struct EssCertIdV2 {
    #[rasn(default = "sha256_algorithm_identifier", identifier = "hashAlgorithm")]
    pub hash_algorithm: AlgorithmIdentifier,
    #[rasn(identifier = "certHash")]
    pub cert_hash: OctetString,
    /// Opaque slot for RFC 5035's `issuerSerial IssuerSerial`, which needs `GeneralNames`. Profile
    /// rule: LibAttest never emits it; if present it is neither decoded nor checked, and
    /// verification reports its DER.
    #[rasn(identifier = "issuerSerial")]
    pub issuer_serial: Option<Any>,
}

/// The `DEFAULT` of `ESSCertIDv2.hashAlgorithm`: SHA-256 (`id-sha256`) with absent parameters.
pub(super) fn sha256_algorithm_identifier() -> AlgorithmIdentifier {
    AlgorithmIdentifier { algorithm: oids::ID_SHA256.clone(), parameters: None }
}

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

/// DER-encodes a claim value as an `ANY`; any encoding failure means the claim value was invalid.
fn encode_claim_any<T: rasn::Encode>(value: &T) -> Result<Any, PkixEvidenceError> {
    encode_any(value).map_err(|_| PkixEvidenceError::from(EvidenceValidationError::InvalidClaimValue))
}

/// The inverse of [`encode_claim_value`]: the value of a DER-encoded claim.
pub(super) fn decode_claim_value(value_type: &ClaimValueType, value: &Any) -> Result<ClaimValue, PkixEvidenceError> {
    let invalid = || PkixEvidenceError::from(EvidenceValidationError::InvalidClaimValue);
    let der = value.as_bytes();
    Ok(match value_type {
        ClaimValueType::Bytes => {
            ClaimValue::Bytes(decode_der_exact::<OctetString>(der).map_err(|_| invalid())?.to_vec())
        }
        ClaimValueType::Utf8String => {
            ClaimValue::String(decode_der_exact::<Utf8String>(der).map_err(|_| invalid())?.to_string())
        }
        ClaimValueType::Bool => ClaimValue::Bool(decode_der_exact::<bool>(der).map_err(|_| invalid())?),
        ClaimValueType::Int => {
            let integer = decode_der_exact::<Integer>(der).map_err(|_| invalid())?;
            ClaimValue::Int(integer.to_string().parse::<i64>().map_err(|_| invalid())?)
        }
        ClaimValueType::Time => {
            let time = decode_der_exact::<GeneralizedTime>(der).map_err(|_| invalid())?;
            ClaimValue::Time(u64::try_from(time.timestamp()).map_err(|_| invalid())?)
        }
        ClaimValueType::Oid => {
            ClaimValue::String(decode_der_exact::<ObjectIdentifier>(der).map_err(|_| invalid())?.to_string())
        }
        ClaimValueType::KeyPurposes => {
            let purposes = decode_der_exact::<asn1::KeyPurposes>(der).map_err(|_| invalid())?;
            // The draft's capability name where it defines one, otherwise the dotted OID.
            ClaimValue::Array(
                purposes
                    .0
                    .iter()
                    .map(|oid| ClaimValue::String(oids::key_capability_name(oid).map_or_else(|| oid.to_string(), str::to_string)))
                    .collect(),
            )
        }
        ClaimValueType::SubjectPublicKeyInfo => {
            decode_der_exact::<SubjectPublicKeyInfo>(der).map_err(|_| invalid())?;
            ClaimValue::Bytes(der.to_vec())
        }
        ClaimValueType::Null => ClaimValue::Null,
    })
}

/// DER-encodes `value` as the claim type `value_type` takes it, which is what
/// [`decode_claim_value`] reads back. [`EvidenceValidationError::InvalidClaimValue`] if it is not
/// one that the type takes, or is out of range.
pub(super) fn encode_claim_value(value_type: &ClaimValueType, value: ClaimValue) -> Result<Any, PkixEvidenceError> {
    match (value_type, value) {
        (ClaimValueType::Bytes, ClaimValue::Bytes(bytes)) => encode_claim_any(&OctetString::from(bytes)),
        (ClaimValueType::Bytes, ClaimValue::String(value)) => encode_claim_any(&OctetString::from(value.as_bytes())),
        (ClaimValueType::Utf8String, ClaimValue::String(value)) => encode_claim_any(&Utf8String::from(value)),
        (ClaimValueType::Bool, ClaimValue::Bool(value)) => encode_claim_any(&value),
        (ClaimValueType::Int, ClaimValue::Int(value)) => encode_claim_any(&Integer::from(value)),
        (ClaimValueType::Time, ClaimValue::Time(seconds)) => {
            let seconds = i64::try_from(seconds).map_err(|_| PkixEvidenceError::from(EvidenceValidationError::InvalidClaimValue))?;
            let time = chrono::DateTime::<chrono::Utc>::from_timestamp(seconds, 0)
                .ok_or(PkixEvidenceError::from(EvidenceValidationError::InvalidClaimValue))?;
            if time.year() > 9999 {
                return Err(EvidenceValidationError::InvalidClaimValue.into());
            }
            encode_claim_any(&GeneralizedTime::from(time))
        }
        (ClaimValueType::Oid, ClaimValue::String(value)) => encode_claim_any(&oids::parse_oid(&value)?),
        (ClaimValueType::KeyPurposes, ClaimValue::Array(values)) => {
            let purposes = values
                .iter()
                .map(|value| match value {
                    // A capability name from the draft, or a dotted OID for any other purpose.
                    ClaimValue::String(purpose) => oids::parse_key_purpose(purpose),
                    _ => Err(EvidenceValidationError::InvalidClaimValue.into()),
                })
                .collect::<Result<Vec<_>, _>>()?;
            encode_claim_any(&asn1::KeyPurposes(purposes))
        }
        (ClaimValueType::SubjectPublicKeyInfo, ClaimValue::String(b64)) => {
            let bytes = codecs::base64::decode(&b64).map_err(|_| PkixEvidenceError::from(EvidenceValidationError::InvalidClaimValue))?;
            encode_claim_value(value_type, ClaimValue::Bytes(bytes))
        }
        (ClaimValueType::SubjectPublicKeyInfo, ClaimValue::Bytes(bytes)) => {
            if !is_canonical_der::<SubjectPublicKeyInfo>(&bytes) {
                return Err(EvidenceValidationError::InvalidClaimValue.into());
            }
            let spki =
                decode_der_exact::<SubjectPublicKeyInfo>(&bytes).map_err(|_| PkixEvidenceError::from(EvidenceValidationError::InvalidClaimValue))?;
            encode_claim_any(&spki)
        }
        (ClaimValueType::Null, ClaimValue::Null) => Ok(Any::new(vec![0x05, 0x00])),
        _ => Err(EvidenceValidationError::InvalidClaimValue.into()),
    }
}

#[cfg(test)]
#[path = "tests/asn1_tests.rs"]
mod asn1_tests;
