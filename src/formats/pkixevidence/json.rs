//! Parser for the PkixEvidence-specific structured JSON form, in which elements are explicit:
//!
//! ```json
//! {
//!   "platform":    { "hwmodel": "..." },
//!   "transaction": { "nonce": "<base64>" },
//!   "key": [ { "key_identifier": "17", "key_spki": "<base64>" }, { ... } ]
//! }
//! ```
//!
//! This accepts both the built-in Element and Claim types as well as any custom types added to
//! the [`PkixEvidenceBuilder`]'s registries before parsing from JSON.
//!
//! Binary claims are base64; time claims are integer Unix seconds or RFC 3339 strings; the
//! `key_purpose` claim is a list of key capability names (such as `"sign"`) or dotted OIDs.
//! Every element is optional, and `key` may repeat. The form is
//! strict: unknown fields, unknown claim names and unsupported value types are errors.

use crate::codecs;
use indexmap::IndexMap;
use serde::Deserialize;
use serde_json::Value;

use super::asn1::{self, ReportedClaim};
use super::known_claims::KnownClaimTypes;
use super::known_elements::KnownElementTypes;
use super::pkix_evidence::{ClaimValueType, PkixEvidence, PkixEvidenceBuilder};
use super::{oids, cms_profile, VerificationState};
use super::errors::{PkixEvidenceError};
use super::PkixEvidenceVerificationReport;
use crate::codecs::base64;
use rasn::prelude::{Any, GeneralizedTime, Integer, ObjectIdentifier, OctetString, Utf8String};
use crate::formats::{ClaimValue, FormatError};

/// The top-level object of the structured form: element names with their values, in document
/// order. A name that appears twice is an error, as it is for a struct.
struct StructuredJson(Vec<(String, Value)>);

impl<'de> Deserialize<'de> for StructuredJson {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = StructuredJson;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an object whose keys are element names")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut elements: Vec<(String, Value)> = Vec::new();
                while let Some((name, value)) = map.next_entry::<String, Value>()? {
                    if elements.iter().any(|(existing, _)| *existing == name) {
                        return Err(serde::de::Error::custom(format!("duplicate element \"{name}\"")));
                    }
                    elements.push((name, value));
                }
                Ok(StructuredJson(elements))
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}

/// One element's claims: a JSON object.
fn claims_object(element: &str, value: &Value) -> Result<IndexMap<String, Value>, FormatError> {
    match value {
        Value::Object(object) => Ok(object.iter().map(|(name, value)| (name.clone(), value.clone())).collect()),
        _ => Err(FormatError::InvalidEncoding(format!("element \"{element}\" must be an object of claims"))),
    }
}

fn to_claim_value(name: &str, value: &Value) -> Result<ClaimValue, FormatError> {
    match value {
        Value::String(s) => Ok(ClaimValue::String(s.clone())),
        Value::Bool(b) => Ok(ClaimValue::Bool(*b)),
        Value::Null => Ok(ClaimValue::Null),
        Value::Number(n) => n
            .as_i64()
            .map(ClaimValue::Int)
            .ok_or_else(|| FormatError::InvalidEncoding(format!("claim \"{name}\": number is not an integer"))),
        _ => Err(FormatError::InvalidEncoding(format!(
            "claim \"{name}\": arrays and objects are not supported as claim values"
        ))),
    }
}

/// Converts a JSON time into seconds since the Unix epoch. Accepts a non-negative integer (what
/// `to_json` writes) or an RFC 3339 string such as `"2026-11-21T12:00:00Z"`. Fractional seconds in
/// an RFC 3339 string are truncated, since the wire type (GeneralizedTime) has whole-second
/// precision here.
fn parse_time(name: &str, value: &Value) -> Result<ClaimValue, FormatError> {
    let err = |why: &str| FormatError::InvalidEncoding(format!("claim \"{name}\": {why}"));
    let seconds = match value {
        Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| err("time must be a non-negative integer number of seconds since the Unix epoch"))?,
        Value::String(s) => {
            let time = chrono::DateTime::parse_from_rfc3339(s)
                .map_err(|e| err(&format!("time string is not RFC 3339: {e}")))?;
            u64::try_from(time.timestamp()).map_err(|_| err("time is before the Unix epoch"))?
        }
        _ => return Err(err("time must be an integer number of seconds or an RFC 3339 string")),
    };
    Ok(ClaimValue::Time(seconds))
}

/// Converts one element's JSON claims, using each claim's registered value type where JSON alone
/// is ambiguous:
/// - Bytes are base64 in JSON (matching what `to_json` writes) and reach the claim as raw bytes.
/// - Time is an integer number of seconds since the Unix epoch, or an RFC 3339 string.
fn to_claims(
    map: &IndexMap<String, Value>,
    claim_types: &KnownClaimTypes,
) -> Result<Vec<(String, ClaimValue)>, FormatError> {
    map.iter()
        .map(|(name, value)| {
            let value_type = claim_types.get_by_name(name).map(|config| config.valuetype);
            let value = match (value_type, value) {
                (Some(ClaimValueType::Bytes), Value::String(b64)) => ClaimValue::Bytes(
                    base64::decode(b64)
                        .map_err(|e| FormatError::InvalidEncoding(format!("claim \"{name}\": {e}")))?,
                ),
                (Some(ClaimValueType::Time), value) => parse_time(name, value)?,
                (Some(ClaimValueType::KeyPurposes), Value::Array(purposes)) => ClaimValue::Array(
                    purposes
                        .iter()
                        .map(|purpose| match purpose {
                            Value::String(purpose) => Ok(ClaimValue::String(purpose.clone())),
                            _ => Err(FormatError::InvalidEncoding(format!(
                                "claim \"{name}\": each purpose must be a string"
                            ))),
                        })
                        .collect::<Result<_, _>>()?,
                ),
                _ => to_claim_value(name, value)?,
            };
            Ok((name.clone(), value))
        })
        .collect()
}

/// Parses structured PkixEvidence JSON and adds its elements to `evidence`, in the order they
/// appear.
///
/// Elements can't exist outside the [`PkixEvidenceBuilder`] that defines their types, so rather
/// than returning loose elements this fills the evidence you give it. Because the evidence is
/// passed in, it can carry custom element and claim types: every key is looked up in its element
/// registry. Each element is added with [`PkixEvidenceBuilder::add_element_with_claims`], so the
/// builder, and nothing here, decides what the profile allows.
///
/// On error, `evidence` may already contain the elements that were added before the failure.
pub(crate) fn parse_structured(json: &str, evidence: &mut PkixEvidenceBuilder<'_, '_>) -> Result<(), FormatError> {
    let StructuredJson(elements) =
        serde_json::from_str(json).map_err(|error| FormatError::InvalidEncoding(error.to_string()))?;

    for (name, value) in &elements {
        let claim_types = evidence.known_claim_types();
        let claim_maps = match value {
            Value::Array(items) => items.iter().map(|item| claims_object(name, item)).collect::<Result<Vec<_>, _>>()?,
            value => vec![claims_object(name, value)?],
        };
        for claims in &claim_maps {
            evidence.add_element_with_claims(name, to_claims(claims, claim_types)?)?;
        }
    }
    Ok(())
}

/// Renders a DER-encoded claim value as JSON, according to its claim value type.
pub(crate) fn claim_json_value(value_type: &ClaimValueType, value: &Any) -> Result<serde_json::Value, String> {
    use serde_json::Value;

    let der = value.as_bytes();
    match value_type {
        ClaimValueType::Bytes => {
            let value = decode_claim::<OctetString>(der)?;
            Ok(Value::String(base64::encode(value.as_ref())))
        }
        ClaimValueType::Utf8String => decode_claim::<Utf8String>(der).map(|value| Value::String(value.to_string())),
        ClaimValueType::Bool => decode_claim::<bool>(der).map(Value::Bool),
        ClaimValueType::Time => decode_claim::<GeneralizedTime>(der).map(|value| Value::from(value.timestamp())),
        ClaimValueType::Int => decode_claim::<Integer>(der)
            .and_then(|value| value.to_string().parse::<i64>().map_err(|error| error.to_string()))
            .map(Value::from),
        ClaimValueType::Oid => decode_claim::<ObjectIdentifier>(der).map(|value| Value::String(value.to_string())),
        ClaimValueType::KeyPurposes => {
            let values = decode_claim::<asn1::KeyPurposes>(der)?;
            // The draft's capability name where it defines one, otherwise the dotted OID.
            Ok(Value::Array(
                values
                    .0
                    .iter()
                    .map(|oid| match super::oids::key_capability_name(oid) {
                        Some(name) => Value::String(name.to_string()),
                        None => Value::String(oid.to_string()),
                    })
                    .collect(),
            ))
        }
        ClaimValueType::SubjectPublicKeyInfo => Ok(Value::String(base64::encode(der))),
        ClaimValueType::Null => Ok(Value::Null),
    }
}

fn decode_claim<T: rasn::Decode>(der: &[u8]) -> Result<T, String> {
    let (value, remainder) = codecs::der::decode_with_remainder::<T>(der).map_err(|error| error.to_string())?;
    if remainder.is_empty() {
        Ok(value)
    } else {
        Err("trailing bytes in claim value".into())
    }
}

/// What rendering does with an element or claim that the registries don't know.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unknown {
    /// It is an error: the structured form that [`parse_structured`] accepts names everything.
    Reject,
    /// It is shown under its dotted OID, always in an array, since nothing says whether it may
    /// repeat. A claim's value is the base64 of its DER. For displaying signed Evidence, which may
    /// hold such items.
    ShowByOid,
}

/// Renders elements in the structured form accepted by [`parse_structured`], as a JSON value.
///
/// Elements whose type allows duplicates (e.g. `key`) become arrays; the others become objects.
/// Claim values of type Bytes and SubjectPublicKeyInfo are base64.
pub(crate) fn render_structured<'e>(
    elements: impl Iterator<Item = (&'e ObjectIdentifier, &'e [ReportedClaim])>,
    element_types: &KnownElementTypes,
    claim_types: &KnownClaimTypes,
    unknown: Unknown,
) -> Result<Value, FormatError> {
    let mut root = serde_json::Map::new();
    for (oid, claims) in elements {
        let element_config = element_types.get_by_oid(oid);
        if element_config.is_none() && unknown == Unknown::Reject {
            return Err(FormatError::InvalidEncoding(format!("element type {oid} is not in the registry")));
        }
        let element_name = element_config.as_ref().map_or_else(|| oid.to_string(), |config| config.name.clone());
        let mut object = serde_json::Map::new();
        for claim in claims {
            let Some(config) = claim_types.get_by_oid(&claim.claim_type) else {
                if unknown == Unknown::Reject {
                    return Err(FormatError::InvalidEncoding(format!(
                        "claim type {} is not in the registry",
                        claim.claim_type
                    )));
                }
                push(&mut object, claim.claim_type.to_string(), Value::String(base64::encode(claim.value.as_bytes())));
                continue;
            };
            let value = claim_json_value(&config.valuetype, &claim.value)
                .map_err(|error| FormatError::InvalidEncoding(format!("claim \"{}\": {error}", config.name)))?;
            if object.insert(config.name.clone(), value).is_some() {
                return Err(FormatError::InvalidEncoding(format!(
                    "claim \"{}\" appears more than once in element \"{}\"",
                    config.name, element_name
                )));
            }
        }
        let object = Value::Object(object);
        if element_config.as_ref().is_none_or(|config| config.duplicates_allowed) {
            push(&mut root, element_name, object);
        } else if root.insert(element_name.clone(), object).is_some() {
            return Err(FormatError::InvalidEncoding(format!("element \"{element_name}\" appears more than once")));
        }
    }
    Ok(Value::Object(root))
}

/// Appends `value` to the array at `name`.
fn push(object: &mut serde_json::Map<String, Value>, name: String, value: Value) {
    match object.entry(name).or_insert_with(|| Value::Array(Vec::new())) {
        Value::Array(items) => items.push(value),
        _ => unreachable!("what may repeat is only ever stored as an array"),
    }
}

/// The JSON form of signed Evidence, in either state:
///
/// ```json
/// {
///   "verified": false,
///   "PkixEvidence": { … },
///   "signerInfo": { "sid", "digestAlgorithm", "signatureAlgorithm", "signedAttrs",
///                   "unsignedAttrs", "countersignatures" },
///   "certificates": [ … ],
///   "ignored": [ … ]
/// }
/// ```
///
/// With a `report`, which only verified Evidence has, `verified` is `true` and the report is under
/// `"report"`. Fails while the signer is pending.
pub(super) fn render_signed<S: VerificationState>(
    evidence: &PkixEvidence<'_, S>,
    report: Option<&PkixEvidenceVerificationReport>,
) -> Result<String, FormatError> {
    let Some(signer_info) = evidence.signer_info() else {
        return Err(PkixEvidenceError::Incomplete(
            "The signer is still waiting for its signature; see add_external_signature.".to_string(),
        )
        .into());
    };
    let payload = render_structured(
        evidence.elements.iter().map(|e| (e.oid(), e.claims())),
        evidence.known_element_types(),
        evidence.known_claim_types(),
        Unknown::ShowByOid,
    )?;

    let mut root = serde_json::Map::new();
    root.insert("verified".into(), Value::Bool(report.is_some()));
    if let Some(report) = report {
        root.insert("report".into(), serialized(report)?);
    }
    root.insert("PkixEvidence".into(), payload);

    let mut signer = render_signer_info(signer_info)?;
    // Countersignatures are shown decoded, apart from the other unsigned attributes.
    let mut countersignatures = Vec::new();
    let mut unsigned = Vec::new();
    for attribute in signer_info.unsigned_attrs.iter().flat_map(|attributes| attributes.to_vec()) {
        if attribute.attr_type != *oids::ID_COUNTERSIGNATURE {
            unsigned.push(render_attribute(attribute));
            continue;
        }
        for value in attribute.attr_values.to_vec() {
            countersignatures.push(match cms_profile::decode_canonical::<asn1::SignerInfo>(value.as_bytes()) {
                Ok(countersignature) => Value::Object(render_signer_info(&countersignature)?),
                Err(_) => serde_json::json!({ "der": base64::encode(value.as_bytes()) }),
            });
        }
    }
    signer.insert("unsignedAttrs".into(), Value::Array(unsigned));
    signer.insert("countersignatures".into(), Value::Array(countersignatures));
    root.insert("signerInfo".into(), Value::Object(signer));

    let certificates =
        evidence.certificates().iter().map(|certificate| Value::String(base64::encode(certificate.der()))).collect();
    root.insert("certificates".into(), Value::Array(certificates));
    root.insert("ignored".into(), serialized(&evidence.unrecognized)?);
    to_json_string(&Value::Object(root))
}

fn serialized(value: &impl serde::Serialize) -> Result<Value, FormatError> {
    serde_json::to_value(value).map_err(|error| FormatError::InvalidEncoding(error.to_string()))
}

/// The members that a `SignerInfo` and a countersignature's `SignerInfo` share.
fn render_signer_info(signer_info: &asn1::SignerInfo) -> Result<serde_json::Map<String, Value>, FormatError> {
    let sid = match &signer_info.sid {
        asn1::SignerIdentifier::SubjectKeyIdentifier(key_id) => {
            serde_json::json!({ "subjectKeyIdentifier": base64::encode(key_id) })
        }
        asn1::SignerIdentifier::IssuerAndSerialNumber(sid) => serde_json::json!({
            "issuerAndSerialNumber": {
                "issuer": base64::encode(sid.issuer.as_bytes()),
                "serialNumber": sid.serial_number.to_string(),
            }
        }),
    };
    let mut algorithm = serde_json::Map::new();
    algorithm.insert("algorithm".into(), Value::String(oids::describe_oid(&signer_info.signature_algorithm.algorithm)));
    if let Some(parameters) = &signer_info.signature_algorithm.parameters {
        algorithm.insert("parameters".into(), Value::String(base64::encode(parameters.as_bytes())));
    }
    let attributes = |set: &Option<rasn::prelude::SetOf<asn1::Attribute>>| {
        Value::Array(set.iter().flat_map(|attributes| attributes.to_vec()).map(render_attribute).collect())
    };

    let mut object = serde_json::Map::new();
    object.insert("sid".into(), sid);
    object.insert(
        "digestAlgorithm".into(),
        Value::String(oids::describe_oid(&signer_info.digest_algorithm.algorithm)),
    );
    object.insert("signatureAlgorithm".into(), Value::Object(algorithm));
    object.insert("signedAttrs".into(), attributes(&signer_info.signed_attrs));
    object.insert("unsignedAttrs".into(), attributes(&signer_info.unsigned_attrs));
    Ok(object)
}

/// `{"oid": "…", "values": ["<base64 of the DER>"]}`, the OID as [`oids::describe_oid`] gives it.
fn render_attribute(attribute: &asn1::Attribute) -> Value {
    let values: Vec<String> =
        attribute.attr_values.to_vec().into_iter().map(|value| base64::encode(value.as_bytes())).collect();
    serde_json::json!({ "oid": oids::describe_oid(&attribute.attr_type), "values": values })
}

/// Serializes a JSON value to a string.
pub(crate) fn to_json_string(value: &Value) -> Result<String, FormatError> {
    serde_json::to_string(value).map_err(|error| FormatError::InvalidEncoding(error.to_string()))
}
