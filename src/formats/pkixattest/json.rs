//! Parser for the PkixAttest-specific structured JSON form, in which elements are explicit:
//!
//! ```json
//! {
//!   "platform":    { "hwmodel": "..." },
//!   "transaction": { "nonce": "<base64>" },
//!   "key": [ { "key_identifier": "17", "key_spki": "<base64>" }, { ... } ]
//! }
//! ```
//!
//! Only the built-in element types (`platform`, `transaction` and `key`) can be named in this form.
//! Elements of a custom type are built through the API instead: a JSON parser could not tell an
//! element from a claim whose value is itself nested, so the form keeps the element level fixed.
//! Custom *claims* on the built-in elements work, given registries that know them.
//!
//! Binary claims are base64; time claims are integer Unix seconds or RFC 3339 strings; the
//! `key_purpose` claim is a list of key capability names (such as `"sign"`) or dotted OIDs.
//! Every element is optional, and `key` may repeat. Unlike the flat generic form, this form is
//! strict: unknown fields, unknown claim names and unsupported value types are errors.

use indexmap::IndexMap;
use serde::Deserialize;
use serde_json::Value;

use super::asn1::{self, ReportedClaim};
use super::known_claims::KnownClaimTypes;
use super::known_elements::KnownElementTypes;
use super::pkix_evidence::{ClaimValueType, PkixEvidenceBuilder};
use bouncycastle_base64 as base64;
use rasn::prelude::{Any, GeneralizedTime, Integer, ObjectIdentifier, OctetString, Utf8String};
use crate::formats::{ClaimValue, FormatError};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StructuredJson {
    platform: Option<IndexMap<String, Value>>,
    transaction: Option<IndexMap<String, Value>>,
    key: Option<Vec<IndexMap<String, Value>>>,
}

fn to_claim_value(name: &str, value: &Value) -> Result<ClaimValue, FormatError> {
    match value {
        Value::String(s) => Ok(ClaimValue::String(s.clone())),
        Value::Bool(b) => Ok(ClaimValue::Bool(*b)),
        Value::Null => Ok(ClaimValue::Null),
        Value::Number(n) => n
            .as_i64()
            .map(ClaimValue::Int)
            .ok_or_else(|| FormatError::EncodingError(format!("claim \"{name}\": number is not an integer"))),
        _ => Err(FormatError::EncodingError(format!(
            "claim \"{name}\": arrays and objects are not supported as claim values"
        ))),
    }
}

/// Converts a JSON time into seconds since the Unix epoch. Accepts a non-negative integer (what
/// `to_json` writes) or an RFC 3339 string such as `"2026-11-21T12:00:00Z"`. Fractional seconds in
/// an RFC 3339 string are truncated, since the wire type (GeneralizedTime) has whole-second
/// precision here.
fn parse_time(name: &str, value: &Value) -> Result<ClaimValue, FormatError> {
    let err = |why: &str| FormatError::EncodingError(format!("claim \"{name}\": {why}"));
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
    use ::base64::Engine as _;

    map.iter()
        .map(|(name, value)| {
            let value_type = claim_types.get_by_name(name).map(|config| config.valuetype);
            let value = match (value_type, value) {
                (Some(ClaimValueType::Bytes), Value::String(b64)) => ClaimValue::Bytes(
                    ::base64::engine::general_purpose::STANDARD
                        .decode(b64.as_bytes())
                        .map_err(|e| FormatError::EncodingError(format!("claim \"{name}\": invalid base64: {e}")))?,
                ),
                (Some(ClaimValueType::Time), value) => parse_time(name, value)?,
                (Some(ClaimValueType::KeyPurposes), Value::Array(purposes)) => ClaimValue::Array(
                    purposes
                        .iter()
                        .map(|purpose| match purpose {
                            Value::String(purpose) => Ok(ClaimValue::String(purpose.clone())),
                            _ => Err(FormatError::EncodingError(format!(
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

/// Parses structured PkixAttest JSON and adds its elements to `evidence`, in the order
/// platform, transaction, keys.
///
/// Elements can't exist outside the [`PkixEvidenceBuilder`] that defines their types, so rather than
/// returning loose elements this fills the evidence you give it. Because the evidence is passed
/// in, it can carry custom element and claim types.
///
/// On error, `evidence` may already contain the elements that were added before the failure.
pub(crate) fn parse_structured(json: &str, evidence: &mut PkixEvidenceBuilder<'_, '_>) -> Result<(), FormatError> {
    let parsed: StructuredJson =
        serde_json::from_str(json).map_err(|error| FormatError::EncodingError(error.to_string()))?;

    let claim_types = evidence.known_claim_types();
    let mut add = |name: &str, map: &IndexMap<String, Value>| -> Result<(), FormatError> {
        evidence.add_element_with_claims(name, to_claims(map, claim_types)?)?;
        Ok(())
    };
    if let Some(platform) = &parsed.platform {
        add("platform", platform)?;
    }
    if let Some(transaction) = &parsed.transaction {
        add("transaction", transaction)?;
    }
    for key in parsed.key.iter().flatten() {
        add("key", key)?;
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
    let (value, remainder) = rasn::der::decode_with_remainder::<T>(der).map_err(|error| error.to_string())?;
    if remainder.is_empty() {
        Ok(value)
    } else {
        Err("trailing bytes in claim value".into())
    }
}

/// Renders elements in the structured form accepted by [`parse_structured`], as a JSON value.
///
/// Elements whose type allows duplicates (e.g. `key`) become arrays; the others become objects.
/// Elements or claims unknown to the registries are an error, since the structured form is strict
/// and names everything. Claim values of type Bytes and SubjectPublicKeyInfo are base64.
pub(crate) fn render_structured<'e>(
    elements: impl Iterator<Item = (&'e ObjectIdentifier, &'e [ReportedClaim])>,
    element_types: &KnownElementTypes,
    claim_types: &KnownClaimTypes,
) -> Result<Value, FormatError> {
    let mut root = serde_json::Map::new();
    for (oid, claims) in elements {
        let element_config = element_types
            .get_by_oid(oid)
            .ok_or_else(|| FormatError::EncodingError(format!("element type {oid} is not in the registry")))?;
        let mut object = serde_json::Map::new();
        for claim in claims {
            let config = claim_types.get_by_oid(&claim.claim_type).ok_or_else(|| {
                FormatError::EncodingError(format!("claim type {} is not in the registry", claim.claim_type))
            })?;
            let value = claim_json_value(&config.valuetype, &claim.value)
                .map_err(|error| FormatError::EncodingError(format!("claim \"{}\": {error}", config.name)))?;
            if object.insert(config.name.clone(), value).is_some() {
                return Err(FormatError::EncodingError(format!(
                    "claim \"{}\" appears more than once in element \"{}\"",
                    config.name, element_config.name
                )));
            }
        }
        let object = Value::Object(object);
        if element_config.duplicates_allowed {
            match root.entry(element_config.name.clone()).or_insert_with(|| Value::Array(Vec::new())) {
                Value::Array(items) => items.push(object),
                _ => unreachable!("elements that allow duplicates are only ever stored as arrays"),
            }
        } else if root.insert(element_config.name.clone(), object).is_some() {
            return Err(FormatError::EncodingError(format!(
                "element \"{}\" appears more than once",
                element_config.name
            )));
        }
    }
    Ok(Value::Object(root))
}

/// Serializes a JSON value to a string.
pub(crate) fn to_json_string(value: &Value) -> Result<String, FormatError> {
    serde_json::to_string(value).map_err(|error| FormatError::EncodingError(error.to_string()))
}

/// Renders signature blocks (and any intermediate certificates) for display. Field names follow
/// the ASN.1 module; binary values are base64 (standard DER encodings for the SPKI and certificates).
pub(crate) fn render_signatures(
    signatures: &[asn1::SignatureBlock],
    intermediates: &[rasn_pkix::Certificate],
) -> Result<Value, FormatError> {
    let der = |value: &dyn Fn() -> Result<Vec<u8>, rasn::error::EncodeError>, what: &str| {
        value()
            .map(|bytes| Value::String(base64::encode(&bytes)))
            .map_err(|e| FormatError::EncodingError(format!("{what}: {e}")))
    };

    let mut blocks = Vec::new();
    for block in signatures {
        let mut sid = serde_json::Map::new();
        if let Some(key_id) = &block.sid.key_id {
            sid.insert("keyId".into(), Value::String(base64::encode(key_id.as_ref())));
        }
        if let Some(spki) = &block.sid.subject_public_key_info {
            sid.insert(
                "subjectPublicKeyInfo".into(),
                der(&|| rasn::der::encode(spki), "signer SPKI")?,
            );
        }
        if let Some(cert) = &block.sid.certificate {
            sid.insert("certificate".into(), der(&|| rasn::der::encode(cert), "signer certificate")?);
        }

        let mut algorithm = serde_json::Map::new();
        algorithm.insert(
            "algorithm".into(),
            Value::String(block.signature_algorithm.algorithm.to_string()),
        );
        if let Some(parameters) = &block.signature_algorithm.parameters {
            algorithm.insert("parameters".into(), Value::String(base64::encode(parameters.as_bytes())));
        }

        let mut object = serde_json::Map::new();
        object.insert("sid".into(), Value::Object(sid));
        object.insert("signatureAlgorithm".into(), Value::Object(algorithm));
        object.insert(
            "signatureValue".into(),
            Value::String(base64::encode(block.signature_value.as_ref())),
        );
        blocks.push(Value::Object(object));
    }

    let mut root = serde_json::Map::new();
    root.insert("signatures".into(), Value::Array(blocks));
    if !intermediates.is_empty() {
        let certs = intermediates
            .iter()
            .map(|cert| der(&|| rasn::der::encode(cert), "intermediate certificate"))
            .collect::<Result<Vec<_>, _>>()?;
        root.insert("intermediateCertificates".into(), Value::Array(certs));
    }
    Ok(Value::Object(root))
}
