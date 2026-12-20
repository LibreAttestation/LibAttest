//! # Attester
//!
//! The `attester` module provides building blocks for building an Attester according to the following general architecture diagram.
//! Specifically, it contains APIs for parsing Attestation Requests and assembling measured Claims into a standardized Evidence format.
//! 
//! 
//! ~~~text
//! +-----------------------------+
//! |  Attester (HSM)             |
//! |                             |
//! |      +------------------+   |
//! |      | Target           |   |
//! |      | Environment      |   |
//! |      | (Elements &      |   |
//! |      |  values)         |   |
//! |      +-------+----------+   |
//! |              |              |
//! |              | Collect      |
//! |              | Claims(3)    |
//! |              v              |
//! |      +------------------+   |
//! |      | Attesting        |   |
//! |      | Environment      |   |
//! |      +--------+---------+   |
//! |            ^  |             |
//! |            |  |             |
//! +------------+--+-------------+
//!              |  |
//!  Attestation |  |   Evidence(4)
//!  Request(2)  |  |
//!              |  v
//!      +----------------+   Nonce(1)  +------------+
//!      |                |<------------|            |
//!      |    Presenter   |             |  Verifier  |
//!      |                |------------>|            |
//!      +----------------+ Evidence(5) +------------+
//!                                       ^       |
//!                                       |       |
//!                                  Appraisal    |
//!                                  Policy       |
//!                                               V
//!                                           Attestation
//!                                           Result
//! ~~~
//!
//! [`attest`] turns claims in JSON into Evidence of a chosen [`SupportedFormat`]. An Attester that wants more control
//! uses the format's own builder, for PKIX Evidence [`PkixEvidenceBuilder`] (see [`crate::formats::pkixevidence`]),
//! with the utilities here: [`builder_from_json`] reads claims from JSON, and [`add_timestamp`] records the time.
//! [`ClaimValue`], the value of a claim, is re-exported from [`crate::formats`].

use std::time::{SystemTime, UNIX_EPOCH};

use indexmap::IndexMap;
use serde::Deserialize;

use crate::crypto::ak::AkSigner;
use crate::formats::pkixevidence::{
    oids, ClaimValueType, KnownClaimTypes, PkixEvidence, PkixEvidenceBuilder, PkixEvidenceError,
};
pub use crate::formats::ClaimValue;
use crate::formats::{EvidenceFormat, FormatError, SupportedFormat};

#[cfg(test)]
mod tests;

/// Why [`attest`] failed.
#[derive(Debug, PartialEq)]
pub enum AttesterError {
    /// The claims could not be read.
    Claims(FormatError),
    /// The claims were read, but the Evidence could not be produced.
    Evidence(FormatError),
}

/// Turns the claims in `claims_json` into Evidence of `format`, adding the time if the claims have none.
///
/// With a `signer` the result is signed Evidence: DER, or with `pem` its PEM form. Without one it is the unsigned,
/// to-be-signed payload, which has no PEM form, so `pem` is then an error. See [`builder_from_json`] for the forms
/// the claims may take.
pub fn attest<'ak>(
    format: SupportedFormat,
    claims_json: &str,
    signer: Option<AkSigner<'ak>>,
    pem: bool,
) -> Result<Vec<u8>, AttesterError> {
    match format {
        SupportedFormat::PkixEvidence => {
            let builder = builder_from_json(claims_json).map_err(AttesterError::Claims)?;
            pkix_evidence(builder, signer, pem).map_err(AttesterError::Evidence)
        }
    }
}

fn pkix_evidence<'ak>(
    mut builder: PkixEvidenceBuilder<'static, 'ak>,
    signer: Option<AkSigner<'ak>>,
    pem: bool,
) -> Result<Vec<u8>, FormatError> {
    add_timestamp(&mut builder)?;
    let Some(signer) = signer else {
        if pem {
            return Err(FormatError::InvalidEncoding("unsigned Evidence has no PEM form".to_string()));
        }
        return EvidenceFormat::encode(&builder);
    };
    builder.add_signer(signer)?;
    let signed = builder.sign()?;
    let der = signed.to_der()?;
    // Act as the draft's Presenter check: what is returned must pass a Strict decoder.
    PkixEvidence::from_der(&der, None, None).map_err(|e| {
        FormatError::InvalidEncoding(format!("the Evidence that was just generated fails Strict decoding: {e}"))
    })?;
    if pem {
        return Ok(signed.to_pem()?.into_bytes());
    }
    Ok(der)
}

/// The flat form of claims.
#[derive(Deserialize)]
struct FlatClaims {
    /// In the order given.
    claims: IndexMap<String, serde_json::Value>,
}

/// Reads claims from JSON, in either of two forms, into a builder with the built-in types:
///
/// - **flat**, an object `claims` of names (or dotted claim OIDs) and values: each claim goes into the element of its
///   type. A string, boolean, integer or `null` is taken as the claim's value; for a time claim the integer is in
///   seconds since the Unix epoch. Arrays and objects are skipped.
/// - **structured**, with explicit elements; see [`PkixEvidenceBuilder::from_json_with_types`].
///
/// The flat form is tried first. If neither form parses, the error is that of the flat form if the input has a
/// `claims` field or is not JSON at all, and otherwise that of the structured form.
///
/// No timestamp is added: see [`add_timestamp`].
///
/// ```
/// use attest::attester::{add_timestamp, builder_from_json};
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut builder = builder_from_json(r#"{"claims": {"vendor": "Acme"}}"#)?;
/// add_timestamp(&mut builder)?;
/// assert_eq!(builder.elements().len(), 2); // platform, transaction
/// # Ok(())
/// # }
/// ```
pub fn builder_from_json<'ak>(json: &str) -> Result<PkixEvidenceBuilder<'static, 'ak>, FormatError> {
    let flat = match serde_json::from_str::<FlatClaims>(json) {
        Ok(flat) => flat,
        Err(flat_error) => {
            let flat_error = FormatError::InvalidEncoding(flat_error.to_string());
            return PkixEvidenceBuilder::from_json(json).map_err(|structured_error| {
                let has_claims = serde_json::from_str::<serde_json::Value>(json)
                    .map_or(true, |value| value.get("claims").is_some());
                if has_claims { flat_error } else { structured_error }
            });
        }
    };

    let claim_types = KnownClaimTypes::builtin();
    let mut builder = PkixEvidenceBuilder::new();
    for (name, value) in &flat.claims {
        if value.is_array() || value.is_object() {
            continue;
        }
        let config = claim_types
            .get_by_name(name)
            .or_else(|| claim_types.get_by_oid(&oids::parse_oid(name).ok()?))
            .ok_or_else(|| PkixEvidenceError::UnregisteredType(format!("claim \"{name}\"")))?;
        let value = match value {
            serde_json::Value::String(value) => ClaimValue::String(value.clone()),
            serde_json::Value::Bool(value) => ClaimValue::Bool(*value),
            serde_json::Value::Number(number) => match number.as_u64() {
                Some(seconds) if config.valuetype == ClaimValueType::Time => ClaimValue::Time(seconds),
                _ => ClaimValue::Int(number.as_i64().ok_or_else(|| {
                    FormatError::InvalidEncoding(format!("claim \"{name}\": number is not an integer"))
                })?),
            },
            _ => ClaimValue::Null,
        };
        builder.add_claim_by_config(&config, Some(value), false)?;
    }
    Ok(builder)
}

/// Adds the current time as the `transaction.timestamp` claim, unless `builder` already has that claim.
pub fn add_timestamp(builder: &mut PkixEvidenceBuilder<'_, '_>) -> Result<(), PkixEvidenceError> {
    let claim = &oids::ID_EVIDENCE_CLAIM_TRANSACTION_TIMESTAMP;
    if builder.has_claim(claim) {
        return Ok(());
    }
    // A clock before 1970 is read as 1970.
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |duration| duration.as_secs());
    builder.add_claim_by_oid(claim, Some(ClaimValue::Time(now)))
}
