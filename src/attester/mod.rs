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
//! [`Attester`] takes in claims and encodes them into a supported format. It can serve an Attester
//! or an Endorser.
//!
//! The generic API assumes that every attestation format is a set of claims, each a key-value pair:
//! a [`ClaimType`] (the name of the claim) and a [`ClaimValue`] (a string, bytes, boolean, integer,
//! time, array or null). They are defined in [`crate::formats`] and re-exported here.
//!
//! The Attester doesn't sign. For PKIX Evidence, [`Attester::pkix_builder`] returns a builder holding
//! the Attester's claims, on which the caller registers signers and signs: see
//! [`crate::formats::pkixattest`]. [`Attester::pkix_cms_builder`] is its counterpart for the CMS envelope, with one
//! signer: see [`crate::formats::pkixattest_cms`].

use std::time::{SystemTime, UNIX_EPOCH};
use crate::formats;
use crate::formats::EvidenceFormat;
pub use crate::formats::{Claim, ClaimType, ClaimValue};

#[cfg(test)]
mod tests;

/// The EAT name of the issued-at claim, which is added automatically unless disabled.
const IAT_CLAIM_NAME: &str = "iat";

pub struct Attester {
    /// Explicit elements and claims that came from structured PkixAttest JSON. Claims added with
    /// [`Attester::add_claim`] are layered on top of this when the evidence is built.
    pkix_base: Option<formats::pkixattest::PkixEvidenceBuilder<'static, 'static>>,
    claims: Vec<Claim>,
    add_timestamp: bool, // signing key
}

impl Attester {
    /// Creates a new empty instance.
    pub fn new() -> Self {
        Self {
            pkix_base: None,
            claims: Vec::new(),
            add_timestamp: true,
        }
    }

    // TODO: wrap this is a plainjson cargo feature so that the `use base64` can be compiled out when you don't need plainjson support.

    /// Instantiate a new Attester from a blob of measurements, returning an error on bad input.
    ///
    /// The input is first parsed as flat plain JSON (a `claims` object). If that fails, it is parsed
    /// as PkixAttest structured JSON with explicit `platform`, `transaction` and `key` elements.
    /// If both fail, the error from the structured parse is returned unless the input has a
    /// `claims` field or is not valid JSON, in which case the flat error is more relevant.
    pub fn try_from_json(json: String) -> Result<Attester, formats::FormatError> {
        let mut attester: Attester = Attester::new();
        let serdejson = match formats::plainjson::PlainJsonBlob::from_json(&json) {
            Ok(blob) => blob,
            Err(flat_error) => {
                return match formats::pkixattest::PkixEvidenceBuilder::from_json(&json) {
                    Ok(evidence) => {
                        if evidence.has_claim(&formats::pkixattest::oids::ID_EVIDENCE_CLAIM_TRANSACTION_TIMESTAMP) {
                            attester.no_auto_timestamp();
                        }
                        attester.pkix_base = Some(evidence);
                        Ok(attester)
                    }
                    Err(structured_error) => {
                        let has_claims = serde_json::from_str::<serde_json::Value>(&json)
                            .map_or(true, |v| v.get("claims").is_some());
                        if has_claims {
                            Err(flat_error)
                        } else {
                            Err(structured_error)
                        }
                    }
                };
            }
        };
        for (key, value) in serdejson.claims.iter() {
            let claim_value: ClaimValue = match &value {
                serde_json::Value::String(value) => ClaimValue::String(value.to_string()),
                serde_json::Value::Number(value) => ClaimValue::Int(value.as_i64().unwrap()),
                serde_json::Value::Bool(value) => ClaimValue::Bool(*value),
                serde_json::Value::Null => ClaimValue::Null,
                _ => {
                    /* skip / ignore */
                    continue;
                }
            };

            attester.add_claim(Claim {
                t: ClaimType::String(key.clone()),
                v: claim_value,
            });
        }

        Ok(attester)
    }

    pub fn add_claim(&mut self, claim: Claim) {
        // If the user is explicitly adding a timestamp, then disable the auto timestamp.
        match &claim.t {
            ClaimType::String(s) => {
                if s == IAT_CLAIM_NAME {
                    self.add_timestamp = false;
                }
            }
            _ => { /* do nothing */ }
        }

        self.claims.push(claim);
    }

    /// Disables the automatic adding of a timestamp on .encode().
    pub fn no_auto_timestamp(&mut self) {
        self.add_timestamp = false;
    }

    fn add_auto_timestamp(&mut self) {
        if self.add_timestamp
            && !self
                .claims
                .iter()
                .any(|claim| matches!(&claim.t, ClaimType::String(name) if name == IAT_CLAIM_NAME))
        {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
            self.claims.push(Claim {
                t: ClaimType::String(String::from(IAT_CLAIM_NAME)),
                v: ClaimValue::Time(now),
            });
        }
    }

    fn build_pkix<'k>(&self) -> Result<formats::pkixattest::PkixEvidenceBuilder<'static, 'k>, formats::FormatError> {
        // TODO: if there was a config file provided, then feed it in first.

        let mut pkixattest = self
            .pkix_base
            .clone()
            .unwrap_or_else(formats::pkixattest::PkixEvidenceBuilder::new);
        for claim in &self.claims {
            let result = match &claim.t {
                ClaimType::String(t) => {
                    match pkixattest.add_claim_by_name(t.clone(), Some(claim.v.clone())) {
                        Ok(()) => Ok(()),
                        Err(formats::pkixattest::PkixAttestError::ClaimTypeUnknown(unknown)) => {
                            // Try it as a dotted OID string instead
                            if t.contains('.') {
                                formats::pkixattest::oids::parse_oid(t)
                                    .and_then(|oid| pkixattest.add_claim_by_oid(&oid, Some(claim.v.clone())))
                            } else {
                                Err(formats::pkixattest::PkixAttestError::ClaimTypeUnknown(unknown))
                            }
                        }
                        Err(error) => Err(error),
                    }
                }
                ClaimType::PkixClaim(oid) => pkixattest.add_claim_by_oid(oid, Some(claim.v.clone())),
            };
            if let Err(error) = result {
                return Err(error.into());
            }
        }
        Ok(pkixattest)
    }

    // TODO: why is this pub? The whole point of Attester is to abstract away the underlying format.
    /// Adds the automatic timestamp (if enabled) and returns the PKIX Evidence builder holding
    /// every claim. Nothing is frozen yet. The caller registers its signers with
    /// [`formats::pkixattest::PkixEvidenceBuilder::add_signer`] and then calls
    /// [`formats::pkixattest::PkixEvidenceBuilder::sign`].
    pub fn pkix_builder<'k>(&mut self) -> Result<formats::pkixattest::PkixEvidenceBuilder<'static, 'k>, formats::FormatError> {
        self.add_auto_timestamp();
        self.build_pkix()
    }

    fn build_pkix_cms<'k>(
        &self,
    ) -> Result<formats::pkixattest_cms::PkixEvidenceBuilder<'static, 'k>, formats::FormatError> {
        use formats::pkixattest_cms::{oids, PkixAttestError, PkixEvidenceBuilder};

        // Structured input was parsed into the pre-CMS builder; its JSON form is what the CMS builder reads too.
        let mut evidence = match &self.pkix_base {
            Some(base) => PkixEvidenceBuilder::from_json_with_types(&base.to_json()?, None, None)?,
            None => PkixEvidenceBuilder::new_with_types(None, None),
        };
        for claim in &self.claims {
            match &claim.t {
                ClaimType::String(t) => match evidence.add_claim_by_name(t.clone(), Some(claim.v.clone())) {
                    // Try it as a dotted OID string instead
                    Err(PkixAttestError::UnregisteredType(_)) if t.contains('.') => {
                        evidence.add_claim_by_oid(&oids::parse_oid(t)?, Some(claim.v.clone()))?
                    }
                    result => result?,
                },
                ClaimType::PkixClaim(oid) => evidence.add_claim_by_oid(oid, Some(claim.v.clone()))?,
            }
        }
        Ok(evidence)
    }

    /// The counterpart of [`Attester::pkix_builder`] for Evidence in the CMS envelope: adds the automatic timestamp
    /// (if enabled) and returns the [`formats::pkixattest_cms`] builder holding every claim. The caller registers
    /// its signer with [`formats::pkixattest_cms::PkixEvidenceBuilder::add_signer`] and then calls
    /// [`formats::pkixattest_cms::PkixEvidenceBuilder::sign`].
    pub fn pkix_cms_builder<'k>(
        &mut self,
    ) -> Result<formats::pkixattest_cms::PkixEvidenceBuilder<'static, 'k>, formats::FormatError> {
        self.add_auto_timestamp();
        self.build_pkix_cms()
    }

    /// Encodes to the requested format without signing: PKIX yields the DER of the unsigned payload
    /// (`TbsEvidence`, or for CMS `PkixEvidence`), plain JSON yields JSON.
    pub fn encode_unsigned(&mut self, format: &formats::SupportedFormat) -> Result<Vec<u8>, formats::FormatError> {
        // Add a timestamp if there isn't already one.
        if self.add_timestamp
            && !self
                .claims
                .iter()
                .any(|claim| matches!(&claim.t, ClaimType::String(name) if name == IAT_CLAIM_NAME))
        {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
            let timestamp_claim = Claim {
                t: ClaimType::String(String::from(IAT_CLAIM_NAME)),
                v: ClaimValue::Time(now),
            };
            self.claims.push(timestamp_claim);
        }

        return match format {
            formats::SupportedFormat::PlainJSON => {
                if self.pkix_base.is_some() {
                    return Err(formats::FormatError::InvalidEncoding(
                        "Structured PKIX elements cannot be encoded as plain JSON".to_string(),
                    ));
                }
                let mut json = formats::plainjson::PlainJsonBlob::new();
                for claim in &self.claims {
                    match &claim.t {
                        ClaimType::String(t) => {
                            match &claim.v {
                                ClaimValue::String(v) => {
                                    json.add_key_value(t.clone(), serde_json::Value::String(v.clone()))
                                }
                                ClaimValue::Bytes(v) => json.add_binary_value(t.clone(), v),
                                ClaimValue::Bool(v) => json.add_key_value(t.clone(), serde_json::Value::Bool(*v)),
                                ClaimValue::Int(v) => json
                                    .add_key_value(t.clone(), serde_json::Value::Number(serde_json::Number::from(*v))),
                                ClaimValue::Time(v) => json
                                    .add_key_value(t.clone(), serde_json::Value::Number(serde_json::Number::from(*v))), // unix time -- is there a more rust-native way to handle time?
                                ClaimValue::Null => json.add_key_value(t.clone(), serde_json::Value::Null),
                                // TODO: support arrays
                                _ => {
                                    return Err(formats::FormatError::InvalidEncoding(
                                        "Unsupported claim data type for Json".to_string(),
                                    ));
                                }
                            }
                        }
                        _ => {
                            return Err(formats::FormatError::InvalidEncoding(
                                "Unsupported claim type for Json".to_string(),
                            ));
                        } // plain json carries no signature
                    }
                }
                EvidenceFormat::encode(&json)
            }
            formats::SupportedFormat::PkixAttest => {
                EvidenceFormat::encode(&self.build_pkix()?)
            } // pkixattest
            formats::SupportedFormat::PkixAttestCms => {
                EvidenceFormat::encode(&self.build_pkix_cms()?)
            }
        }; // match format
    } // fn encode()
} // impl Attester
