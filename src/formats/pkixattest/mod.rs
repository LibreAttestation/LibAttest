//! Implements:
//! draft-ietf-rats-pkix-key-attestation-08


// TODO: Really? We want all these public?
pub mod errors;
pub mod oids;

pub use errors::PkixAttestError;
pub use known_claims::KnownClaimTypes;
pub use known_elements::{ElementConfig, EntityConfig, KnownElementTypes};
pub use parser::{ParseError, UnrecognizedItem};
pub use pkix_evidence::{ClaimValueType, PkixEvidenceBuilder, SignedPkixEvidence};

pub(crate) mod asn1;
mod config;
mod json;
pub(crate) use json::claim_json_value;
pub(crate) mod known_claims;
mod known_elements;
mod pkix_evidence;
pub(crate) mod parser;

// TODO: now that there's nothing in this file, do I really need all these imports?
use chrono::Datelike;
use rasn::prelude::{Any, GeneralizedTime, Integer, ObjectIdentifier, OctetString, Oid, Utf8String};
use rasn_pkix::SubjectPublicKeyInfo;
use std::collections::HashSet;

use crate::crypto::der_util::decode_der_exact;
use crate::formats;
use crate::formats::ClaimValue;
use crate::formats::pkixattest::known_claims::KNOWN_CLAIMS;
use crate::formats::pkixattest::known_elements::KNOWN_ELEMENTS;
use asn1::*;
use oids::*;
use std::sync::LazyLock;
use crate::crypto::{ExtensionRequests, KeyUsageBit};

/// Certificate extensions that draft-08 §3.2 requires of an AK certificate:
///
/// > "The Attester's signing key ... certificate MUST contain an Extended Key Usage extension
/// > containing id-kp-attestationKey, and a Key Usage extension with digitalSignature."
/// >
/// > "When id-kp-attestationKey is the only EKU, the EKU SHOULD be critical; when combined with
/// > other attestation-related EKUs, it SHOULD NOT be critical."
///
/// (Paraphrased from the draft; consult §3.2 for the normative text when adding profiles.)
pub fn x509_extensions() -> ExtensionRequests {
    ExtensionRequests {
        key_usage: vec![KeyUsageBit::DigitalSignature],
        extended_key_usage: vec![oids::ATTESTATION_KEY_EKU_OID.to_string()],
        extended_key_usage_critical: true,
    }
}

#[cfg(test)]
#[path = "tests/draft08_tests.rs"]
mod draft08_tests;
