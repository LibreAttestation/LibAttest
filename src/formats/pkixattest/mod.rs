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
pub use verify::{KeyIdResolver, SignatureReport, SignatureStatus};

pub(crate) mod asn1;
mod config;
mod json;
pub(crate) mod known_claims;
mod known_elements;
mod pkix_evidence;
mod verify;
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
use crate::crypto::x509::Certificate as CryptoCertificate;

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

/// Checks that an AK certificate has what [`x509_extensions`] asks for: every requested Key Usage
/// bit asserted, and every requested Extended Key Usage present. This is the verifying side of
/// the same §3.2 requirement, derived from the same definition, so the two cannot drift apart.
///
/// Criticality of the EKU is not checked: the draft says it SHOULD be critical, not that it MUST.
/// The error is a short description of the first requirement that is not met.
fn validate_ak_certificate(certificate: &CryptoCertificate) -> Result<(), String> {
    let required = x509_extensions();

    if !required.key_usage.is_empty() {
        let usage = certificate
            .key_usage()
            .map_err(|error| error.to_string())?
            .ok_or_else(|| "Key Usage is absent".to_string())?;
        for bit in &required.key_usage {
            let (asserted, name) = match bit {
                KeyUsageBit::DigitalSignature => (usage.digital_signature(), "digitalSignature"),
                KeyUsageBit::KeyCertSign => (usage.key_cert_sign(), "keyCertSign"),
            };
            if !asserted {
                return Err(format!("{name} is not asserted"));
            }
        }
    }

    if !required.extended_key_usage.is_empty() {
        let eku = certificate
            .extended_key_usage()
            .map_err(|error| error.to_string())?
            .ok_or_else(|| "Extended Key Usage is absent".to_string())?;
        for required_oid in &required.extended_key_usage {
            if !eku.0.iter().any(|oid| oid.to_string() == *required_oid) {
                let name = if required_oid == oids::ATTESTATION_KEY_EKU_OID {
                    "id-kp-attestationKey"
                } else {
                    required_oid.as_str()
                };
                return Err(format!("{name} is absent"));
            }
        }
    }
    Ok(())
}

/// The one definition of the signer-identity rule: every AK leaf certificate in a piece of Evidence
/// must have the same subject DN (draft-08 §3.2), compared with RFC 5280 §7.1 matching rather than
/// as strings.
///
/// Checks `candidate` against each of the signers already `existing`. A subject that cannot be
/// compared safely is an error, not a match. Used both when signing (a new signer against the
/// previous ones) and when verifying (every signer against the first).
fn check_signer_subject<'c>(
    existing: impl IntoIterator<Item = &'c CryptoCertificate>,
    candidate: &CryptoCertificate,
) -> Result<(), PkixAttestError> {
    for previous in existing {
        if !previous.subject_matches(candidate)? {
            return Err(PkixAttestError::MultipleAKCertificateDNsMustMatch);
        }
    }
    Ok(())
}

#[cfg(test)]
mod ak_certificate_tests {
    use super::*;
    use crate::crypto::x509::{create_test_ca_certificate, issue_certificate};
    use crate::crypto::{Signer, SigningAlg, SigningKey};

    /// A certificate for a fresh key, issued with the given extension requests.
    fn issue(requests: &ExtensionRequests) -> CryptoCertificate {
        let ca_key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
        let ca = create_test_ca_certificate(&ca_key, "CN=CA").unwrap();
        let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
        issue_certificate(&ca, &ca_key, "CN=AK", &key.subject_public_key_info_der().unwrap(), requests).unwrap()
    }

    #[test]
    fn a_certificate_issued_from_x509_extensions_is_accepted() {
        // What the creation side requests is, by construction, what the verifying side accepts.
        assert_eq!(validate_ak_certificate(&issue(&x509_extensions())), Ok(()));
    }

    #[test]
    fn every_requested_extended_key_usage_is_required() {
        let mut requests = x509_extensions();

        // No EKU extension at all.
        requests.extended_key_usage.clear();
        assert_eq!(
            validate_ak_certificate(&issue(&requests)),
            Err("Extended Key Usage is absent".to_string())
        );

        // An EKU extension without the attestation EKU.
        requests.extended_key_usage = vec!["1.2.3.4".to_string()];
        assert_eq!(
            validate_ak_certificate(&issue(&requests)),
            Err("id-kp-attestationKey is absent".to_string())
        );

        // The attestation EKU among others is fine, and so is a non-critical EKU (only a SHOULD).
        requests.extended_key_usage = vec!["1.2.3.4".to_string(), oids::ATTESTATION_KEY_EKU_OID.to_string()];
        requests.extended_key_usage_critical = false;
        assert_eq!(validate_ak_certificate(&issue(&requests)), Ok(()));
    }

    #[test]
    fn key_usage_with_digital_signature_is_required() {
        use crate::crypto::x509::{issue_test_certificate, test_extension};
        use x509_cert::der::flagset::FlagSet;
        use x509_cert::ext::pkix::{KeyUsage, KeyUsages};

        let ca_key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
        let ca = create_test_ca_certificate(&ca_key, "CN=CA").unwrap();
        let spki = SigningKey::generate(SigningAlg::Ecdsa(256))
            .unwrap()
            .subject_public_key_info_der()
            .unwrap();
        let issue = |extensions| {
            issue_test_certificate(&ca, &ca_key, "CN=AK", &spki, false, None, extensions, 30).unwrap()
        };

        // No Key Usage extension at all.
        assert_eq!(validate_ak_certificate(&issue(vec![])), Err("Key Usage is absent".to_string()));

        // A Key Usage extension without digitalSignature.
        let usage = test_extension("2.5.29.15", true, &KeyUsage(FlagSet::from(KeyUsages::KeyCertSign))).unwrap();
        assert_eq!(
            validate_ak_certificate(&issue(vec![usage])),
            Err("digitalSignature is not asserted".to_string())
        );
    }
}

#[cfg(test)]
#[path = "tests/draft08_tests.rs"]
mod draft08_tests;
