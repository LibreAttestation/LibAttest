//! # PKIX Key Attestation
//!
//! The ASN.1 model, strict parser, Evidence builder, signing and verification for
//! [draft-ietf-rats-pkix-key-attestation-08](https://www.ietf.org/archive/id/draft-ietf-rats-pkix-key-attestation-08.txt).
//!
//! ## Signing
//!
//! Signers are registered on the [`PkixEvidenceBuilder`] before the TBS is frozen, so that the
//! Evidence can name every signing key in a `transaction.ak-spki` claim. [`PkixEvidenceBuilder::add_signer`]
//! adds one per signer. [`PkixEvidenceBuilder::sign`] then signs with every signer that has a key.
//! A signer registered without a key is pending: its signature can be made elsewhere, for example
//! in an offboard HSM, and attached with [`SignedPkixEvidence::add_external_signature`].
//!
//! ```
//! use attest::crypto::x509::{create_test_ca_certificate, issue_certificate};
//! use attest::formats::pkixattest::{x509_extensions, Ak, AkSigner, PkixEvidenceBuilder, SignedPkixEvidence};
//! use attest::formats::ClaimValue;
//! use attest::{Signer, SigningAlg, SigningKey};
//! # const CERT_LIFETIME: std::time::Duration = std::time::Duration::from_secs(60 * 60);
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let ca_key = SigningKey::generate(SigningAlg::Ecdsa(256))?;
//! # let ca = create_test_ca_certificate(&ca_key, "CN=Test CA", CERT_LIFETIME)?;
//! # let key1 = SigningKey::generate(SigningAlg::Ecdsa(256))?;
//! # let cert1 = issue_certificate(&ca, &ca_key, "CN=Test Attester",
//! #     &key1.subject_public_key_info_der()?, &x509_extensions(), CERT_LIFETIME)?;
//! # let hsm = SigningKey::generate(SigningAlg::Ecdsa(256))?;  // stands in for an offboard HSM
//! # let spki2 = hsm.subject_public_key_info_der()?;
//!
//! let mut builder = PkixEvidenceBuilder::new();
//! builder.add_claim_by_name("key_identifier".to_string(), Some(ClaimValue::String("k1".to_string())))?;
//!
//! // A certified AK whose key is local, and an uncertified AK whose key is held elsewhere.
//! builder.add_signer(AkSigner::from_certificate(cert1, vec![]).with_key(&key1))?;
//! builder.add_signer(AkSigner::from_spki(spki2.clone()).with_key_id(b"hsm-ak".to_vec()))?;
//!
//! let mut signed = builder.sign()?;  // signs with key1; the signer for spki2 is pending
//! assert_eq!(signed.pending_signers(), vec![Ak::Spki(spki2.clone())]);
//! assert!(signed.encode().is_err());  // Incomplete: half-signed Evidence can't be emitted
//!
//! // Every signer signs the TBS, so tbs_der() is what the HSM signs.
//! let value = hsm.sign(&signed.tbs_der()?)?;
//! signed.add_external_signature(&Ak::Spki(spki2), &hsm.algorithm_identifier_der(), &value)?;
//!
//! let der = signed.encode()?;
//! # SignedPkixEvidence::from_der(&der, None, None)?;
//! # Ok(())
//! # }
//! ```
//!
//! - A signer is identified by its AK's SPKI. SPKIs must be unique among the builder's `ak-spki`
//!   claims, whatever their source ([`PkixAttestError::InvalidInput`]). `add_signer` leaves the
//!   builder unchanged on any error.
//! - Signature blocks are emitted in registration order, whatever order external signatures
//!   arrive in.
//! - `add_external_signature` is a supported pathway for algorithms LibAttest does not implement.
//!   It records the signature as given and does not verify it; a broken value is for a Verifier
//!   to reject.
//! - `sign()` consumes the builder, so the frozen TBS can't change afterwards. On any error nothing
//!   is produced and the builder is gone; the keys are not kept in its result.
//! - [`SignedPkixEvidence`] is not built from JSON: use [`PkixEvidenceBuilder::from_json_with_types`],
//!   `add_signer` and `sign()`. [`Attester::pkix_builder`](crate::attester::Attester::pkix_builder)
//!   returns a builder holding an Attester's claims.
//!
//! ## Strictness
//!
//! [`SignedPkixEvidence::from_der`] and [`SignedPkixEvidence::from_pem`] are Strict: an element or claim that
//! the registries do not recognize is [`PkixAttestError::Unrecognized`]. With the `allow_lenient_parsing`
//! feature, `from_der_with` and `from_pem_with` take a `Strictness`, and `unrecognized()` lists what a decoder
//! that accepts such items skipped. For this format `StrictIgnoreUnrecognized` and `Lenient` behave the same.
//! Evidence you generate is always Strict: in a debug build, [`SignedPkixEvidence::encode`] decodes its own
//! output with [`SignedPkixEvidence::from_der`], under the same registries.
//!
//! ## Verification
//!
//! [`SignedPkixEvidence::verify`] checks every signature block, the AK certificates' key usage and
//! EKU, and their certification paths. It does not check revocation or freshness, and does not
//! appraise claims; callers remain responsible for application-level policy. Most callers use
//! [`Verifier`](crate::verifier::Verifier), which wraps it.
//!
//! ## Placeholder OIDs
//!
//! - **Evidence root.** The draft leaves `id-evidence` unassigned. [`oids::ID_EVIDENCE`]
//!   (`1.3.6.1.5.5.99999`) is a provisional local placeholder, not an IANA assignment and not
//!   suitable for production interoperability. It is fixed in the library; there is no runtime
//!   override or OID rebasing. When the draft assigns a root, update [`oids`] as a whole.
//!   Custom claims may use caller-defined OIDs; those are kept as supplied, not rebased.
//! - **`id-kp-attestationKey`.** The draft assigns no OID. [`oids::ATTESTATION_KEY_EKU_OID`]
//!   (`1.3.6.1.4.1.32473.100.9999`, on the RFC 5612 documentation arc) is a placeholder used by
//!   [`x509_extensions`] and the verifier. It must be replaced when the final value is assigned.
//!
//! ## Element and claim names
//!
//! The API uses the draft's Element and Claim terminology: [`PkixEvidenceBuilder::add_element`],
//! [`PkixEvidenceBuilder::add_claim_by_name`], [`PkixEvidenceBuilder::add_claim_by_oid`]. OID
//! constants are named after the draft's ASN.1 identifiers, upper-cased with underscores
//! (`id-evidence-claim-key-identifier` is [`oids::ID_EVIDENCE_CLAIM_KEY_IDENTIFIER`]).


// TODO: Really? We want all these public?
pub mod errors;
pub mod oids;

pub use errors::PkixAttestError;
pub use known_claims::KnownClaimTypes;
pub use known_elements::{ElementConfig, KnownElementTypes};
pub use parser::UnrecognizedItem;
pub use pkix_evidence::{Ak, AkSigner, ClaimValueType, Element, PkixEvidenceBuilder, SignedPkixEvidence};
pub use verify::{SignatureReport, SignatureStatus};

pub(crate) mod asn1;
mod json;
pub mod known_claims;
pub mod known_elements;
mod pkix_evidence;
mod verify;
pub(crate) mod parser;


use asn1::*;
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
        if !previous.subject_matches(candidate).map_err(PkixAttestError::crypto_input)? {
            return Err(PkixAttestError::InvalidInput(
                "The subjects of all AK certificates included in the Evidence must match.".to_string(),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod ak_certificate_tests {
    /// Lifetime of the test certificates: long enough for any test run. They start 5 minutes in the past.
    const CERT_LIFETIME: std::time::Duration = std::time::Duration::from_secs(60 * 60);

    use super::*;
    use crate::crypto::x509::{create_test_ca_certificate, issue_certificate};
    use crate::crypto::{Signer, SigningAlg, SigningKey};

    /// A certificate for a fresh key, issued with the given extension requests.
    fn issue(requests: &ExtensionRequests) -> CryptoCertificate {
        let ca_key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
        let ca = create_test_ca_certificate(&ca_key, "CN=CA", CERT_LIFETIME).unwrap();
        let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
        issue_certificate(&ca, &ca_key, "CN=AK", &key.subject_public_key_info_der().unwrap(), requests, CERT_LIFETIME).unwrap()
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
        let ca = create_test_ca_certificate(&ca_key, "CN=CA", CERT_LIFETIME).unwrap();
        let spki = SigningKey::generate(SigningAlg::Ecdsa(256))
            .unwrap()
            .subject_public_key_info_der()
            .unwrap();
        let issue = |extensions| {
            issue_test_certificate(&ca, &ca_key, "CN=AK", &spki, false, None, extensions).unwrap()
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
