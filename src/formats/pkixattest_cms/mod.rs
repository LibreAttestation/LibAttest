//! # PKIX Key Attestation, CMS envelope
//!
//! The Evidence payload, the claim and element registries and the Evidence builder for the CMS-based
//! draft-ietf-rats-pkix-key-attestation (the `cms` branch of `ietf-rats-wg/key-attestation`, commit
//! `b80ef90`). In that draft the Evidence is a CMS `ContentInfo` holding a `SignedData` with exactly
//! one `SignerInfo`, which encapsulates a `PkixEvidence` payload.
//!
//! This module is a self-contained sibling of the `pkixattest` module, which
//! implements the earlier, pre-CMS envelope. The two share no code; the payload and the claim
//! tables are copies of each other, apart from the `ak-spki` claim, which the CMS draft removed.
//! What exists so far is the payload side and decoding. [`PkixEvidenceBuilder`] builds the `PkixEvidence`, and
//! encodes it with [`EvidenceFormat::encode`](crate::formats::EvidenceFormat::encode); [`PkixEvidence::from_der`]
//! decodes received Evidence and checks it against the draft's CMS profile. Signing and verifying Evidence are not
//! implemented yet.
//!
//! ```
//! use attest::formats::pkixattest_cms::PkixEvidenceBuilder;
//! use attest::formats::EvidenceFormat;
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let json = r#"{"platform":{"vendor":"Acme"},"key":[{"key_identifier":"k1"}]}"#;
//! let builder: PkixEvidenceBuilder<'static, 'static> =
//!     PkixEvidenceBuilder::from_json_with_types(json, None, None)?;
//!
//! // The DER of the `PkixEvidence` that a `SignedData` would encapsulate.
//! let payload = EvidenceFormat::encode(&builder)?;
//! let decoded = <PkixEvidenceBuilder as EvidenceFormat>::decode(&payload)?;
//! assert_eq!(decoded.elements(), builder.elements());
//! # Ok(())
//! # }
//! ```
//!
//! ## Decoding received Evidence
//!
//! [`PkixEvidence::from_der`] and [`PkixEvidence::from_pem`] (one block labelled `EVIDENCE`) decode a `ContentInfo`
//! and check it against the profile of the draft's section "CMS SignedData Profile": canonical DER, `SignedData`
//! version 3, no `crls`, only `certificate` choices, exactly one `SignerInfo`, a `version` that fits the `sid`,
//! `content-type` and `message-digest` signed attributes, and an `eContent` that is a valid `PkixEvidence`. A
//! violation of one of those is [`PkixAttestError::ProfileViolation`]; input that is not DER, or does not decode as
//! the type it should be, is [`PkixAttestError::InvalidEncoding`]. **Decoding does not verify the signature.**
//!
//! What the draft lets a receiver skip, `from_der` rejects with [`PkixAttestError::Unrecognized`]: signed attributes
//! beyond `content-type`, `message-digest` and `signing-certificate-v2` (the forbidden `signing-time` is one),
//! unsigned attributes other than `countersignature`, and elements and claims that the registries given to
//! `from_der` do not have. Custom elements and claims are an extension point of the draft, so ones that the given
//! registries do recognize are accepted. A `countersignature` is recognized by its attribute type, and its value is
//! not decoded. An entry in `digestAlgorithms` beyond the `SignerInfo`'s is accepted.
//!
//! With the `allow_lenient_parsing` feature, `PkixEvidence::from_der_with` and `from_pem_with` take a
//! `Strictness`. `StrictIgnoreUnrecognized` accepts unrecognized elements and claims, and `Lenient` also accepts
//! unrecognized attributes. `PkixEvidence::unrecognized` lists what was accepted, `digestAlgorithms` entries
//! included. See `draft-ambiguities.md` for the places where the draft's prose is unclear.
//!
//! ## The signer
//!
//! The Evidence has exactly one signer, the Attester's Attestation Key (AK).
//! [`PkixEvidenceBuilder::add_signer`] registers it, as an [`AkSigner`] that names the AK by its
//! certificate or by its SPKI and may hold its private key. A second call fails with
//! [`PkixAttestError::InvalidInput`]. Registering a signer checks its inputs but does not change the
//! payload: unlike in `pkixattest`, the AK is not named in a claim (the draft's `ak-spki` claim
//! is gone, and its OID, `{ id-evidence-claim-transaction 2 }`, is reserved).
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
//!   [`x509_extensions`]. It must be replaced when the final value is assigned.
//! - **`id-ct-pkixEvidence`.** The content type of the encapsulated payload will be assigned by IANA
//!   under the S/MIME content-type arc (`1.2.840.113549.1.9.16.1`). [`oids::ID_CT_PKIX_EVIDENCE`]
//!   (`1.3.6.1.4.1.32473.100.9998`, the prototyping value that the draft's IANA section names, on the
//!   RFC 5612 documentation arc) stands in for it. It is not an IANA assignment and must be replaced
//!   when the final value is assigned.
//!
//! ## Element and claim names
//!
//! The API uses the draft's Element and Claim terminology: [`PkixEvidenceBuilder::add_element`],
//! [`PkixEvidenceBuilder::add_claim_by_name`], [`PkixEvidenceBuilder::add_claim_by_oid`]. OID
//! constants are named after the draft's ASN.1 identifiers, upper-cased with underscores
//! (`id-evidence-claim-key-identifier` is [`oids::ID_EVIDENCE_CLAIM_KEY_IDENTIFIER`]).

// Phases 2 and 3 add signing and verification (see the plan).

pub mod errors;
pub mod oids;

pub use errors::PkixAttestError;
pub use known_claims::KnownClaimTypes;
pub use known_elements::{ElementConfig, KnownElementTypes};
pub use parser::UnrecognizedItem;
pub use pkix_evidence::{Ak, AkSigner, ClaimValueType, Element, PkixEvidence, PkixEvidenceBuilder};

pub(crate) mod asn1;
mod json;
pub mod known_claims;
pub mod known_elements;
mod pkix_evidence;
pub(crate) mod parser;
mod profile;

use asn1::*;
use crate::crypto::{ExtensionRequests, KeyUsageBit};
use crate::crypto::x509::Certificate as CryptoCertificate;

/// Certificate extensions that the draft's section "Attestation Key Certificate Chain" requires of
/// the AK certificate:
///
/// > "the certificate MUST include the Extended Key Usage (EKU) certificate extension; containing
/// > `id-kp-attestationKey`, as defined in this specification; and, the `KeyUsage` extension (KU)
/// > MUST have the `digitalSignature` bit set."
/// >
/// > "An EKU that includes only a single KeyPurposeId of `id-kp-attestationKey` SHOULD be marked as
/// > `critical`." Along with other attestation-related KeyPurposeIds, it SHOULD NOT be critical.
///
/// (Quoted from the draft; consult it for the normative text when adding profiles.) The
/// constraints apply to the AK that signs the `SignerInfo`, not to countersigners.
pub fn x509_extensions() -> ExtensionRequests {
    ExtensionRequests {
        key_usage: vec![KeyUsageBit::DigitalSignature],
        extended_key_usage: vec![oids::ATTESTATION_KEY_EKU_OID.to_string()],
        extended_key_usage_critical: true,
    }
}

/// Checks that an AK certificate has what [`x509_extensions`] asks for: every requested Key Usage
/// bit asserted, and every requested Extended Key Usage present. This is the verifying side of
/// the same requirement, derived from the same definition, so the two cannot drift apart.
///
/// Criticality of the EKU is not checked: the draft says it SHOULD be critical, not that it MUST.
/// The error is a short description of the first requirement that is not met.
// Phase 3: the verifier calls this.
#[allow(dead_code)]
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
