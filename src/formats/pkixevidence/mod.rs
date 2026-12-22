//! # PKIX Key Attestation
//!
//! The Evidence payload, the claim and element registries and the Evidence builder for
//! draft-ietf-rats-pkix-key-attestation. In that draft the Evidence is a CMS `ContentInfo` holding
//! a `SignedData` with exactly one `SignerInfo`, which encapsulates a `PkixEvidence` payload.
//!
//! This module is a self-contained implementation of the CMS profile required for producing and
//! parsing PKIX Attestation.
//!
//! ```
//! use attest::formats::pkixevidence::PkixEvidenceBuilder;
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let json = r#"{"platform":{"vendor":"Acme"},"key":[{"key_identifier":"k1"}]}"#;
//! let builder: PkixEvidenceBuilder<'static, 'static> =
//!     PkixEvidenceBuilder::from_json_with_types(json, None, None)?;
//!
//! // The DER of the `PkixEvidence` that a `SignedData` would encapsulate, for debugging the
//! // claims.
//! let tbs = builder.get_tbs()?;
//! assert!(!tbs.is_empty());
//! # Ok(())
//! # }
//! ```
//!
//! ## Signing
//!
//! ```
//! use attest::crypto::ak::AkSigner;
//! use attest::formats::pkixevidence::{PkixEvidence, PkixEvidenceBuilder};
//! use attest::{Signer, SigningAlg, SigningKey};
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let ak = SigningKey::generate(SigningAlg::Ecdsa(256))?;
//! let spki = ak.subject_public_key_info_der()?;
//! let json = r#"{"key":[{"key_identifier":"k1"}]}"#;
//!
//! // With the private key at hand, `sign()` makes the signature.
//! let mut builder = PkixEvidenceBuilder::from_json_with_types(json, None, None)?;
//! builder.add_signer(AkSigner::from_spki(spki.clone()).with_key(&ak))?;
//! let der = builder.sign()?.to_der()?;
//! PkixEvidence::from_der(&der, None, None)?;
//!
//! // With the private key elsewhere, such as in an HSM, sign `to_be_signed()` there.
//! let mut builder = PkixEvidenceBuilder::from_json_with_types(json, None, None)?;
//! let signer: AkSigner<'static> = AkSigner::from_spki(spki);
//! builder.add_signer(signer)?;
//! let mut evidence = builder.sign()?;
//! let signature = ak.sign(&evidence.to_be_signed()?)?;
//! let pending = evidence.pending_signers();
//! evidence.add_external_signature(&pending[0], &ak.algorithm_identifier_der(), &signature)?;
//! PkixEvidence::from_der(&evidence.to_der()?, None, None)?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Decoding received Evidence
//!
//! [`PkixEvidence::from_der`] and [`PkixEvidence::from_pem`] (one block labelled `EVIDENCE`) decode
//! a `ContentInfo` and check it against the profile of the draft's section "CMS SignedData
//! Profile": canonical DER, `SignedData` version 3, no `crls`, only `certificate` choices, exactly
//! one `SignerInfo`, a `version` that fits the `sid`, `content-type` and `message-digest` signed
//! attributes, and an `eContent` that is a valid `PkixEvidence`. A violation of one of those, or
//! input that is not DER or does not decode as the type it should be, is
//! [`PkixEvidenceError::InvalidEvidence`], with the [`EvidenceValidationError`] that says which.
//! **Decoding does not verify the signature**; see "Verifying" below.
//!
//! What the draft lets a receiver skip, `from_der` rejects: signed attributes beyond
//! `content-type`, `message-digest` and `signing-certificate-v2` (the forbidden `signing-time` is
//! one) and unsigned attributes other than `countersignature`; and elements and claims that the
//! registries given to `from_der` do not have. Each is [`PkixEvidenceError::Unrecognized`],
//! carrying the [`UnrecognizedItem`]. Custom elements and claims are an extension point of the
//! draft, so ones that the given registries do recognize are accepted. A `countersignature` is
//! recognized by its attribute type, and its value is not decoded. An entry in `digestAlgorithms`
//! beyond the `SignerInfo`'s is ignored: the set is not signed.
//!
//! With the `allow_lenient_parsing` feature, `PkixEvidence::from_der_with` and `from_pem_with` take
//! a `ParsingMode`. `StrictIgnoreUnrecognized` accepts unrecognized elements and claims, and
//! `Lenient` also accepts unrecognized attributes. `PkixEvidence::unrecognized` lists what was
//! accepted. See `draft-ambiguities.md` for the places where the draft's prose is unclear.
//!
#![cfg_attr(feature = "allow_lenient_parsing", doc = r##"
```
use attest::formats::pkixevidence::{PkixEvidence, UnrecognizedItem};
use attest::formats::ParsingMode;
# use attest::crypto::ak::AkSigner;
# use attest::formats::pkixevidence::known_claims::ClaimConfig;
# use attest::formats::pkixevidence::{oids, ClaimValueType, PkixEvidenceError, PkixEvidenceBuilder};
# use attest::{Signer, SigningAlg, SigningKey};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let ak = SigningKey::generate(SigningAlg::Ecdsa(256))?;
# let mut builder = PkixEvidenceBuilder::from_json_with_types(r#"{"key":[{"key_identifier":"k1"}]}"#, None, None)?;
# let custom = ClaimConfig {
#     oid: rasn::prelude::Oid::new(&[1, 3, 6, 1, 4, 1, 32473, 1]).unwrap().to_owned(),
#     name: "custom".into(),
#     alt_names: Vec::new(),
#     element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
#     allow_duplicates: false,
#     valuetype: ClaimValueType::Bool,
# };
# builder.add_claim_by_config(&custom, attest::formats::ClaimValue::Bool(true), false)?;
# builder.add_signer(AkSigner::from_spki(ak.subject_public_key_info_der()?).with_key(&ak))?;
# let received = builder.sign()?.to_der()?;

// This Evidence has a claim that the built-in registries don't know, so Strict decoding rejects it.
let rejected = PkixEvidence::from_der(&received, None, None);
assert!(matches!(rejected, Err(PkixEvidenceError::Unrecognized(_))));

// Accepting such claims is the caller's choice, and what was accepted is listed.
let evidence = PkixEvidence::from_der_with(&received, ParsingMode::StrictIgnoreUnrecognized, None, None)?;
assert!(matches!(evidence.unrecognized(), [UnrecognizedItem::Claim { .. }]));
# Ok(())
# }
```
"##)]
//!
//! ## Verifying
//!
//! Decoded Evidence has no claim accessors. [`PkixEvidence::verify`] consumes it and returns a
//! `PkixEvidence<'reg, Verified>`, which gives the claims; on failure it returns the Evidence with
//! a [`PkixEvidenceVerificationReport`] that says why. The caller supplies trust as
//! [`TrustedKeysAndCerts`](crate::crypto::x509::TrustedKeysAndCerts): trust anchors for a certified
//! AK, AK certificates that the Verifier has out of band, and pinned AK keys, which need no path.
//! An AK identified only by a key ID may also be found with a
//! [`KeyIdResolver`](crate::crypto::key_resolver::KeyIdResolver).
//!
//! ```
//! use attest::crypto::ak::AkSigner;
//! use attest::crypto::key_resolver::PinnedKeyResolver;
//! use attest::crypto::x509::TrustedKeysAndCerts;
//! use attest::crypto::PublicKey;
//! use attest::formats::pkixevidence::{PkixEvidence, PkixEvidenceBuilder};
//! use attest::{Signer, SigningAlg, SigningKey};
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let ak = SigningKey::generate(SigningAlg::Ecdsa(256))?;
//! # let spki = ak.subject_public_key_info_der()?;
//! # let mut builder = PkixEvidenceBuilder::from_json_with_types(r#"{"key":[{"key_identifier":"k1"}]}"#, None, None)?;
//! # builder.add_signer(AkSigner::from_spki(spki.clone()).with_key(&ak))?;
//! # let received = builder.sign()?.to_der()?;
//! // The AK is uncertified, and its public key is pinned.
//! let pinned = PinnedKeyResolver::new(&[PublicKey::from_spki_der(&spki)?]);
//! let resolver = move |key_id: &[u8]| pinned.resolve(key_id);
//! let trust = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &[], trust_anchors: &[] };
//! # let time = 0;
//!
//! let evidence = PkixEvidence::from_der(&received, None, None)?;
//! let verified = evidence.verify(&trust, Some(&resolver), None, time).map_err(|failed| format!("{:?}", failed.report))?;
//! // The "key" element, and "transaction", which holds the time that signing added.
//! assert_eq!(verified.elements().len(), 2);
//! # Ok(())
//! # }
//! ```
//!
//! ## Countersignatures
//!
//! A third party, such as an Endorser, countersigns the Attester's signature with
//! [`PkixEvidence::countersign`]. Its key is an EK: EK keys, certificates and trust anchors are
//! given to [`PkixEvidence::verify`] as an [`EkTrust`], apart from the AK trust, and the report
//! lists each countersignature as a [`CountersignatureReport`].
//!
//! `countersign()` always makes `signedAttrs`. RFC 5652 also allows a countersignature without
//! them, signed directly over the countersigned signature. The profile is taken to require them:
//! such a countersignature is `Malformed`, except in Evidence decoded `Lenient`, where it is
//! verified.
//!
//! ```
//! use attest::crypto::ak::AkSigner;
//! use attest::crypto::x509::{SubjectPublicKey, TrustedKeysAndCerts};
//! use attest::crypto::PublicKey;
//! use attest::formats::pkixevidence::{EkTrust, PkixEvidence, PkixEvidenceBuilder};
//! use attest::verifier::verification_report::SignatureStatus;
//! use attest::{Signer, SigningAlg, SigningKey};
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let ak = SigningKey::generate(SigningAlg::Ecdsa(256))?;
//! # let spki = ak.subject_public_key_info_der()?;
//! # let mut builder = PkixEvidenceBuilder::from_json_with_types(r#"{"key":[{"key_identifier":"k1"}]}"#, None, None)?;
//! # builder.add_signer(AkSigner::from_spki(spki.clone()).with_key(&ak))?;
//! # let received = builder.sign()?.to_der()?;
//! let ek = SigningKey::generate(SigningAlg::Ecdsa(256))?;
//! let mut evidence = PkixEvidence::from_der(&received, None, None)?;
//! evidence.countersign(&ek, None, None, None, &[])?;
//! let countersigned = evidence.to_der()?;
//!
//! // The Verifier pins both keys.
//! let pinned = |spki_der: Vec<u8>| {
//!     PublicKey::from_spki_der(&spki_der).map(|public_key| [SubjectPublicKey { spki_der, public_key }])
//! };
//! let ak_keys = pinned(spki)?;
//! let ek_keys = pinned(ek.subject_public_key_info_der()?)?;
//! let trust = TrustedKeysAndCerts { ak_keys: &ak_keys, ak_certificates: &[], trust_anchors: &[] };
//! let ek_trust = EkTrust { ek_keys: &ek_keys, ek_certificates: &[], trust_anchors: &[] };
//! # let time = 0;
//! let verified = PkixEvidence::from_der(&countersigned, None, None)?
//!     .verify(&trust, None, Some(&ek_trust), time)
//!     .map_err(|failed| format!("{:?}", failed.report))?;
//! assert_eq!(verified.report().countersignatures[0].status, SignatureStatus::Ok);
//! # Ok(())
//! # }
//! ```
//!
//! ## Security Considerations
//!
//! - **Decoding does not verify.** Anyone can make Evidence that decodes, with any claims. So
//!   decoded Evidence has no claim accessors: claims come only from the
//!   `PkixEvidence<'reg, Verified>` that [`PkixEvidence::verify`] returns. "Verified" means that
//!   the AK was trusted by the trust inputs given, at the time given; it says nothing about nonces
//!   or claim values.
//! - **JSON and encodings show unverified claims.** `to_json` of unverified Evidence includes the
//!   claims, under `"verified": false`, for display, and the DER holds them in the clear. An
//!   application that acts on claims must not take them from either.
//! - **A countersignature never affects the verification result.** LibAttest checks it
//!   cryptographically and reports it. Which countersignatures are required, which Endorsers are
//!   acceptable and what an Endorsement's attributes mean is the caller's policy, to be applied to
//!   [`PkixEvidenceVerificationReport`]. Removing a countersignature can't be detected, since
//!   `unsignedAttrs` are not signed, so failing on a bad one would protect nothing that stripping
//!   it wouldn't get past.
//! - **A countersignature covers the AK's signature value,** and through it the `eContent` and the
//!   AK's `signedAttrs`. It covers no `unsignedAttrs`, other countersignatures included, and not
//!   `certificates`, so it does not bind the AK certificate chain that the Endorser saw
//!   (`draft-ambiguities.md`, question 10).
//! - **Only countersignatures on the `SignerInfo` are verified,** not countersignatures of
//!   countersignatures.
//!
//! ## The signer
//!
//! The Evidence has exactly one signer, the Attester's Attestation Key (AK).
//! [`PkixEvidenceBuilder::add_signer`] registers it, as an
//! [`AkSigner`](crate::crypto::ak::AkSigner) that names the AK by its certificate or by its SPKI
//! and may hold its private key. A second call fails with
//! [`EvidenceValidationError::SignerInfoCount`]. Registering a signer checks its inputs but does
//! not change the payload: the AK is not named in a claim (`{ id-evidence-claim-transaction 2 }`,
//! which earlier drafts used for that, is reserved).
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
//!   `EvidenceFormat::x509_ak_extensions`. It must be replaced when the final value is assigned.
//! - **`id-ct-pkixEvidence`.** The content type of the encapsulated payload will be assigned by
//!   IANA under the S/MIME content-type arc (`1.2.840.113549.1.9.16.1`).
//!   [`oids::ID_CT_PKIX_EVIDENCE`] (`1.3.6.1.4.1.32473.100.9998`, the prototyping value that the
//!   draft's IANA section names, on the RFC 5612 documentation arc) stands in for it. It is not an
//!   IANA assignment and must be replaced when the final value is assigned.
//!
//! ## Element and claim names
//!
//! The API uses the draft's Element and Claim terminology: [`PkixEvidenceBuilder::add_element`],
//! [`PkixEvidenceBuilder::add_claim_by_name`], [`PkixEvidenceBuilder::add_claim_by_oid`]. OID
//! constants are named after the draft's ASN.1 identifiers, upper-cased with underscores
//! (`id-evidence-claim-key-identifier` is [`oids::ID_EVIDENCE_CLAIM_KEY_IDENTIFIER`]).

pub(crate) mod asn1;
// TODO: review this re-export manually during code review. It makes public the `asn1` types that
//   `PkixEvidence::signer_info` and `PkixEvidence::evidence` return, and those needed to name and
//   match their fields.
pub use asn1::{Attribute, ContentInfo, IssuerAndSerialNumber, SignerIdentifier, SignerInfo};
pub mod errors;
pub use errors::{EvidenceValidationError, PkixEvidenceError};
mod json;
pub mod known_claims;
pub use known_claims::KnownClaimTypes;
pub mod known_elements;
pub use known_elements::{ElementConfig, KnownElementTypes};
pub mod oids;
mod pkix_evidence;
pub use pkix_evidence::{ClaimValueType, Element, PkixEvidence, PkixEvidenceBuilder, EVIDENCE_PEM_LABEL};
pub(crate) mod parser;
pub use parser::UnrecognizedItem;
mod profile;
mod signed_attrs;
mod countersign;
pub use countersign::{CountersignatureReport, EkTrust, PkixCountersignatureDetails};
mod verify;
pub use verify::{PkixEvidenceVerificationReport, PkixVerificationReportDetails};
pub use verify::{Unverified, VerificationFailed, VerificationState, Verified};

use asn1::*;
use crate::crypto::KeyUsageBit;
use crate::formats::EvidenceFormat;
use crate::crypto::x509::Certificate as CryptoCertificate;

/// Checks that an AK certificate has what `EvidenceFormat::x509_ak_extensions` asks for: every
/// requested Key Usage bit asserted, and every requested Extended Key Usage present. This is the
/// verifying side of the same requirement, derived from the same definition, so the two cannot
/// drift apart.
///
/// Criticality of the EKU is not checked: the draft says it SHOULD be critical, not that it MUST.
/// The error is a short description of the first requirement that is not met.
fn validate_ak_certificate(certificate: &CryptoCertificate) -> Result<(), String> {
    let required = PkixEvidence::x509_ak_extensions();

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
#[path = "tests/ak_certificate_tests.rs"]
mod ak_certificate_tests;

#[cfg(test)]
#[path = "tests/draft09_tests.rs"]
mod draft09_tests;
