//! # PKIX Key Attestation
//!
//! The Evidence Encoding for Hardware Security Modules according to the IETF Internet-Draft
//! draft-ietf-rats-pkix-key-attestation-09.
//!
//! This module is a self-contained implementation of the CMS profile required for producing and
//! parsing PKIX Attestation, in other words it does not depend on an external CMS crate.
//!
//! ## Building and Signing
//!
//! The following example shows using the [`PkixEvidenceBuilder`] to construct and sign evidence.
//! Each claim is added by name, and the builder puts it in the right element.
//!
//! ```
//! use attest::crypto::ak::AkSigner;
//! use attest::formats::pkixevidence::{PkixEvidence, PkixEvidenceBuilder};
//! use attest::formats::ClaimValue;
//! use attest::{Signer, SigningAlg, SigningKey};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // This key stands in for the one in the HSM. Only its public key goes to the evidence.
//! let subject_key = SigningKey::generate(SigningAlg::MlDsa44)?;
//! let spki = subject_key.subject_public_key_info_der()?;
//!
//! // Generate an Attestation Key.
//! // For sample purposes, we'll use it bare (ie not in an X.509 certificate).
//! let ak = SigningKey::generate(SigningAlg::MlDsa44)?;
//! let ak_spki = ak.subject_public_key_info_der()?;
//!
//!
//!
//! let mut builder = PkixEvidenceBuilder::new();
//!
//! // Add platform claims
//! builder.add_claim_by_name("vendor", "LibAttest")?;
//! builder.add_claim_by_name("swname", "PkixEvidence Sample Code")?;
//!
//! // Add key claims about the subject claims
//! builder.add_claim_by_name("key_identifier", ClaimValue::String("k1".into()))?;
//! builder.add_claim_by_name("key_spki", ClaimValue::Bytes(spki))?;
//!
//! // Sign it with the AK
//! builder.add_signer(AkSigner::from_spki(ak_spki.clone()).with_key(&ak))?;
//! let evidence_der = builder.sign()?.to_der()?;
//!
//! # Ok(())
//! # }
//! ```
//!
//! ### Signing with an external key
//!
//! In the flow above, the signing private key is registered with the builder and then
//! [`PkixEvidenceBuilder::sign`] automatically creates the signature.
//! However, many attesters will have the AK in a hardware key store such as a TPM or an HSM.
//! In these cases an alternate builder signing flow exists where only the AK public key (or
//! certificate) is registered, the builder provides the bytes of the to-be-signed (tbs) content via
//! [`PkixEvidence::to_be_signed`], and then waits for the external signature value to be provided
//! via [`PkixEvidence::add_external_signature`].
//!
//! ```
//! use attest::crypto::ak::AkSigner;
//! use attest::formats::pkixevidence::{PkixEvidence, PkixEvidenceBuilder};
//! use attest::formats::ClaimValue;
//! use attest::{Signer, SigningAlg, SigningKey};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // This key stands in for the one in the HSM. Only its public key goes to the evidence.
//! let hsm_ak_key = SigningKey::generate(SigningAlg::MlDsa44)?;
//! let ak_spki = hsm_ak_key.subject_public_key_info_der()?;
//!
//! let mut builder = PkixEvidenceBuilder::new();
//! builder.add_claim_by_name("vendor", "LibAttest")?;
//! builder.add_claim_by_name("swname", "PkixEvidence External Signature Sample")?;
//! builder.add_claim_by_name("key_identifier", ClaimValue::String("k1".into()))?;
//!
//! // Register the signer by public key only.
//! builder.add_signer(AkSigner::from_spki(ak_spki))?;
//! let mut evidence = builder.sign()?;
//!
//! // Have the HSM sign the to-be-signed bytes.
//! let signature = hsm_ak_key.sign(&evidence.to_be_signed()?)?;
//!
//! // Attach the signature.
//! evidence.add_external_signature(&hsm_ak_key.algorithm_identifier_der(), &signature)?;
//!
//! let evidence_der = evidence.to_der()?;
//! # Ok(())
//! # }
//! ```
//!
//! ### Building from JSON Claims
//!
//! A builder can also be constructed from claims written as JSON, with the element names as keys.
//!
//! ```
//! use attest::formats::pkixevidence::PkixEvidenceBuilder;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let json = r#"{"platform":{"vendor":"LibAttest", "swname":"JSON Sample"},"key":[{"key_identifier":"k1"}]}"#;
//! let builder: PkixEvidenceBuilder<'static, 'static> = PkixEvidenceBuilder::from_json(json)?;
//!
//! // You can then continue adding elements, claims, and signing the `builder` as usual.
//! # Ok(())
//! # }
//! ```
//!
//! ## Decoding and verifying received Evidence
//!
//! [`PkixEvidence::from_der`] and [`PkixEvidence::from_pem`] decode received evidence and check it
//! against the profile of CMS specified in the draft's section "CMS SignedData Profile".
//! Input that does not decode properly or is a violation of the profile, is
//! [`PkixEvidenceError::InvalidEvidence`], with the [`EvidenceValidationError`] that says which.
//!
//! By default, [`PkixEvidence::from_der`] decodes as `ParsingMode::Strict`.
//! With the `allow_lenient_parsing` feature, `PkixEvidence::from_der_with` and `from_pem_with` take
//! a `ParsingMode`. `StrictIgnoreUnrecognized` accepts unrecognized elements and claims, and
//! `Lenient` also accepts unrecognized attributes.
//!
//! **Decoding does not verify the signature**; [`PkixEvidence::from_der`] and [`PkixEvidence::from_pem`]
//! return a `PkixEvidence<_, Unverified>` which first needs to by cryptographically verified
//! before any Claims can be accessed. See `Verifying` below.
#![cfg_attr(feature = "allow_lenient_parsing", doc = r##"
```
use attest::formats::pkixevidence::errors::UnrecognizedItem;
use attest::formats::pkixevidence::PkixEvidence;
use attest::formats::ParsingMode;
# use attest::crypto::ak::AkSigner;
# use attest::formats::pkixevidence::known_claims::{ClaimConfig, KnownClaimTypes};
# use attest::formats::pkixevidence::errors::PkixEvidenceError;
# use attest::formats::pkixevidence::{oids, ClaimValueType, PkixEvidenceBuilder};
# use attest::{Signer, SigningAlg, SigningKey};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let ak = SigningKey::generate(SigningAlg::MlDsa44)?;
# let custom = ClaimConfig {
#     oid: rasn::prelude::Oid::new(&[1, 3, 6, 1, 4, 1, 32473, 1]).unwrap().to_owned(),
#     name: "custom".into(),
#     alt_names: Vec::new(),
#     element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
#     allow_duplicates: false,
#     valuetype: ClaimValueType::Bool,
# };
# let mut claims = KnownClaimTypes::builtin();
# claims.add(custom)?;
# let mut builder = PkixEvidenceBuilder::from_json_with_registries(r#"{"key":[{"key_identifier":"k1"}]}"#, None, Some(&claims))?;
# builder.add_claim_by_name("custom", attest::formats::ClaimValue::Bool(true))?;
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
//! Decoded Evidence starts as `Unverified` with the type `PkixEvidence<_, Unverified>` has no claim
//! accessors. [`PkixEvidence::verify`] consumes it and returns a
//! `PkixEvidence<_, Verified>`, which gives access to the claims; on failure it returns the Evidence with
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
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let ak = SigningKey::generate(SigningAlg::MlDsa44)?;
//! # let ak_spki = ak.subject_public_key_info_der()?;
//! # let json = r#"{"platform":{"vendor":"LibAttest", "swname":"Verification Sample"},"key":[{"key_identifier":"k1"}]}"#;
//! # let mut builder = PkixEvidenceBuilder::from_json_with_registries(json, None, None)?;
//! # builder.add_signer(AkSigner::from_spki(ak_spki.clone()).with_key(&ak))?;
//! # let received = builder.sign()?.to_der()?;
//!
//! // Obtain an uncertified AK, which for the purposes of this sample is pinned as
//! // explicitly trusted.
//! let pinned = PinnedKeyResolver::new(&[PublicKey::from_spki_der(&ak_spki)?]);
//! let resolver = move |key_id: &[u8]| pinned.resolve(key_id);
//! let trust = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &[], trust_anchors: &[] };
//! # let time = 0;
//!
//! let unverified_evidence = PkixEvidence::from_der(&received, None, None)?;
//! let evidence = unverified_evidence.verify(&trust, Some(&resolver), None, time)?;
//!
//! // Now that the Evidence is Verified, we can now use the accessors for Elements and Claims.
//! let platform = evidence.get_element_by_name("platform")?.unwrap();
//! assert_eq!(platform.get_claim_by_name("vendor")?.unwrap().as_str(), Some("LibAttest"));
//! assert_eq!(platform.get_claim_by_name("swname")?.unwrap().as_str(), Some("Verification Sample"));
//! # Ok(())
//! # }
//! ```
//!
//! ## Countersignatures
//!
//! A third party, such as an Endorser, can countersign the Attester's signature with
//! [`PkixEvidence::countersign`].
//!
//! Its key is an Endorsement Key (EK): EK keys, certificates and trust
//! anchors are given to [`PkixEvidence::verify`] as an [`EkTrust`], apart from the AK trust, and the
//! report lists each countersignature as a [`CountersignatureReport`].
//!
//! ```
//! use attest::crypto::ak::AkSigner;
//! use attest::crypto::x509::{SubjectPublicKey, TrustedKeysAndCerts};
//! use attest::crypto::PublicKey;
//! use attest::formats::pkixevidence::{EkTrust, PkixEvidence, PkixEvidenceBuilder};
//! use attest::verifier::verification_report::SignatureStatus;
//! use attest::{Signer, SigningAlg, SigningKey};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let ak = SigningKey::generate(SigningAlg::MlDsa44)?;
//! # let spki = ak.subject_public_key_info_der()?;
//! # let mut builder = PkixEvidenceBuilder::from_json_with_registries(r#"{"key":[{"key_identifier":"k1"}]}"#, None, None)?;
//! # builder.add_signer(AkSigner::from_spki(spki.clone()).with_key(&ak))?;
//! # let received_evidence = builder.sign()?.to_der()?;
//! // Countersign the Evidence and encode it out.
//! let ek = SigningKey::generate(SigningAlg::MlDsa44)?;
//! let mut evidence = PkixEvidence::from_der(&received_evidence, None, None)?;
//! evidence.countersign(&ek, None, None, None, &[])?;
//! let countersigned_der = evidence.to_der()?;
//!
//!
//! // Verifying with only the AK trusted succeeds: when no trusted EK is given, the countersignature is listed
//! // in the report but not checked.
//! let pinned = |spki_der: Vec<u8>| {
//!     PublicKey::from_spki_der(&spki_der).map(|public_key| [SubjectPublicKey { spki_der, public_key }])
//! };
//! let ak_keys = pinned(spki)?;
//! let ak_trust = TrustedKeysAndCerts { ak_keys: &ak_keys, ak_certificates: &[], trust_anchors: &[] };
//! # let time = 0;
//! let verified = PkixEvidence::from_der(&countersigned_der, None, None)?
//!     .verify(&ak_trust, None, None, time)?;
//! assert_eq!(verified.report().countersignatures[0].status, SignatureStatus::NotVerified);
//!
//! // Now, do the full verification including the countersignature.
//! let ek_keys = pinned(ek.subject_public_key_info_der()?)?;
//! let ek_trust = EkTrust { ek_keys: &ek_keys, ek_certificates: &[], trust_anchors: &[] };
//!
//! // Give the EK trust, and the countersignature is verified too.
//! let verified = PkixEvidence::from_der(&countersigned_der, None, None)?
//!     .verify(&ak_trust, None, Some(&ek_trust), time)?;
//! assert_eq!(verified.report().countersignatures[0].status, SignatureStatus::Ok);
//! # Ok(())
//! # }
//! ```
//!
//! ## 🚨 Security Considerations 🚨
//!
//! - **Decoding does not verify.** Anyone can make Evidence that decodes, with any claims and either
//!   a signature that does not verify, or an untrusted signing key. For this reason, Evidence is
//!   first decoded as `PkixEvidence<_, Unverified>` which has no claim accessors: claims come only
//!   from the `PkixEvidence<_, Verified>` that [`PkixEvidence::verify`] returns. "Verified" means that
//!   the AK was trusted by the trust inputs given, at the time given; it says nothing about nonces
//!   or claim values, which is the process of Appraising the Evidence, something that is
//!   out-of-scope of the library and left as the caller's responsibility.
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
//! ## Placeholder OIDs
//!
//! TODO: To be removed and updated when the IETF draft is assigned final OIDs.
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

pub mod asn1;
pub mod errors;
// In scope for this module's documentation links only: the types are public at `errors`.
#[cfg(doc)]
use errors::{EvidenceValidationError, PkixEvidenceError};
mod json;
pub mod known_claims;
pub mod known_elements;
pub mod oids;
mod pkix_evidence;
pub use pkix_evidence::{ClaimValueType, Element, PkixEvidence, PkixEvidenceBuilder, EVIDENCE_PEM_LABEL};
mod cms_profile;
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
    let required = PkixEvidence::<Unverified>::x509_ak_extensions();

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
