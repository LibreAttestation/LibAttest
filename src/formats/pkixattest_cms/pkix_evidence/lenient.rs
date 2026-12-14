//! The choice-of-[`Strictness`] decoders of `pkixattest_cms`. This whole file exists only with the
//! `allow_lenient_parsing` feature; the Strict decoders it parallels are in `pkix_evidence.rs`.
//!
//! What each mode does with what the draft lets a receiver skip:
//!
//! | | unrecognized signed or unsigned attribute, `signing-time` | unrecognized element or claim |
//! |---|---|---|
//! | `Strict` | rejected | rejected |
//! | `StrictIgnoreUnrecognized` | rejected | accepted, reported |
//! | `Lenient` | accepted, reported | accepted, reported |
//!
//! An unused `digestAlgorithms` entry is accepted and reported in every mode. Every other rule is the same in
//! every mode.

use rasn::prelude::ObjectIdentifier;

use crate::codecs;
use crate::formats::pkixattest_cms::known_claims::{KnownClaimTypes, BUILTIN_CLAIM_TYPES};
use crate::formats::pkixattest_cms::known_elements::{KnownElementTypes, BUILTIN_ELEMENT_TYPES};
use crate::formats::pkixattest_cms::parser::{unrecognized_attribute_items, unrecognized_payload_items, UnrecognizedItem};
use crate::formats::pkixattest_cms::profile;
use crate::formats::pkixattest_cms::PkixAttestError;
use crate::formats::Strictness;

use super::PkixEvidence;

impl<'a> PkixEvidence<'a> {
    /// Like [`Self::from_der`], with the caller's choice of [`Strictness`].
    ///
    /// `Strict` is exactly [`Self::from_der`]. `StrictIgnoreUnrecognized` accepts elements and claims that are not
    /// in the registries, and [`Self::unrecognized`] lists them. `Lenient` also accepts the attributes that the
    /// profile does not list, including `signing-time`. Every other check is the same in every mode.
    ///
    /// Only available with the `allow_lenient_parsing` feature.
    pub fn from_der_with(
        der: &[u8],
        strictness: Strictness,
        known_element_types: Option<&'a KnownElementTypes>,
        known_claim_types: Option<&'a KnownClaimTypes>,
    ) -> Result<Self, PkixAttestError> {
        match strictness {
            Strictness::Strict => Self::from_der(der, known_element_types, known_claim_types),
            Strictness::StrictIgnoreUnrecognized => {
                let validated = Self::decode_checked(der)?;
                let attributes = profile::only_signer_info(&validated.signed_data)
                    .into_iter()
                    .flat_map(unrecognized_attribute_items)
                    .next();
                if let Some(item) = attributes {
                    return Err(PkixAttestError::Unrecognized(item));
                }
                Ok(Self::decoded(validated, strictness, known_element_types, known_claim_types))
            }
            Strictness::Lenient => {
                let validated = Self::decode_checked(der)?;
                Ok(Self::decoded(validated, strictness, known_element_types, known_claim_types))
            }
        }
    }

    /// Like [`Self::from_pem`], with the caller's choice of [`Strictness`]; see [`Self::from_der_with`].
    ///
    /// Only available with the `allow_lenient_parsing` feature.
    pub fn from_pem_with(
        text: &str,
        strictness: Strictness,
        known_element_types: Option<&'a KnownElementTypes>,
        known_claim_types: Option<&'a KnownClaimTypes>,
    ) -> Result<Self, PkixAttestError> {
        let der = Self::unwrap_pem(text)?;
        Self::from_der_with(&der, strictness, known_element_types, known_claim_types)
    }

    /// Evidence that passed [`Self::decode_checked`] and whatever its mode allows of its unrecognized items.
    fn decoded(
        validated: profile::ValidatedEvidence,
        strictness: Strictness,
        known_element_types: Option<&'a KnownElementTypes>,
        known_claim_types: Option<&'a KnownClaimTypes>,
    ) -> Self {
        let mut decoded = Self::new(
            validated,
            known_element_types.unwrap_or(&BUILTIN_ELEMENT_TYPES),
            known_claim_types.unwrap_or(&BUILTIN_CLAIM_TYPES),
        );
        decoded.strictness = strictness;
        decoded
    }

    /// The mode this Evidence was decoded with. Evidence that was built, not decoded, is `Strict`.
    ///
    /// Only available with the `allow_lenient_parsing` feature.
    pub fn strictness(&self) -> Strictness {
        self.strictness
    }

    /// What this Evidence has that the profile does not list or the registries do not know, and that its decoding
    /// mode accepted, in document order: entries of `digestAlgorithms` that are not the `SignerInfo`'s, then
    /// elements and claims, then signed and unsigned attributes (`signing-time` among them).
    ///
    /// The claims of an unrecognized element are not listed separately. Evidence decoded `Strict` has none of the
    /// last three kinds; an unused digest algorithm is accepted, and listed, in every mode.
    ///
    /// Only available with the `allow_lenient_parsing` feature.
    pub fn unrecognized(&self) -> Vec<UnrecognizedItem> {
        let attributes = profile::only_signer_info(&self.signed_data).into_iter().flat_map(unrecognized_attribute_items);
        self.unused_digest_algorithms()
            .into_iter()
            .map(UnrecognizedItem::DigestAlgorithm)
            .chain(unrecognized_payload_items(&self.payload, self.known_element_types, self.known_claim_types))
            .chain(attributes)
            .collect()
    }

    /// The `digestAlgorithms` entries other than the `SignerInfo`'s digest algorithm (see `profile.rs`, which
    /// accepts them), by OID.
    fn unused_digest_algorithms(&self) -> Vec<ObjectIdentifier> {
        let Some(signer_info) = profile::only_signer_info(&self.signed_data) else {
            return Vec::new();
        };
        let used = codecs::der::encode(&signer_info.digest_algorithm).unwrap_or_default();
        self.signed_data
            .digest_algorithms
            .to_vec()
            .into_iter()
            .filter(|algorithm| {
                !codecs::der::encode(*algorithm).is_ok_and(|encoded| bouncycastle_utils::ct::ct_eq_bytes(&encoded, &used))
            })
            .map(|algorithm| algorithm.algorithm.clone())
            .collect()
    }
}
