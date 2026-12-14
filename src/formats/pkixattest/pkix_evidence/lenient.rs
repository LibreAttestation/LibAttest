//! The choice-of-[`Strictness`] decoders of `pkixattest`. This whole file exists only with the
//! `allow_lenient_parsing` feature; the Strict decoders it parallels are in `pkix_evidence.rs`.
//!
//! For this format, `StrictIgnoreUnrecognized` and `Lenient` behave the same: both accept elements and claims
//! that the registries do not recognize, and report them with [`SignedPkixEvidence::unrecognized`].

use crate::formats::pkixattest::known_claims::{KnownClaimTypes, BUILTIN_CLAIM_TYPES};
use crate::formats::pkixattest::known_elements::{KnownElementTypes, BUILTIN_ELEMENT_TYPES};
use crate::formats::pkixattest::parser::{unrecognized_items, UnrecognizedItem};
use crate::formats::pkixattest::PkixAttestError;
use crate::formats::{FormatError, Strictness};

use super::{decode_tbs, PkixEvidenceBuilder, SignedPkixEvidence};

impl<'a> SignedPkixEvidence<'a> {
    /// Like [`Self::from_der`], with the caller's choice of [`Strictness`].
    ///
    /// `Strict` is exactly [`Self::from_der`]. With `StrictIgnoreUnrecognized` or `Lenient`, elements and claims
    /// that are not in the registries are accepted, and [`Self::unrecognized`] lists them. Every other check
    /// is the same in every mode.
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
            Strictness::StrictIgnoreUnrecognized | Strictness::Lenient => {
                let evidence = Self::decode_checked(der)?;
                let mut decoded = Self::from_checked(
                    evidence,
                    known_element_types.unwrap_or(&BUILTIN_ELEMENT_TYPES),
                    known_claim_types.unwrap_or(&BUILTIN_CLAIM_TYPES),
                );
                decoded.strictness = strictness;
                Ok(decoded)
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

    /// The mode this Evidence was decoded with. Evidence that was built with
    /// [`PkixEvidenceBuilder::sign`], not decoded, is `Strict`.
    ///
    /// Only available with the `allow_lenient_parsing` feature.
    pub fn strictness(&self) -> Strictness {
        self.strictness
    }

    /// Elements and claims that are not in this evidence's registries, in document order.
    ///
    /// The claims of an unrecognized element are not listed separately. Always empty for Evidence decoded
    /// `Strict`.
    ///
    /// Only available with the `allow_lenient_parsing` feature.
    pub fn unrecognized(&self) -> Vec<UnrecognizedItem> {
        unrecognized_items(&self.tbs, self.known_element_types, self.known_claim_types).collect()
    }
}

impl PkixEvidenceBuilder<'_, '_> {
    /// [`EvidenceFormat::decode_with`](crate::formats::EvidenceFormat::decode_with) for a builder: `Strict`
    /// is `decode`, and the other modes keep elements and claims that are not in the built-in registries as-is.
    pub(super) fn decode_tbs_with(data: &[u8], strictness: Strictness) -> Result<Self, FormatError> {
        match strictness {
            Strictness::Strict => <Self as crate::formats::EvidenceFormat>::decode(data),
            Strictness::StrictIgnoreUnrecognized | Strictness::Lenient => {
                Self::from_checked_tbs(decode_tbs(data)?)
            }
        }
    }
}
