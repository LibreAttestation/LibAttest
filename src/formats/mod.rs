//! # Formats
//!
//! The core Encoders, decoders and processing rules for the supported attestation data formats,
//! shared by every other module. Each format implements [`EvidenceFormat`].
//!
//! - [`pkixevidence`]: PKIX Key Attestation Evidence (draft-ietf-rats-pkix-key-attestation-09), a
//!   CMS `SignedData` with one signer and optional countersignatures
//!   ([`SupportedFormat::PkixEvidence`]).
//!
//! `format_sniffer` decodes input whose format isn't known in advance. Only available with the
//! `allow_lenient_parsing` feature.
//!
//! ## Parsing mode
//!
//! `ParsingMode`
//!
//!
//! Every decoder is Strict: [`EvidenceFormat::decode`], [`decode_as`] and the formats' `from_der` /
//! `from_pem` reject elements and claims that the decoder does not recognize, and for
//! [`pkixevidence`] also CMS attributes that the draft's profile does not list. With the
//! `allow_lenient_parsing` feature, each of them has a `*_with` twin that takes a `ParsingMode` and
//! can accept and report such items instead: `EvidenceFormat::decode_with` and `decode_as_with`.
//! See "Feature flags" in the crate documentation.

use crate::formats::pkixevidence::{PkixEvidence, Unverified};

mod claim_value;
mod errors;
#[cfg(feature = "allow_lenient_parsing")]
pub mod format_sniffer;
pub mod pkixevidence;

pub use errors::FormatError;
pub use claim_value::{ClaimValue, TimeConversionError};

/// How much a decoder tolerates in its input. It is chosen per decode call; there is no `Default`,
/// and no global setting.
///
/// The modes are ordered from most strict (lowest) to most lenient (highest), so
/// `mode >= ParsingMode::StrictIgnoreUnrecognized` means "at least this tolerant". The order
/// follows the declaration order of the variants; keep it that way.
///
/// Only available with the `allow_lenient_parsing` feature. Without it every decoder is Strict.
#[cfg(feature = "allow_lenient_parsing")]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
// TODO: once we add the cargo feature "json", then we'll need to pull the `serde::Serialize` derive
//       out into a `#[cfg_attr(feature="json", derive(serde::Serialize))]` Other structs and enums
//       across the library will need the same treatment.
pub enum ParsingMode {
    /// Reject data that is not in canonical form and fully parsable. Due to the inherent complexity
    /// of lenient parsing, this mode presents a much smaller code surface both within the library,
    /// and in the error handling code of calling applications. This mode is beneficial for
    /// applications that are either sensitive to code size or that wish to hedge against
    /// vulnerabilities by reducing code complexity.
    Strict,
    /// Still parses strictly, except that it gracefully skips unrecognized claims, elements, etc.
    /// They are still reported.
    StrictIgnoreUnrecognized,
    /// Accept recognizable data, even if slightly malformed or contains unrecognized extensions.
    Lenient,
}

/// Decodes `bytes` strictly as `format`; data in any other format is an error. Unrecognized
/// elements and claims are an error too.
///
/// Each format's decoder accepts whatever encodings that format has: signed PKIX Evidence may be
/// DER or PEM (see [`EvidenceFormat::decode`]). Decoding does not verify anything.
pub fn decode_as(bytes: &[u8], format: SupportedFormat) -> Result<EvidenceData<'static>, FormatError> {
    match format {
        SupportedFormat::PkixEvidence => {
            <PkixEvidence<'static, Unverified> as EvidenceFormat>::decode(bytes).map(EvidenceData::PkixEvidence)
        }
    }
}

/// Like [`decode_as`], with the caller's choice of [`ParsingMode`].
///
/// Only available with the `allow_lenient_parsing` feature.
#[cfg(feature = "allow_lenient_parsing")]
pub fn decode_as_with(
    bytes: &[u8],
    format: SupportedFormat,
    parsing_mode: ParsingMode,
) -> Result<EvidenceData<'static>, FormatError> {
    match format {
        SupportedFormat::PkixEvidence => {
            <PkixEvidence<'static, Unverified> as EvidenceFormat>::decode_with(bytes, parsing_mode)
                .map(EvidenceData::PkixEvidence)
        }
    }
}

/// A format for representing Evidence.
pub trait EvidenceFormat: Sized {
    /// What [`decode`](Self::decode) gives: this format's Evidence as it was received, which
    /// nobody has verified yet. For a format that has no states of verification, this is `Self`.
    ///
    /// The format is implemented for every state of its Evidence, so that the output methods are
    /// available on all of them, but only Evidence in this state can be had from bytes.
    type Decoded: EvidenceFormat<Decoded = Self::Decoded>;

    /// Constructor from a structured JSON representation.
    fn from_json(json_blob: &str) -> Result<Self, FormatError>;

    /// Output a JSON representation, for display and debugging.
    ///
    /// # 🚨 Security Considerations 🚨
    ///
    /// An implementation for Evidence that has not been verified shows claims that nobody has
    /// checked. Do not act on them: see the documentation of the implementation, and verify the
    /// Evidence first.
    fn to_json(&self) -> Result<String, FormatError>;

    /// Encode to this format's default wire encoding.
    ///
    /// May fail if the content cannot be represented (for example, PKIX evidence with no elements).
    ///
    /// Some evidence formats may support alternate encodings, such as binary and PEM, which will be
    /// exposed as intrinsic `encode_*` functions on the appropriate evidence format object.
    fn encode(&self) -> Result<Vec<u8>, FormatError>;

    /// Decode from this format's default wire encoding; the inverse of [`EvidenceFormat::encode`].
    ///
    /// `decode` may also accept (simple) alternate encodings, such as binary vs PEM, but this
    /// behaviour will vary from one format to another. For finer control over the parsing
    /// behaviour, see intrinsic functions on the appropriate evidence format object.
    ///
    /// This is always Strict: decodes the same as `ParsingMode::Strict`, in other words, this
    /// must produce the same `decode_as_with(bytes, format, ParsingMode::Strict`.
    fn decode(data: &[u8]) -> Result<Self::Decoded, FormatError>;

    /// Like [`EvidenceFormat::decode`], with the caller's choice of [`ParsingMode`]. A format that
    /// has nothing to skip ignores it.
    ///
    /// Only available with the `allow_lenient_parsing` feature.
    #[cfg(feature = "allow_lenient_parsing")]
    fn decode_with(data: &[u8], parsing_mode: ParsingMode) -> Result<Self::Decoded, FormatError>;

    /// Returns any X.509 extensions that must be in a CSR for an AK certificate, if that
    /// certificate is to be allowed to sign this evidence format.
    fn x509_ak_extensions() -> crate::crypto::ExtensionRequests;

    /// Get the metadata for this format.
    fn format_metadata() -> FormatMetadata<'static>;
}

/// An attestation wire format, selected when encoding or decoding evidence, or (as a set) when
/// creating keys, CSRs or certificates; see [`EvidenceFormat::x509_ak_extensions`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SupportedFormat {
    /// PKIX Key Attestation Evidence as standardized by the IETF in
    /// draft-ietf-rats-pkix-key-attestation-09; see [`pkixevidence`].
    PkixEvidence,
}

/// A container for holding evidence data in any supported format.
/// 
/// Marked `#[non_exhaustive]` because this list will grow over time as more supported formats
/// are added.
#[non_exhaustive]
pub enum EvidenceData<'reg> {
    /// Signed PKIX Evidence, as decoded: not verified, so it has no claim accessors. The
    /// PkixEvidence is carried here as [`Unverified`], so in order to appraise the claims, it first
    /// needs to be verified; see [`PkixEvidence::verify`](PkixEvidence::verify).
    PkixEvidence(PkixEvidence<'reg, Unverified>),
}

pub struct FormatMetadata<'a> {
    /// The name of the format, to be used programatically.
    pub name: &'a str,

    /// Human-readable description.
    pub description: &'a str,

    /// The PEM label of this format's PEM form, or `None` if the data has no PEM form.
    pub pem_label: Option<&'a str>,
}

impl FormatMetadata<'_> {
    /// A JSON object with the `name` and `description` of the format.
    pub fn to_json(&self) -> String {
        serde_json::json!({ "name": self.name, "description": self.description }).to_string()
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::pkixevidence::PkixEvidenceBuilder;
    use crate::crypto::{Signer, SigningAlg, SigningKey};
    use crate::crypto::ak::AkSigner;

    const JSON: &str = r#"{"platform":{"vendor":"Acme"},"key":[{"key_identifier":"1"}]}"#;

    #[test]
    fn decode_as_accepts_only_the_requested_format() {
        let builder = PkixEvidenceBuilder::from_json(JSON).unwrap();
        let payload_der = builder.get_tbs().unwrap();
        let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
        let mut builder = PkixEvidenceBuilder::from_json(JSON).unwrap();
        builder
            .add_signer(AkSigner::from_spki(key.subject_public_key_info_der().unwrap()).with_key(&key))
            .unwrap();
        let signed = builder.sign().unwrap();
        let evidence_der = EvidenceFormat::encode(&signed).unwrap();

        assert!(matches!(
            decode_as(&evidence_der, SupportedFormat::PkixEvidence),
            Ok(EvidenceData::PkixEvidence(_))
        ));
        // The unsigned payload is not Evidence.
        assert!(decode_as(&payload_der, SupportedFormat::PkixEvidence).is_err());

        // Anything else is an error, even though the sniffer would have recognized it.
        assert!(decode_as(br#"{"claims":{}}"#, SupportedFormat::PkixEvidence).is_err());
        assert!(decode_as(b"", SupportedFormat::PkixEvidence).is_err());
    }
}

#[cfg(all(test, feature = "allow_lenient_parsing"))]
mod parsing_mode_order_tests {
    use super::ParsingMode::*;

    #[test]
    fn modes_are_ordered_from_strict_to_lenient() {
        assert!(Strict < StrictIgnoreUnrecognized);
        assert!(StrictIgnoreUnrecognized < Lenient);
        assert!(Lenient >= StrictIgnoreUnrecognized);
    }
}
