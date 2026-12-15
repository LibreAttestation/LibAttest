//! # Formats
//!
//! Encoders and decoders for the supported attestation data formats, shared by every other module.
//! Each format implements [`EvidenceFormat`].
//!
//! - [`pkixattest`]: PKIX Key Attestation Evidence (draft-ietf-rats-pkix-key-attestation), in the
//!   draft's earlier envelope with its own signature blocks.
//! - [`pkixattest_cms`]: PKIX Key Attestation Evidence in the draft's CMS envelope. So far it has the payload and
//!   its builder; it is not yet an [`EvidenceFormat`].
//! - [`plainjson`]: a format proprietary to this library, for debugging and testing.
//!
//! `format_sniffer` decodes input whose format isn't known in advance. Only available with the
//! `allow_lenient_parsing` feature.
//!
//! Signed Evidence also has a PEM form where its format defines one: a single block labelled
//! [`EVIDENCE_PEM_LABEL`], written by [`EvidenceFormat::encode_pem`]. PEM is a transport encoding: the decoders
//! that take input of any encoding ([`decode_as`], `format_sniffer::decode_with_sniffer` and
//! [`Verifier::new`](crate::verifier::Verifier::new)) unwrap it first, when the input begins with `-----BEGIN `.
//!
//! ## Strictness
//!
//! Every decoder is Strict: [`EvidenceFormat::decode`], [`decode_as`] and the formats' `from_der` / `from_pem`
//! reject elements and claims that the decoder does not recognize. With the `allow_lenient_parsing` feature, each of
//! them has a `*_with` twin that takes a `Strictness` and can accept and report such items instead:
//! `EvidenceFormat::decode_with`, `decode_as_with` and `Verifier::new_with`. See "Feature flags" in the crate
//! documentation. [`plainjson`] has no unrecognized items, so strictness doesn't affect it.
// TODO: compile formats out with Cargo features (conditional compilation) rather than making each one
// a separate crate. Probably wants a string-factory pattern, so that callers aren't hard-coded
// against details of this library that might be compiled out.
//
// Formats that could be implemented:
// - Entity Attestation Token (EAT), draft-ietf-rats-eat
// - Conceptual Message Wrapper (CMW), draft-ietf-rats-msg-wrap
// - Crypto4A QASM Attest
// - nShield Warrants
// - CSR Attestation, draft-ietf-lamps-csr-attestation
// - tpm2_attest_certify, per the TPM2 spec
// - WebAuthn, a framework whose proprietary payload formats also need support: Android, Passkey, Yubico
// - Windows Hello
// - AR4SI, draft-ietf-rats-ar4si-08

use crate::codecs::CodecError;
use crate::formats::pkixattest::{PkixEvidenceBuilder, SignedPkixEvidence};
use crate::formats::plainjson::PlainJsonBlob;

pub mod pkixattest;
pub mod pkixattest_cms;
pub mod plainjson;
#[cfg(feature = "allow_lenient_parsing")]
pub mod format_sniffer;
#[cfg(feature = "allow_lenient_parsing")]
mod lenient;
mod errors;

pub use errors::FormatError;
#[cfg(feature = "allow_lenient_parsing")]
pub use lenient::decode_as_with;
#[cfg(feature = "allow_lenient_parsing")]
pub(crate) use lenient::decode_signed_pkixattest_with;

/// How much a decoder tolerates in its input. It is chosen per decode call; there is no `Default`, and no global
/// setting.
///
/// Only available with the `allow_lenient_parsing` feature. Without it every decoder is Strict.
#[cfg(feature = "allow_lenient_parsing")]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub enum Strictness {
    /// Reject data that is not in canonical form and fully parsable.
    /// Due to the inherent complexity of lenient parsing, this mode presents a much smaller code surface both within
    /// the library, and in the error handling code of calling applications.
    /// This mode is beneficial for applications that are either sensitive to code size or that wish to hedge against
    /// vulnerabilities by reducing code complexity.
    Strict,
    /// Still parses strictly, except that it gracefully skips unrecognized claims, elements, etc.
    /// They are still reported.
    StrictIgnoreUnrecognized,
    /// Accept recognizable data, even if slightly malformed or contains unrecognized extensions.
    Lenient,
}

/// The PEM label of signed Evidence: `-----BEGIN EVIDENCE-----`. It means signed Evidence in every format that has
/// a PEM form; the unsigned payload has none.
pub const EVIDENCE_PEM_LABEL: &str = "EVIDENCE";

/// True if `input`, after any leading whitespace, starts with `-----BEGIN `: it is meant to be PEM, whether or not
/// it is well formed. A caller that guesses the encoding uses this, so that a broken PEM file is reported as broken
/// PEM, not as something else.
pub fn is_pem(input: &[u8]) -> bool {
    input.trim_ascii_start().starts_with(b"-----BEGIN ")
}

/// Unwraps one PEM block, which must be labelled [`EVIDENCE_PEM_LABEL`], to the DER it holds.
pub fn unwrap_evidence_pem(input: &[u8]) -> Result<Vec<u8>, CodecError> {
    let (label, der) = crate::codecs::pem::decode(input)?;
    if label != EVIDENCE_PEM_LABEL {
        return Err(CodecError(format!("the PEM block is labelled {label}, expected {EVIDENCE_PEM_LABEL}")));
    }
    Ok(der)
}

/// Decodes signed `pkixattest` Evidence from DER, or from PEM when `bytes` begin with `-----BEGIN `.
///
/// PEM holds signed Evidence only, so a bare payload inside it is [`FormatError::InvalidEncoding`].
pub(crate) fn decode_signed_pkixattest(bytes: &[u8]) -> Result<SignedPkixEvidence<'static>, FormatError> {
    if !is_pem(bytes) {
        return <SignedPkixEvidence<'static> as EvidenceFormat>::decode(bytes);
    }
    let der = unwrap_evidence_pem(bytes).map_err(|error| FormatError::InvalidEncoding(format!("PEM: {error}")))?;
    <SignedPkixEvidence<'static> as EvidenceFormat>::decode(&der).map_err(|signed_error| {
        if <PkixEvidenceBuilder<'static, 'static> as EvidenceFormat>::decode(&der).is_ok() {
            FormatError::InvalidEncoding(format!(
                "the PEM block holds an unsigned payload; {EVIDENCE_PEM_LABEL} PEM holds signed Evidence"
            ))
        } else {
            signed_error
        }
    })
}

/// Decodes `bytes` strictly as `format`; data in any other format is an error. Unrecognized elements and claims are
/// an error too.
///
/// `SupportedFormat::PkixAttest` covers both signed `Evidence` and unsigned `TbsEvidence`.
///
/// Input that begins with `-----BEGIN ` is PEM, and is unwrapped first, whatever its content. Anything wrong
/// with the PEM (including a block that holds unsigned `TbsEvidence`, or a format with no PEM form, such as plain
/// JSON) is [`FormatError::InvalidEncoding`].
pub fn decode_as(bytes: &[u8], format: SupportedFormat) -> Result<AttestationData<'static>, FormatError> {
    if is_pem(bytes) {
        return match format {
            SupportedFormat::PkixAttest => decode_signed_pkixattest(bytes).map(AttestationData::SignedPkixEvidence),
            SupportedFormat::PlainJSON => Err(FormatError::InvalidEncoding("plain JSON has no PEM form".to_string())),
        };
    }
    match format {
        SupportedFormat::PlainJSON => {
            <PlainJsonBlob as EvidenceFormat>::decode(bytes).map(AttestationData::PlainJSON)
        }
        SupportedFormat::PkixAttest => match <SignedPkixEvidence<'static> as EvidenceFormat>::decode(bytes) {
            Ok(evidence) => Ok(AttestationData::SignedPkixEvidence(evidence)),
            // Report the signed-evidence error: it is the primary form, and the more informative.
            Err(signed_error) => <PkixEvidenceBuilder<'static, 'static> as EvidenceFormat>::decode(bytes)
                .map(AttestationData::PkixEvidence)
                .map_err(|_| signed_error),
        },
    }
}

/// A format for representing Evidence.
pub trait EvidenceFormat: Sized {
    /// Constructor from a structured JSON representation.
    fn from_json(json_blob: &str) -> Result<Self, FormatError>;

    /// Output a JSON representation.
    fn to_json(&self) -> Result<String, FormatError>;

    /// Encode to this format's default wire encoding.
    ///
    /// May fail if the content cannot be represented (for example, PKIX evidence with no elements).
    fn encode(&self) -> Result<Vec<u8>, FormatError>;

    /// Encode as one PEM block labelled [`EVIDENCE_PEM_LABEL`], with the DER of [`EvidenceFormat::encode`] inside.
    ///
    /// Only signed Evidence has a PEM form. The default, for everything else (plain JSON, an unsigned payload),
    /// is [`FormatError::InvalidEncoding`].
    fn encode_pem(&self) -> Result<String, FormatError> {
        Err(FormatError::InvalidEncoding(format!(
            "the {} format has no PEM form for this data; only signed Evidence does",
            Self::format_metadata().name
        )))
    }

    /// Decode from this format's default wire encoding; the inverse of [`EvidenceFormat::encode`].
    ///
    /// This is always Strict: data with elements or claims that the format's registries don't recognize is an
    /// error.
    fn decode(data: &[u8]) -> Result<Self, FormatError>;

    /// Like [`EvidenceFormat::decode`], with the caller's choice of [`Strictness`]. A format that has nothing to
    /// skip (such as plain JSON) ignores it.
    ///
    /// Only available with the `allow_lenient_parsing` feature.
    #[cfg(feature = "allow_lenient_parsing")]
    fn decode_with(data: &[u8], strictness: Strictness) -> Result<Self, FormatError>;

    /// Any X.509 extensions that must be in a CSR for an AK certificate, if that certificate
    /// is to be allowed to sign this evidence format.
    fn x509_ak_extensions() -> crate::crypto::ExtensionRequests;

    /// Get the metadata for this format.
    fn format_metadata() -> FormatMetadata<'static>;
}

/// An attestation wire format, selected when encoding or decoding evidence, or (as a set) when
/// creating keys, CSRs or certificates; see [`EvidenceFormat::x509_ak_extensions`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SupportedFormat {
    PlainJSON,
    PkixAttest,
}

/// A container for holding data in any supported format.
/// 
/// Marked `#[non_exhaustive]` because this list will grow over time as more supported formats
/// are added.
#[non_exhaustive]
pub enum AttestationData<'a> {
    PlainJSON(PlainJsonBlob),
    PkixEvidence(PkixEvidenceBuilder<'a, 'a>),
    SignedPkixEvidence(SignedPkixEvidence<'a>),
}

impl<'a> AttestationData<'a> {
    /// Metadata describing the format of this data.
    pub fn format_metadata(&self) -> FormatMetadata<'static> {
        match self {
            Self::PlainJSON(_) => <PlainJsonBlob as EvidenceFormat>::format_metadata(),
            Self::PkixEvidence(_) => <PkixEvidenceBuilder<'a, 'a> as EvidenceFormat>::format_metadata(),
            Self::SignedPkixEvidence(_) => <SignedPkixEvidence<'a> as EvidenceFormat>::format_metadata(),
        }
    }

    /// The JSON representation of the contained data; see [`EvidenceFormat::to_json`].
    pub fn to_json(&self) -> Result<String, FormatError> {
        match self {
            Self::PlainJSON(data) => data.to_json(),
            Self::PkixEvidence(data) => data.to_json(),
            Self::SignedPkixEvidence(data) => data.to_json(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    pub t: ClaimType,
    pub v: ClaimValue,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimType {
    String(String),
    PkixClaim(rasn::types::ObjectIdentifier),
}

/// General abstract data types supported by attestation formats.
/// Not all types will be supported by all
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimValue {
    String(String),
    Bytes(Vec<u8>),
    Bool(bool),
    Int(i64),

    /// unix time -- is there a more rust-native way to handle time?
    Time(u64),

    Array(Vec<ClaimValue>),

    /// A measurement value of NULL means that this measurement carries no value;
    /// IE it is a flag.
    /// The exact semantic will vary depending on the format being encoded.
    Null,
}

pub struct FormatMetadata<'a> {
    /// The name of the format, to be used programatically.
    pub name: &'a str,

    /// Human-readable description.
    pub description: &'a str,

    /// The PEM label of this format's PEM form ([`EVIDENCE_PEM_LABEL`]), or `None` if the data has no PEM form.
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
    use crate::crypto::{Signer, SigningAlg, SigningKey};
    use crate::formats::pkixattest::AkSigner;

    const JSON: &str = r#"{"platform":{"vendor":"Acme"},"key":[{"key_identifier":"1"}]}"#;

    #[test]
    fn decode_as_accepts_only_the_requested_format() {
        let builder = <PkixEvidenceBuilder<'static, 'static> as EvidenceFormat>::from_json(JSON).unwrap();
        let tbs_der = EvidenceFormat::encode(&builder).unwrap();
        let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
        let mut builder = <PkixEvidenceBuilder<'static, '_> as EvidenceFormat>::from_json(JSON).unwrap();
        builder
            .add_signer(AkSigner::from_spki(key.subject_public_key_info_der().unwrap()).with_key_id(b"kid".to_vec()).with_key(&key))
            .unwrap();
        let signed = builder.sign().unwrap();
        let evidence_der = EvidenceFormat::encode(&signed).unwrap();
        let blob = br#"{"claims":{"hwmodel":"m"},"signature":null}"#;

        // PkixAttest covers both the signed Evidence and the bare TbsEvidence.
        assert!(matches!(
            decode_as(&evidence_der, SupportedFormat::PkixAttest),
            Ok(AttestationData::SignedPkixEvidence(_))
        ));
        assert!(matches!(
            decode_as(&tbs_der, SupportedFormat::PkixAttest),
            Ok(AttestationData::PkixEvidence(_))
        ));
        assert!(matches!(decode_as(blob, SupportedFormat::PlainJSON), Ok(AttestationData::PlainJSON(_))));

        // Anything else is an error, even though the sniffer would have recognized it.
        assert!(decode_as(blob, SupportedFormat::PkixAttest).is_err());
        assert!(decode_as(&evidence_der, SupportedFormat::PlainJSON).is_err());
        assert!(decode_as(&tbs_der, SupportedFormat::PlainJSON).is_err());
        assert!(decode_as(b"", SupportedFormat::PkixAttest).is_err());
    }
}
