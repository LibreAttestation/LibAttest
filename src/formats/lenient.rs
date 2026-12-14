//! The choice-of-[`Strictness`] decoders of [`crate::formats`]. This whole module exists only with the
//! `allow_lenient_parsing` feature; its Strict counterparts are in `formats/mod.rs`.

use crate::formats::pkixattest::{PkixEvidenceBuilder, SignedPkixEvidence};
use crate::formats::plainjson::PlainJsonBlob;
use crate::formats::{
    unwrap_evidence_pem, AttestationData, EvidenceFormat, FormatError, Strictness, SupportedFormat, EVIDENCE_PEM_LABEL,
};

/// Like [`decode_signed_pkixattest`](crate::formats::decode_signed_pkixattest), with the caller's choice of
/// [`Strictness`].
pub(crate) fn decode_signed_pkixattest_with(
    bytes: &[u8],
    strictness: Strictness,
) -> Result<SignedPkixEvidence<'static>, FormatError> {
    if !crate::codecs::pem::is_pem(bytes) {
        return <SignedPkixEvidence<'static> as EvidenceFormat>::decode_with(bytes, strictness);
    }
    let der = unwrap_evidence_pem(bytes)?;
    <SignedPkixEvidence<'static> as EvidenceFormat>::decode_with(&der, strictness).map_err(|signed_error| {
        if <PkixEvidenceBuilder<'static, 'static> as EvidenceFormat>::decode_with(&der, strictness).is_ok() {
            FormatError::Pem(format!(
                "the PEM block holds an unsigned payload; {EVIDENCE_PEM_LABEL} PEM holds signed Evidence"
            ))
        } else {
            signed_error
        }
    })
}

/// Like [`decode_as`](crate::formats::decode_as), with the caller's choice of [`Strictness`].
///
/// Only available with the `allow_lenient_parsing` feature.
pub fn decode_as_with(
    bytes: &[u8],
    format: SupportedFormat,
    strictness: Strictness,
) -> Result<AttestationData<'static>, FormatError> {
    if crate::codecs::pem::is_pem(bytes) {
        return match format {
            SupportedFormat::PkixAttest => {
                decode_signed_pkixattest_with(bytes, strictness).map(AttestationData::SignedPkixEvidence)
            }
            SupportedFormat::PlainJSON => Err(FormatError::Pem("plain JSON has no PEM form".to_string())),
        };
    }
    match format {
        SupportedFormat::PlainJSON => {
            <PlainJsonBlob as EvidenceFormat>::decode_with(bytes, strictness).map(AttestationData::PlainJSON)
        }
        SupportedFormat::PkixAttest => {
            match <SignedPkixEvidence<'static> as EvidenceFormat>::decode_with(bytes, strictness) {
                Ok(evidence) => Ok(AttestationData::SignedPkixEvidence(evidence)),
                // Report the signed-evidence error: it is the primary form, and the more informative.
                Err(signed_error) => {
                    <PkixEvidenceBuilder<'static, 'static> as EvidenceFormat>::decode_with(bytes, strictness)
                        .map(AttestationData::PkixEvidence)
                        .map_err(|_| signed_error)
                }
            }
        }
    }
}
