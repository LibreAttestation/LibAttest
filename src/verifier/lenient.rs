//! The parts of the [`Verifier`] that exist only with the `allow_lenient_parsing` feature: the choice of
//! [`Strictness`], the format sniffer for `None`, and the report fields that say what was decoded how.

use crate::formats::format_sniffer::decode_with_sniffer;
use crate::formats::{AttestationData, EvidenceFormat, FormatError, Strictness, SupportedFormat};
use crate::formats::pkixattest_cms::PkixEvidence;
use super::attestation_results::{CountersignatureReport, SignatureReport, UnrecognizedItem};
use super::{pkixattest_conversion, ParsedEvidence, VerificationReport, Verifier, VerifierError};

impl Verifier {
    /// Like [`Verifier::new`], with the caller's choice of [`Strictness`]. [`Strictness::Strict`] is exactly
    /// [`Verifier::new`].
    ///
    /// With no format provided, the format is sniffed from `bytes` and then decoded with `strictness`.
    ///
    /// Only available with the `allow_lenient_parsing` feature.
    pub fn new_with(
        bytes: Vec<u8>,
        format: Option<SupportedFormat>,
        strictness: Strictness,
    ) -> Result<Self, VerifierError> {
        let parsed = match resolve_format(&bytes, format)? {
            SupportedFormat::PlainJSON => return Err(VerifierError::UnsupportedFormat),
            // By its module path: `SignedPkixEvidence` alone is the `AttestationData` variant of that name.
            SupportedFormat::PkixAttest => ParsedEvidence::PkixAttest(
                crate::formats::pkixattest::SignedPkixEvidence::decode_with(&bytes, strictness)
                    .map_err(VerifierError::Decode)?,
            ),
            SupportedFormat::PkixAttestCms => ParsedEvidence::PkixAttestCms(
                PkixEvidence::decode_with(&bytes, strictness).map_err(VerifierError::Decode)?,
            ),
        };
        Ok(Self::from_evidence(parsed))
    }

    /// The mode the Evidence was decoded with. It is fixed when the Verifier is created, before any verification.
    ///
    /// Only available with the `allow_lenient_parsing` feature.
    pub fn strictness(&self) -> Strictness {
        match &self.evidence {
            ParsedEvidence::PkixAttest(evidence) => evidence.strictness(),
            ParsedEvidence::PkixAttestCms(evidence) => evidence.strictness(),
        }
    }

    /// The report of a verification of this Verifier's Evidence, with the mode it was decoded with and what that
    /// mode ignored.
    pub(super) fn report(
        &self,
        success: bool,
        signatures: Vec<SignatureReport>,
        countersignatures: Vec<CountersignatureReport>,
    ) -> VerificationReport {
        let ignored: Vec<UnrecognizedItem> = match &self.evidence {
            ParsedEvidence::PkixAttest(evidence) => {
                evidence.unrecognized().into_iter().map(pkixattest_conversion::unrecognized_item).collect()
            }
            ParsedEvidence::PkixAttestCms(evidence) => evidence.unrecognized().to_vec(),
        };
        VerificationReport { success, signatures, countersignatures, strictness: self.strictness(), ignored }
    }
}

/// The format to decode `bytes` as: the one given, or else the one the sniffer finds.
pub(super) fn resolve_format(bytes: &[u8], format: Option<SupportedFormat>) -> Result<SupportedFormat, VerifierError> {
    if let Some(format) = format {
        return Ok(format);
    }
    match decode_with_sniffer(bytes.to_vec()) {
        Some(AttestationData::PlainJSON(_)) => Ok(SupportedFormat::PlainJSON),
        Some(AttestationData::PkixEvidence(_) | AttestationData::SignedPkixEvidence(_)) => {
            Ok(SupportedFormat::PkixAttest)
        }
        Some(AttestationData::PkixEvidenceCms(_) | AttestationData::SignedPkixEvidenceCms(_)) => {
            Ok(SupportedFormat::PkixAttestCms)
        }
        None => Err(VerifierError::Decode(FormatError::InvalidEncoding(
            "the input is not in any recognized evidence format".to_string(),
        ))),
    }
}
