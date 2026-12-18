//! Format sniffing: decoding input whose format isn't known in advance.
//! A sniffer is a lenient parser by definition, since it guesses by trying decoders,
//! so it decodes with [`Strictness::Lenient`].
//!
//! Only available with the `allow_lenient_parsing` feature.

use crate::formats::{AttestationData, EvidenceFormat, Strictness};
use crate::formats::plainjson::PlainJsonBlob;
use crate::formats::pkixattest_cms::{PkixEvidence as PkixCmsEvidence, PkixEvidenceBuilder as PkixCmsEvidenceBuilder};

/// Tries every supported format in [`AttestationData`], returning the first one that decodes successfully,
/// or None if none do.
///
/// Signed PKIX Evidence ([`SignedPkixEvidenceCms`](AttestationData::SignedPkixEvidenceCms)) may be DER or PEM; its
/// decoder unwraps its own PEM. An unsigned payload ([`PkixEvidenceCms`](AttestationData::PkixEvidenceCms)) is DER
/// only. Sniffing does not verify anything.
///
/// Decodes with [`Strictness::Lenient`], so unrecognized elements and claims are accepted. To check strictness
/// after sniffing, decode again with [`decode_as`](crate::formats::decode_as) or
/// [`decode_as_with`](crate::formats::decode_as_with).
///
/// A word of caution: sniffers can be wrong, especially for formats with similar syntax. The
/// formats are tried from most to least structured, so that a looser parser cannot claim data meant for a stricter
/// one.
/// If the application knows which format it expects, it is always better to call that format's
/// [`EvidenceFormat::decode_with`] directly.
///
/// Only available with the `allow_lenient_parsing` feature.
pub fn decode_with_sniffer(bytes: Vec<u8>) -> Option<AttestationData<'static>> {
    if let Ok(evidence) = PkixCmsEvidence::decode_with(&bytes, Strictness::Lenient) {
        return Some(AttestationData::SignedPkixEvidenceCms(evidence));
    }
    if let Ok(evidence) = PkixCmsEvidenceBuilder::decode_with(&bytes, Strictness::Lenient) {
        return Some(AttestationData::PkixEvidenceCms(evidence));
    }
    if let Ok(blob) = PlainJsonBlob::decode_with(&bytes, Strictness::Lenient) {
        return Some(AttestationData::PlainJSON(blob));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffer_rejects_unrecognized_data() {
        assert!(decode_with_sniffer(b"not any known format".to_vec()).is_none());
        assert!(decode_with_sniffer(Vec::new()).is_none());
    }
}
