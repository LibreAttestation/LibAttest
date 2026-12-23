//! Format sniffing: best-effort decoding of input whose format isn't known in advance.
//!
//! A sniffer is a lenient parser by definition, since it guesses by trying decoders,
//! so it decodes with [`ParsingMode::Lenient`].
//!
//! Only available with the `allow_lenient_parsing` feature since this entire module is
//! feature-gated in [`crate::formats`].

use crate::formats::{EvidenceData, EvidenceFormat, ParsingMode};
use crate::formats::pkixevidence::{PkixEvidence, Unverified};

/// Tries every supported [`EvidenceData`] format, returning the first one that decodes
/// successfully, or None if none do. The formats are generally tried from most to least structured
/// in order to reduce the likelihood that a looser parser claims data meant for a stricter one.
/// Decodes with [`ParsingMode::Lenient`], so unrecognized elements and claims are accepted. To
/// check the parsing mode after sniffing, decode again with
/// [`decode_as`](crate::formats::decode_as) or [`decode_as_with`](crate::formats::decode_as_with).
///
/// Only available with the `allow_lenient_parsing` feature.
///
/// # 🚨 Security Consideration 🚨
///
/// Sniffing (and decoding in general) does not verify any cryptographic signatures or trust.
///
/// Sniffers can be wrong, especially for formats with similar syntax.
/// If the application knows which format it expects, it is always better to call that format's
/// [`EvidenceFormat::decode_with`] directly.
pub fn decode_with_sniffer(bytes: Vec<u8>) -> Option<EvidenceData<'static>> {
    if let Ok(evidence) = PkixEvidence::<Unverified>::decode_with(&bytes, ParsingMode::Lenient) {
        return Some(EvidenceData::PkixEvidence(evidence));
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
