//! Format sniffing: decoding input whose format isn't known in advance. A sniffer is a lenient parser by
//! definition, since it guesses by trying decoders, so it decodes with [`Strictness::Lenient`].
//!
//! Only available with the `allow_lenient_parsing` feature.

use crate::formats::{decode_signed_pkixattest_with, AttestationData, EvidenceFormat, Strictness};
use crate::formats::pkixattest::{PkixEvidenceBuilder, SignedPkixEvidence};
use crate::formats::plainjson::PlainJsonBlob;

/// Tries every format in [`AttestationData`], returning the first one that decodes successfully,
/// or None if none do.
///
/// Input that begins with `-----BEGIN ` is PEM: it is unwrapped first, and then only signed Evidence is
/// accepted, since that is what a PEM block holds ([`crate::formats::EVIDENCE_PEM_LABEL`]). A broken PEM block is
/// `None`; use [`decode_as_with`](crate::formats::decode_as_with) for the error.
///
/// Decodes with [`Strictness::Lenient`], so unrecognized elements and claims are accepted. To check strictness
/// after sniffing, decode again with [`decode_as`](crate::formats::decode_as) or
/// [`decode_as_with`](crate::formats::decode_as_with).
///
/// A word of caution: sniffers can be wrong, especially for formats with similar syntax. The
/// formats are tried from most to least structured, so that a looser parser cannot claim data meant for a stricter
/// one. If the application knows which format it expects, call that format's
/// [`EvidenceFormat::decode_with`] directly.
///
/// Only available with the `allow_lenient_parsing` feature.
pub fn decode_with_sniffer(bytes: Vec<u8>) -> Option<AttestationData<'static>> {
    if crate::codecs::pem::is_pem(&bytes) {
        return decode_signed_pkixattest_with(&bytes, Strictness::Lenient).ok().map(AttestationData::SignedPkixEvidence);
    }
    if let Ok(evidence) = <SignedPkixEvidence<'static> as EvidenceFormat>::decode_with(&bytes, Strictness::Lenient) {
        return Some(AttestationData::SignedPkixEvidence(evidence));
    }
    if let Ok(evidence) = <PkixEvidenceBuilder<'static, 'static> as EvidenceFormat>::decode_with(&bytes, Strictness::Lenient) {
        return Some(AttestationData::PkixEvidence(evidence));
    }
    if let Ok(blob) = <PlainJsonBlob as EvidenceFormat>::decode_with(&bytes, Strictness::Lenient) {
        return Some(AttestationData::PlainJSON(blob));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Signer, SigningAlg, SigningKey};
    use crate::formats::pkixattest::AkSigner;

    const JSON: &str = r#"{"platform":{"vendor":"Acme"},"key":[{"key_identifier":"1"}]}"#;

    #[test]
    fn sniffs_each_supported_format() {
        let builder = <PkixEvidenceBuilder<'static, 'static> as EvidenceFormat>::from_json(JSON).unwrap();
        let tbs_der = EvidenceFormat::encode(&builder).unwrap();
        assert!(matches!(decode_with_sniffer(tbs_der), Some(AttestationData::PkixEvidence(_))));

        let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
        let mut builder = <PkixEvidenceBuilder<'static, '_> as EvidenceFormat>::from_json(JSON).unwrap();
        builder
            .add_signer(AkSigner::from_spki(key.subject_public_key_info_der().unwrap()).with_key_id(b"kid".to_vec()).with_key(&key))
            .unwrap();
        let signed = builder.sign().unwrap();
        let evidence_der = EvidenceFormat::encode(&signed).unwrap();
        assert!(matches!(
            decode_with_sniffer(evidence_der),
            Some(AttestationData::SignedPkixEvidence(_))
        ));

        let blob = br#"{"claims":{"hwmodel":"m"},"signature":null}"#.to_vec();
        assert!(matches!(decode_with_sniffer(blob), Some(AttestationData::PlainJSON(_))));
    }

    #[test]
    fn sniffer_rejects_unrecognized_data() {
        assert!(decode_with_sniffer(b"not any known format".to_vec()).is_none());
        assert!(decode_with_sniffer(Vec::new()).is_none());
    }
}
