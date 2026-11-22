#![allow(dead_code)]
#![allow(unused_imports)]
#![allow(unused_variables)]

use crate::formats::{AttestationData, EvidenceFormat};
use crate::formats::pkixattest::{PkixEvidenceBuilder, SignedPkixEvidence};
use crate::formats::plainjson::PlainJsonBlob;

/// Tries every format in [`AttestationData`], returning the first one that decodes successfully,
/// or None if none do.
///
/// A word of caution: sniffers can be wrong, especially for formats with similar syntax. The
/// formats are tried from most to least structured, so that a looser parser cannot claim data meant for a stricter
/// one. If the application knows which format it expects, call that format's
/// [`EvidenceFormat::decode`] directly.
pub fn decode_with_sniffer(bytes: Vec<u8>) -> Option<AttestationData<'static>> {
    if let Ok(evidence) = <SignedPkixEvidence<'static> as EvidenceFormat>::decode(&bytes) {
        return Some(AttestationData::SignedPkixEvidence(evidence));
    }
    if let Ok(evidence) = <PkixEvidenceBuilder<'static> as EvidenceFormat>::decode(&bytes) {
        return Some(AttestationData::PkixEvidence(evidence));
    }
    if let Ok(blob) = <PlainJsonBlob as EvidenceFormat>::decode(&bytes) {
        return Some(AttestationData::PlainJSON(blob));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{SigningAlg, SigningKey};

    const JSON: &str = r#"{"platform":{"vendor":"Acme"},"key":[{"key_identifier":"1"}]}"#;

    #[test]
    fn sniffs_each_supported_format() {
        let builder = <PkixEvidenceBuilder<'static> as EvidenceFormat>::from_json(JSON).unwrap();
        let tbs_der = EvidenceFormat::encode(&builder).unwrap();
        assert!(matches!(decode_with_sniffer(tbs_der), Some(AttestationData::PkixEvidence(_))));

        let mut signed = <SignedPkixEvidence<'static> as EvidenceFormat>::from_json(JSON).unwrap();
        signed
            .sign(&SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap(), None, None, Some(b"kid"))
            .unwrap();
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
