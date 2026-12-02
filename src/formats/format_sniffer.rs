use crate::formats::{AttestationData, EvidenceFormat, FormatError, SupportedFormat};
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
    if let Ok(evidence) = <PkixEvidenceBuilder<'static, 'static> as EvidenceFormat>::decode(&bytes) {
        return Some(AttestationData::PkixEvidence(evidence));
    }
    if let Ok(blob) = <PlainJsonBlob as EvidenceFormat>::decode(&bytes) {
        return Some(AttestationData::PlainJSON(blob));
    }
    None
}

/// Decodes `bytes` strictly as `format`; unlike [`decode_with_sniffer`], data in any other format
/// is an error.
///
/// `SupportedFormat::PkixAttest` covers both signed `Evidence` and unsigned `TbsEvidence`.
pub fn decode_as(bytes: &[u8], format: SupportedFormat) -> Result<AttestationData<'static>, FormatError> {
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

    #[test]
    fn sniffer_rejects_unrecognized_data() {
        assert!(decode_with_sniffer(b"not any known format".to_vec()).is_none());
        assert!(decode_with_sniffer(Vec::new()).is_none());
    }
}
