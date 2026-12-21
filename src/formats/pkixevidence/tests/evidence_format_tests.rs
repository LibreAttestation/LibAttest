//! That both of PKIX Evidence's [`EvidenceFormat`] implementors, the builder and the signed Evidence, behave as every
//! format must, through the shared framework in `test_framework/src/evidence_format_tests.rs`.

use attest::crypto::ak::AkSigner;
use attest::formats::pkixevidence::{PkixEvidence, PkixEvidenceBuilder, Unverified};
use attest::formats::{EvidenceData, SupportedFormat};
use attest::{Signer, SigningAlg, SigningKey};
use attest_test_framework::evidence_format_tests::EvidenceFormatTestFramework;

const JSON: &str = r#"{
    "platform": { "vendor": "Acme" },
    "transaction": { "nonce": "AAEC", "timestamp": 1763726400 },
    "key": [ { "key_identifier": "k1", "key_purpose": ["sign"] } ] }"#;

/// Not a format of its own (`format` is `None`): it is the payload inside signed Evidence.
#[test]
fn the_builder_is_an_evidence_format() {
    let sample = PkixEvidenceBuilder::from_json_with_types(JSON, None, None).unwrap();
    EvidenceFormatTestFramework::new().test_evidence_format(Some(JSON), &sample, None);
}

#[test]
fn signed_evidence_is_an_evidence_format() {
    let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    let mut builder = PkixEvidenceBuilder::from_json_with_types(JSON, None, None).unwrap();
    builder.add_signer(AkSigner::from_spki(key.subject_public_key_info_der().unwrap()).with_key(&key)).unwrap();
    let sample = builder.sign().unwrap();
    EvidenceFormatTestFramework::new().test_evidence_format::<PkixEvidence<Unverified>>(
        None,
        &sample,
        Some((SupportedFormat::PkixEvidence, |data| match data {
            EvidenceData::PkixEvidence(evidence) => Some(evidence),
            _ => None,
        })),
    );
}
