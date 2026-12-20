use crate::attester::ClaimValue;
use crate::crypto::ak::AkSigner;
use crate::crypto::{Signer, SigningAlg, SigningKey};
use crate::formats::pkixevidence::PkixEvidenceBuilder;
use crate::formats::EvidenceFormat;

fn from_json<'ak>(json: &str) -> PkixEvidenceBuilder<'static, 'ak> {
    PkixEvidenceBuilder::from_json(json).unwrap()
}

/// The claims of the Evidence that signing `builder` gives.
fn signed_claims<'k>(mut builder: PkixEvidenceBuilder<'_, 'k>, key: &'k SigningKey) -> serde_json::Value {
    let spki = key.subject_public_key_info_der().unwrap();
    builder.add_signer(AkSigner::from_spki(spki).with_key(key)).unwrap();
    let signed = builder.sign().unwrap();
    let json: serde_json::Value = serde_json::from_str(&EvidenceFormat::to_json(&signed).unwrap()).unwrap();
    json["PkixEvidence"].clone()
}

#[test]
fn signing_adds_a_timestamp_unless_told_not_to() {
    const INPUT: &str = r#"{"platform":{"vendor":"Acme"}}"#;
    let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    let claims = signed_claims(from_json(INPUT), &key);
    assert!(claims["transaction"]["timestamp"].is_u64(), "{claims}");

    let mut builder = from_json(INPUT);
    builder.auto_add_timestamp = false;
    assert_eq!(signed_claims(builder, &key), serde_json::json!({ "platform": { "vendor": "Acme" } }));
}

#[test]
fn signing_keeps_a_timestamp_that_is_given() {
    let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    let claims = signed_claims(from_json(r#"{"transaction":{"timestamp":1700000000}}"#), &key);
    assert_eq!(claims, serde_json::json!({ "transaction": { "timestamp": 1700000000 } }));
}

#[test]
fn add_timestamp_replaces_an_existing_one_only_when_asked() {
    const INPUT: &str = r#"{"transaction":{"timestamp":1700000000}}"#;
    let mut builder = from_json(INPUT);
    builder.add_timestamp(false).unwrap();
    assert_eq!(structured(&builder), serde_json::from_str::<serde_json::Value>(INPUT).unwrap());

    builder.add_timestamp(true).unwrap();
    assert!(structured(&builder)["transaction"]["timestamp"].as_u64().unwrap() > 1700000000);
    assert_eq!(builder.elements()[0].claims().len(), 1);
}

fn structured(builder: &PkixEvidenceBuilder<'_, '_>) -> serde_json::Value {
    serde_json::from_str(&builder.to_json().unwrap()).unwrap()
}

#[test]
fn claim_values_can_be_added_to_the_builder_that_was_read() {
    let mut builder = from_json(r#"{ "platform": { "vendor": "Acme" } }"#);
    builder.add_claim_by_name("hwmodel", ClaimValue::String("model-1".into())).unwrap();
    assert_eq!(builder.elements().len(), 1);
}

#[test]
fn attest_and_verify_dispatch_on_the_format() {
    use crate::attester::{attest_json_claims, AttesterError};
    use crate::crypto::x509::TrustedKeysAndCerts;
    use crate::formats::{decode_as, SupportedFormat};
    use crate::verifier::{pinned_key, verify};

    const CLAIMS: &str = r#"{"key":[{"key_identifier":"k1"}]}"#;
    let format = SupportedFormat::PkixEvidence;
    let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    let spki = key.subject_public_key_info_der().unwrap();
    let signer = || Some(AkSigner::from_spki(spki.clone()).with_key(&key));
    let ak_keys = [pinned_key(&spki).unwrap()];
    let trust = TrustedKeysAndCerts { ak_keys: &ak_keys, ak_certificates: &[], trust_anchors: &[] };
    let nothing = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &[], trust_anchors: &[] };

    let signed = decode_as(&attest_json_claims(format, CLAIMS, signer(), false).unwrap(), format).unwrap();
    let outcome = verify(&signed, &trust, None, None, 0).unwrap();
    assert!(outcome.passed() && outcome.verified_json().is_some());
    assert!(!verify(&signed, &nothing, None, None, 0).unwrap().passed());
    assert!(attest_json_claims(format, CLAIMS, signer(), true).unwrap().starts_with(b"-----BEGIN EVIDENCE-----"));

    // Without a signer: the unsigned payload, which has nothing to verify and no PEM form.
    let unsigned = decode_as(&attest_json_claims(format, CLAIMS, None, false).unwrap(), format).unwrap();
    assert!(verify(&unsigned, &trust, None, None, 0).is_none());
    assert!(matches!(attest_json_claims(format, CLAIMS, None, true), Err(AttesterError::Evidence(_))));
    assert!(matches!(attest_json_claims(format, "{", None, false), Err(AttesterError::Claims(_))));
}
