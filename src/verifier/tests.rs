use crate::crypto::{Certificate, Signer, SigningAlg, SigningKey, create_test_ca_certificate, issue_certificate};
use crate::formats::pkixattest::{PkixAttest, asn1, signing};
use crate::formats::{ClaimValue, SupportedFormat};

use super::*;

struct Ak {
    root_key: SigningKey,
    root: Certificate,
    key: SigningKey,
    certificate: Certificate,
}

fn create_ak(subject: &str) -> Ak {
    let root_key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let root = create_test_ca_certificate(&root_key, "CN=Verifier Root", 30).unwrap();
    let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let certificate = issue_certificate(
        &root,
        &root_key,
        subject,
        &key.subject_public_key_info_der().unwrap(),
        &signing::extension_requests(),
        20,
    )
    .unwrap();
    Ak {
        root_key,
        root,
        key,
        certificate,
    }
}

fn make_evidence(
    signer: &dyn Signer,
    certificate: Option<&Certificate>,
    key_id: Option<&[u8]>,
    ak_spki: Option<Vec<u8>>,
) -> asn1::Evidence {
    let mut builder = PkixAttest::new();
    builder
        .add_claim_by_name("vendor".into(), Some(ClaimValue::String("Example".into())))
        .unwrap();
    if let Some(spki) = ak_spki {
        builder
            .add_claim_by_name("ak-spki".into(), Some(ClaimValue::Bytes(spki)))
            .unwrap();
    }
    let mut signed = builder.start_signing().unwrap();
    signed.sign(signer, certificate, None, key_id).unwrap();
    signed.evidence()
}

fn make_verifier(evidence: &asn1::Evidence) -> Verifier {
    Verifier::new(rasn::der::encode(evidence).unwrap(), Some(SupportedFormat::PkixAttest)).unwrap()
}

#[test]
fn verifies_a_signed_attestation_with_a_trusted_ak_certificate() {
    let ak = create_ak("CN=Verifier AK");
    let evidence = make_evidence(&ak.key, Some(&ak.certificate), None, None);
    let mut verifier = make_verifier(&evidence);
    verifier.add_trust_anchors(vec![ak.root]).unwrap();

    let report = verifier.verify();
    assert!(report.passed(), "{report:?}");
    assert_eq!(report.signatures[0].status, SignatureStatus::Valid);
    assert_eq!(report.signatures[0].path_subjects.len(), 2);
    assert_eq!(report.claims["vendor"][0], serde_json::Value::String("Example".into()));
}

#[test]
fn rejects_untrusted_and_expired_signer_certificates() {
    let ak = create_ak("CN=Verifier AK");
    let evidence = make_evidence(&ak.key, Some(&ak.certificate), None, None);
    let report = make_verifier(&evidence).verify();
    assert!(!report.passed());
    assert_eq!(report.signatures[0].status, SignatureStatus::Untrusted);

    let mut verifier = make_verifier(&evidence);
    verifier.add_trust_anchors(vec![ak.root]).unwrap();
    let (_, not_after) = ak.certificate.validity_unix_seconds();
    verifier.set_verification_time(not_after + 1);
    let report = verifier.verify();
    assert!(!report.passed());
    assert!(report.signatures[0].errors[0].contains("expired"));
}

#[test]
fn rejects_attestation_certificates_without_required_key_usage_or_eku() {
    let root_key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let root = create_test_ca_certificate(&root_key, "CN=Verifier Root", 30).unwrap();
    let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let mut extensions = signing::extension_requests();
    extensions.extended_key_usage.clear();
    let certificate = issue_certificate(
        &root,
        &root_key,
        "CN=Missing EKU",
        &key.subject_public_key_info_der().unwrap(),
        &extensions,
        20,
    )
    .unwrap();
    let evidence = make_evidence(&key, Some(&certificate), None, None);
    let mut verifier = make_verifier(&evidence);
    verifier.add_trust_anchors(vec![root]).unwrap();
    let report = verifier.verify();
    assert!(!report.passed());
    assert!(report.failures.contains(&FailReason::KeyUsage(0)));

    let mut extensions = signing::extension_requests();
    extensions.key_usage.clear();
    let root_key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let root = create_test_ca_certificate(&root_key, "CN=Verifier Root", 30).unwrap();
    let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let certificate = issue_certificate(
        &root,
        &root_key,
        "CN=Missing KU",
        &key.subject_public_key_info_der().unwrap(),
        &extensions,
        20,
    )
    .unwrap();
    let evidence = make_evidence(&key, Some(&certificate), None, None);
    let mut verifier = make_verifier(&evidence);
    verifier.add_trust_anchors(vec![root]).unwrap();
    let report = verifier.verify();
    assert!(!report.passed());
    assert!(report.failures.contains(&FailReason::KeyUsage(0)));
}

/// An AK certificate signed by its own key, with the PKIX attestation KU/EKU.
fn create_self_signed_ak(subject: &str) -> (SigningKey, Certificate) {
    let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let issuer = create_test_ca_certificate(&key, subject, 30).unwrap();
    let certificate = issue_certificate(
        &issuer,
        &key,
        subject,
        &key.subject_public_key_info_der().unwrap(),
        &signing::extension_requests(),
        20,
    )
    .unwrap();
    assert!(certificate.is_self_signed());
    (key, certificate)
}

#[test]
fn pinned_ak_keys_verify_key_id_and_spki_signers() {
    let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let spki = key.subject_public_key_info_der().unwrap();
    let other = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    for key_id in [Some(&b"pinned-key"[..]), None] {
        let evidence = make_evidence(&key, None, key_id, None);
        let mut verifier = make_verifier(&evidence);
        verifier
            .add_ak_key(other.subject_public_key_info_der().unwrap())
            .unwrap();
        verifier.add_ak_key(spki.clone()).unwrap();
        let report = verifier.verify();
        assert!(report.passed(), "{report:?}");
        assert_eq!(report.signatures[0].status, SignatureStatus::Valid);
        assert!(report.signatures[0].path_subjects.is_empty());

        let mut verifier = make_verifier(&evidence);
        verifier
            .add_ak_key(other.subject_public_key_info_der().unwrap())
            .unwrap();
        let report = verifier.verify();
        assert!(!report.passed());
        if key_id.is_some() {
            assert_eq!(report.signatures[0].status, SignatureStatus::Unverifiable);
            assert!(report.failures.contains(&FailReason::UnverifiableKeyId(0)));
        } else {
            assert_eq!(report.signatures[0].status, SignatureStatus::Untrusted);
        }
    }

    let evidence = make_evidence(&key, None, Some(b"pinned-key"), None);
    let report = make_verifier(&evidence).verify();
    assert_eq!(report.signatures[0].status, SignatureStatus::Unverifiable);
}

#[test]
fn a_pinned_ak_key_trusts_a_certificate_signer_for_that_key() {
    let ak = create_ak("CN=Verifier AK");
    let evidence = make_evidence(&ak.key, Some(&ak.certificate), None, None);
    let mut verifier = make_verifier(&evidence);
    verifier
        .add_ak_key(ak.key.subject_public_key_info_der().unwrap())
        .unwrap();
    let report = verifier.verify();
    assert!(report.passed(), "{report:?}");
}

#[test]
fn ak_keys_cannot_be_combined_with_certificates_and_must_be_bare_keys() {
    let ak = create_ak("CN=Verifier AK");
    let evidence = make_evidence(&ak.key, Some(&ak.certificate), None, None);
    let spki = ak.key.subject_public_key_info_der().unwrap();

    let mut verifier = make_verifier(&evidence);
    verifier.add_trust_anchors(vec![ak.root.clone()]).unwrap();
    assert!(matches!(
        verifier.add_ak_key(spki.clone()),
        Err(VerifierError::ConflictingTrustInputs)
    ));

    let mut verifier = make_verifier(&evidence);
    verifier.add_ak_certificates(vec![ak.certificate.clone()]).unwrap();
    assert!(matches!(
        verifier.add_ak_key(spki.clone()),
        Err(VerifierError::ConflictingTrustInputs)
    ));

    let mut verifier = make_verifier(&evidence);
    verifier.add_ak_key(spki).unwrap();
    assert!(matches!(
        verifier.add_trust_anchors(vec![ak.root.clone()]),
        Err(VerifierError::ConflictingTrustInputs)
    ));
    assert!(matches!(
        verifier.add_ak_certificates(vec![ak.certificate.clone()]),
        Err(VerifierError::ConflictingTrustInputs)
    ));

    let mut verifier = make_verifier(&evidence);
    assert!(matches!(
        verifier.add_ak_key(ak.certificate.der().to_vec()),
        Err(VerifierError::InvalidAkKey(_))
    ));
}

#[test]
fn ak_certificates_identify_key_id_and_spki_signers_and_are_path_validated() {
    let ak = create_ak("CN=Verifier AK");
    let other = create_ak("CN=Other AK");
    for key_id in [Some(&b"cert-key"[..]), None] {
        let evidence = make_evidence(&ak.key, None, key_id, None);

        let mut verifier = make_verifier(&evidence);
        verifier
            .add_ak_certificates(vec![other.certificate.clone(), ak.certificate.clone()])
            .unwrap();
        verifier.add_trust_anchors(vec![ak.root.clone()]).unwrap();
        let report = verifier.verify();
        assert!(report.passed(), "{report:?}");
        assert_eq!(report.signatures[0].signer.as_deref(), Some("CN=Verifier AK"));
        assert_eq!(report.signatures[0].path_subjects.len(), 2);

        // Correctly signed, but the AK certificate does not chain to the configured root.
        let mut verifier = make_verifier(&evidence);
        verifier.add_ak_certificates(vec![ak.certificate.clone()]).unwrap();
        verifier.add_trust_anchors(vec![other.root.clone()]).unwrap();
        let report = verifier.verify();
        assert!(!report.passed());
        assert_eq!(report.signatures[0].status, SignatureStatus::Untrusted);
        assert!(!report.failures.contains(&FailReason::Signature(0)));

        // No CA certificates: the AK certificate is still validated, but untrusted.
        let mut verifier = make_verifier(&evidence);
        verifier.add_ak_certificates(vec![ak.certificate.clone()]).unwrap();
        let report = verifier.verify();
        assert!(!report.passed());
        assert_eq!(report.signatures[0].status, SignatureStatus::Untrusted);
        assert!(report.signatures[0].errors[0].contains("no trust anchor"), "{report:?}");

        let mut verifier = make_verifier(&evidence);
        verifier.add_ak_certificates(vec![ak.certificate.clone()]).unwrap();
        let (_, not_after) = ak.certificate.validity_unix_seconds();
        verifier.set_verification_time(not_after + 1);
        let report = verifier.verify();
        assert!(report.signatures[0].errors[0].contains("expired"), "{report:?}");
    }
}

#[test]
fn a_self_signed_ak_certificate_is_its_own_trust_anchor() {
    let (key, certificate) = create_self_signed_ak("CN=Self-signed AK");
    let other = create_ak("CN=Other AK");
    for key_id in [Some(&b"self-signed"[..]), None] {
        let evidence = make_evidence(&key, None, key_id, None);
        let mut verifier = make_verifier(&evidence);
        verifier.add_ak_certificates(vec![certificate.clone()]).unwrap();
        let report = verifier.verify();
        assert!(report.passed(), "{report:?}");
        assert_eq!(report.signatures[0].path_subjects, ["CN=Self-signed AK"]);

        let mut verifier = make_verifier(&evidence);
        verifier.add_ak_certificates(vec![certificate.clone()]).unwrap();
        verifier.add_trust_anchors(vec![other.root.clone()]).unwrap();
        assert!(verifier.verify().passed());
    }

    // Carried in the Evidence without being supplied out of band, it is not trusted.
    let evidence = make_evidence(&key, Some(&certificate), None, None);
    let report = make_verifier(&evidence).verify();
    assert_eq!(report.signatures[0].status, SignatureStatus::Untrusted);
    let mut verifier = make_verifier(&evidence);
    verifier.add_ak_certificates(vec![certificate.clone()]).unwrap();
    assert!(verifier.verify().passed());
}

#[test]
fn a_bare_spki_signer_is_not_trusted_through_a_trust_anchor_key() {
    let root_key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let root = create_test_ca_certificate(&root_key, "CN=SPKI Trust Anchor", 30).unwrap();
    let evidence = make_evidence(&root_key, None, None, None);
    let mut verifier = make_verifier(&evidence);
    verifier.add_trust_anchors(vec![root]).unwrap();
    let report = verifier.verify();
    assert!(!report.passed(), "{report:?}");
    assert_eq!(report.signatures[0].status, SignatureStatus::Untrusted);
}

#[test]
fn fails_closed_when_a_certificate_and_spki_identify_different_keys() {
    let ak = create_ak("CN=Verifier AK");
    let mut matching_evidence = make_evidence(&ak.key, Some(&ak.certificate), None, None);
    matching_evidence.signatures[0].sid.subject_public_key_info = Some(
        rasn::der::decode::<rasn_pkix::SubjectPublicKeyInfo>(&ak.key.subject_public_key_info_der().unwrap()).unwrap(),
    );
    let mut verifier = make_verifier(&matching_evidence);
    verifier.add_trust_anchors(vec![ak.root.clone()]).unwrap();
    assert!(verifier.verify().passed());

    let mut evidence = make_evidence(&ak.key, Some(&ak.certificate), None, None);
    let other_key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let spki = rasn::der::decode::<rasn_pkix::SubjectPublicKeyInfo>(&other_key.subject_public_key_info_der().unwrap())
        .unwrap();
    evidence.signatures[0].sid.subject_public_key_info = Some(spki);

    let mut verifier = make_verifier(&evidence);
    verifier.add_trust_anchors(vec![ak.root]).unwrap();
    let report = verifier.verify();
    assert!(!report.passed());
    assert!(report.failures.contains(&FailReason::SignerPublicKeyMismatch(0)));
}

#[test]
fn signer_certificates_must_represent_the_same_attester() {
    let ak = create_ak("CN=Verifier AK");
    let same_subject_key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let same_subject_certificate = issue_certificate(
        &ak.root,
        &ak.root_key,
        "CN=Verifier AK",
        &same_subject_key.subject_public_key_info_der().unwrap(),
        &signing::extension_requests(),
        20,
    )
    .unwrap();
    let first = make_evidence(&ak.key, Some(&ak.certificate), None, None);
    let same_subject = make_evidence(&same_subject_key, Some(&same_subject_certificate), None, None);
    let mut same_subject_evidence = first.clone();
    same_subject_evidence
        .signatures
        .push(same_subject.signatures[0].clone());
    let mut verifier = make_verifier(&same_subject_evidence);
    verifier.add_trust_anchors(vec![ak.root.clone()]).unwrap();
    assert!(verifier.verify().passed());

    let second_certificate = issue_certificate(
        &ak.root,
        &ak.root_key,
        "CN=Different Attester",
        &ak.key.subject_public_key_info_der().unwrap(),
        &signing::extension_requests(),
        20,
    )
    .unwrap();
    let second = make_evidence(&ak.key, Some(&second_certificate), None, None);
    let mut evidence = first;
    evidence.signatures.push(second.signatures[0].clone());

    let mut verifier = make_verifier(&evidence);
    verifier.add_trust_anchors(vec![ak.root]).unwrap();
    let report = verifier.verify();
    assert!(!report.passed());
    assert!(report.failures.contains(&FailReason::SignerIdentityMismatch));
}

#[test]
fn unsupported_signature_blocks_do_not_invalidate_a_valid_block() {
    let ak = create_ak("CN=Verifier AK");
    let mut evidence = make_evidence(&ak.key, Some(&ak.certificate), None, None);
    let spki =
        rasn::der::decode::<rasn_pkix::SubjectPublicKeyInfo>(&ak.key.subject_public_key_info_der().unwrap()).unwrap();
    let algorithm = rasn::der::decode::<rasn_pkix::AlgorithmIdentifier>(&[
        0x30, 0x09, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01,
    ])
    .unwrap();
    let unsupported = asn1::SignatureBlock::new(
        asn1::SignerIdentifier::new(None, Some(spki), None),
        algorithm,
        vec![0x01].into(),
    );
    evidence.signatures.insert(0, unsupported);

    let mut verifier = make_verifier(&evidence);
    verifier.add_trust_anchors(vec![ak.root]).unwrap();
    let report = verifier.verify();
    assert!(report.passed(), "{report:?}");
    assert_eq!(report.signatures[0].status, SignatureStatus::Unsupported);
    assert_eq!(report.signatures[1].status, SignatureStatus::Valid);
}

#[test]
fn a_bad_signature_block_invalidates_evidence_even_if_another_is_valid() {
    let ak = create_ak("CN=Verifier AK");
    let valid = make_evidence(&ak.key, Some(&ak.certificate), None, None);
    let mut invalid = valid.signatures[0].clone();
    invalid.signature_value = vec![0x01].into();
    let mut evidence = valid;
    evidence.signatures.insert(0, invalid);

    let mut verifier = make_verifier(&evidence);
    verifier.add_trust_anchors(vec![ak.root]).unwrap();
    let report = verifier.verify();
    assert!(!report.passed());
    assert_eq!(report.signatures[0].status, SignatureStatus::Invalid);
    assert_eq!(report.signatures[1].status, SignatureStatus::Valid);
}

#[test]
fn reports_matched_and_unbacked_ak_spki_claims_without_trusting_unbacked_values() {
    let ak = create_ak("CN=Verifier AK");
    let spki = ak.key.subject_public_key_info_der().unwrap();
    let evidence = make_evidence(&ak.key, Some(&ak.certificate), None, Some(spki));
    let mut verifier = make_verifier(&evidence);
    verifier.add_trust_anchors(vec![ak.root]).unwrap();
    let report = verifier.verify();
    assert!(report.passed());
    assert_eq!(report.ak_spki.matched.len(), 1);
    assert!(report.ak_spki.unbacked.is_empty());

    let ak = create_ak("CN=Verifier AK");
    let other_key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let evidence = make_evidence(
        &ak.key,
        Some(&ak.certificate),
        None,
        Some(other_key.subject_public_key_info_der().unwrap()),
    );
    let mut verifier = make_verifier(&evidence);
    verifier.add_trust_anchors(vec![ak.root]).unwrap();
    let report = verifier.verify();
    assert!(report.passed());
    assert!(report.ak_spki.matched.is_empty());
    assert_eq!(report.ak_spki.unbacked.len(), 1);
    assert!(report.warnings.iter().any(|warning| warning.contains("not backed")));
}

#[test]
fn exposes_json_and_bool_results_and_rejects_other_formats() {
    let ak = create_ak("CN=Verifier AK");
    let evidence = make_evidence(&ak.key, Some(&ak.certificate), None, None);
    assert!(matches!(
        Verifier::new(rasn::der::encode(&evidence).unwrap(), Some(SupportedFormat::PlainJSON)),
        Err(VerifierError::UnsupportedFormat)
    ));

    let mut verifier = make_verifier(&evidence);
    verifier.add_trust_anchors(vec![ak.root]).unwrap();
    assert_eq!(verifier.get_results(ResultEncoding::Bool).unwrap(), b"true");
    let result: serde_json::Value =
        serde_json::from_slice(&verifier.get_results(ResultEncoding::Json).unwrap()).unwrap();
    assert_eq!(result["format"], "pkix-attest");
    assert_eq!(result["verified"], true);
    assert!(result["signatures"].is_array());
    assert!(result["ak_spki"].is_object());
}
