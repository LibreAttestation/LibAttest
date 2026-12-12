use crate::crypto::x509::{Certificate, create_test_ca_certificate, issue_certificate};
use crate::crypto::{Signer, SigningAlg, SigningKey};
use crate::formats::pkixattest::{AkSigner, PkixEvidenceBuilder, asn1, x509_extensions};
use crate::formats::{ClaimValue, SupportedFormat};

use super::*;

struct Ak {
    root: Certificate,
    key: SigningKey,
    certificate: Certificate,
}

fn create_ak(subject: &str) -> Ak {
    let root_key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let root = create_test_ca_certificate(&root_key, "CN=Verifier Root").unwrap();
    let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let certificate = issue_certificate(
        &root,
        &root_key,
        subject,
        &key.subject_public_key_info_der().unwrap(),
        &x509_extensions(),
    )
    .unwrap();
    Ak { root, key, certificate }
}

fn make_evidence(signer: &dyn Signer, certificate: Option<&Certificate>, key_id: Option<&[u8]>) -> asn1::Evidence {
    let mut builder = PkixEvidenceBuilder::new();
    builder
        .add_claim_by_name("vendor".into(), Some(ClaimValue::String("Example".into())))
        .unwrap();
    let mut ak_signer = match certificate {
        Some(certificate) => AkSigner::from_certificate(certificate.clone(), Vec::new()),
        None => AkSigner::from_spki(signer.subject_public_key_info_der().unwrap()),
    };
    if let Some(key_id) = key_id {
        ak_signer = ak_signer.with_key_id(key_id.to_vec());
    }
    builder.add_signer(ak_signer.with_key(signer)).unwrap();
    builder.sign().unwrap().evidence().unwrap()
}

fn make_verifier(evidence: &asn1::Evidence) -> Verifier {
    Verifier::new(rasn::der::encode(evidence).unwrap(), Some(SupportedFormat::PkixAttest)).unwrap()
}

#[test]
fn verifies_a_signed_attestation_with_a_trusted_ak_certificate() {
    let ak = create_ak("CN=Verifier AK");
    let evidence = make_evidence(&ak.key, Some(&ak.certificate), None);
    let mut verifier = make_verifier(&evidence);
    verifier.add_trust_anchors(vec![ak.root]);

    let (passed, report) = verifier.verify();
    assert!(passed, "{report:?}");
    assert!(report.passed());
    assert_eq!(report.signatures[0].status, SignatureStatus::Ok);
    assert_eq!(report.signatures[0].signer.as_deref(), Some("CN=Verifier AK"));
    assert_eq!(report.signatures[0].trust_anchor.as_deref(), Some("CN=Verifier Root"));
}

#[test]
fn rejects_untrusted_and_expired_signer_certificates() {
    let ak = create_ak("CN=Verifier AK");
    let evidence = make_evidence(&ak.key, Some(&ak.certificate), None);

    // No trust anchor at all.
    let (passed, report) = make_verifier(&evidence).verify();
    assert!(!passed);
    assert!(!report.passed());
    assert_eq!(report.signatures[0].status, SignatureStatus::ValidButUntrusted);

    // A trust anchor, but checked after the certificate has expired.
    let mut verifier = make_verifier(&evidence);
    verifier.add_trust_anchors(vec![ak.root]);
    let (_, not_after) = ak.certificate.validity_unix_seconds();
    verifier.set_verification_time(not_after + 1);
    let (passed, report) = verifier.verify();
    assert!(!passed);
    assert_eq!(report.signatures[0].status, SignatureStatus::ValidButUntrusted);
}

#[test]
fn pinned_ak_keys_verify_spki_signers() {
    let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let other = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let evidence = make_evidence(&key, None, None);

    let mut verifier = make_verifier(&evidence);
    verifier.add_ak_key(other.subject_public_key_info_der().unwrap()).unwrap();
    verifier.add_ak_key(key.subject_public_key_info_der().unwrap()).unwrap();
    let (passed, report) = verifier.verify();
    assert!(passed, "{report:?}");
    assert_eq!(report.signatures[0].status, SignatureStatus::Ok);

    // Correctly signed, but the only pinned key is a different one.
    let mut verifier = make_verifier(&evidence);
    verifier.add_ak_key(other.subject_public_key_info_der().unwrap()).unwrap();
    let (passed, report) = verifier.verify();
    assert!(!passed);
    assert_eq!(report.signatures[0].status, SignatureStatus::ValidButUntrusted);
}

#[test]
fn ak_keys_must_be_bare_keys() {
    let ak = create_ak("CN=Verifier AK");
    let mut verifier = make_verifier(&make_evidence(&ak.key, Some(&ak.certificate), None));
    assert!(matches!(
        verifier.add_ak_key(ak.certificate.der().to_vec()),
        Err(VerifierError::InvalidAkKey(_))
    ));
}

#[test]
fn key_id_only_signers_are_malformed_without_a_resolver() {
    let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let (passed, report) = make_verifier(&make_evidence(&key, None, Some(b"kid"))).verify();
    assert!(!passed);
    assert_eq!(report.signatures[0].status, SignatureStatus::Malformed);
}

#[test]
fn key_id_resolver_supplies_the_key_or_certificate() {
    let ak = create_ak("CN=Verifier AK");
    let spki = ak.key.subject_public_key_info_der().unwrap();
    let evidence = make_evidence(&ak.key, None, Some(b"kid"));

    // Key: the resolver is called with the key ID from the evidence.
    let mut verifier = make_verifier(&evidence);
    let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let (seen_in_cb, spki_in_cb) = (seen.clone(), spki.clone());
    verifier.set_key_id_resolver(move |kid| {
        seen_in_cb.borrow_mut().push(kid.to_vec());
        (Some(PublicKey::from_spki_der(&spki_in_cb).unwrap()), None)
    });
    let (passed, report) = verifier.verify();
    assert!(passed, "{report:?}");
    assert_eq!(*seen.borrow(), vec![b"kid".to_vec()]);

    // Certificate: trusted without a trust anchor, and it names the signer.
    let mut verifier = make_verifier(&evidence);
    let cert = ak.certificate.clone();
    verifier.set_key_id_resolver(move |_| (None, Some(cert.clone())));
    let (passed, report) = verifier.verify();
    assert!(passed, "{report:?}");
    assert_eq!(report.signatures[0].signer.as_deref(), Some("CN=Verifier AK"));

    // A key ID the resolver does not know.
    let mut verifier = make_verifier(&evidence);
    verifier.set_key_id_resolver(|_| (None, None));
    assert!(!verifier.verify().0);

    // A resolved key that did not make the signature.
    let other = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let other_spki = other.subject_public_key_info_der().unwrap();
    let mut verifier = make_verifier(&evidence);
    verifier.set_key_id_resolver(move |_| (Some(PublicKey::from_spki_der(&other_spki).unwrap()), None));
    assert!(!verifier.verify().0);
}

#[test]
fn a_bad_signature_block_invalidates_evidence_even_if_another_is_valid() {
    let ak = create_ak("CN=Verifier AK");
    let valid = make_evidence(&ak.key, Some(&ak.certificate), None);
    let mut invalid = valid.signatures[0].clone();
    invalid.signature_value = vec![0x01].into();
    let mut evidence = valid;
    evidence.signatures.insert(0, invalid);

    let mut verifier = make_verifier(&evidence);
    verifier.add_trust_anchors(vec![ak.root]);
    let (passed, report) = verifier.verify();
    assert!(!passed);
    assert_eq!(report.signatures[0].status, SignatureStatus::InvalidSignature);
    assert_eq!(report.signatures[1].status, SignatureStatus::Ok);
}

#[test]
fn an_unsupported_signature_block_is_reported_as_such_and_fails_the_evidence() {
    let ak = create_ak("CN=Verifier AK");
    let mut evidence = make_evidence(&ak.key, Some(&ak.certificate), None);
    // A block whose signature algorithm (OID 1.2.3.4) this library cannot verify.
    let mut unsupported = evidence.signatures[0].clone();
    unsupported.signature_algorithm = rasn::der::decode(&[0x30, 0x05, 0x06, 0x03, 0x2a, 0x03, 0x04]).unwrap();
    evidence.signatures.insert(0, unsupported);

    let mut verifier = make_verifier(&evidence);
    verifier.add_trust_anchors(vec![ak.root]);
    // Every signature must pass, so a block that cannot be checked fails the evidence, but it is
    // reported as unsupported (not as a bad signature) and does not affect the other block.
    let (passed, report) = verifier.verify();
    assert!(!passed, "{report:?}");
    assert_eq!(report.signatures[0].status, SignatureStatus::Unsupported);
    assert_eq!(report.signatures[1].status, SignatureStatus::Ok);
}

#[test]
fn encodes_json_results_and_rejects_other_formats() {
    let ak = create_ak("CN=Verifier AK");
    let evidence = make_evidence(&ak.key, Some(&ak.certificate), None);
    assert!(matches!(
        Verifier::new(rasn::der::encode(&evidence).unwrap(), Some(SupportedFormat::PlainJSON)),
        Err(VerifierError::UnsupportedFormat)
    ));

    let mut verifier = make_verifier(&evidence);
    verifier.add_trust_anchors(vec![ak.root]);
    let (passed, report) = verifier.verify();
    assert!(passed);
    let result: serde_json::Value = serde_json::from_slice(&report.encode(ResultEncoding::Json).unwrap()).unwrap();
    assert_eq!(result["success"], true);
    assert!(result["signatures"].is_array());
}
