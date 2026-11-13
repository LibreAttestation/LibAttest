use super::*;
use crate::formats::ClaimValue;
use crate::formats::pkixattest::{PkixAttest, PkixAttestErrorCode, SigningError, extension_requests};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;

const ALGS: [SigningAlg; 3] = [SigningAlg::MlDsa44, SigningAlg::MlDsa65, SigningAlg::MlDsa87];

fn pem(der: &[u8]) -> String {
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        BASE64_STANDARD.encode(der)
    )
}

fn ak(ca: &Certificate, ca_key: &SigningKey, dn: &str) -> (SigningKey, Certificate) {
    let key = SigningKey::generate(ca_key.algorithm()).unwrap();
    let cert = issue_certificate(
        ca,
        ca_key,
        dn,
        &key.subject_public_key_info_der().unwrap(),
        &extension_requests(),
        DEFAULT_VALIDITY_DAYS,
    )
    .unwrap();
    (key, cert)
}

fn builder() -> PkixAttest {
    let mut b = PkixAttest::new();
    b.add_claim_by_name("key_identifier".into(), Some(ClaimValue::String("k".into())))
        .unwrap();
    b
}

#[test]
fn import_seed_and_full_key_for_every_algorithm() {
    for alg in ALGS {
        let key = SigningKey::generate(alg).unwrap();
        let full = SigningKey::import(alg, &key.export_private_key()).unwrap();
        assert_eq!(full.subject_public_key_info_der().unwrap(), key.subject_public_key_info_der().unwrap());
        let a = SigningKey::import(alg, &[7; 32]).unwrap();
        let b = SigningKey::import(alg, &[7; 32]).unwrap();
        assert_eq!(a.subject_public_key_info_der().unwrap(), b.subject_public_key_info_der().unwrap());
        assert!(matches!(
            SigningKey::import(alg, &[1; 31]),
            Err(CryptoError::InvalidKeyLength { .. })
        ));
        assert_eq!(a.sign(b"m").unwrap().len(), full.sign(b"m").unwrap().len());
    }
}

#[test]
fn ca_and_ak_certificates_parse_and_match() {
    for alg in ALGS {
        let ca_key = SigningKey::generate(alg).unwrap();
        let ca = create_test_ca_certificate(&ca_key, "CN=Test CA", 30).unwrap();
        ca.check_matches_signer(&ca_key).unwrap();
        let (key, cert) = ak(&ca, &ca_key, "CN=AK");
        cert.check_matches_signer(&key).unwrap();
        assert_eq!(cert.check_matches_signer(&ca_key), Err(CryptoError::CertificateKeyMismatch));
        let other_alg = if alg == SigningAlg::MlDsa44 { SigningAlg::MlDsa65 } else { SigningAlg::MlDsa44 };
        let other = SigningKey::generate(other_alg).unwrap();
        assert_eq!(cert.check_matches_signer(&other), Err(CryptoError::CertificateAlgorithmMismatch));
        assert_eq!(Certificate::from_der(cert.der()).unwrap(), cert);
    }
}

#[test]
fn parse_certificates_handles_der_and_pem_and_rejects_junk() {
    let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let a = create_test_ca_certificate(&key, "CN=A", 1).unwrap();
    let b = create_test_ca_certificate(&key, "CN=B", 1).unwrap();
    let der = [a.der(), b.der()].concat();
    assert_eq!(parse_certificates(&der).unwrap(), vec![a.clone(), b.clone()]);
    let both = format!("{}\n{}", pem(a.der()), pem(b.der()));
    assert_eq!(parse_certificates(both.as_bytes()).unwrap(), vec![a.clone(), b]);
    assert!(parse_certificates(b"").is_err());
    assert!(parse_certificates(b"hello").is_err());
    assert!(parse_certificates(format!("junk\n{}", pem(a.der())).as_bytes()).is_err());
    assert!(parse_certificates(pem(a.der()).replace("CERTIFICATE", "PRIVATE KEY").as_bytes()).is_err());
    let mut trailing = a.der().to_vec();
    trailing.push(0);
    assert!(parse_certificates(&trailing).is_err());
}

#[test]
fn csr_is_created_with_and_without_extensions() {
    let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let plain = create_csr(&key, "CN=AK", &ExtensionRequests::default()).unwrap();
    let with = create_csr(&key, "CN=AK", &extension_requests()).unwrap();
    assert!(with.len() > plain.len());
    assert!(create_csr(&key, "not a dn", &ExtensionRequests::default()).is_err());
}

#[test]
fn serials_are_random_and_positive() {
    let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let a = create_test_ca_certificate(&key, "CN=A", 1).unwrap();
    let b = create_test_ca_certificate(&key, "CN=A", 1).unwrap();
    assert_ne!(a.der(), b.der());
}

#[test]
fn subject_matching_uses_rfc5280_rules() {
    let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let a = create_test_ca_certificate(&key, "CN=My  Device", 1).unwrap();
    let b = create_test_ca_certificate(&key, "cn=my device", 1).unwrap();
    let c = create_test_ca_certificate(&key, "CN=Other", 1).unwrap();
    assert!(a.subject_matches(&b).unwrap());
    assert!(!a.subject_matches(&c).unwrap());
}

#[test]
fn multi_signer_evidence_and_dn_mismatch() {
    let ca_key = SigningKey::generate(SigningAlg::MlDsa65).unwrap();
    let ca = create_test_ca_certificate(&ca_key, "CN=CA", 30).unwrap();
    let (k1, c1) = ak(&ca, &ca_key, "CN=AK");
    let (k2, c2) = ak(&ca, &ca_key, "CN=AK");
    let (k3, c3) = ak(&ca, &ca_key, "CN=Different");

    let mut signed = builder().start_signing().unwrap();
    signed.sign(&k1, Some(&c1), Some(&[&ca]), Some(b"id1")).unwrap();
    signed.sign(&k2, Some(&c2), Some(&[&ca]), None).unwrap();
    assert_eq!(signed.signature_count(), 2);
    let before = signed.encode().unwrap();
    assert_eq!(
        signed.sign(&k3, Some(&c3), None, None),
        Err(SigningError::Pkix(PkixAttestErrorCode::MultipleAKCertificateDNsMustMatch))
    );
    assert_eq!(signed.encode().unwrap(), before);
    assert_eq!(signed.evidence().intermediate_certificates.unwrap().len(), 1);
    assert_eq!(signed.sign(&k1, Some(&c2), None, None).unwrap_err(), SigningError::Crypto(CryptoError::CertificateKeyMismatch));
    assert_eq!(signed.sign(&k1, None, None, Some(&[])), Err(SigningError::EmptyKeyId));
}

#[test]
fn signer_identifier_forms() {
    let k = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let mut s = builder().start_signing().unwrap();
    s.sign(&k, None, None, None).unwrap();
    s.sign(&k, None, None, Some(b"kid")).unwrap();
    let e = s.evidence();
    assert!(e.signatures[0].sid.subject_public_key_info.is_some());
    assert!(e.signatures[1].sid.subject_public_key_info.is_none());
    assert_eq!(e.signatures[1].sid.key_id.as_ref().unwrap().as_ref(), b"kid");
    assert!(builder().start_signing().unwrap().encode().is_err());
}
