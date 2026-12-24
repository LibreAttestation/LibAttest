/// Lifetime of the test certificates: long enough for any test run. They start 5 minutes in the
/// past.
const CERT_LIFETIME: std::time::Duration = std::time::Duration::from_secs(60 * 60);

use super::*;
use crate::crypto::x509::{create_test_ca_certificate, issue_certificate};
use crate::crypto::{ExtensionRequests, Signer, SigningAlg, SigningKey};
use crate::formats::EvidenceFormat;

/// A certificate for a fresh key, issued with the given extension requests.
fn issue(requests: &ExtensionRequests) -> CryptoCertificate {
    let ca_key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    let ca = create_test_ca_certificate(&ca_key, "CN=CA", CERT_LIFETIME).unwrap();
    let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    issue_certificate(&ca, &ca_key, "CN=AK", &key.subject_public_key_info_der().unwrap(), requests, CERT_LIFETIME).unwrap()
}

#[test]
fn a_certificate_issued_from_x509_extensions_is_accepted() {
    // What the creation side requests is, by construction, what the verifying side accepts.
    assert_eq!(validate_ak_certificate(&issue(&PkixEvidence::<Unverified>::x509_ak_extensions())), Ok(()));
}

#[test]
fn every_requested_extended_key_usage_is_required() {
    let mut requests = PkixEvidence::<Unverified>::x509_ak_extensions();

    // No EKU extension at all.
    requests.extended_key_usage.clear();
    assert_eq!(
        validate_ak_certificate(&issue(&requests)),
        Err("Extended Key Usage is absent".to_string())
    );

    // An EKU extension without the attestation EKU.
    requests.extended_key_usage = vec!["1.2.3.4".to_string()];
    assert_eq!(
        validate_ak_certificate(&issue(&requests)),
        Err("id-kp-attestationKey is absent".to_string())
    );

    // The attestation EKU among others is fine, and so is a non-critical EKU (only a SHOULD).
    requests.extended_key_usage = vec!["1.2.3.4".to_string(), oids::ATTESTATION_KEY_EKU_OID.to_string()];
    requests.extended_key_usage_critical = false;
    assert_eq!(validate_ak_certificate(&issue(&requests)), Ok(()));
}

#[test]
fn key_usage_with_digital_signature_is_required() {
    use crate::crypto::x509::{issue_test_certificate, test_extension};
    use x509_cert::der::flagset::FlagSet;
    use x509_cert::ext::pkix::{KeyUsage, KeyUsages};

    let ca_key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    let ca = create_test_ca_certificate(&ca_key, "CN=CA", CERT_LIFETIME).unwrap();
    let spki = SigningKey::generate(SigningAlg::Ecdsa(256))
        .unwrap()
        .subject_public_key_info_der()
        .unwrap();
    let issue = |extensions| {
        issue_test_certificate(&ca, &ca_key, "CN=AK", &spki, false, None, extensions).unwrap()
    };

    // No Key Usage extension at all.
    assert_eq!(validate_ak_certificate(&issue(vec![])), Err("Key Usage is absent".to_string()));

    // A Key Usage extension without digitalSignature.
    let usage = test_extension("2.5.29.15", true, &KeyUsage(FlagSet::from(KeyUsages::KeyCertSign))).unwrap();
    assert_eq!(
        validate_ak_certificate(&issue(vec![usage])),
        Err("digitalSignature is not asserted".to_string())
    );
}
