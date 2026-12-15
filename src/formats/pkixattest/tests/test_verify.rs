//! Verifying PKIX Evidence through the public API only, including Evidence altered on purpose.
//!
//! Moved out of `verify.rs`. Malformed Evidence is made by taking real Evidence from
//! `SignedPkixEvidence::evidence()`, changing its public fields, and re-encoding it, so no
//! crate-private constructor is needed.

use attest::crypto::x509::{create_test_ca_certificate, issue_certificate, Certificate, TrustedKeysAndCerts};
use attest::formats::pkixattest::{
    x509_extensions, AkSigner, PkixEvidenceBuilder, SignatureReport, SignatureStatus, SignedPkixEvidence,
};
use attest::{Signer, SigningAlg, SigningKey};

/// Lifetime of the test certificates: long enough for any test run. They start 5 minutes in the past.
const CERT_LIFETIME: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// A builder with one platform claim and no signers.
fn base_builder<'k>() -> PkixEvidenceBuilder<'static, 'k> {
    PkixEvidenceBuilder::from_json_with_types(r#"{"platform":{"vendor":"v"}}"#, None, None).unwrap()
}

/// Real Evidence with one signer identified by its SPKI.
fn signed_by_spki(key: &SigningKey) -> SignedPkixEvidence<'static> {
    let mut builder = base_builder();
    builder.add_signer(AkSigner::from_spki(key.subject_public_key_info_der().unwrap()).with_key(key)).unwrap();
    builder.sign().unwrap()
}

/// Encodes altered Evidence and decodes it again, as a Verifier would receive it.
macro_rules! reparse {
    ($evidence:expr) => {
        SignedPkixEvidence::from_der(&rasn::der::encode(&$evidence).unwrap(), None, None).unwrap()
    };
}

/// Evidence whose only signature block identifies its signer by the given SPKI (DER), which the
/// block does not actually sign with; the signature bytes are junk.
fn evidence_with_spki(spki_der: &[u8]) -> SignedPkixEvidence<'static> {
    let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    let mut evidence = signed_by_spki(&key).evidence().unwrap();
    let block = &mut evidence.signatures[0];
    block.sid.subject_public_key_info = Some(rasn::der::decode(spki_der).unwrap());
    // SEQUENCE { OID 1.2.3 }
    block.signature_algorithm = rasn::der::decode(&[0x30, 0x04, 0x06, 0x02, 0x2a, 0x03]).unwrap();
    block.signature_value = vec![0x55].into();
    reparse!(evidence)
}

fn verify_with_no_trust(evidence: &SignedPkixEvidence<'_>) -> (bool, Vec<SignatureReport>) {
    let trust = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &[], trust_anchors: &[] };
    evidence.verify(&trust, None, 0)
}

fn verify_against(evidence: &SignedPkixEvidence<'_>, ca: &Certificate) -> (bool, Vec<SignatureReport>) {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let trust = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &[], trust_anchors: std::slice::from_ref(ca) };
    evidence.verify(&trust, None, now)
}

#[test]
fn spki_that_differs_from_the_certificate_is_malformed() {
    let key = |dn: &str| {
        let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
        let cert = create_test_ca_certificate(&key, dn, CERT_LIFETIME).unwrap();
        (key, cert)
    };
    let (_, cert) = key("CN=One");
    let (other_key, _) = key("CN=Two");

    // A signer identifier carrying a certificate and a different SPKI.
    let signer = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    let mut evidence = signed_by_spki(&signer).evidence().unwrap();
    let block = &mut evidence.signatures[0];
    block.sid.key_id = None;
    block.sid.subject_public_key_info = Some(rasn::der::decode(&other_key.subject_public_key_info_der().unwrap()).unwrap());
    block.sid.certificate = Some(rasn::der::decode(cert.der()).unwrap());
    block.signature_algorithm = rasn::der::decode(&[0x30, 0x04, 0x06, 0x02, 0x2a, 0x03]).unwrap();
    block.signature_value = vec![0x55].into();
    let evidence = reparse!(evidence);

    let (passed, reports) = verify_with_no_trust(&evidence);
    assert!(!passed);
    assert_eq!(reports[0].status, SignatureStatus::Malformed);
    assert_eq!(reports[0].status_msg.as_deref(), Some("Embedded AK SPKI and AK Certificate SPKI do not match"));
}

#[test]
fn an_embedded_key_with_an_unsupported_algorithm_is_reported_as_unsupported_not_a_panic() {
    // SEQUENCE { SEQUENCE { OID 1.2.3.4 }, BIT STRING 0x00 }
    let spki = [0x30, 0x0b, 0x30, 0x05, 0x06, 0x03, 0x2a, 0x03, 0x04, 0x03, 0x02, 0x00, 0x00];
    let (passed, reports) = verify_with_no_trust(&evidence_with_spki(&spki));
    assert!(!passed);
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].status, SignatureStatus::Unsupported);
    assert!(reports[0].status_msg.as_deref().unwrap().contains("Embedded AK public key uses an unsupported algorithm"));
}

#[test]
fn a_malformed_embedded_key_for_a_supported_algorithm_is_malformed() {
    // SEQUENCE { SEQUENCE { OID 2.16.840.1.101.3.4.3.17 (ML-DSA-44) }, BIT STRING aa bb cc }:
    // a known algorithm, but nowhere near the right length for its public key.
    let spki = [
        0x30, 0x13, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11, 0x03, 0x04, 0x00,
        0xaa, 0xbb, 0xcc,
    ];
    let (passed, reports) = verify_with_no_trust(&evidence_with_spki(&spki));
    assert!(!passed);
    assert_eq!(reports[0].status, SignatureStatus::Malformed);
    assert!(reports[0].status_msg.as_deref().unwrap().contains("Embedded AK public key is unusable"));
}

#[test]
fn an_unsupported_signature_algorithm_is_unsupported_but_a_bad_signature_is_invalid() {
    let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    let signed = signed_by_spki(&key);

    // A genuine signature, relabelled with an algorithm OID this library cannot verify:
    // SEQUENCE { OID 1.2.3.4 }
    let mut relabelled = signed.evidence().unwrap();
    relabelled.signatures[0].signature_algorithm = rasn::der::decode(&[0x30, 0x05, 0x06, 0x03, 0x2a, 0x03, 0x04]).unwrap();
    let (passed, reports) = verify_with_no_trust(&reparse!(relabelled));
    assert!(!passed);
    assert_eq!(reports[0].status, SignatureStatus::Unsupported, "{reports:?}");
    assert_eq!(reports[0].algorithm.as_deref(), Some("Unknown (1.2.3.4)"));
    assert!(reports[0].status_msg.as_deref().unwrap().contains("is not supported"));

    // A supported algorithm with a wrong signature is a failure of the signature itself.
    let mut tampered = signed.evidence().unwrap();
    let mut value = tampered.signatures[0].signature_value.to_vec();
    value[0] ^= 1;
    tampered.signatures[0].signature_value = value.into();
    let (passed, reports) = verify_with_no_trust(&reparse!(tampered));
    assert!(!passed);
    assert_eq!(reports[0].status, SignatureStatus::InvalidSignature);
    assert_eq!(reports[0].status_msg.as_deref(), Some("Signature failed to validate"));
}

/// Evidence over one TBS, signed by two AKs whose certificates -- issued by one CA, with the
/// given subjects -- name different signers. `add_signer` refuses to register this when the
/// subjects differ, so both are registered by key and each certificate is put into its signature
/// block's signer identifier afterwards (the signature covers only the TBS).
fn two_signer_evidence(dn1: &str, dn2: &str) -> (SignedPkixEvidence<'static>, Certificate) {
    let ca_key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    let ca = create_test_ca_certificate(&ca_key, "CN=CA", CERT_LIFETIME).unwrap();
    let keys_and_certs: Vec<_> = [dn1, dn2]
        .iter()
        .map(|dn| {
            let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
            let cert =
                issue_certificate(&ca, &ca_key, dn, &key.subject_public_key_info_der().unwrap(), &x509_extensions(), CERT_LIFETIME)
                    .unwrap();
            (key, cert)
        })
        .collect();
    let mut builder = base_builder();
    for (key, _) in &keys_and_certs {
        builder.add_signer(AkSigner::from_spki(key.subject_public_key_info_der().unwrap()).with_key(key)).unwrap();
    }
    let mut evidence = builder.sign().unwrap().evidence().unwrap();
    for (block, (_, cert)) in evidence.signatures.iter_mut().zip(&keys_and_certs) {
        block.sid.key_id = None;
        block.sid.subject_public_key_info = None;
        block.sid.certificate = Some(rasn::der::decode(cert.der()).unwrap());
    }
    (reparse!(evidence), ca)
}

#[test]
fn signers_with_different_subjects_fail() {
    let (evidence, ca) = two_signer_evidence("CN=Attestation Key", "CN=Some Other Key");
    let (passed, reports) = verify_against(&evidence, &ca);
    assert!(!passed);
    assert_eq!(reports[0].status, SignatureStatus::Ok);
    assert_eq!(reports[1].status, SignatureStatus::SignerIdentityMismatch);
}

#[test]
fn signers_are_compared_by_rfc5280_matching_not_as_strings() {
    // Different strings, same subject by RFC 5280 §7.1 (case folding, whitespace normalization),
    // which is also the rule `add_signer` applies.
    let (evidence, ca) = two_signer_evidence("CN=Attestation Key", "CN=ATTESTATION   KEY");
    let (passed, reports) = verify_against(&evidence, &ca);
    assert_ne!(reports[0].signer, reports[1].signer, "the names differ as strings");
    assert!(passed, "{reports:?}");
    assert!(reports.iter().all(|report| report.status == SignatureStatus::Ok));
}
