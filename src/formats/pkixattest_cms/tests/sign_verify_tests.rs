//! Signing, through the public API: the signer's states, the `sid` forms and the signed output's PEM form. The
//! round trips per algorithm, checked with an independent CMS implementation, are in `cms_crate_tests.rs`.
//! Verification tests come with verification.
//!
//! Cloned and adapted from the signing tests of `pkixattest`'s `test_pkix_evidence.rs`.

// The fixtures module is shared with `cms_crate_tests.rs`, which uses all of it.
#[allow(dead_code)]
mod common;

use attest::crypto::ak::{Ak, AkSigner};
use attest::formats::pkixattest_cms::{
    EvidenceValidationError as Invalid, PkixAttestError, PkixEvidence, PkixEvidenceBuilder,
    SignerIdentifier,
};
use attest::formats::{EvidenceFormat, FormatError};
use attest::Signer;

const JSON: &str = r#"{"platform":{"vendor":"Acme"},"key":[{"key_identifier":"k1"}]}"#;

fn builder<'ak>() -> PkixEvidenceBuilder<'static, 'ak> {
    PkixEvidenceBuilder::from_json_with_types(JSON, None, None).unwrap()
}

fn assert_invalid<T: std::fmt::Debug>(result: Result<T, PkixAttestError>, expected: Invalid) {
    assert_eq!(result.unwrap_err(), PkixAttestError::InvalidEvidence(expected));
}

fn assert_signer_error<T: std::fmt::Debug>(result: Result<T, PkixAttestError>) {
    assert!(matches!(result, Err(PkixAttestError::Signer(_))), "{result:?}");
}

fn assert_incomplete<T: std::fmt::Debug>(result: Result<T, PkixAttestError>) {
    assert!(matches!(result, Err(PkixAttestError::Incomplete(_))), "{result:?}");
}

#[test]
fn sign_requires_a_signer() {
    assert_invalid(builder().sign().map(|_| ()), Invalid::SignerInfoCount);
}

#[test]
fn an_ak_with_no_known_digest_is_refused() {
    let certificate = common::certificate(include_str!("fixtures/ak-ed25519.crt"));
    assert_signer_error(builder().add_signer(AkSigner::from_certificate(certificate, Vec::new())));
}

#[test]
fn a_pending_signer_blocks_encoding_until_its_signature_is_attached() {
    let (key, certificate) = common::ecdsa_ak();
    let (_, other_spki) = common::uncertified_ak();
    let ak = Ak::Certificate { certificate: certificate.clone(), chain: Vec::new() };
    let mut builder = builder();
    builder.add_signer(AkSigner::from_certificate(certificate, Vec::new())).unwrap();
    let mut evidence = builder.sign().unwrap();

    assert_eq!(evidence.pending_signers(), vec![ak.clone()]);
    assert!(evidence.signer_info().is_none());
    assert_incomplete(evidence.to_der());
    assert_incomplete(evidence.to_pem());
    assert_incomplete(evidence.evidence());
    assert!(matches!(
        EvidenceFormat::encode(&evidence),
        Err(FormatError::PkixAttestCmsError(PkixAttestError::Incomplete(_)))
    ));

    let message = evidence.to_be_signed().unwrap();
    let value = key.sign(&message).unwrap();
    let algorithm = key.algorithm_identifier_der();

    // Bad attempts leave the object unchanged.
    assert_signer_error(evidence.add_external_signature(&ak, &algorithm, &[]));
    assert_invalid(evidence.add_external_signature(&ak, &[1, 2], &value), Invalid::InvalidEncoding);
    assert_invalid(
        evidence.add_external_signature(&Ak::Spki(other_spki), &algorithm, &value),
        Invalid::SignerKeyMismatch,
    );
    assert_eq!(evidence.pending_signers(), vec![ak.clone()]);
    assert_eq!(evidence.to_be_signed().unwrap(), message);

    // The signer may be named by its SPKI alone.
    let by_spki = Ak::Spki(key.subject_public_key_info_der().unwrap());
    evidence.add_external_signature(&by_spki, &algorithm, &value).unwrap();
    assert!(evidence.pending_signers().is_empty());
    assert_eq!(evidence.signer_info().unwrap().signature.as_ref(), value);
    // A signer can be completed only once, and there is then nothing left to sign.
    assert_signer_error(evidence.add_external_signature(&ak, &algorithm, &value));
    assert_signer_error(evidence.to_be_signed());
    assert!(PkixEvidence::from_der(&evidence.to_der().unwrap(), None, None).is_ok());
}

/// The `sid` forms that `cms_crate_tests.rs` doesn't cover: those with a key ID. Also, `certificates` holds each
/// certificate once.
#[test]
fn a_key_id_is_the_subject_key_identifier() {
    let (key, certificate) = common::ecdsa_ak();
    let chain = vec![common::int_ca(), common::int_ca(), certificate.clone()];
    let certified = AkSigner::from_certificate(certificate, chain);
    let uncertified = AkSigner::from_spki(key.subject_public_key_info_der().unwrap());

    for (signer, certificates) in [(certified, 2), (uncertified, 0)] {
        let mut builder = builder();
        builder.add_signer(signer.with_key_id(b"kid".to_vec()).with_key(&key)).unwrap();
        let der = builder.sign().unwrap().to_der().unwrap();
        let evidence = PkixEvidence::from_der(&der, None, None).unwrap();
        // `subjectKeyIdentifier [0] IMPLICIT OCTET STRING`, so a `SignerInfo` of version 3.
        let sid = &evidence.signer_info().unwrap().sid;
        assert!(matches!(sid, SignerIdentifier::SubjectKeyIdentifier(id) if id.as_ref() == b"kid"));
        assert_eq!(evidence.certificates().len(), certificates);
    }
}

#[test]
fn signed_evidence_round_trips_through_pem() {
    let (key, certificate) = common::ecdsa_ak();
    let mut builder = builder();
    builder.add_signer(AkSigner::from_certificate(certificate, Vec::new()).with_key(&key)).unwrap();
    let signed = builder.sign().unwrap();

    let pem = signed.to_pem().unwrap();
    assert!(pem.starts_with("-----BEGIN EVIDENCE-----\n"), "{pem}");
    let back = PkixEvidence::from_pem(&pem, None, None).unwrap();
    assert_eq!(back.to_der().unwrap(), signed.to_der().unwrap());
}
