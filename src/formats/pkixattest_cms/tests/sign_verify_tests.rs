//! Signing and verification, through the public API: the signer's states, the `sid` forms, the signed output's
//! PEM form, and what verification accepts and rejects. The round trips per algorithm, checked with an independent
//! CMS implementation, are in `cms_crate_tests.rs`. Tests that need to edit signed attributes or certificates are
//! unit tests, in `verify_tests.rs`.
//!
//! Cloned and adapted from the signing tests of `pkixattest`'s `test_pkix_evidence.rs` and its `test_verify.rs`.

// The fixtures module is shared with `cms_crate_tests.rs`, which uses all of it.
#[allow(dead_code)]
mod common;

use attest::crypto::ak::{Ak, AkSigner};
use attest::crypto::key_resolver::{KeyIdResolver, PinnedKeyResolver, ResolvedKey};
use attest::crypto::x509::{Certificate, SubjectPublicKey, TrustedKeysAndCerts};
use attest::formats::pkixattest_cms::{
    EvidenceValidationError as Invalid, PkixAttestError, PkixEvidence, PkixEvidenceBuilder, SignatureStatus,
    SignerIdentifier, Unverified, VerificationReport,
};
use attest::formats::{EvidenceFormat, FormatError};
use attest::{Signer, SigningKey};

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

fn subject_key_identifier(certificate: &Certificate) -> Vec<u8> {
    use der::Decode;
    let certificate = x509_cert::Certificate::from_der(certificate.der()).unwrap();
    let extension = certificate.tbs_certificate.get::<x509_cert::ext::pkix::SubjectKeyIdentifier>().unwrap();
    extension.unwrap().1 .0.into_bytes()
}

/// The `sid` forms that `cms_crate_tests.rs` doesn't cover: those with a key ID, which for a certified AK is its
/// certificate's Subject Key Identifier. Also, `certificates` holds each certificate once.
#[test]
fn a_key_id_is_the_subject_key_identifier() {
    let (key, certificate) = common::ecdsa_ak();
    let identifier = subject_key_identifier(&certificate);
    let chain = vec![common::int_ca(), common::int_ca(), certificate.clone()];
    let certified = AkSigner::from_certificate(certificate, chain);
    let uncertified = AkSigner::from_spki(key.subject_public_key_info_der().unwrap());

    for (signer, key_id, certificates) in [(certified, identifier, 2), (uncertified, b"kid".to_vec(), 0)] {
        let mut builder = builder();
        builder.add_signer(signer.with_key_id(key_id.clone()).with_key(&key)).unwrap();
        let der = builder.sign().unwrap().to_der().unwrap();
        let evidence = PkixEvidence::from_der(&der, None, None).unwrap();
        // `subjectKeyIdentifier [0] IMPLICIT OCTET STRING`, so a `SignerInfo` of version 3.
        let sid = &evidence.signer_info().unwrap().sid;
        assert!(matches!(sid, SignerIdentifier::SubjectKeyIdentifier(id) if id.as_ref() == key_id));
        assert_eq!(evidence.certificates().len(), certificates);
    }
}

#[test]
fn a_certified_ak_takes_no_key_id_but_its_subject_key_identifier() {
    let (_, certificate) = common::ecdsa_ak();
    let signer = AkSigner::from_certificate(certificate, Vec::new()).with_key_id(b"kid".to_vec());
    assert_invalid(builder().add_signer(signer), Invalid::SignerKeyIdMismatch);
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

// ---- verification --------------------------------------------------------------------------

/// The report of verifying `evidence` against `trust_anchors`, whether it passes or not.
fn report_of(
    evidence: PkixEvidence<'static, Unverified>,
    trust_anchors: &[Certificate],
    resolver: Option<&KeyIdResolver>,
) -> VerificationReport {
    let trust = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &[], trust_anchors };
    match evidence.verify(&trust, resolver, common::TIME) {
        Ok(verified) => verified.report().clone(),
        Err(failed) => failed.report,
    }
}

fn assert_status(report: &VerificationReport, status: SignatureStatus, message: &str) {
    assert_eq!(report.signature.status, status, "{report:?}");
    let actual = report.signature.status_msg.as_deref().unwrap_or_default();
    assert!(actual.contains(message), "{report:?}");
}

fn signed_by(key: &SigningKey, signer: AkSigner<'_>) -> PkixEvidence<'static, Unverified> {
    let mut builder = builder();
    builder.add_signer(signer.with_key(key)).unwrap();
    builder.sign().unwrap()
}

/// Signed Evidence of the fixture ECDSA AK, certified, with the given intermediates.
fn certified_evidence(chain: Vec<Certificate>) -> PkixEvidence<'static, Unverified> {
    let (key, certificate) = common::ecdsa_ak();
    signed_by(&key, AkSigner::from_certificate(certificate, chain))
}

#[test]
fn verified_evidence_gives_the_claims_and_keeps_them_when_reverification_fails() {
    let der = certified_evidence(vec![common::int_ca()]).to_der().unwrap();
    let root = [common::root_ca()];
    let trust = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &[], trust_anchors: &root };
    // A certified signer never calls the resolver.
    let resolver = |_: &[u8]| -> Option<ResolvedKey> { panic!("the resolver was called") };
    let evidence = PkixEvidence::from_der(&der, None, None).unwrap();
    let verified = evidence.verify(&trust, Some(&resolver), common::TIME).unwrap();

    let report = verified.report().clone();
    assert_eq!(report.time, common::TIME);
    assert_eq!(report.signature.status, SignatureStatus::Ok);
    assert_eq!(report.signature.signer.as_deref(), Some("CN=Test Attester"));
    assert_eq!(report.signature.trust_anchor.as_deref(), Some("CN=Test Root CA"));
    assert_eq!(&verified.elements(), builder().elements());

    let no_trust = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &[], trust_anchors: &[] };
    let failed = verified.verify(&no_trust, None, common::TIME).unwrap_err();
    assert_eq!(failed.report.signature.status, SignatureStatus::ValidButUntrusted);
    assert_eq!(failed.evidence.report(), &report);
    assert_eq!(failed.evidence.into_unverified().to_der().unwrap(), der);
}

#[test]
fn content_changed_after_signing_does_not_match_the_message_digest() {
    let mut der = certified_evidence(vec![common::int_ca()]).to_der().unwrap();
    let vendor = der.windows(4).position(|window| window == b"Acme").unwrap();
    der[vendor] = b'a';
    let evidence = PkixEvidence::from_der(&der, None, None).unwrap();
    let report = report_of(evidence, &[common::root_ca()], None);
    assert_status(&report, SignatureStatus::InvalidSignature, "message-digest");
}

#[test]
fn without_its_intermediate_an_ak_does_not_chain_to_the_root() {
    let report = report_of(certified_evidence(Vec::new()), &[common::root_ca()], None);
    assert_status(&report, SignatureStatus::ValidButUntrusted, "Path validation failed");
}

#[test]
fn an_ak_certificate_without_the_attestation_eku_is_unacceptable() {
    let key = common::key(attest::SigningAlg::Ecdsa(256), include_str!("fixtures/ak-no-eku.key"));
    let certificate = common::certificate(include_str!("fixtures/ak-no-eku.crt"));
    let evidence = signed_by(&key, AkSigner::from_certificate(certificate, vec![common::int_ca()]));
    let report = report_of(evidence, &[common::root_ca()], None);
    assert_status(&report, SignatureStatus::Malformed, "Extended Key Usage is absent");
}

#[test]
fn an_uncertified_signer_needs_a_resolver_that_knows_it() {
    let (key, spki) = common::uncertified_ak();
    let evidence = signed_by(&key, AkSigner::from_spki(spki.clone()));

    let pinned = PinnedKeyResolver::new(&[common::public_key(&spki)]);
    let resolver = move |key_id: &[u8]| pinned.resolve(key_id);
    let report = report_of(evidence.clone(), &[], Some(&resolver));
    assert_status(&report, SignatureStatus::Ok, "resolved from key ID");
    assert_eq!(report.signature.signer, None);

    let report = report_of(evidence.clone(), &[], Some(&|_: &[u8]| None));
    assert_status(&report, SignatureStatus::ValidButUntrusted, "No trusted key");

    let report = report_of(evidence.clone(), &[], None);
    assert_status(&report, SignatureStatus::Malformed, "no key ID resolver was provided");

    // SEQUENCE { SEQUENCE { OID 1.2.3.4 }, BIT STRING 0x00 }
    let unsupported = [0x30, 0x0b, 0x30, 0x05, 0x06, 0x03, 0x2a, 0x03, 0x04, 0x03, 0x02, 0x00, 0x00];
    let resolver = move |_: &[u8]| Some(ResolvedKey::Uncertified(unsupported.to_vec()));
    let report = report_of(evidence, &[], Some(&resolver));
    assert_status(&report, SignatureStatus::Unsupported, "uses an unsupported algorithm");
}

/// The report of verifying `evidence` with only these pinned AK keys: no trust anchor and no resolver.
fn report_with_pinned_key(evidence: PkixEvidence<'static, Unverified>, spki_der: &[u8]) -> VerificationReport {
    let keys = [SubjectPublicKey { spki_der: spki_der.to_vec(), public_key: common::public_key(spki_der) }];
    let trust = TrustedKeysAndCerts { ak_keys: &keys, ak_certificates: &[], trust_anchors: &[] };
    match evidence.verify(&trust, None, common::TIME) {
        Ok(verified) => verified.report().clone(),
        Err(failed) => failed.report,
    }
}

#[test]
fn a_pinned_ak_key_needs_no_path_but_its_certificate_must_still_be_an_ak_certificate() {
    let (_, certificate) = common::ecdsa_ak();
    let spki = certificate.subject_public_key_info_der().unwrap();
    let report = report_with_pinned_key(certified_evidence(Vec::new()), &spki);
    assert_status(&report, SignatureStatus::Ok, "explicitly-trusted AK");
    assert_eq!((report.signature.signer, report.signature.trust_anchor), (None, None));

    let key = common::key(attest::SigningAlg::Ecdsa(256), include_str!("fixtures/ak-no-eku.key"));
    let certificate = common::certificate(include_str!("fixtures/ak-no-eku.crt"));
    let spki = certificate.subject_public_key_info_der().unwrap();
    let evidence = signed_by(&key, AkSigner::from_certificate(certificate, Vec::new()));
    let report = report_with_pinned_key(evidence, &spki);
    assert_status(&report, SignatureStatus::Malformed, "Extended Key Usage is absent");
}

#[test]
fn a_pinned_ak_key_verifies_an_uncertified_signer_by_its_derived_key_id() {
    let (key, spki) = common::uncertified_ak();
    let evidence = signed_by(&key, AkSigner::from_spki(spki.clone()));
    let report = report_with_pinned_key(evidence.clone(), &spki);
    assert_status(&report, SignatureStatus::Ok, "explicitly-trusted AK");

    let (_, other) = common::uncertified_rsa_ak(3072);
    let report = report_with_pinned_key(evidence, &other);
    assert_status(&report, SignatureStatus::ValidButUntrusted, "No trusted key");
}

#[test]
fn a_pending_signer_is_reported_as_pending() {
    let (_, certificate) = common::ecdsa_ak();
    let mut builder = builder();
    builder.add_signer(AkSigner::from_certificate(certificate, Vec::new())).unwrap();
    let report = report_of(builder.sign().unwrap(), &[common::root_ca()], None);
    assert_eq!(report.signature.status, SignatureStatus::Pending);
}

#[test]
fn an_unsupported_signature_algorithm_is_unsupported_but_a_bad_signature_is_invalid() {
    let (key, certificate) = common::ecdsa_ak();
    // SEQUENCE { OID 1.2.3.4 }
    let unknown = vec![0x30, 0x05, 0x06, 0x03, 0x2a, 0x03, 0x04];
    for (algorithm, status) in [
        (unknown, SignatureStatus::Unsupported),
        (key.algorithm_identifier_der(), SignatureStatus::InvalidSignature),
    ] {
        let mut builder = builder();
        builder.add_signer(AkSigner::from_certificate(certificate.clone(), vec![common::int_ca()])).unwrap();
        let mut evidence = builder.sign().unwrap();
        let ak = evidence.pending_signers().remove(0);
        evidence.add_external_signature(&ak, &algorithm, &[0x5a; 8]).unwrap();
        assert_eq!(report_of(evidence, &[common::root_ca()], None).signature.status, status);
    }
}

/// The hash of an RSA-PSS signature need not be the one that goes with the key size: an external signer may use
/// another. Here `digestAlgorithm` and `message-digest` are SHA-384, for the 3072-bit key, and the signature's hash
/// is SHA-512.
#[test]
fn an_rsa_pss_signature_with_another_hash_than_the_key_size_gives_verifies() {
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::signature::{RandomizedSigner, SignatureEncoding};

    let (_, spki) = common::uncertified_rsa_ak(3072);
    let mut builder = builder();
    builder.add_signer(AkSigner::from_spki(spki.clone())).unwrap();
    let mut evidence = builder.sign().unwrap();

    let private_key =
        rsa::RsaPrivateKey::from_pkcs8_der(&common::pem_der(include_str!("fixtures/ak-rsa3072.key"))).unwrap();
    let signature = rsa::pss::SigningKey::<sha2::Sha512>::new(private_key)
        .sign_with_rng(&mut rand_core::OsRng, &evidence.to_be_signed().unwrap())
        .to_vec();
    // RSASSA-PSS with SHA-512, MGF1 with SHA-512 and a salt of 64 bytes.
    let algorithm = attest::codecs::hex::decode(
        "304106092a864886f70d01010a3034a00f300d06096086480165030402030500a11c301a06092a864886f70d010108300d0609\
         6086480165030402030500a203020140",
    )
    .unwrap();
    let ak = evidence.pending_signers().remove(0);
    evidence.add_external_signature(&ak, &algorithm, &signature).unwrap();

    let pinned = PinnedKeyResolver::new(&[common::public_key(&spki)]);
    let resolver = move |key_id: &[u8]| pinned.resolve(key_id);
    assert_eq!(report_of(evidence, &[], Some(&resolver)).signature.status, SignatureStatus::Ok);
}

/// What a lenient decode accepted is in the report.
#[cfg(feature = "allow_lenient_parsing")]
#[test]
fn the_report_says_how_the_evidence_was_decoded() {
    use attest::formats::pkixattest_cms::known_claims::ClaimConfig;
    use attest::formats::pkixattest_cms::{oids, ClaimValueType};
    use attest::formats::{ClaimValue, Strictness};

    let unknown = rasn::prelude::Oid::new(&[1u32, 3, 6, 1, 4, 1, 32473, 1]).unwrap().to_owned();
    let element = oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone();
    let config = ClaimConfig::new("serial", unknown, element, ClaimValueType::Utf8String, false);
    let (key, certificate) = common::ecdsa_ak();
    let mut builder = builder();
    builder.add_claim_by_config(&config, Some(ClaimValue::String("SN-1".into())), false).unwrap();
    builder.add_signer(AkSigner::from_certificate(certificate, vec![common::int_ca()]).with_key(&key)).unwrap();
    let der = builder.sign().unwrap().to_der().unwrap();

    let evidence = PkixEvidence::from_der_with(&der, Strictness::Lenient, None, None).unwrap();
    let ignored = evidence.unrecognized().to_vec();
    let report = report_of(evidence, &[common::root_ca()], None);
    assert_eq!(report.strictness, Strictness::Lenient);
    assert_eq!(report.ignored, ignored);
    assert_eq!(report.ignored.len(), 1);
}
