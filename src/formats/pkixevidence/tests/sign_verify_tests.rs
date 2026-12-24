//! Signing and verification, through the public API: the signer's states, the `sid` forms, the
//! signed output's PEM form, and what verification accepts and rejects. The round trips per
//! algorithm, checked with an independent CMS implementation, are in `cms_crate_tests.rs`. Tests
//! that need to edit signed attributes or certificates are unit tests, in `verify_tests.rs`.

// The fixtures module is shared with `cms_crate_tests.rs`, which uses all of it.
#[allow(dead_code)]
mod common;

use attest::crypto::ak::AkSigner;
use attest::crypto::key_resolver::{KeyIdResolver, PinnedKeyResolver, ResolvedKey};
use attest::crypto::x509::{Certificate, SubjectPublicKey, TrustedKeysAndCerts};
use attest::formats::pkixevidence::asn1::{Attribute, SignerIdentifier};
use attest::formats::pkixevidence::{oids, CountersignatureReport, EkTrust, PkixEvidence, PkixEvidenceBuilder, PkixEvidenceVerificationReport, Unverified};
use attest::formats::pkixevidence::errors::{EvidenceValidationError as Invalid, PkixEvidenceError};
use attest::verifier::verification_report::SignatureStatus;
use attest::formats::{ClaimValue, EvidenceFormat, FormatError};
use attest::crypto::CryptoError;
use attest::{Signer, SigningAlg, SigningKey};

const JSON: &str = r#"{"platform":{"vendor":"Acme"},"key":[{"key_identifier":"k1"}]}"#;

fn builder<'ak>() -> PkixEvidenceBuilder<'static, 'ak> {
    let mut builder = PkixEvidenceBuilder::from_json_with_registries(JSON, None, None).unwrap();
    // So that what is signed is exactly what was given.
    builder.auto_add_timestamp = false;
    builder
}

fn assert_invalid<T: std::fmt::Debug>(result: Result<T, PkixEvidenceError>, expected: Invalid) {
    assert_eq!(result.unwrap_err(), PkixEvidenceError::InvalidEvidence(expected));
}

fn assert_signer_error<T: std::fmt::Debug>(result: Result<T, PkixEvidenceError>) {
    assert!(matches!(result, Err(PkixEvidenceError::Signer(_))), "{result:?}");
}

fn assert_incomplete<T: std::fmt::Debug>(result: Result<T, PkixEvidenceError>) {
    assert!(matches!(result, Err(PkixEvidenceError::Incomplete(_))), "{result:?}");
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
    let mut builder = builder();
    builder.add_signer(AkSigner::from_certificate(certificate, Vec::new())).unwrap();
    let mut evidence = builder.sign().unwrap();

    assert!(evidence.is_signature_pending());
    assert!(evidence.signer_info().is_none());
    assert_incomplete(evidence.to_der());
    assert_incomplete(evidence.to_pem());
    assert_incomplete(evidence.evidence());
    assert!(matches!(
        EvidenceFormat::encode(&evidence),
        Err(FormatError::PkixEvidenceError(PkixEvidenceError::Incomplete(_)))
    ));

    let message = evidence.to_be_signed().unwrap();
    let value = key.sign(&message).unwrap();
    let algorithm = key.algorithm_identifier_der();

    // Bad attempts leave the object unchanged.
    assert_signer_error(evidence.add_external_signature(&algorithm, &[]));
    assert_invalid(evidence.add_external_signature(&[1, 2], &value), Invalid::InvalidEncoding);
    assert!(evidence.is_signature_pending());
    assert_eq!(evidence.to_be_signed().unwrap(), message);

    evidence.add_external_signature(&algorithm, &value).unwrap();
    assert!(!evidence.is_signature_pending());
    assert_eq!(evidence.signer_info().unwrap().signature.as_ref(), value);
    // A signer can be completed only once, and there is then nothing left to sign.
    assert_signer_error(evidence.add_external_signature(&algorithm, &value));
    assert_signer_error(evidence.to_be_signed());
    assert!(PkixEvidence::from_der(&evidence.to_der().unwrap(), None, None).is_ok());
}

fn subject_key_identifier(certificate: &Certificate) -> Vec<u8> {
    use der::Decode;
    let certificate = x509_cert::Certificate::from_der(certificate.der()).unwrap();
    let extension = certificate.tbs_certificate.get::<x509_cert::ext::pkix::SubjectKeyIdentifier>().unwrap();
    extension.unwrap().1 .0.into_bytes()
}

/// The `sid` forms that `cms_crate_tests.rs` doesn't cover: those with a key ID, which for a
/// certified AK is its certificate's Subject Key Identifier. Also, `certificates` holds each
/// certificate once.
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
) -> PkixEvidenceVerificationReport {
    let trust = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &[], trust_anchors };
    match evidence.verify(&trust, resolver, None, common::TIME) {
        Ok(verified) => verified.report().clone(),
        Err(failed) => failed.report,
    }
}

fn assert_status(report: &PkixEvidenceVerificationReport, status: SignatureStatus, message: &str) {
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

/// `sign()` signs what `get_tbs()` gives, so the payload that `get_tbs()` shows is the one inside
/// the Evidence.
#[test]
fn signing_encapsulates_exactly_the_get_tbs_payload() {
    let (key, certificate) = common::ecdsa_ak();
    let mut builder = builder();
    // With a given timestamp, both come out the same however long they take.
    builder.add_claim_by_name("timestamp", ClaimValue::Time(1_763_726_400)).unwrap();
    builder.auto_add_timestamp = true;
    let tbs = builder.get_tbs().unwrap();
    builder.add_signer(AkSigner::from_certificate(certificate, Vec::new()).with_key(&key)).unwrap();
    let der = builder.sign().unwrap().to_der().unwrap();
    assert!(der.windows(tbs.len()).any(|window| window == tbs.as_slice()));
}

#[test]
fn verified_evidence_gives_the_claims_and_keeps_them_when_reverification_fails() {
    let der = certified_evidence(vec![common::int_ca()]).to_der().unwrap();
    let root = [common::root_ca()];
    let trust = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &[], trust_anchors: &root };
    // A certified signer never calls the resolver.
    let resolver = |_: &[u8]| -> Option<ResolvedKey> { panic!("the resolver was called") };
    let evidence = PkixEvidence::from_der(&der, None, None).unwrap();
    let verified = evidence.verify(&trust, Some(&resolver), None, common::TIME).unwrap();

    let report = verified.report().clone();
    assert_eq!(report.verification_time, common::TIME);
    assert_eq!(report.signature.status, SignatureStatus::Ok);
    assert_eq!(report.signature.signer.as_deref(), Some("CN=Test Attester"));
    assert_eq!(report.signature.trust_anchor.as_deref(), Some("CN=Test Root CA"));
    assert_eq!(verified.elements(), builder().elements());

    let no_trust = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &[], trust_anchors: &[] };
    let failed = verified.verify(&no_trust, None, None, common::TIME).unwrap_err();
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
fn an_expired_ak_certificate_is_untrusted() {
    let trust_anchors = [common::root_ca()];
    let trust = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &[], trust_anchors: &trust_anchors };
    let evidence = certified_evidence(vec![common::int_ca()]);
    let (_, not_after) = common::ecdsa_ak().1.validity_unix_seconds();
    let report = evidence.verify(&trust, None, None, not_after + 1).unwrap_err().report;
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
    let report = report_of(evidence.clone(), &[], Some(&resolver));
    assert_status(&report, SignatureStatus::Unsupported, "uses an unsupported algorithm");

    // SEQUENCE { SEQUENCE { OID 2.16.840.1.101.3.4.3.17 (ML-DSA-44) }, BIT STRING aa bb cc }: a
    // known algorithm, but nowhere near the right length for its public key.
    let malformed = [
        0x30, 0x13, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11, 0x03, 0x04, 0x00,
        0xaa, 0xbb, 0xcc,
    ];
    let resolver = move |_: &[u8]| Some(ResolvedKey::Uncertified(malformed.to_vec()));
    let report = report_of(evidence, &[], Some(&resolver));
    assert_status(&report, SignatureStatus::Malformed, "");
}

/// The report of verifying `evidence` with only these pinned AK keys: no trust anchor and no
/// resolver.
fn report_with_pinned_key(evidence: PkixEvidence<'static, Unverified>, spki_der: &[u8]) -> PkixEvidenceVerificationReport {
    let keys = [SubjectPublicKey { spki_der: spki_der.to_vec(), public_key: common::public_key(spki_der) }];
    let trust = TrustedKeysAndCerts { ak_keys: &keys, ak_certificates: &[], trust_anchors: &[] };
    match evidence.verify(&trust, None, None, common::TIME) {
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
    assert_eq!(report.signature.status, SignatureStatus::NoSignature);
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
        
        evidence.add_external_signature(&algorithm, &[0x5a; 8]).unwrap();
        let report = report_of(evidence, &[common::root_ca()], None);
        assert_eq!(report.signature.status, status);
        // The algorithm is named, or at least given by its OID.
        let name = if status == SignatureStatus::Unsupported {
            "Unknown (1.2.3.4)"
        } else {
            "ECDSA with SHA-256 (1.2.840.10045.4.3.2)"
        };
        assert_eq!(report.format_specific_details.algorithm.as_deref(), Some(name));
    }
}

/// ecdsa-with-SHA384, to go with a SHA-256 `digestAlgorithm`.
const ECDSA_WITH_SHA384: [u8; 12] = [0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];

#[test]
fn an_ecdsa_hash_other_than_the_digest_algorithm_is_malformed() {
    let (_, certificate) = common::ecdsa_ak();
    let mut builder = builder();
    builder.add_signer(AkSigner::from_certificate(certificate, vec![common::int_ca()])).unwrap();
    let mut evidence = builder.sign().unwrap();
    
    evidence.add_external_signature(&ECDSA_WITH_SHA384, &[0x5a; 8]).unwrap();
    let report = report_of(evidence, &[common::root_ca()], None);
    assert_status(&report, SignatureStatus::Malformed, "is not the digestAlgorithm");
}

/// Here `digestAlgorithm` and `message-digest` are SHA-384, for the 3072-bit key, and the
/// signature's hash is SHA-512.
#[test]
fn an_rsa_pss_hash_other_than_the_digest_algorithm_is_malformed() {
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
    
    evidence.add_external_signature(&algorithm, &signature).unwrap();

    let pinned = PinnedKeyResolver::new(&[common::public_key(&spki)]);
    let resolver = move |key_id: &[u8]| pinned.resolve(key_id);
    let report = report_of(evidence, &[], Some(&resolver));
    assert_status(&report, SignatureStatus::Malformed, "is not the digestAlgorithm");
}

/// What a lenient decode accepted is in the report.
#[cfg(feature = "allow_lenient_parsing")]
#[test]
fn the_report_says_how_the_evidence_was_decoded() {
    use attest::formats::pkixevidence::known_claims::ClaimConfig;
    use attest::formats::pkixevidence::{oids, ClaimValueType};
    use attest::formats::{ClaimValue, ParsingMode};

    let unknown = rasn::prelude::Oid::new(&[1u32, 3, 6, 1, 4, 1, 32473, 1]).unwrap().to_owned();
    let element = oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone();
    let config = ClaimConfig::new("serial", unknown, element, ClaimValueType::Utf8String, false);
    let mut claims = attest::formats::pkixevidence::known_claims::KnownClaimTypes::builtin();
    claims.add(config).unwrap();
    let (key, certificate) = common::ecdsa_ak();
    let mut builder = PkixEvidenceBuilder::new_with_registries(None, Some(&claims));
    builder.add_claim_by_name("serial", ClaimValue::String("SN-1".into())).unwrap();
    builder.add_signer(AkSigner::from_certificate(certificate, vec![common::int_ca()]).with_key(&key)).unwrap();
    let der = builder.sign().unwrap().to_der().unwrap();

    let evidence = PkixEvidence::from_der_with(&der, ParsingMode::Lenient, None, None).unwrap();
    let ignored = evidence.unrecognized().to_vec();
    let report = report_of(evidence, &[common::root_ca()], None);
    assert_eq!(report.parsing_mode, ParsingMode::Lenient);
    assert_eq!(report.ignored, ignored);
    assert_eq!(report.ignored.len(), 1);
}

// ---- countersignatures ---------------------------------------------------------------------

/// The `subjectKeyIdentifier` of the countersigner's certificates, as OpenSSL prints it.
const COUNTERSIGNER_KEY_ID: [u8; 20] = [
    0xc6, 0x40, 0x11, 0xe5, 0x83, 0x8a, 0x61, 0x87, 0x2f, 0xd4, 0x8c, 0x7d, 0x83, 0xa8, 0x35, 0x6f, 0x72, 0x0c,
    0x5c, 0xe9,
];

/// An extra signed attribute, as a vendor would add to say what the countersignature asserts.
fn vendor_attribute() -> Attribute {
    let oid = rasn::prelude::Oid::new(&[1u32, 3, 6, 1, 4, 1, 32473, 7]).unwrap().to_owned();
    // OCTET STRING 0xDEADBEEF
    let value = rasn::prelude::Any::new(vec![0x04, 0x04, 0xde, 0xad, 0xbe, 0xef]);
    Attribute { attr_type: oid, attr_values: rasn::prelude::SetOf::from_vec(vec![value]) }
}

/// Certified AK Evidence that the countersigner countersigned with its certificate, and its
/// intermediate.
fn countersigned() -> PkixEvidence<'static, Unverified> {
    let (ek, certificate) = common::countersigner();
    let mut evidence = certified_evidence(vec![common::int_ca()]);
    evidence.countersign(&ek, Some(&certificate), None, Some(&[&common::int_ca()]), &[vendor_attribute()]).unwrap();
    evidence
}

/// The AK trust that the certified AK of these tests passes against.
fn verify_with_ek_trust(
    evidence: PkixEvidence<'static, Unverified>,
    ek_trust: Option<&EkTrust<'_>>,
) -> PkixEvidenceVerificationReport {
    let root = [common::root_ca()];
    let trust = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &[], trust_anchors: &root };
    match evidence.verify(&trust, None, ek_trust, common::TIME) {
        Ok(verified) => verified.report().clone(),
        Err(failed) => panic!("the Evidence must pass whatever its countersignatures: {:?}", failed.report),
    }
}

/// The one countersignature of `evidence`, which passes, checked against this EK trust.
fn countersignature_of(
    evidence: PkixEvidence<'static, Unverified>,
    ek_keys: &[Vec<u8>],
    ek_certificates: &[Certificate],
    trust_anchors: &[Certificate],
) -> CountersignatureReport {
    let ek_keys: Vec<_> = ek_keys
        .iter()
        .map(|spki| SubjectPublicKey { spki_der: spki.clone(), public_key: common::public_key(spki) })
        .collect();
    let ek_trust = EkTrust { ek_keys: &ek_keys, ek_certificates, trust_anchors };
    let mut report = verify_with_ek_trust(evidence, Some(&ek_trust));
    assert_eq!(report.countersignatures.len(), 1);
    report.countersignatures.remove(0)
}

fn assert_countersignature(report: &CountersignatureReport, status: SignatureStatus, message: &str) {
    assert_eq!(report.status, status, "{report:?}");
    assert!(report.status_msg.as_deref().unwrap_or_default().contains(message), "{report:?}");
}

fn countersigner_spki() -> Vec<u8> {
    common::countersigner().1.subject_public_key_info_der().unwrap()
}

#[test]
fn without_ek_trust_countersignatures_are_listed_and_not_verified() {
    let empty = EkTrust { ek_keys: &[], ek_certificates: &[], trust_anchors: &[] };
    for ek_trust in [None, Some(&empty)] {
        let report = verify_with_ek_trust(countersigned(), ek_trust);
        assert_eq!(report.signature.status, SignatureStatus::Ok);
        let [countersignature] = &report.countersignatures[..] else { panic!("{report:?}") };
        assert_eq!(countersignature.status, SignatureStatus::NotVerified);
        assert!(countersignature.status_msg.as_deref().unwrap().contains("No EK trust was given"));
        // The EK certificate is in the Evidence and verifies the signature, so it is reported, but
        // nothing is trusted, and nothing else of the countersignature is looked at.
        assert!(countersignature.status_msg.as_deref().unwrap().contains("signature is valid under the EK certificate"));
        assert_eq!(countersignature.ek_certificate.as_deref(), Some(common::countersigner().1.der()));
        assert_eq!(countersignature.ek_spki, Some(countersigner_spki()));
        assert_eq!(countersignature.ek_identity.as_deref(), Some("CN=Test Endorser"));
        assert_eq!(countersignature.trust_anchor, None);
        assert_eq!(countersignature.format_specific_details, None);
        assert!(!serde_json::to_string(countersignature).unwrap().contains("format_specific_details"));
    }
}

#[test]
fn without_ek_trust_an_included_certificate_that_does_not_verify_the_signature_is_not_reported() {
    let (ek, certificate) = common::countersigner();
    let mut evidence = certified_evidence(vec![common::int_ca()]);
    evidence.countersign(&BadSigner(ek), Some(&certificate), None, None, &[]).unwrap();
    let report = verify_with_ek_trust(evidence, None);
    let [countersignature] = &report.countersignatures[..] else { panic!("{report:?}") };
    assert_eq!(countersignature.status, SignatureStatus::NotVerified);
    assert!(countersignature.status_msg.as_deref().unwrap().contains("signature is not valid under the EK certificate"));
    assert_eq!((&countersignature.ek_certificate, &countersignature.ek_spki), (&None, &None));
    assert_eq!(countersignature.ek_identity, None);
}

#[test]
fn without_ek_trust_a_countersigner_without_a_certificate_has_nothing_to_report() {
    let (ek, _) = common::countersigner();
    let mut evidence = certified_evidence(vec![common::int_ca()]);
    evidence.countersign(&ek, None, None, None, &[]).unwrap();
    let report = verify_with_ek_trust(evidence, None);
    let [countersignature] = &report.countersignatures[..] else { panic!("{report:?}") };
    assert_eq!(countersignature.status, SignatureStatus::NotVerified);
    assert_eq!(countersignature.status_msg.as_deref(), Some("No EK trust was given, so the countersignature was not verified"));
    assert_eq!((&countersignature.ek_certificate, &countersignature.ek_spki), (&None, &None));
}

#[test]
fn an_ek_certificate_in_the_evidence_is_validated_to_an_ek_trust_anchor() {
    let der = countersigned().to_der().unwrap();
    let evidence = PkixEvidence::from_der(&der, None, None).unwrap();
    let report = countersignature_of(evidence, &[], &[], &[common::root_ca()]);
    assert_countersignature(&report, SignatureStatus::Ok, "");
    assert_eq!(report.ek_identity.as_deref(), Some("CN=Test Endorser"));
    assert_eq!(report.trust_anchor.as_deref(), Some("CN=Test Root CA"));
    assert_eq!(report.ek_certificate.as_deref(), Some(common::countersigner().1.der()));
    assert_eq!(report.ek_spki, Some(countersigner_spki()));
    assert!(report.format_specific_details.as_ref().unwrap().attrs.contains(&vendor_attribute()));

    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["status"], "ok");
    assert_eq!(json["format_specific_details"]["attrs"][0]["oid"], "1.3.6.1.4.1.32473.7");
    // An OCTET STRING, as the base64 of its DER.
    assert_eq!(json["format_specific_details"]["attrs"][0]["values"][0], base64(&[4, 4, 0xde, 0xad, 0xbe, 0xef]));
    // The base64 of the `sid`'s DER: an IssuerAndSerialNumber, a SEQUENCE.
    let sid_der = attest::codecs::base64::decode(json["format_specific_details"]["sid"].as_str().expect("sid is a base64 string")).unwrap();
    assert_eq!(sid_der[0], 0x30);
}

#[test]
fn an_ek_certificate_from_the_ek_trust_serves_when_none_is_included() {
    let (ek, certificate) = common::countersigner();
    let mut evidence = certified_evidence(vec![common::int_ca()]);
    evidence.countersign(&ek, None, Some(&COUNTERSIGNER_KEY_ID), None, &[]).unwrap();
    let report = countersignature_of(evidence, &[], &[certificate], &[common::root_ca()]);
    assert_countersignature(&report, SignatureStatus::Ok, "");
    assert_eq!(report.ek_identity.as_deref(), Some("CN=Test Endorser"));
}

#[test]
fn a_pinned_ek_key_verifies_a_countersigner_without_a_certificate() {
    let (ek, _) = common::countersigner();
    let mut evidence = certified_evidence(vec![common::int_ca()]);
    evidence.countersign(&ek, None, None, None, &[]).unwrap();

    // Every pinned key is tried.
    let (_, other) = common::uncertified_ak();
    let report = countersignature_of(evidence.clone(), &[other.clone(), countersigner_spki()], &[], &[]);
    assert_countersignature(&report, SignatureStatus::Ok, "explicitly-trusted EK");
    assert_eq!(report.ek_spki, Some(countersigner_spki()));
    assert_eq!((report.ek_certificate, report.trust_anchor), (None, None));

    let report = countersignature_of(evidence, &[other], &[], &[]);
    assert_countersignature(&report, SignatureStatus::ValidButUntrusted, "no pinned EK key");
}

#[test]
fn a_pinned_ek_certificate_needs_no_path_but_needs_digital_signature() {
    let report = countersignature_of(countersigned(), &[countersigner_spki()], &[], &[]);
    assert_countersignature(&report, SignatureStatus::Ok, "explicitly-trusted EK");
    // The certificate is returned for the caller's policy, but nothing of it is vouched for.
    assert_eq!(report.ek_certificate.as_deref(), Some(common::countersigner().1.der()));
    assert_eq!(report.ek_identity.as_deref(), Some("explicitly-trusted EK key"));
    assert_eq!(report.trust_anchor, None);

    let (ek, _) = common::countersigner();
    let no_digital_signature = common::certificate(include_str!("fixtures/countersigner-no-ds.crt"));
    let mut evidence = certified_evidence(vec![common::int_ca()]);
    evidence.countersign(&ek, Some(&no_digital_signature), None, None, &[]).unwrap();
    let report = countersignature_of(evidence, &[countersigner_spki()], &[], &[]);
    assert_countersignature(&report, SignatureStatus::Malformed, "digitalSignature is not asserted");
}

/// A signer whose signatures don't verify.
struct BadSigner(SigningKey);

impl Signer for BadSigner {
    fn algorithm(&self) -> SigningAlg {
        self.0.algorithm()
    }
    fn algorithm_identifier_der(&self) -> Vec<u8> {
        self.0.algorithm_identifier_der()
    }
    fn subject_public_key_info_der(&self) -> Result<Vec<u8>, CryptoError> {
        self.0.subject_public_key_info_der()
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut signature = self.0.sign(message)?;
        *signature.last_mut().unwrap() ^= 1;
        Ok(signature)
    }
}

#[test]
fn a_bad_or_untrusted_countersignature_is_reported_and_the_evidence_still_passes() {
    let (ek, certificate) = common::countersigner();
    let mut evidence = certified_evidence(vec![common::int_ca()]);
    evidence.countersign(&BadSigner(ek), Some(&certificate), None, None, &[]).unwrap();
    let report = countersignature_of(evidence, &[], &[], &[common::root_ca()]);
    assert_countersignature(&report, SignatureStatus::InvalidSignature, "Signature failed to verify");

    // An EK trust anchor that the EK certificate doesn't chain to.
    let other_anchor = common::certificate(include_str!("fixtures/ak-ecdsa-selfsigned.crt"));
    let report = countersignature_of(countersigned(), &[], &[], &[other_anchor]);
    assert_countersignature(&report, SignatureStatus::ValidButUntrusted, "Path validation failed");
    assert_eq!(report.ek_certificate.as_deref(), Some(common::countersigner().1.der()));
}

/// An ECDSA P-256 key that names ecdsa-with-SHA384, while its `digestAlgorithm` is SHA-256.
struct WrongHashSigner(SigningKey);

impl Signer for WrongHashSigner {
    fn algorithm(&self) -> SigningAlg {
        self.0.algorithm()
    }
    fn algorithm_identifier_der(&self) -> Vec<u8> {
        ECDSA_WITH_SHA384.to_vec()
    }
    fn subject_public_key_info_der(&self) -> Result<Vec<u8>, CryptoError> {
        self.0.subject_public_key_info_der()
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.0.sign(message)
    }
}

#[test]
fn a_countersignature_whose_ecdsa_hash_is_not_its_digest_algorithm_is_malformed() {
    let (ek, certificate) = common::countersigner();
    let mut evidence = certified_evidence(vec![common::int_ca()]);
    evidence.countersign(&WrongHashSigner(ek), Some(&certificate), None, None, &[]).unwrap();
    let report = countersignature_of(evidence, &[], &[], &[common::root_ca()]);
    assert_countersignature(&report, SignatureStatus::Malformed, "is not the digestAlgorithm");
}

#[test]
fn ak_trust_and_ek_trust_never_stand_in_for_each_other() {
    // The EK's key, trusted as an EK, signs Evidence as an AK: there is no AK trust for it.
    let (ek, _) = common::countersigner();
    let spki = countersigner_spki();
    let evidence = signed_by(&ek, AkSigner::from_spki(spki.clone()));
    let pinned = [SubjectPublicKey { spki_der: spki.clone(), public_key: common::public_key(&spki) }];
    let ek_trust = EkTrust { ek_keys: &pinned, ek_certificates: &[], trust_anchors: &[] };
    let no_trust = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &[], trust_anchors: &[] };
    let failed = evidence.verify(&no_trust, None, Some(&ek_trust), common::TIME).unwrap_err();
    assert_ne!(failed.report.signature.status, SignatureStatus::Ok);

    // And the EK's key and certificate, trusted for AKs, don't make the countersigner trusted.
    let certificates = [common::countersigner().1, common::int_ca()];
    let root = [common::root_ca()];
    let trust = TrustedKeysAndCerts { ak_keys: &pinned, ak_certificates: &certificates, trust_anchors: &root };
    let other_anchor = [common::certificate(include_str!("fixtures/ak-ecdsa-selfsigned.crt"))];
    let ek_trust = EkTrust { ek_keys: &[], ek_certificates: &[], trust_anchors: &other_anchor };
    let verified = countersigned().verify(&trust, None, Some(&ek_trust), common::TIME).unwrap();
    assert_countersignature(&verified.report().countersignatures[0], SignatureStatus::ValidButUntrusted, "Path");
}

/// Countersigning adds to the unsigned parts only, and each certificate once.
#[test]
fn countersigning_keeps_the_ak_signature_and_earlier_countersignatures() {
    let before = certified_evidence(vec![common::int_ca()]);
    let mut evidence = countersigned();
    let (ek, certificate) = common::countersigner();
    evidence.countersign(&ek, Some(&certificate), None, Some(&[&common::int_ca()]), &[]).unwrap();
    // The AK certificate, the intermediate and the countersigner's.
    assert_eq!(evidence.certificates().len(), 3);

    let der = evidence.to_der().unwrap();
    let decoded = PkixEvidence::from_der(&der, None, None).unwrap();
    assert_eq!(decoded.signer_info(), evidence.signer_info());
    assert_eq!(decoded.signer_info().unwrap().signed_attrs, before.signer_info().unwrap().signed_attrs);
    let root = [common::root_ca()];
    let ek_trust = EkTrust { ek_keys: &[], ek_certificates: &[], trust_anchors: &root };
    let report = verify_with_ek_trust(decoded, Some(&ek_trust));
    assert_eq!(report.countersignatures.len(), 2);
    for countersignature in &report.countersignatures {
        assert_countersignature(countersignature, SignatureStatus::Ok, "");
    }
}

#[test]
fn countersign_names_the_countersigner_as_an_ak_is_named() {
    let (ek, certificate) = common::countersigner();
    let without_identifier = common::certificate(include_str!("fixtures/countersigner-no-ski.crt"));
    let evidence = certified_evidence(Vec::new());
    let sid_of = |cert: Option<&Certificate>, key_id: Option<&[u8]>| {
        let mut evidence = evidence.clone();
        evidence.countersign(&ek, cert, key_id, None, &[]).unwrap();
        let root = [common::root_ca(), common::int_ca()];
        let ek_trust = EkTrust { ek_keys: &[], ek_certificates: &[], trust_anchors: &root };
        let trust = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &[], trust_anchors: &root };
        let verified = evidence.verify(&trust, None, Some(&ek_trust), common::TIME).unwrap();
        verified.report().countersignatures[0].format_specific_details.as_ref().unwrap().sid.clone().unwrap()
    };
    let key_id = |sid: SignerIdentifier| match sid {
        SignerIdentifier::SubjectKeyIdentifier(id) => id.to_vec(),
        other => panic!("{other:?}"),
    };
    assert!(matches!(sid_of(Some(&certificate), None), SignerIdentifier::IssuerAndSerialNumber(_)));
    assert!(matches!(sid_of(Some(&without_identifier), None), SignerIdentifier::IssuerAndSerialNumber(_)));
    assert_eq!(key_id(sid_of(Some(&certificate), Some(&COUNTERSIGNER_KEY_ID))), COUNTERSIGNER_KEY_ID);
    assert_eq!(key_id(sid_of(None, None)), COUNTERSIGNER_KEY_ID);
    assert_eq!(key_id(sid_of(None, Some(b"kid"))), b"kid");

    let mut refused = evidence.clone();
    for cert in [&certificate, &without_identifier] {
        let result = refused.countersign(&ek, Some(cert), Some(b"kid"), None, &[]);
        assert_invalid(result, Invalid::SignerKeyIdMismatch);
    }
    assert_invalid(refused.countersign(&ek, None, Some(b""), None, &[]), Invalid::EmptyKeyId);
    // A certificate for another key.
    let (_, other) = common::ecdsa_ak();
    assert_signer_error(refused.countersign(&ek, Some(&other), None, None, &[]));
    assert_eq!(refused.to_der().unwrap(), evidence.to_der().unwrap());
}

#[test]
fn countersign_refuses_attributes_that_would_break_the_countersignature() {
    let (ek, _) = common::countersigner();
    let mut evidence = certified_evidence(Vec::new());
    let before = evidence.to_der().unwrap();
    for reserved in [
        &*oids::ID_CONTENT_TYPE,
        &*oids::ID_MESSAGE_DIGEST,
        &*oids::ID_AA_SIGNING_CERTIFICATE_V2,
        &*oids::ID_COUNTERSIGNATURE,
    ] {
        let attribute = Attribute { attr_type: reserved.clone(), ..vendor_attribute() };
        let result = evidence.countersign(&ek, None, None, None, &[attribute]);
        assert_invalid(result, Invalid::SignedAttributeCount);
    }
    // Two TLVs in one value.
    let two = rasn::prelude::Any::new(vec![0x05, 0x00, 0x05, 0x00]);
    let attribute = Attribute { attr_values: rasn::prelude::SetOf::from_vec(vec![two]), ..vendor_attribute() };
    assert_invalid(evidence.countersign(&ek, None, None, None, &[attribute]), Invalid::InvalidEncoding);
    assert_eq!(evidence.to_der().unwrap(), before);
}

#[test]
fn a_pending_signature_cannot_be_countersigned() {
    let (ek, _) = common::countersigner();
    let (_, certificate) = common::ecdsa_ak();
    let mut builder = builder();
    builder.add_signer(AkSigner::from_certificate(certificate, Vec::new())).unwrap();
    let mut evidence = builder.sign().unwrap();
    assert_incomplete(evidence.countersign(&ek, None, None, None, &[]));
}

/// The other countersigner key types, each with its own digest and signature algorithm.
#[test]
fn ml_dsa_and_rsa_ek_keys_countersign() {
    let (ak, spki) = common::uncertified_ak();
    let mut evidence = signed_by(&ak, AkSigner::from_spki(spki.clone()));
    let ml_dsa = attest::SigningKey::generate(attest::SigningAlg::MlDsa65).unwrap();
    let (rsa, rsa_spki) = common::uncertified_rsa_ak(3072);
    evidence.countersign(&ml_dsa, None, None, None, &[]).unwrap();
    evidence.countersign(&rsa, None, None, None, &[]).unwrap();

    let pinned = |spki_der: Vec<u8>| SubjectPublicKey { public_key: common::public_key(&spki_der), spki_der };
    let ak_keys = [pinned(spki)];
    let ek_keys = [pinned(attest::Signer::subject_public_key_info_der(&ml_dsa).unwrap()), pinned(rsa_spki)];
    let trust = TrustedKeysAndCerts { ak_keys: &ak_keys, ak_certificates: &[], trust_anchors: &[] };
    let ek_trust = EkTrust { ek_keys: &ek_keys, ek_certificates: &[], trust_anchors: &[] };
    let verified = evidence.verify(&trust, None, Some(&ek_trust), common::TIME).unwrap();
    let reports = &verified.report().countersignatures;
    assert_eq!(reports.len(), 2);
    assert!(reports.iter().all(|report| report.status == SignatureStatus::Ok), "{reports:?}");
}

#[test]
fn a_bad_countersignature_whose_sid_names_a_pinned_ek_is_an_invalid_signature() {
    // Without a certificate, the key ID alone says whose signature it claims to be: here, one
    // derived from the key.
    let bad = |key_id: &[u8]| {
        let mut evidence = certified_evidence(vec![common::int_ca()]);
        evidence.countersign(&BadSigner(common::countersigner().0), None, Some(key_id), None, &[]).unwrap();
        countersignature_of(evidence, &[countersigner_spki()], &[], &[])
    };
    assert_countersignature(&bad(&COUNTERSIGNER_KEY_ID), SignatureStatus::InvalidSignature, "failed to verify");
    // A key ID that says nothing about the key.
    assert_countersignature(&bad(b"kid"), SignatureStatus::ValidButUntrusted, "no pinned EK key");
}

// ---- formats integration --------------------------------------------------------------------

#[cfg(feature = "allow_lenient_parsing")]
#[test]
fn the_sniffer_recognizes_evidence_as_der_and_pem_but_not_a_payload() {
    use attest::formats::format_sniffer::decode_with_sniffer;
    use attest::formats::EvidenceData;

    let evidence = certified_evidence(Vec::new());
    for input in [evidence.to_der().unwrap(), evidence.to_pem().unwrap().into_bytes()] {
        assert!(matches!(decode_with_sniffer(input), Some(EvidenceData::PkixEvidence(_))));
    }

    let payload = builder().get_tbs().unwrap();
    // The unsigned payload is not Evidence.
    assert!(decode_with_sniffer(payload.clone()).is_none());
    // Nor is it in a PEM block. The library won't write one, so bc-rust does.
    let bare = bouncycastle_pkix::pem::encode("EVIDENCE", &payload).unwrap().into_bytes();
    assert!(decode_with_sniffer(bare).is_none());
}

#[test]
fn decode_as_covers_evidence_but_not_its_payload() {
    use attest::formats::{decode_as, EvidenceData, SupportedFormat};

    let signed = certified_evidence(Vec::new()).to_pem().unwrap();
    let data = decode_as(signed.as_bytes(), SupportedFormat::PkixEvidence).unwrap();
    assert!(matches!(data, EvidenceData::PkixEvidence(_)));

    let payload = builder().get_tbs().unwrap();
    assert!(decode_as(&payload, SupportedFormat::PkixEvidence).is_err());
}

fn json(text: String) -> serde_json::Value {
    serde_json::from_str(&text).unwrap()
}

#[test]
fn the_json_form_says_whether_the_evidence_was_verified() {
    let evidence = countersigned();
    let ak_certificate = base64(common::ecdsa_ak().1.der());

    let unverified = json(EvidenceFormat::to_json(&evidence).unwrap());
    assert_eq!(unverified["verified"], false);
    assert!(unverified.get("report").is_none());
    assert_eq!(unverified["PkixEvidence"]["platform"]["vendor"], "Acme");
    assert_eq!(unverified["PkixEvidence"]["key"][0]["key_identifier"], "k1");
    assert_eq!(unverified["ignored"], serde_json::json!([]));
    assert!(unverified["certificates"].as_array().unwrap().contains(&ak_certificate.into()));
    let signer_info = &unverified["signerInfo"];
    assert!(signer_info["sid"]["issuerAndSerialNumber"]["serialNumber"].is_string());
    assert_eq!(signer_info["digestAlgorithm"], "SHA-256 (2.16.840.1.101.3.4.2.1)");
    assert_eq!(signer_info["signatureAlgorithm"]["algorithm"], "ECDSA with SHA-256 (1.2.840.10045.4.3.2)");
    // content-type, message-digest and signing-certificate-v2.
    assert_eq!(signer_info["signedAttrs"].as_array().unwrap().len(), 3);
    // The profile's attributes are named, as well as given by OID.
    let oids: Vec<_> = signer_info["signedAttrs"].as_array().unwrap().iter().map(|a| a["oid"].as_str().unwrap()).collect();
    assert!(oids.contains(&"message-digest (1.2.840.113549.1.9.4)"));
    assert_eq!(signer_info["unsignedAttrs"], serde_json::json!([]));
    let countersignature = &signer_info["countersignatures"][0];
    assert_eq!(countersignature["signatureAlgorithm"]["algorithm"], "ECDSA with SHA-256 (1.2.840.10045.4.3.2)");
    // The vendor attribute's OCTET STRING, as base64 of its DER.
    let vendor = serde_json::json!({ "oid": "1.3.6.1.4.1.32473.7", "values": ["BATerb7v"] });
    assert!(countersignature["signedAttrs"].as_array().unwrap().contains(&vendor));

    // Evidence whose verification failed is as unverified as before.
    let no_trust = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &[], trust_anchors: &[] };
    let failed = evidence.verify(&no_trust, None, None, common::TIME).unwrap_err();
    assert_eq!(json(EvidenceFormat::to_json(&failed.evidence).unwrap())["verified"], false);
}

#[test]
fn verified_evidence_has_its_report_in_its_json_form() {
    let trust_anchors = [common::root_ca()];
    let trust = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &[], trust_anchors: &trust_anchors };
    let evidence = certified_evidence(vec![common::int_ca()]);
    let verified = evidence.verify(&trust, None, None, common::TIME).unwrap();

    let value = json(verified.to_json().unwrap());
    assert_eq!(value["verified"], true);
    assert_eq!(value["report"]["signature"]["status"], "ok");
    assert_eq!(value["report"]["verification_time"], common::TIME);
    assert_eq!(value["PkixEvidence"]["platform"]["vendor"], "Acme");
}

/// Signed Evidence may hold what the registries don't know, which the structured form can't name.
#[cfg(feature = "allow_lenient_parsing")]
#[test]
fn the_json_form_shows_an_unregistered_claim_by_its_oid() {
    use attest::formats::pkixevidence::known_claims::ClaimConfig;
    use attest::formats::pkixevidence::ClaimValueType;

    let claim = ClaimConfig {
        oid: rasn::prelude::Oid::new(&[1, 3, 6, 1, 4, 1, 32473, 1]).unwrap().to_owned(),
        name: "custom".into(),
        alt_names: Vec::new(),
        element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
        allow_duplicates: false,
        valuetype: ClaimValueType::Bool,
    };
    let (key, spki) = common::uncertified_ak();
    let mut claims = attest::formats::pkixevidence::known_claims::KnownClaimTypes::builtin();
    claims.add(claim).unwrap();
    let mut builder = PkixEvidenceBuilder::new_with_registries(None, Some(&claims));
    builder.add_claim_by_name("custom", attest::formats::ClaimValue::Bool(true)).unwrap();
    builder.add_claim_by_name("vendor", "Acme").unwrap();
    builder.add_signer(AkSigner::from_spki(spki).with_key(&key)).unwrap();
    let der = builder.sign().unwrap().to_der().unwrap();
    // A receiver that does not have the config shows the claim by its OID.
    let received = PkixEvidence::from_der_with(&der, attest::formats::ParsingMode::Lenient, None, None).unwrap();
    let value = json(EvidenceFormat::to_json(&received).unwrap());

    // BOOLEAN TRUE is 01 01 FF.
    assert_eq!(value["PkixEvidence"]["platform"]["1.3.6.1.4.1.32473.1"], serde_json::json!(["AQH/"]));
    assert_eq!(value["PkixEvidence"]["platform"]["vendor"], "Acme");
    assert!(value["signerInfo"]["sid"]["subjectKeyIdentifier"].is_string());
}

fn base64(bytes: &[u8]) -> String {
    attest::codecs::base64::encode(bytes)
}
