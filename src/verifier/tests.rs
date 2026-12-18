use crate::crypto::x509::{Certificate, create_test_ca_certificate, issue_certificate};
use crate::crypto::{Signer, SigningAlg, SigningKey};
use crate::formats::pkixattest::{AkSigner, PkixEvidenceBuilder, asn1, x509_extensions};
use crate::formats::{ClaimValue, SupportedFormat};

use crate::formats::FormatError;
use super::*;

/// Lifetime of the test certificates: long enough for any test run. They start 5 minutes in the past.
const CERT_LIFETIME: std::time::Duration = std::time::Duration::from_secs(60 * 60);

struct Ak {
    root: Certificate,
    key: SigningKey,
    certificate: Certificate,
}

fn create_ak(subject: &str) -> Ak {
    let root_key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let root = create_test_ca_certificate(&root_key, "CN=Verifier Root", CERT_LIFETIME).unwrap();
    let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let certificate = issue_certificate(
        &root,
        &root_key,
        subject,
        &key.subject_public_key_info_der().unwrap(),
        &x509_extensions(),
        CERT_LIFETIME,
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
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let (seen_in_cb, spki_in_cb) = (seen.clone(), spki.clone());
    verifier.set_key_id_resolver(move |kid| {
        seen_in_cb.lock().unwrap().push(kid.to_vec());
        Some(ResolvedKey::Uncertified(spki_in_cb.clone()))
    });
    let (passed, report) = verifier.verify();
    assert!(passed, "{report:?}");
    assert_eq!(*seen.lock().unwrap(), vec![b"kid".to_vec()]);

    // Certificate: trusted without a trust anchor, and it names the signer.
    let mut verifier = make_verifier(&evidence);
    let cert = ak.certificate.clone();
    verifier.set_key_id_resolver(move |_| Some(ResolvedKey::Certified(cert.clone())));
    let (passed, report) = verifier.verify();
    assert!(passed, "{report:?}");
    assert_eq!(report.signatures[0].signer.as_deref(), Some("CN=Verifier AK"));

    // A key ID the resolver does not know.
    let mut verifier = make_verifier(&evidence);
    verifier.set_key_id_resolver(|_| None);
    assert!(!verifier.verify().0);

    // A resolved key that did not make the signature.
    let other = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let other_spki = other.subject_public_key_info_der().unwrap();
    let mut verifier = make_verifier(&evidence);
    verifier.set_key_id_resolver(move |_| Some(ResolvedKey::Uncertified(other_spki.clone())));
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

/// DER of Evidence with a platform claim of an unknown type and an element of an unknown type. The signature
/// is a placeholder: these tests are about decoding.
fn unrecognized_evidence_der() -> Vec<u8> {
    use rasn::prelude::{Any, Integer, Oid};
    let claim_type = Oid::new(&[1, 3, 6, 1, 4, 1, 99999, 2]).unwrap().to_owned();
    let element_type = Oid::new(&[1, 3, 6, 1, 4, 1, 99999, 1]).unwrap().to_owned();
    let claim = || asn1::ReportedClaim::new(claim_type.clone(), Any::new(vec![0x01, 0x01, 0xff]));
    let platform = asn1::ReportedElement::new(
        crate::formats::pkixattest::oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
        vec![claim()],
    );
    let unknown = asn1::ReportedElement::new(element_type, vec![claim()]);
    let tbs = asn1::TbsEvidence::new(Integer::from(1), vec![platform, unknown]);
    let sid = asn1::SignerIdentifier::new(Some(vec![1].into()), None, None);
    let algorithm = rasn::der::decode(&[0x30, 0x04, 0x06, 0x02, 0x2a, 0x03]).unwrap();
    let signature = asn1::SignatureBlock::new(sid, algorithm, vec![0x55].into());
    rasn::der::encode(&asn1::Evidence::new(tbs, vec![signature], None)).unwrap()
}

#[test]
fn new_is_strict_and_rejects_unrecognized_items() {
    let result = Verifier::new(unrecognized_evidence_der(), Some(SupportedFormat::PkixAttest));
    assert!(
        matches!(&result, Err(VerifierError::Decode(FormatError::PkixAttestError(
            crate::formats::pkixattest::PkixAttestError::Unrecognized(_)
        )))),
        "{:?}",
        result.err()
    );
}

#[cfg(not(feature = "allow_lenient_parsing"))]
#[test]
fn no_format_is_an_error_without_the_sniffer() {
    let ak = create_ak("CN=Verifier AK");
    let der = rasn::der::encode(&make_evidence(&ak.key, Some(&ak.certificate), None)).unwrap();
    assert!(matches!(Verifier::new(der, None), Err(VerifierError::FormatRequired)));
}

#[cfg(feature = "allow_lenient_parsing")]
#[test]
fn no_format_is_sniffed_and_then_decoded_with_the_requested_strictness() {
    let ak = create_ak("CN=Verifier AK");
    let der = rasn::der::encode(&make_evidence(&ak.key, Some(&ak.certificate), None)).unwrap();
    assert_eq!(Verifier::new(der.clone(), None).unwrap().strictness(), Strictness::Strict);
    assert_eq!(Verifier::new_with(der, None, Strictness::Lenient).unwrap().strictness(), Strictness::Lenient);

    // The sniffer finds the format, but the requested strictness still applies to the decoding.
    assert!(Verifier::new(unrecognized_evidence_der(), None).is_err());
    assert!(Verifier::new_with(unrecognized_evidence_der(), None, Strictness::Strict).is_err());
    assert!(Verifier::new_with(unrecognized_evidence_der(), None, Strictness::StrictIgnoreUnrecognized).is_ok());

    // Plain JSON is sniffed, and then not supported.
    let json = br#"{"claims":{"hwmodel":"m"},"signature":null}"#.to_vec();
    assert!(matches!(Verifier::new(json, None), Err(VerifierError::UnsupportedFormat)));
}

#[cfg(feature = "allow_lenient_parsing")]
#[test]
fn the_report_says_how_the_evidence_was_decoded_and_what_was_ignored() {
    let ak = create_ak("CN=Verifier AK");
    let evidence = make_evidence(&ak.key, Some(&ak.certificate), None);
    let mut verifier = make_verifier(&evidence);
    verifier.add_trust_anchors(vec![ak.root]);
    let (_, report) = verifier.verify();
    assert_eq!(report.strictness, Strictness::Strict);
    assert!(report.ignored.is_empty());

    let verifier =
        Verifier::new_with(unrecognized_evidence_der(), Some(SupportedFormat::PkixAttest), Strictness::Lenient).unwrap();
    let (passed, report) = verifier.verify();
    assert!(!passed, "the placeholder signature cannot verify");
    assert_eq!(report.ignored.len(), 2);
    let json: serde_json::Value = serde_json::from_slice(&report.encode(ResultEncoding::Json).unwrap()).unwrap();
    assert_eq!(json["strictness"], "Lenient");
    assert_eq!(
        json["ignored"],
        serde_json::json!([
            {"type": "claim", "element_type": "1.3.6.1.5.5.99999.0.1", "claim_type": "1.3.6.1.4.1.99999.2"},
            {"type": "element", "element_type": "1.3.6.1.4.1.99999.1"}
        ])
    );
}

// ---- CMS Evidence ---------------------------------------------------------------------------

/// Within the validity of the fixture certificates of `pkixattest_cms` (2036).
const CMS_TIME: u64 = 2_100_000_000;

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!("../formats/pkixattest_cms/tests/fixtures/", $name))
    };
}

fn fixture_certificate(pem: &str) -> Certificate {
    crate::crypto::x509::parse_certificates(pem.as_bytes()).unwrap().remove(0)
}

fn fixture_key(pem: &str) -> SigningKey {
    let der = crate::codecs::pem::decode(pem.as_bytes()).unwrap().1;
    SigningKey::import(SigningAlg::Ecdsa(256), &der).unwrap()
}

/// CMS Evidence of the fixture ECDSA AK, countersigned by the fixture EK, which is named by its Subject Key
/// Identifier and whose certificate is not included.
fn countersigned_cms_evidence() -> Vec<u8> {
    let ak = fixture_key(fixture!("ak-ecdsa.key"));
    let mut builder = crate::formats::pkixattest_cms::PkixEvidenceBuilder::new();
    builder.add_claim_by_name("vendor".into(), Some(ClaimValue::String("Example".into()))).unwrap();
    let signer = crate::crypto::ak::AkSigner::from_certificate(
        fixture_certificate(fixture!("ak-ecdsa.crt")),
        vec![fixture_certificate(fixture!("int.crt"))],
    );
    builder.add_signer(signer.with_key(&ak)).unwrap();
    let mut evidence = builder.sign().unwrap();
    evidence.countersign(&fixture_key(fixture!("countersigner.key")), None, None, None, &[]).unwrap();
    evidence.to_der().unwrap()
}

fn cms_verifier() -> Verifier {
    let mut verifier =
        Verifier::new(countersigned_cms_evidence(), Some(SupportedFormat::PkixAttestCms)).unwrap();
    verifier.set_verification_time(CMS_TIME);
    verifier
}

#[test]
fn cms_claims_are_handed_out_only_for_evidence_that_passes() {
    let (report, data) = cms_verifier().verify_with_data();
    assert!(!report.passed());
    assert_eq!(report.signatures[0].status, SignatureStatus::ValidButUntrusted);
    assert!(data.is_none());

    let mut verifier = cms_verifier();
    verifier.add_trust_anchors(vec![fixture_certificate(fixture!("root.crt"))]);
    let (report, data) = verifier.verify_with_data();
    assert!(report.passed(), "{report:?}");
    assert_eq!(report.signatures.len(), 1);
    // Without EK trust, the countersignature is only listed.
    assert_eq!(report.countersignatures[0].status, None);
    let Some(VerifiedAttestationData::PkixEvidenceCms(evidence)) = data else { panic!("no verified Evidence") };
    assert_eq!(evidence.elements().len(), 1);
    assert_eq!(evidence.report().time, CMS_TIME);
}

#[test]
fn ek_trust_is_passed_on_to_countersignature_verification() {
    let countersignature = |configure: &dyn Fn(&mut Verifier)| {
        let mut verifier = cms_verifier();
        verifier.add_trust_anchors(vec![fixture_certificate(fixture!("root.crt"))]);
        configure(&mut verifier);
        let (passed, report) = verifier.verify();
        assert!(passed, "{report:?}");
        report.countersignatures[0].clone()
    };

    let pinned = countersignature(&|verifier| {
        let key = fixture_key(fixture!("countersigner.key"));
        verifier.add_ek_key(key.subject_public_key_info_der().unwrap()).unwrap();
    });
    assert_eq!(pinned.status, Some(SignatureStatus::Ok), "{pinned:?}");

    let certified = countersignature(&|verifier| {
        verifier.add_ek_certificates(vec![fixture_certificate(fixture!("countersigner.crt"))]);
        verifier.add_ek_trust_anchors(vec![fixture_certificate(fixture!("root.crt"))]);
    });
    assert_eq!(certified.status, Some(SignatureStatus::Ok), "{certified:?}");
    assert_eq!(certified.ek_identity.as_deref(), Some("CN=Test Endorser"));

    assert!(matches!(cms_verifier().add_ek_key(b"not a key".to_vec()), Err(VerifierError::InvalidEkKey(_))));
}

#[cfg(feature = "allow_lenient_parsing")]
#[test]
fn cms_evidence_is_sniffed_and_its_ignored_items_reported() {
    let claim = crate::formats::pkixattest_cms::known_claims::ClaimConfig {
        oid: crate::formats::pkixattest_cms::oids::parse_oid("1.3.6.1.4.1.32473.1").unwrap(),
        name: "custom".into(),
        alt_names: Vec::new(),
        element_type: crate::formats::pkixattest_cms::oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
        allow_duplicates: false,
        valuetype: crate::formats::pkixattest_cms::ClaimValueType::Bool,
    };
    let ak = fixture_key(fixture!("ak-ecdsa.key"));
    let mut builder = crate::formats::pkixattest_cms::PkixEvidenceBuilder::new();
    builder.add_claim_by_config(&claim, Some(ClaimValue::Bool(true)), false).unwrap();
    let signer = crate::crypto::ak::AkSigner::from_spki(ak.subject_public_key_info_der().unwrap());
    builder.add_signer(signer.with_key(&ak)).unwrap();
    let der = builder.sign().unwrap().to_der().unwrap();

    assert!(Verifier::new(der.clone(), None).is_err());
    let verifier = Verifier::new_with(der, None, Strictness::Lenient).unwrap();
    assert_eq!(verifier.strictness(), Strictness::Lenient);
    let (_, report) = verifier.verify();
    assert_eq!(report.strictness, Strictness::Lenient);
    assert!(matches!(&report.ignored[..], [UnrecognizedItem::Claim { .. }]), "{:?}", report.ignored);
}
