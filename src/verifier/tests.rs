use crate::crypto::x509::{Certificate, create_test_ca_certificate, issue_certificate};
use crate::crypto::ak::AkSigner;
use crate::crypto::{Signer, SigningAlg, SigningKey};
use crate::formats::pkixattest::{oids, PkixAttestError, PkixEvidenceBuilder};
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
        &<PkixEvidenceBuilder<'static, 'static>>::x509_ak_extensions(),
        CERT_LIFETIME,
    )
    .unwrap();
    Ak { root, key, certificate }
}

fn make_evidence(signer: &dyn Signer, certificate: Option<&Certificate>, key_id: Option<&[u8]>) -> Vec<u8> {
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
    builder.sign().unwrap().to_der().unwrap()
}

fn make_verifier(evidence: &[u8]) -> Verifier {
    Verifier::new(evidence.to_vec(), Some(SupportedFormat::PkixAttest)).unwrap()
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
fn pinned_ak_keys_verify_uncertified_signers() {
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
fn uncertified_signers_are_malformed_without_a_resolver_or_pinned_keys() {
    let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let (passed, report) = make_verifier(&make_evidence(&key, None, Some(b"kid"))).verify();
    assert!(!passed);
    assert_eq!(report.signatures[0].status, SignatureStatus::Malformed);
}

#[test]
fn key_id_resolver_supplies_the_key_or_certificate() {
    let ak = create_ak("CN=Verifier AK");
    let spki = ak.key.subject_public_key_info_der().unwrap();
    let key_id = ak.certificate.subject_key_identifier().unwrap().unwrap().0.as_bytes().to_vec();
    let evidence = make_evidence(&ak.key, None, Some(&key_id));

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
    assert_eq!(*seen.lock().unwrap(), vec![key_id]);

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
    let (passed, report) = verifier.verify();
    assert!(!passed);
    assert_eq!(report.signatures[0].status, SignatureStatus::InvalidSignature);
}

#[test]
fn encodes_json_results_and_rejects_other_formats() {
    let ak = create_ak("CN=Verifier AK");
    let evidence = make_evidence(&ak.key, Some(&ak.certificate), None);
    assert!(matches!(
        Verifier::new(evidence.clone(), Some(SupportedFormat::PlainJSON)),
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

/// Signed Evidence with a platform claim of an unknown type and an element of an unknown type, and the AK's SPKI.
fn unrecognized_evidence() -> (Vec<u8>, Vec<u8>) {
    use crate::formats::pkixattest::known_claims::ClaimConfig;
    use crate::formats::pkixattest::{ClaimValueType, ElementConfig, KnownElementTypes};

    let element_type = oids::parse_oid("1.3.6.1.4.1.32473.1").unwrap();
    let claim = |name: &str, element_type| {
        let oid = oids::parse_oid("1.3.6.1.4.1.32473.2").unwrap();
        ClaimConfig::new(name, oid, element_type, ClaimValueType::Bool, false)
    };
    let mut elements = KnownElementTypes::builtin();
    elements.add(ElementConfig::new("device", element_type.clone(), false)).unwrap();
    let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    let spki = key.subject_public_key_info_der().unwrap();

    let mut builder = PkixEvidenceBuilder::new_with_types(Some(&elements), None);
    for config in [claim("custom", oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone()), claim("other", element_type)] {
        builder.add_claim_by_config(&config, Some(ClaimValue::Bool(true)), false).unwrap();
    }
    builder.add_signer(AkSigner::from_spki(spki.clone()).with_key(&key)).unwrap();
    (builder.sign().unwrap().to_der().unwrap(), spki)
}

#[test]
fn new_is_strict_and_rejects_unrecognized_items() {
    let result = Verifier::new(unrecognized_evidence().0, Some(SupportedFormat::PkixAttest));
    // The first unrecognized item in document order is the error.
    assert!(
        matches!(&result, Err(VerifierError::Decode(FormatError::PkixAttestError(
            PkixAttestError::Unrecognized(UnrecognizedItem::Claim { .. })
        )))),
        "{:?}",
        result.err()
    );
}

#[cfg(not(feature = "allow_lenient_parsing"))]
#[test]
fn no_format_is_an_error_without_the_sniffer() {
    let ak = create_ak("CN=Verifier AK");
    let der = make_evidence(&ak.key, Some(&ak.certificate), None);
    assert!(matches!(Verifier::new(der, None), Err(VerifierError::FormatRequired)));
}

#[cfg(feature = "allow_lenient_parsing")]
#[test]
fn no_format_is_sniffed_and_then_decoded_with_the_requested_strictness() {
    let ak = create_ak("CN=Verifier AK");
    let der = make_evidence(&ak.key, Some(&ak.certificate), None);
    assert_eq!(Verifier::new(der.clone(), None).unwrap().strictness(), Strictness::Strict);
    assert_eq!(Verifier::new_with(der, None, Strictness::Lenient).unwrap().strictness(), Strictness::Lenient);

    // The sniffer finds the format, but the requested strictness still applies to the decoding.
    let unrecognized = unrecognized_evidence().0;
    assert!(Verifier::new(unrecognized.clone(), None).is_err());
    assert!(Verifier::new_with(unrecognized.clone(), None, Strictness::Strict).is_err());
    assert!(Verifier::new_with(unrecognized, None, Strictness::StrictIgnoreUnrecognized).is_ok());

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

    let (der, spki) = unrecognized_evidence();
    let mut verifier = Verifier::new_with(der, None, Strictness::Lenient).unwrap();
    verifier.add_ak_key(spki).unwrap();
    assert_eq!(verifier.strictness(), Strictness::Lenient);
    let (passed, report) = verifier.verify();
    assert!(passed, "{report:?}");
    let json: serde_json::Value = serde_json::from_slice(&report.encode(ResultEncoding::Json).unwrap()).unwrap();
    assert_eq!(json["strictness"], "Lenient");
    assert_eq!(
        json["ignored"],
        serde_json::json!([
            {"type": "claim", "element_type": "1.3.6.1.5.5.99999.0.1", "claim_type": "1.3.6.1.4.1.32473.2"},
            {"type": "element", "element_type": "1.3.6.1.4.1.32473.1"}
        ])
    );
}

// ---- Countersigned Evidence ---------------------------------------------------------------------------

/// Within the validity of the fixture certificates of `pkixattest` (2036).
const TEST_TIME: u64 = 2_100_000_000;

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!("../formats/pkixattest/tests/fixtures/", $name))
    };
}

fn fixture_certificate(pem: &str) -> Certificate {
    crate::crypto::x509::parse_certificates(pem.as_bytes()).unwrap().remove(0)
}

fn fixture_key(pem: &str) -> SigningKey {
    let der = crate::codecs::pem::decode(pem.as_bytes()).unwrap().1;
    SigningKey::import(SigningAlg::Ecdsa(256), &der).unwrap()
}

/// Evidence of the fixture ECDSA AK, countersigned by the fixture EK, which is named by its Subject Key
/// Identifier and whose certificate is not included.
fn countersigned_evidence() -> Vec<u8> {
    let ak = fixture_key(fixture!("ak-ecdsa.key"));
    let mut builder = crate::formats::pkixattest::PkixEvidenceBuilder::new();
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

fn countersigned_verifier() -> Verifier {
    let mut verifier =
        Verifier::new(countersigned_evidence(), Some(SupportedFormat::PkixAttest)).unwrap();
    verifier.set_verification_time(TEST_TIME);
    verifier
}

#[test]
fn claims_are_handed_out_only_for_evidence_that_passes() {
    let (report, data) = countersigned_verifier().verify_with_data();
    assert!(!report.passed());
    assert_eq!(report.signatures[0].status, SignatureStatus::ValidButUntrusted);
    assert!(data.is_none());

    let mut verifier = countersigned_verifier();
    verifier.add_trust_anchors(vec![fixture_certificate(fixture!("root.crt"))]);
    let (report, data) = verifier.verify_with_data();
    assert!(report.passed(), "{report:?}");
    assert_eq!(report.signatures.len(), 1);
    // Without EK trust, the countersignature is only listed.
    assert_eq!(report.countersignatures[0].status, None);
    let Some(VerifiedAttestationData::PkixEvidence(evidence)) = data else { panic!("no verified Evidence") };
    assert_eq!(evidence.elements().len(), 1);
    assert_eq!(evidence.report().time, TEST_TIME);
}

#[test]
fn ek_trust_is_passed_on_to_countersignature_verification() {
    let countersignature = |configure: &dyn Fn(&mut Verifier)| {
        let mut verifier = countersigned_verifier();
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

    assert!(matches!(countersigned_verifier().add_ek_key(b"not a key".to_vec()), Err(VerifierError::InvalidEkKey(_))));
}
