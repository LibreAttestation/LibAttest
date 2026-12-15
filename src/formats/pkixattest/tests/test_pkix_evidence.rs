//! Building, signing and encoding PKIX Evidence through the public API only.
//!
//! Moved out of `pkix_evidence.rs` so that it shows an outside caller (such as an HSM integration)
//! can do all of this without crate-private access.

use attest::crypto::x509::{create_test_ca_certificate, issue_certificate, Certificate, SubjectPublicKey, TrustedKeysAndCerts};
use attest::crypto::PublicKey;
use attest::formats::pkixattest::{
    oids, x509_extensions, Ak, AkSigner, PkixAttestError, PkixEvidenceBuilder, SignedPkixEvidence,
};
use attest::formats::{ClaimValue, EvidenceFormat, FormatError};
use attest::{Signer, SigningAlg, SigningKey};
use rasn::prelude::{ObjectIdentifier, Oid};

/// Lifetime of the test certificates: long enough for any test run. They start 5 minutes in the past.
const CERT_LIFETIME: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// Structured JSON parsed with the built-in types, as a builder that can borrow keys.
fn from_json<'k>(json: &str) -> Result<PkixEvidenceBuilder<'static, 'k>, FormatError> {
    PkixEvidenceBuilder::from_json_with_types(json, None, None)
}

/// The error is an `InvalidInput` whose message contains `expected`.
fn assert_invalid_input<T: std::fmt::Debug>(result: Result<T, PkixAttestError>, expected: &str) {
    assert!(matches!(&result, Err(PkixAttestError::InvalidInput(message)) if message.contains(expected)), "{result:?}");
}

/// The error is an `Incomplete` (a signer is still pending).
fn assert_incomplete<T: std::fmt::Debug>(result: Result<T, PkixAttestError>) {
    assert!(matches!(&result, Err(PkixAttestError::Incomplete(message)) if message.contains("signers")), "{result:?}");
}

fn signing_fixtures(dn: &str) -> (SigningKey, Certificate) {
    let ca_key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    let ca = create_test_ca_certificate(&ca_key, "CN=CA", CERT_LIFETIME).unwrap();
    let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    let cert = issue_certificate(&ca, &ca_key, dn, &key.subject_public_key_info_der().unwrap(), &x509_extensions(), CERT_LIFETIME)
        .unwrap();
    (key, cert)
}

/// A builder with one claim and no signers.
fn base_builder<'k>() -> PkixEvidenceBuilder<'static, 'k> {
    let mut pkix = PkixEvidenceBuilder::new();
    pkix.add_claim_by_name("key_identifier".to_string(), Some(ClaimValue::String("k".to_string())))
        .unwrap();
    pkix
}

/// Registers a certificate-and-key signer on `builder`, with an optional key ID.
fn add_certified<'k>(
    builder: &mut PkixEvidenceBuilder<'static, 'k>,
    key: &'k SigningKey,
    cert: &Certificate,
    key_id: Option<&[u8]>,
) -> Result<(), PkixAttestError> {
    let mut signer = AkSigner::from_certificate(cert.clone(), Vec::new()).with_key(key);
    if let Some(key_id) = key_id {
        signer = signer.with_key_id(key_id.to_vec());
    }
    builder.add_signer(signer)
}

fn spki_of(key: &SigningKey) -> Vec<u8> {
    key.subject_public_key_info_der().unwrap()
}

fn pinned(keys: &[&SigningKey]) -> Vec<SubjectPublicKey> {
    keys.iter()
        .map(|key| SubjectPublicKey { spki_der: spki_of(key), public_key: PublicKey::from_spki_der(&spki_of(key)).unwrap() })
        .collect()
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn ak_spki_claims(builder: &PkixEvidenceBuilder<'_, '_>) -> usize {
    builder
        .elements()
        .iter()
        .flat_map(|element| element.claims())
        .filter(|claim| claim.claim_type == *oids::ID_EVIDENCE_CLAIM_TRANSACTION_AK_SPKI)
        .count()
}

// ---- claims ---------------------------------------------------------------------------------

#[test]
fn test_add_claim_by_name() {
    let mut pkix = PkixEvidenceBuilder::new();
    let res = pkix.add_claim_by_name("key_identifier".to_string(), Some(ClaimValue::String("test-key".to_string())));
    assert!(res.is_ok());
    assert_eq!(pkix.elements().len(), 1);
    assert_eq!(pkix.elements()[0].claims().len(), 1);
}

#[test]
fn test_reject_duplicate_claim() {
    let mut pkix = PkixEvidenceBuilder::new();
    let res1 = pkix.add_claim_by_name("key_extractable".to_string(), Some(ClaimValue::Bool(false)));
    assert!(res1.is_ok());
    let res2 = pkix.add_claim_by_name("key_extractable".to_string(), Some(ClaimValue::Bool(true)));
    assert_invalid_input(res2, "duplicates are not allowed");
    assert_eq!(pkix.elements().len(), 1);
    assert_eq!(pkix.elements()[0].claims().len(), 1);
}

#[test]
fn test_add_claim_unknown_name() {
    let mut pkix = PkixEvidenceBuilder::new();
    let res = pkix.add_claim_by_name("nonexistent_claim".to_string(), None);
    assert!(matches!(res, Err(PkixAttestError::ClaimTypeUnknown(message)) if message.contains("claim type is not known")));
}

#[test]
fn test_add_claim_various_claim_values() {
    let mut pkix = PkixEvidenceBuilder::new();
    assert!(pkix.add_claim_by_name("key_extractable".to_string(), Some(ClaimValue::Bool(false))).is_ok());
    assert!(pkix.add_claim_by_name("key_expiry".to_string(), Some(ClaimValue::Time(1700000000))).is_ok());
    assert!(pkix.add_claim_by_name("key_device_bound".to_string(), Some(ClaimValue::Bool(true))).is_ok());
}

#[test]
fn test_add_claim_by_oid() {
    let mut pkix = PkixEvidenceBuilder::new();
    let res = pkix.add_claim_by_oid(&oids::ID_EVIDENCE_CLAIM_KEY_IDENTIFIER, Some(ClaimValue::String("my-key".to_string())));
    assert!(res.is_ok());
    assert_eq!(pkix.elements().len(), 1);
    assert_eq!(pkix.elements()[0].claims().len(), 1);
}

// ---- JSON -----------------------------------------------------------------------------------

#[test]
fn test_from_json() {
    let pkix = from_json(
        r#"{ "platform": { "hwmodel": "eA==" },
             "transaction": { "nonce": "AAEC" },
             "key": [ { "key_identifier": "a" }, { "key_identifier": "b" } ] }"#,
    )
    .unwrap();
    assert_eq!(pkix.elements().len(), 4); // platform, transaction, 2 keys
    assert!(pkix.has_claim(&oids::ID_EVIDENCE_CLAIM_TRANSACTION_NONCE));
    assert!(!pkix.has_claim(&oids::ID_EVIDENCE_CLAIM_KEY_SPKI));
}

#[test]
fn test_from_json_is_strict() {
    assert!(from_json(r#"{ "bogus": {} }"#).is_err());
    assert!(from_json(r#"{ "key": [ { "no_such_claim": "x" } ] }"#).is_err());
    assert!(from_json("not json").is_err());
}

#[test]
fn evidence_format_json_round_trip() {
    let json = r#"{"platform":{"vendor":"Acme"},"key":[{"key_identifier":"1","key_extractable":false},{"key_identifier":"2"}]}"#;

    let builder = <PkixEvidenceBuilder<'static, 'static> as EvidenceFormat>::from_json(json).unwrap();
    let out = builder.to_json().unwrap();
    let a: serde_json::Value = serde_json::from_str(json).unwrap();
    let b: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(a, b);

    // Signed Evidence is not built from JSON.
    assert!(<SignedPkixEvidence<'static> as EvidenceFormat>::from_json(json).is_err());

    assert!(!<PkixEvidenceBuilder<'static, 'static> as EvidenceFormat>::x509_ak_extensions().extended_key_usage.is_empty());
    assert!(<PkixEvidenceBuilder<'static, 'static> as EvidenceFormat>::from_json("{\"bogus\":{}}").is_err());
}

#[test]
fn from_json_base64_decodes_bytes_claims() {
    let pkix = from_json(r#"{ "transaction": { "nonce": "AAEC" } }"#).unwrap();
    let claim = &pkix.elements()[0].claims()[0];
    assert_eq!(claim.value.as_bytes(), [0x04, 0x03, 0x00, 0x01, 0x02]); // OCTET STRING 00 01 02
    assert!(from_json(r#"{ "transaction": { "nonce": "!!!" } }"#).is_err());
}

#[test]
fn from_json_parses_time_claims() {
    // Integer seconds and RFC 3339 are equivalent.
    let a = from_json(r#"{ "transaction": { "timestamp": 1763726400 } }"#).unwrap();
    let b = from_json(r#"{ "transaction": { "timestamp": "2025-11-21T12:00:00Z" } }"#).unwrap();
    let c = from_json(r#"{ "transaction": { "timestamp": "2025-11-21T07:00:00-05:00" } }"#).unwrap();
    assert_eq!(a.elements(), b.elements());
    assert_eq!(a.elements(), c.elements());
    // The "iat" alias works too.
    assert!(from_json(r#"{ "transaction": { "iat": 1763726400 } }"#).is_ok());

    // to_json writes integer seconds, which round-trips.
    let out = EvidenceFormat::to_json(&a).unwrap();
    assert_eq!(out, r#"{"transaction":{"timestamp":1763726400}}"#);
    let again = from_json(&out).unwrap();
    assert_eq!(again.elements(), a.elements());

    for bad in [
        r#"{ "transaction": { "timestamp": -1 } }"#,
        r#"{ "transaction": { "timestamp": 1.5 } }"#,
        r#"{ "transaction": { "timestamp": "yesterday" } }"#,
        r#"{ "transaction": { "timestamp": "1969-12-31T23:59:59Z" } }"#,
        r#"{ "transaction": { "timestamp": true } }"#,
    ] {
        assert!(from_json(bad).is_err(), "{bad}");
    }
}

#[test]
fn key_purpose_takes_capability_names_asn1_names_and_dotted_oids() {
    let sign_dotted = oids::ID_EVIDENCE_KEY_CAPABILITY_SIGN.to_string();
    let json = format!(
        r#"{{ "key": [ {{ "key_identifier": "k",
             "key_purpose": ["sign", "VERIFY", "id-evidence-key-capability-derive", "{sign_dotted}", "1.2.3.4"] }} ] }}"#
    );
    let builder = from_json(&json).unwrap();

    // What went on the wire: the capability OIDs, plus the custom one the draft allows.
    let claim = builder.elements()[0]
        .claims()
        .iter()
        .find(|c| c.claim_type == *oids::ID_EVIDENCE_CLAIM_KEY_PURPOSE)
        .unwrap();
    let purposes: Vec<ObjectIdentifier> = rasn::der::decode(claim.value.as_bytes()).unwrap();
    let expected = [
        oids::ID_EVIDENCE_KEY_CAPABILITY_SIGN.clone(),
        oids::ID_EVIDENCE_KEY_CAPABILITY_VERIFY.clone(),
        oids::ID_EVIDENCE_KEY_CAPABILITY_DERIVE.clone(),
        oids::ID_EVIDENCE_KEY_CAPABILITY_SIGN.clone(),
        Oid::new(&[1, 2, 3, 4]).unwrap().to_owned(),
    ];
    assert_eq!(purposes, expected);

    // On the way out the draft's names are used, and OIDs the draft does not define stay dotted.
    let out: serde_json::Value = serde_json::from_str(&EvidenceFormat::to_json(&builder).unwrap()).unwrap();
    assert_eq!(out["key"][0]["key_purpose"], serde_json::json!(["sign", "verify", "derive", "sign", "1.2.3.4"]));

    // ... and what comes out can be read back to the same evidence.
    let again = from_json(&EvidenceFormat::to_json(&builder).unwrap()).unwrap();
    assert_eq!(again.elements(), builder.elements());
}

#[test]
fn key_purpose_rejects_unknown_names_and_non_strings() {
    for bad in [
        r#"{ "key": [ { "key_identifier": "k", "key_purpose": ["not-a-capability"] } ] }"#,
        r#"{ "key": [ { "key_identifier": "k", "key_purpose": ["CKA_SIGN"] } ] }"#,
        r#"{ "key": [ { "key_identifier": "k", "key_purpose": [4] } ] }"#,
        r#"{ "key": [ { "key_identifier": "k", "key_purpose": "sign" } ] }"#,
    ] {
        assert!(from_json(bad).is_err(), "{bad}");
    }
    // An empty list is a valid, empty SEQUENCE OF.
    assert!(from_json(r#"{ "key": [ { "key_identifier": "k", "key_purpose": [] } ] }"#).is_ok());
}

// ---- signing --------------------------------------------------------------------------------

#[test]
fn test_add_signer_rejects_bad_signers_and_leaves_the_builder_unchanged() {
    let (k1, c1) = signing_fixtures("CN=AK");
    let (k2, c2) = signing_fixtures("CN=Different");

    let mut builder = base_builder();
    add_certified(&mut builder, &k1, &c1, Some(b"id1")).unwrap();
    let before = builder.to_tbs_evidence().unwrap();

    let rejections = [
        // A second certificate with a different subject DN.
        (AkSigner::from_certificate(c2.clone(), Vec::new()).with_key(&k2), "subjects of all AK certificates"),
        // A key that does not match the certificate.
        (
            AkSigner::from_certificate(c1.clone(), Vec::new()).with_key(&k2),
            "certificate's public key does not match",
        ),
        // The same SPKI twice.
        (AkSigner::from_spki(spki_of(&k1)).with_key(&k1), "already the value of an ak-spki claim"),
        // A key that does not match the SPKI.
        (AkSigner::from_spki(spki_of(&k2)).with_key(&k1), "signing key does not match"),
        (AkSigner::from_spki(spki_of(&k2)).with_key_id(Vec::new()), "key ID must not be empty"),
        (AkSigner::from_spki(vec![1, 2, 3]), "claim value is not valid"),
    ];
    for (signer, expected) in rejections {
        assert_invalid_input(builder.add_signer(signer), expected);
        assert_eq!(builder.to_tbs_evidence().unwrap(), before, "a failed add_signer leaves the builder unchanged");
    }
    assert_eq!(ak_spki_claims(&builder), 1);
}

#[test]
fn test_sign_requires_a_signer() {
    assert_invalid_input(base_builder().sign().map(|_| ()), "No signers are registered");
}

#[test]
fn test_two_signers_give_two_ak_spki_claims_and_two_valid_signatures() {
    let (k1, c1) = signing_fixtures("CN=AK");
    let (k2, c2) = signing_fixtures("CN=AK");
    let mut builder = base_builder();
    add_certified(&mut builder, &k1, &c1, None).unwrap();
    builder.add_signer(AkSigner::from_certificate(c2.clone(), Vec::new()).with_key(&k2)).unwrap();
    let signed = builder.sign().unwrap();

    let spkis: Vec<_> = signed
        .elements()
        .iter()
        .flat_map(|element| element.claims().to_vec())
        .filter(|claim| claim.claim_type == *oids::ID_EVIDENCE_CLAIM_TRANSACTION_AK_SPKI)
        .map(|claim| claim.value.as_bytes().to_vec())
        .collect();
    assert_eq!(spkis, vec![spki_of(&k1), spki_of(&k2)]);

    assert!(signed.pending_signers().is_empty());
    assert_eq!(signed.signature_count(), 2);
    // Both signatures verify, each under its own (pinned) key.
    let keys = pinned(&[&k1, &k2]);
    let trust = TrustedKeysAndCerts { ak_keys: &keys, ak_certificates: &[], trust_anchors: &[] };
    let (passed, reports) = signed.verify(&trust, None, now());
    assert!(passed, "{reports:?}");
    assert_eq!(reports.len(), 2);
    assert!(signed.encode().is_ok());
}

#[test]
fn test_add_signer_collides_with_ak_spki_claims_from_other_sources() {
    let (key, _) = signing_fixtures("CN=AK");
    let spki = spki_of(&key);

    let mut by_name = base_builder();
    by_name
        .add_claim_by_name(
            "ak-spki".to_string(),
            Some(ClaimValue::String(attest::codecs::base64::encode(&spki))),
        )
        .unwrap();
    let before = by_name.to_tbs_evidence().unwrap();
    assert_invalid_input(
        by_name.add_signer(AkSigner::from_spki(spki.clone()).with_key(&key)),
        "already the value of an ak-spki claim",
    );
    assert_eq!(by_name.to_tbs_evidence().unwrap(), before);

    let mut by_oid = base_builder();
    by_oid
        .add_claim_by_oid(&oids::ID_EVIDENCE_CLAIM_TRANSACTION_AK_SPKI, Some(ClaimValue::Bytes(spki.clone())))
        .unwrap();
    let before = by_oid.to_tbs_evidence().unwrap();
    assert_invalid_input(by_oid.add_signer(AkSigner::from_spki(spki)), "already the value of an ak-spki claim");
    assert_eq!(by_oid.to_tbs_evidence().unwrap(), before);
}

#[test]
fn test_signer_identifier_forms() {
    let (key, _) = signing_fixtures("CN=AK");
    let (key2, _) = signing_fixtures("CN=AK");
    let (key3, cert3) = signing_fixtures("CN=AK");
    let mut builder = base_builder();
    builder.add_signer(AkSigner::from_spki(spki_of(&key)).with_key(&key)).unwrap();
    builder.add_signer(AkSigner::from_spki(spki_of(&key2)).with_key_id(b"kid".to_vec()).with_key(&key2)).unwrap();
    add_certified(&mut builder, &key3, &cert3, None).unwrap();
    let evidence = builder.sign().unwrap().evidence().unwrap();
    assert!(evidence.signatures[0].sid.subject_public_key_info.is_some());
    assert!(evidence.signatures[1].sid.subject_public_key_info.is_none());
    assert_eq!(evidence.signatures[1].sid.key_id.as_ref().unwrap().as_ref(), b"kid");
    assert!(evidence.signatures[2].sid.certificate.is_some());
    assert!(evidence.signatures[2].sid.subject_public_key_info.is_none());
}

#[test]
fn test_external_signature_and_pending_signers() {
    let local = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    let external = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    let external_spki = spki_of(&external);

    // The external signer is registered first, so its block must still come first.
    let mut builder = base_builder();
    builder.add_signer(AkSigner::from_spki(external_spki.clone())).unwrap();
    builder.add_signer(AkSigner::from_spki(spki_of(&local)).with_key(&local)).unwrap();
    let mut signed = builder.sign().unwrap();

    assert_eq!(signed.pending_signers(), vec![Ak::Spki(external_spki.clone())]);
    assert_incomplete(signed.encode());
    assert_incomplete(signed.evidence());
    assert!(matches!(
        EvidenceFormat::encode(&signed),
        Err(FormatError::PkixAttestError(PkixAttestError::Incomplete(_)))
    ));

    // Every signer signs the TBS, so the external signer's message is tbs_der().
    let message = signed.tbs_der().unwrap();
    let value = external.sign(&message).unwrap();
    let algorithm = external.algorithm_identifier_der();
    let ak = Ak::Spki(external_spki.clone());

    // Bad attempts leave the object unchanged.
    let before = signed.pending_signers();
    assert_invalid_input(signed.add_external_signature(&ak, &algorithm, &[]), "empty signature");
    assert_invalid_input(signed.add_external_signature(&ak, &[1, 2], &value), "well-formed DER");
    // The local signer is not pending.
    assert_invalid_input(
        signed.add_external_signature(&Ak::Spki(spki_of(&local)), &algorithm, &value),
        "No pending signer",
    );
    // A malformed SPKI names no signer.
    assert_invalid_input(
        signed.add_external_signature(&Ak::Spki(vec![1, 2]), &algorithm, &value),
        "claim value is not valid",
    );
    assert_eq!(signed.pending_signers(), before);

    signed.add_external_signature(&ak, &algorithm, &value).unwrap();
    assert!(signed.pending_signers().is_empty());
    // A signer can be completed only once.
    assert_invalid_input(signed.add_external_signature(&ak, &algorithm, &value), "No pending signer");

    // Registration order, not arrival order.
    let first_spki = signed.signatures()[0].sid.subject_public_key_info.as_ref().unwrap();
    assert_eq!(rasn::der::encode(first_spki).unwrap(), external_spki);

    // The result encodes and the verifier accepts both signatures.
    let der = signed.encode().unwrap();
    let decoded = SignedPkixEvidence::from_der(&der, None, None).unwrap();
    let keys = pinned(&[&external, &local]);
    let trust = TrustedKeysAndCerts { ak_keys: &keys, ak_certificates: &[], trust_anchors: &[] };
    let (passed, reports) = decoded.verify(&trust, None, 0);
    assert!(passed, "{reports:?}");
    assert_eq!(reports.len(), 2);
}

#[test]
fn signed_to_json_has_tbs_element_and_signatures() {
    let json = r#"{"platform":{"hwmodel":"eA=="},"transaction":{"nonce":"AAEC"}}"#;
    let (key, cert) = signing_fixtures("CN=AK");
    let mut builder = from_json(json).unwrap();
    add_certified(&mut builder, &key, &cert, Some(b"kid")).unwrap();
    let signed = builder.sign().unwrap();

    let out: serde_json::Value = serde_json::from_str(&signed.to_json().unwrap()).unwrap();
    // The TBS is the builder's, now with the signer's ak-spki claim.
    let mut expected: serde_json::Value =
        serde_json::from_str(&EvidenceFormat::to_json(&from_json(json).unwrap()).unwrap()).unwrap();
    assert_eq!(out["TbsEvidence"]["platform"], expected["platform"]);
    assert_eq!(out["TbsEvidence"]["transaction"]["nonce"], expected["transaction"]["nonce"]);
    assert!(out["TbsEvidence"]["transaction"]["ak-spki"].is_string(), "{out}");
    expected["transaction"]["ak-spki"] = out["TbsEvidence"]["transaction"]["ak-spki"].clone();
    assert_eq!(out["TbsEvidence"], expected);
    assert_eq!(out["signatures"].as_array().unwrap().len(), 1);
    let block = &out["signatures"][0];
    assert_eq!(block["sid"]["keyId"], "a2lk"); // base64("kid")
    assert!(block["sid"]["certificate"].is_string());
    assert!(block["signatureAlgorithm"]["algorithm"].is_string());
    assert!(block["signatureValue"].is_string());

    // Signed Evidence is never read back from JSON.
    assert!(<SignedPkixEvidence<'static> as EvidenceFormat>::from_json(&signed.to_json().unwrap()).is_err());
}

#[test]
fn evidence_format_encode_decode_round_trips() {
    let json = r#"{"platform":{"vendor":"Acme"},"transaction":{"nonce":"AAEC"},"key":[{"key_identifier":"1"}]}"#;

    // Builder <-> TbsEvidence DER.
    let builder = from_json(json).unwrap();
    let tbs_der = EvidenceFormat::encode(&builder).unwrap();
    assert_eq!(tbs_der, rasn::der::encode(&builder.to_tbs_evidence().unwrap()).unwrap());
    let decoded = <PkixEvidenceBuilder<'static, 'static> as EvidenceFormat>::decode(&tbs_der).unwrap();
    assert_eq!(decoded.elements(), builder.elements());
    assert!(<PkixEvidenceBuilder<'static, 'static> as EvidenceFormat>::decode(&tbs_der[..tbs_der.len() - 1]).is_err());
    let mut trailing = tbs_der.clone();
    trailing.push(0);
    assert!(<PkixEvidenceBuilder<'static, 'static> as EvidenceFormat>::decode(&trailing).is_err());
    // Empty evidence can't be encoded.
    assert!(EvidenceFormat::encode(&PkixEvidenceBuilder::new()).is_err());

    // Signed <-> Evidence DER.
    let (key, cert) = signing_fixtures("CN=AK");
    let mut builder = from_json(json).unwrap();
    add_certified(&mut builder, &key, &cert, None).unwrap();
    let signed = builder.sign().unwrap();
    let der = EvidenceFormat::encode(&signed).unwrap();
    assert_eq!(der, signed.encode().unwrap());
    let back = <SignedPkixEvidence<'static> as EvidenceFormat>::decode(&der).unwrap();
    assert_eq!(back.signature_count(), 1);
    assert_eq!(back.elements(), signed.elements());
    assert!(<SignedPkixEvidence<'static> as EvidenceFormat>::decode(&der[..der.len() - 1]).is_err());
}

#[test]
fn pem_round_trips_signed_evidence_and_rejects_a_bare_payload() {
    use attest::formats::{decode_as, AttestationData, SupportedFormat};
    use attest::verifier::Verifier;

    let json = r#"{"platform":{"vendor":"Acme"},"key":[{"key_identifier":"1"}]}"#;
    let (key, cert) = signing_fixtures("CN=AK");
    let mut builder = from_json(json).unwrap();
    let tbs_der = EvidenceFormat::encode(&builder).unwrap();
    add_certified(&mut builder, &key, &cert, None).unwrap();
    let signed = builder.sign().unwrap();

    let pem = signed.to_pem().unwrap();
    assert!(pem.starts_with("-----BEGIN EVIDENCE-----\n") && pem.ends_with("-----END EVIDENCE-----\n"), "{pem}");
    assert_eq!(EvidenceFormat::encode_pem(&signed).unwrap(), pem);
    let back = SignedPkixEvidence::from_pem(&pem, None, None).unwrap();
    assert_eq!(back.encode().unwrap(), signed.encode().unwrap());
    assert!(matches!(
        decode_as(pem.as_bytes(), SupportedFormat::PkixAttest),
        Ok(AttestationData::SignedPkixEvidence(_))
    ));
    assert!(Verifier::new(pem.clone().into_bytes(), Some(SupportedFormat::PkixAttest)).is_ok());

    assert!(SignedPkixEvidence::from_pem(&pem.replace("EVIDENCE", "CERTIFICATE"), None, None).is_err());

    // The unsigned payload has no PEM form, and inside a PEM block it is rejected.
    assert!(matches!(EvidenceFormat::encode_pem(&from_json(json).unwrap()), Err(FormatError::InvalidEncoding(_))));
    let bare = attest::codecs::pem::encode("EVIDENCE", &tbs_der).unwrap();
    assert!(matches!(
        decode_as(bare.as_bytes(), SupportedFormat::PkixAttest),
        Err(FormatError::InvalidEncoding(message)) if message.contains("unsigned")
    ));
    assert!(Verifier::new(bare.into_bytes(), Some(SupportedFormat::PkixAttest)).is_err());
}

/// The sniffer, and `Verifier::new` with no format, which sniffs, exist only with the feature.
#[cfg(feature = "allow_lenient_parsing")]
#[test]
fn pem_is_sniffed_when_signed_and_not_when_a_bare_payload() {
    use attest::formats::format_sniffer::decode_with_sniffer;
    use attest::formats::AttestationData;
    use attest::verifier::Verifier;

    let json = r#"{"platform":{"vendor":"Acme"},"key":[{"key_identifier":"1"}]}"#;
    let (key, cert) = signing_fixtures("CN=AK");
    let mut builder = from_json(json).unwrap();
    let tbs_der = EvidenceFormat::encode(&builder).unwrap();
    add_certified(&mut builder, &key, &cert, None).unwrap();
    let pem = builder.sign().unwrap().to_pem().unwrap();

    assert!(matches!(decode_with_sniffer(pem.clone().into_bytes()), Some(AttestationData::SignedPkixEvidence(_))));
    assert!(Verifier::new(pem.into_bytes(), None).is_ok());

    let bare = attest::codecs::pem::encode("EVIDENCE", &tbs_der).unwrap();
    assert!(decode_with_sniffer(bare.clone().into_bytes()).is_none());
    assert!(Verifier::new(bare.into_bytes(), None).is_err());
}
