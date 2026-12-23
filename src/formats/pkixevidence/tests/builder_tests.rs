//! Building the Evidence payload and registering its signer, through the public API only.
//!
//! This is an integration test, so that it shows an outside caller (such as an HSM integration)
//! needs no crate-private access. Signing is tested in `sign_verify_tests.rs`.

use attest::crypto::x509::{create_test_ca_certificate, issue_certificate, Certificate};
use attest::crypto::ak::AkSigner;
use attest::formats::pkixevidence::{PkixEvidence, PkixEvidenceBuilder, Unverified};
use attest::formats::pkixevidence::errors::{EvidenceValidationError as Invalid, PkixEvidenceError};
use attest::formats::pkixevidence::oids;
use attest::formats::{ClaimValue, EvidenceFormat, FormatError};
use attest::{Signer, SigningAlg, SigningKey};
use rasn::prelude::{ObjectIdentifier, Oid};

/// Lifetime of the test certificates: long enough for any test run. They start 5 minutes in the
/// past.
const CERT_LIFETIME: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// Structured JSON parsed with the built-in types, as a builder that can borrow keys.
fn from_json<'k>(json: &str) -> Result<PkixEvidenceBuilder<'static, 'k>, FormatError> {
    PkixEvidenceBuilder::from_json_with_registries(json, None, None)
}

/// The error is `InvalidEvidence(expected)`.
fn assert_invalid<T: std::fmt::Debug>(result: Result<T, PkixEvidenceError>, expected: Invalid) {
    assert_eq!(result.unwrap_err(), PkixEvidenceError::InvalidEvidence(expected));
}

/// The error is `UnregisteredType`, naming `what`.
fn assert_unknown<T: std::fmt::Debug>(result: Result<T, PkixEvidenceError>, what: &str) {
    assert_eq!(result.unwrap_err(), PkixEvidenceError::UnregisteredType(what.to_string()));
}

fn signing_fixtures(dn: &str) -> (SigningKey, Certificate) {
    let ca_key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    let ca = create_test_ca_certificate(&ca_key, "CN=CA", CERT_LIFETIME).unwrap();
    let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    let cert = issue_certificate(&ca, &ca_key, dn, &key.subject_public_key_info_der().unwrap(), &PkixEvidence::<Unverified>::x509_ak_extensions(), CERT_LIFETIME)
        .unwrap();
    (key, cert)
}

/// A builder with one claim and no signer.
fn base_builder<'k>() -> PkixEvidenceBuilder<'static, 'k> {
    let mut pkix = PkixEvidenceBuilder::new();
    pkix.add_claim_by_name("key_identifier".to_string(), ClaimValue::String("k".to_string()))
        .unwrap();
    pkix
}

fn spki_of(key: &SigningKey) -> Vec<u8> {
    key.subject_public_key_info_der().unwrap()
}

/// The DER of the builder's payload: what a `SignedData` would encapsulate.
fn payload_der(builder: &PkixEvidenceBuilder<'_, '_>) -> Vec<u8> {
    // Without the timestamp that `get_tbs` adds, which is not in what the tests compare it to.
    let mut builder = builder.clone();
    builder.auto_add_timestamp = false;
    builder.get_tbs().unwrap()
}

// ---- claims ---------------------------------------------------------------------------------

#[test]
fn test_add_claim_by_name() {
    let mut pkix = PkixEvidenceBuilder::new();
    let res = pkix.add_claim_by_name("key_identifier".to_string(), ClaimValue::String("test-key".to_string()));
    assert!(res.is_ok());
    assert_eq!(pkix.elements().len(), 1);
    assert_eq!(pkix.elements()[0].claims().len(), 1);
}

#[test]
fn test_reject_duplicate_claim() {
    let mut pkix = PkixEvidenceBuilder::new();
    let res1 = pkix.add_claim_by_name("key_extractable".to_string(), ClaimValue::Bool(false));
    assert!(res1.is_ok());
    let res2 = pkix.add_claim_by_name("key_extractable".to_string(), ClaimValue::Bool(true));
    assert_invalid(res2, Invalid::DuplicateClaim);
    assert_eq!(pkix.elements().len(), 1);
    assert_eq!(pkix.elements()[0].claims().len(), 1);
}

#[test]
fn test_add_claim_unknown_name() {
    let mut pkix = PkixEvidenceBuilder::new();
    let res = pkix.add_claim_by_name("nonexistent_claim".to_string(), ClaimValue::Null);
    assert_unknown(res, "claim \"nonexistent_claim\"");
}

#[test]
fn test_add_claim_various_claim_values() {
    let mut pkix = PkixEvidenceBuilder::new();
    assert!(pkix.add_claim_by_name("key_extractable".to_string(), ClaimValue::Bool(false)).is_ok());
    assert!(pkix.add_claim_by_name("key_expiry".to_string(), ClaimValue::Time(1700000000)).is_ok());
    assert!(pkix.add_claim_by_name("key_device_bound".to_string(), ClaimValue::Bool(true)).is_ok());
}

#[test]
fn test_add_claim_by_oid() {
    let mut pkix = PkixEvidenceBuilder::new();
    let res = pkix.add_claim_by_oid(&oids::ID_EVIDENCE_CLAIM_KEY_IDENTIFIER, ClaimValue::String("my-key".to_string()));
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

    let builder = PkixEvidenceBuilder::from_json(json).unwrap();
    let out = builder.to_json().unwrap();
    let a: serde_json::Value = serde_json::from_str(json).unwrap();
    let b: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(a, b);

    assert!(!PkixEvidence::<Unverified>::x509_ak_extensions().extended_key_usage.is_empty());
    assert!(PkixEvidenceBuilder::from_json("{\"bogus\":{}}").is_err());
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
    let out = a.to_json().unwrap();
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
    let out: serde_json::Value = serde_json::from_str(&builder.to_json().unwrap()).unwrap();
    assert_eq!(out["key"][0]["key_purpose"], serde_json::json!(["sign", "verify", "derive", "sign", "1.2.3.4"]));

    // ... and what comes out can be read back to the same evidence.
    let again = from_json(&builder.to_json().unwrap()).unwrap();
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

// ---- the signer -----------------------------------------------------------------------------

#[test]
fn test_add_signer_rejects_bad_signers_and_leaves_the_builder_unchanged() {
    let (k1, _) = signing_fixtures("CN=AK");
    let (k2, c2) = signing_fixtures("CN=Other");

    let mut builder = base_builder();
    let before = payload_der(&builder);

    let rejections: [(AkSigner, fn(&PkixEvidenceError) -> bool); 4] = [
        // A key that does not match the certificate: the crypto layer's check.
        (AkSigner::from_certificate(c2.clone(), Vec::new()).with_key(&k1), |error| {
            matches!(error, PkixEvidenceError::Signer(message) if message.contains("certificate's public key does not match"))
        }),
        // A key that does not match the SPKI.
        (AkSigner::from_spki(spki_of(&k2)).with_key(&k1), |error| {
            *error == PkixEvidenceError::InvalidEvidence(Invalid::SignerKeyMismatch)
        }),
        (AkSigner::from_spki(spki_of(&k2)).with_key_id(Vec::new()), |error| {
            *error == PkixEvidenceError::InvalidEvidence(Invalid::EmptyKeyId)
        }),
        (AkSigner::from_spki(vec![1, 2, 3]), |error| *error == PkixEvidenceError::InvalidEvidence(Invalid::InvalidClaimValue)),
    ];
    for (signer, expected) in rejections {
        let error = builder.add_signer(signer).unwrap_err();
        assert!(expected(&error), "{error:?}");
        assert_eq!(payload_der(&builder), before);
    }

    // None of those registered a signer, so a valid one is still accepted.
    builder.add_signer(AkSigner::from_spki(spki_of(&k1)).with_key(&k1)).unwrap();
}

/// The Evidence has exactly one `SignerInfo`, so a second signer is refused, whichever AK it names.
#[test]
fn test_a_second_signer_is_rejected() {
    let (k1, c1) = signing_fixtures("CN=AK");
    let (k2, _) = signing_fixtures("CN=AK");

    let mut builder = base_builder();
    builder.add_signer(AkSigner::from_certificate(c1.clone(), Vec::new()).with_key(&k1)).unwrap();
    for second in [
        AkSigner::from_spki(spki_of(&k2)).with_key(&k2),
        // Even the same AK again.
        AkSigner::from_certificate(c1, Vec::new()).with_key(&k1),
    ] {
        assert_invalid(builder.add_signer(second), Invalid::SignerInfoCount);
    }
}

/// Registering a signer does not put the AK's SPKI, or anything else, into the payload.
#[test]
fn test_add_signer_does_not_change_the_payload() {
    let (key, cert) = signing_fixtures("CN=AK");
    let mut builder = base_builder();
    let before = payload_der(&builder);
    builder.add_signer(AkSigner::from_certificate(cert, Vec::new()).with_key(&key)).unwrap();
    assert_eq!(payload_der(&builder), before);
    assert_eq!(builder.elements().len(), 1);

    // A builder with no transaction element in its registry can still take a signer.
    let mut elements = attest::formats::pkixevidence::known_elements::KnownElementTypes::new();
    elements
        .add(attest::formats::pkixevidence::known_elements::ElementConfig::new("device", oid(&[1, 3, 6, 1, 4, 1, 99999, 1]), false))
        .unwrap();
    let mut custom = PkixEvidenceBuilder::new_with_registries(Some(&elements), None);
    custom.add_signer(AkSigner::from_spki(spki_of(&key)).with_key(&key)).unwrap();

    let mut by_name = PkixEvidenceBuilder::new();
    let spki = ClaimValue::Bytes(spki_of(&key));
    assert_unknown(by_name.add_claim_by_name("ak-spki".to_string(), spki), "claim \"ak-spki\"");
}

fn oid(arcs: &[u32]) -> ObjectIdentifier {
    Oid::new(arcs).unwrap().to_owned()
}

#[test]
fn get_tbs_is_the_payload_that_would_be_signed() {
    let json = r#"{"platform":{"vendor":"Acme"},"transaction":{"nonce":"AAEC"},"key":[{"key_identifier":"1"}]}"#;
    let mut builder = from_json(json).unwrap();
    builder.auto_add_timestamp = false;

    // Without a timestamp the result is the same every time, and the builder is unchanged.
    let tbs = builder.get_tbs().unwrap();
    assert_eq!(builder.get_tbs().unwrap(), tbs);

    // With `auto_add_timestamp` it holds the timestamp that `sign()` would add, but the builder
    // still has none.
    builder.auto_add_timestamp = true;
    let with_time = builder.get_tbs().unwrap();
    assert_ne!(with_time, tbs);
    assert!(with_time.len() > tbs.len());
    assert!(!builder.to_json().unwrap().contains("timestamp"));
    // A timestamp that was given is kept, so the output is the same every time.
    let mut given = from_json(r#"{"transaction":{"timestamp":1763726400},"key":[{"key_identifier":"1"}]}"#).unwrap();
    assert_eq!(given.get_tbs().unwrap(), given.get_tbs().unwrap());
    given.auto_add_timestamp = false;
    assert_eq!(given.get_tbs().unwrap(), given.get_tbs().unwrap());

    // Empty evidence can't be encoded, unless the timestamp that `sign()` would add makes it not
    // empty.
    let mut empty = PkixEvidenceBuilder::new();
    assert!(empty.get_tbs().is_ok());
    empty.auto_add_timestamp = false;
    assert!(empty.get_tbs().is_err());
}

// ---- reading claims -------------------------------------------------------------------------

#[test]
fn get_claim_by_name_and_oid_read_what_add_claim_by_name_added() {
    let mut builder = PkixEvidenceBuilder::new();
    builder.add_claim_by_name("vendor", "LibAttest").unwrap();
    builder.add_claim_by_name("key_extractable", ClaimValue::Bool(false)).unwrap();
    builder.add_claim_by_name("key_expiry", ClaimValue::Time(1_700_000_000)).unwrap();
    builder.add_claim_by_name("key_purpose", ClaimValue::Array(vec![ClaimValue::String("1.2.3.4".into())])).unwrap();
    let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    builder.add_claim_by_name("key_spki", ClaimValue::Bytes(spki_of(&key))).unwrap();

    let elements = builder.elements();
    let platform = elements.iter().find(|element| *element.oid() == *oids::ID_EVIDENCE_ELEMENT_PLATFORM).unwrap();
    assert_eq!(platform.get_claim_by_name("vendor").unwrap(), Some(ClaimValue::String("LibAttest".into())));
    assert_eq!(platform.get_claim_by_oid(&oids::ID_EVIDENCE_CLAIM_PLATFORM_VENDOR).unwrap(), Some(ClaimValue::String("LibAttest".into())));

    let key_element = elements.iter().find(|element| *element.oid() == *oids::ID_EVIDENCE_ELEMENT_KEY).unwrap();
    assert_eq!(key_element.get_claim_by_name("key_extractable").unwrap(), Some(ClaimValue::Bool(false)));
    assert_eq!(key_element.get_claim_by_name("key_expiry").unwrap(), Some(ClaimValue::Time(1_700_000_000)));
    assert_eq!(
        key_element.get_claim_by_name("key_purpose").unwrap(),
        Some(ClaimValue::Array(vec![ClaimValue::String("1.2.3.4".into())]))
    );
    assert_eq!(key_element.get_claim_by_name("key_spki").unwrap(), Some(ClaimValue::Bytes(spki_of(&key))));
}

#[test]
fn get_claim_is_none_when_absent_and_an_error_when_unknown() {
    let mut builder = PkixEvidenceBuilder::new();
    builder.add_claim_by_name("vendor", "LibAttest").unwrap();
    let elements = builder.elements();
    let platform = &elements[0];

    // A known claim that this element doesn't have, including one that belongs to another element.
    assert_eq!(platform.get_claim_by_name("swname").unwrap(), None);
    assert_eq!(platform.get_claim_by_name("key_identifier").unwrap(), None);
    // A name that no registry has.
    assert_unknown(platform.get_claim_by_name("nonexistent_claim"), "claim \"nonexistent_claim\"");
}

#[test]
fn get_element_by_name_and_oid_find_the_element_of_that_type() {
    let mut builder = PkixEvidenceBuilder::new();
    builder.add_claim_by_name("vendor", "LibAttest").unwrap();

    let by_name = builder.get_element_by_name("platform").unwrap().unwrap();
    let by_oid = builder.get_element_by_oid(&oids::ID_EVIDENCE_ELEMENT_PLATFORM).unwrap();
    assert_eq!(by_name.oid(), by_oid.oid());
    assert_eq!(by_name.get_claim_by_name("vendor").unwrap().unwrap().as_str(), Some("LibAttest"));

    // A known element type that the Evidence doesn't have, and a name that no registry has.
    assert!(builder.get_element_by_name("key").unwrap().is_none());
    assert!(builder.get_element_by_oid(&oids::ID_EVIDENCE_ELEMENT_KEY).is_none());
    assert_unknown(builder.get_element_by_name("nonexistent_element"), "element \"nonexistent_element\"");
}

#[test]
fn add_element_rejects_elements_the_builder_cannot_vouch_for() {
    use attest::formats::pkixevidence::known_claims::KnownClaimTypes;
    use attest::formats::pkixevidence::known_elements::KnownElementTypes;

    // An element of a type that is not in this builder's registry.
    let elements = KnownElementTypes::default();
    let claims = KnownClaimTypes::default();
    let mut empty_registry = PkixEvidenceBuilder::new_with_registries(Some(&elements), Some(&claims));
    let mut element = PkixEvidenceBuilder::new().new_element_from_string("platform".into()).unwrap();
    element.add_claim_by_name("vendor", "Acme", false).unwrap();
    assert!(matches!(empty_registry.add_element(element), Err(PkixEvidenceError::UnregisteredType(_))));

    // An element made from another builder's registries.
    let own_claims = KnownClaimTypes::builtin();
    let mut other = PkixEvidenceBuilder::new_with_registries(None, Some(&own_claims));
    let mut element = PkixEvidenceBuilder::new().new_element_from_string("platform".into()).unwrap();
    element.add_claim_by_name("vendor", "Acme", false).unwrap();
    assert!(matches!(other.add_element(element), Err(PkixEvidenceError::UnregisteredType(_))));

    // Its own is fine.
    let mut element = other.new_element_from_string("platform".into()).unwrap();
    element.add_claim_by_name("vendor", "Acme", false).unwrap();
    other.add_element(element).unwrap();
}
