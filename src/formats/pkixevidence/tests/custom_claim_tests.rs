//! Evidence built with non-builtin registries of element and claim types.
//!
//! This is an integration test, so it only uses what `attest` exports: it is also the check that
//! the registry API is complete enough to be used from outside the crate.

use attest::crypto::key_resolver::PinnedKeyResolver;
use attest::crypto::x509::TrustedKeysAndCerts;
use attest::crypto::PublicKey;
use attest::crypto::{SigningAlg, SigningKey};
use attest::formats::pkixevidence::known_claims::ClaimConfig;
use attest::formats::pkixevidence::oids;
use attest::formats::pkixevidence::{ClaimValueType, PkixEvidence, PkixEvidenceBuilder};
use attest::formats::pkixevidence::known_claims::{KnownClaimTypes};
use attest::formats::pkixevidence::known_elements::{ElementConfig, KnownElementTypes};
use attest::formats::pkixevidence::errors::{EvidenceValidationError as Invalid, PkixEvidenceError};
use attest::crypto::ak::AkSigner;
use attest::formats::{ClaimValue, FormatError};
use attest::Signer;
use rasn::prelude::{ObjectIdentifier, Oid};

/// The error is `InvalidEvidence(expected)`.
fn assert_invalid<T: std::fmt::Debug>(result: Result<T, PkixEvidenceError>, expected: Invalid) {
    assert_eq!(result.unwrap_err(), PkixEvidenceError::InvalidEvidence(expected));
}

/// The error is `UnregisteredType`, naming `what`.
fn assert_unknown<T: std::fmt::Debug>(result: Result<T, PkixEvidenceError>, what: &str) {
    assert_eq!(result.unwrap_err(), PkixEvidenceError::UnregisteredType(what.to_string()));
}

/// The error is a `RegistryConflict` whose message contains `expected`.
fn assert_registry_conflict<T: std::fmt::Debug>(result: Result<T, PkixEvidenceError>, expected: &str) {
    assert!(matches!(&result, Err(PkixEvidenceError::RegistryConflict(message)) if message.contains(expected)), "{result:?}");
}

fn oid(arcs: &[u32]) -> ObjectIdentifier {
    Oid::new(arcs).unwrap().to_owned()
}

/// The tests' own vocabulary lives under a private arc: one element type and the claims on it.
fn device() -> ObjectIdentifier {
    oid(&[1, 3, 6, 1, 4, 1, 99999, 1])
}

fn device_claim(n: u32) -> ObjectIdentifier {
    oid(&[1, 3, 6, 1, 4, 1, 99999, 1, n])
}

fn s(value: &str) -> ClaimValue {
    ClaimValue::String(value.to_string())
}

fn json_value(json: &str) -> serde_json::Value {
    serde_json::from_str(json).unwrap()
}

/// Registries started from empty, holding a `device` element and three claims for it, and nothing
/// that the library ships with.
fn from_scratch() -> (KnownElementTypes, KnownClaimTypes) {
    let mut elements = KnownElementTypes::new();
    elements.add(ElementConfig::new("device", device(), false)).unwrap();
    let mut claims = KnownClaimTypes::new();
    for config in [
        ClaimConfig::new("serial", device_claim(1), device(), ClaimValueType::Utf8String, false),
        ClaimConfig::new("battery", device_claim(2), device(), ClaimValueType::Int, false),
        ClaimConfig::new("provisioned", device_claim(3), device(), ClaimValueType::Bool, false),
    ] {
        claims.add(config).unwrap();
    }
    (elements, claims)
}

// ---- building registries -------------------------------------------------------------------

#[test]
fn a_registry_started_empty_knows_only_what_was_added() {
    let empty_elements = KnownElementTypes::new();
    let empty_claims = KnownClaimTypes::new();
    assert!(empty_elements.get_by_name("platform").is_none());
    assert!(empty_claims.get_by_name("vendor").is_none());

    let (elements, claims) = from_scratch();
    assert_eq!(elements.get_by_name("device").unwrap().oid, device());
    assert_eq!(elements.get_by_oid(&device()).unwrap().name, "device");
    assert_eq!(claims.get_by_name("battery").unwrap().oid, device_claim(2));
    assert_eq!(claims.get_by_oid(&device_claim(3)).unwrap().name, "provisioned");
    // None of the built-in types came along.
    assert!(elements.get_by_name("platform").is_none());
    assert!(claims.get_by_name("vendor").is_none());
    assert!(claims.get_by_name("key_identifier").is_none());
}

#[test]
fn a_claim_whose_name_collides_is_rejected_and_the_registry_is_unchanged() {
    let (_, mut claims) = from_scratch();
    // The same name, a different OID.
    assert_registry_conflict(claims.add(ClaimConfig::new("serial", device_claim(9), device(), ClaimValueType::Bool, false)), "claim name conflicts");
    // A new claim whose alternate name is an existing claim's name.
    let mut with_alias = ClaimConfig::new("tag", device_claim(10), device(), ClaimValueType::Bool, false);
    with_alias.alt_names = vec!["battery".to_string()];
    assert_registry_conflict(claims.add(with_alias), "claim name conflicts");

    assert!(claims.get_by_oid(&device_claim(9)).is_none());
    assert!(claims.get_by_oid(&device_claim(10)).is_none());
    assert_eq!(claims.get_by_name("serial").unwrap().oid, device_claim(1));
}

#[test]
fn a_claim_can_be_found_by_an_alternate_name() {
    let (_, mut claims) = from_scratch();
    let mut config = ClaimConfig::new("firmware", device_claim(11), device(), ClaimValueType::Utf8String, false);
    config.alt_names = vec!["fw".to_string()];
    claims.add(config).unwrap();
    assert_eq!(claims.get_by_name("fw").unwrap().oid, device_claim(11));
    assert_eq!(claims.get_by_name("firmware").unwrap().oid, device_claim(11));
}

#[test]
fn adding_a_claim_with_an_existing_oid_replaces_its_config() {
    // Replace a built-in claim's config; "vendor" normally allows only one occurrence per element.
    let mut claims = KnownClaimTypes::builtin();
    let mut vendor = claims.get_by_name("vendor").unwrap();
    assert!(!vendor.allow_duplicates);

    let mut strict = PkixEvidenceBuilder::new();
    strict.add_claim_by_name("vendor", s("A")).unwrap();
    assert_invalid(strict.add_claim_by_name("vendor", s("B")), Invalid::DuplicateClaim);

    vendor.allow_duplicates = true;
    claims.add(vendor).unwrap();
    assert!(claims.get_by_name("vendor").unwrap().allow_duplicates);
    let mut lenient = PkixEvidenceBuilder::new_with_registries(None, Some(&claims));
    lenient.add_claim_by_name("vendor", s("A")).unwrap();
    lenient.add_claim_by_name("vendor", s("B")).unwrap();
}

#[test]
fn an_element_type_whose_name_collides_is_rejected_and_the_registry_is_unchanged() {
    let mut elements = KnownElementTypes::builtin();
    let platform = oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone();

    // The name "platform" with an OID of its own.
    let other = oid(&[1, 3, 6, 1, 4, 1, 99999, 2]);
    assert_registry_conflict(elements.add(ElementConfig::new("platform", other.clone(), false)), "element name conflicts");
    assert!(elements.get_by_oid(&other).is_none());
    assert_eq!(elements.get_by_name("platform").unwrap().oid, platform);

    // A new name is fine.
    elements.add(ElementConfig::new("gadget", other.clone(), false)).unwrap();
    assert_eq!(elements.get_by_name("gadget").unwrap().oid, other);
}

#[test]
fn adding_an_element_type_with_an_existing_oid_replaces_its_config() {
    let mut elements = KnownElementTypes::builtin();
    let platform = oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone();
    assert!(!elements.get_by_name("platform").unwrap().duplicates_allowed);

    // Same OID and name: replaced, so it is idempotent.
    elements.add(ElementConfig::new("platform", platform.clone(), true)).unwrap();
    assert!(elements.get_by_name("platform").unwrap().duplicates_allowed);

    // Same OID under a new name: the old name no longer resolves.
    elements.add(ElementConfig::new("hardware", platform.clone(), true)).unwrap();
    assert_eq!(elements.get_by_name("hardware").unwrap().oid, platform);
    assert!(elements.get_by_name("platform").is_none());
}

// ---- building evidence with them -----------------------------------------------------------

#[test]
fn evidence_is_built_and_encoded_with_a_registry_started_empty() {
    let (elements, claims) = from_scratch();

    let mut builder = PkixEvidenceBuilder::new_with_registries(Some(&elements), Some(&claims));
    builder.add_claim_by_name("serial", s("A1-77")).unwrap();
    builder.add_claim_by_name("battery", ClaimValue::Int(87)).unwrap();
    builder.add_claim_by_name("provisioned", ClaimValue::Bool(true)).unwrap();
    assert_eq!(builder.elements().len(), 1);
    assert_eq!(builder.elements()[0].oid(), &device());

    // Works for a builder that borrows a non-builtin registry.
    let json = builder.to_json().unwrap();
    let expected = serde_json::json!({"device": {"serial": "A1-77", "battery": 87, "provisioned": true}});
    assert_eq!(json_value(&json), expected);
    builder.auto_add_timestamp = false;
    let der = builder.get_tbs().unwrap();

    // A signer needs nothing from the registries: the AK is not named in a claim.
    let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    builder
        .add_signer(AkSigner::from_spki(key.subject_public_key_info_der().unwrap()).with_key_id(b"kid".to_vec()).with_key(&key))
        .unwrap();
    assert_eq!(builder.get_tbs().unwrap(), der);
}

// ---- signing it ----------------------------------------------------------------------------

#[test]
fn evidence_is_signed_and_re_parsed_with_a_registry_started_empty() {
    let (elements, claims) = from_scratch();
    let mut builder = PkixEvidenceBuilder::new_with_registries(Some(&elements), Some(&claims));
    builder.add_claim_by_name("serial", s("A1-77")).unwrap();
    // These registries don't hold the timestamp claim, so decoding with them would reject it.
    builder.auto_add_timestamp = false;
    let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    builder.add_signer(AkSigner::from_spki(key.subject_public_key_info_der().unwrap()).with_key(&key)).unwrap();
    let der = builder.sign().unwrap().to_der().unwrap();

    let parsed = PkixEvidence::from_der(&der, Some(&elements), Some(&claims)).unwrap();
    let pinned = PinnedKeyResolver::new(&[PublicKey::from_spki_der(&key.subject_public_key_info_der().unwrap()).unwrap()]);
    let resolver = move |key_id: &[u8]| pinned.resolve(key_id);
    let trust = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &[], trust_anchors: &[] };
    let verified = parsed.verify(&trust, Some(&resolver), None, 0).unwrap();
    assert_eq!(verified.elements(), builder_elements(&elements, &claims));

    // Under the built-in registries nothing in it is recognized, so Strict decoding rejects it.
    assert!(matches!(PkixEvidence::from_der(&der, None, None), Err(PkixEvidenceError::Unrecognized(_))));
    #[cfg(feature = "allow_lenient_parsing")]
    {
        use attest::formats::ParsingMode;
        let lenient = PkixEvidence::from_der_with(&der, ParsingMode::Lenient, None, None).unwrap();
        assert_eq!(lenient.unrecognized().len(), 1);
    }
}

/// The elements that the test above signs, built again.
fn builder_elements<'reg>(
    elements: &'reg KnownElementTypes,
    claims: &'reg KnownClaimTypes,
) -> Vec<attest::formats::pkixevidence::Element<'reg>> {
    let mut builder = PkixEvidenceBuilder::new_with_registries(Some(elements), Some(claims));
    builder.add_claim_by_name("serial", s("A1-77")).unwrap();
    builder.elements().to_vec()
}

/// A custom claim in the builder's registry signs, and a receiver that has the same config
/// recognizes it when decoding Strict.
#[test]
fn a_custom_claim_is_signed_and_recognized_by_a_receiver_that_has_the_config() {
    let config =
        ClaimConfig::new("serial", device_claim(1), oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(), ClaimValueType::Utf8String, false);
    let mut sender_claims = KnownClaimTypes::builtin();
    sender_claims.add(config.clone()).unwrap();
    let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    let mut builder = PkixEvidenceBuilder::new_with_registries(None, Some(&sender_claims));
    builder.add_claim_by_name("serial", s("SN-1")).unwrap();
    builder.add_signer(AkSigner::from_spki(key.subject_public_key_info_der().unwrap()).with_key(&key)).unwrap();
    let der = builder.sign().unwrap().to_der().unwrap();

    assert!(matches!(PkixEvidence::from_der(&der, None, None), Err(PkixEvidenceError::Unrecognized(_))));
    let mut claims = KnownClaimTypes::default();
    claims.add(config).unwrap();
    assert!(PkixEvidence::from_der(&der, None, Some(&claims)).is_ok());
}

#[test]
fn builtin_types_are_not_available_in_a_registry_started_empty() {
    let (elements, claims) = from_scratch();
    let mut builder = PkixEvidenceBuilder::new_with_registries(Some(&elements), Some(&claims));
    assert_unknown(builder.add_claim_by_name("vendor", s("Acme")), "claim \"vendor\"");
    assert_unknown(builder.add_element_with_claims("platform", vec![("serial".into(), s("x"))]), "element \"platform\"");
    assert!(
        PkixEvidenceBuilder::from_json_with_registries(r#"{"platform":{"vendor":"Acme"}}"#, Some(&elements), Some(&claims))
            .is_err()
    );
}

#[test]
fn a_custom_claim_on_a_builtin_element_works_in_structured_json() {
    let mut claims = KnownClaimTypes::builtin();
    claims
        .add(ClaimConfig::new(
            "my_claim",
            oid(&[1, 3, 6, 1, 4, 1, 99999, 9]),
            oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
            ClaimValueType::Utf8String,
            false,
        ))
        .unwrap();
    let elements = KnownElementTypes::builtin();

    let builder = PkixEvidenceBuilder::from_json_with_registries(
        r#"{ "platform": { "vendor": "Acme", "my_claim": "hello" } }"#,
        Some(&elements),
        Some(&claims),
    )
    .unwrap();
    // Rendered JSON can be read back under the same registries. (Compared as JSON values: the
    // rendered object lists claims alphabetically, not in the order they were added.)
    let json = builder.to_json().unwrap();
    let again = PkixEvidenceBuilder::from_json_with_registries(&json, Some(&elements), Some(&claims)).unwrap();
    assert_eq!(json_value(&again.to_json().unwrap()), json_value(&json));
    assert_eq!(json_value(&json)["platform"]["my_claim"], "hello");

    // Without the registry the claim is not known, so strict JSON refuses it.
    assert!(PkixEvidenceBuilder::from_json_with_registries(r#"{ "platform": { "my_claim": "hello" } }"#, None, None).is_err());
}

#[test]
fn a_custom_element_type_is_built_through_the_api() {
    let (elements, claims) = from_scratch();
    let mut builder = PkixEvidenceBuilder::new_with_registries(Some(&elements), Some(&claims));
    builder.add_element_with_claims("device", vec![("serial".into(), s("A1"))]).unwrap();
    assert_eq!(builder.elements().len(), 1);
    // The element type does not allow duplicates.
    assert_invalid(builder.add_element_with_claims("device", vec![("serial".into(), s("A2"))]), Invalid::DuplicateElement);
}

#[test]
fn structured_json_reads_and_writes_a_registered_custom_element() {
    let (elements, claims) = from_scratch();
    let json = r#"{ "device": { "serial": "A1", "battery": 90 } }"#;
    let builder = PkixEvidenceBuilder::from_json_with_registries(json, Some(&elements), Some(&claims)).unwrap();
    assert_eq!(builder.elements().len(), 1);
    assert_eq!(*builder.elements()[0].oid(), device());
    assert_eq!(builder.elements()[0].get_claim_by_name("serial").unwrap(), Some(s("A1")));

    // What is rendered reads back the same.
    let rendered = builder.to_json().unwrap();
    let again = PkixEvidenceBuilder::from_json_with_registries(&rendered, Some(&elements), Some(&claims)).unwrap();
    assert_eq!(json_value(&again.to_json().unwrap()), json_value(&json));
}

#[test]
fn structured_json_takes_elements_in_document_order_and_leaves_the_rules_to_the_builder() {
    let mut elements = KnownElementTypes::builtin();
    elements.add(ElementConfig::new("device", device(), true)).unwrap();
    let mut claims = KnownClaimTypes::builtin();
    claims.add(ClaimConfig::new("serial", device_claim(1), device(), ClaimValueType::Utf8String, false)).unwrap();
    let parse = |json: &str| PkixEvidenceBuilder::from_json_with_registries(json, Some(&elements), Some(&claims));
    let message = |json: &str| match parse(json) {
        Err(FormatError::InvalidEncoding(message)) => message,
        other => panic!("expected an InvalidEncoding error, got {:?}", other.map(|_| ())),
    };

    // Elements are added in the order they appear.
    let builder = parse(r#"{ "key": [ { "key_identifier": "k1" } ], "platform": { "vendor": "Acme" } }"#).unwrap();
    let order: Vec<_> = builder.elements().iter().map(|element| element.oid().clone()).collect();
    assert_eq!(order, [oids::ID_EVIDENCE_ELEMENT_KEY.clone(), oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone()]);

    // An element is an object or an array of objects, whatever its type. The builder decides what
    // may repeat, and that is not a rule of the JSON form.
    assert_eq!(parse(r#"{ "device": [ { "serial": "A" }, { "serial": "B" } ] }"#).unwrap().elements().len(), 2);
    assert_eq!(parse(r#"{ "device": { "serial": "A" } }"#).unwrap().elements().len(), 1);
    assert_eq!(parse(r#"{ "platform": [ { "vendor": "Acme" } ] }"#).unwrap().elements().len(), 1);
    let twice = r#"{ "platform": [ { "vendor": "A" }, { "vendor": "B" } ] }"#;
    assert!(matches!(
        parse(twice),
        Err(FormatError::PkixEvidenceError(PkixEvidenceError::InvalidEvidence(Invalid::DuplicateElement)))
    ));
    assert!(message(r#"{ "platform": "Acme" }"#).contains("must be an object"));
    // An unknown element name, and a name that appears twice.
    assert!(matches!(parse(r#"{ "gadget": { "serial": "A" } }"#), Err(FormatError::PkixEvidenceError(_))));
    assert!(message(r#"{ "platform": { "vendor": "A" }, "platform": { "vendor": "B" } }"#).contains("duplicate element"));
}

#[test]
fn a_custom_claim_can_hold_an_oid() {
    let (elements, mut claims) = from_scratch();
    claims.add(ClaimConfig::new("class", device_claim(12), device(), ClaimValueType::Oid, false)).unwrap();
    let mut builder = PkixEvidenceBuilder::new_with_registries(Some(&elements), Some(&claims));
    builder.add_claim_by_name("class", s("1.2.3.4")).unwrap();
    let rendered = json_value(&builder.to_json().unwrap());
    assert_eq!(rendered["device"]["class"], "1.2.3.4");
    assert_invalid(builder.add_claim_by_name("class", s("not an oid")), Invalid::InvalidClaimValue);
}

#[test]
fn a_claim_for_an_unregistered_element_type_fails_only_when_used() {
    // The claim registry cannot see the element registry, so the mismatch shows at first use.
    let mut claims = KnownClaimTypes::builtin();
    let orphan_element = oid(&[1, 3, 6, 1, 4, 1, 99999, 3]);
    claims
        .add(ClaimConfig::new("orphan", oid(&[1, 3, 6, 1, 4, 1, 99999, 3, 1]), orphan_element, ClaimValueType::Bool, false))
        .unwrap();
    let mut builder = PkixEvidenceBuilder::new_with_registries(None, Some(&claims));
    assert_unknown(builder.add_claim_by_name("orphan", ClaimValue::Bool(true)), "element 1.3.6.1.4.1.99999.3");
}

#[cfg(feature = "allow_lenient_parsing")]
#[test]
fn evidence_with_custom_claims_verifies_without_their_registries() {
    use attest::crypto::x509::TrustedKeysAndCerts;
    use attest::formats::pkixevidence::PkixEvidence;
    use attest::verifier::verification_report::SignatureStatus;
    use attest::formats::ParsingMode;
    use attest::verifier::pinned_key;

    let (elements, claims) = from_scratch();
    let mut builder = PkixEvidenceBuilder::new_with_registries(Some(&elements), Some(&claims));
    builder.add_claim_by_name("serial", s("A1-77")).unwrap();
    let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    builder.add_signer(AkSigner::from_spki(key.subject_public_key_info_der().unwrap()).with_key(&key)).unwrap();
    let der = builder.sign().unwrap().to_der().unwrap();

    // Strict decoding rejects it, since it doesn't know the custom types.
    assert!(PkixEvidence::from_der(&der, None, None).is_err());

    let ak_keys = [pinned_key(&key.subject_public_key_info_der().unwrap()).unwrap()];
    let trust = TrustedKeysAndCerts { ak_keys: &ak_keys, ak_certificates: &[], trust_anchors: &[] };
    let verify = |der: &[u8]| {
        let evidence = PkixEvidence::from_der_with(der, ParsingMode::Lenient, None, None).unwrap();
        evidence.verify(&trust, None, None, 0).map(|verified| verified.report().clone()).map_err(|failed| failed.report)
    };

    // The decoder knows only the built-in types, so to it the claim is unrecognized. That does not
    // stop the Evidence from verifying.
    let report = verify(&der).unwrap();
    assert_eq!(report.signature.status, SignatureStatus::Ok);

    // Unrecognized is not unsigned: the claim is covered by the signature, so changing it fails.
    let at = der.windows(5).position(|window| window == b"A1-77").expect("the claim value is in the DER");
    let mut tampered = der;
    tampered[at] ^= 1;
    assert!(verify(&tampered).is_err());
}

#[test]
fn duplicates_of_a_custom_claim_follow_the_config_or_the_replace_flag() {
    let mut config = attest::formats::pkixevidence::known_claims::CLAIM_PLATFORM_VENDOR.clone();
    config.name = "my_vendor".into();
    config.oid = rasn::types::ObjectIdentifier::new_unchecked(vec![1, 3, 6, 1, 5, 5, 99999, 9].into());
    config.allow_duplicates = false;
    let mut claims = KnownClaimTypes::builtin();
    claims.add(config).unwrap();
    let mut builder = PkixEvidenceBuilder::new_with_registries(None, Some(&claims));
    builder.add_claim_by_name("my_vendor", "a").unwrap();
    assert_invalid(builder.add_claim_by_name("my_vendor", "b"), Invalid::DuplicateClaim);
    builder.replace_if_dup = true;
    builder.add_claim_by_name("my_vendor", "c").unwrap();
    assert_eq!(builder.elements()[0].claims().len(), 1);

    // The same through an element: the flag is the argument.
    let mut element = builder.new_element_from_string("platform".into()).unwrap();
    element.add_claim_by_name("my_vendor", "a", false).unwrap();
    assert_invalid(element.add_claim_by_name("my_vendor", "b", false), Invalid::DuplicateClaim);
    element.add_claim_by_name("my_vendor", "c", true).unwrap();
    assert_eq!(element.claims().len(), 1);
}
