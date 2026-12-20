//! Tests of the data model of draft-ietf-rats-pkix-key-attestation: how claim values are
//! encoded, what the builder accepts and rejects, the OIDs and claim catalog, and the payload's ASN.1
//! structure (known-answer DER and structural validation).
//!
//! The envelope is tested in `asn1_tests.rs`, and the registries through the public API in `custom_claim_tests.rs`.

use super::known_claims::{ClaimConfig, KNOWN_CLAIMS, has_duplicate_names};
use super::pkix_evidence::Element;
use super::*;
use crate::formats::ClaimValue;
use rasn::prelude::{Any, Integer, ObjectIdentifier, Oid, Utf8String};

use super::EvidenceValidationError as Invalid;

/// The error is `InvalidEvidence(expected)`.
fn assert_invalid<T: std::fmt::Debug>(result: Result<T, PkixEvidenceError>, expected: Invalid) {
    assert_eq!(result.unwrap_err(), PkixEvidenceError::InvalidEvidence(expected));
}

const SPKI_DER: &[u8] = &[0x30, 0x0a, 0x30, 0x04, 0x06, 0x02, 0x2a, 0x03, 0x03, 0x02, 0x00, 0xaa];

fn oid(arcs: &[u32]) -> ObjectIdentifier {
    Oid::new(arcs).unwrap().to_owned()
}

fn payload() -> asn1::PkixEvidence {
    let claim = asn1::ReportedClaim::new(oid(&[1, 2, 3]), Any::new(vec![0x01, 0x01, 0xff]));
    let element = asn1::ReportedElement::new(oid(&[1, 2, 4]), vec![claim]);
    asn1::PkixEvidence::new(Integer::from(1), vec![element])
}

/// A payload with the given elements.
fn payload_of(elements: Vec<asn1::ReportedElement>) -> asn1::PkixEvidence {
    asn1::PkixEvidence::new(Integer::from(1), elements)
}

fn claim(claim_type: ObjectIdentifier, value: impl rasn::Encode) -> asn1::ReportedClaim {
    asn1::ReportedClaim::new(claim_type, Any::new(rasn::der::encode(&value).unwrap()))
}

/// An element of a type the registry does not know. Elements can only be made from the registry,
/// so this takes a built-in one and retargets it.
fn unknown_element<'a>(builder: &PkixEvidenceBuilder<'a, '_>, arcs: &[u32]) -> Element<'a> {
    let mut element = builder.new_element_from_string("platform".into()).unwrap();
    element.set_oid(oid(arcs));
    element
}

#[test]
fn known_claim_values_have_unwrapped_der_types() {
    let mut time_der = vec![0x18, 0x0f];
    time_der.extend_from_slice(b"19700101000000Z");
    let cases = vec![
        ("key_identifier", ClaimValue::String("x".into()), vec![0x0c, 0x01, b'x']),
        ("key_extractable", ClaimValue::Bool(true), vec![0x01, 0x01, 0xff]),
        ("key_device_bound", ClaimValue::Bool(false), vec![0x01, 0x01, 0x00]),
        ("bootcount", ClaimValue::Int(42), vec![0x02, 0x01, 0x2a]),
        (
            "hwmodel",
            ClaimValue::Bytes(vec![0xaa, 0xbb]),
            vec![0x04, 0x02, 0xaa, 0xbb],
        ),
        ("hwmodel", ClaimValue::String("x".into()), vec![0x04, 0x01, b'x']),
        ("nonce", ClaimValue::Bytes(vec![1]), vec![0x04, 0x01, 0x01]),
        ("ccboot", ClaimValue::Bool(true), vec![0x01, 0x01, 0xff]),
        ("ccscheme", ClaimValue::String("s".into()), vec![0x0c, 0x01, b's']),
        ("key_expiry", ClaimValue::Time(0), time_der),
    ];
    for (name, value, expected) in cases {
        let mut builder = PkixEvidenceBuilder::new();
        builder.add_claim_by_name(name.into(), Some(value)).unwrap();
        let claim = &builder.elements()[0].claims()[0];
        assert_eq!(claim.value.as_bytes(), expected, "{name}");
        let encoded = rasn::der::encode(claim).unwrap();
        let decoded: asn1::ReportedClaim = rasn::der::decode(&encoded).unwrap();
        assert_eq!(&decoded, claim, "{name}");
    }
}

#[test]
fn spki_and_key_purposes_use_structured_der() {
    let mut builder = PkixEvidenceBuilder::new();
    builder
        .add_claim_by_name("key_spki".into(), Some(ClaimValue::Bytes(SPKI_DER.to_vec())))
        .unwrap();
    builder
        .add_claim_by_name(
            "key_purpose".into(),
            Some(ClaimValue::Array(vec![
                ClaimValue::String("1.2.3".into()),
                ClaimValue::String("1.2.4".into()),
            ])),
        )
        .unwrap();
    let claims = builder.elements()[0].claims();
    assert_eq!(claims[0].value.as_bytes(), SPKI_DER);
    assert_eq!(
        claims[1].value.as_bytes(),
        &[0x30, 0x08, 0x06, 0x02, 0x2a, 0x03, 0x06, 0x02, 0x2a, 0x04]
    );
    let decoded: asn1::KeyPurposes = rasn::der::decode(claims[1].value.as_bytes()).unwrap();
    assert_eq!(decoded.0, vec![oid(&[1, 2, 3]), oid(&[1, 2, 4])]);
}

#[test]
fn builder_rejects_missing_wrong_and_invalid_values() {
    let mut builder = PkixEvidenceBuilder::new();
    assert_invalid(builder.add_claim_by_name("key_identifier".into(), None), Invalid::MissingClaimValue);
    assert_invalid(builder.add_claim_by_name("key_identifier".into(), Some(ClaimValue::Null)), Invalid::InvalidClaimValue);
    assert_invalid(builder.add_claim_by_name("hwmodel".into(), Some(ClaimValue::Bool(true))), Invalid::InvalidClaimValue);
    assert_invalid(
        builder.add_claim_by_name("key_spki".into(), Some(ClaimValue::Bytes(vec![0x04, 0x00]))),
        Invalid::InvalidClaimValue,
    );
    for purpose in ["not-an-oid", "1.40.1", "1"] {
        assert_invalid(
            builder.add_claim_by_name(
                "key_purpose".into(),
                Some(ClaimValue::Array(vec![ClaimValue::String(purpose.into())])),
            ),
            Invalid::InvalidClaimValue,
        );
    }
    assert_invalid(
        builder.add_claim_by_name("key_expiry".into(), Some(ClaimValue::Time(u64::MAX))),
        Invalid::InvalidClaimValue,
    );
    assert!(builder.elements().is_empty());
}

#[test]
fn rejects_trailing_and_truncated_der_values() {
    let builder = PkixEvidenceBuilder::new();
    let unknown_claim = oid(&[1, 2, 3]);

    // A claim of a type nobody knows is accepted as any single, complete DER value; nothing else.
    let mut unknown = unknown_element(&builder, &[1, 2, 4]);
    assert!(
        builder
            .add_claim_to_element(
                &mut unknown,
                asn1::ReportedClaim::new(unknown_claim.clone(), Any::new(vec![0x04, 0x02, 0x01]))
            )
            .is_err(),
        "truncated"
    );
    assert!(
        builder
            .add_claim_to_element(
                &mut unknown,
                asn1::ReportedClaim::new(unknown_claim, Any::new(vec![0x01, 0x01, 0xff, 0x05, 0x00]))
            )
            .is_err(),
        "trailing data"
    );

    // A known claim must also be the DER type that the draft gives it, in canonical form.
    let mut key = builder.new_element_from_string("key".into()).unwrap();
    for bad in [vec![0x01, 0x01, 0xff, 0x05, 0x00], vec![0x01, 0x01, 0x01]] {
        assert!(
            builder
                .add_claim_to_element(
                    &mut key,
                    asn1::ReportedClaim::new(oids::ID_EVIDENCE_CLAIM_KEY_EXTRACTABLE.clone(), Any::new(bad))
                )
                .is_err()
        );
    }

    let mut spki_with_trailing = SPKI_DER.to_vec();
    spki_with_trailing.extend_from_slice(&[0x05, 0x00]);
    let mut builder = PkixEvidenceBuilder::new();
    assert!(
        builder
            .add_claim_by_name("key_spki".into(), Some(ClaimValue::Bytes(spki_with_trailing)))
            .is_err()
    );
}

#[test]
fn unknown_claim_der_round_trips_without_modification() {
    let value = vec![0x30, 0x06, 0x02, 0x01, 0x07, 0x04, 0x01, 0x55];
    let mut builder = PkixEvidenceBuilder::new();
    let mut element = unknown_element(&builder, &[1, 2, 4]);
    builder
        .add_claim_to_element(&mut element, asn1::ReportedClaim::new(oid(&[1, 2, 3]), Any::new(value.clone())))
        .unwrap();
    builder.add_element(element).unwrap();
    let payload = builder.to_payload_evidence().unwrap();
    let encoded = rasn::der::encode(&payload).unwrap();
    let decoded: asn1::PkixEvidence = rasn::der::decode(&encoded).unwrap();
    assert_eq!(decoded, payload);
    assert_eq!(decoded.reported_elements[0].claims[0].value.as_bytes(), value);
}

#[test]
fn duplicate_policies_apply_to_claims_and_elements() {
    let mut builder = PkixEvidenceBuilder::new();
    builder
        .add_claim_by_name("key_extractable".into(), Some(ClaimValue::Bool(false)))
        .unwrap();
    assert_invalid(
        builder.add_claim_by_name("key_extractable".into(), Some(ClaimValue::Bool(true))),
        Invalid::DuplicateClaim,
    );
    builder.set_replace_if_dup(true);
    builder
        .add_claim_by_name("key_extractable".into(), Some(ClaimValue::Bool(true)))
        .unwrap();
    assert_eq!(builder.elements()[0].claims().len(), 1);
    assert!(rasn::der::decode::<bool>(builder.elements()[0].claims()[0].value.as_bytes()).unwrap());

    let mut builder = PkixEvidenceBuilder::new();
    let mut transaction = builder.new_element_from_string("transaction".into()).unwrap();
    builder
        .add_claim_to_element(
            &mut transaction,
            asn1::ReportedClaim::new(
                oids::ID_EVIDENCE_CLAIM_TRANSACTION_NONCE.clone(),
                Any::new(vec![0x04, 0x01, 0x01]),
            ),
        )
        .unwrap();
    builder.add_element(transaction.clone()).unwrap();
    assert_invalid(builder.add_element(transaction), Invalid::DuplicateElement);
    let empty = builder.new_element_from_string("platform".into()).unwrap();
    assert_invalid(builder.add_element(empty), Invalid::EmptyElement);
}

#[test]
fn repeated_key_identifiers_are_allowed() {
    let mut builder = PkixEvidenceBuilder::new();
    builder
        .add_claim_by_name("key_identifier".into(), Some(ClaimValue::String("first".into())))
        .unwrap();
    builder
        .add_claim_by_name("key_identifier".into(), Some(ClaimValue::String("alternate".into())))
        .unwrap();
    assert_eq!(builder.elements()[0].claims().len(), 2);
    assert!(builder.to_payload_evidence().is_ok());
}

/// The draft removed the `ak-spki` claim and reserved its OID, `{ id-evidence-claim-transaction 2 }`.
/// Nothing here knows it any more: the builder rejects it by name and by OID, and a payload that
/// carries it (from a producer following an earlier draft) has an ordinary unrecognized claim, with no
/// uniqueness rule of its own.
#[test]
fn the_reserved_ak_spki_oid_is_an_ordinary_unrecognized_claim() {
    let reserved = oid(&[&**oids::ID_EVIDENCE_CLAIM_TRANSACTION, &[2u32][..]].concat().as_slice());

    let mut builder = PkixEvidenceBuilder::new();
    assert!(matches!(
        builder.add_claim_by_name("ak-spki".into(), Some(ClaimValue::Bytes(SPKI_DER.to_vec()))),
        Err(PkixEvidenceError::UnregisteredType(_))
    ));
    assert!(matches!(
        builder.add_claim_by_oid(&reserved, Some(ClaimValue::Bytes(SPKI_DER.to_vec()))),
        Err(PkixEvidenceError::UnregisteredType(_))
    ));
    assert!(builder.elements().is_empty());

    // The same SPKI twice is accepted in a payload: this module defines no rule for the claim.
    let spki = || Any::new(SPKI_DER.to_vec());
    let transaction = asn1::ReportedElement::new(
        oids::ID_EVIDENCE_ELEMENT_TRANSACTION.clone(),
        vec![asn1::ReportedClaim::new(reserved.clone(), spki()), asn1::ReportedClaim::new(reserved, spki())],
    );
    assert_eq!(payload_of(vec![transaction]).validate(), Ok(()));
}

#[test]
fn completed_key_elements_require_distinct_identifiers() {
    let mut builder = PkixEvidenceBuilder::new();
    builder
        .add_claim_by_name("key_extractable".into(), Some(ClaimValue::Bool(true)))
        .unwrap();
    assert!(builder.to_payload_evidence().is_err());

    let mut invalid = payload();
    invalid.reported_elements[0].element_type = oids::ID_EVIDENCE_ELEMENT_KEY.clone();
    assert!(invalid.validate().is_err());

    let mut builder = PkixEvidenceBuilder::new();
    for _ in 0..2 {
        let mut key = builder.new_element_from_string("key".into()).unwrap();
        builder
            .add_claim_to_element(
                &mut key,
                asn1::ReportedClaim::new(
                    oids::ID_EVIDENCE_CLAIM_KEY_IDENTIFIER.clone(),
                    Any::new(vec![0x0c, 0x01, b'k']),
                ),
            )
            .unwrap();
        builder.add_element(key).unwrap();
    }
    assert!(builder.to_payload_evidence().is_err());
}

#[test]
fn elements_are_created_by_name() {
    let builder = PkixEvidenceBuilder::new();
    for (name, expected) in [
        ("platform", &*oids::ID_EVIDENCE_ELEMENT_PLATFORM),
        ("transaction", &*oids::ID_EVIDENCE_ELEMENT_TRANSACTION),
        ("key", &*oids::ID_EVIDENCE_ELEMENT_KEY),
    ] {
        let element = builder.new_element_from_string(name.into()).unwrap();
        assert_eq!(element.oid(), expected, "{name}");
        assert!(element.claims().is_empty());
    }
    assert!(builder.new_element_from_string("not-an-element".into()).is_err());
}

#[test]
fn oid_arcs_and_names_follow_the_draft() {
    assert_eq!(
        *oids::ID_EVIDENCE,
        oid(&[1, 3, 6, 1, 5, 5, oids::PROVISIONAL_ID_EVIDENCE_ARC])
    );
    let root = [1, 3, 6, 1, 5, 5, oids::PROVISIONAL_ID_EVIDENCE_ARC];
    let child = |suffix: &[u32]| oid(&[root.as_slice(), suffix].concat());
    assert_eq!(*oids::ID_EVIDENCE_ELEMENT_TRANSACTION, child(&[0, 0]));
    assert_eq!(*oids::ID_EVIDENCE_CLAIM_PLATFORM_FIPSBOOT, child(&[1, 1, 10]));
    assert_eq!(*oids::ID_EVIDENCE_CLAIM_PLATFORM_CCMODULEID, child(&[1, 1, 14]));
    assert_eq!(*oids::ID_EVIDENCE_CLAIM_PLATFORM_CCEALLEVEL, child(&[1, 1, 18]));
    assert_eq!(*oids::ID_EVIDENCE_CLAIM_KEY_EXTRACTABLE, child(&[1, 2, 2]));
    assert_eq!(*oids::ID_EVIDENCE_CLAIM_KEY_SENSITIVE, child(&[1, 2, 3]));
    assert_eq!(*oids::ID_EVIDENCE_CLAIM_KEY_PURPOSE, child(&[1, 2, 7]));
    assert_eq!(*oids::ID_EVIDENCE_CLAIM_KEY_DEVICE_BOUND, child(&[1, 2, 8]));
    assert_eq!(*oids::ID_EVIDENCE_KEY_CAPABILITY_DECAPSULATE, child(&[2, 9]));
    assert_eq!(*oids::ID_EVIDENCE_KEY_CAPABILITY_ENCAPSULATE, child(&[2, 10]));

    // The element names that the registry knows them by.
    let elements = KnownElementTypes::builtin();
    for (name, id) in [
        ("transaction", &*oids::ID_EVIDENCE_ELEMENT_TRANSACTION),
        ("platform", &*oids::ID_EVIDENCE_ELEMENT_PLATFORM),
        ("key", &*oids::ID_EVIDENCE_ELEMENT_KEY),
    ] {
        assert_eq!(elements.get_by_name(name).unwrap().oid, *id, "{name}");
        assert_eq!(elements.get_by_oid(id).unwrap().name, name);
    }
}

#[test]
fn complete_known_claim_catalog_matches_the_draft() {
    use ClaimValueType::*;

    // The draft's claims, by name and arc under `id-evidence`. There is no `ak-spki`.
    let claims: &[(&str, &[u32], ClaimValueType, bool)] = &[
        ("nonce", &[1, 0, 0], Bytes, false),
        ("timestamp", &[1, 0, 1], Time, false),
        ("vendor", &[1, 1, 0], Utf8String, false),
        ("oemid", &[1, 1, 1], Bytes, false),
        ("hwmodel", &[1, 1, 2], Bytes, false),
        ("hwversion", &[1, 1, 3], Utf8String, false),
        ("hwserial", &[1, 1, 4], Utf8String, false),
        ("swname", &[1, 1, 5], Utf8String, false),
        ("swversion", &[1, 1, 6], Utf8String, false),
        ("dbgstat", &[1, 1, 7], Int, false),
        ("uptime", &[1, 1, 8], Int, false),
        ("bootcount", &[1, 1, 9], Int, false),
        ("fipsboot", &[1, 1, 10], Bool, false),
        ("fipsver", &[1, 1, 11], Utf8String, false),
        ("fipslevel", &[1, 1, 12], Int, false),
        ("fipsmodule", &[1, 1, 13], Utf8String, false),
        ("ccmoduleid", &[1, 1, 14], Utf8String, false),
        ("ccboot", &[1, 1, 15], Bool, false),
        ("ccscheme", &[1, 1, 16], Utf8String, false),
        ("ccrequirement", &[1, 1, 17], Utf8String, false),
        ("cceallevel", &[1, 1, 18], Utf8String, false),
        ("key_identifier", &[1, 2, 0], Utf8String, true),
        ("key_spki", &[1, 2, 1], SubjectPublicKeyInfo, false),
        ("key_extractable", &[1, 2, 2], Bool, false),
        ("key_sensitive", &[1, 2, 3], Bool, false),
        ("key_never_extractable", &[1, 2, 4], Bool, false),
        ("key_local", &[1, 2, 5], Bool, false),
        ("key_expiry", &[1, 2, 6], Time, false),
        ("key_purpose", &[1, 2, 7], KeyPurposes, false),
        ("key_device_bound", &[1, 2, 8], Bool, false),
    ];
    let registry = KnownClaimTypes::builtin();
    assert_eq!(KNOWN_CLAIMS.len(), claims.len());
    for (name, suffix, value_type, repeatable) in claims {
        let config = registry.get_by_name(name).unwrap();
        let expected = oid(&[(*oids::ID_EVIDENCE).as_ref(), *suffix].concat());
        assert_eq!(config.oid, expected, "{name}");
        assert_eq!(&config.valuetype, value_type, "{name}");
        assert_eq!(config.allow_duplicates, *repeatable, "{name}");
    }
    assert!(registry.get_by_name("ak-spki").is_none());
}

#[test]
fn known_claim_aliases_resolve_and_encode_transaction_timestamp() {
    let mut builder = PkixEvidenceBuilder::new();
    builder.add_claim_by_name("iat".into(), Some(ClaimValue::Time(0))).unwrap();

    let claim = &builder.elements()[0].claims()[0];
    assert_eq!(claim.claim_type, oids::ID_EVIDENCE_CLAIM_TRANSACTION_TIMESTAMP.clone());
    let mut expected_time = vec![0x18, 0x0f];
    expected_time.extend_from_slice(b"19700101000000Z");
    assert_eq!(claim.value.as_bytes(), expected_time);
}

#[test]
fn known_oids_are_fixed_and_validation_uses_them() {
    let mut builder = PkixEvidenceBuilder::new();
    builder
        .add_claim_by_name("key_identifier".into(), Some(ClaimValue::String("key".into())))
        .unwrap();
    let payload = builder.to_payload_evidence().unwrap();
    assert_eq!(
        payload.reported_elements[0].element_type,
        oids::ID_EVIDENCE_ELEMENT_KEY.clone()
    );
    assert_eq!(
        payload.reported_elements[0].claims[0].claim_type,
        oids::ID_EVIDENCE_CLAIM_KEY_IDENTIFIER.clone()
    );
    assert_eq!(payload.validate(), Ok(()));

    let mut unknown_key_identifier = payload.clone();
    unknown_key_identifier.reported_elements[0].claims[0].claim_type = oid(&[1, 2, 3]);
    assert_eq!(
        unknown_key_identifier.validate(),
        Err(Invalid::MissingKeyIdentifier)
    );

    let mut incomplete = PkixEvidenceBuilder::new();
    incomplete
        .add_claim_by_name("key_extractable".into(), Some(ClaimValue::Bool(true)))
        .unwrap();
    assert_invalid(incomplete.to_payload_evidence(), Invalid::MissingKeyIdentifier);
}

#[test]
fn direct_payload_validation_checks_known_claims_and_singletons() {
    let mut builder = PkixEvidenceBuilder::new();
    builder
        .add_claim_by_name("key_identifier".into(), Some(ClaimValue::String("key".into())))
        .unwrap();
    builder
        .add_claim_by_name("key_extractable".into(), Some(ClaimValue::Bool(true)))
        .unwrap();
    let mut payload = builder.to_payload_evidence().unwrap();
    let duplicate = payload.reported_elements[0].claims[1].clone();
    payload.reported_elements[0].claims.push(duplicate);
    assert_eq!(payload.validate(), Err(Invalid::DuplicateClaim));
    payload.reported_elements[0].claims.pop();
    payload.reported_elements[0].claims[1].value = Any::new(vec![0x04, 0x01, 0x01]);
    assert_eq!(payload.validate(), Err(Invalid::InvalidClaimValue));

    let platform = asn1::ReportedElement::new(
        oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
        vec![asn1::ReportedClaim::new(
            oids::ID_EVIDENCE_CLAIM_PLATFORM_VENDOR.clone(),
            Any::new(vec![0x0c, 0x01, b'v']),
        )],
    );
    payload.reported_elements = vec![platform.clone(), platform];
    assert_eq!(payload.validate(), Err(Invalid::DuplicateElement));
}

#[test]
fn payload_wrong_element_for_a_known_claim_is_rejected() {
    let element = asn1::ReportedElement::new(
        oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
        vec![claim(oids::ID_EVIDENCE_CLAIM_KEY_IDENTIFIER.clone(), Utf8String::from("key"))],
    );
    assert_eq!(payload_of(vec![element]).validate(), Err(Invalid::ClaimElementMismatch));
}

#[test]
fn validates_fips_level_and_common_criteria_eal() {
    let platform = |claims| asn1::ReportedElement::new(oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(), claims);
    assert_eq!(
        payload_of(vec![platform(vec![claim(
            oids::ID_EVIDENCE_CLAIM_PLATFORM_FIPSLEVEL.clone(),
            Integer::from(0),
        )])])
        .validate(),
        Err(Invalid::InvalidFipsLevel)
    );

    let invalid_eal = vec![
        claim(oids::ID_EVIDENCE_CLAIM_PLATFORM_CCSCHEME.clone(), Utf8String::from("ISO15408:2022")),
        claim(oids::ID_EVIDENCE_CLAIM_PLATFORM_CCEALLEVEL.clone(), Utf8String::from("EAL4+ava_van.5")),
    ];
    assert_eq!(
        payload_of(vec![platform(invalid_eal)]).validate(),
        Err(Invalid::InvalidCcEalLevel)
    );

    let valid_eal = vec![
        claim(oids::ID_EVIDENCE_CLAIM_PLATFORM_CCSCHEME.clone(), Utf8String::from("EUCC v1")),
        claim(oids::ID_EVIDENCE_CLAIM_PLATFORM_CCEALLEVEL.clone(), Utf8String::from("EAL4+AVA_VAN.5,ALC_FLR.3")),
    ];
    assert_eq!(payload_of(vec![platform(valid_eal)]).validate(), Ok(()));
}

#[test]
fn rejects_device_bound_claims_that_contradict_key_attributes() {
    let key = |extra: Vec<asn1::ReportedClaim>| {
        let mut claims = vec![
            claim(oids::ID_EVIDENCE_CLAIM_KEY_IDENTIFIER.clone(), Utf8String::from("key")),
            claim(oids::ID_EVIDENCE_CLAIM_KEY_DEVICE_BOUND.clone(), true),
        ];
        claims.extend(extra);
        asn1::ReportedElement::new(oids::ID_EVIDENCE_ELEMENT_KEY.clone(), claims)
    };
    let contradictory = key(vec![claim(oids::ID_EVIDENCE_CLAIM_KEY_LOCAL.clone(), false)]);
    assert_eq!(
        payload_of(vec![contradictory]).validate(),
        Err(Invalid::ContradictoryDeviceBound)
    );

    let valid = key(vec![
        claim(oids::ID_EVIDENCE_CLAIM_KEY_LOCAL.clone(), true),
        claim(oids::ID_EVIDENCE_CLAIM_KEY_EXTRACTABLE.clone(), false),
        claim(oids::ID_EVIDENCE_CLAIM_KEY_NEVER_EXTRACTABLE.clone(), true),
    ]);
    assert_eq!(payload_of(vec![valid]).validate(), Ok(()));
}

#[test]
fn payload_der_matches_known_answer_and_round_trips() {
    let expected = vec![
        0x30, 0x16, 0x02, 0x01, 0x01, 0x30, 0x11, 0x30, 0x0f, 0x06, 0x02, 0x2a, 0x04, 0x30, 0x09, 0x30, 0x07, 0x06,
        0x02, 0x2a, 0x03, 0x01, 0x01, 0xff,
    ];
    let original = payload();
    assert_eq!(original.validate(), Ok(()));
    assert_eq!(rasn::der::encode(&original).unwrap(), expected);
    let decoded: asn1::PkixEvidence = rasn::der::decode(&expected).unwrap();
    assert_eq!(decoded, original);
}

#[test]
fn payload_validation_rejects_invalid_structure() {
    let mut invalid = payload();
    invalid.version = Integer::from(2);
    assert_eq!(invalid.validate(), Err(Invalid::UnsupportedVersion));
    invalid = payload();
    invalid.reported_elements.clear();
    assert_eq!(invalid.validate(), Err(Invalid::NoReportedElements));
    invalid = payload();
    invalid.reported_elements[0].claims.clear();
    assert_eq!(invalid.validate(), Err(Invalid::EmptyElement));
}

// ---- claim names and registry collisions ----------------------------------------------------

fn assert_conflict<T: std::fmt::Debug>(result: Result<T, PkixEvidenceError>) {
    assert!(
        matches!(&result, Err(PkixEvidenceError::RegistryConflict(message)) if message.contains("name conflicts")),
        "{result:?}"
    );
}

/// What the registry holds for every built-in claim, by OID, so that a test can tell whether
/// anything changed. (Claims are looked up by OID: a replacement keeps the OID but not the name.)
fn registry_snapshot(claims: &KnownClaimTypes) -> Vec<(String, Vec<String>, ObjectIdentifier)> {
    KNOWN_CLAIMS
        .iter()
        .map(|builtin| {
            let current = claims.get_by_oid(&builtin.oid).unwrap();
            (current.name, current.alt_names, current.oid)
        })
        .collect()
}

#[test]
fn known_claims_have_only_the_configured_alternate_name() {
    for config in KNOWN_CLAIMS.iter() {
        if config.oid == *oids::ID_EVIDENCE_CLAIM_TRANSACTION_TIMESTAMP {
            assert_eq!(config.alt_names, ["iat"]);
        } else {
            assert!(config.alt_names.is_empty(), "{}", config.name);
        }
    }
}

/// The EAT names for the claims that the draft also defines are the draft's own names, so they need
/// no alternate names: each resolves to the claim of that name, with no alias.
#[test]
fn eat_claim_names_match_draft_names_without_redundant_aliases() {
    let registry = KnownClaimTypes::builtin();
    let cases = [
        ("nonce", oids::ID_EVIDENCE_CLAIM_TRANSACTION_NONCE.clone()),
        ("oemid", oids::ID_EVIDENCE_CLAIM_PLATFORM_OEMID.clone()),
        ("hwmodel", oids::ID_EVIDENCE_CLAIM_PLATFORM_HWMODEL.clone()),
        ("hwversion", oids::ID_EVIDENCE_CLAIM_PLATFORM_HWVERSION.clone()),
        ("swname", oids::ID_EVIDENCE_CLAIM_PLATFORM_SWNAME.clone()),
        ("swversion", oids::ID_EVIDENCE_CLAIM_PLATFORM_SWVERSION.clone()),
        ("dbgstat", oids::ID_EVIDENCE_CLAIM_PLATFORM_DBGSTAT.clone()),
        ("uptime", oids::ID_EVIDENCE_CLAIM_PLATFORM_UPTIME.clone()),
        ("bootcount", oids::ID_EVIDENCE_CLAIM_PLATFORM_BOOTCOUNT.clone()),
    ];
    for (name, expected_oid) in cases {
        let config = registry.get_by_name(name).unwrap();
        assert_eq!(config.name, name);
        assert_eq!(config.oid, expected_oid, "{name}");
        assert!(config.alt_names.is_empty(), "{name}");
    }
}

#[test]
fn custom_claim_aliases_are_rejected_when_they_shadow_known_names() {
    let mut claims = KnownClaimTypes::builtin();
    let before = registry_snapshot(&claims);
    let mut custom = claims.get_by_name("key_identifier").unwrap();
    custom.alt_names = vec!["key-alias".into(), "vendor".into()];
    assert_conflict(claims.add(custom));
    assert_eq!(registry_snapshot(&claims), before);
    assert!(claims.get_by_name("key-alias").is_none());

    let mut custom = claims.get_by_name("key_identifier").unwrap();
    custom.alt_names = vec!["key-alias".into()];
    claims.add(custom).unwrap();

    let mut builder = PkixEvidenceBuilder::new_with_types(None, Some(&claims));
    builder
        .add_claim_by_name("key-alias".into(), Some(ClaimValue::String("key".into())))
        .unwrap();
    builder
        .add_claim_by_name("vendor".into(), Some(ClaimValue::String("vendor".into())))
        .unwrap();

    let claims = builder
        .elements()
        .iter()
        .flat_map(|element| element.claims().iter())
        .collect::<Vec<_>>();
    assert!(
        claims
            .iter()
            .any(|claim| claim.claim_type == *oids::ID_EVIDENCE_CLAIM_KEY_IDENTIFIER)
    );
    assert!(
        claims
            .iter()
            .any(|claim| claim.claim_type == *oids::ID_EVIDENCE_CLAIM_PLATFORM_VENDOR)
    );
}

#[test]
fn claim_config_registration_uses_shared_name_collision_checker() {
    assert!(!has_duplicate_names(&["one", "Two"]));
    assert!(has_duplicate_names(&["same", "same"]));
    assert!(!has_duplicate_names(&["vendor", "Vendor"]));

    // The built-in registry holds exactly the built-in claim configs.
    let builtin = KnownClaimTypes::builtin();
    for config in KNOWN_CLAIMS.iter() {
        assert_eq!(builtin.get_by_oid(&config.oid).as_ref(), Some(&**config));
    }

    let custom_config = |name: &str, suffix: u32, alt_names: &[&str]| {
        let mut config = ClaimConfig::new(
            name,
            oid(&[1, 3, 6, 1, 4, 1, 55555, suffix]),
            oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
            ClaimValueType::Utf8String,
            false,
        );
        config.alt_names = alt_names.iter().map(|name| (*name).to_string()).collect();
        config
    };

    let collisions = [
        ("vendor", &[][..]),
        ("new-claim", &["vendor"][..]),
        ("iat", &[][..]),
        ("new-claim", &["iat"][..]),
        ("same", &["same"][..]),
        ("new-claim", &["repeat", "repeat"][..]),
    ];
    for (index, (name, aliases)) in collisions.into_iter().enumerate() {
        let mut claims = KnownClaimTypes::builtin();
        let config = custom_config(name, index as u32 + 1, aliases);
        let new_oid = config.oid.clone();
        let result = claims.add(config);
        assert!(
            matches!(&result, Err(PkixEvidenceError::RegistryConflict(message)) if message.contains("name conflicts")),
            "{name} {aliases:?}: {result:?}"
        );
        assert!(claims.get_by_oid(&new_oid).is_none(), "{name} {aliases:?} was added anyway");
    }

    // Names are case-sensitive.
    let mut case_sensitive = KnownClaimTypes::builtin();
    case_sensitive.add(custom_config("Vendor", 100, &[])).unwrap();

    let mut existing_alias = KnownClaimTypes::builtin();
    existing_alias.add(custom_config("first", 101, &["shared"])).unwrap();
    assert_conflict(existing_alias.add(custom_config("second", 102, &["shared"])));
}

#[test]
fn claim_config_replacement_is_collision_checked_before_mutation() {
    let mut claims = KnownClaimTypes::builtin();
    let mut replacement = claims.get_by_name("key_identifier").unwrap();
    replacement.name = "renamed-key-identifier".into();
    replacement.alt_names = vec!["renamed-key".into()];
    claims.add(replacement).unwrap();
    assert!(claims.get_by_name("renamed-key").is_some());
    assert!(claims.get_by_name("key_identifier").is_none());

    let before = registry_snapshot(&claims);
    let mut conflicting_replacement = claims.get_by_name("renamed-key-identifier").unwrap();
    conflicting_replacement.alt_names = vec!["vendor".into()];
    assert_conflict(claims.add(conflicting_replacement));
    assert_eq!(registry_snapshot(&claims), before);
}

#[test]
fn timestamp_alias_preserves_validation_and_duplicate_rules() {
    let mut invalid = PkixEvidenceBuilder::new();
    assert_invalid(invalid.add_claim_by_name("iat".into(), Some(ClaimValue::Int(0))), Invalid::InvalidClaimValue);

    let mut duplicate = PkixEvidenceBuilder::new();
    duplicate.set_replace_if_dup(false);
    duplicate
        .add_claim_by_name("timestamp".into(), Some(ClaimValue::Time(0)))
        .unwrap();
    assert_invalid(duplicate.add_claim_by_name("iat".into(), Some(ClaimValue::Time(1))), Invalid::DuplicateClaim);
}

#[test]
fn claim_config_constructor_starts_without_alternate_names() {
    let config = ClaimConfig::new(
        "custom",
        oid(&[1, 2, 3]),
        oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
        ClaimValueType::Utf8String,
        false,
    );
    assert!(config.alt_names.is_empty());
}
