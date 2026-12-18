use crate::attester::{Attester, Claim, ClaimType, ClaimValue};
use crate::formats::pkixattest::{PkixAttestError, asn1, oids};
use crate::formats::{FormatError, SupportedFormat};

fn string_claim(name: &str, value: ClaimValue) -> Claim {
    Claim {
        t: ClaimType::String(name.to_string()),
        v: value,
    }
}

fn count_iat_claims(attester: &Attester) -> usize {
    attester
        .claims
        .iter()
        .filter(|claim| matches!(&claim.t, ClaimType::String(name) if name == super::IAT_CLAIM_NAME))
        .count()
}

fn encode_pkix_claim(claim: Claim) -> Result<Vec<u8>, FormatError> {
    let mut attester = Attester::new();
    attester.no_auto_timestamp();
    attester.add_claim(claim);
    attester.encode_unsigned(&SupportedFormat::PkixAttest)
}

fn decode_pkix_tbs(result: Result<Vec<u8>, FormatError>) -> asn1::TbsEvidence {
    let encoded = result.expect("expected valid unsigned PKIX Evidence");
    let (tbs, remainder) = rasn::der::decode_with_remainder::<asn1::TbsEvidence>(&encoded).unwrap();
    assert!(remainder.is_empty());
    tbs
}

#[test]
fn the_cms_builder_holds_the_structured_input_the_added_claims_and_a_timestamp() {
    use crate::formats::pkixattest_cms::oids;

    let input = r#"{ "platform": { "vendor": "Acme" }, "key": [ { "key_identifier": "k1" } ] }"#;
    let mut attester = Attester::try_from_json(input.to_string()).unwrap();
    attester.add_claim(string_claim("hwmodel", ClaimValue::Bytes(b"x".to_vec())));
    let builder = attester.pkix_cms_builder().unwrap();

    assert_eq!(builder.elements().len(), 3); // platform, key, transaction
    for claim in [
        &oids::ID_EVIDENCE_CLAIM_PLATFORM_VENDOR,
        &oids::ID_EVIDENCE_CLAIM_PLATFORM_HWMODEL,
        &oids::ID_EVIDENCE_CLAIM_KEY_IDENTIFIER,
        &oids::ID_EVIDENCE_CLAIM_TRANSACTION_TIMESTAMP,
    ] {
        assert!(builder.has_claim(claim), "{:?}", **claim);
    }
}

#[test]
fn automatic_timestamp_is_added_only_once_across_encodes() {
    let mut attester = Attester::new();
    attester.encode_unsigned(&SupportedFormat::PlainJSON).unwrap();
    attester.encode_unsigned(&SupportedFormat::PlainJSON).unwrap();
    assert_eq!(count_iat_claims(&attester), 1);
}

#[test]
fn existing_timestamp_is_not_duplicated() {
    let mut attester = Attester::new();
    attester.add_claim(string_claim("iat", ClaimValue::Time(42)));
    // Exercise the encode-time guard even though add_claim normally disables it.
    attester.add_timestamp = true;
    attester.encode_unsigned(&SupportedFormat::PlainJSON).unwrap();
    assert_eq!(count_iat_claims(&attester), 1);
    assert_eq!(attester.claims[0].v, ClaimValue::Time(42));
}

#[test]
fn disabled_automatic_timestamp_is_not_added() {
    let mut attester = Attester::new();
    attester.no_auto_timestamp();
    attester.encode_unsigned(&SupportedFormat::PlainJSON).unwrap();
    assert_eq!(count_iat_claims(&attester), 0);
}

#[test]
fn claims_added_to_plain_json_come_out_as_json_claims() {
    let mut attester = Attester::new();
    attester.add_claim(string_claim("hwmodel", ClaimValue::String("Simulator 3000".into())));
    attester.add_claim(string_claim("swname", ClaimValue::String("unit tests".into())));
    let json: serde_json::Value =
        serde_json::from_slice(&attester.encode_unsigned(&SupportedFormat::PlainJSON).unwrap()).unwrap();
    assert_eq!(json["claims"]["hwmodel"], "Simulator 3000");
    assert_eq!(json["claims"]["swname"], "unit tests");
}

#[test]
fn plain_json_input_round_trips() {
    let input = r#"{"claims":{"hwmodel":"Sample Input","swname":"attesttool cli","iat":1760318334},"signature":null}"#;
    let mut attester = Attester::try_from_json(input.to_string()).unwrap();
    let output = attester.encode_unsigned(&SupportedFormat::PlainJSON).unwrap();
    let expected: serde_json::Value = serde_json::from_str(input).unwrap();
    let actual: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(actual, expected);
}

#[test]
fn pkix_attester_accepts_known_claim_names() {
    let tbs = decode_pkix_tbs(encode_pkix_claim(string_claim(
        "vendor",
        ClaimValue::String("Example vendor".into()),
    )));
    let platform = tbs
        .reported_elements
        .iter()
        .find(|element| element.element_type == *oids::ID_EVIDENCE_ELEMENT_PLATFORM)
        .unwrap();
    assert_eq!(platform.claims[0].claim_type, *oids::ID_EVIDENCE_CLAIM_PLATFORM_VENDOR);
}

#[test]
fn pkix_attester_accepts_dotted_and_explicit_claim_oids() {
    let oid = oids::ID_EVIDENCE_CLAIM_PLATFORM_VENDOR.clone();
    let dotted = oid.as_ref().iter().map(u32::to_string).collect::<Vec<_>>().join(".");
    let value = ClaimValue::String("Example vendor".into());
    for claim in [
        string_claim(&dotted, value.clone()),
        Claim {
            t: ClaimType::PkixClaim(oid.clone()),
            v: value.clone(),
        },
    ] {
        let tbs = decode_pkix_tbs(encode_pkix_claim(claim));
        assert!(
            tbs.reported_elements
                .iter()
                .any(|element| element.claims.iter().any(|c| c.claim_type == oid))
        );
    }
}

#[test]
fn pkix_attester_reports_unknown_and_invalid_claims() {
    for name in ["not_a_claim", "1.2.3.4.5", "platform"] {
        assert!(
            matches!(
                encode_pkix_claim(string_claim(name, ClaimValue::Null)),
                Err(FormatError::PkixAttestError(PkixAttestError::ClaimTypeUnknown(message)))
                    if message.contains("claim type is not known")
            ),
            "{name}"
        );
    }
    assert!(matches!(
        encode_pkix_claim(string_claim("vendor", ClaimValue::Bool(true))),
        Err(FormatError::PkixAttestError(PkixAttestError::InvalidInput(message)))
            if message.contains("claim value is not valid")
    ));
}

#[test]
fn pkix_attester_propagates_tbs_validation_errors() {
    let result = encode_pkix_claim(string_claim("key_expiry", ClaimValue::Time(1_700_000_000)));
    assert!(matches!(
        result,
        Err(FormatError::PkixAttestError(PkixAttestError::InvalidInput(message)))
            if message.contains("key_identifier")
    ));
}

#[test]
fn pkix_attester_preserves_builder_duplicate_checks() {
    let mut attester = Attester::new();
    attester.no_auto_timestamp();
    for claim_type in [
        ClaimType::String("vendor".into()),
        ClaimType::PkixClaim(oids::ID_EVIDENCE_CLAIM_PLATFORM_VENDOR.clone()),
    ] {
        attester.add_claim(Claim {
            t: claim_type,
            v: ClaimValue::String("Example vendor".into()),
        });
    }
    assert!(matches!(
        attester.encode_unsigned(&SupportedFormat::PkixAttest),
        Err(FormatError::PkixAttestError(PkixAttestError::InvalidInput(message)))
            if message.contains("duplicates are not allowed")
    ));
}

#[test]
fn pkix_attester_layers_added_claims_onto_explicit_elements() {
    let mut attester = Attester::try_from_json(r#"{ "platform": { "vendor": "Example vendor" } }"#.to_string()).unwrap();
    attester.no_auto_timestamp();
    attester.add_claim(string_claim("hwmodel", ClaimValue::String("model-1".into())));
    let tbs = decode_pkix_tbs(attester.encode_unsigned(&SupportedFormat::PkixAttest));
    assert_eq!(tbs.reported_elements.len(), 1);
    assert_eq!(tbs.reported_elements[0].claims.len(), 2);
}

#[test]
fn pkix_attester_rejects_empty_explicit_elements() {
    assert!(matches!(
        Attester::try_from_json(r#"{ "platform": {} }"#.to_string()),
        Err(FormatError::PkixAttestError(PkixAttestError::InvalidInput(message)))
            if message.contains("at least one claim")
    ));
}

#[test]
fn explicit_pkix_elements_cannot_be_encoded_as_plain_json() {
    let mut attester = Attester::try_from_json(r#"{ "platform": { "vendor": "Example vendor" } }"#.to_string()).unwrap();
    assert!(attester.encode_unsigned(&SupportedFormat::PlainJSON).is_err());
}

#[test]
fn pkix_attester_maps_the_iat_alias_to_the_transaction_timestamp() {
    let tbs = decode_pkix_tbs(encode_pkix_claim(string_claim("iat", ClaimValue::Time(1_700_000_000))));
    assert!(tbs.reported_elements.iter().any(|element| {
        element.element_type == *oids::ID_EVIDENCE_ELEMENT_TRANSACTION
            && element
                .claims
                .iter()
                .any(|claim| claim.claim_type == *oids::ID_EVIDENCE_CLAIM_TRANSACTION_TIMESTAMP)
    }));
}

#[test]
fn unsigned_cms_output_is_the_cms_payload() {
    let mut attester = Attester::new();
    attester.no_auto_timestamp();
    attester.add_claim(string_claim("vendor", ClaimValue::String("Example".into())));
    let der = attester.encode_unsigned(&SupportedFormat::PkixAttestCms).unwrap();
    use crate::formats::EvidenceFormat;
    let builder = crate::formats::pkixattest_cms::PkixEvidenceBuilder::decode(&der).unwrap();
    assert_eq!(builder.elements().len(), 1);
}
