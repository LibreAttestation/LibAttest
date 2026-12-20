use crate::attester::{add_timestamp, builder_from_json, ClaimValue};
use crate::formats::pkixevidence::{oids, EvidenceValidationError as Invalid, PkixEvidenceError, PkixEvidenceBuilder};
use crate::formats::{EvidenceFormat, FormatError};

fn assert_invalid<T>(result: Result<T, FormatError>, expected: Invalid) {
    assert_eq!(
        result.map(|_| ()),
        Err(FormatError::PkixEvidenceError(PkixEvidenceError::InvalidEvidence(expected)))
    );
}

fn structured(builder: &PkixEvidenceBuilder<'_, '_>) -> serde_json::Value {
    serde_json::from_str(&builder.to_json().unwrap()).unwrap()
}

#[test]
fn a_timestamp_is_added_to_the_claims_once() {
    let input = r#"{ "platform": { "vendor": "Acme" }, "key": [ { "key_identifier": "k1" } ] }"#;
    let mut builder = builder_from_json(input).unwrap();
    add_timestamp(&mut builder).unwrap();
    add_timestamp(&mut builder).unwrap();

    assert_eq!(builder.elements().len(), 3); // platform, key, transaction
    assert!(builder.has_claim(&oids::ID_EVIDENCE_CLAIM_TRANSACTION_TIMESTAMP));
}

#[test]
fn an_integer_time_in_flat_claims_is_read_as_a_time_and_kept() {
    for name in ["iat", "timestamp"] {
        let mut builder = builder_from_json(&format!(r#"{{"claims":{{"{name}":1700000000}}}}"#)).unwrap();
        add_timestamp(&mut builder).unwrap();
        assert_eq!(structured(&builder), serde_json::json!({ "transaction": { "timestamp": 1700000000 } }), "{name}");
    }
}

#[test]
fn a_timestamp_in_structured_input_is_kept() {
    let input = r#"{"transaction":{"timestamp":1763726400}}"#;
    let mut builder = builder_from_json(input).unwrap();
    add_timestamp(&mut builder).unwrap();
    assert_eq!(builder.to_json().unwrap(), input);
}

#[test]
fn flat_claims_are_named_by_name_or_dotted_oid() {
    let oid = oids::ID_EVIDENCE_CLAIM_PLATFORM_VENDOR.clone();
    let dotted = oid.as_ref().iter().map(u32::to_string).collect::<Vec<_>>().join(".");
    for name in ["vendor", &dotted] {
        let builder = builder_from_json(&format!(r#"{{"claims":{{"{name}":"Acme","skipped":[1]}}}}"#)).unwrap();
        assert_eq!(structured(&builder), serde_json::json!({ "platform": { "vendor": "Acme" } }), "{name}");
    }
    assert_invalid(
        builder_from_json(&format!(r#"{{"claims":{{"vendor":"a","{dotted}":"b"}}}}"#)),
        Invalid::DuplicateClaim,
    );
}

#[test]
fn unknown_and_invalid_flat_claims_are_errors() {
    for name in ["not_a_claim", "1.2.3.4.5", "platform"] {
        let result = builder_from_json(&format!(r#"{{"claims":{{"{name}":null}}}}"#));
        assert!(
            matches!(
                result,
                Err(FormatError::PkixEvidenceError(PkixEvidenceError::UnregisteredType(what))) if what.contains(name)
            ),
            "{name}"
        );
    }
    assert_invalid(builder_from_json(r#"{"claims":{"vendor":true}}"#), Invalid::InvalidClaimValue);
}

#[test]
fn the_error_is_that_of_the_form_the_input_looks_like() {
    assert_invalid(builder_from_json(r#"{ "platform": {} }"#), Invalid::EmptyElement);
    let Err(error) = builder_from_json(r#"{"claims":{"x":"#) else { panic!("parsed") };
    assert!(!error.to_string().contains("unknown field"), "{error}");
}

#[test]
fn claim_values_can_be_added_to_the_builder_that_was_read() {
    let mut builder = builder_from_json(r#"{ "platform": { "vendor": "Acme" } }"#).unwrap();
    builder.add_claim_by_name("hwmodel".into(), Some(ClaimValue::String("model-1".into()))).unwrap();
    assert_eq!(builder.elements().len(), 1);
}
