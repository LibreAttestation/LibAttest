// use crate::attester::Attester;
// use crate::{attester, formats};
// 
// fn count_iat_claims(attester: &Attester) -> usize {
//     attester
//         .claims
//         .iter()
//         .filter(|claim| matches!(&claim.t, attester::ClaimType::String(name) if name == formats::eat::EAT_IAT_NAME))
//         .count()
// }
// 
// #[test]
// fn automatic_timestamp_is_added_only_once_across_encodes() {
//     let mut attester = Attester::new();
// 
//     attester.encode_unsigned(&formats::SupportedFormat::PlainJSON).unwrap();
//     attester.encode_unsigned(&formats::SupportedFormat::PlainJSON).unwrap();
// 
//     assert_eq!(count_iat_claims(&attester), 1);
// }
// 
// #[test]
// fn existing_timestamp_is_not_duplicated() {
//     let mut attester = Attester::new();
//     attester.add_claim(attester::Claim {
//         t: attester::ClaimType::String(formats::eat::EAT_IAT_NAME.to_string()),
//         v: attester::ClaimValue::Time(42),
//     });
//     // Exercise the encode-time guard even though add_claim normally disables it.
//     attester.add_timestamp = true;
// 
//     attester.encode_unsigned(&formats::SupportedFormat::PlainJSON).unwrap();
// 
//     assert_eq!(count_iat_claims(&attester), 1);
//     assert_eq!(attester.claims[0].v, attester::ClaimValue::Time(42));
// }
// 
// #[test]
// fn disabled_automatic_timestamp_is_not_added() {
//     let mut attester = Attester::new();
//     attester.no_auto_timestamp();
// 
//     attester.encode_unsigned(&formats::SupportedFormat::PlainJSON).unwrap();
// 
//     assert_eq!(count_iat_claims(&attester), 0);
// }
// 
// #[test]
// fn unrelated_claim_type_does_not_suppress_automatic_timestamp() {
//     let mut attester = Attester::new();
//     attester.add_claim(attester::Claim {
//         t: attester::ClaimType::BinTag(vec![1]),
//         v: attester::ClaimValue::Null,
//     });
// 
//     assert!(attester.encode_unsigned(&formats::SupportedFormat::PlainJSON).is_err());
// 
//     assert_eq!(count_iat_claims(&attester), 1);
// }
// 
// // Add some claims, then export to plainjson
// #[test]
// fn test_json_encode() {
//     let mut attester: Attester = Attester::new();
//     attester.add_claim(attester::Claim {
//         t: attester::ClaimType::String(String::from(formats::eat::EAT_HWMODEL_NAME)),
//         v: attester::ClaimValue::String("AttestTool HSM Simulator 3000".to_string()),
//     });
// 
//     attester.add_claim(attester::Claim {
//         t: attester::ClaimType::String(String::from(formats::eat::EAT_SWNAME_NAME)),
//         v: attester::ClaimValue::String("mod attester unit tests".to_string()),
//     });
// 
//     // Disable the auto-timestamp because that would mess up the hard-coded expected result.
//     attester.no_auto_timestamp();
// 
//     // attester.set_signing_key(...);
// 
//     let r: Vec<u8> = attester.encode_unsigned(&formats::SupportedFormat::PlainJSON).unwrap();
// 
//     let expected_result: &str =
//         r#"{"claims":{"hwmodel":"AttestTool HSM Simulator 3000","swname":"mod attester unit tests"},"signature":null}"#;
//     assert_eq!(String::from_utf8(r).unwrap(), expected_result);
// }
// 
// // test attester::from_json(..)
// #[test]
// fn test_json_decode() {
//     let testjson = r#"{"claims":{"hwmodel":"AttestTool Sample Input","swname":"attesttool cli","iat":1760318334},"signature":null}"#;
// 
//     let mut attester = attester::Attester::from_json(testjson.to_string());
// 
//     match attester.encode_unsigned(&formats::SupportedFormat::PlainJSON) {
//         Ok(r) => {
//             assert_eq!(String::from_utf8(r).unwrap(), testjson);
//         }
//         Err(_) => {
//             panic!("Failed to encode attester");
//         }
//     }
// }
// 
// fn encode_pkix_claim(
//     claim_type: attester::ClaimType,
//     value: attester::ClaimValue,
// ) -> Result<Vec<u8>, formats::FormatError> {
//     let mut attester = Attester::new();
//     attester.no_auto_timestamp();
//     attester.add_claim(attester::Claim {
//         t: claim_type,
//         v: value,
//     });
//     attester.encode_unsigned(&formats::SupportedFormat::PkixAttest)
// }
// 
// fn pkix_encoding_error(result: Result<Vec<u8>, formats::FormatError>) -> String {
//     match result {
//         Err(formats::FormatError::EncodingError(message)) => message,
//         Err(formats::FormatError::PkixAttestError(error)) => format!("{error:?}"),
//         _ => panic!("expected a PKIX encoding error"),
//     }
// }
// 
// fn decode_pkix_tbs(result: Result<Vec<u8>, formats::FormatError>) -> formats::pkixattest::asn1::TbsEvidence {
//     let encoded = result.expect("expected valid unsigned PKIX Evidence");
//     let (tbs, remainder) =
//         rasn::der::decode_with_remainder::<formats::pkixattest::asn1::TbsEvidence>(&encoded).unwrap();
//     assert!(remainder.is_empty());
//     tbs
// }
// 
// #[test]
// fn pkix_attester_accepts_known_claim_names() {
//     let result = encode_pkix_claim(
//         attester::ClaimType::String("vendor".to_string()),
//         attester::ClaimValue::String("Example vendor".to_string()),
//     );
// 
//     let tbs = decode_pkix_tbs(result);
//     let platform = tbs
//         .reported_elements
//         .iter()
//         .find(|element| element.element_type == *formats::pkixattest::oids::ID_EVIDENCE_ELEMENT_PLATFORM)
//         .unwrap();
//     assert_eq!(
//         platform.claims[0].claim_type,
//         *formats::pkixattest::oids::ID_EVIDENCE_CLAIM_PLATFORM_VENDOR
//     );
// }
// 
// #[test]
// fn pkix_attester_encodes_string_input_for_octet_string_claims_as_utf8_bytes() {
//     let result = encode_pkix_claim(
//         attester::ClaimType::String("hwmodel".into()),
//         attester::ClaimValue::String("HSM Simulator".into()),
//     );
//     let tbs = decode_pkix_tbs(result);
//     let claim = tbs.reported_elements[0]
//         .claims
//         .iter()
//         .find(|claim| claim.claim_type == *formats::pkixattest::oids::ID_EVIDENCE_CLAIM_PLATFORM_HWMODEL)
//         .unwrap();
//     let value = rasn::der::decode::<rasn::types::OctetString>(claim.value.as_bytes()).unwrap();
//     assert_eq!(value.as_ref(), b"HSM Simulator");
// }
// 
// #[test]
// fn pkix_attester_accepts_dotted_and_explicit_claim_oids() {
//     let oid = formats::pkixattest::oids::ID_EVIDENCE_CLAIM_PLATFORM_VENDOR.clone();
//     let dotted_oid = oid.as_ref().iter().map(u32::to_string).collect::<Vec<_>>().join(".");
//     let value = attester::ClaimValue::String("Example vendor".to_string());
// 
//     let dotted_result = encode_pkix_claim(attester::ClaimType::String(dotted_oid), value.clone());
//     let oid_result = encode_pkix_claim(attester::ClaimType::PkixClaim(oid.clone()), value);
//     for result in [dotted_result, oid_result] {
//         let tbs = decode_pkix_tbs(result);
//         assert!(
//             tbs.reported_elements
//                 .iter()
//                 .any(|element| { element.claims.iter().any(|claim| claim.claim_type == oid) })
//         );
//     }
// }
// 
// #[test]
// fn pkix_attester_reports_unknown_and_invalid_claims() {
//     let unknown_name = encode_pkix_claim(
//         attester::ClaimType::String("not_a_claim".to_string()),
//         attester::ClaimValue::Null,
//     );
//     assert!(pkix_encoding_error(unknown_name).contains("ClaimTypeUnknown"));
// 
//     let unknown_oid = encode_pkix_claim(
//         attester::ClaimType::String("1.2.3.4.5".to_string()),
//         attester::ClaimValue::Null,
//     );
//     assert!(pkix_encoding_error(unknown_oid).contains("ClaimTypeUnknown"));
// 
//     let malformed_oid = encode_pkix_claim(
//         attester::ClaimType::String("1.invalid.3".to_string()),
//         attester::ClaimValue::Null,
//     );
//     assert!(pkix_encoding_error(malformed_oid).contains("InvalidClaimValue"));
// 
//     let invalid_value = encode_pkix_claim(
//         attester::ClaimType::String("vendor".to_string()),
//         attester::ClaimValue::Bool(true),
//     );
//     assert!(pkix_encoding_error(invalid_value).contains("InvalidClaimValue"));
// }
// 
// #[test]
// fn pkix_attester_propagates_tbs_validation_errors() {
//     let result = encode_pkix_claim(
//         attester::ClaimType::String("key_expiry".to_string()),
//         attester::ClaimValue::Time(1_700_000_000),
//     );
// 
//     assert!(matches!(
//         result,
//         Err(formats::FormatError::PkixAttestError(
//             formats::pkixattest::PkixAttestError::MissingKeyIdentifier
//         ))
//     ));
// }
// 
// #[test]
// fn pkix_attester_preserves_builder_duplicate_checks() {
//     let mut attester = Attester::new();
//     attester.no_auto_timestamp();
//     let claim_types = [
//         attester::ClaimType::String("vendor".to_string()),
//         attester::ClaimType::PkixClaim(formats::pkixattest::oids::ID_EVIDENCE_CLAIM_PLATFORM_VENDOR.clone()),
//     ];
//     for claim_type in claim_types {
//         attester.add_claim(attester::Claim {
//             t: claim_type,
//             v: attester::ClaimValue::String("Example vendor".to_string()),
//         });
//     }
// 
//     assert!(
//         pkix_encoding_error(attester.encode_unsigned(&formats::SupportedFormat::PkixAttest))
//             .contains("DuplicateNotAllowed")
//     );
// }
// 
// #[test]
// fn pkix_attester_accepts_populated_explicit_elements() {
//     let mut attester = Attester::try_from_json(r#"{ "platform": { "vendor": "Example vendor" } }"#.to_string()).unwrap();
//     attester.no_auto_timestamp();
//     let tbs = decode_pkix_tbs(attester.encode_unsigned(&formats::SupportedFormat::PkixAttest));
// 
//     assert_eq!(tbs.reported_elements.len(), 1);
//     assert_eq!(
//         tbs.reported_elements[0].element_type,
//         *formats::pkixattest::oids::ID_EVIDENCE_ELEMENT_PLATFORM
//     );
//     assert_eq!(tbs.reported_elements[0].claims.len(), 1);
//     assert_eq!(
//         tbs.reported_elements[0].claims[0].claim_type,
//         *formats::pkixattest::oids::ID_EVIDENCE_CLAIM_PLATFORM_VENDOR
//     );
// }
// 
// #[test]
// fn pkix_attester_rejects_empty_explicit_elements() {
//     let result = Attester::try_from_json(r#"{ "platform": {} }"#.to_string());
//     assert!(matches!(
//         result,
//         Err(formats::FormatError::PkixAttestError(formats::pkixattest::PkixAttestError::EmptyElement))
//     ));
// }
// 
// #[test]
// fn pkix_attester_layers_added_claims_onto_explicit_elements() {
//     let mut attester = Attester::try_from_json(r#"{ "platform": { "vendor": "Example vendor" } }"#.to_string()).unwrap();
//     attester.no_auto_timestamp();
//     attester.add_claim(attester::Claim {
//         t: attester::ClaimType::String("hwmodel".to_string()),
//         v: attester::ClaimValue::String("model-1".to_string()),
//     });
//     let tbs = decode_pkix_tbs(attester.encode_unsigned(&formats::SupportedFormat::PkixAttest));
//     assert_eq!(tbs.reported_elements.len(), 1);
//     assert_eq!(tbs.reported_elements[0].claims.len(), 2);
// }
// 
// #[test]
// fn explicit_pkix_elements_cannot_be_encoded_as_plain_json() {
//     let mut attester = Attester::try_from_json(r#"{ "platform": { "vendor": "Example vendor" } }"#.to_string()).unwrap();
//     assert!(attester.encode_unsigned(&formats::SupportedFormat::PlainJSON).is_err());
// }
// 
// #[test]
// fn pkix_attester_returns_an_error_for_binary_claim_tags() {
//     let result = encode_pkix_claim(attester::ClaimType::BinTag(vec![1]), attester::ClaimValue::Null);
//     assert_eq!(pkix_encoding_error(result), "Claim not supported");
// }
// 
// #[test]
// fn pkix_attester_maps_eat_timestamp_alias() {
//     let result = encode_pkix_claim(
//         attester::ClaimType::String(formats::eat::EAT_IAT_NAME.to_string()),
//         attester::ClaimValue::Time(1_700_000_000),
//     );
//     let tbs = decode_pkix_tbs(result);
//     assert!(tbs.reported_elements.iter().any(|element| {
//         element.element_type == *formats::pkixattest::oids::ID_EVIDENCE_ELEMENT_TRANSACTION
//             && element
//                 .claims
//                 .iter()
//                 .any(|claim| claim.claim_type == *formats::pkixattest::oids::ID_EVIDENCE_CLAIM_TRANSACTION_TIMESTAMP)
//     }));
// }
// 
// #[test]
// fn pkix_attester_reports_element_names_as_unknown_claims() {
//     let result = encode_pkix_claim(
//         attester::ClaimType::String("platform".to_string()),
//         attester::ClaimValue::Null,
//     );
//     assert!(pkix_encoding_error(result).contains("ClaimTypeUnknown"));
// }
