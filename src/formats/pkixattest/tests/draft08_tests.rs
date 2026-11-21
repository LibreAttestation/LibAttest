// use super::*;
// use crate::formats::{ClaimValue, eat};
//
// const SPKI_DER: &[u8] = &[0x30, 0x0a, 0x30, 0x04, 0x06, 0x02, 0x2a, 0x03, 0x03, 0x02, 0x00, 0xaa];
// const CERT_DER: &[u8] = &[
//     0x30, 0x45, 0x30, 0x39, 0x02, 0x01, 0x01, 0x30, 0x04, 0x06, 0x02, 0x2a, 0x03, 0x30, 0x00, 0x30, 0x1e, 0x17, 0x0d,
//     b'2', b'4', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0', b'0', b'Z', 0x17, 0x0d, b'2', b'5', b'0', b'1',
//     b'0', b'1', b'0', b'0', b'0', b'0', b'0', b'0', b'Z', 0x30, 0x00, 0x30, 0x0a, 0x30, 0x04, 0x06, 0x02, 0x2a, 0x03,
//     0x03, 0x02, 0x00, 0xaa, 0x30, 0x04, 0x06, 0x02, 0x2a, 0x03, 0x03, 0x02, 0x00, 0xbb,
// ];
//
// fn oid(arcs: &[u32]) -> ObjectIdentifier {
//     Oid::new(arcs).unwrap().to_owned()
// }
//
// fn evidence() -> asn1::Evidence {
//     let claim = asn1::ReportedClaim::new(oid(&[1, 2, 3]), Any::new(vec![0x01, 0x01, 0xff]));
//     let element = asn1::ReportedElement::new(oid(&[1, 2, 4]), vec![claim]);
//     let tbs = asn1::TbsEvidence::new(Integer::from(1), vec![element]);
//     let sid = asn1::SignerIdentifier::new(Some(vec![1].into()), None, None);
//     let algorithm = rasn::der::decode(&[0x30, 0x04, 0x06, 0x02, 0x2a, 0x03]).unwrap();
//     let signature = asn1::SignatureBlock::new(sid, algorithm, vec![0x55].into());
//     asn1::Evidence::new(tbs, vec![signature], None)
// }
//
// #[test]
// fn known_claim_values_have_unwrapped_der_types() {
//     let mut time_der = vec![0x18, 0x0f];
//     time_der.extend_from_slice(b"19700101000000Z");
//     let cases = vec![
//         ("key_identifier", ClaimValue::String("x".into()), vec![0x0c, 0x01, b'x']),
//         ("key_extractable", ClaimValue::Bool(true), vec![0x01, 0x01, 0xff]),
//         ("key_device_bound", ClaimValue::Bool(false), vec![0x01, 0x01, 0x00]),
//         ("bootcount", ClaimValue::Int(42), vec![0x02, 0x01, 0x2a]),
//         (
//             "hwmodel",
//             ClaimValue::Bytes(vec![0xaa, 0xbb]),
//             vec![0x04, 0x02, 0xaa, 0xbb],
//         ),
//         ("hwmodel", ClaimValue::String("x".into()), vec![0x04, 0x01, b'x']),
//         ("nonce", ClaimValue::Bytes(vec![1]), vec![0x04, 0x01, 0x01]),
//         ("ccboot", ClaimValue::Bool(true), vec![0x01, 0x01, 0xff]),
//         ("ccscheme", ClaimValue::String("s".into()), vec![0x0c, 0x01, b's']),
//         ("key_expiry", ClaimValue::Time(0), time_der),
//     ];
//     for (name, value, expected) in cases {
//         let mut builder = PkixEvidenceBuilder::new();
//         builder.add_claim_by_name(name.into(), Some(value)).unwrap();
//         let claim = &builder.elements[0].claims[0];
//         assert_eq!(claim.value.as_bytes(), expected, "{name}");
//         let encoded = rasn::der::encode(claim).unwrap();
//         let decoded: asn1::ReportedClaim = rasn::der::decode(&encoded).unwrap();
//         assert_eq!(&decoded, claim, "{name}");
//     }
// }
//
// #[test]
// fn spki_and_key_purposes_use_structured_der() {
//     let mut builder = PkixEvidenceBuilder::new();
//     builder
//         .add_claim_by_name("key_spki".into(), Some(ClaimValue::Bytes(SPKI_DER.to_vec())))
//         .unwrap();
//     builder
//         .add_claim_by_name(
//             "key_purpose".into(),
//             Some(ClaimValue::Array(vec![
//                 ClaimValue::String("1.2.3".into()),
//                 ClaimValue::String("1.2.4".into()),
//             ])),
//         )
//         .unwrap();
//     let claims = &builder.elements[0].claims;
//     assert_eq!(claims[0].value.as_bytes(), SPKI_DER);
//     assert_eq!(
//         claims[1].value.as_bytes(),
//         &[0x30, 0x08, 0x06, 0x02, 0x2a, 0x03, 0x06, 0x02, 0x2a, 0x04]
//     );
//     let decoded: asn1::KeyPurposes = rasn::der::decode(claims[1].value.as_bytes()).unwrap();
//     assert_eq!(decoded.0, vec![oid(&[1, 2, 3]), oid(&[1, 2, 4])]);
//
//     let mut transaction = PkixEvidenceBuilder::new();
//     transaction
//         .add_claim_by_name("ak-spki".into(), Some(ClaimValue::Bytes(SPKI_DER.to_vec())))
//         .unwrap();
//     assert_eq!(transaction.elements[0].claims[0].value.as_bytes(), SPKI_DER);
// }
//
// #[test]
// fn builder_rejects_missing_wrong_and_invalid_values() {
//     let mut builder = PkixEvidenceBuilder::new();
//     assert_eq!(
//         builder.add_claim_by_name("key_identifier".into(), None),
//         Err(PkixAttestErrorCode::MissingClaimValue)
//     );
//     assert_eq!(
//         builder.add_claim_by_name("key_identifier".into(), Some(ClaimValue::Null)),
//         Err(PkixAttestErrorCode::InvalidClaimValue)
//     );
//     assert_eq!(
//         builder.add_claim_by_name("hwmodel".into(), Some(ClaimValue::Bool(true))),
//         Err(PkixAttestErrorCode::InvalidClaimValue)
//     );
//     assert_eq!(
//         builder.add_claim_by_name("key_spki".into(), Some(ClaimValue::Bytes(vec![0x04, 0x00]))),
//         Err(PkixAttestErrorCode::InvalidClaimValue)
//     );
//     assert_eq!(
//         builder.add_claim_by_name(
//             "key_purpose".into(),
//             Some(ClaimValue::Array(vec![ClaimValue::String("not-an-oid".into())]))
//         ),
//         Err(PkixAttestErrorCode::InvalidClaimValue)
//     );
//     assert_eq!(
//         builder.add_claim_by_name(
//             "key_purpose".into(),
//             Some(ClaimValue::Array(vec![ClaimValue::String("1.40.1".into())]))
//         ),
//         Err(PkixAttestErrorCode::InvalidClaimValue)
//     );
//     assert_eq!(
//         builder.add_claim_by_name(
//             "key_purpose".into(),
//             Some(ClaimValue::Array(vec![ClaimValue::String("1".into())]))
//         ),
//         Err(PkixAttestErrorCode::InvalidClaimValue)
//     );
//     assert_eq!(
//         builder.add_claim_by_name("key_expiry".into(), Some(ClaimValue::Time(u64::MAX))),
//         Err(PkixAttestErrorCode::InvalidClaimValue)
//     );
//     assert!(builder.elements.is_empty());
// }
//
// #[test]
// fn rejects_trailing_and_truncated_der_values() {
//     let mut builder = PkixEvidenceBuilder::new();
//     let unknown_element = oid(&[1, 2, 4]);
//     let unknown_claim = oid(&[1, 2, 3]);
//     assert!(
//         builder
//             .add_custom_claim_der(unknown_element.clone(), unknown_claim.clone(), vec![0x04, 0x02, 0x01])
//             .is_err()
//     );
//     assert!(
//         builder
//             .add_custom_claim_der(unknown_element, unknown_claim, vec![0x01, 0x01, 0xff, 0x05, 0x00])
//             .is_err()
//     );
//     assert!(
//         builder
//             .add_custom_claim_der(
//                 oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
//                 oids::ID_EVIDENCE_CLAIM_KEY_EXTRACTABLE.clone(),
//                 vec![0x01, 0x01, 0xff, 0x05, 0x00],
//             )
//             .is_err()
//     );
//     assert!(
//         builder
//             .add_custom_claim_der(
//                 oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
//                 oids::ID_EVIDENCE_CLAIM_KEY_EXTRACTABLE.clone(),
//                 vec![0x01, 0x01, 0x01],
//             )
//             .is_err()
//     );
//     let mut spki_with_trailing = SPKI_DER.to_vec();
//     spki_with_trailing.extend_from_slice(&[0x05, 0x00]);
//     assert!(
//         builder
//             .add_claim_by_name("key_spki".into(), Some(ClaimValue::Bytes(spki_with_trailing)))
//             .is_err()
//     );
// }
//
// #[test]
// fn custom_claim_der_round_trips_without_modification() {
//     let value = vec![0x30, 0x06, 0x02, 0x01, 0x07, 0x04, 0x01, 0x55];
//     let mut builder = PkixEvidenceBuilder::new();
//     builder
//         .add_custom_claim_der(oid(&[1, 2, 4]), oid(&[1, 2, 3]), value.clone())
//         .unwrap();
//     let tbs = builder.to_tbs_evidence().unwrap();
//     let encoded = rasn::der::encode(&tbs).unwrap();
//     let decoded: asn1::TbsEvidence = rasn::der::decode(&encoded).unwrap();
//     assert_eq!(decoded, tbs);
//     assert_eq!(decoded.reported_elements[0].claims[0].value.as_bytes(), value);
// }
//
// #[test]
// fn duplicate_policies_apply_to_claims_and_elements() {
//     let mut builder = PkixEvidenceBuilder::new();
//     builder
//         .add_claim_by_name("key_extractable".into(), Some(ClaimValue::Bool(false)))
//         .unwrap();
//     assert_eq!(
//         builder.add_claim_by_name("key_extractable".into(), Some(ClaimValue::Bool(true))),
//         Err(PkixAttestErrorCode::DuplicateNotAllowed)
//     );
//     builder.set_replace_if_dup(true);
//     builder
//         .add_claim_by_name("key_extractable".into(), Some(ClaimValue::Bool(true)))
//         .unwrap();
//     assert_eq!(builder.elements[0].claims.len(), 1);
//     assert!(rasn::der::decode::<bool>(builder.elements[0].claims[0].value.as_bytes()).unwrap());
//
//     let mut builder = PkixEvidenceBuilder::new();
//     let mut transaction = Element::new_from_oid(oids::ID_EVIDENCE_ELEMENT_TRANSACTION.clone());
//     builder
//         .add_claim_to_element(
//             &mut transaction,
//             asn1::ReportedClaim::new(
//                 oids::ID_EVIDENCE_CLAIM_TRANSACTION_NONCE.clone(),
//                 Any::new(vec![0x04, 0x01, 0x01]),
//             ),
//         )
//         .unwrap();
//     builder.add_element(transaction.clone()).unwrap();
//     assert_eq!(
//         builder.add_element(transaction),
//         Err(PkixAttestErrorCode::DuplicateNotAllowed)
//     );
//     assert_eq!(
//         builder.add_element(Element::new_from_oid(oid(&[1, 2, 3]))),
//         Err(PkixAttestErrorCode::EmptyElement)
//     );
// }
//
// #[test]
// fn repeated_identifiers_and_distinct_attestation_keys_are_allowed() {
//     let mut builder = PkixEvidenceBuilder::new();
//     builder
//         .add_claim_by_name("key_identifier".into(), Some(ClaimValue::String("first".into())))
//         .unwrap();
//     builder
//         .add_claim_by_name("key_identifier".into(), Some(ClaimValue::String("alternate".into())))
//         .unwrap();
//     builder
//         .add_claim_by_name("ak-spki".into(), Some(ClaimValue::Bytes(SPKI_DER.to_vec())))
//         .unwrap();
//     let mut second_spki = SPKI_DER.to_vec();
//     *second_spki.last_mut().unwrap() = 0xbb;
//     builder
//         .add_claim_by_name("ak-spki".into(), Some(ClaimValue::Bytes(second_spki)))
//         .unwrap();
//     assert_eq!(builder.elements[0].claims.len(), 2);
//     assert_eq!(builder.elements[1].claims.len(), 2);
//     assert!(builder.to_tbs_evidence().is_ok());
//     assert_eq!(
//         builder.add_claim_by_name("ak-spki".into(), Some(ClaimValue::Bytes(SPKI_DER.to_vec()))),
//         Err(PkixAttestErrorCode::DuplicateNotAllowed)
//     );
// }
//
// #[test]
// fn completed_key_elements_require_distinct_identifiers() {
//     let mut builder = PkixEvidenceBuilder::new();
//     builder
//         .add_claim_by_name("key_extractable".into(), Some(ClaimValue::Bool(true)))
//         .unwrap();
//     assert!(builder.to_tbs_evidence().is_err());
//
//     let mut invalid = evidence();
//     invalid.tbs.reported_elements[0].element_type = oids::ID_EVIDENCE_ELEMENT_KEY.clone();
//     assert!(invalid.validate().is_err());
//
//     let mut builder = PkixEvidenceBuilder::new();
//     for _ in 0..2 {
//         let mut key = Element::new_from_oid(oids::ID_EVIDENCE_ELEMENT_KEY.clone());
//         builder
//             .add_claim_to_element(
//                 &mut key,
//                 asn1::ReportedClaim::new(
//                     oids::ID_EVIDENCE_CLAIM_KEY_IDENTIFIER.clone(),
//                     Any::new(vec![0x0c, 0x01, b'k']),
//                 ),
//             )
//             .unwrap();
//         builder.add_element(key).unwrap();
//     }
//     assert!(builder.to_tbs_evidence().is_err());
// }
//
// #[test]
// fn oid_arcs_and_names_follow_draft_08() {
//     assert_eq!(
//         *oids::ID_EVIDENCE,
//         oid(&[1, 3, 6, 1, 5, 5, oids::PROVISIONAL_ID_EVIDENCE_ARC])
//     );
//     let root = [1, 3, 6, 1, 5, 5, oids::PROVISIONAL_ID_EVIDENCE_ARC];
//     let child = |suffix: &[u32]| oid(&[root.as_slice(), suffix].concat());
//     assert_eq!(*oids::ID_EVIDENCE_ELEMENT_TRANSACTION, child(&[0, 0]));
//     assert_eq!(*oids::ID_EVIDENCE_CLAIM_PLATFORM_FIPSBOOT, child(&[1, 1, 10]));
//     assert_eq!(*oids::ID_EVIDENCE_CLAIM_PLATFORM_CCMODULEID, child(&[1, 1, 14]));
//     assert_eq!(*oids::ID_EVIDENCE_CLAIM_PLATFORM_CCEALLEVEL, child(&[1, 1, 18]));
//     assert_eq!(*oids::ID_EVIDENCE_CLAIM_KEY_EXTRACTABLE, child(&[1, 2, 2]));
//     assert_eq!(*oids::ID_EVIDENCE_CLAIM_KEY_SENSITIVE, child(&[1, 2, 3]));
//     assert_eq!(*oids::ID_EVIDENCE_CLAIM_KEY_PURPOSE, child(&[1, 2, 7]));
//     assert_eq!(*oids::ID_EVIDENCE_CLAIM_KEY_DEVICE_BOUND, child(&[1, 2, 8]));
//     assert_eq!(*oids::ID_EVIDENCE_KEY_CAPABILITY_DECAPSULATE, child(&[2, 9]));
//     assert_eq!(*oids::ID_EVIDENCE_KEY_CAPABILITY_ENCAPSULATE, child(&[2, 10]));
//
//     let names = [
//         (oids::ID_PKIX_EVIDENCE_NAME, &*oids::ID_PKIX_EVIDENCE),
//         (oids::ID_EVIDENCE_CLAIM_NAME, &*oids::ID_EVIDENCE_CLAIM),
//         (oids::ID_EVIDENCE_ELEMENT_NAME, &*oids::ID_EVIDENCE_ELEMENT_TYPE),
//         (
//             oids::ID_EVIDENCE_CLAIM_TRANSACTION_NAME,
//             &*oids::ID_EVIDENCE_CLAIM_TRANSACTION,
//         ),
//         (
//             oids::ID_EVIDENCE_CLAIM_PLATFORM_CCBOOT_NAME,
//             &*oids::ID_EVIDENCE_CLAIM_PLATFORM_CCBOOT,
//         ),
//         (
//             oids::ID_PKIX_EVIDENCE_KEY_CAPABILITY_ENCAPSULATE_NAME,
//             &*oids::ID_PKIX_EVIDENCE_KEY_CAPABILITY_ENCAPSULATE,
//         ),
//     ];
//     for (name, id) in names {
//         assert_eq!(oids::map_name_to_oid(&name.to_string()), Some(id), "{name}");
//         assert_eq!(oids::map_oid_to_name(id).as_deref(), Some(name));
//     }
// }
//
// #[test]
// fn complete_known_claim_catalog_matches_draft_08() {
//     use ClaimValueType::*;
//
//     let claims: &[(&str, &[u32], ClaimValueType, bool)] = &[
//         ("nonce", &[1, 0, 0], Bytes, false),
//         ("timestamp", &[1, 0, 1], Time, false),
//         ("ak-spki", &[1, 0, 2], SubjectPublicKeyInfo, true),
//         ("vendor", &[1, 1, 0], Utf8String, false),
//         ("oemid", &[1, 1, 1], Bytes, false),
//         ("hwmodel", &[1, 1, 2], Bytes, false),
//         ("hwversion", &[1, 1, 3], Utf8String, false),
//         ("hwserial", &[1, 1, 4], Utf8String, false),
//         ("swname", &[1, 1, 5], Utf8String, false),
//         ("swversion", &[1, 1, 6], Utf8String, false),
//         ("dbgstat", &[1, 1, 7], Int, false),
//         ("uptime", &[1, 1, 8], Int, false),
//         ("bootcount", &[1, 1, 9], Int, false),
//         ("fipsboot", &[1, 1, 10], Bool, false),
//         ("fipsver", &[1, 1, 11], Utf8String, false),
//         ("fipslevel", &[1, 1, 12], Int, false),
//         ("fipsmodule", &[1, 1, 13], Utf8String, false),
//         ("ccmoduleid", &[1, 1, 14], Utf8String, false),
//         ("ccboot", &[1, 1, 15], Bool, false),
//         ("ccscheme", &[1, 1, 16], Utf8String, false),
//         ("ccrequirement", &[1, 1, 17], Utf8String, false),
//         ("cceallevel", &[1, 1, 18], Utf8String, false),
//         ("key_identifier", &[1, 2, 0], Utf8String, true),
//         ("key_spki", &[1, 2, 1], SubjectPublicKeyInfo, false),
//         ("key_extractable", &[1, 2, 2], Bool, false),
//         ("key_sensitive", &[1, 2, 3], Bool, false),
//         ("key_never_extractable", &[1, 2, 4], Bool, false),
//         ("key_local", &[1, 2, 5], Bool, false),
//         ("key_expiry", &[1, 2, 6], Time, false),
//         ("key_purpose", &[1, 2, 7], KeyPurposes, false),
//         ("key_device_bound", &[1, 2, 8], Bool, false),
//     ];
//     let builder = PkixEvidenceBuilder::new();
//     assert_eq!(builder.known_claims.len(), claims.len());
//     for (name, suffix, value_type, repeatable) in claims {
//         let config = builder.known_claims.iter().find(|config| config.name == *name).unwrap();
//         let expected = oid(&[oids::ID_EVIDENCE.as_ref(), *suffix].concat());
//         assert_eq!(config.oid, expected, "{name}");
//         assert_eq!(&config.valuetype, value_type, "{name}");
//         assert_eq!(config.allow_duplicates, *repeatable, "{name}");
//     }
// }
//
// #[test]
// fn known_claim_aliases_resolve_and_encode_transaction_timestamp() {
//     let mut builder = PkixEvidenceBuilder::new();
//     builder
//         .add_claim_by_name(eat::EAT_IAT_NAME.into(), Some(ClaimValue::Time(0)))
//         .unwrap();
//
//     let claim = &builder.elements[0].claims[0];
//     assert_eq!(claim.claim_type, oids::ID_EVIDENCE_CLAIM_TRANSACTION_TIMESTAMP.clone());
//     let mut expected_time = vec![0x18, 0x0f];
//     expected_time.extend_from_slice(b"19700101000000Z");
//     assert_eq!(claim.value.as_bytes(), expected_time);
// }
//
// #[test]
// fn known_claims_have_only_the_configured_alternate_name() {
//     let builder = PkixEvidenceBuilder::new();
//     for config in builder.known_claims.iter() {
//         if config.oid == *oids::ID_EVIDENCE_CLAIM_TRANSACTION_TIMESTAMP {
//             assert_eq!(config.alt_names, [eat::EAT_IAT_NAME]);
//         } else {
//             assert!(config.alt_names.is_empty(), "{}", config.name);
//         }
//     }
// }
//
// #[test]
// fn eat_claim_names_match_draft_names_without_redundant_aliases() {
//     let builder = PkixEvidenceBuilder::new();
//     let cases = [
//         (
//             eat::EAT_NONCE_NAME,
//             "nonce",
//             oids::ID_EVIDENCE_CLAIM_TRANSACTION_NONCE.clone(),
//         ),
//         (
//             eat::EAT_OEMID_NAME,
//             "oemid",
//             oids::ID_EVIDENCE_CLAIM_PLATFORM_OEMID.clone(),
//         ),
//         (
//             eat::EAT_HWMODEL_NAME,
//             "hwmodel",
//             oids::ID_EVIDENCE_CLAIM_PLATFORM_HWMODEL.clone(),
//         ),
//         (
//             eat::EAT_HWVERSION_NAME,
//             "hwversion",
//             oids::ID_EVIDENCE_CLAIM_PLATFORM_HWVERSION.clone(),
//         ),
//         (
//             eat::EAT_SWNAME_NAME,
//             "swname",
//             oids::ID_EVIDENCE_CLAIM_PLATFORM_SWNAME.clone(),
//         ),
//         (
//             eat::EAT_SWVERSION_NAME,
//             "swversion",
//             oids::ID_EVIDENCE_CLAIM_PLATFORM_SWVERSION.clone(),
//         ),
//         (
//             eat::EAT_DBGSTAT_NAME,
//             "dbgstat",
//             oids::ID_EVIDENCE_CLAIM_PLATFORM_DEBUGSTAT.clone(),
//         ),
//         (
//             eat::EAT_UPTIME_NAME,
//             "uptime",
//             oids::ID_EVIDENCE_CLAIM_PLATFORM_UPTIME.clone(),
//         ),
//         (
//             eat::EAT_BOOTCOUNT_NAME,
//             "bootcount",
//             oids::ID_EVIDENCE_CLAIM_PLATFORM_BOOTCOUNT.clone(),
//         ),
//     ];
//
//     for (eat_name, draft_name, expected_oid) in cases {
//         assert_eq!(eat_name, draft_name);
//         let config = super::known_claims::get_claim_config_by_name(&builder.known_claims, eat_name).unwrap();
//         assert_eq!(config.name, draft_name);
//         assert_eq!(config.oid, expected_oid);
//         assert!(config.alt_names.is_empty(), "{draft_name}");
//     }
// }
//
// #[test]
// fn custom_claim_aliases_are_rejected_when_they_shadow_known_names() {
//     let mut builder = PkixEvidenceBuilder::new();
//     let original_len = builder.known_claims.len();
//     let before = builder
//         .known_claims
//         .iter()
//         .map(|config| (config.name.clone(), config.alt_names.clone(), config.oid.clone()))
//         .collect::<Vec<_>>();
//     let mut custom = builder
//         .known_claims
//         .iter()
//         .find(|config| config.name == "key_identifier")
//         .unwrap()
//         .clone();
//     custom.alt_names = vec!["key-alias".into(), "vendor".into()];
//     assert_eq!(
//         builder.add_known_claim_config(custom),
//         Err(PkixAttestErrorCode::DuplicateClaimName)
//     );
//     assert_eq!(builder.known_claims.len(), original_len);
//     let after = builder
//         .known_claims
//         .iter()
//         .map(|config| (config.name.clone(), config.alt_names.clone(), config.oid.clone()))
//         .collect::<Vec<_>>();
//     assert_eq!(after, before);
//
//     let mut custom = builder
//         .known_claims
//         .iter()
//         .find(|config| config.name == "key_identifier")
//         .unwrap()
//         .clone();
//     custom.alt_names = vec!["key-alias".into()];
//     builder.add_known_claim_config(custom).unwrap();
//
//     builder
//         .add_claim_by_name("key-alias".into(), Some(ClaimValue::String("key".into())))
//         .unwrap();
//     builder
//         .add_claim_by_name("vendor".into(), Some(ClaimValue::String("vendor".into())))
//         .unwrap();
//
//     let claims = builder
//         .elements
//         .iter()
//         .flat_map(|element| element.claims.iter())
//         .collect::<Vec<_>>();
//     assert!(
//         claims
//             .iter()
//             .any(|claim| claim.claim_type == *oids::ID_EVIDENCE_CLAIM_KEY_IDENTIFIER)
//     );
//     assert!(
//         claims
//             .iter()
//             .any(|claim| claim.claim_type == *oids::ID_EVIDENCE_CLAIM_PLATFORM_VENDOR)
//     );
// }
//
// #[test]
// #[allow(deprecated)]
// fn claim_config_registration_uses_shared_name_collision_checker() {
//     use super::known_claims::{KNOWN_CLAIM_METADATA, has_duplicate_names};
//
//     assert!(!has_duplicate_names(&["one", "Two"]));
//     assert!(has_duplicate_names(&["same", "same"]));
//     assert!(!has_duplicate_names(&["vendor", "Vendor"]));
//
//     let builder = PkixEvidenceBuilder::new();
//     assert_eq!(builder.known_claims.len(), KNOWN_CLAIM_METADATA.len());
//     for (config, metadata) in builder.known_claims.iter().zip(KNOWN_CLAIM_METADATA) {
//         assert_eq!(config.name, metadata.name);
//         assert_eq!(
//             config.alt_names,
//             metadata
//                 .alt_names
//                 .iter()
//                 .map(|name| (*name).to_string())
//                 .collect::<Vec<_>>()
//         );
//     }
//
//     let custom_config = |name: &str, suffix: u32, alt_names: &[&str]| {
//         let mut config = ClaimConfig::new(
//             name,
//             oid(&[1, 3, 6, 1, 4, 1, 55555, suffix]),
//             oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
//             ClaimValueType::Utf8String,
//             false,
//         );
//         config.alt_names = alt_names.iter().map(|name| (*name).to_string()).collect();
//         config
//     };
//
//     let collisions = [
//         ("vendor", &[][..]),
//         ("new-claim", &["vendor"][..]),
//         ("iat", &[][..]),
//         ("new-claim", &["iat"][..]),
//         ("same", &["same"][..]),
//         ("new-claim", &["repeat", "repeat"][..]),
//     ];
//     for (index, (name, aliases)) in collisions.into_iter().enumerate() {
//         let mut builder = PkixEvidenceBuilder::new();
//         let original_len = builder.known_claims.len();
//         assert_eq!(
//             builder.add_known_claim_config(custom_config(name, index as u32 + 1, aliases)),
//             Err(PkixAttestErrorCode::DuplicateClaimName),
//             "{name} {aliases:?}"
//         );
//         assert_eq!(builder.known_claims.len(), original_len);
//     }
//
//     let mut case_sensitive = PkixEvidenceBuilder::new();
//     case_sensitive
//         .add_known_claim_config(custom_config("Vendor", 100, &[]))
//         .unwrap();
//
//     let mut existing_alias = PkixEvidenceBuilder::new();
//     existing_alias
//         .add_known_claim_config(custom_config("first", 101, &["shared"]))
//         .unwrap();
//     assert_eq!(
//         existing_alias.add_known_claim_config(custom_config("second", 102, &["shared"])),
//         Err(PkixAttestErrorCode::DuplicateClaimName)
//     );
// }
//
// #[test]
// fn claim_config_replacement_is_collision_checked_before_mutation() {
//     let mut builder = PkixEvidenceBuilder::new();
//     let mut replacement = builder
//         .known_claims
//         .iter()
//         .find(|config| config.name == "key_identifier")
//         .unwrap()
//         .clone();
//     replacement.name = "renamed-key-identifier".into();
//     replacement.alt_names = vec!["renamed-key".into()];
//     builder.add_known_claim_config(replacement).unwrap();
//     assert!(super::known_claims::get_claim_config_by_name(&builder.known_claims, "renamed-key").is_some());
//
//     let before = builder
//         .known_claims
//         .iter()
//         .map(|config| (config.name.clone(), config.alt_names.clone(), config.oid.clone()))
//         .collect::<Vec<_>>();
//     let mut conflicting_replacement = builder
//         .known_claims
//         .iter()
//         .find(|config| config.name == "renamed-key-identifier")
//         .unwrap()
//         .clone();
//     conflicting_replacement.alt_names = vec!["vendor".into()];
//     assert_eq!(
//         builder.add_known_claim_config(conflicting_replacement),
//         Err(PkixAttestErrorCode::DuplicateClaimName)
//     );
//     let after = builder
//         .known_claims
//         .iter()
//         .map(|config| (config.name.clone(), config.alt_names.clone(), config.oid.clone()))
//         .collect::<Vec<_>>();
//     assert_eq!(after, before);
// }
//
// #[test]
// fn timestamp_alias_preserves_validation_and_duplicate_rules() {
//     let mut invalid = PkixEvidenceBuilder::new();
//     assert_eq!(
//         invalid.add_claim_by_name(eat::EAT_IAT_NAME.into(), Some(ClaimValue::Int(0))),
//         Err(PkixAttestErrorCode::InvalidClaimValue)
//     );
//
//     let mut duplicate = PkixEvidenceBuilder::new();
//     duplicate.set_replace_if_dup(false);
//     duplicate
//         .add_claim_by_name("timestamp".into(), Some(ClaimValue::Time(0)))
//         .unwrap();
//     assert_eq!(
//         duplicate.add_claim_by_name(eat::EAT_IAT_NAME.into(), Some(ClaimValue::Time(1))),
//         Err(PkixAttestErrorCode::DuplicateNotAllowed)
//     );
// }
//
// #[test]
// fn claim_config_constructor_starts_without_alternate_names() {
//     let config = ClaimConfig::new(
//         "custom",
//         oid(&[1, 2, 3]),
//         oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
//         ClaimValueType::Utf8String,
//         false,
//     );
//     assert!(config.alt_names.is_empty());
// }
//
// #[test]
// fn known_oids_are_fixed_and_validation_uses_them() {
//     let mut builder = PkixEvidenceBuilder::new();
//     builder
//         .add_claim_by_name("key_identifier".into(), Some(ClaimValue::String("key".into())))
//         .unwrap();
//     let tbs = builder.to_tbs_evidence().unwrap();
//     assert_eq!(
//         tbs.reported_elements[0].element_type,
//         oids::ID_EVIDENCE_ELEMENT_KEY.clone()
//     );
//     assert_eq!(
//         tbs.reported_elements[0].claims[0].claim_type,
//         oids::ID_EVIDENCE_CLAIM_KEY_IDENTIFIER.clone()
//     );
//     assert_eq!(tbs.validate(), Ok(()));
//
//     let mut unknown_key_identifier = tbs.clone();
//     unknown_key_identifier.reported_elements[0].claims[0].claim_type = oid(&[1, 2, 3]);
//     assert_eq!(
//         unknown_key_identifier.validate(),
//         Err(asn1::EvidenceValidationError::MissingKeyIdentifier)
//     );
//
//     let mut incomplete = PkixEvidenceBuilder::new();
//     incomplete
//         .add_claim_by_name("key_extractable".into(), Some(ClaimValue::Bool(true)))
//         .unwrap();
//     assert_eq!(
//         incomplete.to_tbs_evidence(),
//         Err(PkixAttestErrorCode::MissingKeyIdentifier)
//     );
// }
//
// #[test]
// fn renamed_api_and_legacy_aliases_refer_to_the_same_types_and_oids() {
//     let mut builder = PkixEvidenceBuilder::new();
//     builder
//         .add_claim_by_name("key_identifier".into(), Some(ClaimValue::String("key".into())))
//         .unwrap();
//
//     let claim: asn1::ReportedClaim = builder.elements[0].claims[0].clone();
//     let legacy_claim: asn1::ReportedAttribute = claim.clone();
//     let _: asn1::AttributeValue = legacy_claim.value.clone();
//     let _: Element = builder.new_element_from_string("key".into()).unwrap();
//
//     assert_eq!(
//         oids::ID_EVIDENCE_CLAIM_KEY_IDENTIFIER.as_ref(),
//         oids::ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_IDENTIFIER.as_ref()
//     );
//     assert_eq!(
//         oids::ID_EVIDENCE_ELEMENT_KEY.as_ref(),
//         oids::ID_PKIX_EVIDENCE_ENTITY_KEY.as_ref()
//     );
//
//     #[allow(deprecated)]
//     {
//         let mut legacy_builder = PkixEvidenceBuilder::new();
//         let entity_config: EntityConfig = legacy_builder
//             .known_elements
//             .iter()
//             .find(|config| config.name == "key")
//             .unwrap()
//             .clone();
//         legacy_builder.add_known_entity_config(entity_config);
//         let claim_config: AttributeConfig = legacy_builder
//             .known_claims
//             .iter()
//             .find(|config| config.name == "key_identifier")
//             .unwrap()
//             .clone();
//         let mut legacy_by_name = PkixEvidenceBuilder::new();
//         legacy_by_name
//             .add_attribute_by_name("key_identifier".into(), Some(ClaimValue::String("key".into())))
//             .unwrap();
//         assert_eq!(
//             legacy_by_name.elements[0].claims[0].value.as_bytes(),
//             claim.value.as_bytes()
//         );
//
//         let mut legacy_by_oid = PkixEvidenceBuilder::new();
//         legacy_by_oid
//             .add_attribute_by_oid(
//                 &oids::ID_EVIDENCE_CLAIM_KEY_IDENTIFIER.clone(),
//                 Some(ClaimValue::String("key".into())),
//                 false,
//             )
//             .unwrap();
//         assert_eq!(
//             legacy_by_oid.elements[0].claims[0].value.as_bytes(),
//             claim.value.as_bytes()
//         );
//     }
// }
//
// #[test]
// fn direct_evidence_validation_checks_known_claims_and_singletons() {
//     let mut builder = PkixEvidenceBuilder::new();
//     builder
//         .add_claim_by_name("key_identifier".into(), Some(ClaimValue::String("key".into())))
//         .unwrap();
//     builder
//         .add_claim_by_name("key_extractable".into(), Some(ClaimValue::Bool(true)))
//         .unwrap();
//     let mut signed = evidence();
//     signed.tbs = builder.to_tbs_evidence().unwrap();
//     let claim = signed.tbs.reported_elements[0].claims[1].clone();
//     signed.tbs.reported_elements[0].claims.push(claim);
//     assert_eq!(signed.validate(), Err(asn1::EvidenceValidationError::DuplicateClaim));
//     signed.tbs.reported_elements[0].claims.pop();
//     signed.tbs.reported_elements[0].claims[1].value = Any::new(vec![0x04, 0x01, 0x01]);
//     assert_eq!(signed.validate(), Err(asn1::EvidenceValidationError::InvalidClaimValue));
//
//     let platform = asn1::ReportedElement::new(
//         oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
//         vec![asn1::ReportedClaim::new(
//             oids::ID_EVIDENCE_CLAIM_PLATFORM_VENDOR.clone(),
//             Any::new(vec![0x0c, 0x01, b'v']),
//         )],
//     );
//     signed.tbs.reported_elements = vec![platform.clone(), platform];
//     assert_eq!(signed.validate(), Err(asn1::EvidenceValidationError::DuplicateElement));
// }
//
// #[test]
// fn evidence_der_matches_known_answer_and_round_trips() {
//     let expected = vec![
//         0x30, 0x2c, 0x30, 0x16, 0x02, 0x01, 0x01, 0x30, 0x11, 0x30, 0x0f, 0x06, 0x02, 0x2a, 0x04, 0x30, 0x09, 0x30,
//         0x07, 0x06, 0x02, 0x2a, 0x03, 0x01, 0x01, 0xff, 0x30, 0x12, 0x30, 0x10, 0x30, 0x05, 0xa0, 0x03, 0x04, 0x01,
//         0x01, 0x30, 0x04, 0x06, 0x02, 0x2a, 0x03, 0x04, 0x01, 0x55,
//     ];
//     let original = evidence();
//     assert_eq!(original.validate(), Ok(()));
//     assert_eq!(rasn::der::encode(&original).unwrap(), expected);
//     let decoded: asn1::Evidence = rasn::der::decode(&expected).unwrap();
//     assert_eq!(decoded, original);
// }
//
// #[test]
// fn signer_and_intermediate_certificate_tags_are_explicit() {
//     let key_id = asn1::SignerIdentifier::new(Some(vec![1].into()), None, None);
//     assert_eq!(
//         rasn::der::encode(&key_id).unwrap(),
//         vec![0x30, 0x05, 0xa0, 0x03, 0x04, 0x01, 0x01]
//     );
//
//     let spki: SubjectPublicKeyInfo = rasn::der::decode(SPKI_DER).unwrap();
//     let sid = asn1::SignerIdentifier::new(None, Some(spki), None);
//     let mut expected = vec![0x30, 0x0e, 0xa1, 0x0c];
//     expected.extend_from_slice(SPKI_DER);
//     assert_eq!(rasn::der::encode(&sid).unwrap(), expected);
//
//     let certificate: rasn_pkix::Certificate = rasn::der::decode(CERT_DER).unwrap();
//     let sid = asn1::SignerIdentifier::new(None, None, Some(certificate.clone()));
//     let mut expected = vec![0x30, (CERT_DER.len() + 2) as u8, 0xa2, CERT_DER.len() as u8];
//     expected.extend_from_slice(CERT_DER);
//     assert_eq!(rasn::der::encode(&sid).unwrap(), expected);
//
//     let mut signed = evidence();
//     signed.intermediate_certificates = Some(vec![certificate]);
//     let encoded = rasn::der::encode(&signed).unwrap();
//     let mut suffix = vec![0xa0, (CERT_DER.len() + 2) as u8, 0x30, CERT_DER.len() as u8];
//     suffix.extend_from_slice(CERT_DER);
//     assert!(encoded.ends_with(&suffix));
//     assert_eq!(rasn::der::decode::<asn1::Evidence>(&encoded).unwrap(), signed);
// }
//
// #[test]
// fn evidence_validation_rejects_invalid_structure() {
//     let mut invalid = evidence();
//     invalid.tbs.version = Integer::from(2);
//     assert!(invalid.validate().is_err());
//     invalid = evidence();
//     invalid.tbs.reported_elements.clear();
//     assert_eq!(
//         invalid.validate(),
//         Err(asn1::EvidenceValidationError::NoReportedElements)
//     );
//     invalid = evidence();
//     invalid.tbs.reported_elements[0].claims.clear();
//     assert_eq!(invalid.validate(), Err(asn1::EvidenceValidationError::EmptyElement));
//     invalid = evidence();
//     invalid.signatures.clear();
//     assert_eq!(invalid.validate(), Err(asn1::EvidenceValidationError::NoSignatures));
//     invalid = evidence();
//     invalid.signatures[0].sid = asn1::SignerIdentifier::new(None, None, None);
//     assert_eq!(
//         invalid.validate(),
//         Err(asn1::EvidenceValidationError::MissingSignerIdentifier)
//     );
//     invalid = evidence();
//     invalid.signatures[0].signature_value = Vec::new().into();
//     assert_eq!(invalid.validate(), Err(asn1::EvidenceValidationError::EmptySignature));
// }
