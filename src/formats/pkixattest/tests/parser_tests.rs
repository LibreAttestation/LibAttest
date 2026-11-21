use super::*;
use crate::formats::pkixattest::SignedPkixEvidence;
use crate::formats::pkixattest::oids;
use rasn::prelude::{Any, Integer, ObjectIdentifier, Oid, Utf8String};

fn oid(arcs: &[u32]) -> ObjectIdentifier {
    Oid::new(arcs).unwrap().to_owned()
}

fn claim(claim_type: ObjectIdentifier, value: impl rasn::Encode) -> asn1::ReportedClaim {
    asn1::ReportedClaim::new(claim_type, Any::new(rasn::der::encode(&value).unwrap()))
}

fn evidence(elements: Vec<asn1::ReportedElement>) -> asn1::Evidence {
    let tbs = asn1::TbsEvidence::new(Integer::from(1), elements);
    let sid = asn1::SignerIdentifier::new(Some(vec![1].into()), None, None);
    let algorithm = rasn::der::decode(&[0x30, 0x04, 0x06, 0x02, 0x2a, 0x03]).unwrap();
    let signature = asn1::SignatureBlock::new(sid, algorithm, vec![0x55].into());
    asn1::Evidence::new(tbs, vec![signature], None)
}

fn parse(der: &[u8]) -> Result<SignedPkixEvidence<'static>, ParseError> {
    SignedPkixEvidence::from_der(der, None, None)
}

fn parse_error(evidence: asn1::Evidence) -> ParseError {
    parse(&rasn::der::encode(&evidence).unwrap()).unwrap_err()
}

#[test]
fn parses_canonical_evidence_and_rejects_trailing_data() {
    let platform = asn1::ReportedElement::new(
        oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
        vec![claim(
            oids::ID_EVIDENCE_CLAIM_PLATFORM_VENDOR.clone(),
            Utf8String::from("vendor"),
        )],
    );
    let der = rasn::der::encode(&evidence(vec![platform.clone()])).unwrap();
    let parsed = parse(&der).unwrap();
    assert_eq!(parsed.tbs().reported_elements.len(), 1);
    assert_eq!(parsed.tbs_der().unwrap(), rasn::der::encode(parsed.tbs()).unwrap());
    assert!(parsed.unrecognized().is_empty());

    let mut non_canonical = vec![der[0], 0x81, der[1]];
    non_canonical.extend_from_slice(&der[2..]);
    assert!(parse(&non_canonical).is_err());

    let mut with_trailing_data = der;
    with_trailing_data.push(0);
    assert_eq!(parse(&with_trailing_data).unwrap_err(), ParseError::TrailingData);

    let mut empty_key_id = evidence(vec![platform]);
    empty_key_id.signatures[0].sid.key_id = Some(Vec::new().into());
    assert_eq!(
        parse_error(empty_key_id),
        ParseError::Validation(asn1::EvidenceValidationError::EmptySignerKeyId)
    );
}

#[test]
fn decodes_intermediate_certificates_as_canonical_crypto_certificates() {
    let key = crate::crypto::SigningKey::generate(crate::crypto::SigningAlg::MlDsa44).unwrap();
    let certificate = crate::crypto::x509::create_test_ca_certificate(&key, "CN=Parser Intermediate").unwrap();
    let rasn_certificate = rasn::der::decode::<rasn_pkix::Certificate>(certificate.der()).unwrap();
    let platform = asn1::ReportedElement::new(
        oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
        vec![claim(
            oids::ID_EVIDENCE_CLAIM_PLATFORM_VENDOR.clone(),
            Utf8String::from("vendor"),
        )],
    );
    let mut evidence = evidence(vec![platform]);
    evidence.intermediate_certificates = Some(vec![rasn_certificate]);

    let parsed = parse(&rasn::der::encode(&evidence).unwrap()).unwrap();
    assert_eq!(parsed.intermediate_certificates().len(), 1);
    assert_eq!(parsed.intermediate_certificates()[0].der(), certificate.der());
}

#[test]
fn reports_unknown_elements_and_claims_without_rejecting_evidence() {
    let unknown_element = oid(&[1, 3, 6, 1, 4, 1, 99999, 1]);
    let unknown_claim = oid(&[1, 3, 6, 1, 4, 1, 99999, 2]);
    let element = asn1::ReportedElement::new(unknown_element.clone(), vec![claim(unknown_claim.clone(), true)]);
    let parsed = parse(&rasn::der::encode(&evidence(vec![element])).unwrap()).unwrap();
    assert_eq!(parsed.unrecognized(), vec![UnrecognizedItem::Element(unknown_element)]);

    let element = asn1::ReportedElement::new(
        oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
        vec![claim(unknown_claim.clone(), true)],
    );
    let parsed = parse(&rasn::der::encode(&evidence(vec![element])).unwrap()).unwrap();
    assert_eq!(
        parsed.unrecognized(),
        vec![UnrecognizedItem::Claim {
            element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
            claim_type: unknown_claim,
        }]
    );
}

#[test]
fn rejects_known_claims_on_the_wrong_element() {
    let element = asn1::ReportedElement::new(
        oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
        vec![claim(
            oids::ID_EVIDENCE_CLAIM_KEY_IDENTIFIER.clone(),
            Utf8String::from("key"),
        )],
    );
    assert_eq!(
        parse_error(evidence(vec![element])),
        ParseError::Validation(asn1::EvidenceValidationError::ClaimElementMismatch)
    );
}

#[test]
fn validates_fips_level_and_common_criteria_eal() {
    let platform = |claims| asn1::ReportedElement::new(oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(), claims);
    assert_eq!(
        parse_error(evidence(vec![platform(vec![claim(
            oids::ID_EVIDENCE_CLAIM_PLATFORM_FIPSLEVEL.clone(),
            Integer::from(0),
        )])])),
        ParseError::Validation(asn1::EvidenceValidationError::InvalidFipsLevel)
    );

    let invalid_eal = vec![
        claim(
            oids::ID_EVIDENCE_CLAIM_PLATFORM_CCSCHEME.clone(),
            Utf8String::from("ISO15408:2022"),
        ),
        claim(
            oids::ID_EVIDENCE_CLAIM_PLATFORM_CCEALLEVEL.clone(),
            Utf8String::from("EAL4+ava_van.5"),
        ),
    ];
    assert_eq!(
        parse_error(evidence(vec![platform(invalid_eal)])),
        ParseError::Validation(asn1::EvidenceValidationError::InvalidCcEalLevel)
    );

    let valid_eal = vec![
        claim(
            oids::ID_EVIDENCE_CLAIM_PLATFORM_CCSCHEME.clone(),
            Utf8String::from("EUCC v1"),
        ),
        claim(
            oids::ID_EVIDENCE_CLAIM_PLATFORM_CCEALLEVEL.clone(),
            Utf8String::from("EAL4+AVA_VAN.5,ALC_FLR.3"),
        ),
    ];
    assert!(parse(&rasn::der::encode(&evidence(vec![platform(valid_eal)])).unwrap()).is_ok());
}

#[test]
fn rejects_device_bound_claims_that_contradict_key_attributes() {
    let key = asn1::ReportedElement::new(
        oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
        vec![
            claim(oids::ID_EVIDENCE_CLAIM_KEY_IDENTIFIER.clone(), Utf8String::from("key")),
            claim(oids::ID_EVIDENCE_CLAIM_KEY_DEVICE_BOUND.clone(), true),
            claim(oids::ID_EVIDENCE_CLAIM_KEY_LOCAL.clone(), false),
        ],
    );
    assert_eq!(
        parse_error(evidence(vec![key])),
        ParseError::Validation(asn1::EvidenceValidationError::ContradictoryDeviceBound)
    );

    let valid_key = asn1::ReportedElement::new(
        oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
        vec![
            claim(oids::ID_EVIDENCE_CLAIM_KEY_IDENTIFIER.clone(), Utf8String::from("key")),
            claim(oids::ID_EVIDENCE_CLAIM_KEY_DEVICE_BOUND.clone(), true),
            claim(oids::ID_EVIDENCE_CLAIM_KEY_LOCAL.clone(), true),
            claim(oids::ID_EVIDENCE_CLAIM_KEY_EXTRACTABLE.clone(), false),
            claim(oids::ID_EVIDENCE_CLAIM_KEY_NEVER_EXTRACTABLE.clone(), true),
        ],
    );
    assert!(parse(&rasn::der::encode(&evidence(vec![valid_key])).unwrap()).is_ok());
}
