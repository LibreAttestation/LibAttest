use super::*;
use crate::formats::pkixattest::{PkixAttestError, SignedPkixEvidence};
use crate::formats::pkixattest::asn1;
use crate::formats::pkixattest::oids;
use rasn::prelude::{Any, Integer, ObjectIdentifier, Oid, Utf8String};

/// Lifetime of the test certificates: long enough for any test run. They start 5 minutes in the past.
const CERT_LIFETIME: std::time::Duration = std::time::Duration::from_secs(60 * 60);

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

fn parse(der: &[u8]) -> Result<SignedPkixEvidence<'static>, PkixAttestError> {
    SignedPkixEvidence::from_der(der, None, None)
}

fn parse_error(evidence: asn1::Evidence) -> PkixAttestError {
    parse(&rasn::der::encode(&evidence).unwrap()).unwrap_err()
}

fn assert_profile_violation(error: PkixAttestError, expected: &str) {
    assert!(
        matches!(&error, PkixAttestError::ProfileViolation(message) if message.contains(expected)),
        "{error:?}"
    );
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
    let original = evidence(vec![platform.clone()]);
    let der = rasn::der::encode(&original).unwrap();
    let parsed = parse(&der).unwrap();
    assert_eq!(parsed.elements().len(), 1);
    assert_eq!(parsed.tbs_der().unwrap(), rasn::der::encode(&original.tbs).unwrap());
    let mut non_canonical = vec![der[0], 0x81, der[1]];
    non_canonical.extend_from_slice(&der[2..]);
    assert!(matches!(parse(&non_canonical), Err(PkixAttestError::InvalidEncoding(_))));

    let mut with_trailing_data = der;
    with_trailing_data.push(0);
    assert!(matches!(
        parse(&with_trailing_data),
        Err(PkixAttestError::InvalidEncoding(message)) if message.contains("trailing data")
    ));

    let mut empty_key_id = evidence(vec![platform]);
    empty_key_id.signatures[0].sid.key_id = Some(Vec::new().into());
    assert_profile_violation(parse_error(empty_key_id), "EmptySignerKeyId");
}

#[test]
fn decodes_intermediate_certificates_as_canonical_crypto_certificates() {
    let key = crate::crypto::SigningKey::generate(crate::crypto::SigningAlg::MlDsa44).unwrap();
    let certificate = crate::crypto::x509::create_test_ca_certificate(&key, "CN=Parser Intermediate", CERT_LIFETIME).unwrap();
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

/// One payload with an unknown element and, in the platform element, an unknown claim.
fn evidence_with_unrecognized_items() -> (Vec<u8>, ObjectIdentifier, ObjectIdentifier) {
    let unknown_element = oid(&[1, 3, 6, 1, 4, 1, 99999, 1]);
    let unknown_claim = oid(&[1, 3, 6, 1, 4, 1, 99999, 2]);
    let platform = asn1::ReportedElement::new(
        oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
        vec![
            claim(oids::ID_EVIDENCE_CLAIM_PLATFORM_VENDOR.clone(), Utf8String::from("vendor")),
            claim(unknown_claim.clone(), true),
        ],
    );
    let unknown = asn1::ReportedElement::new(unknown_element.clone(), vec![claim(unknown_claim.clone(), true)]);
    let der = rasn::der::encode(&evidence(vec![platform, unknown])).unwrap();
    (der, unknown_element, unknown_claim)
}

#[test]
fn from_der_is_strict() {
    let (der, _, unknown_claim) = evidence_with_unrecognized_items();
    // The first unrecognized item in document order is the error.
    assert_eq!(
        parse(&der).unwrap_err(),
        PkixAttestError::Unrecognized(UnrecognizedItem::Claim {
            element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
            claim_type: unknown_claim,
        })
    );

    // The unsigned payload's decoder is Strict too.
    let tbs = asn1::TbsEvidence::new(
        Integer::from(1),
        vec![asn1::ReportedElement::new(oid(&[1, 3, 6, 1, 4, 1, 99999, 1]), vec![claim(oid(&[1, 2, 3]), true)])],
    );
    let result = <crate::formats::pkixattest::PkixEvidenceBuilder as crate::formats::EvidenceFormat>::decode(
        &rasn::der::encode(&tbs).unwrap(),
    );
    assert!(matches!(
        result,
        Err(crate::formats::FormatError::PkixAttestError(PkixAttestError::Unrecognized(UnrecognizedItem::Element(_))))
    ));
}

#[test]
fn unrecognized_items_are_shown_with_dotted_oids() {
    let element = UnrecognizedItem::Element(oid(&[1, 3, 6, 1, 4, 1, 99999, 1]));
    let claim = UnrecognizedItem::Claim { element_type: oid(&[1, 2, 3]), claim_type: oid(&[1, 2, 4]) };
    assert_eq!(element.to_string(), "element 1.3.6.1.4.1.99999.1");
    assert_eq!(claim.to_string(), "claim 1.2.4 in element 1.2.3");
    assert_eq!(
        serde_json::to_value(&element).unwrap(),
        serde_json::json!({"type": "element", "element_type": "1.3.6.1.4.1.99999.1"})
    );
    assert_eq!(
        serde_json::to_value(&claim).unwrap(),
        serde_json::json!({"type": "claim", "element_type": "1.2.3", "claim_type": "1.2.4"})
    );
    assert_eq!(
        PkixAttestError::Unrecognized(element).to_string(),
        "unrecognized element 1.3.6.1.4.1.99999.1"
    );
}

#[cfg(feature = "allow_lenient_parsing")]
#[test]
fn the_choice_of_strictness_accepts_and_lists_unrecognized_items() {
    use crate::formats::{EvidenceFormat, Strictness};

    let (der, unknown_element, unknown_claim) = evidence_with_unrecognized_items();
    let expected = vec![
        UnrecognizedItem::Claim {
            element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
            claim_type: unknown_claim,
        },
        UnrecognizedItem::Element(unknown_element),
    ];
    for strictness in [Strictness::Lenient, Strictness::StrictIgnoreUnrecognized] {
        let parsed = SignedPkixEvidence::from_der_with(&der, strictness, None, None).unwrap();
        assert_eq!(parsed.unrecognized(), expected);
        assert_eq!(parsed.strictness(), strictness);
        assert_eq!(parsed.elements().len(), 2);
        let via_trait = <SignedPkixEvidence<'static> as EvidenceFormat>::decode_with(&der, strictness).unwrap();
        assert_eq!(via_trait.unrecognized(), expected);
    }

    // Strict is from_der.
    assert_eq!(
        SignedPkixEvidence::from_der_with(&der, Strictness::Strict, None, None).unwrap_err(),
        parse(&der).unwrap_err()
    );

    // Everything else is the same in every mode: trailing data is rejected even when Lenient.
    let mut trailing = der;
    trailing.push(0);
    assert!(matches!(
        SignedPkixEvidence::from_der_with(&trailing, Strictness::Lenient, None, None),
        Err(PkixAttestError::InvalidEncoding(_))
    ));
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
    assert_profile_violation(parse_error(evidence(vec![element])), "ClaimElementMismatch");
}

#[test]
fn validates_fips_level_and_common_criteria_eal() {
    let platform = |claims| asn1::ReportedElement::new(oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(), claims);
    assert_profile_violation(parse_error(evidence(vec![platform(vec![claim(
            oids::ID_EVIDENCE_CLAIM_PLATFORM_FIPSLEVEL.clone(),
            Integer::from(0),
        )])])), "InvalidFipsLevel");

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
    assert_profile_violation(parse_error(evidence(vec![platform(invalid_eal)])), "InvalidCcEalLevel");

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
    assert_profile_violation(parse_error(evidence(vec![key])), "ContradictoryDeviceBound");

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
