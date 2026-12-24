//! The light CMS model needs no opaque slot for in-profile Evidence, and re-encodes it exactly.
//!
//! The Evidence is LibAttest's own signed output: a certified signer (`issuerAndSerialNumber`, one
//! certificate, `signing-certificate-v2`) and an uncertified one (`subjectKeyIdentifier`, no
//! certificates) cover the two `sid` forms. The tests that need something LibAttest doesn't emit
//! edit that output, which decoding accepts since it doesn't verify signatures.

use rasn::prelude::{Any, ObjectIdentifier, Oid, SetOf};
use rasn_pkix::AlgorithmIdentifier;

use crate::codecs::der::{decode_der_exact, encode, encode_any};
use crate::crypto::ak::AkSigner;
use crate::crypto::x509::parse_certificates;
use crate::crypto::{SigningAlg, SigningKey};
use crate::formats::pkixevidence::asn1::{Attribute, ContentInfo, SignedData, SigningCertificateV2};
use crate::formats::pkixevidence::{oids, PkixEvidence, PkixEvidenceBuilder, Unverified};
use crate::formats::EvidenceFormat;

const JSON: &str = r#"{
    "platform": { "vendor": "Acme", "fipslevel": 2 },
    "transaction": { "nonce": "AAEC", "timestamp": 1763726400 },
    "key": [ { "key_identifier": "k1", "key_purpose": ["sign"] } ] }"#;

fn attribute(oid: &ObjectIdentifier, value: Any) -> Attribute {
    Attribute { attr_type: oid.clone(), attr_values: SetOf::from_vec(vec![value]) }
}

/// Signed Evidence from the fixture AK: certified, or identified by a key ID only.
fn signed_evidence(certified: bool) -> Vec<u8> {
    let key_der = crate::codecs::pem::decode(include_bytes!("fixtures/ak-ecdsa.key")).unwrap().1;
    let key = SigningKey::import(SigningAlg::Ecdsa(256), &key_der).unwrap();
    let certificate = parse_certificates(include_bytes!("fixtures/ak-ecdsa.crt")).unwrap().remove(0);
    let signer = if certified {
        AkSigner::from_certificate(certificate, Vec::new())
    } else {
        AkSigner::from_spki(certificate.subject_public_key_info_der().unwrap())
    };
    let mut builder = PkixEvidenceBuilder::from_json_with_registries(JSON, None, None).unwrap();
    builder.add_signer(signer.with_key(&key)).unwrap();
    builder.sign().unwrap().to_der().unwrap()
}

/// The `SignedData` of signed Evidence, for a test to edit.
fn signed_data(certified: bool) -> SignedData {
    let content_info: ContentInfo = decode_der_exact(&signed_evidence(certified)).unwrap();
    decode_der_exact(content_info.content.as_bytes()).unwrap()
}

/// The DER of the `ContentInfo` around `signed_data`.
fn wrap(signed_data: &SignedData) -> Vec<u8> {
    let content_info = ContentInfo { content_type: oids::ID_SIGNED_DATA.clone(), content: encode_any(signed_data).unwrap() };
    encode(&content_info).unwrap()
}

/// RFC 5754 section 2: SHA-2 parameters may be absent or NULL, so they don't decide which digest an
/// entry names.
#[test]
fn digest_algorithms_are_matched_by_oid_alone() {
    let mut signed_data = signed_data(false);
    let mut with_null = AlgorithmIdentifier { algorithm: oids::ID_SHA256.clone(), parameters: None };
    with_null.parameters = Some(Any::new(vec![0x05, 0x00]));
    signed_data.digest_algorithms = SetOf::from_vec(vec![with_null]);
    PkixEvidence::from_der(&wrap(&signed_data), None, None).unwrap();
}

#[test]
fn in_profile_evidence_needs_no_opaque_slot_and_re_encodes_exactly() {
    for certified in [true, false] {
        let der = signed_evidence(certified);
        let evidence = PkixEvidence::from_der(&der, None, None).unwrap();

        // The model re-encodes the input byte for byte, in DER order.
        assert_eq!(evidence.to_der().unwrap(), der);

        // Every opaque slot that the profile excludes is empty.
        let signed_data = &evidence.evidence().unwrap();
        assert_eq!(signed_data.content_type, *oids::ID_SIGNED_DATA);
        let decoded: SignedData = decode_der_exact(signed_data.content.as_bytes()).unwrap();
        assert!(decoded.crls.is_none());
        for certificate in decoded.certificates.iter().flat_map(|certificates| certificates.to_vec()) {
            assert_eq!(certificate.as_bytes()[0], 0x30, "only the certificate alternative");
        }
        let signer_info = evidence.signer_info().unwrap();
        for attribute in signer_info.signed_attrs.iter().flat_map(|attributes| attributes.to_vec()) {
            let signing_certificate_v2 = attribute.attr_type == *oids::ID_AA_SIGNING_CERTIFICATE_V2;
            let known = attribute.attr_type == *oids::ID_CONTENT_TYPE || attribute.attr_type == *oids::ID_MESSAGE_DIGEST;
            assert!(known || signing_certificate_v2, "unrecognized attribute {}", attribute.attr_type);
            if signing_certificate_v2 {
                let value: SigningCertificateV2 = decode_der_exact(attribute.attr_values.to_vec()[0].as_bytes()).unwrap();
                assert!(value.policies.is_none());
                assert!(value.certs.iter().all(|cert| cert.issuer_serial.is_none()));
            }
        }
        assert!(signer_info.unsigned_attrs.is_none());

        // The certificate in the Evidence is the one that was put in.
        assert_eq!(evidence.certificates().len(), usize::from(certified));
        assert_eq!(evidence.elements.len(), 3);

        // PEM carries the same DER.
        assert_eq!(PkixEvidence::from_pem(&evidence.to_pem().unwrap(), None, None).unwrap().to_der().unwrap(), der);
    }
}

#[test]
fn trailing_data_and_non_canonical_lengths_are_rejected_in_every_mode() {
    use crate::formats::pkixevidence::errors::{EvidenceValidationError, PkixEvidenceError};
    let der = signed_evidence(false);
    let mut trailing = der.clone();
    trailing.push(0);
    // The outer length, in the long form with one byte more than it needs.
    assert_eq!(der[1], 0x82, "a two-byte length");
    let non_canonical = [&[der[0], 0x83, 0x00][..], &der[2..]].concat();
    let invalid = PkixEvidenceError::InvalidEvidence(EvidenceValidationError::InvalidEncoding);
    for bad in [trailing, non_canonical, der[..der.len() - 1].to_vec()] {
        assert_eq!(PkixEvidence::from_der(&bad, None, None).unwrap_err(), invalid);
        #[cfg(feature = "allow_lenient_parsing")]
        assert_eq!(
            PkixEvidence::from_der_with(&bad, crate::formats::ParsingMode::Lenient, None, None).unwrap_err(),
            invalid
        );
    }
}

#[test]
fn unrecognized_items_are_shown_with_dotted_oids() {
    use crate::formats::pkixevidence::errors::UnrecognizedItem;
    use crate::formats::pkixevidence::errors::{PkixEvidenceError};
    let oid = |arcs: &[u32]| Oid::new(arcs).unwrap().to_owned();
    for (item, text, json) in [
        (
            UnrecognizedItem::Element(oid(&[1, 2, 3])),
            "element 1.2.3",
            serde_json::json!({"type": "element", "element_type": "1.2.3"}),
        ),
        (
            UnrecognizedItem::Claim { element_type: oid(&[1, 2, 3]), claim_type: oid(&[1, 2, 4]) },
            "claim 1.2.4 in element 1.2.3",
            serde_json::json!({"type": "claim", "element_type": "1.2.3", "claim_type": "1.2.4"}),
        ),
        (
            UnrecognizedItem::SignedAttribute(oid(&[1, 2, 5])),
            "signed attribute 1.2.5",
            serde_json::json!({"type": "signed_attribute", "oid": "1.2.5"}),
        ),
        (
            UnrecognizedItem::UnsignedAttribute(oid(&[1, 2, 6])),
            "unsigned attribute 1.2.6",
            serde_json::json!({"type": "unsigned_attribute", "oid": "1.2.6"}),
        ),
    ] {
        assert_eq!(item.to_string(), text);
        assert_eq!(serde_json::to_value(&item).unwrap(), json);
        assert_eq!(PkixEvidenceError::Unrecognized(item).to_string(), format!("unrecognized {text}"));
    }
}

/// In-profile Evidence with one extra unsigned attribute, of a type nobody knows; and that
/// attribute, as reported.
fn evidence_with_unknown_unsigned_attribute() -> (Vec<u8>, crate::formats::pkixevidence::errors::UnrecognizedItem) {
    let unknown = Oid::new(&[1u32, 2, 3, 4]).unwrap().to_owned();
    let mut signed_data = signed_data(false);
    let mut signer_info = signed_data.signer_infos.to_vec()[0].clone();
    signer_info.unsigned_attrs = Some(SetOf::from_vec(vec![attribute(&unknown, Any::new(vec![0x05, 0x00]))]));
    signed_data.signer_infos = SetOf::from_vec(vec![signer_info]);
    (wrap(&signed_data), crate::formats::pkixevidence::errors::UnrecognizedItem::UnsignedAttribute(unknown))
}

/// A Strict decoder rejects what it does not recognize with the same item that a lenient decode
/// reports.
#[test]
fn strict_decoding_rejects_an_unrecognized_item_with_the_item() {
    use crate::formats::pkixevidence::errors::PkixEvidenceError;
    let (der, item) = evidence_with_unknown_unsigned_attribute();
    assert_eq!(PkixEvidence::from_der(&der, None, None).unwrap_err(), PkixEvidenceError::Unrecognized(item));
}

/// `StrictIgnoreUnrecognized` rejects an unrecognized attribute like Strict; `Lenient` accepts and
/// reports it.
#[cfg(feature = "allow_lenient_parsing")]
#[test]
fn lenient_decoding_reports_the_item_that_strict_decoding_rejects() {
    use crate::formats::pkixevidence::errors::PkixEvidenceError;
    use crate::formats::ParsingMode;
    let (der, item) = evidence_with_unknown_unsigned_attribute();
    assert_eq!(
        PkixEvidence::from_der_with(&der, ParsingMode::StrictIgnoreUnrecognized, None, None).unwrap_err(),
        PkixEvidenceError::Unrecognized(item.clone())
    );
    let evidence = PkixEvidence::from_der_with(&der, ParsingMode::Lenient, None, None).unwrap();
    assert_eq!(evidence.unrecognized(), vec![item]);
}

/// With the choice of mode, in-profile Evidence has nothing to report in any of them.
#[cfg(feature = "allow_lenient_parsing")]
#[test]
fn in_profile_evidence_reports_nothing_in_any_mode() {
    use crate::formats::ParsingMode;
    let der = signed_evidence(false);
    for parsing_mode in [ParsingMode::Strict, ParsingMode::StrictIgnoreUnrecognized, ParsingMode::Lenient] {
        let evidence = PkixEvidence::from_der_with(&der, parsing_mode, None, None).unwrap();
        assert_eq!(evidence.parsing_mode(), parsing_mode);
        assert!(evidence.unrecognized().is_empty());
    }
}

/// Through `EvidenceFormat`, signed Evidence is DER or PEM in, DER out; its JSON form says that it
/// is unverified; and a PEM block must be labelled `EVIDENCE` and hold signed Evidence (a bare
/// payload is not a CMS `ContentInfo`).
#[test]
fn evidence_format_decodes_der_and_pem_and_rejects_a_bare_payload_in_pem() {
    use crate::formats::FormatError;

    let der = signed_evidence(false);
    let evidence = PkixEvidence::<Unverified>::decode(&der).unwrap();
    assert_eq!(evidence.encode().unwrap(), der);
    let pem = evidence.to_pem().unwrap();
    assert_eq!(PkixEvidence::<Unverified>::decode(pem.as_bytes()).unwrap().encode().unwrap(), der);
    assert_eq!(PkixEvidence::<Unverified>::format_metadata().pem_label, Some(crate::formats::pkixevidence::EVIDENCE_PEM_LABEL));

    assert!(matches!(PkixEvidence::<Unverified>::from_json(JSON), Err(FormatError::InvalidEncoding(_))));
    let json: serde_json::Value = serde_json::from_str(&evidence.to_json().unwrap()).unwrap();
    assert_eq!(json["verified"], false);

    let relabelled = pem.replace("EVIDENCE", "CERTIFICATE");
    assert!(PkixEvidence::<Unverified>::decode(relabelled.as_bytes()).is_err());

    let payload = PkixEvidenceBuilder::from_json_with_registries(JSON, None, None).unwrap().get_tbs().unwrap();
    let bare = crate::codecs::pem::encode(crate::formats::pkixevidence::EVIDENCE_PEM_LABEL, &payload).unwrap();
    assert!(PkixEvidence::<Unverified>::decode(bare.as_bytes()).is_err());
}

/// `decode_with` reads PEM too, and keeps the mode it was asked for.
#[cfg(feature = "allow_lenient_parsing")]
#[test]
fn evidence_format_decode_with_reads_pem_in_every_mode() {
    use crate::formats::ParsingMode;
    let pem = PkixEvidence::<Unverified>::decode(&signed_evidence(false)).unwrap().to_pem().unwrap();
    for parsing_mode in [ParsingMode::Strict, ParsingMode::StrictIgnoreUnrecognized, ParsingMode::Lenient] {
        assert_eq!(PkixEvidence::<Unverified>::decode_with(pem.as_bytes(), parsing_mode).unwrap().parsing_mode(), parsing_mode);
    }
}
