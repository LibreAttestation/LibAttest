//! The light CMS model needs no opaque slot for in-profile Evidence, and re-encodes it exactly.
//!
//! Signing does not exist yet, so the Evidence here is assembled from the model's own types, with dummy signature
//! octets: decoding does not verify signatures. A certified sample (`issuerAndSerialNumber`, one certificate,
//! `signing-certificate-v2`) and an uncertified one (`subjectKeyIdentifier`, no certificates) cover the two `sid`
//! forms.

use rasn::prelude::{Any, Integer, ObjectIdentifier, OctetString, Oid, SetOf};
use rasn_pkix::AlgorithmIdentifier;
use sha2::{Digest, Sha256};

use crate::codecs::der::{decode_der_exact, encode, encode_any};
use crate::crypto::x509::{create_test_ca_certificate, issue_certificate, Certificate};
use crate::crypto::{Signer, SigningAlg, SigningKey};
use crate::formats::pkixattest_cms::asn1::{
    Attribute, ContentInfo, EncapsulatedContentInfo, EssCertIdV2, IssuerAndSerialNumber, SignedData, SignerIdentifier,
    SignerInfo, SigningCertificateV2,
};
use crate::formats::pkixattest_cms::{oids, PkixEvidence, PkixEvidenceBuilder};
use crate::formats::EvidenceFormat;

/// Lifetime of the test certificates: long enough for any test run. They start 5 minutes in the past.
const CERT_LIFETIME: std::time::Duration = std::time::Duration::from_secs(60 * 60);

const JSON: &str = r#"{
    "platform": { "vendor": "Acme", "fipslevel": 2 },
    "transaction": { "nonce": "AAEC", "timestamp": 1763726400 },
    "key": [ { "key_identifier": "k1", "key_purpose": ["sign"] } ] }"#;

fn sha256_identifier() -> AlgorithmIdentifier {
    AlgorithmIdentifier { algorithm: oids::ID_SHA256.clone(), parameters: None }
}

fn attribute(oid: &ObjectIdentifier, value: Any) -> Attribute {
    Attribute { attr_type: oid.clone(), attr_values: SetOf::from_vec(vec![value]) }
}

/// An AK certificate (issued by a throwaway CA, which is not included) and nothing else secret.
pub(super) fn ak_certificate() -> Certificate {
    let ca_key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    let ca = create_test_ca_certificate(&ca_key, "CN=CA", CERT_LIFETIME).unwrap();
    let ak = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    issue_certificate(&ca, &ca_key, "CN=Test Attester", &ak.subject_public_key_info_der().unwrap(), &PkixEvidence::x509_ak_extensions(), CERT_LIFETIME)
        .unwrap()
}

/// In-profile `SignedData` with a dummy signature: certified, or identified by a key ID only.
pub(super) fn sample_signed_data(certificate: Option<&Certificate>) -> SignedData {
    let payload = PkixEvidenceBuilder::from_json_with_types(JSON, None, None).unwrap().encode().unwrap();

    let mut signed_attrs = vec![
        attribute(&oids::ID_CONTENT_TYPE, encode_any(&oids::ID_CT_PKIX_EVIDENCE.clone()).unwrap()),
        attribute(&oids::ID_MESSAGE_DIGEST, encode_any(&OctetString::from(Sha256::digest(&payload).to_vec())).unwrap()),
    ];
    let (version, sid, certificates) = match certificate {
        Some(certificate) => {
            let sid = IssuerAndSerialNumber {
                issuer: Any::new(certificate.issuer_der().unwrap()),
                serial_number: decode_der_exact::<Integer>(&certificate.serial_number_der().unwrap()).unwrap(),
            };
            let signing_certificate = SigningCertificateV2 {
                certs: vec![EssCertIdV2 {
                    hash_algorithm: sha256_identifier(),
                    cert_hash: OctetString::from(Sha256::digest(certificate.der()).to_vec()),
                    issuer_serial: None,
                }],
                policies: None,
            };
            signed_attrs.push(attribute(&oids::ID_AA_SIGNING_CERTIFICATE_V2, encode_any(&signing_certificate).unwrap()));
            (1, SignerIdentifier::IssuerAndSerialNumber(sid), Some(SetOf::from_vec(vec![Any::new(certificate.der().to_vec())])))
        }
        None => (3, SignerIdentifier::SubjectKeyIdentifier(OctetString::from(vec![0x42; 20])), None),
    };
    let signer_info = SignerInfo {
        version: Integer::from(version),
        sid,
        digest_algorithm: sha256_identifier(),
        signed_attrs: Some(SetOf::from_vec(signed_attrs)),
        signature_algorithm: AlgorithmIdentifier {
            algorithm: Oid::new(&[1u32, 2, 840, 10045, 4, 3, 2]).unwrap().to_owned(),
            parameters: None,
        },
        signature: OctetString::from(vec![0x5a; 64]),
        unsigned_attrs: None,
    };
    SignedData {
        version: Integer::from(3),
        digest_algorithms: SetOf::from_vec(vec![sha256_identifier()]),
        encap_content_info: EncapsulatedContentInfo {
            e_content_type: oids::ID_CT_PKIX_EVIDENCE.clone(),
            e_content: Some(OctetString::from(payload)),
        },
        certificates,
        crls: None,
        signer_infos: SetOf::from_vec(vec![signer_info]),
    }
}

/// The DER of the `ContentInfo` around `signed_data`.
pub(super) fn wrap(signed_data: &SignedData) -> Vec<u8> {
    let content_info = ContentInfo { content_type: oids::ID_SIGNED_DATA.clone(), content: encode_any(signed_data).unwrap() };
    encode(&content_info).unwrap()
}

/// RFC 5754 section 2: SHA-2 parameters may be absent or NULL, so they don't decide which digest an entry names.
#[test]
fn digest_algorithms_are_matched_by_oid_alone() {
    let mut signed_data = sample_signed_data(None);
    let mut with_null = sha256_identifier();
    with_null.parameters = Some(Any::new(vec![0x05, 0x00]));
    signed_data.digest_algorithms = SetOf::from_vec(vec![with_null]);
    PkixEvidence::from_der(&wrap(&signed_data), None, None).unwrap();
}

#[test]
fn in_profile_evidence_needs_no_opaque_slot_and_re_encodes_exactly() {
    let certificate = ak_certificate();
    for sample in [Some(&certificate), None] {
        let der = wrap(&sample_signed_data(sample));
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
        assert_eq!(evidence.certificates().len(), usize::from(sample.is_some()));
        assert_eq!(evidence.elements().len(), 3);

        // PEM carries the same DER.
        assert_eq!(PkixEvidence::from_pem(&evidence.to_pem().unwrap(), None, None).unwrap().to_der().unwrap(), der);
    }
}

/// In-profile Evidence with one extra unsigned attribute, of a type nobody knows; and that attribute, as reported.
fn evidence_with_unknown_unsigned_attribute() -> (Vec<u8>, crate::formats::pkixattest_cms::UnrecognizedItem) {
    let unknown = Oid::new(&[1u32, 2, 3, 4]).unwrap().to_owned();
    let mut signed_data = sample_signed_data(None);
    let mut signer_info = signed_data.signer_infos.to_vec()[0].clone();
    signer_info.unsigned_attrs = Some(SetOf::from_vec(vec![attribute(&unknown, Any::new(vec![0x05, 0x00]))]));
    signed_data.signer_infos = SetOf::from_vec(vec![signer_info]);
    (wrap(&signed_data), crate::formats::pkixattest_cms::UnrecognizedItem::UnsignedAttribute(unknown))
}

/// A Strict decoder rejects what it does not recognize with the same item that a lenient decode reports.
#[test]
fn strict_decoding_rejects_an_unrecognized_item_with_the_item() {
    use crate::formats::pkixattest_cms::PkixAttestError;
    let (der, item) = evidence_with_unknown_unsigned_attribute();
    assert_eq!(PkixEvidence::from_der(&der, None, None).unwrap_err(), PkixAttestError::Unrecognized(item));
}

/// `StrictIgnoreUnrecognized` rejects an unrecognized attribute like Strict; `Lenient` accepts and reports it.
#[cfg(feature = "allow_lenient_parsing")]
#[test]
fn lenient_decoding_reports_the_item_that_strict_decoding_rejects() {
    use crate::formats::pkixattest_cms::PkixAttestError;
    use crate::formats::Strictness;
    let (der, item) = evidence_with_unknown_unsigned_attribute();
    assert_eq!(
        PkixEvidence::from_der_with(&der, Strictness::StrictIgnoreUnrecognized, None, None).unwrap_err(),
        PkixAttestError::Unrecognized(item.clone())
    );
    let evidence = PkixEvidence::from_der_with(&der, Strictness::Lenient, None, None).unwrap();
    assert_eq!(evidence.unrecognized(), vec![item]);
}

/// With the choice of mode, in-profile Evidence has nothing to report in any of them.
#[cfg(feature = "allow_lenient_parsing")]
#[test]
fn in_profile_evidence_reports_nothing_in_any_mode() {
    use crate::formats::Strictness;
    let der = wrap(&sample_signed_data(None));
    for strictness in [Strictness::Strict, Strictness::StrictIgnoreUnrecognized, Strictness::Lenient] {
        let evidence = PkixEvidence::from_der_with(&der, strictness, None, None).unwrap();
        assert_eq!(evidence.strictness(), strictness);
        assert!(evidence.unrecognized().is_empty());
    }
}

/// Through `EvidenceFormat`, signed Evidence is DER or PEM in, DER out; it has no JSON form yet; and a PEM block must
/// be labelled `EVIDENCE` and hold signed Evidence (a bare payload is not a CMS `ContentInfo`).
#[test]
fn evidence_format_decodes_der_and_pem_and_rejects_a_bare_payload_in_pem() {
    use crate::formats::FormatError;

    let der = wrap(&sample_signed_data(None));
    let evidence = PkixEvidence::decode(&der).unwrap();
    assert_eq!(evidence.encode().unwrap(), der);
    let pem = evidence.to_pem().unwrap();
    assert_eq!(PkixEvidence::decode(pem.as_bytes()).unwrap().encode().unwrap(), der);
    assert_eq!(PkixEvidence::format_metadata().pem_label, Some(crate::formats::EVIDENCE_PEM_LABEL));

    assert!(matches!(PkixEvidence::from_json(JSON), Err(FormatError::InvalidEncoding(_))));
    assert!(matches!(evidence.to_json(), Err(FormatError::InvalidEncoding(_))));

    let relabelled = pem.replace("EVIDENCE", "CERTIFICATE");
    assert!(matches!(PkixEvidence::decode(relabelled.as_bytes()), Err(FormatError::InvalidEncoding(_))));

    let payload = PkixEvidenceBuilder::from_json_with_types(JSON, None, None).unwrap().encode().unwrap();
    let bare = crate::codecs::pem::encode(crate::formats::EVIDENCE_PEM_LABEL, &payload).unwrap();
    assert!(PkixEvidence::decode(bare.as_bytes()).is_err());
}

/// `decode_with` reads PEM too, and keeps the mode it was asked for.
#[cfg(feature = "allow_lenient_parsing")]
#[test]
fn evidence_format_decode_with_reads_pem_in_every_mode() {
    use crate::formats::Strictness;
    let pem = PkixEvidence::decode(&wrap(&sample_signed_data(None))).unwrap().to_pem().unwrap();
    for strictness in [Strictness::Strict, Strictness::StrictIgnoreUnrecognized, Strictness::Lenient] {
        assert_eq!(PkixEvidence::decode_with(pem.as_bytes(), strictness).unwrap().strictness(), strictness);
    }
}
