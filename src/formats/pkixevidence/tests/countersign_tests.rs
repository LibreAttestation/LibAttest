//! Verification of countersignatures that `countersign()` doesn't produce: each is built by it,
//! edited, and signed again.

use rasn::prelude::{Any, OctetString, SetOf};

use crate::codecs::der::{decode_der_exact, encode_any};
use crate::crypto::ak::AkSigner;
use crate::crypto::x509::{parse_certificates, Certificate, SubjectPublicKey, TrustedKeysAndCerts};
use crate::crypto::{digest, DigestAlgorithm, PublicKey, Signer, SigningAlg, SigningKey};
use crate::formats::pkixevidence::{
    asn1, oids, signed_attrs, CountersignatureReport, EkTrust, PkixEvidence, PkixEvidenceBuilder,
    Unverified,
};
use crate::verifier::verification_report::SignatureStatus;
#[cfg(feature = "allow_lenient_parsing")]
use crate::formats::ParsingMode;

/// A verification time (2036) within the validity of the fixture certificates.
const TIME: u64 = 2_100_000_000;

fn certificate(pem: &[u8]) -> Certificate {
    parse_certificates(pem).unwrap().remove(0)
}

fn ek_certificate() -> Certificate {
    certificate(include_bytes!("fixtures/countersigner.crt"))
}

/// Another certificate for the EK, with the same Subject Key Identifier, which chains to no EK
/// trust anchor here.
fn self_signed() -> Certificate {
    certificate(include_bytes!("fixtures/countersigner-selfsigned.crt"))
}

fn intermediate() -> Certificate {
    certificate(include_bytes!("fixtures/int.crt"))
}

fn root() -> Certificate {
    certificate(include_bytes!("fixtures/root.crt"))
}

fn key(pem: &[u8]) -> SigningKey {
    let der = crate::codecs::pem::decode(pem).unwrap().1;
    SigningKey::import(SigningAlg::Ecdsa(256), &der).unwrap()
}

fn ek() -> SigningKey {
    key(include_bytes!("fixtures/countersigner.key"))
}

/// Certified AK Evidence, without countersignatures.
fn evidence() -> PkixEvidence<'static, Unverified> {
    let ak = key(include_bytes!("fixtures/ak-ecdsa.key"));
    let mut builder =
        PkixEvidenceBuilder::from_json_with_registries(r#"{"key":[{"key_identifier":"k1"}]}"#, None, None).unwrap();
    let ak_certificate = certificate(include_bytes!("fixtures/ak-ecdsa.crt"));
    builder.add_signer(AkSigner::from_certificate(ak_certificate, vec![intermediate()]).with_key(&ak)).unwrap();
    builder.sign().unwrap()
}

/// The countersignature that `countersign()` makes with the EK certificate, or with `sid_is_key_id`
/// with its Subject Key Identifier as the `sid`.
fn countersignature(sid_is_key_id: bool) -> asn1::SignerInfo {
    let mut evidence = evidence();
    let certificate = ek_certificate();
    let key_id = certificate.subject_key_identifier().unwrap().unwrap().0.as_bytes().to_vec();
    let key_id = sid_is_key_id.then_some(&key_id[..]);
    evidence.countersign(&ek(), Some(&certificate), key_id, None, &[]).unwrap();
    let attributes = evidence.signer_info().unwrap().unsigned_attrs.clone().unwrap();
    let value = attributes.to_vec()[0].attr_values.to_vec()[0].clone();
    decode_der_exact(value.as_bytes()).unwrap()
}

fn signed_attributes(info: &asn1::SignerInfo) -> Vec<asn1::Attribute> {
    info.signed_attrs.as_ref().unwrap().to_vec().into_iter().cloned().collect()
}

fn attribute(attr_type: &rasn::prelude::ObjectIdentifier, values: Vec<Any>) -> asn1::Attribute {
    asn1::Attribute { attr_type: attr_type.clone(), attr_values: SetOf::from_vec(values) }
}

/// Removes the signed attributes of type `oid`, then adds `replacements`.
fn replace_attribute(
    info: &mut asn1::SignerInfo,
    oid: &rasn::prelude::ObjectIdentifier,
    replacements: Vec<asn1::Attribute>,
) {
    let mut attributes = signed_attributes(info);
    attributes.retain(|attribute| attribute.attr_type != *oid);
    attributes.extend(replacements);
    info.signed_attrs = Some(SetOf::from_vec(attributes));
}

/// An `ESSCertIDv2` of `certificate`, with the SHA-256 `hashAlgorithm` that is the DEFAULT.
fn cert_id(certificate: &Certificate) -> asn1::EssCertIdV2 {
    asn1::EssCertIdV2 {
        hash_algorithm: asn1::sha256_algorithm_identifier(),
        cert_hash: OctetString::from(digest(DigestAlgorithm::Sha256, certificate.der())),
        issuer_serial: None,
    }
}

fn scv2_value(certs: Vec<asn1::EssCertIdV2>) -> Any {
    encode_any(&asn1::SigningCertificateV2 { certs, policies: None }).unwrap()
}

fn set_signing_certificate(info: &mut asn1::SignerInfo, certs: Option<Vec<asn1::EssCertIdV2>>) {
    let oid = &*oids::ID_AA_SIGNING_CERTIFICATE_V2;
    let replacement = certs.map(|certs| attribute(oid, vec![scv2_value(certs)]));
    replace_attribute(info, oid, replacement.into_iter().collect());
}

/// Signs `info` with the EK: over its signed attributes, or, without them, over the countersigned
/// signature.
fn sign(info: &mut asn1::SignerInfo, countersigned: &[u8]) {
    let message = match info.signed_attrs {
        Some(_) => signed_attrs::signed_attrs_tbs(info).unwrap(),
        None => countersigned.to_vec(),
    };
    info.signature = OctetString::from(ek().sign(&message).unwrap());
}

/// `evidence` with these `countersignature` values, in one attribute, and these certificates added
/// to it.
fn attach(
    mut evidence: PkixEvidence<'static, Unverified>,
    values: Vec<Any>,
    certificates: &[Certificate],
) -> PkixEvidence<'static, Unverified> {
    evidence.certificates.extend_from_slice(certificates);
    evidence.signed_data.certificates = Some(SetOf::from_vec(
        evidence.certificates.iter().map(|certificate| Any::new(certificate.der().to_vec())).collect(),
    ));
    let mut signer_info = evidence.signed_data.signer_infos.to_vec()[0].clone();
    signer_info.unsigned_attrs = Some(SetOf::from_vec(vec![attribute(&oids::ID_COUNTERSIGNATURE, values)]));
    evidence.signed_data.signer_infos = SetOf::from_vec(vec![signer_info]);
    evidence
}

/// Evidence with one countersignature, changed by `edit` and then signed by the EK.
fn edited(
    sid_is_key_id: bool,
    certificates: &[Certificate],
    edit: impl FnOnce(&mut asn1::SignerInfo),
) -> PkixEvidence<'static, Unverified> {
    let evidence = evidence();
    let mut info = countersignature(sid_is_key_id);
    // The countersignature is over this Evidence's AK signature.
    let countersigned = evidence.signer_info().unwrap().signature.to_vec();
    let message_digest = encode_any(&OctetString::from(digest(DigestAlgorithm::Sha256, &countersigned))).unwrap();
    let oid = &*oids::ID_MESSAGE_DIGEST;
    replace_attribute(&mut info, oid, vec![attribute(oid, vec![message_digest])]);
    edit(&mut info);
    sign(&mut info, &countersigned);
    attach(evidence, vec![encode_any(&info).unwrap()], certificates)
}

/// The countersignature reports of `evidence`, which passes, with these EK certificates and the
/// root as the EK trust anchor.
fn reports(
    evidence: PkixEvidence<'static, Unverified>,
    ek_keys: &[SubjectPublicKey],
    ek_certificates: &[Certificate],
) -> Vec<CountersignatureReport> {
    let root = [root()];
    let trust = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &[], trust_anchors: &root };
    let ek_trust = EkTrust { ek_keys, ek_certificates, trust_anchors: &root };
    let verified = evidence.verify(&trust, None, Some(&ek_trust), TIME).unwrap();
    verified.report().countersignatures.clone()
}

fn assert_report(report: &CountersignatureReport, status: SignatureStatus, message: &str) {
    assert_eq!(report.status, status, "{report:?}");
    assert!(report.status_msg.as_deref().unwrap_or_default().contains(message), "{report:?}");
}

/// The report on the one countersignature of `evidence`, with the EK certificate and intermediate
/// included.
fn assert_edit(edit: impl FnOnce(&mut asn1::SignerInfo), status: SignatureStatus, message: &str) {
    let found = reports(edited(false, &[ek_certificate()], edit), &[], &[]);
    assert_eq!(found.len(), 1);
    assert_report(&found[0], status, message);
}

fn pinned_ek() -> [SubjectPublicKey; 1] {
    let spki_der = ek().subject_public_key_info_der().unwrap();
    let public_key = PublicKey::from_spki_der(&spki_der).unwrap();
    [SubjectPublicKey { spki_der, public_key }]
}

#[test]
fn countersign_binds_the_countersigner_certificate_alone() {
    let info = countersignature(false);
    let attributes = signed_attributes(&info);
    assert_eq!(attributes.len(), 2);
    let value = attributes
        .iter()
        .find(|attribute| attribute.attr_type == *oids::ID_AA_SIGNING_CERTIFICATE_V2)
        .unwrap()
        .attr_values
        .to_vec()[0];
    let signing_certificate: asn1::SigningCertificateV2 = decode_der_exact(value.as_bytes()).unwrap();
    assert_eq!(signing_certificate.certs, vec![cert_id(&ek_certificate())]);
    assert!(signing_certificate.policies.is_none());
}

#[test]
fn a_direct_signed_countersignature_is_malformed_in_strict_decoding() {
    let evidence = edited(false, &[ek_certificate()], |info| info.signed_attrs = None);
    let found = reports(evidence, &[], &[]);
    assert_report(&found[0], SignatureStatus::Malformed, "only Lenient decoding accepts");
}

#[cfg(feature = "allow_lenient_parsing")]
#[test]
fn a_direct_signed_countersignature_is_verified_after_lenient_decoding_only() {
    let der = edited(false, &[ek_certificate()], |info| info.signed_attrs = None).to_der().unwrap();
    let decode = |parsing_mode| PkixEvidence::from_der_with(&der, parsing_mode, None, None).unwrap();

    let found = reports(decode(ParsingMode::Lenient), &[], &[]);
    assert_report(&found[0], SignatureStatus::Ok, "no signed attributes");
    let found = reports(decode(ParsingMode::Lenient), &pinned_ek(), &[]);
    assert_report(&found[0], SignatureStatus::Ok, "no signed attributes");
    let found = reports(decode(ParsingMode::StrictIgnoreUnrecognized), &[], &[]);
    assert_report(&found[0], SignatureStatus::Malformed, "only Lenient decoding accepts");

    // A signature over something else.
    let mut evidence = decode(ParsingMode::Lenient);
    let signer_info = evidence.signed_data.signer_infos.to_vec()[0].clone();
    let value = signer_info.unsigned_attrs.unwrap().to_vec()[0].attr_values.to_vec()[0].clone();
    let mut info: asn1::SignerInfo = decode_der_exact(value.as_bytes()).unwrap();
    sign(&mut info, b"something else");
    evidence = attach(evidence, vec![encode_any(&info).unwrap()], &[]);
    let found = reports(evidence, &[], &[]);
    assert_report(&found[0], SignatureStatus::InvalidSignature, "Signature failed to verify");
}

#[test]
fn signing_certificate_v2_must_identify_the_countersigner_certificate() {
    let other = vec![cert_id(&intermediate())];
    assert_edit(
        |info| set_signing_certificate(info, Some(other)),
        SignatureStatus::Malformed,
        "does not match the signer's certificate",
    );
    assert_edit(
        |info| set_signing_certificate(info, Some(Vec::new())),
        SignatureStatus::Malformed,
        "identifies no certificate",
    );
    let oid = &*oids::ID_AA_SIGNING_CERTIFICATE_V2;
    let value = || scv2_value(vec![cert_id(&ek_certificate())]);
    assert_edit(
        |info| {
            let other = scv2_value(vec![cert_id(&intermediate())]);
            replace_attribute(info, oid, vec![attribute(oid, vec![value()]), attribute(oid, vec![other])]);
        },
        SignatureStatus::Malformed,
        "more than one",
    );
    assert_edit(
        |info| {
            let other = scv2_value(vec![cert_id(&intermediate())]);
            replace_attribute(info, oid, vec![attribute(oid, vec![value(), other])]);
        },
        SignatureStatus::Malformed,
        "more than one",
    );
    // Another producer may omit it.
    assert_edit(|info| set_signing_certificate(info, None), SignatureStatus::Ok, "");
}

#[test]
fn signing_certificate_v2_selects_among_the_certificates_for_the_key_id() {
    // Without it, the certificate that path-validates is found, whichever comes first.
    let provided = [self_signed(), ek_certificate()];
    let without = edited(true, &[], |info| set_signing_certificate(info, None));
    let found = reports(without.clone(), &[], &provided);
    assert_report(&found[0], SignatureStatus::Ok, "");
    assert_eq!(found[0].ek_certificate.as_deref(), Some(ek_certificate().der()));
    let found = reports(without, &[], &[self_signed(), self_signed()]);
    // The same certificate twice in the EK trust is one candidate.
    assert_report(&found[0], SignatureStatus::ValidButUntrusted, "Path validation failed");

    let named = edited(true, &[], |info| set_signing_certificate(info, Some(vec![cert_id(&self_signed())])));
    let found = reports(named, &[], &provided);
    assert_report(&found[0], SignatureStatus::ValidButUntrusted, "Path validation failed");
    assert_eq!(found[0].ek_certificate.as_deref(), Some(self_signed().der()));
}

#[test]
fn more_than_eight_ek_certificates_for_the_sid_are_not_tried() {
    let found = reports(edited(true, &vec![ek_certificate(); 9], |_| {}), &[], &[]);
    assert_report(&found[0], SignatureStatus::Malformed, "More than 8");
}

#[test]
fn signing_certificate_v2_without_a_certificate_for_a_pinned_ek_is_malformed() {
    let found = reports(edited(true, &[], |_| {}), &pinned_ek(), &[]);
    assert_report(&found[0], SignatureStatus::Malformed, "not certified");
}

#[test]
fn the_message_digest_must_be_that_of_the_countersigned_signature() {
    let oid = &*oids::ID_MESSAGE_DIGEST;
    assert_edit(
        |info| {
            let wrong = encode_any(&OctetString::from(vec![0; 32])).unwrap();
            replace_attribute(info, oid, vec![attribute(oid, vec![wrong])]);
        },
        SignatureStatus::InvalidSignature,
        "does not match the countersigned signature",
    );
    assert_edit(
        |info| replace_attribute(info, oid, Vec::new()),
        SignatureStatus::Malformed,
        "message-digest attribute",
    );
    assert_edit(
        |info| {
            let content_type = encode_any(&*oids::ID_CT_PKIX_EVIDENCE).unwrap();
            let oid = &*oids::ID_CONTENT_TYPE;
            replace_attribute(info, oid, vec![attribute(oid, vec![content_type])]);
        },
        SignatureStatus::Malformed,
        "must not have a content-type",
    );
    // SHA-1.
    assert_edit(
        |info| {
            info.digest_algorithm.algorithm = rasn::prelude::Oid::new(&[1u32, 3, 14, 3, 2, 26]).unwrap().to_owned();
        },
        SignatureStatus::Unsupported,
        "Digest algorithm 1.3.14.3.2.26",
    );
}

#[test]
fn a_value_that_does_not_decode_is_listed() {
    // INTEGER 1.
    let attached = || attach(evidence(), vec![Any::new(vec![0x02, 0x01, 0x01])], &[]);
    let found = reports(attached(), &pinned_ek(), &[]);
    assert_report(&found[0], SignatureStatus::Malformed, "cannot be decoded");

    let root = [root()];
    let trust = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &[], trust_anchors: &root };
    let verified = attached().verify(&trust, None, None, TIME).unwrap();
    let report = &verified.report().countersignatures[0];
    assert_eq!((report.status, &report.format_specific_details), (SignatureStatus::NotVerified, &None));
    assert!(report.status_msg.as_deref().unwrap().contains("No EK trust was given"));
}

#[test]
fn each_value_of_an_attribute_is_a_countersignature() {
    let evidence = evidence();
    let countersigned = evidence.signer_info().unwrap().signature.to_vec();
    let values = [None, Some(Vec::new())]
        .into_iter()
        .map(|certs| {
            let mut info = countersignature(false);
            let message_digest = OctetString::from(digest(DigestAlgorithm::Sha256, &countersigned));
            let oid = &*oids::ID_MESSAGE_DIGEST;
            replace_attribute(&mut info, oid, vec![attribute(oid, vec![encode_any(&message_digest).unwrap()])]);
            set_signing_certificate(&mut info, certs);
            sign(&mut info, &countersigned);
            encode_any(&info).unwrap()
        })
        .collect();
    let found = reports(attach(evidence, values, &[ek_certificate()]), &[], &[]);
    let mut statuses: Vec<_> = found.iter().map(|report| report.status).collect();
    statuses.sort_by_key(|status| *status != SignatureStatus::Ok);
    assert_eq!(statuses, [SignatureStatus::Ok, SignatureStatus::Malformed]);
}

/// A countersignature of a countersignature is returned with its parent, and not processed.
#[test]
fn a_nested_countersignature_is_not_processed() {
    let nested = attribute(&oids::ID_COUNTERSIGNATURE, vec![encode_any(&countersignature(false)).unwrap()]);
    let expected = nested.clone();
    let evidence = edited(false, &[ek_certificate()], |info| {
        info.unsigned_attrs = Some(SetOf::from_vec(vec![nested]));
    });
    let found = reports(evidence, &[], &[]);
    assert_eq!(found.len(), 1);
    assert_report(&found[0], SignatureStatus::Ok, "");
    assert_eq!(found[0].format_specific_details.as_ref().unwrap().unsigned_attrs, vec![expected]);
    // The only signed attribute that is listed is the raw `signing-certificate-v2`;
    // `message-digest` is not.
    assert!(found[0].format_specific_details.as_ref().unwrap().attrs.iter().all(|attribute| attribute.attr_type == *oids::ID_AA_SIGNING_CERTIFICATE_V2));
}

/// `policies` and `issuerSerial` are reported, as for the AK, and not checked: they are in the raw
/// `signing-certificate-v2` attribute of `attrs`.
#[test]
fn signing_certificate_v2_policies_and_issuer_serial_are_reported() {
    let raw = Any::new(vec![0x30, 0x00]);
    let mut expected = None;
    let evidence = edited(false, &[ek_certificate()], |info| {
        let mut id = cert_id(&ek_certificate());
        id.issuer_serial = Some(raw.clone());
        let value = asn1::SigningCertificateV2 { certs: vec![id], policies: Some(raw.clone()) };
        let oid = &*oids::ID_AA_SIGNING_CERTIFICATE_V2;
        let encoded = encode_any(&value).unwrap();
        expected = Some(attribute(oid, vec![encoded.clone()]));
        replace_attribute(info, oid, vec![attribute(oid, vec![encoded])]);
    });
    let found = reports(evidence, &[], &[]);
    assert_report(&found[0], SignatureStatus::Ok, "");
    let details = found[0].format_specific_details.as_ref().unwrap();
    assert!(details.attrs.contains(&expected.unwrap()), "{:?}", details.attrs);
}
