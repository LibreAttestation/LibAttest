//! Verification of Evidence whose signed attributes or certificates LibAttest itself doesn't
//! produce. The Evidence is edited while its signer is pending, and then signed by the external
//! path.

use rasn::prelude::{Any, OctetString, SetOf};

use crate::codecs::der::{decode_der_exact, encode_any};
use crate::crypto::ak::AkSigner;
use crate::crypto::key_resolver::{KeyIdResolver, PinnedKeyResolver, ResolvedKey};
use crate::crypto::x509::{parse_certificates, Certificate, TrustedKeysAndCerts};
use crate::crypto::{digest, DigestAlgorithm, PublicKey, Signer, SigningAlg, SigningKey};
use crate::formats::pkixevidence::{
    asn1, oids, PkixEvidence, PkixEvidenceBuilder, PkixEvidenceVerificationReport, Unverified,
};
use crate::verifier::verification_report::{SignatureReport, SignatureStatus};

/// A verification time (2036) within the validity of the fixture certificates.
const TIME: u64 = 2_100_000_000;

fn certificate(pem: &[u8]) -> Certificate {
    parse_certificates(pem).unwrap().remove(0)
}

fn ak() -> Certificate {
    certificate(include_bytes!("fixtures/ak-ecdsa.crt"))
}

/// Another certificate for the same key, with the same Subject Key Identifier, which chains to no
/// trust anchor.
fn self_signed() -> Certificate {
    certificate(include_bytes!("fixtures/ak-ecdsa-selfsigned.crt"))
}

fn intermediate() -> Certificate {
    certificate(include_bytes!("fixtures/int.crt"))
}

/// An `ESSCertIDv2` of `certificate`, with the SHA-256 `hashAlgorithm` that is the DEFAULT.
fn cert_id(certificate: &Certificate) -> asn1::EssCertIdV2 {
    asn1::EssCertIdV2 {
        hash_algorithm: asn1::sha256_algorithm_identifier(),
        cert_hash: OctetString::from(digest(DigestAlgorithm::Sha256, certificate.der())),
        issuer_serial: None,
    }
}

/// Replaces `signing-certificate-v2`, or removes it.
fn set_signing_certificate(signer_info: &mut asn1::SignerInfo, certs: Option<Vec<asn1::EssCertIdV2>>, policies: Option<Any>) {
    let mut attributes: Vec<asn1::Attribute> =
        signer_info.signed_attrs.as_ref().unwrap().to_vec().into_iter().cloned().collect();
    attributes.retain(|attribute| attribute.attr_type != *oids::ID_AA_SIGNING_CERTIFICATE_V2);
    if let Some(certs) = certs {
        let value = encode_any(&asn1::SigningCertificateV2 { certs, policies }).unwrap();
        attributes.push(asn1::Attribute {
            attr_type: oids::ID_AA_SIGNING_CERTIFICATE_V2.clone(),
            attr_values: SetOf::from_vec(vec![value]),
        });
    }
    signer_info.signed_attrs = Some(SetOf::from_vec(attributes));
}

/// Evidence of the fixture AK whose `sid` is its certificate's Subject Key Identifier, holding
/// `certificates` in this order, with its `SignerInfo` changed by `edit` before it is signed.
/// `edit` finds the `signing-certificate-v2` of the AK certificate.
fn evidence(certificates: &[Certificate], edit: impl FnOnce(&mut asn1::SignerInfo)) -> PkixEvidence<'static, Unverified> {
    let key_identifier = ak().subject_key_identifier().unwrap().unwrap().0.as_bytes().to_vec();
    let mut builder = PkixEvidenceBuilder::from_json_with_types(r#"{"key":[{"key_identifier":"k1"}]}"#, None, None).unwrap();
    builder.add_signer(AkSigner::from_certificate(ak(), Vec::new()).with_key_id(key_identifier)).unwrap();
    let mut evidence = builder.sign().unwrap();

    evidence.certificates = certificates.to_vec();
    evidence.signed_data.certificates = (!certificates.is_empty()).then(|| {
        SetOf::from_vec(certificates.iter().map(|certificate| Any::new(certificate.der().to_vec())).collect())
    });
    let mut signer_info = evidence.signed_data.signer_infos.to_vec()[0].clone();
    edit(&mut signer_info);
    evidence.signed_data.digest_algorithms = SetOf::from_vec(vec![signer_info.digest_algorithm.clone()]);
    evidence.signed_data.signer_infos = SetOf::from_vec(vec![signer_info]);

    let key_der = crate::codecs::pem::decode(include_bytes!("fixtures/ak-ecdsa.key")).unwrap().1;
    let key = SigningKey::import(SigningAlg::Ecdsa(256), &key_der).unwrap();
    let signature = key.sign(&evidence.to_be_signed().unwrap()).unwrap();
    let ak = evidence.pending_signers().remove(0);
    evidence.add_external_signature(&ak, &key.algorithm_identifier_der(), &signature).unwrap();
    evidence
}

fn full_report_with(
    evidence: PkixEvidence<'static, Unverified>,
    resolver: Option<&KeyIdResolver>,
) -> PkixEvidenceVerificationReport {
    let root = [certificate(include_bytes!("fixtures/root.crt"))];
    let trust = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &[], trust_anchors: &root };
    match evidence.verify(&trust, resolver, None, TIME) {
        Ok(verified) => verified.report().clone(),
        Err(failed) => failed.report,
    }
}

fn report_with(evidence: PkixEvidence<'static, Unverified>, resolver: Option<&KeyIdResolver>) -> SignatureReport {
    full_report_with(evidence, resolver).signature
}

fn assert_status(evidence: PkixEvidence<'static, Unverified>, status: SignatureStatus, message: &str) {
    let report = report_with(evidence, None);
    assert_eq!(report.status, status, "{report:?}");
    assert!(report.status_msg.as_deref().unwrap_or_default().contains(message), "{report:?}");
}

/// Verification takes the hash from the Evidence, not from the key size: here a 3072-bit key, for
/// which LibAttest would produce SHA-384, signs with SHA-512 as both the `digestAlgorithm` and the
/// RSA-PSS hash.
#[test]
fn an_rsa_pss_signature_with_another_hash_than_the_key_size_gives_verifies() {
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::signature::{RandomizedSigner, SignatureEncoding};

    let key_der = crate::codecs::pem::decode(include_bytes!("fixtures/ak-rsa3072.key")).unwrap().1;
    let spki = SigningKey::import(SigningAlg::RsaPss(3072), &key_der).unwrap().subject_public_key_info_der().unwrap();
    let mut builder = PkixEvidenceBuilder::from_json_with_types(r#"{"key":[{"key_identifier":"k1"}]}"#, None, None).unwrap();
    builder.add_signer(AkSigner::from_spki(spki.clone())).unwrap();
    let mut evidence = builder.sign().unwrap();

    let message_digest = encode_any(&OctetString::from(digest(DigestAlgorithm::Sha512, evidence.payload_der()))).unwrap();
    let mut signer_info = evidence.signed_data.signer_infos.to_vec()[0].clone();
    signer_info.digest_algorithm =
        decode_der_exact(&DigestAlgorithm::Sha512.algorithm_identifier_der()).unwrap();
    let mut attributes: Vec<asn1::Attribute> =
        signer_info.signed_attrs.as_ref().unwrap().to_vec().into_iter().cloned().collect();
    for attribute in &mut attributes {
        if attribute.attr_type == *oids::ID_MESSAGE_DIGEST {
            attribute.attr_values = SetOf::from_vec(vec![message_digest.clone()]);
        }
    }
    signer_info.signed_attrs = Some(SetOf::from_vec(attributes));
    evidence.signed_data.digest_algorithms = SetOf::from_vec(vec![signer_info.digest_algorithm.clone()]);
    evidence.signed_data.signer_infos = SetOf::from_vec(vec![signer_info]);

    let signature = rsa::pss::SigningKey::<sha2::Sha512>::new(rsa::RsaPrivateKey::from_pkcs8_der(&key_der).unwrap())
        .sign_with_rng(&mut rand_core::OsRng, &evidence.to_be_signed().unwrap())
        .to_vec();
    // RSASSA-PSS with SHA-512, MGF1 with SHA-512 and a salt of 64 bytes.
    let algorithm = crate::codecs::hex::decode(
        "304106092a864886f70d01010a3034a00f300d06096086480165030402030500a11c301a06092a864886f70d010108300d0609\
         6086480165030402030500a203020140",
    )
    .unwrap();
    let ak = evidence.pending_signers().remove(0);
    evidence.add_external_signature(&ak, &algorithm, &signature).unwrap();

    let pinned = PinnedKeyResolver::new(&[PublicKey::from_spki_der(&spki).unwrap()]);
    let resolver = move |key_id: &[u8]| pinned.resolve(key_id);
    let report = report_with(evidence, Some(&resolver));
    assert_eq!(report.status, SignatureStatus::Ok, "{report:?}");
}

/// A re-certified AK: two included certificates match the `sid`.
#[test]
fn a_re_certified_ak_passes_with_whichever_certificate_path_validates() {
    for certificates in [[self_signed(), ak(), intermediate()], [ak(), self_signed(), intermediate()]] {
        let report = report_with(evidence(&certificates, |info| set_signing_certificate(info, None, None)), None);
        assert_eq!(report.status, SignatureStatus::Ok, "{report:?}");
        assert_eq!(report.trust_anchor.as_deref(), Some("CN=Test Root CA"));
    }
    let certificates = [self_signed(), self_signed()];
    assert_status(
        evidence(&certificates, |info| set_signing_certificate(info, None, None)),
        SignatureStatus::Malformed,
        "2 certificates were tried",
    );
}

/// `signing-certificate-v2` selects the candidate: the other one is not tried, whether it would
/// pass or not.
#[test]
fn signing_certificate_v2_selects_the_signers_certificate() {
    let certificates = [self_signed(), ak(), intermediate()];
    assert_status(evidence(&certificates, |_| {}), SignatureStatus::Ok, "");
    let named = vec![cert_id(&self_signed())];
    assert_status(
        evidence(&certificates, |info| set_signing_certificate(info, Some(named), None)),
        SignatureStatus::ValidButUntrusted,
        "Path validation failed",
    );
}

#[test]
fn more_than_eight_certificates_for_the_sid_are_not_tried() {
    let certificates = vec![ak(); 9];
    assert_status(evidence(&certificates, |_| {}), SignatureStatus::Malformed, "More than 8");
}

/// A certification authority does not issue two certificates with one serial number, so an
/// `issuerAndSerialNumber` takes the first that matches: there is no cap, and no other is tried.
#[test]
fn an_issuer_and_serial_number_takes_the_first_matching_certificate() {
    let mut certificates = vec![ak(); 9];
    certificates.push(intermediate());
    let name_the_certificate = |info: &mut asn1::SignerInfo| {
        let mut builder = PkixEvidenceBuilder::from_json_with_types(r#"{"key":[{"key_identifier":"k1"}]}"#, None, None).unwrap();
        builder.add_signer(AkSigner::from_certificate(ak(), Vec::new())).unwrap();
        let unsigned = builder.sign().unwrap().signed_data.signer_infos.to_vec()[0].clone();
        info.sid = unsigned.sid;
        info.version = unsigned.version;
    };
    assert_status(evidence(&certificates, name_the_certificate), SignatureStatus::Ok, "");
}

/// A caller's AK certificate with the signer's key takes the place of the included one, unless
/// `signing-certificate-v2` names that one.
#[test]
fn a_provided_ak_certificate_takes_the_place_of_the_included_one() {
    let root = [certificate(include_bytes!("fixtures/root.crt"))];
    let provided = [ak()];
    let trust = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &provided, trust_anchors: &root };
    let certificates = [self_signed(), intermediate()];

    let unnamed = evidence(&certificates, |info| set_signing_certificate(info, None, None));
    let verified = unnamed.verify(&trust, None, None, TIME).unwrap();
    assert_eq!(verified.report().signature.trust_anchor.as_deref(), Some("CN=Test Root CA"));

    let named = evidence(&certificates, |info| set_signing_certificate(info, Some(vec![cert_id(&self_signed())]), None));
    let failed = named.verify(&trust, None, None, TIME).unwrap_err();
    assert_eq!(failed.report.signature.status, SignatureStatus::ValidButUntrusted);
}

/// The signer's certificate is not in the Evidence: the caller's one serves, and
/// `signing-certificate-v2` is checked against it. It is not a trust anchor.
#[test]
fn a_provided_ak_certificate_serves_when_none_is_included() {
    let root = [certificate(include_bytes!("fixtures/root.crt"))];
    let provided = [ak()];
    let trust = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &provided, trust_anchors: &root };
    let verified = evidence(&[intermediate()], |_| {}).verify(&trust, None, None, TIME).unwrap();
    assert_eq!(verified.report().signature.signer.as_deref(), Some("CN=Test Attester"));

    let no_anchor = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &provided, trust_anchors: &[] };
    let failed = evidence(&[intermediate()], |_| {}).verify(&no_anchor, None, None, TIME).unwrap_err();
    assert_eq!(failed.report.signature.status, SignatureStatus::ValidButUntrusted);
}

/// Another producer's `signing-certificate-v2`: another hash, and `policies` and `issuerSerial`,
/// which are reported and not checked.
#[test]
fn another_producers_signing_certificate_v2_is_accepted_and_reported() {
    let mut id = cert_id(&ak());
    id.hash_algorithm = decode_der_exact(&DigestAlgorithm::Sha384.algorithm_identifier_der()).unwrap();
    id.cert_hash = OctetString::from(digest(DigestAlgorithm::Sha384, ak().der()));
    let raw = Any::new(vec![0x30, 0x00]);
    id.issuer_serial = Some(raw.clone());
    // Only the first entry identifies the signer's certificate.
    let ids = vec![id, cert_id(&intermediate())];

    let certificates = [ak(), intermediate()];
    let report =
        full_report_with(evidence(&certificates, |info| set_signing_certificate(info, Some(ids), Some(raw))), None);
    assert_eq!(report.signature.status, SignatureStatus::Ok, "{report:?}");
    assert_eq!(report.format_specific_details.scv2_policies, Some(vec![0x30, 0x00]));
    assert_eq!(report.format_specific_details.scv2_issuer_serials, vec![(0, vec![0x30, 0x00])]);
}

#[test]
fn signing_certificate_v2_that_identifies_no_certificate_is_malformed() {
    let certificates = [ak(), intermediate()];
    assert_status(
        evidence(&certificates, |info| set_signing_certificate(info, Some(Vec::new()), None)),
        SignatureStatus::Malformed,
        "identifies no certificate",
    );
}

#[test]
fn signing_certificate_v2_on_an_uncertified_signer_is_malformed() {
    let spki = ak().subject_public_key_info_der().unwrap();
    let resolver = move |_: &[u8]| Some(ResolvedKey::Uncertified(spki.clone()));
    let report = report_with(evidence(&[], |_| {}), Some(&resolver));
    assert_eq!(report.status, SignatureStatus::Malformed, "{report:?}");
    assert!(report.status_msg.unwrap().contains("not certified"));
}

/// No included certificate has the signer's key ID, so the resolver's certificate is the signer's:
/// `signing-certificate-v2` is checked against that one.
#[test]
fn a_certificate_from_the_resolver_makes_the_signer_certified() {
    let resolver = |_: &[u8]| Some(ResolvedKey::Certified(ak()));
    let report = report_with(evidence(&[], |_| {}), Some(&resolver));
    assert_eq!(report.status, SignatureStatus::Ok, "{report:?}");
    assert_eq!(report.signer.as_deref(), Some("CN=Test Attester"));

    let resolver = |_: &[u8]| Some(ResolvedKey::Certified(intermediate()));
    let report = report_with(evidence(&[], |_| {}), Some(&resolver));
    assert_eq!(report.status, SignatureStatus::Malformed, "{report:?}");
    assert!(report.status_msg.unwrap().contains("does not match the signer's certificate"));
}

#[test]
fn an_unsupported_digest_algorithm_is_unsupported() {
    let certificates = [ak(), intermediate()];
    // SHA-1.
    let edit = |info: &mut asn1::SignerInfo| {
        info.digest_algorithm.algorithm = rasn::prelude::Oid::new(&[1u32, 3, 14, 3, 2, 26]).unwrap().to_owned();
    };
    assert_status(evidence(&certificates, edit), SignatureStatus::Unsupported, "Digest algorithm 1.3.14.3.2.26");
}
