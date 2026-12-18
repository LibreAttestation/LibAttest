//! Checks of CMS output against the RustCrypto `cms` crate, an implementation independent of LibAttest.
//!
//! This file is not a module of the library. Integration tests include it with `#[path]`; it is the only place that
//! uses the `cms` crate. It never calls into LibAttest.

use cms::cert::CertificateChoices;
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{SignedData, SignerIdentifier, SignerInfo};
use der::asn1::{ObjectIdentifier, OctetString};
use der::{Decode, Encode};
use sha2::{Digest, Sha256, Sha384, Sha512};
use signature::Verifier;
use spki::SubjectPublicKeyInfoRef;

const ID_SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
/// The placeholder `id-ct-pkixEvidence`.
const ID_CT_PKIX_EVIDENCE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.32473.100.9998");
const ID_CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const ID_MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const ID_COUNTERSIGNATURE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.6");
const ID_SIGNING_TIME: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.5");

const ID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const ID_SHA384: &str = "2.16.840.1.101.3.4.2.2";
const ID_SHA512: &str = "2.16.840.1.101.3.4.2.3";

/// How the signer is expected to be identified.
pub enum ExpectedSid {
    /// `issuerAndSerialNumber` of this certificate (DER), with `SignerInfo.version` 1.
    IssuerAndSerialNumber(Vec<u8>),
    /// This `subjectKeyIdentifier`, with `SignerInfo.version` 3.
    SubjectKeyIdentifier(Vec<u8>),
}

pub struct ExpectedShape {
    pub sid: ExpectedSid,
    /// The DER of the `PkixEvidence` that was signed.
    pub payload_der: Vec<u8>,
    /// The DER `SubjectPublicKeyInfo` of the AK.
    pub ak_spki_der: Vec<u8>,
}

/// Panics, naming the step, unless `der` is ordinary CMS `SignedData` of the expected shape.
///
/// ECDSA and RSA-PSS signatures are verified. ML-DSA signatures are not: there is no independent implementation of
/// ML-DSA among the dependencies.
pub fn assert_parses_as_cms(der: &[u8], expected: &ExpectedShape) {
    // 1. ContentInfo, with nothing after it (`from_der` rejects trailing data).
    let content_info = ContentInfo::from_der(der).expect("step 1: ContentInfo");
    assert_eq!(content_info.content_type, ID_SIGNED_DATA, "step 1: contentType");

    // 2. SignedData.
    let signed_data: SignedData = content_info.content.decode_as().expect("step 2: SignedData");
    assert_eq!(signed_data.version, CmsVersion::V3, "step 2: version");
    assert!(signed_data.crls.is_none(), "step 2: crls");
    let certificates = signed_data.certificates.iter().flat_map(|set| set.0.iter());
    for choice in certificates {
        assert!(matches!(choice, CertificateChoices::Certificate(_)), "step 2: CertificateChoices");
    }

    // 3. The encapsulated content.
    let encapsulated = &signed_data.encap_content_info;
    assert_eq!(encapsulated.econtent_type, ID_CT_PKIX_EVIDENCE, "step 3: eContentType");
    let content: OctetString = encapsulated
        .econtent
        .as_ref()
        .expect("step 3: eContent is absent")
        .decode_as()
        .expect("step 3: eContent");
    assert_eq!(content.as_bytes(), expected.payload_der, "step 3: eContent octets");

    // 4. The one SignerInfo.
    assert_eq!(signed_data.signer_infos.0.len(), 1, "step 4: signerInfos");
    let signer = signed_data.signer_infos.0.get(0).expect("step 4: SignerInfo");
    check_sid(signer, &expected.sid);
    let attributes = signer.signed_attrs.as_ref().expect("step 4: signedAttrs");
    let values = |oid: ObjectIdentifier| {
        attributes
            .iter()
            .filter(|attribute| attribute.oid == oid)
            .map(|attribute| {
                assert_eq!(attribute.values.len(), 1, "step 4: values of {oid}");
                attribute.values.get(0).expect("step 4: attribute value")
            })
            .collect::<Vec<_>>()
    };
    let content_type = values(ID_CONTENT_TYPE);
    assert_eq!(content_type.len(), 1, "step 4: content-type");
    let content_type: ObjectIdentifier = content_type[0].decode_as().expect("step 4: content-type value");
    assert_eq!(content_type, ID_CT_PKIX_EVIDENCE, "step 4: content-type value");
    let message_digest = values(ID_MESSAGE_DIGEST);
    assert_eq!(message_digest.len(), 1, "step 4: message-digest");
    assert!(values(ID_SIGNING_TIME).is_empty(), "step 4: signing-time");

    // 5. message-digest is the digest of the eContent octets.
    let digest_oid = signer.digest_alg.oid.to_string();
    let digest = match digest_oid.as_str() {
        ID_SHA256 => Sha256::digest(content.as_bytes()).to_vec(),
        ID_SHA384 => Sha384::digest(content.as_bytes()).to_vec(),
        ID_SHA512 => Sha512::digest(content.as_bytes()).to_vec(),
        other => panic!("step 5: digestAlgorithm {other}"),
    };
    assert!(
        signed_data.digest_algorithms.iter().any(|algorithm| algorithm.oid == signer.digest_alg.oid),
        "step 5: digestAlgorithms"
    );
    let message_digest: OctetString = message_digest[0].decode_as().expect("step 5: message-digest value");
    assert_eq!(message_digest.as_bytes(), digest, "step 5: message-digest");

    // 6. The signature, over the signed attributes as `der` encodes them: a universal SET OF.
    let message = attributes.to_der().expect("step 6: signedAttrs encoding");
    assert_eq!(message[0], 0x31, "step 6: SET OF tag");
    verify_signature(
        &signer.signature_algorithm.oid.to_string(),
        &digest_oid,
        &expected.ak_spki_der,
        &message,
        signer.signature.as_bytes(),
    );

    // 7. The input is DER as a third-party encoder understands it.
    assert_eq!(content_info.to_der().expect("step 7: re-encoding"), der, "step 7: re-encoding");
}

/// Panics, naming the step, unless each countersignature of the one `SignerInfo` in `der` is a CMS `SignerInfo` over
/// that signature (RFC 5652 section 11.4), signed with ECDSA P-256 by the key in `ek_spki_der`. Returns how many
/// there are.
pub fn assert_countersignatures_parse_as_cms(der: &[u8], ek_spki_der: &[u8]) -> usize {
    let content_info = ContentInfo::from_der(der).expect("ContentInfo");
    let signed_data: SignedData = content_info.content.decode_as().expect("SignedData");
    let signer = signed_data.signer_infos.0.get(0).expect("SignerInfo");

    let mut count = 0;
    let unsigned = signer.unsigned_attrs.iter().flat_map(|attributes| attributes.iter());
    for attribute in unsigned.filter(|attribute| attribute.oid == ID_COUNTERSIGNATURE) {
        for value in attribute.values.iter() {
            let countersignature: SignerInfo = value.decode_as().expect("countersignature: SignerInfo");
            let attributes = countersignature.signed_attrs.as_ref().expect("countersignature: signedAttrs");
            assert!(
                attributes.iter().all(|attribute| attribute.oid != ID_CONTENT_TYPE),
                "countersignature: content-type"
            );
            let message_digest = attributes
                .iter()
                .find(|attribute| attribute.oid == ID_MESSAGE_DIGEST)
                .and_then(|attribute| attribute.values.get(0))
                .expect("countersignature: message-digest");
            let message_digest: OctetString = message_digest.decode_as().expect("countersignature: message-digest");
            assert_eq!(countersignature.digest_alg.oid.to_string(), ID_SHA256, "countersignature: digestAlgorithm");
            assert_eq!(
                message_digest.as_bytes(),
                &Sha256::digest(signer.signature.as_bytes())[..],
                "countersignature: message-digest"
            );
            verify_signature(
                &countersignature.signature_algorithm.oid.to_string(),
                ID_SHA256,
                ek_spki_der,
                &attributes.to_der().expect("countersignature: signedAttrs encoding"),
                countersignature.signature.as_bytes(),
            );
            count += 1;
        }
    }
    assert_eq!(content_info.to_der().expect("re-encoding"), der, "re-encoding");
    count
}

fn check_sid(signer: &SignerInfo, expected: &ExpectedSid) {
    match (&signer.sid, expected) {
        (SignerIdentifier::IssuerAndSerialNumber(sid), ExpectedSid::IssuerAndSerialNumber(certificate)) => {
            assert_eq!(signer.version, CmsVersion::V1, "step 4: SignerInfo version");
            let certificate = x509_cert::Certificate::from_der(certificate).expect("step 4: expected certificate");
            assert_eq!(sid.issuer, certificate.tbs_certificate.issuer, "step 4: issuer");
            assert_eq!(sid.serial_number, certificate.tbs_certificate.serial_number, "step 4: serialNumber");
        }
        (SignerIdentifier::SubjectKeyIdentifier(sid), ExpectedSid::SubjectKeyIdentifier(key_id)) => {
            assert_eq!(signer.version, CmsVersion::V3, "step 4: SignerInfo version");
            assert_eq!(sid.0.as_bytes(), key_id, "step 4: subjectKeyIdentifier");
        }
        _ => panic!("step 4: sid choice"),
    }
}

fn verify_signature(algorithm: &str, digest_oid: &str, spki_der: &[u8], message: &[u8], signature: &[u8]) {
    let spki = SubjectPublicKeyInfoRef::from_der(spki_der).expect("step 6: AK SPKI");
    let point = spki.subject_public_key.raw_bytes();

    macro_rules! ecdsa {
        ($curve:ident) => {{
            let key = $curve::ecdsa::VerifyingKey::from_sec1_bytes(point).expect("step 6: EC key");
            let signature = $curve::ecdsa::Signature::from_der(signature).expect("step 6: ECDSA signature");
            key.verify(message, &signature).expect("step 6: ECDSA verification");
        }};
    }

    match algorithm {
        "1.2.840.10045.4.3.2" => ecdsa!(p256),
        "1.2.840.10045.4.3.3" => ecdsa!(p384),
        "1.2.840.10045.4.3.4" => ecdsa!(p521),
        "1.2.840.113549.1.1.10" => {
            use rsa::pkcs8::DecodePublicKey;
            let key = rsa::RsaPublicKey::from_public_key_der(spki_der).expect("step 6: RSA key");
            let signature = rsa::pss::Signature::try_from(signature).expect("step 6: RSA-PSS signature");
            // LibAttest signs with the digest of `digestAlgorithm`, and a salt of its length.
            macro_rules! pss {
                ($hash:ty) => {
                    rsa::pss::VerifyingKey::<$hash>::new(key)
                        .verify(message, &signature)
                        .expect("step 6: RSA-PSS verification")
                };
            }
            match digest_oid {
                ID_SHA256 => pss!(Sha256),
                ID_SHA384 => pss!(Sha384),
                ID_SHA512 => pss!(Sha512),
                other => panic!("step 6: digestAlgorithm {other}"),
            }
        }
        "2.16.840.1.101.3.4.3.17" | "2.16.840.1.101.3.4.3.18" | "2.16.840.1.101.3.4.3.19" => {}
        other => panic!("step 6: signatureAlgorithm {other}"),
    }
}
