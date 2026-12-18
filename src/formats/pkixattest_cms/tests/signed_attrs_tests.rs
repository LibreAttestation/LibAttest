//! What is signed: the signed attributes, and their encoding.

use bouncycastle_utils::ct;
use sha2::{Digest, Sha256};

use crate::codecs::der::encode;
use crate::crypto::ak::AkSigner;
use crate::crypto::x509::parse_certificates;
use crate::formats::pkixattest_cms::{oids, PkixEvidence, PkixEvidenceBuilder, Unverified};

/// Evidence with a pending signer: the fixture AK, certified or not.
fn pending(certified: bool) -> PkixEvidence<'static, Unverified> {
    let certificate = parse_certificates(include_bytes!("fixtures/ak-ecdsa.crt")).unwrap().remove(0);
    let signer = if certified {
        AkSigner::from_certificate(certificate, Vec::new())
    } else {
        AkSigner::from_spki(certificate.subject_public_key_info_der().unwrap())
    };
    let mut builder = PkixEvidenceBuilder::from_json_with_types(r#"{"key":[{"key_identifier":"k1"}]}"#, None, None).unwrap();
    builder.add_signer(signer).unwrap();
    builder.sign().unwrap()
}

/// RFC 5652 section 5.4: the message is the attributes under the universal `SET OF` tag, while the `SignerInfo`
/// holds the same length and contents under `[0]`.
#[test]
fn the_message_is_the_stored_attributes_retagged_as_set_of() {
    let mut evidence = pending(true);
    let message = evidence.to_be_signed().unwrap();
    assert_eq!(message[0], 0x31);

    let ak = evidence.pending_signers().remove(0);
    let algorithm = [0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    evidence.add_external_signature(&ak, &algorithm, &[0x5a; 8]).unwrap();
    let mut stored = message;
    stored[0] = 0xa0;
    let signer_info = encode(evidence.signer_info().unwrap()).unwrap();
    assert!(signer_info.windows(stored.len()).any(|window| ct::ct_eq_bytes(window, &stored)));
}

/// `content-type`, `message-digest` and, for a certified AK only, `signing-certificate-v2`: no `signing-time`.
/// The `ESSCertIDv2` holds only the certificate's SHA-256 hash (RFC 5035: `hashAlgorithm` is the DEFAULT, and
/// `issuerSerial` is OPTIONAL).
#[test]
fn the_attributes_are_exactly_those_of_the_profile() {
    for certified in [true, false] {
        let mut evidence = pending(certified);
        let ak = evidence.pending_signers().remove(0);
        let algorithm = [0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
        evidence.add_external_signature(&ak, &algorithm, &[0x5a; 8]).unwrap();
        let attributes = evidence.signer_info().unwrap().signed_attrs.as_ref().unwrap().to_vec();

        let mut expected = vec![&*oids::ID_CONTENT_TYPE, &*oids::ID_MESSAGE_DIGEST];
        if certified {
            expected.push(&*oids::ID_AA_SIGNING_CERTIFICATE_V2);
        }
        assert_eq!(attributes.len(), expected.len());
        for oid in expected {
            assert!(attributes.iter().any(|attribute| attribute.attr_type == *oid), "{oid}");
        }

        if certified {
            let value = attributes
                .iter()
                .find(|attribute| attribute.attr_type == *oids::ID_AA_SIGNING_CERTIFICATE_V2)
                .unwrap()
                .attr_values
                .to_vec()[0]
                .as_bytes()
                .to_vec();
            // SigningCertificateV2 { certs { ESSCertIDv2 { certHash } } }
            let mut der = vec![0x30, 0x26, 0x30, 0x24, 0x30, 0x22, 0x04, 0x20];
            der.extend_from_slice(&Sha256::digest(evidence.certificates()[0].der()));
            assert_eq!(value, der);
        }
    }
}
