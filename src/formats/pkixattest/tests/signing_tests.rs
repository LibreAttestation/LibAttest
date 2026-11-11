use super::*;
use crate::formats::ClaimValue;
use std::cell::RefCell;

pub(super) const CERT_DER: &[u8] = &[
    0x30, 0x45, 0x30, 0x39, 0x02, 0x01, 0x01, 0x30, 0x04, 0x06, 0x02, 0x2a, 0x03, 0x30, 0x00, 0x30, 0x1e, 0x17, 0x0d,
    b'2', b'4', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0', b'0', b'Z', 0x17, 0x0d, b'2', b'5', b'0', b'1',
    b'0', b'1', b'0', b'0', b'0', b'0', b'0', b'0', b'Z', 0x30, 0x00, 0x30, 0x0a, 0x30, 0x04, 0x06, 0x02, 0x2a, 0x03,
    0x03, 0x02, 0x00, 0xaa, 0x30, 0x04, 0x06, 0x02, 0x2a, 0x03, 0x03, 0x02, 0x00, 0xbb,
];

struct FakeSigner {
    tbs_der: RefCell<Option<Vec<u8>>>,
    signature: Result<Vec<u8>, SigningError>,
}

impl FakeSigner {
    fn new(signature: Result<Vec<u8>, SigningError>) -> Self {
        Self {
            tbs_der: RefCell::new(None),
            signature,
        }
    }
}

impl EvidenceSigner for FakeSigner {
    fn algorithm_identifier(&self) -> rasn_pkix::AlgorithmIdentifier {
        rasn::der::decode(&[0x30, 0x04, 0x06, 0x02, 0x2a, 0x03]).unwrap()
    }

    fn sign(&self, tbs_der: &[u8]) -> Result<Vec<u8>, SigningError> {
        *self.tbs_der.borrow_mut() = Some(tbs_der.to_vec());
        self.signature.clone()
    }
}

fn valid_builder() -> PkixAttest {
    let mut builder = PkixAttest::new();
    builder
        .add_claim_by_name("key_identifier".into(), Some(ClaimValue::String("test-key".into())))
        .unwrap();
    builder
}

#[test]
fn signs_exact_tbs_and_embeds_one_certificate_signer_block() {
    let builder = valid_builder();
    let expected_tbs_der = rasn::der::encode(&builder.to_tbs_evidence().unwrap()).unwrap();
    let signer = FakeSigner::new(Ok(vec![0xaa, 0xbb]));

    let evidence = builder.sign(&signer, CERT_DER).unwrap();

    assert_eq!(signer.tbs_der.borrow().as_deref(), Some(expected_tbs_der.as_slice()));
    assert_eq!(evidence.signatures.len(), 1);
    assert_eq!(evidence.signatures[0].signature_value.as_ref(), &[0xaa, 0xbb]);
    assert!(evidence.signatures[0].sid.certificate.is_some());
    assert!(evidence.signatures[0].sid.key_id.is_none());
    assert!(evidence.signatures[0].sid.subject_public_key_info.is_none());
    assert_eq!(evidence.validate_with_oid_root(builder.oid_root()), Ok(()));

    let encoded = rasn::der::encode(&evidence).unwrap();
    let decoded: asn1::Evidence = rasn::der::decode(&encoded).unwrap();
    assert_eq!(decoded, evidence);
}

#[test]
fn signing_uses_the_configured_oid_root() {
    let root = rasn::prelude::Oid::new(&[1, 3, 6, 1, 4, 1, 32473, 99])
        .unwrap()
        .to_owned();
    let mut builder = PkixAttest::with_oid_root(root.clone()).unwrap();
    builder
        .add_claim_by_name("key_identifier".into(), Some(ClaimValue::String("test-key".into())))
        .unwrap();
    let signer = FakeSigner::new(Ok(vec![0x01]));

    let evidence = builder.sign(&signer, CERT_DER).unwrap();

    assert_eq!(evidence.validate_with_oid_root(&root), Ok(()));
    assert_eq!(
        evidence.tbs.reported_elements[0].element_type,
        oids::rebase_oid(&oids::ID_EVIDENCE_ELEMENT_KEY, &root).unwrap()
    );
    assert_eq!(
        evidence.tbs.reported_elements[0].claims[0].claim_type,
        oids::rebase_oid(&oids::ID_EVIDENCE_CLAIM_KEY_IDENTIFIER, &root).unwrap()
    );
}

#[test]
fn signing_rejects_bad_certificates_empty_signatures_and_signer_errors() {
    let builder = valid_builder();
    let signer = FakeSigner::new(Ok(vec![0x01]));
    assert_eq!(builder.sign(&signer, &[]), Err(SigningError::InvalidCertificate));

    let mut trailing_der = CERT_DER.to_vec();
    trailing_der.extend_from_slice(&[0x05, 0x00]);
    assert_eq!(
        builder.sign(&signer, &trailing_der),
        Err(SigningError::InvalidCertificate)
    );

    let empty_signer = FakeSigner::new(Ok(Vec::new()));
    assert_eq!(builder.sign(&empty_signer, CERT_DER), Err(SigningError::EmptySignature));

    let failure = SigningError::SigningFailure("test failure".into());
    let failed_signer = FakeSigner::new(Err(failure.clone()));
    assert_eq!(builder.sign(&failed_signer, CERT_DER), Err(failure));

    let empty_builder = PkixAttest::new();
    assert_eq!(
        empty_builder.sign(&signer, CERT_DER),
        Err(SigningError::InvalidTbs(PkixAttestErrorCode::NoReportedElements))
    );
}
