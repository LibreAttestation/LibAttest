use super::*;
use crate::{SigningAlg, SigningKey};
use bouncycastle_core::traits::{SignaturePublicKey, SignatureVerifier};
use bouncycastle_mldsa::{
    MLDSA44, MLDSA44_PK_LEN, MLDSA44PublicKey, MLDSA65, MLDSA65_PK_LEN, MLDSA65PublicKey, MLDSA87, MLDSA87_PK_LEN,
    MLDSA87PublicKey, MLDSATrait,
};
use der::asn1::BitString;
use der::{Decode, Encode};
use spki::{AlgorithmIdentifierOwned, ObjectIdentifier, SubjectPublicKeyInfoOwned};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x509_cert::certificate::{Certificate, TbsCertificate, Version};
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages};
use x509_cert::ext::{AsExtension, Extensions};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::Validity;

// Test-only placeholder for draft-08's unassigned id-kp-attestationKey OID.
// This private enterprise arc is not an IANA assignment or interoperable value.
const TEST_ATTESTATION_KEY_EKU_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.32473.100.1");
static NEXT_TEST_SERIAL: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
enum TestCertError {
    KeyGeneration(String),
    Encoding(String),
    Signing(SigningError),
}

impl From<der::Error> for TestCertError {
    fn from(error: der::Error) -> Self {
        Self::Encoding(format!("{error:?}"))
    }
}

impl From<SigningError> for TestCertError {
    fn from(error: SigningError) -> Self {
        Self::Signing(error)
    }
}

fn create_ca(algorithm: &SigningAlg) -> Result<(Certificate, SigningKey), TestCertError> {
    let (public_key, signing_key) = generate_keypair(*algorithm)?;
    let subject = Name::from_str("CN=LibAttest Test CA")?;
    let signer = MlDsaSigner::from_key(&signing_key);
    let signature_algorithm = certificate_algorithm_identifier(&signer)?;
    let subject_public_key_info = subject_public_key_info(signature_algorithm.clone(), &public_key)?;
    let extensions: Extensions = vec![
        BasicConstraints {
            ca: true,
            path_len_constraint: None,
        }
        .to_extension(&subject, &[])?,
        KeyUsage(KeyUsages::KeyCertSign.into()).to_extension(&subject, &[])?,
    ];
    let tbs_certificate = TbsCertificate {
        version: Version::V3,
        serial_number: next_test_serial(),
        signature: signature_algorithm,
        issuer: subject.clone(),
        validity: test_validity()?,
        subject,
        subject_public_key_info,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions),
    };

    Ok((sign_certificate(tbs_certificate, &signing_key)?, signing_key))
}

fn create_ee(ca: &Certificate, ca_priv_key: &SigningKey) -> Result<(Certificate, SigningKey), TestCertError> {
    let (public_key, signing_key) = generate_keypair(ca_priv_key.algorithm())?;
    let subject = Name::from_str("CN=LibAttest Test Attestation Key")?;
    let issuer = ca.tbs_certificate.subject.clone();
    let signer = MlDsaSigner::from_key(ca_priv_key);
    let signature_algorithm = certificate_algorithm_identifier(&signer)?;
    let subject_public_key_info = subject_public_key_info(signature_algorithm.clone(), &public_key)?;
    let extensions: Extensions = vec![
        BasicConstraints {
            ca: false,
            path_len_constraint: None,
        }
        .to_extension(&subject, &[])?,
        KeyUsage(KeyUsages::DigitalSignature.into()).to_extension(&subject, &[])?,
        ExtendedKeyUsage(vec![TEST_ATTESTATION_KEY_EKU_OID]).to_extension(&subject, &[])?,
    ];
    let tbs_certificate = TbsCertificate {
        version: Version::V3,
        serial_number: next_test_serial(),
        signature: signature_algorithm,
        issuer,
        validity: test_validity()?,
        subject,
        subject_public_key_info,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions),
    };

    Ok((sign_certificate(tbs_certificate, ca_priv_key)?, signing_key))
}

fn generate_keypair(algorithm: SigningAlg) -> Result<(Vec<u8>, SigningKey), TestCertError> {
    match algorithm {
        SigningAlg::MlDsa44 => {
            let (public_key, private_key) =
                MLDSA44::keygen().map_err(|error| TestCertError::KeyGeneration(format!("{error:?}")))?;
            Ok((public_key.encode().to_vec(), SigningKey::MlDsa44(private_key)))
        }
        SigningAlg::MlDsa65 => {
            let (public_key, private_key) =
                MLDSA65::keygen().map_err(|error| TestCertError::KeyGeneration(format!("{error:?}")))?;
            Ok((public_key.encode().to_vec(), SigningKey::MlDsa65(private_key)))
        }
        SigningAlg::MlDsa87 => {
            let (public_key, private_key) =
                MLDSA87::keygen().map_err(|error| TestCertError::KeyGeneration(format!("{error:?}")))?;
            Ok((public_key.encode().to_vec(), SigningKey::MlDsa87(private_key)))
        }
    }
}

fn certificate_algorithm_identifier(signer: &dyn EvidenceSigner) -> Result<AlgorithmIdentifierOwned, TestCertError> {
    let encoded = rasn::der::encode(&signer.algorithm_identifier())
        .map_err(|error| TestCertError::Encoding(format!("{error:?}")))?;
    AlgorithmIdentifierOwned::from_der(&encoded).map_err(Into::into)
}

fn subject_public_key_info(
    algorithm: AlgorithmIdentifierOwned,
    public_key: &[u8],
) -> Result<SubjectPublicKeyInfoOwned, TestCertError> {
    Ok(SubjectPublicKeyInfoOwned {
        algorithm,
        subject_public_key: BitString::from_bytes(public_key)?,
    })
}

fn sign_certificate(tbs_certificate: TbsCertificate, key: &SigningKey) -> Result<Certificate, TestCertError> {
    let signer = MlDsaSigner::from_key(key);
    let signature_algorithm = certificate_algorithm_identifier(&signer)?;
    if tbs_certificate.signature != signature_algorithm {
        return Err(TestCertError::Encoding(
            "certificate signature algorithms differ".into(),
        ));
    }
    let tbs_der = tbs_certificate.to_der()?;
    let signature = signer.sign(&tbs_der)?;
    Ok(Certificate {
        tbs_certificate,
        signature_algorithm,
        signature: BitString::from_bytes(&signature)?,
    })
}

fn next_test_serial() -> SerialNumber {
    SerialNumber::from(NEXT_TEST_SERIAL.fetch_add(1, Ordering::Relaxed))
}

fn test_validity() -> Result<Validity, TestCertError> {
    Validity::from_now(Duration::from_secs(60 * 60 * 24 * 365)).map_err(Into::into)
}

macro_rules! check_certificate_profile_and_signatures {
    ($algorithm:ident, $mldsa:ty, $public_key_type:ty, $pk_len:expr, $oid:literal) => {{
        let algorithm = SigningAlg::$algorithm;
        let (ca, ca_private_key) = create_ca(&algorithm).unwrap();
        let (ee, ee_private_key) = create_ee(&ca, &ca_private_key).unwrap();
        let ca_der = ca.to_der().unwrap();
        let ee_der = ee.to_der().unwrap();

        assert_eq!(ca.tbs_certificate.issuer, ca.tbs_certificate.subject);
        assert_eq!(ee.tbs_certificate.issuer, ca.tbs_certificate.subject);
        assert_ne!(ca.tbs_certificate.serial_number.as_bytes(), &[0]);
        assert_ne!(ee.tbs_certificate.serial_number.as_bytes(), &[0]);
        assert_ne!(ca.tbs_certificate.serial_number, ee.tbs_certificate.serial_number);

        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        for certificate in [&ca, &ee] {
            let tbs = &certificate.tbs_certificate;
            assert!(tbs.validity.not_before.to_unix_duration() < tbs.validity.not_after.to_unix_duration());
            assert!(tbs.validity.not_before.to_unix_duration() <= now);
            assert!(now <= tbs.validity.not_after.to_unix_duration());
            assert_eq!(tbs.signature, certificate.signature_algorithm);
            assert_eq!(tbs.signature.oid.to_string(), $oid);
            assert!(tbs.signature.parameters.is_none());
            assert_eq!(tbs.subject_public_key_info.algorithm.oid.to_string(), $oid);
            assert!(tbs.subject_public_key_info.algorithm.parameters.is_none());
            assert_eq!(
                tbs.subject_public_key_info.subject_public_key.as_bytes().unwrap().len(),
                $pk_len
            );
        }

        let (ca_basic_critical, ca_basic) = ca.tbs_certificate.get::<BasicConstraints>().unwrap().unwrap();
        assert!(ca_basic_critical);
        assert!(ca_basic.ca);
        let (ca_usage_critical, ca_usage) = ca.tbs_certificate.get::<KeyUsage>().unwrap().unwrap();
        assert!(ca_usage_critical);
        assert!(ca_usage.key_cert_sign());
        assert!(!ca_usage.digital_signature());
        assert_eq!(ca_usage, KeyUsage(KeyUsages::KeyCertSign.into()));

        let (ee_basic_critical, ee_basic) = ee.tbs_certificate.get::<BasicConstraints>().unwrap().unwrap();
        assert!(ee_basic_critical);
        assert!(!ee_basic.ca);
        let (ee_usage_critical, ee_usage) = ee.tbs_certificate.get::<KeyUsage>().unwrap().unwrap();
        assert!(ee_usage_critical);
        assert!(ee_usage.digital_signature());
        assert!(!ee_usage.key_cert_sign());
        assert_eq!(ee_usage, KeyUsage(KeyUsages::DigitalSignature.into()));
        let (eku_critical, eku) = ee.tbs_certificate.get::<ExtendedKeyUsage>().unwrap().unwrap();
        assert!(eku_critical);
        assert_eq!(eku.0, vec![TEST_ATTESTATION_KEY_EKU_OID]);
        assert_ne!(TEST_ATTESTATION_KEY_EKU_OID.to_string(), "1.3.6.1.5.5.99999");

        let ca_public_key = <$public_key_type as SignaturePublicKey<$pk_len>>::from_bytes(
            ca.tbs_certificate
                .subject_public_key_info
                .subject_public_key
                .as_bytes()
                .unwrap(),
        )
        .unwrap();
        let ee_public_key = <$public_key_type as SignaturePublicKey<$pk_len>>::from_bytes(
            ee.tbs_certificate
                .subject_public_key_info
                .subject_public_key
                .as_bytes()
                .unwrap(),
        )
        .unwrap();
        assert_ne!(
            ca.tbs_certificate
                .subject_public_key_info
                .subject_public_key
                .as_bytes()
                .unwrap(),
            ee.tbs_certificate
                .subject_public_key_info
                .subject_public_key
                .as_bytes()
                .unwrap()
        );
        let ca_tbs_der = ca.tbs_certificate.to_der().unwrap();
        let ee_tbs_der = ee.tbs_certificate.to_der().unwrap();
        <$mldsa>::verify(&ca_public_key, &ca_tbs_der, Some(&[]), ca.signature.as_bytes().unwrap()).unwrap();
        <$mldsa>::verify(&ca_public_key, &ee_tbs_der, Some(&[]), ee.signature.as_bytes().unwrap()).unwrap();

        for (certificate, tbs_der) in [(&ca, &ca_tbs_der), (&ee, &ee_tbs_der)] {
            let mut tampered_tbs = certificate.tbs_certificate.clone();
            tampered_tbs.serial_number = if tampered_tbs.serial_number == SerialNumber::from(1u8) {
                SerialNumber::from(2u8)
            } else {
                SerialNumber::from(1u8)
            };
            let tampered_tbs_der = tampered_tbs.to_der().unwrap();
            assert!(
                <$mldsa>::verify(
                    &ca_public_key,
                    &tampered_tbs_der,
                    Some(&[]),
                    certificate.signature.as_bytes().unwrap()
                )
                .is_err()
            );
            let mut tampered_signature = certificate.signature.as_bytes().unwrap().to_vec();
            tampered_signature[0] ^= 1;
            assert!(<$mldsa>::verify(&ca_public_key, tbs_der, Some(&[]), &tampered_signature).is_err());
        }

        let parsed_ca: rasn_pkix::Certificate = rasn::der::decode(&ca_der).unwrap();
        let parsed_ee: rasn_pkix::Certificate = rasn::der::decode(&ee_der).unwrap();
        assert_eq!(rasn::der::encode(&parsed_ca).unwrap(), ca_der);
        assert_eq!(rasn::der::encode(&parsed_ee).unwrap(), ee_der);

        let mut builder = PkixAttest::new();
        builder
            .add_claim_by_name(
                "key_identifier".into(),
                Some(crate::formats::ClaimValue::String("test-attestation-key".into())),
            )
            .unwrap();
        let ee_signer = MlDsaSigner::from_key(&ee_private_key);
        let evidence = builder.sign(&ee_signer, &ee_der).unwrap();
        assert_eq!(evidence.signatures.len(), 1);
        assert!(evidence.signatures[0].sid.certificate.is_some());
        let evidence_der = rasn::der::encode(&evidence).unwrap();
        let decoded: asn1::Evidence = rasn::der::decode(&evidence_der).unwrap();
        let evidence_tbs_der = rasn::der::encode(&decoded.tbs).unwrap();
        let evidence_signature = decoded.signatures[0].signature_value.as_ref();
        <$mldsa>::verify(&ee_public_key, &evidence_tbs_der, Some(&[]), evidence_signature).unwrap();
        let mut tampered_evidence_tbs = evidence_tbs_der.clone();
        *tampered_evidence_tbs.last_mut().unwrap() ^= 1;
        assert!(<$mldsa>::verify(&ee_public_key, &tampered_evidence_tbs, Some(&[]), evidence_signature).is_err());
        let mut tampered_evidence_signature = evidence_signature.to_vec();
        tampered_evidence_signature[0] ^= 1;
        assert!(
            <$mldsa>::verify(
                &ee_public_key,
                &evidence_tbs_der,
                Some(&[]),
                &tampered_evidence_signature
            )
            .is_err()
        );
        let parsed_ee_from_evidence = decoded.signatures[0].sid.certificate.as_ref().unwrap();
        assert_eq!(rasn::der::encode(parsed_ee_from_evidence).unwrap(), ee_der);
    }};
}

#[test]
fn creates_ca_and_attestation_key_certificates_with_mldsa44() {
    check_certificate_profile_and_signatures!(
        MlDsa44,
        MLDSA44,
        MLDSA44PublicKey,
        MLDSA44_PK_LEN,
        "2.16.840.1.101.3.4.3.17"
    );
}

#[test]
fn creates_ca_and_attestation_key_certificates_with_mldsa65() {
    check_certificate_profile_and_signatures!(
        MlDsa65,
        MLDSA65,
        MLDSA65PublicKey,
        MLDSA65_PK_LEN,
        "2.16.840.1.101.3.4.3.18"
    );
}

#[test]
fn creates_ca_and_attestation_key_certificates_with_mldsa87() {
    check_certificate_profile_and_signatures!(
        MlDsa87,
        MLDSA87,
        MLDSA87PublicKey,
        MLDSA87_PK_LEN,
        "2.16.840.1.101.3.4.3.19"
    );
}
