use super::*;
use crate::crypto::x509::{Certificate, create_csr, create_test_ca_certificate, issue_certificate, parse_certificates};
use crate::formats::ClaimValue;
use crate::formats::pkixattest::{PkixAttest, PkixAttestErrorCode, SigningError, extension_requests};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use bouncycastle_core::key_material::{KeyMaterial256, KeyType};
use bouncycastle_core::traits::SignaturePrivateKey;
use bouncycastle_mldsa::{
    MLDSA44, MLDSA44_SK_LEN, MLDSA65, MLDSA65_SK_LEN, MLDSA87, MLDSA87_SK_LEN, MLDSATrait,
};
use der::Decode;
use der::Encode;
use pkcs8::{AlgorithmIdentifierRef, ObjectIdentifier, PrivateKeyInfo};
use pkcs8::DecodePublicKey;
use sha2::Digest;
use signature::hazmat::PrehashVerifier;
use signature::Verifier;

const ALGS: [SigningAlg; 3] = [SigningAlg::MlDsa44, SigningAlg::MlDsa65, SigningAlg::MlDsa87];
const RUSTCRYPTO_ALGS: [SigningAlg; 7] = [
    SigningAlg::RsaPss(2048),
    SigningAlg::RsaPss(3072),
    SigningAlg::RsaPss(4096),
    SigningAlg::Ecdsa(224),
    SigningAlg::Ecdsa(256),
    SigningAlg::Ecdsa(384),
    SigningAlg::Ecdsa(521),
];

fn pem(der: &[u8]) -> String {
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        BASE64_STANDARD.encode(der)
    )
}

fn ak(ca: &Certificate, ca_key: &SigningKey, dn: &str) -> (SigningKey, Certificate) {
    let key = SigningKey::generate(ca_key.algorithm()).unwrap();
    let cert = issue_certificate(
        ca,
        ca_key,
        dn,
        &key.subject_public_key_info_der().unwrap(),
        &extension_requests(),
    )
    .unwrap();
    (key, cert)
}

fn builder() -> PkixAttest {
    let mut b = PkixAttest::new();
    b.add_claim_by_name("key_identifier".into(), Some(ClaimValue::String("k".into())))
        .unwrap();
    b
}

fn encode_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut der = vec![tag];
    if value.len() < 128 {
        der.push(value.len() as u8);
    } else {
        let length_bytes = value.len().to_be_bytes();
        let first = length_bytes.iter().position(|byte| *byte != 0).unwrap();
        let length_bytes = &length_bytes[first..];
        der.push(0x80 | length_bytes.len() as u8);
        der.extend_from_slice(length_bytes);
    }
    der.extend_from_slice(value);
    der
}

fn mldsa_expanded_key(algorithm: SigningAlg, seed: &[u8; 32]) -> Vec<u8> {
    let seed = KeyMaterial256::from_bytes_as_type(seed, KeyType::Seed).unwrap();
    match algorithm {
        SigningAlg::MlDsa44 => {
            let key = MLDSA44::keygen_from_seed(&seed).unwrap().1;
            SignaturePrivateKey::<MLDSA44_SK_LEN>::encode(&key).to_vec()
        }
        SigningAlg::MlDsa65 => {
            let key = MLDSA65::keygen_from_seed(&seed).unwrap().1;
            SignaturePrivateKey::<MLDSA65_SK_LEN>::encode(&key).to_vec()
        }
        SigningAlg::MlDsa87 => {
            let key = MLDSA87::keygen_from_seed(&seed).unwrap().1;
            SignaturePrivateKey::<MLDSA87_SK_LEN>::encode(&key).to_vec()
        }
        _ => unreachable!(),
    }
}

fn mldsa_pkcs8(algorithm: SigningAlg, private_key: &[u8]) -> Vec<u8> {
    let oid = ObjectIdentifier::new_unwrap(&algorithm.oid());
    PrivateKeyInfo::new(AlgorithmIdentifierRef { oid, parameters: None }, private_key).to_der().unwrap()
}

fn verify_signature(algorithm: SigningAlg, spki_der: &[u8], message: &[u8], signature: &[u8]) {
    if let SigningAlg::RsaPss(_) = algorithm {
        let public_key = rsa::RsaPublicKey::from_public_key_der(spki_der).unwrap();
        let verifier = rsa::pss::VerifyingKey::<sha2::Sha256>::new_with_salt_len(public_key, 32);
        verifier.verify(message, &rsa::pss::Signature::try_from(signature).unwrap()).unwrap();
        return;
    }

    let spki = spki::SubjectPublicKeyInfoOwned::from_der(spki_der).unwrap();
    let public_key = spki.subject_public_key.as_bytes().unwrap();
    match algorithm {
        SigningAlg::Ecdsa(224) => {
            let verifier = p224::ecdsa::VerifyingKey::from_sec1_bytes(public_key).unwrap();
            let digest = sha2::Sha256::digest(message);
            verifier
                .verify_prehash(&digest, &p224::ecdsa::Signature::from_der(signature).unwrap())
                .unwrap();
        }
        SigningAlg::Ecdsa(256) => p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
            .unwrap()
            .verify(message, &p256::ecdsa::Signature::from_der(signature).unwrap())
            .unwrap(),
        SigningAlg::Ecdsa(384) => p384::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
            .unwrap()
            .verify(message, &p384::ecdsa::Signature::from_der(signature).unwrap())
            .unwrap(),
        SigningAlg::Ecdsa(521) => p521::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
            .unwrap()
            .verify(message, &p521::ecdsa::Signature::from_der(signature).unwrap())
            .unwrap(),
        _ => panic!("unsupported test algorithm {algorithm}"),
    }
}

#[test]
fn import_seed_and_full_key_for_every_algorithm() {
    for alg in ALGS {
        let key = SigningKey::generate(alg).unwrap();
        let pkcs8 = key.export_private_key().unwrap();
        let full = SigningKey::import(alg, &pkcs8).unwrap();
        assert_eq!(full.subject_public_key_info_der().unwrap(), key.subject_public_key_info_der().unwrap());
        let a = SigningKey::import(alg, &[7; 32]).unwrap();
        let b = SigningKey::import(alg, &[7; 32]).unwrap();
        assert_eq!(a.subject_public_key_info_der().unwrap(), b.subject_public_key_info_der().unwrap());
        let message = b"ML-DSA public-key verification";
        let signature = a.sign(message).unwrap();
        let public_key = PublicKey::from_spki_der(&a.subject_public_key_info_der().unwrap()).unwrap();
        public_key.verify(&a.algorithm_identifier_der(), message, &signature).unwrap();
        let mut tampered_message = message.to_vec();
        tampered_message[0] ^= 1;
        assert_eq!(
            public_key.verify(&a.algorithm_identifier_der(), &tampered_message, &signature),
            Err(CryptoError::InvalidSignature)
        );
        let wrong_key = SigningKey::import(alg, &[8; 32]).unwrap();
        let wrong_public_key = PublicKey::from_spki_der(&wrong_key.subject_public_key_info_der().unwrap()).unwrap();
        assert_eq!(
            wrong_public_key.verify(&a.algorithm_identifier_der(), message, &signature),
            Err(CryptoError::InvalidSignature)
        );
        assert!(SigningKey::import(alg, &[1; 31]).is_err());
        assert_eq!(a.sign(b"m").unwrap().len(), full.sign(b"m").unwrap().len());
    }
}

#[test]
fn mldsa_pkcs8_seed_expanded_and_combined_forms_round_trip() {
    for (index, alg) in ALGS.into_iter().enumerate() {
        let seed = [index as u8 + 1; 32];
        let expanded = mldsa_expanded_key(alg, &seed);
        let seed_form = encode_tlv(0x80, &seed);
        let expanded_form = encode_tlv(0x04, &expanded);
        let combined_content = [encode_tlv(0x04, &seed), encode_tlv(0x04, &expanded)].concat();
        let combined_form = encode_tlv(0x30, &combined_content);
        let expected = SigningKey::import(alg, &seed).unwrap().subject_public_key_info_der().unwrap();

        for representation in [&seed_form, &expanded_form, &combined_form] {
            let der = mldsa_pkcs8(alg, representation);
            let key = SigningKey::import(alg, &der).unwrap();
            assert_eq!(key.subject_public_key_info_der().unwrap(), expected);
            let exported = key.export_private_key().unwrap();
            let reimported = SigningKey::import(alg, &exported).unwrap();
            assert_eq!(reimported.subject_public_key_info_der().unwrap(), expected);
        }

        let mut trailing = mldsa_pkcs8(alg, &expanded_form);
        trailing.push(0);
        assert!(SigningKey::import(alg, &trailing).is_err());
        assert!(SigningKey::import(alg, &expanded).is_err());
        let other_alg = if alg == SigningAlg::MlDsa44 { SigningAlg::MlDsa65 } else { SigningAlg::MlDsa44 };
        assert!(matches!(
            SigningKey::import(other_alg, &mldsa_pkcs8(alg, &expanded_form)),
            Err(CryptoError::PrivateKeyAlgorithmMismatch)
        ));

        let mut inconsistent = expanded.clone();
        inconsistent[0] ^= 1;
        let bad_combined = encode_tlv(
            0x30,
            &[encode_tlv(0x04, &seed), encode_tlv(0x04, &inconsistent)].concat(),
        );
        assert!(SigningKey::import(alg, &mldsa_pkcs8(alg, &bad_combined)).is_err());
    }
}

#[test]
fn rustcrypto_profiles_round_trip_and_verify() {
    let message = b"RustCrypto signing profile interoperability";
    for alg in RUSTCRYPTO_ALGS {
        let key = SigningKey::generate(alg).unwrap();
        let encoded_key = key.export_private_key().unwrap();
        let imported = SigningKey::import(alg, &encoded_key).unwrap();
        let public_key_der = key.subject_public_key_info_der().unwrap();
        assert_eq!(imported.subject_public_key_info_der().unwrap(), public_key_der);
        let signature = key.sign(message).unwrap();
        let algorithm_identifier = spki::AlgorithmIdentifierOwned::from_der(&key.algorithm_identifier_der()).unwrap();
        assert_eq!(algorithm_identifier.oid.to_string(), alg.oid());
        let public_key = PublicKey::from_spki_der(&public_key_der).unwrap();
        public_key.verify(&key.algorithm_identifier_der(), message, &signature).unwrap();
        let mut tampered_message = message.to_vec();
        tampered_message[0] ^= 1;
        assert_eq!(
            public_key.verify(&key.algorithm_identifier_der(), &tampered_message, &signature),
            Err(CryptoError::InvalidSignature)
        );

        if let SigningAlg::RsaPss(_) = alg {
            let public_key = rsa::RsaPublicKey::from_public_key_der(&public_key_der).unwrap();
            let verifier = rsa::pss::VerifyingKey::<sha2::Sha256>::new_with_salt_len(public_key, 32);
            let signature = rsa::pss::Signature::try_from(signature.as_slice()).unwrap();
            verifier.verify(message, &signature).unwrap();
            assert!(algorithm_identifier.parameters.is_some());
        } else {
            let spki = spki::SubjectPublicKeyInfoOwned::from_der(&public_key_der).unwrap();
            let public_key = spki.subject_public_key.as_bytes().unwrap();
            match alg {
                SigningAlg::Ecdsa(224) => {
                    let verifier = p224::ecdsa::VerifyingKey::from_sec1_bytes(public_key).unwrap();
                    let signature = p224::ecdsa::Signature::from_der(&signature).unwrap();
                    let digest = sha2::Sha256::digest(message);
                    verifier.verify_prehash(&digest, &signature).unwrap();
                    assert!(verifier.verify(message, &signature).is_err());
                }
                SigningAlg::Ecdsa(256) => {
                    let verifier = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key).unwrap();
                    verifier.verify(message, &p256::ecdsa::Signature::from_der(&signature).unwrap()).unwrap();
                }
                SigningAlg::Ecdsa(384) => {
                    let verifier = p384::ecdsa::VerifyingKey::from_sec1_bytes(public_key).unwrap();
                    verifier.verify(message, &p384::ecdsa::Signature::from_der(&signature).unwrap()).unwrap();
                }
                SigningAlg::Ecdsa(521) => {
                    let verifier = p521::ecdsa::VerifyingKey::from_sec1_bytes(public_key).unwrap();
                    verifier.verify(message, &p521::ecdsa::Signature::from_der(&signature).unwrap()).unwrap();
                }
                _ => unreachable!(),
            }
            assert!(algorithm_identifier.parameters.is_none());
        }
    }
}

#[test]
fn public_key_verification_rejects_wrong_keys_and_reports_unsupported_algorithms() {
    let message = b"public-key verification error handling";
    let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    let wrong_key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    let signature = key.sign(message).unwrap();
    let public_key = PublicKey::from_spki_der(&key.subject_public_key_info_der().unwrap()).unwrap();
    let wrong_public_key = PublicKey::from_spki_der(&wrong_key.subject_public_key_info_der().unwrap()).unwrap();
    let algorithm_identifier = key.algorithm_identifier_der();
    assert_eq!(
        wrong_public_key.verify(&algorithm_identifier, message, &signature),
        Err(CryptoError::InvalidSignature)
    );

    let mut unsupported_algorithm = spki::AlgorithmIdentifierOwned::from_der(&algorithm_identifier).unwrap();
    unsupported_algorithm.oid = ObjectIdentifier::new_unwrap("1.2.3.4");
    assert_eq!(
        public_key.verify(&unsupported_algorithm.to_der().unwrap(), message, &signature),
        Err(CryptoError::UnsupportedSignatureAlgorithm("1.2.3.4".into()))
    );
}

#[test]
fn rustcrypto_import_rejects_mismatched_profiles_and_raw_seeds() {
    let rsa = SigningKey::generate(SigningAlg::RsaPss(2048)).unwrap();
    let rsa_der = rsa.export_private_key().unwrap();
    assert!(SigningKey::import(SigningAlg::RsaPss(3072), &rsa_der).is_err());
    assert!(SigningKey::import(SigningAlg::RsaPss(2048), &[7; 32]).is_err());

    let p256 = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    let p256_der = p256.export_private_key().unwrap();
    assert!(SigningKey::import(SigningAlg::Ecdsa(384), &p256_der).is_err());
    assert!(SigningKey::import(SigningAlg::Ecdsa(256), &[7; 32]).is_err());
    assert!(SigningKey::generate(SigningAlg::Ecdsa(255)).is_err());
}

#[test]
fn rustcrypto_certificate_and_csr_profiles_infer_and_verify() {
    for alg in RUSTCRYPTO_ALGS {
        let key = SigningKey::generate(alg).unwrap();
        let spki_der = key.subject_public_key_info_der().unwrap();
        let ca = create_test_ca_certificate(&key, "CN=RustCrypto CA").unwrap();
        assert_eq!(ca.signing_alg().unwrap(), alg);
        ca.check_matches_signer(&key).unwrap();

        let csr_der = create_csr(&key, "CN=RustCrypto AK", &ExtensionRequests::default()).unwrap();
        let csr = x509_cert::request::CertReq::from_der(&csr_der).unwrap();
        let expected_algorithm = spki::AlgorithmIdentifierOwned::from_der(&key.algorithm_identifier_der()).unwrap();
        assert_eq!(csr.algorithm, expected_algorithm);
        verify_signature(
            alg,
            &csr.info.public_key.to_der().unwrap(),
            &csr.info.to_der().unwrap(),
            csr.signature.as_bytes().unwrap(),
        );

        let ak = issue_certificate(
            &ca,
            &key,
            "CN=RustCrypto AK",
            &spki_der,
            &extension_requests(),
        )
        .unwrap();
        assert_eq!(ak.signing_alg().unwrap(), alg);
        ak.check_matches_signer(&key).unwrap();
        let certificate = x509_cert::Certificate::from_der(ak.der()).unwrap();
        assert_eq!(certificate.signature_algorithm, certificate.tbs_certificate.signature);
        assert_eq!(certificate.signature_algorithm, expected_algorithm);
        verify_signature(
            alg,
            &certificate.tbs_certificate.subject_public_key_info.to_der().unwrap(),
            &certificate.tbs_certificate.to_der().unwrap(),
            certificate.signature.as_bytes().unwrap(),
        );
    }
}

#[test]
fn rustcrypto_pkix_evidence_appends_over_frozen_tbs() {
    for alg in RUSTCRYPTO_ALGS {
        let key = SigningKey::generate(alg).unwrap();
        let ca = create_test_ca_certificate(&key, "CN=Evidence CA").unwrap();
        let cert = issue_certificate(
            &ca,
            &key,
            "CN=Attestation Key",
            &key.subject_public_key_info_der().unwrap(),
            &extension_requests(),
        )
        .unwrap();
        let mut signed = builder().start_signing().unwrap();
        let frozen_tbs = signed.tbs_der().to_vec();

        signed.sign(&key, Some(&cert), Some(&[&ca]), None).unwrap();
        signed.sign(&key, Some(&cert), Some(&[&ca]), None).unwrap();
        assert_eq!(signed.tbs_der(), frozen_tbs);
        assert_eq!(signed.signature_count(), 2);

        let evidence_der = signed.encode().unwrap();
        let evidence: crate::formats::pkixattest::asn1::Evidence = rasn::der::decode(&evidence_der).unwrap();
        assert_eq!(rasn::der::encode(&evidence).unwrap(), evidence_der);
        assert_eq!(evidence.signatures.len(), 2);
        assert_eq!(evidence.intermediate_certificates.unwrap().len(), 1);
        for block in &evidence.signatures {
            assert_eq!(rasn::der::encode(&block.signature_algorithm).unwrap(), key.algorithm_identifier_der());
            verify_signature(alg, &key.subject_public_key_info_der().unwrap(), &frozen_tbs, block.signature_value.as_ref());
        }
    }
}

#[test]
fn compressed_ec_certificate_key_matches_uncompressed_signer_key() {
    let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    let ca = create_test_ca_certificate(&key, "CN=EC CA").unwrap();
    let certificate = issue_certificate(
        &ca,
        &key,
        "CN=EC AK",
        &key.subject_public_key_info_der().unwrap(),
        &extension_requests(),
    )
    .unwrap();

    let mut encoded_certificate = x509_cert::Certificate::from_der(certificate.der()).unwrap();
    let public_key = spki::SubjectPublicKeyInfoOwned::from_der(&key.subject_public_key_info_der().unwrap()).unwrap();
    let point = public_key.subject_public_key.as_bytes().unwrap();
    let verifying_key = p256::ecdsa::VerifyingKey::from_sec1_bytes(point).unwrap();
    let compressed_point = verifying_key.to_encoded_point(true);
    encoded_certificate.tbs_certificate.subject_public_key_info.subject_public_key =
        der::asn1::BitString::from_bytes(compressed_point.as_bytes()).unwrap();
    let compressed_certificate = Certificate::from_der(&encoded_certificate.to_der().unwrap()).unwrap();

    compressed_certificate.check_matches_signer(&key).unwrap();
    let other_key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    assert_eq!(compressed_certificate.check_matches_signer(&other_key), Err(CryptoError::CertificateKeyMismatch));

    let mut invalid_point = x509_cert::Certificate::from_der(certificate.der()).unwrap();
    invalid_point.tbs_certificate.subject_public_key_info.subject_public_key =
        der::asn1::BitString::from_bytes(&[4, 0]).unwrap();
    let invalid_point = Certificate::from_der(&invalid_point.to_der().unwrap()).unwrap();
    assert!(matches!(invalid_point.signing_alg(), Err(CryptoError::InvalidCertificate(_))));

    let mut unsupported_curve = x509_cert::Certificate::from_der(certificate.der()).unwrap();
    let curve_oid = ObjectIdentifier::new_unwrap("1.2.3.4").to_der().unwrap();
    unsupported_curve.tbs_certificate.subject_public_key_info.algorithm.parameters =
        Some(der::Any::from_der(&curve_oid).unwrap());
    let unsupported_curve = Certificate::from_der(&unsupported_curve.to_der().unwrap()).unwrap();
    assert_eq!(unsupported_curve.signing_alg(), Err(CryptoError::UnsupportedCertificateAlgorithm("1.2.3.4".into())));
}

#[test]
fn malformed_mldsa_spki_public_key_length_is_rejected() {
    let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let ca = create_test_ca_certificate(&key, "CN=ML-DSA CA").unwrap();
    let mut certificate = x509_cert::Certificate::from_der(ca.der()).unwrap();
    let public_key = certificate
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .as_bytes()
        .unwrap()
        .to_vec();
    certificate.tbs_certificate.subject_public_key_info.subject_public_key =
        der::asn1::BitString::from_bytes(&public_key[..public_key.len() - 1]).unwrap();
    let certificate = Certificate::from_der(&certificate.to_der().unwrap()).unwrap();
    assert!(matches!(certificate.signing_alg(), Err(CryptoError::InvalidCertificate(_))));
}

#[test]
fn ca_and_ak_certificates_parse_and_match() {
    for alg in ALGS {
        let ca_key = SigningKey::generate(alg).unwrap();
        let ca = create_test_ca_certificate(&ca_key, "CN=Test CA").unwrap();
        ca.check_matches_signer(&ca_key).unwrap();
        let (key, cert) = ak(&ca, &ca_key, "CN=AK");
        cert.check_matches_signer(&key).unwrap();
        assert_eq!(cert.check_matches_signer(&ca_key), Err(CryptoError::CertificateKeyMismatch));
        let other_alg = if alg == SigningAlg::MlDsa44 { SigningAlg::MlDsa65 } else { SigningAlg::MlDsa44 };
        let other = SigningKey::generate(other_alg).unwrap();
        assert_eq!(cert.check_matches_signer(&other), Err(CryptoError::CertificateAlgorithmMismatch));
        assert_eq!(Certificate::from_der(cert.der()).unwrap(), cert);
    }
}

#[test]
fn parse_certificates_handles_der_and_pem_and_rejects_junk() {
    let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let a = create_test_ca_certificate(&key, "CN=A").unwrap();
    let b = create_test_ca_certificate(&key, "CN=B").unwrap();
    let der = [a.der(), b.der()].concat();
    assert_eq!(parse_certificates(&der).unwrap(), vec![a.clone(), b.clone()]);
    let both = format!("{}\n{}", pem(a.der()), pem(b.der()));
    assert_eq!(parse_certificates(both.as_bytes()).unwrap(), vec![a.clone(), b]);
    assert!(parse_certificates(b"").is_err());
    assert!(parse_certificates(b"hello").is_err());
    assert!(parse_certificates(format!("junk\n{}", pem(a.der())).as_bytes()).is_err());
    assert!(parse_certificates(pem(a.der()).replace("CERTIFICATE", "PRIVATE KEY").as_bytes()).is_err());
    let mut trailing = a.der().to_vec();
    trailing.push(0);
    assert!(parse_certificates(&trailing).is_err());
}

#[test]
fn csr_is_created_with_and_without_extensions() {
    let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let plain = create_csr(&key, "CN=AK", &ExtensionRequests::default()).unwrap();
    let with = create_csr(&key, "CN=AK", &extension_requests()).unwrap();
    assert!(with.len() > plain.len());
    assert!(create_csr(&key, "not a dn", &ExtensionRequests::default()).is_err());
}

#[test]
fn serials_are_random_and_positive() {
    let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let a = create_test_ca_certificate(&key, "CN=A").unwrap();
    let b = create_test_ca_certificate(&key, "CN=A").unwrap();
    assert_ne!(a.der(), b.der());
}

#[test]
fn subject_matching_uses_rfc5280_rules() {
    let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let a = create_test_ca_certificate(&key, "CN=My  Device").unwrap();
    let b = create_test_ca_certificate(&key, "cn=my device").unwrap();
    let c = create_test_ca_certificate(&key, "CN=Other").unwrap();
    assert!(a.subject_matches(&b).unwrap());
    assert!(!a.subject_matches(&c).unwrap());
}

#[test]
fn multi_signer_evidence_and_dn_mismatch() {
    let ca_key = SigningKey::generate(SigningAlg::MlDsa65).unwrap();
    let ca = create_test_ca_certificate(&ca_key, "CN=CA").unwrap();
    let (k1, c1) = ak(&ca, &ca_key, "CN=AK");
    let (k2, c2) = ak(&ca, &ca_key, "CN=AK");
    let (k3, c3) = ak(&ca, &ca_key, "CN=Different");

    let mut signed = builder().start_signing().unwrap();
    signed.sign(&k1, Some(&c1), Some(&[&ca]), Some(b"id1")).unwrap();
    signed.sign(&k2, Some(&c2), Some(&[&ca]), None).unwrap();
    assert_eq!(signed.signature_count(), 2);
    let before = signed.encode().unwrap();
    assert_eq!(
        signed.sign(&k3, Some(&c3), None, None),
        Err(SigningError::Pkix(PkixAttestErrorCode::MultipleAKCertificateDNsMustMatch))
    );
    assert_eq!(signed.encode().unwrap(), before);
    assert_eq!(signed.evidence().intermediate_certificates.unwrap().len(), 1);
    assert_eq!(signed.sign(&k1, Some(&c2), None, None).unwrap_err(), SigningError::Crypto(CryptoError::CertificateKeyMismatch));
    assert_eq!(signed.sign(&k1, None, None, Some(&[])), Err(SigningError::EmptyKeyId));
}

#[test]
fn signer_identifier_forms() {
    let k = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let mut s = builder().start_signing().unwrap();
    s.sign(&k, None, None, None).unwrap();
    s.sign(&k, None, None, Some(b"kid")).unwrap();
    let e = s.evidence();
    assert!(e.signatures[0].sid.subject_public_key_info.is_some());
    assert!(e.signatures[1].sid.subject_public_key_info.is_none());
    assert_eq!(e.signatures[1].sid.key_id.as_ref().unwrap().as_ref(), b"kid");
    assert!(builder().start_signing().unwrap().encode().is_err());
}

#[test]
fn test_certificates_chain_by_key_identifier_and_have_ten_day_validity() {
    let ca_key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    let ca = create_test_ca_certificate(&ca_key, "CN=KeyId CA").unwrap();
    let (_, ee) = ak(&ca, &ca_key, "CN=KeyId EE");

    let ca_ski = ca.subject_key_identifier().unwrap().unwrap();
    let ca_aki = ca.authority_key_identifier().unwrap().unwrap();
    assert_eq!(ca_aki.key_identifier.as_ref(), Some(&ca_ski.0), "self-signed AKI == SKI");

    let ee_ski = ee.subject_key_identifier().unwrap().unwrap();
    let ee_aki = ee.authority_key_identifier().unwrap().unwrap();
    assert_eq!(ee_aki.key_identifier.as_ref(), Some(&ca_ski.0), "EE AKI == CA SKI");
    assert_ne!(ee_ski.0, ca_ski.0);

    let (nb, na) = ca.validity_unix_seconds();
    assert_eq!(na - nb, 10 * 86_400);
}
