//! Bare-bones crypto tests: each checks that a mapping works (algorithm to OID, key to SPKI,
//! signature to verification, certificate to signer). They are kept small because key generation is
//! slow in debug builds; in particular RSA keys are never generated here, a fixed one is imported.

use super::*;
use crate::crypto::key_resolver::{PinnedKeyResolver, ResolvedKey};
use crate::crypto::x509::{Certificate, create_csr, create_test_ca_certificate, issue_certificate, parse_certificates};
use crate::codecs;
use bouncycastle_core::key_material::{KeyMaterial256, KeyType};
use bouncycastle_core::traits::PrivateKey;
use bouncycastle_pqc::mldsa::{
    MLDSA44, MLDSA44_SK_LEN, MLDSA65, MLDSA65_SK_LEN, MLDSA87, MLDSA87_SK_LEN, MLDSATrait,
};
use der::Decode;
use der::Encode;
use pkcs8::{AlgorithmIdentifierRef, ObjectIdentifier, PrivateKeyInfo};
use pkcs8::DecodePublicKey;
use signature::Verifier;

/// Lifetime of the test certificates: long enough for any test run. They start 5 minutes in the
/// past.
const CERT_LIFETIME: std::time::Duration = std::time::Duration::from_secs(60 * 60);

const ALGS: [SigningAlg; 3] = [SigningAlg::MlDsa44, SigningAlg::MlDsa65, SigningAlg::MlDsa87];

/// ECDSA profiles are cheap to generate.
const ECDSA_ALGS: [SigningAlg; 4] = [
    SigningAlg::Ecdsa(224),
    SigningAlg::Ecdsa(256),
    SigningAlg::Ecdsa(384),
    SigningAlg::Ecdsa(521),
];

/// A fixed throwaway RSA-2048 key (PKCS#8 DER, Base64). Generating RSA keys is far too slow for
/// unit tests in debug builds, so RSA-PSS is exercised by importing this one.
const RSA_2048_PKCS8_B64: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDArqu7yjerWHiHiA0HUxeT7bALRB53/zJx2OQlzCz7oi01tE49NuvvRhkfqEHDaIAZC8KGaBxV64U7nwqGTBKp/VCXlNv4NLR+4RCSiggEM8mAUoU+8Kq6yX4bpW9A2sW4Ovk1nXAASTWYAjClxhvg78GbEb5+/LaJO/2AxUhrAAGoT7CHGlN4aHyvuU8Dm5H+mg2Ck0UUdsZ5c1K+IivsWc0LpWGhSZjNIG3Q9zLfNwvrXIgfNmNKklG3fVApoCXtV6Z77bHciRxreZReGxUM5hUu8JGvP2lEQ/r96zC9FOIGkJDs2euLq7Oc6lPMxUZ6uwzY9qPvPAz6YTqE2vD5AgMBAAECggEAA9HSnLPlsPNdhvjxooIJVx418wXkLBEhMQmRfZWpFJ9Ckdcjr+n3+Qkk3rBJXB7PtJoQ6UovZEf5dFTy8qDtGR/o6kBXW08W1DxmRYllSZ60hriGugMvrJPpozxUfW7OJENNr7w8Z/0LihpiWCmaYYtPMAxE1aPxLbzvNGTKH+OEzEokit76KkihwQLOBqedyclx3F/WNpw4yeMQQkoMxmh7xcW750+onGjHce/k6+vbSzlLJR+nF1PrzK1K8PnJ4qInms0ZbAZvHYARPhTKWMZFAEgc4lMP5oPExPKRIGHls58mPwa33Ie6C1OSS8/J8BLF1DiNnyB1PcMRu1X3WwKBgQD0dpeam6GdT/OmALabODOZAyCYbteXIkuaWtv6uqFv4grWqjdyBSgSq5XzDEgTXVltxm7rW1wk5jp+R1BigPW9xSiXMzfOnGWxzp9PoqA3912tXy5amcjyOhldWKmDjUTBF2lLwf7e/ml8JM1ptuEGcPmk9QU8GxkgxPW6wnyONwKBgQDJxoDH2kqgsaSMy3j9iCbCrnKpsStjos2o1JAGM5Z2hd+HOiZOg1stHfM1CTC+ZfYTPc4LbLKxaC7hV/xl55PfQX8t1dsvQRYWhLX/FDYbiTXzpA6Sbbf48iA/YWfCFYCR32LOHW4zjSz0GcToXjEmFmx2xNUYJwNKF5qxkNZiTwKBgDnictdbDpOPQOQHuzVZw23xvaAabtYMetZbuUbPNjal0Wcu+t32tpxlIKZiPBbJvckueUklYtYh5avM+w2393gt3QSgThCQG8xUXoieu01FN1s79F/jlh80/piJy+moY6VNA9O6Zb0rhJKurCzh7rp1uccDdW/cAsEtofnM321VAoGAPmkOxkJH2QJ5Yi9BgjINwyPQRZqOUCg4MqNk1PY58PkhlaMv3BMXLZJY+quYDxxci8EPLUt2zhbqgTsEz8RcYa7RlqzSOgCIw3hTDs4CmmvLa0vwUexr/i1uOgx32nlqJjSRTC2gO4PMRsh9tl4EF8LR0764JttSUiWQ7KFfHlMCgYEAlhD1pjTXmJS913xT83iZjbBzAHWFMlQii7q1fYjrNvjRmnSH19ZsbInNVI4VORoKq6QrgxlVGuNsLFV+h/ZwYwFQR96rOsc+io35Y+z4L5j2z4HWHaFINn9FGtQXKzbxr6ZTJRxDY9nHiJzdy8xOwwMMzfdwz4wdhxdpweqdRew=";

fn rsa_2048_key() -> SigningKey {
    let der = codecs::base64::decode(RSA_2048_PKCS8_B64).unwrap();
    SigningKey::import(SigningAlg::RsaPss(2048), &der).unwrap()
}

/// Stand-in for the extensions an attestation format would request of an AK certificate.
fn mock_extensions() -> ExtensionRequests {
    ExtensionRequests {
        key_usage: vec![KeyUsageBit::DigitalSignature],
        extended_key_usage: vec!["1.3.6.1.4.1.99999.1".to_string()],
        extended_key_usage_critical: true,
    }
}

fn pem(der: &[u8]) -> String {
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        codecs::base64::encode(&der)
    )
}

fn ak(ca: &Certificate, ca_key: &SigningKey, dn: &str) -> (SigningKey, Certificate) {
    let key = SigningKey::generate(ca_key.algorithm()).unwrap();
    let cert = issue_certificate(
        ca,
        ca_key,
        dn,
        &key.subject_public_key_info_der().unwrap(),
        &mock_extensions(),
        CERT_LIFETIME,
    )
    .unwrap();
    (key, cert)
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
            PrivateKey::<MLDSA44_SK_LEN>::encode(&key).to_vec()
        }
        SigningAlg::MlDsa65 => {
            let key = MLDSA65::keygen_from_seed(&seed).unwrap().1;
            PrivateKey::<MLDSA65_SK_LEN>::encode(&key).to_vec()
        }
        SigningAlg::MlDsa87 => {
            let key = MLDSA87::keygen_from_seed(&seed).unwrap().1;
            PrivateKey::<MLDSA87_SK_LEN>::encode(&key).to_vec()
        }
        _ => unreachable!(),
    }
}

fn mldsa_pkcs8(algorithm: SigningAlg, private_key: &[u8]) -> Vec<u8> {
    let oid = ObjectIdentifier::new_unwrap(&algorithm.oid());
    PrivateKeyInfo::new(AlgorithmIdentifierRef { oid, parameters: None }, private_key).to_der().unwrap()
}

/// Verifies with an independent implementation (not our own `PublicKey::verify`).
fn verify_signature(algorithm: SigningAlg, spki_der: &[u8], message: &[u8], signature: &[u8]) {
    if let SigningAlg::RsaPss(_) = algorithm {
        let public_key = ::rsa::RsaPublicKey::from_public_key_der(spki_der).unwrap();
        let verifier = ::rsa::pss::VerifyingKey::<sha2::Sha256>::new_with_salt_len(public_key, 32);
        verifier.verify(message, &::rsa::pss::Signature::try_from(signature).unwrap()).unwrap();
        return;
    }

    let spki = spki::SubjectPublicKeyInfoOwned::from_der(spki_der).unwrap();
    let public_key = spki.subject_public_key.as_bytes().unwrap();
    match algorithm {
        SigningAlg::Ecdsa(256) => p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
            .unwrap()
            .verify(message, &p256::ecdsa::Signature::from_der(signature).unwrap())
            .unwrap(),
        _ => panic!("no independent verifier for test algorithm {algorithm}"),
    }
}

#[test]
fn mldsa_keys_map_to_oids_and_sign_and_verify() {
    let message = b"ML-DSA public-key verification";
    for alg in ALGS {
        let key = SigningKey::generate(alg).unwrap();
        let algorithm_identifier = spki::AlgorithmIdentifierOwned::from_der(&key.algorithm_identifier_der()).unwrap();
        assert_eq!(algorithm_identifier.oid.to_string(), alg.oid());

        let signature = key.sign(message).unwrap();
        let public_key = PublicKey::from_spki_der(&key.subject_public_key_info_der().unwrap()).unwrap();
        public_key.verify(&key.algorithm_identifier_der(), message, &signature).unwrap();
        assert_eq!(
            public_key.verify(&key.algorithm_identifier_der(), b"tampered", &signature),
            Err(CryptoError::InvalidSignature)
        );

        // A 32-byte seed deterministically gives a key, and a wrong length is rejected.
        let a = SigningKey::import(alg, &[7; 32]).unwrap();
        let b = SigningKey::import(alg, &[7; 32]).unwrap();
        assert_eq!(a.subject_public_key_info_der().unwrap(), b.subject_public_key_info_der().unwrap());
        assert!(SigningKey::import(alg, &[1; 31]).is_err());

        // Exported PKCS#8 re-imports to the same key.
        let reimported = SigningKey::import(alg, &key.export_private_key().unwrap()).unwrap();
        assert_eq!(reimported.subject_public_key_info_der().unwrap(), key.subject_public_key_info_der().unwrap());
    }
}

#[test]
fn mldsa_pkcs8_seed_expanded_and_combined_forms_import_to_the_same_key() {
    let alg = SigningAlg::MlDsa44;
    let seed = [1u8; 32];
    let expanded = mldsa_expanded_key(alg, &seed);
    let seed_form = encode_tlv(0x80, &seed);
    let expanded_form = encode_tlv(0x04, &expanded);
    let combined_form = encode_tlv(0x30, &[encode_tlv(0x04, &seed), encode_tlv(0x04, &expanded)].concat());
    let expected = SigningKey::import(alg, &seed).unwrap().subject_public_key_info_der().unwrap();

    for representation in [&seed_form, &combined_form] {
        let key = SigningKey::import(alg, &mldsa_pkcs8(alg, representation)).unwrap();
        assert_eq!(key.subject_public_key_info_der().unwrap(), expected);
    }
    // The low-memory private key is a seed, and the expanded encoding has no seed to build it from.
    let from_expanded = SigningKey::import(alg, &mldsa_pkcs8(alg, &expanded_form));
    if cfg!(feature = "low_memory") {
        assert!(matches!(from_expanded, Err(CryptoError::InvalidPrivateKey)));
    } else {
        assert_eq!(from_expanded.unwrap().subject_public_key_info_der().unwrap(), expected);
    }
    assert!(matches!(
        SigningKey::import(SigningAlg::MlDsa65, &mldsa_pkcs8(alg, &expanded_form)),
        Err(CryptoError::PrivateKeyAlgorithmMismatch)
    ));
}

#[test]
fn rustcrypto_profiles_map_to_oids_and_sign_and_verify() {
    let message = b"RustCrypto signing profile interoperability";
    let keys = ECDSA_ALGS
        .into_iter()
        .map(|alg| (alg, SigningKey::generate(alg).unwrap()))
        .chain([(SigningAlg::RsaPss(2048), rsa_2048_key())]);
    for (alg, key) in keys {
        let algorithm_identifier = spki::AlgorithmIdentifierOwned::from_der(&key.algorithm_identifier_der()).unwrap();
        assert_eq!(algorithm_identifier.oid.to_string(), alg.oid());
        // RSA-PSS carries its parameters in the AlgorithmIdentifier; ECDSA has none.
        assert_eq!(algorithm_identifier.parameters.is_some(), matches!(alg, SigningAlg::RsaPss(_)));

        let signature = key.sign(message).unwrap();
        let public_key = PublicKey::from_spki_der(&key.subject_public_key_info_der().unwrap()).unwrap();
        public_key.verify(&key.algorithm_identifier_der(), message, &signature).unwrap();
        assert_eq!(
            public_key.verify(&key.algorithm_identifier_der(), b"tampered", &signature),
            Err(CryptoError::InvalidSignature)
        );

        let reimported = SigningKey::import(alg, &key.export_private_key().unwrap()).unwrap();
        assert_eq!(reimported.subject_public_key_info_der().unwrap(), key.subject_public_key_info_der().unwrap());
    }
}

/// The hash of an RSA-PSS signature follows the modulus size (RSA-2048 is covered above). The
/// expected `AlgorithmIdentifier`s are OpenSSL's, from a certificate signed with
/// `-sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest` and the hash.
#[test]
fn rsa_pss_hash_follows_the_modulus_size() {
    fn check<D: sha2::Digest + sha2::digest::FixedOutputReset>(bits: u16, pem: &str, expected_algorithm: &str) {
        let der = der::pem::decode_vec(pem.as_bytes()).unwrap().1;
        let key = SigningKey::import(SigningAlg::RsaPss(bits), &der).unwrap();
        let algorithm = key.algorithm_identifier_der();
        assert_eq!(algorithm, codecs::hex::decode(expected_algorithm).unwrap());

        let message = b"RSA-PSS by modulus size";
        let signature = key.sign(message).unwrap();
        let spki = key.subject_public_key_info_der().unwrap();
        PublicKey::from_spki_der(&spki).unwrap().verify(&algorithm, message, &signature).unwrap();
        // With an independent implementation, whose salt length is the hash's.
        let public_key = ::rsa::RsaPublicKey::from_public_key_der(&spki).unwrap();
        ::rsa::pss::VerifyingKey::<D>::new(public_key)
            .verify(message, &::rsa::pss::Signature::try_from(signature.as_slice()).unwrap())
            .unwrap();
    }
    check::<sha2::Sha384>(
        3072,
        include_str!("../../formats/pkixevidence/tests/fixtures/ak-rsa3072.key"),
        "304106092a864886f70d01010a3034a00f300d06096086480165030402020500a11c301a06092a864886f70d010108300d0609\
         6086480165030402020500a203020130",
    );
    check::<sha2::Sha512>(
        4096,
        include_str!("../../formats/pkixevidence/tests/fixtures/ak-rsa4096.key"),
        "304106092a864886f70d01010a3034a00f300d06096086480165030402030500a11c301a06092a864886f70d010108300d0609\
         6086480165030402030500a203020140",
    );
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
    let rsa_der = rsa_2048_key().export_private_key().unwrap();
    assert!(SigningKey::import(SigningAlg::RsaPss(3072), &rsa_der).is_err());
    assert!(SigningKey::import(SigningAlg::RsaPss(2048), &[7; 32]).is_err());

    let p256_der = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap().export_private_key().unwrap();
    assert!(SigningKey::import(SigningAlg::Ecdsa(384), &p256_der).is_err());
    assert!(SigningKey::import(SigningAlg::Ecdsa(256), &[7; 32]).is_err());
    assert!(SigningKey::generate(SigningAlg::Ecdsa(255)).is_err());
}

#[test]
fn rustcrypto_certificates_and_csrs_map_back_to_their_profile() {
    for (alg, key) in [
        (SigningAlg::Ecdsa(256), SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap()),
        (SigningAlg::RsaPss(2048), rsa_2048_key()),
    ] {
        let expected_algorithm = spki::AlgorithmIdentifierOwned::from_der(&key.algorithm_identifier_der()).unwrap();
        let ca = create_test_ca_certificate(&key, "CN=RustCrypto CA", CERT_LIFETIME).unwrap();
        assert_eq!(ca.signing_alg().unwrap(), alg);
        ca.check_matches_signer(&key).unwrap();

        let csr_der = create_csr(&key, "CN=RustCrypto AK", &ExtensionRequests::default()).unwrap();
        let csr = x509_cert::request::CertReq::from_der(&csr_der).unwrap();
        assert_eq!(csr.algorithm, expected_algorithm);
        verify_signature(
            alg,
            &csr.info.public_key.to_der().unwrap(),
            &csr.info.to_der().unwrap(),
            csr.signature.as_bytes().unwrap(),
        );

        let ak = issue_certificate(&ca, &key, "CN=RustCrypto AK", &key.subject_public_key_info_der().unwrap(), &mock_extensions(), CERT_LIFETIME)
            .unwrap();
        assert_eq!(ak.signing_alg().unwrap(), alg);
        ak.check_matches_signer(&key).unwrap();
        let certificate = x509_cert::Certificate::from_der(ak.der()).unwrap();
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
fn compressed_ec_certificate_key_matches_uncompressed_signer_key() {
    let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    let ca = create_test_ca_certificate(&key, "CN=EC CA", CERT_LIFETIME).unwrap();
    let certificate = issue_certificate(
        &ca,
        &key,
        "CN=EC AK",
        &key.subject_public_key_info_der().unwrap(),
        &mock_extensions(),
        CERT_LIFETIME,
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
    let ca = create_test_ca_certificate(&key, "CN=ML-DSA CA", CERT_LIFETIME).unwrap();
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
        let ca = create_test_ca_certificate(&ca_key, "CN=Test CA", CERT_LIFETIME).unwrap();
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
    let a = create_test_ca_certificate(&key, "CN=A", CERT_LIFETIME).unwrap();
    let b = create_test_ca_certificate(&key, "CN=B", CERT_LIFETIME).unwrap();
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
    let with = create_csr(&key, "CN=AK", &mock_extensions()).unwrap();
    assert!(with.len() > plain.len());
    assert!(create_csr(&key, "not a dn", &ExtensionRequests::default()).is_err());
}

#[test]
fn serials_are_random_and_positive() {
    let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let a = create_test_ca_certificate(&key, "CN=A", CERT_LIFETIME).unwrap();
    let b = create_test_ca_certificate(&key, "CN=A", CERT_LIFETIME).unwrap();
    assert_ne!(a.der(), b.der());
}

#[test]
fn name_matching_uses_rfc5280_rules() {
    let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let a = create_test_ca_certificate(&key, "CN=My  Device", CERT_LIFETIME).unwrap();
    let b = create_test_ca_certificate(&key, "cn=my device", CERT_LIFETIME).unwrap();
    let c = create_test_ca_certificate(&key, "CN=Other", CERT_LIFETIME).unwrap();
    // `a` is self-signed, so its issuer name is its own, "CN=My  Device".
    assert!(a.issuer_matches(&b).unwrap());
    assert!(!a.issuer_matches(&c).unwrap());
}

#[test]
fn ak_certificates_match_their_signer() {
    let ca_key = SigningKey::generate(SigningAlg::MlDsa65).unwrap();
    let ca = create_test_ca_certificate(&ca_key, "CN=CA", CERT_LIFETIME).unwrap();
    let (k1, c1) = ak(&ca, &ca_key, "CN=AK");
    let (_k2, c2) = ak(&ca, &ca_key, "CN=AK");

    c1.check_matches_signer(&k1).unwrap();
    assert_eq!(c2.check_matches_signer(&k1), Err(CryptoError::CertificateKeyMismatch));
}

#[test]
fn test_certificates_chain_by_key_identifier_and_have_ten_day_validity() {
    let ca_key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    let ca = create_test_ca_certificate(&ca_key, "CN=KeyId CA", CERT_LIFETIME).unwrap();
    let (_, ee) = ak(&ca, &ca_key, "CN=KeyId EE");

    let ca_ski = ca.subject_key_identifier().unwrap().unwrap();
    let ca_aki = ca.authority_key_identifier().unwrap().unwrap();
    assert_eq!(ca_aki.key_identifier.as_ref(), Some(&ca_ski.0), "self-signed AKI == SKI");

    let ee_ski = ee.subject_key_identifier().unwrap().unwrap();
    let ee_aki = ee.authority_key_identifier().unwrap().unwrap();
    assert_eq!(ee_aki.key_identifier.as_ref(), Some(&ca_ski.0), "EE AKI == CA SKI");
    assert_ne!(ee_ski.0, ca_ski.0);

    let (nb, na) = ca.validity_unix_seconds();
    assert_eq!(na - nb, 65 * 60);
}

#[test]
fn every_signing_algorithm_has_a_signature_algorithm_name() {
    // Keeps the name table in step with the algorithms the library can actually produce.
    let algorithms = [
        SigningAlg::MlDsa44,
        SigningAlg::MlDsa65,
        SigningAlg::MlDsa87,
        SigningAlg::RsaPss(2048),
        SigningAlg::Ecdsa(224),
        SigningAlg::Ecdsa(256),
        SigningAlg::Ecdsa(384),
        SigningAlg::Ecdsa(521),
    ];
    for algorithm in algorithms {
        assert!(
            signature_algorithm_name(&algorithm.oid()).is_some(),
            "{algorithm} ({}) has no name",
            algorithm.oid()
        );
    }
    assert_eq!(signature_algorithm_name("2.16.840.1.101.3.4.3.17"), Some("ML-DSA-44"));
    assert_eq!(signature_algorithm_name("1.2.3.4"), None);
}

#[test]
fn unsupported_algorithm_errors_are_told_apart_from_bad_input() {
    for unsupported in [
        CryptoError::UnsupportedSignatureAlgorithm("1.2.3".into()),
        CryptoError::UnsupportedCertificateAlgorithm("1.2.3".into()),
        CryptoError::UnsupportedAlgorithmProfile(SigningAlg::Ecdsa(160)),
    ] {
        assert!(unsupported.is_unsupported(), "{unsupported:?}");
    }
    for bad_input in [
        CryptoError::InvalidSignature,
        CryptoError::InvalidPublicKey("x".into()),
        CryptoError::SignatureAlgorithmKeyMismatch,
        CryptoError::InvalidAlgorithmParameters("x".into()),
    ] {
        assert!(!bad_input.is_unsupported(), "{bad_input:?}");
    }
}

#[test]
fn pinned_key_resolver_finds_a_key_by_derived_or_mapped_key_id() {
    let pinned = |pem: &str| {
        let spki = der::pem::decode_vec(pem.as_bytes()).unwrap().1;
        PublicKey::from_spki_der(&spki).unwrap()
    };
    let key = pinned(include_str!("../../formats/pkixevidence/tests/fixtures/uncertified-ak.spki"));
    let other = PublicKey::from_spki_der(&rsa_2048_key().subject_public_key_info_der().unwrap()).unwrap();
    let expected = Some(ResolvedKey::Uncertified(key.spki_der().to_vec()));
    let resolver = PinnedKeyResolver::new(&[other, pinned(include_str!(
        "../../formats/pkixevidence/tests/fixtures/uncertified-ak.spki"
    ))])
    .with_mapping(b"serial 1", &key);

    // From OpenSSL, over the 65-byte point at the end of the SPKI: openssl pkey -pubin -in
    // uncertified-ak.spki -outform DER | tail -c 65 | sha1sum (and sha256sum)
    let method_1 = codecs::hex::decode("a2c014cf59030387a88f6452edb9ec985c6a8e70").unwrap();
    assert_eq!(resolver.resolve(&method_1), expected);
    let rfc7093_method_1 = codecs::hex::decode("ca8ed786473c9fed0def91f15ae1cbb8c48acc24").unwrap();
    assert_eq!(resolver.resolve(&rfc7093_method_1), expected);
    assert_eq!(resolver.resolve(b"serial 1"), expected);
    assert_eq!(resolver.resolve(b"serial 2"), None);
}

/// ECDSA verification takes its hash from the algorithm identifier, not from the curve, and doesn't
/// accept SHA-1 or SHA-224.
///
/// The vectors are OpenSSL's, each from a fresh key on the curve named in the test:
/// `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:CURVE -out key`,
/// `openssl pkey -in key -pubout -outform DER -out ecdsa-HASH.spki.der` and
/// `openssl dgst -HASH -sign key -out ecdsa-HASH.sig msg`, where `msg` is the message below.
#[test]
fn ecdsa_hash_is_the_algorithm_identifiers_on_any_curve() {
    const MESSAGE: &[u8] = b"LibAttest ECDSA test vector";
    macro_rules! vector {
        ($hash:literal) => {
            (
                include_bytes!(concat!("fixtures/ecdsa-", $hash, ".spki.der")),
                include_bytes!(concat!("fixtures/ecdsa-", $hash, ".sig")),
            )
        };
    }
    // AlgorithmIdentifier { ecdsa-with-SHA2 n }, with absent parameters.
    let algorithm = |n| [0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, n];
    let vectors: [(u8, (&[u8], &[u8])); 4] = [
        (2, vector!("sha256-p521")), // a hash shorter than half the field
        (2, vector!("sha256")), // P-384
        (3, vector!("sha384")), // P-256
        (4, vector!("sha512")), // P-224
    ];
    for (arc, (spki, signature)) in vectors {
        let key = PublicKey::from_spki_der(spki).unwrap();
        key.verify(&algorithm(arc), MESSAGE, signature).unwrap();
        assert!(key.verify(&algorithm(arc), b"another message", signature).is_err());
    }

    // ecdsa-with-SHA224.
    let (spki, signature) = vector!("sha256");
    let result = PublicKey::from_spki_der(spki).unwrap().verify(&algorithm(1), MESSAGE, signature);
    assert!(matches!(result, Err(CryptoError::UnsupportedSignatureAlgorithm(_))), "{result:?}");

    // ecdsa-with-SHA1, 1.2.840.10045.4.1.
    let sha1 = [0x30, 0x09, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01];
    let (spki, signature) = vector!("sha256");
    let result = PublicKey::from_spki_der(spki).unwrap().verify(&sha1, MESSAGE, signature);
    assert!(matches!(result, Err(CryptoError::UnsupportedSignatureAlgorithm(_))), "{result:?}");
}
