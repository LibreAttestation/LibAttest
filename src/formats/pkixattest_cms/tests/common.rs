//! The fixtures (see `fixtures/README.md`), for the integration tests.

use attest::crypto::x509::{parse_certificates, Certificate};
use attest::{Signer, SigningAlg, SigningKey};

pub fn certificate(pem: &str) -> Certificate {
    parse_certificates(pem.as_bytes()).unwrap().remove(0)
}

pub fn pem_der(pem: &str) -> Vec<u8> {
    der::pem::decode_vec(pem.as_bytes()).unwrap().1
}

pub fn key(algorithm: SigningAlg, pem: &str) -> SigningKey {
    SigningKey::import(algorithm, &pem_der(pem)).unwrap()
}

pub fn int_ca() -> Certificate {
    certificate(include_str!("fixtures/int.crt"))
}

pub fn ecdsa_ak() -> (SigningKey, Certificate) {
    (
        key(SigningAlg::Ecdsa(256), include_str!("fixtures/ak-ecdsa.key")),
        certificate(include_str!("fixtures/ak-ecdsa.crt")),
    )
}

pub fn mldsa_ak() -> (SigningKey, Certificate) {
    (
        key(SigningAlg::MlDsa44, include_str!("fixtures/ak-mldsa44.key")),
        certificate(include_str!("fixtures/ak-mldsa44.crt")),
    )
}

pub fn rsa_ak() -> (SigningKey, Certificate) {
    (
        key(SigningAlg::RsaPss(2048), include_str!("fixtures/ak-rsapss.key")),
        certificate(include_str!("fixtures/ak-rsapss.crt")),
    )
}

pub fn uncertified_ak() -> (SigningKey, Vec<u8>) {
    let key = key(SigningAlg::Ecdsa(256), include_str!("fixtures/uncertified-ak.key"));
    let spki = pem_der(include_str!("fixtures/uncertified-ak.spki"));
    assert_eq!(key.subject_public_key_info_der().unwrap(), spki);
    (key, spki)
}
