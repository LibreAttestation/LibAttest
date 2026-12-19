//! The fixtures (see `fixtures/README.md`), for the integration tests.

use attest::crypto::x509::{parse_certificates, Certificate};
use attest::crypto::PublicKey;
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

/// A verification time (2036) within the validity of the fixture certificates.
pub const TIME: u64 = 2_100_000_000;

pub fn root_ca() -> Certificate {
    certificate(include_str!("fixtures/root.crt"))
}

pub fn public_key(spki_der: &[u8]) -> PublicKey {
    PublicKey::from_spki_der(spki_der).unwrap()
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

/// An RSA key of a size other than [`rsa_ak`]'s, used without a certificate.
pub fn uncertified_rsa_ak(bits: u16) -> (SigningKey, Vec<u8>) {
    let pem = match bits {
        3072 => include_str!("fixtures/ak-rsa3072.key"),
        4096 => include_str!("fixtures/ak-rsa4096.key"),
        _ => panic!("no RSA-{bits} fixture"),
    };
    let key = key(SigningAlg::RsaPss(bits), pem);
    let spki = key.subject_public_key_info_der().unwrap();
    (key, spki)
}

/// The countersigner's key and its certificate, issued by [`int_ca`], without an attestation EKU.
pub fn countersigner() -> (SigningKey, Certificate) {
    (
        key(SigningAlg::Ecdsa(256), include_str!("fixtures/countersigner.key")),
        certificate(include_str!("fixtures/countersigner.crt")),
    )
}

pub fn uncertified_ak() -> (SigningKey, Vec<u8>) {
    let key = key(SigningAlg::Ecdsa(256), include_str!("fixtures/uncertified-ak.key"));
    let spki = pem_der(include_str!("fixtures/uncertified-ak.spki"));
    assert_eq!(key.subject_public_key_info_der().unwrap(), spki);
    (key, spki)
}
