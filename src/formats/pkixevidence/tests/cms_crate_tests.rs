//! LibAttest's signed output, read by the independent `cms` crate (through
//! `src/test-framework/cms/cms_checks.rs`): one round trip each for ML-DSA-44, ECDSA P-256 and RSA-PSS with a
//! certified AK, one for an uncertified AK, and one for an external signature.

#[path = "../../../test-framework/cms/cms_checks.rs"]
mod cms_checks;
mod common;

use attest::crypto::ak::AkSigner;
use attest::codecs;
use attest::crypto::key_resolver::PinnedKeyResolver;
use attest::crypto::x509::{Certificate, TrustedKeysAndCerts};
use attest::formats::pkixevidence::{PkixEvidence, PkixEvidenceBuilder};
use attest::formats::EvidenceFormat;
use attest::{Signer, SigningKey};
use cms_checks::{assert_countersignatures_parse_as_cms, assert_parses_as_cms, ExpectedShape, ExpectedSid};

const JSON: &str = r#"{
    "platform": { "vendor": "Acme" },
    "transaction": { "nonce": "AAEC", "timestamp": 1763726400 },
    "key": [ { "key_identifier": "k1", "key_purpose": ["sign"] } ] }"#;

fn builder<'ak>() -> PkixEvidenceBuilder<'static, 'ak> {
    PkixEvidenceBuilder::from_json_with_types(JSON, None, None).unwrap()
}

/// The `cms` crate's checks, plus what they don't cover: that LibAttest decodes and verifies its own output, for
/// every algorithm, ML-DSA included.
fn check(der: &[u8], expected: ExpectedShape) {
    assert_parses_as_cms(der, &expected);
    let evidence = PkixEvidence::from_der(der, None, None).unwrap();
    assert_eq!(evidence.to_der().unwrap(), der);

    // For an uncertified AK: found by its derived key ID, or by the mapping of "kid".
    let ak = common::public_key(&expected.ak_spki_der);
    let pinned = PinnedKeyResolver::new(std::slice::from_ref(&ak)).with_mapping(b"kid", &ak);
    let resolver = move |key_id: &[u8]| pinned.resolve(key_id);
    let root = [common::root_ca()];
    let trust = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &[], trust_anchors: &root };
    let verified = evidence.verify(&trust, Some(&resolver), None, common::TIME).unwrap_or_else(|failed| panic!("{:?}", failed.report));
    assert_eq!(verified.elements(), builder().elements().clone());
}

fn certified((key, certificate): (SigningKey, Certificate)) {
    let mut builder = builder();
    let payload_der = builder.encode().unwrap();
    builder
        .add_signer(AkSigner::from_certificate(certificate.clone(), vec![common::int_ca()]).with_key(&key))
        .unwrap();
    let der = builder.sign().unwrap().to_der().unwrap();
    check(
        &der,
        ExpectedShape {
            sid: ExpectedSid::IssuerAndSerialNumber(certificate.der().to_vec()),
            payload_der,
            ak_spki_der: key.subject_public_key_info_der().unwrap(),
        },
    );
}

#[test]
fn ecdsa_p256() {
    certified(common::ecdsa_ak());
}

#[test]
fn ml_dsa_44() {
    certified(common::mldsa_ak());
}

#[test]
fn rsa_pss() {
    certified(common::rsa_ak());
}

/// The digest, and so the signature's hash, follows the modulus size: SHA-384 for RSA-3072, SHA-512 for RSA-4096.
#[test]
fn rsa_pss_hash_follows_the_modulus_size() {
    for (bits, digest_oid) in [(3072, "2.16.840.1.101.3.4.2.2"), (4096, "2.16.840.1.101.3.4.2.3")] {
        let (key, spki) = common::uncertified_rsa_ak(bits);
        let mut builder = builder();
        let payload_der = builder.encode().unwrap();
        builder.add_signer(AkSigner::from_spki(spki.clone()).with_key_id(b"kid".to_vec()).with_key(&key)).unwrap();
        let der = builder.sign().unwrap().to_der().unwrap();
        let evidence = PkixEvidence::from_der(&der, None, None).unwrap();
        assert_eq!(evidence.signer_info().unwrap().digest_algorithm.algorithm.to_string(), digest_oid);
        check(&der, ExpectedShape { sid: ExpectedSid::SubjectKeyIdentifier(b"kid".to_vec()), payload_der, ak_spki_der: spki });
    }
}

/// The `subjectKeyIdentifier` of an AK given as an SPKI, without a key ID, is RFC 5280 method (1): SHA-1 of the
/// BIT STRING's contents, which for a P-256 key is the 65-byte point at the end of the SPKI.
#[test]
fn uncertified_signer_with_a_derived_key_id() {
    let (key, spki) = common::uncertified_ak();
    let mut builder = builder();
    let payload_der = builder.encode().unwrap();
    builder.add_signer(AkSigner::from_spki(spki.clone()).with_key(&key)).unwrap();
    let der = builder.sign().unwrap().to_der().unwrap();
    // From OpenSSL, for the fixture:
    // openssl pkey -pubin -in uncertified-ak.spki -outform DER | tail -c 65 | sha1sum
    let key_id = codecs::hex::decode("a2c014cf59030387a88f6452edb9ec985c6a8e70").unwrap();
    check(&der, ExpectedShape { sid: ExpectedSid::SubjectKeyIdentifier(key_id), payload_der, ak_spki_der: spki });
}

/// The external path: `to_be_signed()`, a separate signer, `add_external_signature`.
#[test]
fn external_signature() {
    let (key, certificate) = common::ecdsa_ak();
    let mut builder = builder();
    let payload_der = builder.encode().unwrap();
    builder.add_signer(AkSigner::from_certificate(certificate.clone(), vec![common::int_ca()])).unwrap();
    let mut evidence = builder.sign().unwrap();

    let signature = key.sign(&evidence.to_be_signed().unwrap()).unwrap();
    let ak = evidence.pending_signers().remove(0);
    evidence.add_external_signature(&ak, &key.algorithm_identifier_der(), &signature).unwrap();

    check(
        &evidence.to_der().unwrap(),
        ExpectedShape {
            sid: ExpectedSid::IssuerAndSerialNumber(certificate.der().to_vec()),
            payload_der,
            ak_spki_der: key.subject_public_key_info_der().unwrap(),
        },
    );
}

/// Countersigned Evidence is still ordinary CMS, and so is each countersignature.
#[test]
fn countersigned_evidence() {
    let (key, certificate) = common::ecdsa_ak();
    let (ek, ek_certificate) = common::countersigner();
    let mut builder = builder();
    let payload_der = builder.encode().unwrap();
    builder
        .add_signer(AkSigner::from_certificate(certificate.clone(), vec![common::int_ca()]).with_key(&key))
        .unwrap();
    let mut evidence = builder.sign().unwrap();
    evidence.countersign(&ek, Some(&ek_certificate), None, None, &[]).unwrap();
    evidence.countersign(&ek, None, None, None, &[]).unwrap();
    let der = evidence.to_der().unwrap();

    let ek_spki = ek.subject_public_key_info_der().unwrap();
    assert_eq!(assert_countersignatures_parse_as_cms(&der, &ek_spki), 2);
    check(
        &der,
        ExpectedShape {
            sid: ExpectedSid::IssuerAndSerialNumber(certificate.der().to_vec()),
            payload_der,
            ak_spki_der: key.subject_public_key_info_der().unwrap(),
        },
    );
}
