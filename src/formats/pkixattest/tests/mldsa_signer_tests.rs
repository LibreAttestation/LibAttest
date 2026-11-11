use super::*;
use crate::{SigningAlg, SigningKey};
use bouncycastle_core::key_material::{KeyMaterial256, KeyType};
use bouncycastle_core::traits::{SignaturePrivateKey, SignatureVerifier};
use bouncycastle_mldsa::{
    MLDSA_SEED_LEN, MLDSA44, MLDSA44_SIG_LEN, MLDSA44_SK_LEN, MLDSA65, MLDSA65_SIG_LEN, MLDSA65_SK_LEN, MLDSA87,
    MLDSA87_SIG_LEN, MLDSA87_SK_LEN, MLDSATrait,
};
use rasn::prelude::ObjectIdentifier;

macro_rules! check_parameter_set {
    ($algorithm:ident, $mldsa:ty, $private_key_variant:ident, $sk_len:expr, $sig_len:expr, $wrong_set_len:expr, $oid:expr) => {{
        let algorithm = SigningAlg::$algorithm;
        let seed = [0x5a; MLDSA_SEED_LEN];
        let seed_material = KeyMaterial256::from_bytes_as_type(&seed, KeyType::Seed).unwrap();
        let (public_key, private_key) = <$mldsa>::keygen_from_seed(&seed_material).unwrap();
        let encoded_private_key = private_key.encode();
        let generated_key = SigningKey::$private_key_variant(private_key);
        let borrowed_signer = MlDsaSigner::from_key(&generated_key);
        let algorithm_identifier = borrowed_signer.algorithm_identifier();
        assert_eq!(
            algorithm_identifier.algorithm,
            ObjectIdentifier::new($oid).unwrap().to_owned()
        );
        assert!(algorithm_identifier.parameters.is_none());

        let message = b"PKIX evidence ML-DSA adapter test";
        let signature = borrowed_signer.sign(message).unwrap();
        let repeated_signature = borrowed_signer.sign(message).unwrap();
        assert_eq!(signature.len(), $sig_len);
        assert_ne!(signature, repeated_signature);
        <$mldsa>::verify(&public_key, message, Some(&[]), &signature).unwrap();
        assert!(<$mldsa>::verify(&public_key, message, Some(b"wrong context"), &signature).is_err());

        let seed_signer = MlDsaSigner::from_bytes(algorithm, &seed).unwrap();
        let seed_signature = seed_signer.sign(message).unwrap();
        assert_eq!(seed_signature.len(), $sig_len);
        <$mldsa>::verify(&public_key, message, Some(&[]), &seed_signature).unwrap();

        let full_signer = MlDsaSigner::from_bytes(algorithm, &encoded_private_key).unwrap();
        let full_signature = full_signer.sign(message).unwrap();
        assert_eq!(full_signature.len(), $sig_len);
        <$mldsa>::verify(&public_key, message, Some(&[]), &full_signature).unwrap();

        let mut malformed_key = encoded_private_key.to_vec();
        malformed_key[128] = 0xff;
        assert_eq!(
            MlDsaSigner::from_bytes(algorithm, &malformed_key).err(),
            Some(SigningError::InvalidPrivateKey)
        );
        let wrong_set_key = vec![0u8; $wrong_set_len];
        assert!(matches!(
            MlDsaSigner::from_bytes(algorithm, &wrong_set_key),
            Err(SigningError::InvalidKeyLength { .. })
        ));

        let mut builder = PkixAttest::new();
        builder
            .add_claim_by_name(
                "key_identifier".into(),
                Some(crate::formats::ClaimValue::String("test-key".into())),
            )
            .unwrap();
        let evidence = builder.sign(&borrowed_signer, super::signing_tests::CERT_DER).unwrap();
        assert_eq!(evidence.signatures.len(), 1);
        let evidence_der = rasn::der::encode(&evidence).unwrap();
        let decoded: asn1::Evidence = rasn::der::decode(&evidence_der).unwrap();
        let tbs_der = rasn::der::encode(&decoded.tbs).unwrap();
        let evidence_signature = decoded.signatures[0].signature_value.as_ref();
        <$mldsa>::verify(&public_key, &tbs_der, Some(&[]), evidence_signature).unwrap();

        let mut tampered_tbs = tbs_der.clone();
        *tampered_tbs.last_mut().unwrap() ^= 1;
        assert!(<$mldsa>::verify(&public_key, &tampered_tbs, Some(&[]), evidence_signature).is_err());
        assert_eq!(MLDSA_SEED_LEN, seed.len());
        assert_eq!($sk_len, encoded_private_key.len());
    }};
}

#[test]
fn imports_and_signs_with_each_mldsa_parameter_set() {
    check_parameter_set!(
        MlDsa44,
        MLDSA44,
        MlDsa44,
        MLDSA44_SK_LEN,
        MLDSA44_SIG_LEN,
        MLDSA65_SK_LEN,
        &[2, 16, 840, 1, 101, 3, 4, 3, 17]
    );
    check_parameter_set!(
        MlDsa65,
        MLDSA65,
        MlDsa65,
        MLDSA65_SK_LEN,
        MLDSA65_SIG_LEN,
        MLDSA44_SK_LEN,
        &[2, 16, 840, 1, 101, 3, 4, 3, 18]
    );
    check_parameter_set!(
        MlDsa87,
        MLDSA87,
        MlDsa87,
        MLDSA87_SK_LEN,
        MLDSA87_SIG_LEN,
        MLDSA65_SK_LEN,
        &[2, 16, 840, 1, 101, 3, 4, 3, 19]
    );
}

#[test]
fn rejects_seed_and_full_key_lengths_that_do_not_match_the_selected_set() {
    assert!(matches!(
        MlDsaSigner::from_bytes(SigningAlg::MlDsa44, &[1; MLDSA_SEED_LEN - 1]),
        Err(SigningError::InvalidKeyLength {
            algorithm: SigningAlg::MlDsa44,
            ..
        })
    ));
    assert!(matches!(
        MlDsaSigner::from_bytes(SigningAlg::MlDsa65, &[1; MLDSA65_SK_LEN + 1]),
        Err(SigningError::InvalidKeyLength {
            algorithm: SigningAlg::MlDsa65,
            ..
        })
    ));
    assert!(matches!(
        MlDsaSigner::from_bytes(SigningAlg::MlDsa87, &[1; MLDSA87_SK_LEN - 1]),
        Err(SigningError::InvalidKeyLength {
            algorithm: SigningAlg::MlDsa87,
            ..
        })
    ));
}
