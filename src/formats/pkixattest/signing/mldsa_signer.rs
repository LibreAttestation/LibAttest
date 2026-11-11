use crate::signing::{SigningAlg, SigningKey};
use bouncycastle_core::key_material::{KeyMaterial256, KeyType};
use bouncycastle_core::traits::{SignaturePrivateKey, Signer};
use bouncycastle_mldsa::{
    MLDSA_SEED_LEN, MLDSA44, MLDSA44_SK_LEN, MLDSA44PrivateKey, MLDSA65, MLDSA65_SK_LEN, MLDSA65PrivateKey, MLDSA87,
    MLDSA87_SK_LEN, MLDSA87PrivateKey, MLDSATrait,
};
use rasn::prelude::ObjectIdentifier;
use rasn_pkix::AlgorithmIdentifier;

use crate::formats::pkixattest::{EvidenceSigner, SigningError};

enum KeySource<'a> {
    Owned(SigningKey),
    Borrowed(&'a SigningKey),
}

/// Bouncy Castle ML-DSA adapter for PKIX evidence signing.
pub struct MlDsaSigner<'a> {
    key: KeySource<'a>,
}

impl MlDsaSigner<'static> {
    /// Import a 32-byte seed or a full private key for the explicitly selected algorithm.
    pub fn from_bytes(algorithm: SigningAlg, key: &[u8]) -> Result<Self, SigningError> {
        Ok(Self {
            key: KeySource::Owned(import_key(algorithm, key)?),
        })
    }
}

impl<'a> MlDsaSigner<'a> {
    /// Borrow a generated key without serializing or copying its secret material.
    pub fn from_key(key: &'a SigningKey) -> Self {
        Self {
            key: KeySource::Borrowed(key),
        }
    }

    fn key(&self) -> &SigningKey {
        match &self.key {
            KeySource::Owned(key) => key,
            KeySource::Borrowed(key) => key,
        }
    }
}

impl EvidenceSigner for MlDsaSigner<'_> {
    fn algorithm_identifier(&self) -> AlgorithmIdentifier {
        let oid_arcs: &[u32] = match self.key().algorithm() {
            SigningAlg::MlDsa44 => &[2, 16, 840, 1, 101, 3, 4, 3, 17],
            SigningAlg::MlDsa65 => &[2, 16, 840, 1, 101, 3, 4, 3, 18],
            SigningAlg::MlDsa87 => &[2, 16, 840, 1, 101, 3, 4, 3, 19],
        };
        AlgorithmIdentifier {
            algorithm: ObjectIdentifier::new_unchecked(oid_arcs.into()),
            parameters: None,
        }
    }

    fn sign(&self, tbs_der: &[u8]) -> Result<Vec<u8>, SigningError> {
        match self.key() {
            SigningKey::MlDsa44(key) => MLDSA44::sign(key, tbs_der, Some(&[]))
                .map(|signature| signature.to_vec())
                .map_err(|error| SigningError::SigningFailure(format!("ML-DSA-44: {error:?}"))),
            SigningKey::MlDsa65(key) => MLDSA65::sign(key, tbs_der, Some(&[]))
                .map(|signature| signature.to_vec())
                .map_err(|error| SigningError::SigningFailure(format!("ML-DSA-65: {error:?}"))),
            SigningKey::MlDsa87(key) => MLDSA87::sign(key, tbs_der, Some(&[]))
                .map(|signature| signature.to_vec())
                .map_err(|error| SigningError::SigningFailure(format!("ML-DSA-87: {error:?}"))),
        }
    }
}

fn import_key(algorithm: SigningAlg, key: &[u8]) -> Result<SigningKey, SigningError> {
    if key.len() == MLDSA_SEED_LEN {
        let seed =
            KeyMaterial256::from_bytes_as_type(key, KeyType::Seed).map_err(|_| SigningError::InvalidPrivateKey)?;
        return match algorithm {
            SigningAlg::MlDsa44 => MLDSA44::keygen_from_seed(&seed)
                .map(|(_, private_key)| SigningKey::MlDsa44(private_key))
                .map_err(|_| SigningError::InvalidPrivateKey),
            SigningAlg::MlDsa65 => MLDSA65::keygen_from_seed(&seed)
                .map(|(_, private_key)| SigningKey::MlDsa65(private_key))
                .map_err(|_| SigningError::InvalidPrivateKey),
            SigningAlg::MlDsa87 => MLDSA87::keygen_from_seed(&seed)
                .map(|(_, private_key)| SigningKey::MlDsa87(private_key))
                .map_err(|_| SigningError::InvalidPrivateKey),
        };
    }

    let expected_key_length = match algorithm {
        SigningAlg::MlDsa44 => MLDSA44_SK_LEN,
        SigningAlg::MlDsa65 => MLDSA65_SK_LEN,
        SigningAlg::MlDsa87 => MLDSA87_SK_LEN,
    };
    if key.len() != expected_key_length {
        return Err(SigningError::InvalidKeyLength {
            algorithm,
            actual_length: key.len(),
        });
    }

    match algorithm {
        SigningAlg::MlDsa44 => <MLDSA44PrivateKey as SignaturePrivateKey<MLDSA44_SK_LEN>>::from_bytes(key)
            .map(SigningKey::MlDsa44)
            .map_err(|_| SigningError::InvalidPrivateKey),
        SigningAlg::MlDsa65 => <MLDSA65PrivateKey as SignaturePrivateKey<MLDSA65_SK_LEN>>::from_bytes(key)
            .map(SigningKey::MlDsa65)
            .map_err(|_| SigningError::InvalidPrivateKey),
        SigningAlg::MlDsa87 => <MLDSA87PrivateKey as SignaturePrivateKey<MLDSA87_SK_LEN>>::from_bytes(key)
            .map(SigningKey::MlDsa87)
            .map_err(|_| SigningError::InvalidPrivateKey),
    }
}
