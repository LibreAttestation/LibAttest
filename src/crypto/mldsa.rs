//! Bouncy Castle ML-DSA implementation of [`Signer`].

use super::{CryptoError, Signer, SigningAlg};
use bouncycastle_core::key_material::{KeyMaterial256, KeyType};
use bouncycastle_core::traits::{SignaturePrivateKey, SignaturePublicKey, Signer as BcSigner};
use bouncycastle_mldsa::{
    MLDSA_SEED_LEN, MLDSA44, MLDSA44_SK_LEN, MLDSA44PrivateKey, MLDSA65, MLDSA65_SK_LEN, MLDSA65PrivateKey, MLDSA87,
    MLDSA87_SK_LEN, MLDSA87PrivateKey, MLDSAPrivateKeyTrait, MLDSATrait,
};
use der::Encode;
use der::asn1::{BitString, ObjectIdentifier};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

enum Inner {
    MlDsa44(MLDSA44PrivateKey),
    MlDsa65(MLDSA65PrivateKey),
    MlDsa87(MLDSA87PrivateKey),
}

/// A private ML-DSA signing key. The backend key type is not exposed.
pub struct SigningKey(Inner);

fn key_error(algorithm: SigningAlg, error: impl std::fmt::Debug) -> CryptoError {
    CryptoError::KeyGeneration(format!("{algorithm}: {error:?}"))
}

impl SigningKey {
    /// Generate a fresh key using the backend's native key generation.
    pub fn generate(algorithm: SigningAlg) -> Result<Self, CryptoError> {
        Ok(Self(match algorithm {
            SigningAlg::MlDsa44 => Inner::MlDsa44(MLDSA44::keygen().map_err(|e| key_error(algorithm, e))?.1),
            SigningAlg::MlDsa65 => Inner::MlDsa65(MLDSA65::keygen().map_err(|e| key_error(algorithm, e))?.1),
            SigningAlg::MlDsa87 => Inner::MlDsa87(MLDSA87::keygen().map_err(|e| key_error(algorithm, e))?.1),
        }))
    }

    /// Import a private key whose algorithm is given explicitly or taken from the AK certificate.
    pub fn import_with(source: super::AlgSource<'_>, key: &[u8]) -> Result<Self, CryptoError> {
        Self::import(source.resolve()?, key)
    }

    /// Import a 32-byte seed or a full raw private key for the explicitly selected algorithm.
    pub fn import(algorithm: SigningAlg, key: &[u8]) -> Result<Self, CryptoError> {
        if key.len() == MLDSA_SEED_LEN {
            let seed = KeyMaterial256::from_bytes_as_type(key, KeyType::Seed)
                .map_err(|_| CryptoError::InvalidPrivateKey)?;
            let invalid = |_| CryptoError::InvalidPrivateKey;
            return Ok(Self(match algorithm {
                SigningAlg::MlDsa44 => Inner::MlDsa44(MLDSA44::keygen_from_seed(&seed).map_err(invalid)?.1),
                SigningAlg::MlDsa65 => Inner::MlDsa65(MLDSA65::keygen_from_seed(&seed).map_err(invalid)?.1),
                SigningAlg::MlDsa87 => Inner::MlDsa87(MLDSA87::keygen_from_seed(&seed).map_err(invalid)?.1),
            }));
        }

        let expected = match algorithm {
            SigningAlg::MlDsa44 => MLDSA44_SK_LEN,
            SigningAlg::MlDsa65 => MLDSA65_SK_LEN,
            SigningAlg::MlDsa87 => MLDSA87_SK_LEN,
        };
        if key.len() != expected {
            return Err(CryptoError::InvalidKeyLength {
                algorithm,
                actual_length: key.len(),
            });
        }
        let invalid = |_| CryptoError::InvalidPrivateKey;
        Ok(Self(match algorithm {
            SigningAlg::MlDsa44 => {
                Inner::MlDsa44(<MLDSA44PrivateKey as SignaturePrivateKey<MLDSA44_SK_LEN>>::from_bytes(key).map_err(invalid)?)
            }
            SigningAlg::MlDsa65 => {
                Inner::MlDsa65(<MLDSA65PrivateKey as SignaturePrivateKey<MLDSA65_SK_LEN>>::from_bytes(key).map_err(invalid)?)
            }
            SigningAlg::MlDsa87 => {
                Inner::MlDsa87(<MLDSA87PrivateKey as SignaturePrivateKey<MLDSA87_SK_LEN>>::from_bytes(key).map_err(invalid)?)
            }
        }))
    }

    /// The full raw private key. Handle with care: this is secret material.
    pub fn export_private_key(&self) -> Vec<u8> {
        match &self.0 {
            Inner::MlDsa44(key) => SignaturePrivateKey::<MLDSA44_SK_LEN>::encode(key).to_vec(),
            Inner::MlDsa65(key) => SignaturePrivateKey::<MLDSA65_SK_LEN>::encode(key).to_vec(),
            Inner::MlDsa87(key) => SignaturePrivateKey::<MLDSA87_SK_LEN>::encode(key).to_vec(),
        }
    }

    fn public_key_bytes(&self) -> Vec<u8> {
        match &self.0 {
            Inner::MlDsa44(key) => key.derive_pk().encode().to_vec(),
            Inner::MlDsa65(key) => key.derive_pk().encode().to_vec(),
            Inner::MlDsa87(key) => key.derive_pk().encode().to_vec(),
        }
    }
}

impl Signer for SigningKey {
    fn algorithm(&self) -> SigningAlg {
        match &self.0 {
            Inner::MlDsa44(_) => SigningAlg::MlDsa44,
            Inner::MlDsa65(_) => SigningAlg::MlDsa65,
            Inner::MlDsa87(_) => SigningAlg::MlDsa87,
        }
    }

    fn algorithm_identifier_der(&self) -> Vec<u8> {
        algorithm_identifier_der(self.algorithm())
    }

    fn subject_public_key_info_der(&self) -> Result<Vec<u8>, CryptoError> {
        let encoding = |e: der::Error| CryptoError::Encoding(e.to_string());
        SubjectPublicKeyInfoOwned {
            algorithm: algorithm_identifier(self.algorithm()),
            subject_public_key: BitString::from_bytes(&self.public_key_bytes()).map_err(encoding)?,
        }
        .to_der()
        .map_err(encoding)
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let failure = |e: &dyn std::fmt::Debug| CryptoError::Signing(format!("{}: {e:?}", self.algorithm()));
        match &self.0 {
            Inner::MlDsa44(key) => MLDSA44::sign(key, message, Some(&[])).map(|s| s.to_vec()).map_err(|e| failure(&e)),
            Inner::MlDsa65(key) => MLDSA65::sign(key, message, Some(&[])).map(|s| s.to_vec()).map_err(|e| failure(&e)),
            Inner::MlDsa87(key) => MLDSA87::sign(key, message, Some(&[])).map(|s| s.to_vec()).map_err(|e| failure(&e)),
        }
    }
}

pub(super) fn algorithm_identifier(algorithm: SigningAlg) -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: ObjectIdentifier::new_unwrap(&algorithm.oid()),
        parameters: None,
    }
}

fn algorithm_identifier_der(algorithm: SigningAlg) -> Vec<u8> {
    algorithm_identifier(algorithm).to_der().expect("a fixed algorithm identifier always encodes")
}
