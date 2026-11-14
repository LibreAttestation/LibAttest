//! RustCrypto RSA-PSS and ECDSA implementations of [`Signer`].

use super::{CryptoError, Signer, SigningAlg, verify::DigestAlgorithm};
use der::{Decode, Encode};
use pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use rand_core::{OsRng, RngCore};
use rsa::traits::PublicKeyParts;
use sha2::Digest;
use signature::hazmat::{PrehashVerifier, RandomizedPrehashSigner};
use signature::{RandomizedSigner, SignatureEncoding, Verifier};
use spki::{AlgorithmIdentifierOwned, ObjectIdentifier};

enum Inner {
    Rsa(rsa::RsaPrivateKey),
    P224(p224::ecdsa::SigningKey),
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    P521(p521::ecdsa::SigningKey),
}

enum PublicInner {
    Rsa(rsa::RsaPublicKey),
    P224(p224::ecdsa::VerifyingKey),
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
    P521(p521::ecdsa::VerifyingKey),
}

pub(super) struct PublicKey {
    inner: PublicInner,
}

impl PublicKey {
    pub(super) fn from_spki_der(algorithm: SigningAlg, spki_der: &[u8]) -> Result<Self, CryptoError> {
        let invalid = |error: &dyn std::fmt::Display| CryptoError::InvalidPublicKey(error.to_string());
        let inner = match algorithm {
            SigningAlg::RsaPss(_) => {
                let key = rsa::RsaPublicKey::from_public_key_der(spki_der).map_err(|error| invalid(&error))?;
                PublicInner::Rsa(key)
            }
            SigningAlg::Ecdsa(224 | 256 | 384 | 521) => {
                let spki = spki::SubjectPublicKeyInfoOwned::from_der(spki_der).map_err(|error| invalid(&error))?;
                let point = spki
                    .subject_public_key
                    .as_bytes()
                    .ok_or_else(|| CryptoError::InvalidPublicKey("EC key BIT STRING is not octet-aligned".into()))?;
                let inner = match algorithm {
                    SigningAlg::Ecdsa(224) => PublicInner::P224(
                        p224::ecdsa::VerifyingKey::from_sec1_bytes(point).map_err(|error| invalid(&error))?,
                    ),
                    SigningAlg::Ecdsa(256) => PublicInner::P256(
                        p256::ecdsa::VerifyingKey::from_sec1_bytes(point).map_err(|error| invalid(&error))?,
                    ),
                    SigningAlg::Ecdsa(384) => PublicInner::P384(
                        p384::ecdsa::VerifyingKey::from_sec1_bytes(point).map_err(|error| invalid(&error))?,
                    ),
                    SigningAlg::Ecdsa(521) => PublicInner::P521(
                        p521::ecdsa::VerifyingKey::from_sec1_bytes(point).map_err(|error| invalid(&error))?,
                    ),
                    _ => unreachable!(),
                };
                inner
            }
            _ => return Err(CryptoError::UnsupportedAlgorithmProfile(algorithm)),
        };
        Ok(Self { inner })
    }

    pub(super) fn verify_rsa_pss(
        &self,
        digest: DigestAlgorithm,
        salt_len: usize,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        let PublicInner::Rsa(key) = &self.inner else {
            return Err(CryptoError::SignatureAlgorithmKeyMismatch);
        };
        let encoded_message_len = ((key.n().bits().saturating_sub(1) + 7) / 8) as usize;
        let minimum_len = digest.output_len() + 2;
        if encoded_message_len < minimum_len || salt_len > encoded_message_len - minimum_len {
            return Err(CryptoError::InvalidAlgorithmParameters(
                "RSA-PSS salt length is too large for the RSA modulus".into(),
            ));
        }
        let invalid = |_| CryptoError::InvalidSignature;
        match digest {
            DigestAlgorithm::Sha256 => rsa::pss::VerifyingKey::<sha2::Sha256>::new_with_salt_len(key.clone(), salt_len)
                .verify(message, &rsa::pss::Signature::try_from(signature).map_err(invalid)?)
                .map_err(invalid),
            DigestAlgorithm::Sha384 => rsa::pss::VerifyingKey::<sha2::Sha384>::new_with_salt_len(key.clone(), salt_len)
                .verify(message, &rsa::pss::Signature::try_from(signature).map_err(invalid)?)
                .map_err(invalid),
            DigestAlgorithm::Sha512 => rsa::pss::VerifyingKey::<sha2::Sha512>::new_with_salt_len(key.clone(), salt_len)
                .verify(message, &rsa::pss::Signature::try_from(signature).map_err(invalid)?)
                .map_err(invalid),
        }
    }

    pub(super) fn verify_ecdsa(
        &self,
        digest: DigestAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        let digest = match digest {
            DigestAlgorithm::Sha256 => sha2::Sha256::digest(message).to_vec(),
            DigestAlgorithm::Sha384 => sha2::Sha384::digest(message).to_vec(),
            DigestAlgorithm::Sha512 => sha2::Sha512::digest(message).to_vec(),
        };
        let invalid = |_| CryptoError::InvalidSignature;
        match &self.inner {
            PublicInner::P224(key) => key
                .verify_prehash(&digest, &p224::ecdsa::Signature::from_der(signature).map_err(invalid)?)
                .map_err(invalid),
            PublicInner::P256(key) => key
                .verify_prehash(&digest, &p256::ecdsa::Signature::from_der(signature).map_err(invalid)?)
                .map_err(invalid),
            PublicInner::P384(key) => key
                .verify_prehash(&digest, &p384::ecdsa::Signature::from_der(signature).map_err(invalid)?)
                .map_err(invalid),
            PublicInner::P521(key) => key
                .verify_prehash(&digest, &p521::ecdsa::Signature::from_der(signature).map_err(invalid)?)
                .map_err(invalid),
            PublicInner::Rsa(_) => Err(CryptoError::SignatureAlgorithmKeyMismatch),
        }
    }
}

/// Private RustCrypto backend key. The shared wrapper owns public API dispatch.
pub(super) struct Key {
    algorithm: SigningAlg,
    inner: Inner,
}

impl Key {
    pub(super) fn generate(algorithm: SigningAlg) -> Result<Self, CryptoError> {
        let inner = match algorithm {
            SigningAlg::RsaPss(bits @ (2048 | 3072 | 4096)) => Inner::Rsa(
                rsa::RsaPrivateKey::new(&mut OsRng, bits.into())
                    .map_err(|e| CryptoError::KeyGeneration(e.to_string()))?,
            ),
            SigningAlg::Ecdsa(224) => Inner::P224(p224::ecdsa::SigningKey::random(&mut OsRng)),
            SigningAlg::Ecdsa(256) => Inner::P256(p256::ecdsa::SigningKey::random(&mut OsRng)),
            SigningAlg::Ecdsa(384) => Inner::P384(p384::ecdsa::SigningKey::random(&mut OsRng)),
            SigningAlg::Ecdsa(521) => Inner::P521(p521::ecdsa::SigningKey::random(&mut OsRng)),
            _ => return Err(CryptoError::UnsupportedAlgorithmProfile(algorithm)),
        };
        Ok(Self { algorithm, inner })
    }

    pub(super) fn import(algorithm: SigningAlg, bytes: &[u8]) -> Result<Self, CryptoError> {
        let invalid = |_| CryptoError::InvalidPrivateKey;
        let inner = match algorithm {
            SigningAlg::RsaPss(bits @ (2048 | 3072 | 4096)) => {
                let key = rsa::RsaPrivateKey::from_pkcs8_der(bytes).map_err(invalid)?;
                if key.n().bits() != usize::from(bits) {
                    return Err(CryptoError::PrivateKeyAlgorithmMismatch);
                }
                Inner::Rsa(key)
            }
            SigningAlg::Ecdsa(224) => Inner::P224(p224::ecdsa::SigningKey::from_pkcs8_der(bytes).map_err(invalid)?),
            SigningAlg::Ecdsa(256) => Inner::P256(p256::ecdsa::SigningKey::from_pkcs8_der(bytes).map_err(invalid)?),
            SigningAlg::Ecdsa(384) => Inner::P384(p384::ecdsa::SigningKey::from_pkcs8_der(bytes).map_err(invalid)?),
            SigningAlg::Ecdsa(521) => {
                let secret = p521::SecretKey::from_pkcs8_der(bytes).map_err(invalid)?;
                let scalar = secret.to_bytes();
                Inner::P521(p521::ecdsa::SigningKey::from_slice(&scalar).map_err(|_| CryptoError::InvalidPrivateKey)?)
            }
            _ => return Err(CryptoError::UnsupportedAlgorithmProfile(algorithm)),
        };
        Ok(Self { algorithm, inner })
    }

    pub(super) fn export_private_key(&self) -> Result<Vec<u8>, CryptoError> {
        match &self.inner {
            Inner::Rsa(key) => key.to_pkcs8_der().map(|document| document.as_bytes().to_vec()),
            Inner::P224(key) => key.to_pkcs8_der().map(|document| document.as_bytes().to_vec()),
            Inner::P256(key) => key.to_pkcs8_der().map(|document| document.as_bytes().to_vec()),
            Inner::P384(key) => key.to_pkcs8_der().map(|document| document.as_bytes().to_vec()),
            Inner::P521(key) => {
                let bytes = key.to_bytes();
                let secret = p521::SecretKey::from_slice(&bytes).map_err(|_| CryptoError::InvalidPrivateKey)?;
                secret.to_pkcs8_der().map(|document| document.as_bytes().to_vec())
            }
        }
        .map_err(|e| CryptoError::Encoding(e.to_string()))
    }

    fn signature_algorithm_identifier_der(&self) -> Vec<u8> {
        match self.algorithm {
            SigningAlg::RsaPss(_) => RSA_PSS_SHA256_ALGORITHM_IDENTIFIER.to_vec(),
            SigningAlg::Ecdsa(224 | 256) => algorithm_identifier_der("1.2.840.10045.4.3.2"),
            SigningAlg::Ecdsa(384) => algorithm_identifier_der("1.2.840.10045.4.3.3"),
            SigningAlg::Ecdsa(521) => algorithm_identifier_der("1.2.840.10045.4.3.4"),
            _ => Vec::new(),
        }
    }

    fn public_key_info_der(&self) -> Result<Vec<u8>, CryptoError> {
        match &self.inner {
            Inner::Rsa(key) => key.to_public_key().to_public_key_der(),
            Inner::P224(key) => key.verifying_key().to_public_key_der(),
            Inner::P256(key) => key.verifying_key().to_public_key_der(),
            Inner::P384(key) => key.verifying_key().to_public_key_der(),
            Inner::P521(key) => {
                let bytes = key.to_bytes();
                let secret = p521::SecretKey::from_slice(&bytes).map_err(|_| CryptoError::InvalidPrivateKey)?;
                return secret
                    .public_key()
                    .to_public_key_der()
                    .map(|document| document.as_bytes().to_vec())
                    .map_err(|e| CryptoError::Encoding(e.to_string()));
            }
        }
        .map(|document| document.as_bytes().to_vec())
        .map_err(|e| CryptoError::Encoding(e.to_string()))
    }

    fn sign_message(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut rng = OsRng;
        let mut probe = [0u8; 1];
        rng.try_fill_bytes(&mut probe)
            .map_err(|e| CryptoError::Randomness(e.to_string()))?;
        match &self.inner {
            Inner::Rsa(key) => rsa::pss::SigningKey::<sha2::Sha256>::new_with_salt_len(key.clone(), 32)
                .try_sign_with_rng(&mut rng, message)
                .map(|signature| signature.to_vec())
                .map_err(|e| CryptoError::Signing(e.to_string())),
            Inner::P224(key) => {
                let digest = sha2::Sha256::digest(message);
                key.sign_prehash_with_rng(&mut rng, digest.as_ref())
                    .map(|signature: p224::ecdsa::Signature| signature.to_der().as_bytes().to_vec())
                    .map_err(|e| CryptoError::Signing(e.to_string()))
            }
            Inner::P256(key) => key
                .try_sign_with_rng(&mut rng, message)
                .map(|signature: p256::ecdsa::Signature| signature.to_der().as_bytes().to_vec())
                .map_err(|e| CryptoError::Signing(e.to_string())),
            Inner::P384(key) => key
                .try_sign_with_rng(&mut rng, message)
                .map(|signature: p384::ecdsa::Signature| signature.to_der().as_bytes().to_vec())
                .map_err(|e| CryptoError::Signing(e.to_string())),
            Inner::P521(key) => key
                .try_sign_with_rng(&mut rng, message)
                .map(|signature: p521::ecdsa::Signature| signature.to_der().as_bytes().to_vec())
                .map_err(|e| CryptoError::Signing(e.to_string())),
        }
    }
}

impl Signer for Key {
    fn algorithm(&self) -> SigningAlg {
        self.algorithm
    }

    fn algorithm_identifier_der(&self) -> Vec<u8> {
        self.signature_algorithm_identifier_der()
    }

    fn subject_public_key_info_der(&self) -> Result<Vec<u8>, CryptoError> {
        self.public_key_info_der()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.sign_message(message)
    }
}

fn algorithm_identifier_der(oid: &str) -> Vec<u8> {
    AlgorithmIdentifierOwned {
        oid: ObjectIdentifier::new_unwrap(oid),
        parameters: None,
    }
    .to_der()
    .expect("a fixed signature algorithm identifier always encodes")
}

const RSA_PSS_SHA256_ALGORITHM_IDENTIFIER: &[u8] = &[
    0x30, 0x41, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 0x34, 0xa0, 0x0f, 0x30, 0x0d,
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0xa1, 0x1c, 0x30, 0x1a, 0x06, 0x09,
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
    0x04, 0x02, 0x01, 0x05, 0x00, 0xa2, 0x03, 0x02, 0x01, 0x20,
];
