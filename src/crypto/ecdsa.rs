//! ECDSA on RustCrypto's `p224`, `p256`, `p384` and `p521` crates: an implementation of [`Signer`], and signature
//! verification.
//!
//! P-224 and P-256 sign with SHA-256, P-384 with SHA-384 and P-521 with SHA-512. Verification takes the hash from the
//! signature's `AlgorithmIdentifier`, whatever the curve: any [`SignatureHash`] on any of the four curves.

use super::{CryptoError, Signer, SigningAlg};
use bouncycastle_core::traits::HashOneShot;
use bouncycastle_digest::sha1::SHA1;
use der::{Decode, Encode};
use pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use rand_core::{OsRng, RngCore};
use sha2::Digest;
use signature::RandomizedSigner;
use signature::hazmat::{PrehashVerifier, RandomizedPrehashSigner};
use spki::{AlgorithmIdentifierOwned, ObjectIdentifier};

/// The hash that an ECDSA signature algorithm names: those of RFC 5912's `SignatureAlgs`. It applies to signatures
/// only; it is not a [`DigestAlgorithm`](super::DigestAlgorithm).
#[derive(Debug, Clone, Copy)]
pub(super) enum SignatureHash {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl SignatureHash {
    fn digest(self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => SHA1::hash(message).to_vec(),
            Self::Sha224 => sha2::Sha224::digest(message).to_vec(),
            Self::Sha256 => sha2::Sha256::digest(message).to_vec(),
            Self::Sha384 => sha2::Sha384::digest(message).to_vec(),
            Self::Sha512 => sha2::Sha512::digest(message).to_vec(),
        }
    }
}

/// An ECDSA public key, for verifying signatures.
pub(super) enum PublicKey {
    P224(p224::ecdsa::VerifyingKey),
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
    P521(p521::ecdsa::VerifyingKey),
}

impl PublicKey {
    pub(super) fn from_spki_der(algorithm: SigningAlg, spki_der: &[u8]) -> Result<Self, CryptoError> {
        let invalid = |error: &dyn std::fmt::Display| CryptoError::InvalidPublicKey(error.to_string());
        let spki = spki::SubjectPublicKeyInfoOwned::from_der(spki_der).map_err(|error| invalid(&error))?;
        let point = spki
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| CryptoError::InvalidPublicKey("EC key BIT STRING is not octet-aligned".into()))?;
        Ok(match algorithm {
            SigningAlg::Ecdsa(224) => {
                Self::P224(p224::ecdsa::VerifyingKey::from_sec1_bytes(point).map_err(|error| invalid(&error))?)
            }
            SigningAlg::Ecdsa(256) => {
                Self::P256(p256::ecdsa::VerifyingKey::from_sec1_bytes(point).map_err(|error| invalid(&error))?)
            }
            SigningAlg::Ecdsa(384) => {
                Self::P384(p384::ecdsa::VerifyingKey::from_sec1_bytes(point).map_err(|error| invalid(&error))?)
            }
            SigningAlg::Ecdsa(521) => {
                Self::P521(p521::ecdsa::VerifyingKey::from_sec1_bytes(point).map_err(|error| invalid(&error))?)
            }
            _ => return Err(CryptoError::UnsupportedAlgorithmProfile(algorithm)),
        })
    }

    pub(super) fn verify(&self, hash: SignatureHash, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        // FIPS 186 takes the hash as an integer, so one shorter than the field is padded with zeros on the left.
        // RustCrypto's `verify_prehash` does that itself only down to half the field size, and rejects a shorter one,
        // such as SHA-1 on P-384. It cuts a longer one to its leftmost bytes, as FIPS 186 does.
        let field_len = match self {
            Self::P224(_) => 28,
            Self::P256(_) => 32,
            Self::P384(_) => 48,
            Self::P521(_) => 66,
        };
        let mut digest = hash.digest(message);
        if digest.len() < field_len {
            digest.splice(0..0, std::iter::repeat_n(0, field_len - digest.len()));
        }
        let invalid = |_| CryptoError::InvalidSignature;
        match self {
            Self::P224(key) => key
                .verify_prehash(&digest, &p224::ecdsa::Signature::from_der(signature).map_err(invalid)?)
                .map_err(invalid),
            Self::P256(key) => key
                .verify_prehash(&digest, &p256::ecdsa::Signature::from_der(signature).map_err(invalid)?)
                .map_err(invalid),
            Self::P384(key) => key
                .verify_prehash(&digest, &p384::ecdsa::Signature::from_der(signature).map_err(invalid)?)
                .map_err(invalid),
            Self::P521(key) => key
                .verify_prehash(&digest, &p521::ecdsa::Signature::from_der(signature).map_err(invalid)?)
                .map_err(invalid),
        }
    }
}

enum Inner {
    P224(p224::ecdsa::SigningKey),
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    P521(p521::ecdsa::SigningKey),
}

/// An ECDSA private key. The shared wrapper owns public API dispatch.
pub(super) struct Key {
    algorithm: SigningAlg,
    inner: Inner,
}

impl Key {
    pub(super) fn generate(algorithm: SigningAlg) -> Result<Self, CryptoError> {
        let inner = match algorithm {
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
}

impl Signer for Key {
    fn algorithm(&self) -> SigningAlg {
        self.algorithm
    }

    fn algorithm_identifier_der(&self) -> Vec<u8> {
        let oid = match self.inner {
            Inner::P224(_) | Inner::P256(_) => "1.2.840.10045.4.3.2", // ecdsa-with-SHA256
            Inner::P384(_) => "1.2.840.10045.4.3.3",                  // ecdsa-with-SHA384
            Inner::P521(_) => "1.2.840.10045.4.3.4",                  // ecdsa-with-SHA512
        };
        AlgorithmIdentifierOwned { oid: ObjectIdentifier::new_unwrap(oid), parameters: None }
            .to_der()
            .expect("a fixed signature algorithm identifier always encodes")
    }

    fn subject_public_key_info_der(&self) -> Result<Vec<u8>, CryptoError> {
        match &self.inner {
            Inner::P224(key) => key.verifying_key().to_public_key_der(),
            Inner::P256(key) => key.verifying_key().to_public_key_der(),
            Inner::P384(key) => key.verifying_key().to_public_key_der(),
            Inner::P521(key) => {
                let bytes = key.to_bytes();
                let secret = p521::SecretKey::from_slice(&bytes).map_err(|_| CryptoError::InvalidPrivateKey)?;
                secret.public_key().to_public_key_der()
            }
        }
        .map(|document| document.as_bytes().to_vec())
        .map_err(|e| CryptoError::Encoding(e.to_string()))
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut rng = OsRng;
        let mut probe = [0u8; 1];
        rng.try_fill_bytes(&mut probe)
            .map_err(|e| CryptoError::Randomness(e.to_string()))?;
        match &self.inner {
            Inner::P224(key) => {
                let digest = sha2::Sha256::digest(message);
                key.sign_prehash_with_rng(&mut rng, digest.as_ref())
                    .map(|signature: p224::ecdsa::Signature| signature.to_der().as_bytes().to_vec())
            }
            Inner::P256(key) => key
                .try_sign_with_rng(&mut rng, message)
                .map(|signature: p256::ecdsa::Signature| signature.to_der().as_bytes().to_vec()),
            Inner::P384(key) => key
                .try_sign_with_rng(&mut rng, message)
                .map(|signature: p384::ecdsa::Signature| signature.to_der().as_bytes().to_vec()),
            Inner::P521(key) => key
                .try_sign_with_rng(&mut rng, message)
                .map(|signature: p521::ecdsa::Signature| signature.to_der().as_bytes().to_vec()),
        }
        .map_err(|e| CryptoError::Signing(e.to_string()))
    }
}
