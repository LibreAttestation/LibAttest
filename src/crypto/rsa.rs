//! RSA-PSS on RustCrypto's `rsa` crate: an implementation of [`Signer`], and signature
//! verification.
//!
//! Signing takes the hash from the key's modulus size ([`DigestAlgorithm::for_rsa_pss_signing`]),
//! with MGF1 over the same hash and a salt of the hash's length. Verification takes the digest and
//! salt length from the signature's `AlgorithmIdentifier`, whatever the key size.

use super::{CryptoError, Signer, SigningAlg, verify_signature::DigestAlgorithm};
use pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use rand_core::{OsRng, RngCore};
use rsa::traits::PublicKeyParts;
use signature::{RandomizedSigner, SignatureEncoding, Verifier};

/// An RSA public key, for verifying RSA-PSS signatures.
pub(super) struct PublicKey(rsa::RsaPublicKey);

impl PublicKey {
    pub(super) fn from_spki_der(spki_der: &[u8]) -> Result<Self, CryptoError> {
        rsa::RsaPublicKey::from_public_key_der(spki_der)
            .map(Self)
            .map_err(|error| CryptoError::InvalidPublicKey(error.to_string()))
    }

    pub(super) fn verify_pss(
        &self,
        digest: DigestAlgorithm,
        salt_len: usize,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        let key = &self.0;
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
}

/// An RSA private key that signs with RSA-PSS. The shared wrapper owns public API dispatch.
pub(super) struct Key {
    algorithm: SigningAlg,
    key: rsa::RsaPrivateKey,
}

impl Key {
    pub(super) fn generate(algorithm: SigningAlg) -> Result<Self, CryptoError> {
        let SigningAlg::RsaPss(bits @ (2048 | 3072 | 4096)) = algorithm else {
            return Err(CryptoError::UnsupportedAlgorithmProfile(algorithm));
        };
        let key = rsa::RsaPrivateKey::new(&mut OsRng, bits.into())
            .map_err(|e| CryptoError::KeyGeneration(e.to_string()))?;
        Ok(Self { algorithm, key })
    }

    pub(super) fn import(algorithm: SigningAlg, bytes: &[u8]) -> Result<Self, CryptoError> {
        let SigningAlg::RsaPss(bits @ (2048 | 3072 | 4096)) = algorithm else {
            return Err(CryptoError::UnsupportedAlgorithmProfile(algorithm));
        };
        let key = rsa::RsaPrivateKey::from_pkcs8_der(bytes).map_err(|_| CryptoError::InvalidPrivateKey)?;
        if key.n().bits() != usize::from(bits) {
            return Err(CryptoError::PrivateKeyAlgorithmMismatch);
        }
        Ok(Self { algorithm, key })
    }

    fn digest(&self) -> DigestAlgorithm {
        DigestAlgorithm::for_rsa_pss_signing(self.key.n().bits())
    }

    pub(super) fn export_private_key(&self) -> Result<Vec<u8>, CryptoError> {
        self.key
            .to_pkcs8_der()
            .map(|document| document.as_bytes().to_vec())
            .map_err(|e| CryptoError::Encoding(e.to_string()))
    }
}

impl Signer for Key {
    fn algorithm(&self) -> SigningAlg {
        self.algorithm
    }

    fn algorithm_identifier_der(&self) -> Vec<u8> {
        pss_algorithm_identifier(self.digest())
    }

    fn subject_public_key_info_der(&self) -> Result<Vec<u8>, CryptoError> {
        self.key
            .to_public_key()
            .to_public_key_der()
            .map(|document| document.as_bytes().to_vec())
            .map_err(|e| CryptoError::Encoding(e.to_string()))
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut rng = OsRng;
        let mut probe = [0u8; 1];
        rng.try_fill_bytes(&mut probe)
            .map_err(|e| CryptoError::Randomness(e.to_string()))?;
        let (key, digest) = (self.key.clone(), self.digest());
        let salt_len = digest.output_len();
        match digest {
            DigestAlgorithm::Sha256 => rsa::pss::SigningKey::<sha2::Sha256>::new_with_salt_len(key, salt_len)
                .try_sign_with_rng(&mut rng, message),
            DigestAlgorithm::Sha384 => rsa::pss::SigningKey::<sha2::Sha384>::new_with_salt_len(key, salt_len)
                .try_sign_with_rng(&mut rng, message),
            DigestAlgorithm::Sha512 => rsa::pss::SigningKey::<sha2::Sha512>::new_with_salt_len(key, salt_len)
                .try_sign_with_rng(&mut rng, message),
        }
        .map(|signature| signature.to_vec())
        .map_err(|e| CryptoError::Signing(e.to_string()))
    }
}

/// The DER `AlgorithmIdentifier` of RSA-PSS with `digest`, MGF1 with `digest`, and a salt as long
/// as the digest.
fn pss_algorithm_identifier(digest: DigestAlgorithm) -> Vec<u8> {
    let arc = digest.oid_last_arc();
    let salt_len = digest.output_len() as u8;
    vec![
        0x30, 0x41, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 0x34, 0xa0, 0x0f, 0x30,
        0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, arc, 0x05, 0x00, 0xa1, 0x1c, 0x30, 0x1a,
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48,
        0x01, 0x65, 0x03, 0x04, 0x02, arc, 0x05, 0x00, 0xa2, 0x03, 0x02, 0x01, salt_len,
    ]
}
