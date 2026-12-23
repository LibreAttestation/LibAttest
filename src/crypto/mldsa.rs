//! Bouncy Castle ML-DSA implementation of [`Signer`].

use super::{CryptoError, Signer, SigningAlg};
use bouncycastle_core::key_material::{KeyMaterial256, KeyType};
#[cfg(feature = "low_memory")]
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::signature_key::{OneShotSigningKey, OneShotVerifyingKey};
// Aliased: this module has a `PublicKey` of its own.
#[cfg(not(feature = "low_memory"))]
use bouncycastle_core::traits::PrivateKey as BcPrivateKey;
use bouncycastle_core::traits::PublicKey as BcPublicKey;
use bouncycastle_rng::DefaultRNG;
use bouncycastle_utils::ct;
// The feature `low_memory` swaps in the implementation that needs about a quarter to a ninth of the
// stack, at a cost in signing speed. Both modules export the same names.
#[cfg(not(feature = "low_memory"))]
use bouncycastle_pqc::mldsa as bc_mldsa;
#[cfg(feature = "low_memory")]
use bouncycastle_pqc::mldsa_lowmemory as bc_mldsa;
// The low-memory private key is a seed that it expands as needed, and is named for that.
#[cfg(not(feature = "low_memory"))]
use bc_mldsa::{MLDSA44PrivateKey, MLDSA65PrivateKey, MLDSA87PrivateKey};
#[cfg(feature = "low_memory")]
use bc_mldsa::{
    MLDSA44SeedPrivateKey as MLDSA44PrivateKey, MLDSA65SeedPrivateKey as MLDSA65PrivateKey,
    MLDSA87SeedPrivateKey as MLDSA87PrivateKey,
};
// The length of the FIPS 204 skEncode() private key, which is the one that the default
// implementation calls its `SK_LEN`.
#[cfg(not(feature = "low_memory"))]
use bc_mldsa::{
    MLDSA44_SK_LEN as MLDSA44_FULL_SK_LEN, MLDSA65_SK_LEN as MLDSA65_FULL_SK_LEN,
    MLDSA87_SK_LEN as MLDSA87_FULL_SK_LEN,
};
#[cfg(feature = "low_memory")]
use bc_mldsa::{MLDSA44_FULL_SK_LEN, MLDSA65_FULL_SK_LEN, MLDSA87_FULL_SK_LEN};
use bc_mldsa::{
    MLDSA_SEED_LEN, MLDSA44, MLDSA44_PK_LEN, MLDSA44PublicKey, MLDSA65,
    MLDSA65_PK_LEN, MLDSA65PublicKey, MLDSA87, MLDSA87_PK_LEN,
    MLDSA87PublicKey, MLDSAPrivateKeyTrait, MLDSATrait,
};
use der::asn1::{BitString, ObjectIdentifier};
use der::{Decode, Encode};
use pkcs8::{AlgorithmIdentifierRef, ObjectIdentifier as Pkcs8ObjectIdentifier, PrivateKeyInfo};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

enum Inner {
    MlDsa44(MLDSA44PrivateKey),
    MlDsa65(MLDSA65PrivateKey),
    MlDsa87(MLDSA87PrivateKey),
}

enum PublicInner {
    MlDsa44(MLDSA44PublicKey),
    MlDsa65(MLDSA65PublicKey),
    MlDsa87(MLDSA87PublicKey),
}

pub(super) struct PublicKey(PublicInner);

impl PublicKey {
    pub(super) fn from_bytes(algorithm: SigningAlg, bytes: &[u8]) -> Result<Self, CryptoError> {
        let invalid =
            |error: bouncycastle_core::errors::KeyDecodingError| CryptoError::InvalidPublicKey(format!("{error:?}"));
        let inner = match algorithm {
            SigningAlg::MlDsa44 => {
                if bytes.len() != MLDSA44_PK_LEN {
                    return Err(CryptoError::InvalidPublicKey(format!(
                        "invalid ML-DSA-44 public-key length: expected {MLDSA44_PK_LEN}, got {}",
                        bytes.len()
                    )));
                }
                PublicInner::MlDsa44(MLDSA44PublicKey::from_bytes(bytes).map_err(invalid)?)
            }
            SigningAlg::MlDsa65 => {
                if bytes.len() != MLDSA65_PK_LEN {
                    return Err(CryptoError::InvalidPublicKey(format!(
                        "invalid ML-DSA-65 public-key length: expected {MLDSA65_PK_LEN}, got {}",
                        bytes.len()
                    )));
                }
                PublicInner::MlDsa65(MLDSA65PublicKey::from_bytes(bytes).map_err(invalid)?)
            }
            SigningAlg::MlDsa87 => {
                if bytes.len() != MLDSA87_PK_LEN {
                    return Err(CryptoError::InvalidPublicKey(format!(
                        "invalid ML-DSA-87 public-key length: expected {MLDSA87_PK_LEN}, got {}",
                        bytes.len()
                    )));
                }
                PublicInner::MlDsa87(MLDSA87PublicKey::from_bytes(bytes).map_err(invalid)?)
            }
            _ => return Err(CryptoError::UnsupportedAlgorithmProfile(algorithm)),
        };
        Ok(Self(inner))
    }

    pub(super) fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let verified = match &self.0 {
            PublicInner::MlDsa44(key) => key.verify(message, &[], signature),
            PublicInner::MlDsa65(key) => key.verify(message, &[], signature),
            PublicInner::MlDsa87(key) => key.verify(message, &[], signature),
        };
        verified.map_err(|_| CryptoError::InvalidSignature)
    }
}

#[derive(Clone, Copy)]
enum PrivateEncoding {
    Seed([u8; MLDSA_SEED_LEN]),
    Expanded,
    Both([u8; MLDSA_SEED_LEN]),
}

/// Private Bouncy Castle ML-DSA backend key. The shared wrapper owns public API dispatch.
pub(super) struct Key {
    inner: Inner,
    encoding: PrivateEncoding,
}

fn key_error(algorithm: SigningAlg, error: impl std::fmt::Debug) -> CryptoError {
    CryptoError::KeyGeneration(format!("{algorithm}: {error:?}"))
}

impl Key {
    /// Generate a fresh key using the backend's native key generation.
    pub(super) fn generate(algorithm: SigningAlg) -> Result<Self, CryptoError> {
        let inner = match algorithm {
            SigningAlg::MlDsa44 => Inner::MlDsa44(MLDSA44::keygen(&mut DefaultRNG::default()).map_err(|e| key_error(algorithm, e))?.1),
            SigningAlg::MlDsa65 => Inner::MlDsa65(MLDSA65::keygen(&mut DefaultRNG::default()).map_err(|e| key_error(algorithm, e))?.1),
            SigningAlg::MlDsa87 => Inner::MlDsa87(MLDSA87::keygen(&mut DefaultRNG::default()).map_err(|e| key_error(algorithm, e))?.1),
            _ => return Err(CryptoError::UnsupportedAlgorithmProfile(algorithm)),
        };
        // The default implementation exports a generated key in the expanded form. The low-memory
        // one cannot read that form back, so a generated key is exported as its seed.
        #[cfg(not(feature = "low_memory"))]
        let encoding = PrivateEncoding::Expanded;
        #[cfg(feature = "low_memory")]
        let encoding = PrivateEncoding::Seed(Self::seed_of(&inner)?);
        Ok(Self { inner, encoding })
    }

    /// The seed that a low-memory key was made from.
    #[cfg(feature = "low_memory")]
    fn seed_of(inner: &Inner) -> Result<[u8; MLDSA_SEED_LEN], CryptoError> {
        let seed = match inner {
            Inner::MlDsa44(key) => key.seed().map(|seed| seed.ref_to_bytes().to_vec()),
            Inner::MlDsa65(key) => key.seed().map(|seed| seed.ref_to_bytes().to_vec()),
            Inner::MlDsa87(key) => key.seed().map(|seed| seed.ref_to_bytes().to_vec()),
        };
        seed.and_then(|seed| seed.try_into().ok()).ok_or(CryptoError::InvalidPrivateKey)
    }

    /// Import a raw seed or an RFC 9881 PKCS#8 private key for the selected ML-DSA set.
    pub(super) fn import(algorithm: SigningAlg, key: &[u8]) -> Result<Self, CryptoError> {
        if key.len() == MLDSA_SEED_LEN {
            return Ok(Self {
                inner: Self::from_seed(algorithm, key)?,
                encoding: PrivateEncoding::Seed(key.try_into().unwrap()),
            });
        }

        let info = PrivateKeyInfo::from_der(key).map_err(|_| CryptoError::InvalidPrivateKey)?;
        if info.algorithm.oid.to_string() != algorithm.oid() {
            return Err(CryptoError::PrivateKeyAlgorithmMismatch);
        }
        if info.algorithm.parameters.is_some() {
            return Err(CryptoError::InvalidPrivateKey);
        }

        let (expanded, encoding) = Self::decode_private_encoding(algorithm, info.private_key)?;
        // A key with a seed is built from it, and its expanded form, if given, is checked against it.
        let inner = match &encoding {
            PrivateEncoding::Seed(seed) | PrivateEncoding::Both(seed) => Self::from_seed(algorithm, seed)?,
            PrivateEncoding::Expanded => Self::from_expanded(algorithm, &expanded)?,
        };
        if let PrivateEncoding::Both(_) = encoding {
            if !ct::ct_eq_bytes(&Self::expanded_bytes(&inner), &expanded) {
                return Err(CryptoError::InvalidPrivateKey);
            }
        }
        if let Some(public_key) = info.public_key {
            if !ct::ct_eq_bytes(&Self::public_key_bytes(&inner), public_key) {
                return Err(CryptoError::InvalidPrivateKey);
            }
        }
        Ok(Self { inner, encoding })
    }

    /// Export the private key in its supported RFC 9881 representation inside PKCS#8 DER.
    pub(super) fn export_private_key(&self) -> Result<Vec<u8>, CryptoError> {
        let algorithm = self.algorithm();
        let expanded = Self::expanded_bytes(&self.inner);
        let private_key = match self.encoding {
            PrivateEncoding::Seed(seed) => encode_tlv(0x80, &seed),
            PrivateEncoding::Expanded => encode_tlv(0x04, &expanded),
            PrivateEncoding::Both(seed) => {
                let content = [encode_tlv(0x04, &seed), encode_tlv(0x04, &expanded)].concat();
                encode_tlv(0x30, &content)
            }
        };
        let oid = Pkcs8ObjectIdentifier::new_unwrap(&algorithm.oid());
        let algorithm_identifier = AlgorithmIdentifierRef { oid, parameters: None };
        PrivateKeyInfo::new(algorithm_identifier, &private_key)
            .to_der()
            .map_err(|e| CryptoError::Encoding(e.to_string()))
    }

    fn algorithm(&self) -> SigningAlg {
        match &self.inner {
            Inner::MlDsa44(_) => SigningAlg::MlDsa44,
            Inner::MlDsa65(_) => SigningAlg::MlDsa65,
            Inner::MlDsa87(_) => SigningAlg::MlDsa87,
        }
    }

    fn public_key_bytes(inner: &Inner) -> Vec<u8> {
        match inner {
            Inner::MlDsa44(key) => key.derive_pk().encode().to_vec(),
            Inner::MlDsa65(key) => key.derive_pk().encode().to_vec(),
            Inner::MlDsa87(key) => key.derive_pk().encode().to_vec(),
        }
    }

    /// The FIPS 204 skEncode() private key.
    fn expanded_bytes(inner: &Inner) -> Vec<u8> {
        #[cfg(not(feature = "low_memory"))]
        match inner {
            Inner::MlDsa44(key) => BcPrivateKey::<MLDSA44_FULL_SK_LEN>::encode(key).to_vec(),
            Inner::MlDsa65(key) => BcPrivateKey::<MLDSA65_FULL_SK_LEN>::encode(key).to_vec(),
            Inner::MlDsa87(key) => BcPrivateKey::<MLDSA87_FULL_SK_LEN>::encode(key).to_vec(),
        }
        // The private key is a seed, whose `encode()` is the seed: the full encoding is derived.
        #[cfg(feature = "low_memory")]
        match inner {
            Inner::MlDsa44(key) => key.encode_full_sk::<MLDSA44_FULL_SK_LEN>().to_vec(),
            Inner::MlDsa65(key) => key.encode_full_sk::<MLDSA65_FULL_SK_LEN>().to_vec(),
            Inner::MlDsa87(key) => key.encode_full_sk::<MLDSA87_FULL_SK_LEN>().to_vec(),
        }
    }

    fn from_seed(algorithm: SigningAlg, bytes: &[u8]) -> Result<Inner, CryptoError> {
        let seed =
            KeyMaterial256::from_bytes_as_type(bytes, KeyType::Seed).map_err(|_| CryptoError::InvalidPrivateKey)?;
        let invalid = |_| CryptoError::InvalidPrivateKey;
        match algorithm {
            SigningAlg::MlDsa44 => Ok(Inner::MlDsa44(MLDSA44::keygen_from_seed(&seed).map_err(invalid)?.1)),
            SigningAlg::MlDsa65 => Ok(Inner::MlDsa65(MLDSA65::keygen_from_seed(&seed).map_err(invalid)?.1)),
            SigningAlg::MlDsa87 => Ok(Inner::MlDsa87(MLDSA87::keygen_from_seed(&seed).map_err(invalid)?.1)),
            _ => Err(CryptoError::UnsupportedAlgorithmProfile(algorithm)),
        }
    }

    #[cfg(not(feature = "low_memory"))]
    fn from_expanded(algorithm: SigningAlg, bytes: &[u8]) -> Result<Inner, CryptoError> {
        let invalid = |_| CryptoError::InvalidPrivateKey;
        let expected = match algorithm {
            SigningAlg::MlDsa44 => MLDSA44_FULL_SK_LEN,
            SigningAlg::MlDsa65 => MLDSA65_FULL_SK_LEN,
            SigningAlg::MlDsa87 => MLDSA87_FULL_SK_LEN,
            _ => return Err(CryptoError::UnsupportedAlgorithmProfile(algorithm)),
        };
        if bytes.len() != expected {
            return Err(CryptoError::InvalidKeyLength {
                algorithm,
                actual_length: bytes.len(),
            });
        }
        match algorithm {
            SigningAlg::MlDsa44 => Ok(Inner::MlDsa44(
                <MLDSA44PrivateKey as BcPrivateKey<MLDSA44_FULL_SK_LEN>>::from_bytes(bytes).map_err(invalid)?,
            )),
            SigningAlg::MlDsa65 => Ok(Inner::MlDsa65(
                <MLDSA65PrivateKey as BcPrivateKey<MLDSA65_FULL_SK_LEN>>::from_bytes(bytes).map_err(invalid)?,
            )),
            SigningAlg::MlDsa87 => Ok(Inner::MlDsa87(
                <MLDSA87PrivateKey as BcPrivateKey<MLDSA87_FULL_SK_LEN>>::from_bytes(bytes).map_err(invalid)?,
            )),
            _ => unreachable!(),
        }
    }

    /// The low-memory private key is a seed, and the FIPS 204 skEncode() encoding does not hold
    /// one, so a key cannot be rebuilt from it.
    #[cfg(feature = "low_memory")]
    fn from_expanded(_algorithm: SigningAlg, _bytes: &[u8]) -> Result<Inner, CryptoError> {
        Err(CryptoError::InvalidPrivateKey)
    }

    fn decode_private_encoding(algorithm: SigningAlg, bytes: &[u8]) -> Result<(Vec<u8>, PrivateEncoding), CryptoError> {
        let invalid = || CryptoError::InvalidPrivateKey;
        match bytes.first().copied() {
            Some(0x80) => {
                let (seed, remaining) = decode_tlv(bytes, 0x80).ok_or_else(invalid)?;
                if !remaining.is_empty() || seed.len() != MLDSA_SEED_LEN {
                    return Err(CryptoError::InvalidPrivateKey);
                }
                let encoding = PrivateEncoding::Seed(seed.try_into().map_err(|_| CryptoError::InvalidPrivateKey)?);
                Ok((Self::expanded_bytes(&Self::from_seed(algorithm, seed)?), encoding))
            }
            Some(0x04) => {
                let (expanded, remaining) = decode_tlv(bytes, 0x04).ok_or_else(invalid)?;
                if !remaining.is_empty() {
                    return Err(CryptoError::InvalidPrivateKey);
                }
                Ok((expanded.to_vec(), PrivateEncoding::Expanded))
            }
            Some(0x30) => {
                let (sequence, remaining) = decode_tlv(bytes, 0x30).ok_or_else(invalid)?;
                if !remaining.is_empty() {
                    return Err(CryptoError::InvalidPrivateKey);
                }
                let (seed, rest) = decode_tlv(sequence, 0x04).ok_or_else(invalid)?;
                let (expanded, rest) = decode_tlv(rest, 0x04).ok_or_else(invalid)?;
                if !rest.is_empty() || seed.len() != MLDSA_SEED_LEN {
                    return Err(CryptoError::InvalidPrivateKey);
                }
                let seed = seed.try_into().map_err(|_| CryptoError::InvalidPrivateKey)?;
                Ok((expanded.to_vec(), PrivateEncoding::Both(seed)))
            }
            _ => Err(CryptoError::InvalidPrivateKey),
        }
    }
}

impl Signer for Key {
    fn algorithm(&self) -> SigningAlg {
        self.algorithm()
    }

    fn algorithm_identifier_der(&self) -> Vec<u8> {
        algorithm_identifier_der(self.algorithm())
    }

    fn subject_public_key_info_der(&self) -> Result<Vec<u8>, CryptoError> {
        let encoding = |e: der::Error| CryptoError::Encoding(e.to_string());
        SubjectPublicKeyInfoOwned {
            algorithm: algorithm_identifier(self.algorithm()),
            subject_public_key: BitString::from_bytes(&Self::public_key_bytes(&self.inner)).map_err(encoding)?,
        }
        .to_der()
        .map_err(encoding)
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let failure = |e: &dyn std::fmt::Debug| CryptoError::Signing(format!("{}: {e:?}", self.algorithm()));
        match &self.inner {
            Inner::MlDsa44(key) => key.sign(message, &[], &mut DefaultRNG::default())
                .map(|s| s.to_vec())
                .map_err(|e| failure(&e)),
            Inner::MlDsa65(key) => key.sign(message, &[], &mut DefaultRNG::default())
                .map(|s| s.to_vec())
                .map_err(|e| failure(&e)),
            Inner::MlDsa87(key) => key.sign(message, &[], &mut DefaultRNG::default())
                .map(|s| s.to_vec())
                .map_err(|e| failure(&e)),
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
    algorithm_identifier(algorithm)
        .to_der()
        .expect("a fixed algorithm identifier always encodes")
}

fn encode_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut der = vec![tag];
    if value.len() < 128 {
        der.push(value.len() as u8);
    } else {
        let length_bytes = value.len().to_be_bytes();
        let first = length_bytes
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(length_bytes.len() - 1);
        let encoded_length = &length_bytes[first..];
        der.push(0x80 | encoded_length.len() as u8);
        der.extend_from_slice(encoded_length);
    }
    der.extend_from_slice(value);
    der
}

fn decode_tlv(input: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8])> {
    if input.first().copied()? != expected_tag {
        return None;
    }
    let first_length = *input.get(1)?;
    let (length, content_start) = if first_length & 0x80 == 0 {
        (first_length as usize, 2)
    } else {
        let length_octets = (first_length & 0x7f) as usize;
        if length_octets == 0 || length_octets > std::mem::size_of::<usize>() {
            return None;
        }
        let length_bytes = input.get(2..2 + length_octets)?;
        if length_bytes[0] == 0 {
            return None;
        }
        let mut length = 0usize;
        for byte in length_bytes {
            length = length.checked_mul(256)?.checked_add(*byte as usize)?;
        }
        if length < 128 {
            return None;
        }
        (length, 2 + length_octets)
    };
    let content_end = content_start.checked_add(length)?;
    Some((input.get(content_start..content_end)?, input.get(content_end..)?))
}
