//! Cryptographic algorithms and X.509 operations.
//!
//! This module is the *only* place in the crate that touches a cryptographic or X.509 backend
//! (currently Bouncy Castle for ML-DSA and randomness, and RustCrypto's `x509-cert` for
//! certificates and CSRs). Everything outside of it works with the backend-independent types and
//! traits defined here ([`Signer`], [`SigningKey`], [`Certificate`], [`ExtensionRequests`]) and
//! with complete DER encodings. Replacing a backend therefore requires no changes outside
//! `src/crypto`.
//!
//! The crypto layer knows nothing about PKIX Evidence or any other attestation format. Formats
//! declare the extensions they need as plain data ([`ExtensionRequests`]) and consume the DER
//! produced here.

pub mod ak;
mod ecdsa;
pub mod key_resolver;
mod mldsa;
pub mod path;
mod rsa;
mod verify_signature;
pub mod x509;
pub use verify_signature::PublicKey;

/// Whether `a` and `b` are the same bytes, compared in constant time for equal lengths. Use it, and
/// not `==`, for every comparison of byte strings (see `STYLE_AND_QUALITY.md`). It is the one place
/// that names the backend's implementation.
pub(crate) fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    bouncycastle_utils::ct::ct_eq_bytes(a, b)
}

pub(crate) use verify_signature::{digest, signature_hash_algorithm, signing_alg_from_spki_der, DigestAlgorithm};

use std::fmt;

use x509::Certificate;

/// A supported signature algorithm. ML-DSA is used in its randomized pure form with an empty
/// context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningAlg {
    MlDsa44,
    MlDsa65,
    MlDsa87,
    /// RSA-PSS with a modulus of this many bits. Signing hashes with SHA-256 for 2048 bits, SHA-384
    /// for 3072 and SHA-512 for 4096; verification accepts any of the three for any size.
    RsaPss(u16),
    Ecdsa(u16),
}

impl SigningAlg {
    /// Arcs of the algorithm's object identifier.
    pub fn oid_arcs(&self) -> &'static [u32] {
        match self {
            SigningAlg::MlDsa44 => &[2, 16, 840, 1, 101, 3, 4, 3, 17],
            SigningAlg::MlDsa65 => &[2, 16, 840, 1, 101, 3, 4, 3, 18],
            SigningAlg::MlDsa87 => &[2, 16, 840, 1, 101, 3, 4, 3, 19],
            SigningAlg::RsaPss(_) => &[1, 2, 840, 113549, 1, 1, 10],
            SigningAlg::Ecdsa(224 | 256) => &[1, 2, 840, 10045, 4, 3, 2],
            SigningAlg::Ecdsa(384) => &[1, 2, 840, 10045, 4, 3, 3],
            SigningAlg::Ecdsa(521) => &[1, 2, 840, 10045, 4, 3, 4],
            SigningAlg::Ecdsa(_) => &[],
        }
    }

    /// The algorithm's object identifier in dotted notation.
    pub fn oid(&self) -> String {
        self.oid_arcs().iter().map(u32::to_string).collect::<Vec<_>>().join(".")
    }

    /// The algorithm with the given dotted-notation object identifier, if supported.
    pub fn from_oid(oid: &str) -> Option<SigningAlg> {
        [SigningAlg::MlDsa44, SigningAlg::MlDsa65, SigningAlg::MlDsa87]
            .into_iter()
            .find(|alg| alg.oid() == oid)
    }

    fn is_supported_profile(self) -> bool {
        matches!(
            self,
            Self::RsaPss(2048 | 3072 | 4096) | Self::Ecdsa(224 | 256 | 384 | 521)
        ) || matches!(self, Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87)
    }
}

/// Display names of the signature algorithms this library can verify, keyed by the dotted OID that
/// appears in a signature's `AlgorithmIdentifier`.
///
/// The OID names the signature scheme, not the key, so the names describe the scheme: P-224 and
/// P-256 keys both sign under ecdsa-with-SHA256, and RSASSA-PSS carries its hash in its parameters.
const SIGNATURE_ALGORITHM_NAMES: &[(&str, &str)] = &[
    ("2.16.840.1.101.3.4.3.17", "ML-DSA-44"),
    ("2.16.840.1.101.3.4.3.18", "ML-DSA-65"),
    ("2.16.840.1.101.3.4.3.19", "ML-DSA-87"),
    ("1.2.840.113549.1.1.10", "RSASSA-PSS"),
    ("1.2.840.10045.4.3.2", "ECDSA with SHA-256"),
    ("1.2.840.10045.4.3.3", "ECDSA with SHA-384"),
    ("1.2.840.10045.4.3.4", "ECDSA with SHA-512"),
];

/// The display name of the signature algorithm with the given dotted-notation OID, if this
/// library knows it.
pub fn signature_algorithm_name(oid: &str) -> Option<&'static str> {
    SIGNATURE_ALGORITHM_NAMES
        .iter()
        .find(|(known, _)| *known == oid)
        .map(|(_, name)| *name)
}

/// Where the signature algorithm of an imported key comes from. The two sources are mutually
/// exclusive by construction: either the caller names the algorithm, or it is taken from the
/// AK certificate.
#[derive(Debug, Clone, Copy)]
pub enum AlgSource<'a> {
    Explicit(SigningAlg),
    FromCertificate(&'a Certificate),
}

impl AlgSource<'_> {
    pub fn resolve(&self) -> Result<SigningAlg, CryptoError> {
        match self {
            AlgSource::Explicit(alg) => Ok(*alg),
            AlgSource::FromCertificate(cert) => cert.signing_alg(),
        }
    }
}

impl fmt::Display for SigningAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SigningAlg::MlDsa44 => "ML-DSA-44",
            SigningAlg::MlDsa65 => "ML-DSA-65",
            SigningAlg::MlDsa87 => "ML-DSA-87",
            SigningAlg::RsaPss(bits) => return write!(f, "RSA-PSS-{bits}"),
            SigningAlg::Ecdsa(bits) => return write!(f, "ECDSA-P{bits}"),
        })
    }
}

/// Errors from the crypto layer. Messages never contain secret material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    UnsupportedAlgorithmProfile(SigningAlg),
    PrivateKeyAlgorithmMismatch,
    InvalidKeyLength {
        algorithm: SigningAlg,
        actual_length: usize,
    },
    InvalidPrivateKey,
    KeyGeneration(String),
    Signing(String),
    /// Entropy / random number generator failure.
    Randomness(String),
    Encoding(String),
    /// Malformed, non-canonical or otherwise unacceptable certificate input.
    InvalidCertificate(String),
    InvalidDistinguishedName(String),
    /// The certificate's public-key algorithm is not a supported signature algorithm.
    UnsupportedCertificateAlgorithm(String),
    /// Two subject names could not be compared safely; this is not a match and not a mismatch.
    DnComparison(String),
    /// The certificate's public-key algorithm differs from the signing key's.
    CertificateAlgorithmMismatch,
    /// The certificate's public key is not the signing key's public key.
    CertificateKeyMismatch,
    /// The comparison could not be completed, so it fails closed.
    CertificateKeyComparison(String),
    InvalidPublicKey(String),
    InvalidSignature,
    UnsupportedSignatureAlgorithm(String),
    InvalidAlgorithmParameters(String),
    SignatureAlgorithmKeyMismatch,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedAlgorithmProfile(algorithm) => write!(f, "unsupported signing profile: {algorithm}"),
            Self::PrivateKeyAlgorithmMismatch => {
                f.write_str("private-key algorithm does not match the selected profile")
            }
            Self::InvalidKeyLength {
                algorithm,
                actual_length,
            } => {
                write!(f, "invalid {algorithm} private-key length: {actual_length}")
            }
            Self::InvalidPrivateKey => f.write_str("invalid private key"),
            Self::KeyGeneration(e) => write!(f, "key generation failed: {e}"),
            Self::Signing(e) => write!(f, "signing failed: {e}"),
            Self::Randomness(e) => write!(f, "random number generation failed: {e}"),
            Self::Encoding(e) => write!(f, "encoding failed: {e}"),
            Self::InvalidCertificate(e) => write!(f, "invalid certificate: {e}"),
            Self::InvalidDistinguishedName(e) => write!(f, "invalid distinguished name: {e}"),
            Self::UnsupportedCertificateAlgorithm(oid) => {
                write!(f, "the certificate's public-key algorithm {oid} is not supported")
            }
            Self::DnComparison(e) => write!(f, "cannot compare distinguished names: {e}"),
            Self::CertificateAlgorithmMismatch => {
                f.write_str("the certificate's public-key algorithm does not match the signing key")
            }
            Self::CertificateKeyMismatch => f.write_str("the certificate's public key does not match the signing key"),
            Self::CertificateKeyComparison(e) => write!(f, "cannot compare certificate and signing key: {e}"),
            Self::InvalidPublicKey(e) => write!(f, "invalid public key: {e}"),
            Self::InvalidSignature => f.write_str("signature verification failed"),
            Self::UnsupportedSignatureAlgorithm(oid) => write!(f, "signature algorithm {oid} is not supported"),
            Self::InvalidAlgorithmParameters(e) => write!(f, "invalid signature algorithm parameters: {e}"),
            Self::SignatureAlgorithmKeyMismatch => f.write_str("signature algorithm does not match the public key"),
        }
    }
}

impl CryptoError {
    /// Whether the error means that this library does not support an algorithm (a signing profile,
    /// or a certificate or signature algorithm), as opposed to the input being bad. It tells an
    /// unverifiable signature apart from an invalid one.
    pub fn is_unsupported(&self) -> bool {
        matches!(
            self,
            Self::UnsupportedAlgorithmProfile(_)
                | Self::UnsupportedCertificateAlgorithm(_)
                | Self::UnsupportedSignatureAlgorithm(_)
        )
    }
}

impl std::error::Error for CryptoError {}

enum KeyBackend {
    MlDsa(mldsa::Key),
    Rsa(rsa::Key),
    Ecdsa(ecdsa::Key),
}

/// An opaque private signing key. Concrete backend key types never leave `src/crypto`.
pub struct SigningKey(KeyBackend);

impl SigningKey {
    /// Generate a key for a supported concrete signing profile.
    pub fn generate(algorithm: SigningAlg) -> Result<Self, CryptoError> {
        if !algorithm.is_supported_profile() {
            return Err(CryptoError::UnsupportedAlgorithmProfile(algorithm));
        }
        let backend = match algorithm {
            SigningAlg::MlDsa44 | SigningAlg::MlDsa65 | SigningAlg::MlDsa87 => {
                KeyBackend::MlDsa(mldsa::Key::generate(algorithm)?)
            }
            SigningAlg::RsaPss(_) => KeyBackend::Rsa(rsa::Key::generate(algorithm)?),
            SigningAlg::Ecdsa(_) => KeyBackend::Ecdsa(ecdsa::Key::generate(algorithm)?),
        };
        Ok(Self(backend))
    }

    /// Import a private key using the explicitly selected profile.
    pub fn import(algorithm: SigningAlg, key: &[u8]) -> Result<Self, CryptoError> {
        if !algorithm.is_supported_profile() {
            return Err(CryptoError::UnsupportedAlgorithmProfile(algorithm));
        }
        let backend = match algorithm {
            SigningAlg::MlDsa44 | SigningAlg::MlDsa65 | SigningAlg::MlDsa87 => {
                KeyBackend::MlDsa(mldsa::Key::import(algorithm, key)?)
            }
            SigningAlg::RsaPss(_) => KeyBackend::Rsa(rsa::Key::import(algorithm, key)?),
            SigningAlg::Ecdsa(_) => KeyBackend::Ecdsa(ecdsa::Key::import(algorithm, key)?),
        };
        Ok(Self(backend))
    }

    /// Import a key using an explicit profile or the profile inferred from a certificate.
    pub fn import_with(source: AlgSource<'_>, key: &[u8]) -> Result<Self, CryptoError> {
        Self::import(source.resolve()?, key)
    }

    /// Export the private key as unencrypted PKCS#8 DER.
    pub fn export_private_key(&self) -> Result<Vec<u8>, CryptoError> {
        match &self.0 {
            KeyBackend::MlDsa(key) => key.export_private_key(),
            KeyBackend::Rsa(key) => key.export_private_key(),
            KeyBackend::Ecdsa(key) => key.export_private_key(),
        }
    }
}

impl Signer for SigningKey {
    fn algorithm(&self) -> SigningAlg {
        match &self.0 {
            KeyBackend::MlDsa(key) => key.algorithm(),
            KeyBackend::Rsa(key) => key.algorithm(),
            KeyBackend::Ecdsa(key) => key.algorithm(),
        }
    }

    fn algorithm_identifier_der(&self) -> Vec<u8> {
        match &self.0 {
            KeyBackend::MlDsa(key) => key.algorithm_identifier_der(),
            KeyBackend::Rsa(key) => key.algorithm_identifier_der(),
            KeyBackend::Ecdsa(key) => key.algorithm_identifier_der(),
        }
    }

    fn subject_public_key_info_der(&self) -> Result<Vec<u8>, CryptoError> {
        match &self.0 {
            KeyBackend::MlDsa(key) => key.subject_public_key_info_der(),
            KeyBackend::Rsa(key) => key.subject_public_key_info_der(),
            KeyBackend::Ecdsa(key) => key.subject_public_key_info_der(),
        }
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        match &self.0 {
            KeyBackend::MlDsa(key) => key.sign(message),
            KeyBackend::Rsa(key) => key.sign(message),
            KeyBackend::Ecdsa(key) => key.sign(message),
        }
    }
}

/// A backend-independent signer. Implemented by [`SigningKey`]; tests may supply their own.
pub trait Signer {
    fn algorithm(&self) -> SigningAlg;

    /// Complete DER `AlgorithmIdentifier` used for signatures made by this signer.
    fn algorithm_identifier_der(&self) -> Vec<u8>;

    /// Complete canonical DER `SubjectPublicKeyInfo` of the matching public key.
    fn subject_public_key_info_der(&self) -> Result<Vec<u8>, CryptoError>;

    /// Sign `message`; the result is the raw signature value.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError>;
}

/// Key usage bits that a format may request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyUsageBit {
    DigitalSignature,
    KeyCertSign,
}

/// Backend-independent description of the extensions a format requires of a CSR or issued
/// certificate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtensionRequests {
    pub key_usage: Vec<KeyUsageBit>,
    /// Extended key usage OIDs in dotted notation.
    pub extended_key_usage: Vec<String>,
    /// Whether the extended key usage extension is marked critical.
    pub extended_key_usage_critical: bool,
}

impl ExtensionRequests {
    /// Adds the requests of `other`, never duplicating a key usage bit or EKU.
    pub fn add(&mut self, other: &ExtensionRequests) {
        for bit in &other.key_usage {
            if !self.key_usage.contains(bit) {
                self.key_usage.push(*bit);
            }
        }
        for oid in &other.extended_key_usage {
            if !self.extended_key_usage.contains(oid) {
                self.extended_key_usage.push(oid.clone());
            }
        }
        self.extended_key_usage_critical |= other.extended_key_usage_critical;
    }
}

#[cfg(test)]
mod tests;
