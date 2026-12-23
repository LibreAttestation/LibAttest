//! Signature verification: [`PublicKey`] parses a DER `SubjectPublicKeyInfo` and verifies a
//! signature over a message, given the signature's DER `AlgorithmIdentifier` (ML-DSA, ECDSA or
//! RSA-PSS). It checks that the algorithm matches the key, and dispatches to the backend that
//! implements it. An ECDSA algorithm identifier names its hash (SHA-256, SHA-384 or SHA-512), which
//! any supported curve may be used with.

use rasn::prelude::{Any as RasnAny, Integer, ObjectIdentifier};
use rasn::{AsnType, Decode as RasnDecode, Decoder, Encode as RasnEncode, Encoder};
use sha2::{Digest, Sha256, Sha384, Sha512};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

use bouncycastle_utils::ct;

use super::ecdsa::SignatureHash;
use super::{CryptoError, SigningAlg};
use crate::codecs;

const RSA_PSS_OID: &str = "1.2.840.113549.1.1.10";
const MGF1_OID: &str = "1.2.840.113549.1.1.8";
const SHA1_OID: &str = "1.3.14.3.2.26";
const SHA256_OID: &str = "2.16.840.1.101.3.4.2.1";
const SHA384_OID: &str = "2.16.840.1.101.3.4.2.2";
const SHA512_OID: &str = "2.16.840.1.101.3.4.2.3";

/// A SHA-2 digest algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DigestAlgorithm {
    Sha256,
    Sha384,
    Sha512,
}

impl DigestAlgorithm {
    /// The algorithm with the given dotted-notation object identifier, if supported.
    pub(crate) fn from_oid(oid: &str) -> Option<Self> {
        match oid {
            SHA256_OID => Some(Self::Sha256),
            SHA384_OID => Some(Self::Sha384),
            SHA512_OID => Some(Self::Sha512),
            _ => None,
        }
    }

    /// The digest of an RSA-PSS signature that LibAttest produces with a key of this modulus size:
    /// SHA-256 below 3072 bits, SHA-384 from 3072 to below 4096, and SHA-512 from 4096. It only
    /// chooses what is produced: verification accepts any of the three for any key size, if the
    /// signature and `digestAlgorithm` agree.
    pub(crate) fn for_rsa_pss_signing(modulus_bits: usize) -> Self {
        match modulus_bits {
            ..3072 => Self::Sha256,
            3072..4096 => Self::Sha384,
            _ => Self::Sha512,
        }
    }

    /// The last arc of the digest's object identifier, `2.16.840.1.101.3.4.2.n`.
    pub(super) fn oid_last_arc(self) -> u8 {
        match self {
            Self::Sha256 => 1,
            Self::Sha384 => 2,
            Self::Sha512 => 3,
        }
    }

    /// The DER `AlgorithmIdentifier` of the digest, with absent parameters, as RFC 5754 section 2
    /// requires of a generator.
    pub(crate) fn algorithm_identifier_der(self) -> Vec<u8> {
        // SEQUENCE { OBJECT IDENTIFIER 2.16.840.1.101.3.4.2.n }
        vec![0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, self.oid_last_arc()]
    }

    pub(super) fn output_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

/// The digest of `data`.
pub(crate) fn digest(algorithm: DigestAlgorithm, data: &[u8]) -> Vec<u8> {
    match algorithm {
        DigestAlgorithm::Sha256 => Sha256::digest(data).to_vec(),
        DigestAlgorithm::Sha384 => Sha384::digest(data).to_vec(),
        DigestAlgorithm::Sha512 => Sha512::digest(data).to_vec(),
    }
}

#[derive(AsnType, RasnDecode, RasnEncode)]
struct AlgorithmIdentifier {
    algorithm: ObjectIdentifier,
    parameters: Option<RasnAny>,
}

#[derive(AsnType, RasnDecode, RasnEncode)]
struct RsaPssParameters {
    #[rasn(tag(explicit(context, 0)))]
    hash_algorithm: Option<AlgorithmIdentifier>,
    #[rasn(tag(explicit(context, 1)))]
    mask_gen_algorithm: Option<AlgorithmIdentifier>,
    #[rasn(tag(explicit(context, 2)))]
    salt_length: Option<Integer>,
    #[rasn(tag(explicit(context, 3)))]
    trailer_field: Option<Integer>,
}

/// Reads one canonical DER SubjectPublicKeyInfo and the signing profile that its
/// `AlgorithmIdentifier` names, without building the key. Parsing the key, which
/// [`PublicKey::from_spki_der`] goes on to do, costs much more: ML-DSA expands the public key, and
/// ECDSA checks that the point is on the curve.
fn parse_spki(der: &[u8]) -> Result<(SubjectPublicKeyInfoOwned, SigningAlg), CryptoError> {
    let spki = <SubjectPublicKeyInfoOwned as der::Decode>::from_der(der)
        .map_err(|error| CryptoError::InvalidPublicKey(error.to_string()))?;
    let reencoded = <SubjectPublicKeyInfoOwned as der::Encode>::to_der(&spki)
        .map_err(|error| CryptoError::InvalidPublicKey(error.to_string()))?;
    if !ct::ct_eq_bytes(&reencoded, der) {
        return Err(CryptoError::InvalidPublicKey(
            "non-canonical DER SubjectPublicKeyInfo".into(),
        ));
    }
    let algorithm = super::x509::signing_alg_from_spki(&spki).map_err(|error| match error {
        CryptoError::UnsupportedCertificateAlgorithm(oid) => CryptoError::UnsupportedSignatureAlgorithm(oid),
        CryptoError::InvalidCertificate(message) => CryptoError::InvalidPublicKey(message),
        error => error,
    })?;
    Ok((spki, algorithm))
}

/// The signing profile of the key in a canonical DER SubjectPublicKeyInfo, read from its
/// `AlgorithmIdentifier`. The key itself is not parsed or validated; use
/// [`PublicKey::from_spki_der`] for that.
pub(crate) fn signing_alg_from_spki_der(der: &[u8]) -> Result<SigningAlg, CryptoError> {
    parse_spki(der).map(|(_, algorithm)| algorithm)
}

enum PublicKeyBackend {
    MlDsa(super::mldsa::PublicKey),
    Rsa(super::rsa::PublicKey),
    Ecdsa(super::ecdsa::PublicKey),
}

/// A backend-independent public key for verifying supported signature algorithms.
// TODO don't need both this and [crate::x509::SubjectPublicKey]
pub struct PublicKey {
    algorithm: SigningAlg,
    backend: PublicKeyBackend,
    spki_der: Vec<u8>,
}

impl PublicKey {
    /// The canonical DER `SubjectPublicKeyInfo` this key was parsed from.
    pub fn spki_der(&self) -> &[u8] {
        &self.spki_der
    }

    /// Parse exactly one canonical DER SubjectPublicKeyInfo.
    pub fn from_spki_der(der: &[u8]) -> Result<Self, CryptoError> {
        let (spki, algorithm) = parse_spki(der)?;
        let backend = match algorithm {
            SigningAlg::MlDsa44 | SigningAlg::MlDsa65 | SigningAlg::MlDsa87 => {
                let bytes = spki.subject_public_key.as_bytes().ok_or_else(|| {
                    CryptoError::InvalidPublicKey("ML-DSA key BIT STRING is not octet-aligned".into())
                })?;
                PublicKeyBackend::MlDsa(super::mldsa::PublicKey::from_bytes(algorithm, bytes)?)
            }
            SigningAlg::RsaPss(_) => PublicKeyBackend::Rsa(super::rsa::PublicKey::from_spki_der(der)?),
            SigningAlg::Ecdsa(_) => PublicKeyBackend::Ecdsa(super::ecdsa::PublicKey::from_spki_der(algorithm, der)?),
        };
        Ok(Self {
            algorithm,
            backend,
            spki_der: der.to_vec(),
        })
    }

    /// Verify a message using a DER `AlgorithmIdentifier` and a raw signature value.
    pub fn verify(&self, algorithm_identifier_der: &[u8], message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let algorithm_identifier = <AlgorithmIdentifierOwned as der::Decode>::from_der(algorithm_identifier_der)
            .map_err(|error| CryptoError::InvalidAlgorithmParameters(error.to_string()))?;
        let reencoded = <AlgorithmIdentifierOwned as der::Encode>::to_der(&algorithm_identifier)
            .map_err(|error| CryptoError::InvalidAlgorithmParameters(error.to_string()))?;
        if !ct::ct_eq_bytes(&reencoded, algorithm_identifier_der) {
            return Err(CryptoError::InvalidAlgorithmParameters(
                "non-canonical DER AlgorithmIdentifier".into(),
            ));
        }

        let oid = algorithm_identifier.oid.to_string();
        match oid.as_str() {
            "2.16.840.1.101.3.4.3.17" => {
                self.verify_mldsa(SigningAlg::MlDsa44, message, signature, &algorithm_identifier)
            }
            "2.16.840.1.101.3.4.3.18" => {
                self.verify_mldsa(SigningAlg::MlDsa65, message, signature, &algorithm_identifier)
            }
            "2.16.840.1.101.3.4.3.19" => {
                self.verify_mldsa(SigningAlg::MlDsa87, message, signature, &algorithm_identifier)
            }
            RSA_PSS_OID => self.verify_rsa_pss(&algorithm_identifier, message, signature),
            "1.2.840.10045.4.3.2" => self.verify_ecdsa(SignatureHash::Sha256, message, signature, &algorithm_identifier),
            "1.2.840.10045.4.3.3" => self.verify_ecdsa(SignatureHash::Sha384, message, signature, &algorithm_identifier),
            "1.2.840.10045.4.3.4" => self.verify_ecdsa(SignatureHash::Sha512, message, signature, &algorithm_identifier),
            _ => Err(CryptoError::UnsupportedSignatureAlgorithm(oid)),
        }
    }

    fn verify_mldsa(
        &self,
        signature_algorithm: SigningAlg,
        message: &[u8],
        signature: &[u8],
        algorithm_identifier: &AlgorithmIdentifierOwned,
    ) -> Result<(), CryptoError> {
        if algorithm_identifier.parameters.is_some() {
            return Err(CryptoError::InvalidAlgorithmParameters(
                "ML-DSA signature parameters must be absent".into(),
            ));
        }
        if self.algorithm != signature_algorithm {
            return Err(CryptoError::SignatureAlgorithmKeyMismatch);
        }
        match &self.backend {
            PublicKeyBackend::MlDsa(key) => key.verify(message, signature),
            PublicKeyBackend::Rsa(_) | PublicKeyBackend::Ecdsa(_) => Err(CryptoError::SignatureAlgorithmKeyMismatch),
        }
    }

    fn verify_rsa_pss(
        &self,
        algorithm_identifier: &AlgorithmIdentifierOwned,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        let SigningAlg::RsaPss(_) = self.algorithm else {
            return Err(CryptoError::SignatureAlgorithmKeyMismatch);
        };
        let parameters = algorithm_identifier
            .parameters
            .as_ref()
            .ok_or_else(|| CryptoError::InvalidAlgorithmParameters("RSA-PSS parameters are required".into()))?;
        let parameters_der = <der::Any as der::Encode>::to_der(parameters)
            .map_err(|error| CryptoError::InvalidAlgorithmParameters(error.to_string()))?;
        let (digest, salt_len) = parse_rsa_pss_parameters(&parameters_der)?;
        match &self.backend {
            PublicKeyBackend::Rsa(key) => key.verify_pss(digest, salt_len, message, signature),
            PublicKeyBackend::MlDsa(_) | PublicKeyBackend::Ecdsa(_) => Err(CryptoError::SignatureAlgorithmKeyMismatch),
        }
    }

    fn verify_ecdsa(
        &self,
        hash: SignatureHash,
        message: &[u8],
        signature: &[u8],
        algorithm_identifier: &AlgorithmIdentifierOwned,
    ) -> Result<(), CryptoError> {
        if algorithm_identifier.parameters.is_some() {
            return Err(CryptoError::InvalidAlgorithmParameters(
                "ECDSA signature parameters must be absent".into(),
            ));
        }
        match &self.backend {
            PublicKeyBackend::Ecdsa(key) => key.verify(hash, message, signature),
            PublicKeyBackend::MlDsa(_) | PublicKeyBackend::Rsa(_) => Err(CryptoError::SignatureAlgorithmKeyMismatch),
        }
    }
}

/// The hash that a signature `AlgorithmIdentifier` names: that of an ECDSA algorithm, or the
/// `hashAlgorithm` of RSA-PSS parameters. `None` for an algorithm that names none, such as ML-DSA,
/// or that [`PublicKey::verify`] would not accept.
pub(crate) fn signature_hash_algorithm(algorithm_identifier_der: &[u8]) -> Option<DigestAlgorithm> {
    let identifier = <AlgorithmIdentifierOwned as der::Decode>::from_der(algorithm_identifier_der).ok()?;
    match identifier.oid.to_string().as_str() {
        "1.2.840.10045.4.3.2" => Some(DigestAlgorithm::Sha256),
        "1.2.840.10045.4.3.3" => Some(DigestAlgorithm::Sha384),
        "1.2.840.10045.4.3.4" => Some(DigestAlgorithm::Sha512),
        RSA_PSS_OID => {
            let parameters_der = <der::Any as der::Encode>::to_der(identifier.parameters.as_ref()?).ok()?;
            parse_rsa_pss_parameters(&parameters_der).ok().map(|(digest, _)| digest)
        }
        _ => None,
    }
}

fn parse_rsa_pss_parameters(der: &[u8]) -> Result<(DigestAlgorithm, usize), CryptoError> {
    let (parameters, remainder) = codecs::der::decode_with_remainder::<RsaPssParameters>(der)
        .map_err(|error| CryptoError::InvalidAlgorithmParameters(error.to_string()))?;
    let encoded =
        codecs::der::encode(&parameters).map_err(|error| CryptoError::InvalidAlgorithmParameters(error.to_string()))?;
    if !remainder.is_empty() || !ct::ct_eq_bytes(&encoded, der) {
        return Err(CryptoError::InvalidAlgorithmParameters(
            "RSA-PSS parameters are not canonical DER".into(),
        ));
    }

    let hash_algorithm = parameters
        .hash_algorithm
        .as_ref()
        .ok_or_else(|| CryptoError::UnsupportedSignatureAlgorithm("RSA-PSS default SHA-1 digest".into()))?;
    let digest = parse_hash_algorithm(hash_algorithm)?;

    let mask_gen_algorithm = parameters.mask_gen_algorithm.as_ref().ok_or_else(|| {
        CryptoError::UnsupportedSignatureAlgorithm("RSA-PSS default MGF1-SHA-1 mask generator".into())
    })?;
    if mask_gen_algorithm.algorithm.to_string() != MGF1_OID {
        return Err(CryptoError::UnsupportedSignatureAlgorithm(
            mask_gen_algorithm.algorithm.to_string(),
        ));
    }
    let mask_gen_parameters = mask_gen_algorithm
        .parameters
        .as_ref()
        .ok_or_else(|| CryptoError::InvalidAlgorithmParameters("MGF1 requires a hash AlgorithmIdentifier".into()))?;
    let (mask_hash_algorithm, remainder) =
        codecs::der::decode_with_remainder::<AlgorithmIdentifier>(mask_gen_parameters.as_bytes())
            .map_err(|error| CryptoError::InvalidAlgorithmParameters(error.to_string()))?;
    let encoded = codecs::der::encode(&mask_hash_algorithm)
        .map_err(|error| CryptoError::InvalidAlgorithmParameters(error.to_string()))?;
    if !remainder.is_empty() || !ct::ct_eq_bytes(&encoded, mask_gen_parameters.as_bytes()) {
        return Err(CryptoError::InvalidAlgorithmParameters(
            "MGF1 hash parameters are not canonical DER".into(),
        ));
    }
    let mask_digest = parse_hash_algorithm(&mask_hash_algorithm)?;
    if mask_digest != digest {
        return Err(CryptoError::UnsupportedSignatureAlgorithm(
            "RSA-PSS with different message and MGF1 digests".into(),
        ));
    }

    if parameters
        .salt_length
        .as_ref()
        .is_some_and(|length| length == &Integer::from(20))
    {
        return Err(CryptoError::InvalidAlgorithmParameters(
            "the default RSA-PSS salt length must be omitted".into(),
        ));
    }
    let salt_length = parameters
        .salt_length
        .unwrap_or_else(|| Integer::from(20))
        .to_string()
        .parse::<usize>()
        .map_err(|_| CryptoError::InvalidAlgorithmParameters("invalid RSA-PSS salt length".into()))?;
    if parameters
        .trailer_field
        .as_ref()
        .is_some_and(|field| field == &Integer::from(1))
    {
        return Err(CryptoError::InvalidAlgorithmParameters(
            "the default RSA-PSS trailer field must be omitted".into(),
        ));
    }
    if parameters.trailer_field.is_some_and(|field| field != Integer::from(1)) {
        return Err(CryptoError::UnsupportedSignatureAlgorithm(
            "RSA-PSS trailer field other than 1".into(),
        ));
    }
    Ok((digest, salt_length))
}

fn parse_hash_algorithm(algorithm: &AlgorithmIdentifier) -> Result<DigestAlgorithm, CryptoError> {
    let oid = algorithm.algorithm.to_string();
    if let Some(parameters) = &algorithm.parameters {
        if !ct::ct_eq_bytes(parameters.as_bytes(), &[0x05, 0x00]) {
            return Err(CryptoError::InvalidAlgorithmParameters(format!(
                "unsupported parameters for hash algorithm {oid}"
            )));
        }
    }
    match DigestAlgorithm::from_oid(&oid) {
        Some(digest) => Ok(digest),
        None if oid == SHA1_OID => Err(CryptoError::UnsupportedSignatureAlgorithm("SHA-1".into())),
        None => Err(CryptoError::UnsupportedSignatureAlgorithm(oid)),
    }
}
