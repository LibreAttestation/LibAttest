//! Generic CMS (RFC 5652) parts that are not specific to any attestation format.
//!
//! `checks.rs`, next to this file, is not a module of the library. It holds the checks of CMS output against the
//! independent RustCrypto `cms` crate, and integration tests include it with `#[path]`.

use crate::crypto::{DigestAlgorithm, PublicKey, SigningAlg};

/// The content digest that goes in a `SignerInfo` with a signature by the key in `spki_der` (a DER
/// `SubjectPublicKeyInfo`): the curve's for ECDSA (P-224 and P-256: SHA-256, P-384: SHA-384, P-521: SHA-512),
/// by modulus size for RSA-PSS ([`DigestAlgorithm::for_rsa_pss_signing`]), and SHA-512 for ML-DSA (RFC 9882). `None` for a key that LibAttest does not support.
///
/// It takes the key and not a signer, because the digest is needed before an external signature is made.
pub(crate) fn digest_algorithm_for(spki_der: &[u8]) -> Option<DigestAlgorithm> {
    match PublicKey::from_spki_der(spki_der).ok()?.algorithm() {
        SigningAlg::Ecdsa(224 | 256) => Some(DigestAlgorithm::Sha256),
        SigningAlg::RsaPss(bits) => Some(DigestAlgorithm::for_rsa_pss_signing(bits.into())),
        SigningAlg::Ecdsa(384) => Some(DigestAlgorithm::Sha384),
        SigningAlg::Ecdsa(521) | SigningAlg::MlDsa44 | SigningAlg::MlDsa65 | SigningAlg::MlDsa87 => {
            Some(DigestAlgorithm::Sha512)
        }
        SigningAlg::Ecdsa(_) => None,
    }
}
