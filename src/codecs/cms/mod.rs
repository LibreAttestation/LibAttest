//! Generic CMS (RFC 5652) parts that are not specific to any attestation format.

use crate::crypto::{signing_alg_from_spki_der, DigestAlgorithm, SigningAlg};

/// The content digest that goes in a `SignerInfo` with a signature by the key in `spki_der` (a DER
/// `SubjectPublicKeyInfo`). `None` for a key that LibAttest does not support.
///
/// RFC 5652 pairs no digest with any key, so the choice comes from elsewhere:
///
/// - **ECDSA:** the curve's, as RFC 5753 section 8 recommends: SHA-256 for P-224 and P-256, SHA-384
///   for P-384, and SHA-512 for P-521.
/// - **ML-DSA:** SHA-512, which RFC 9882 section 3.3 requires implementations to support, and which
///   suits every parameter set.
/// - **RSA-PSS:** by modulus size ([`DigestAlgorithm::for_rsa_pss_signing`]). **The thresholds are
///   LibAttest's own.** RFC 4056 section 3 only requires the digest to be the one in the
///   signature's PSS parameters.
///
/// It takes the key and not a signer, because the digest is needed before an external signature is
/// made. It reads the algorithm from the SPKI's `AlgorithmIdentifier` and does not parse the key,
/// which costs a lot of stack (about 19 KB for ECDSA and 34 KB for ML-DSA).
pub(crate) fn digest_algorithm_for(spki_der: &[u8]) -> Option<DigestAlgorithm> {
    match signing_alg_from_spki_der(spki_der).ok()? {
        SigningAlg::Ecdsa(224 | 256) => Some(DigestAlgorithm::Sha256),
        SigningAlg::RsaPss(bits) => Some(DigestAlgorithm::for_rsa_pss_signing(bits.into())),
        SigningAlg::Ecdsa(384) => Some(DigestAlgorithm::Sha384),
        SigningAlg::Ecdsa(521) | SigningAlg::MlDsa44 | SigningAlg::MlDsa65 | SigningAlg::MlDsa87 => {
            Some(DigestAlgorithm::Sha512)
        }
        SigningAlg::Ecdsa(_) => None,
    }
}
