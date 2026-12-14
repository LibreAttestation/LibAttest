//! Resolving a key ID to the Attestation Key (AK) that it names, out of band.
//!
//! Evidence can identify its signer by a key ID alone, with neither the key nor a certificate for
//! it. A [`KeyIdResolver`] is the Verifier's own source of AK keys for such Evidence. It is common
//! to every format: nothing here knows about Evidence.

use super::x509::Certificate;

/// Looks up the AK for a key ID, which is the raw bytes of the identifier in the Evidence; how to
/// interpret them is up to the resolver. `None` means that no key was found for the key ID.
///
/// # 🚨 Security Considerations 🚨
///
/// * **Whatever the resolver returns is trusted unconditionally as a trust anchor.** The
///   resolver is the Verifier's out-of-band source of AK keys: no path building or validation is
///   performed, and the key usage and extended key usage of a returned certificate are not
///   checked. The resolver is therefore the place to enforce your own policy, for example looking
///   the key ID up in a database of enrolled devices. Never return a key merely because the
///   Evidence asked for it.
/// * The key ID is attacker-controlled input; treat it as untrusted data when looking it up. A
///   lookup that compares key IDs should use `bouncycastle_utils::ct::ct_eq_bytes`.
pub type KeyIdResolver = dyn Fn(&[u8]) -> Option<ResolvedKey> + Send + Sync;

/// The AK for a key ID. Either variant is trusted as-is; see [`KeyIdResolver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedKey {
    /// An uncertified AK, as its DER SubjectPublicKeyInfo: the signer is uncertified.
    Uncertified(Vec<u8>),
    /// A certified AK whose certificate is not in the Evidence: the signer is certified. The
    /// certificate is not path-validated.
    Certified(Certificate),
}
