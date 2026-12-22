//! Resolving a key ID to the Attestation Key (AK) that it names, out of band.
//!
//! Evidence can identify its signer by a key ID alone, with neither the key nor a certificate for
//! it. A [`KeyIdResolver`] is the Verifier's own source of AK keys for such Evidence. It is common
//! to every format: nothing here knows about Evidence.

use bouncycastle_utils::ct;
use der::Decode;
use spki::SubjectPublicKeyInfoOwned;

use super::x509::{rfc5280_key_identifier, Certificate};
use super::{digest, DigestAlgorithm, PublicKey};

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

/// The stock key ID resolver, over pinned AK public keys.
///
/// A key ID resolves to the key that it was explicitly mapped to with [`Self::with_mapping`], and
/// otherwise to the pinned key from which it is derived: by RFC 5280 section 4.2.1.2 method (1), or
/// by method 1, 2 or 3 of RFC 7093 section 2. Any other key ID resolves to nothing. The keys are
/// trusted as given, as uncertified AKs.
///
/// A [`KeyIdResolver`] is a closure, so give the verifier one that calls [`Self::resolve`]:
///
/// ```
/// # use attest::crypto::key_resolver::{KeyIdResolver, PinnedKeyResolver};
/// # use attest::crypto::PublicKey;
/// # use attest::{Signer, SigningAlg, SigningKey};
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let key = SigningKey::generate(SigningAlg::Ecdsa(256))?;
/// let ak = PublicKey::from_spki_der(&key.subject_public_key_info_der()?)?;
/// let pinned = PinnedKeyResolver::new(&[ak]);
/// let resolve = move |key_id: &[u8]| pinned.resolve(key_id);
/// let resolver: &KeyIdResolver = &resolve;
/// assert!(resolver(b"some other key").is_none());
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct PinnedKeyResolver {
    /// Each explicitly mapped key ID, with the SPKI of its key.
    mapped: Vec<(Vec<u8>, Vec<u8>)>,
    /// Each key ID derived from a pinned key, with the SPKI of that key.
    derived: Vec<(Vec<u8>, Vec<u8>)>,
}

impl PinnedKeyResolver {
    /// A resolver that finds each of `keys` by the key IDs derived from it.
    pub fn new(keys: &[PublicKey]) -> Self {
        let mut derived = Vec::new();
        for key in keys {
            derived.extend(derived_key_ids(key.spki_der()).map(|key_id| (key_id, key.spki_der().to_vec())));
        }
        Self { mapped: Vec::new(), derived }
    }

    /// Also resolves `key_id` to `key`: for a key ID that is not derived from its key.
    pub fn with_mapping(mut self, key_id: &[u8], key: &PublicKey) -> Self {
        self.mapped.push((key_id.to_vec(), key.spki_der().to_vec()));
        self
    }

    /// The AK for `key_id`, as a [`KeyIdResolver`] returns it.
    pub fn resolve(&self, key_id: &[u8]) -> Option<ResolvedKey> {
        // Every entry is compared, rather than stopping at the first match.
        let mut found = None;
        for (candidate, spki_der) in self.mapped.iter().chain(&self.derived) {
            if ct::ct_eq_bytes(candidate, key_id) {
                found.get_or_insert(spki_der);
            }
        }
        found.map(|spki_der| ResolvedKey::Uncertified(spki_der.clone()))
    }
}

/// The key IDs of the DER `SubjectPublicKeyInfo` of a [`PublicKey`]: RFC 5280's method (1), then
/// the leftmost 160 bits of the SHA-256, SHA-384 and SHA-512 hashes of the `subjectPublicKey` bits
/// (RFC 7093 methods 1 to 3).
fn derived_key_ids(spki_der: &[u8]) -> [Vec<u8>; 4] {
    const PARSED: &str = "a PublicKey holds a SubjectPublicKeyInfo that has been parsed";
    let spki = SubjectPublicKeyInfoOwned::from_der(spki_der).expect(PARSED);
    let truncated = |algorithm| {
        let mut key_id = digest(algorithm, spki.subject_public_key.raw_bytes());
        key_id.truncate(20);
        key_id
    };
    [
        rfc5280_key_identifier(spki_der).expect(PARSED),
        truncated(DigestAlgorithm::Sha256),
        truncated(DigestAlgorithm::Sha384),
        truncated(DigestAlgorithm::Sha512),
    ]
}
