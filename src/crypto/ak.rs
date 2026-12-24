//! Attestation Keys (AKs): generic utility functionality for keys that sign Evidence, in any
//! attestation format.

use std::borrow::Cow;

use super::x509::Certificate;
use super::{CryptoError, Signer};

/// An Attestation Key: the key that signs the Evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ak {
    /// A certified AK. `chain` holds intermediate CA certificates to carry alongside it.
    Certificate {
        certificate: Certificate,
        chain: Vec<Certificate>,
    },
    /// An uncertified AK, as a DER SubjectPublicKeyInfo.
    Spki(Vec<u8>),
}

impl Ak {
    /// The AK's DER SubjectPublicKeyInfo: borrowed for [`Ak::Spki`]; for [`Ak::Certificate`],
    /// encoded from the parsed certificate, since the certificate type keeps no SPKI bytes to
    /// borrow.
    pub(crate) fn spki_der(&self) -> Result<Cow<'_, [u8]>, CryptoError> {
        match self {
            Ak::Certificate { certificate, .. } => Ok(Cow::Owned(certificate.subject_public_key_info_der()?)),
            Ak::Spki(der) => Ok(Cow::Borrowed(der)),
        }
    }
}

/// One Attestation Key that will sign Evidence, how it is identified, and optionally its private
/// key.
///
/// `'ak` is the lifetime of the private key attached with [`AkSigner::with_key`], if any.
#[derive(Clone)]
pub struct AkSigner<'ak> {
    pub(crate) ak: Ak,
    pub(crate) key_id: Option<Vec<u8>>,
    pub(crate) priv_key: Option<&'ak dyn Signer>,
}

impl std::fmt::Debug for AkSigner<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AkSigner")
            .field("ak", &self.ak)
            .field("key_id", &self.key_id)
            .field("has_key", &self.priv_key.is_some())
            .finish()
    }
}

impl<'ak> AkSigner<'ak> {
    /// A certified AK. `chain` holds intermediate CA certificates to carry with it; don't include
    /// the trust anchor.
    pub fn from_certificate(certificate: Certificate, chain: Vec<Certificate>) -> Self {
        AkSigner { ak: Ak::Certificate { certificate, chain }, key_id: None, priv_key: None }
    }

    /// An uncertified AK, given as its DER SubjectPublicKeyInfo.
    pub fn from_spki(spki_der: Vec<u8>) -> Self {
        AkSigner { ak: Ak::Spki(spki_der), key_id: None, priv_key: None }
    }

    /// The key ID that identifies this signer, instead of one derived from the AK. It must not be
    /// empty; the format's builder checks, and may restrict it further.
    pub fn with_key_id(mut self, key_id: Vec<u8>) -> Self {
        self.key_id = Some(key_id);
        self
    }

    /// Attaches the private key of this AK. The format's builder checks that it matches the AK's
    /// certificate or SPKI.
    pub fn with_key(mut self, key: &'ak dyn Signer) -> Self {
        self.priv_key = Some(key);
        self
    }
}
