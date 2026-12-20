//! # Verifier
//!
//! The `verifier` module provides building blocks for building a Verifier according to the following general architecture diagram.
//! Specifically, it contains APIs for parsing Evidence in a standardized format, evaluating it against a given Appraisal Policy, and producing an Attestation Result.
//! The Appraisal Policy can include a range of different types of information, including the cryptographic Trust Anchors to use for evaluating the signatures on Evidence, as well as Reference Values against which to evaluate the claims.
//!
//!
//! ~~~text
//! +-----------------------------+
//! |  Attester (HSM)             |
//! |                             |
//! |      +------------------+   |
//! |      | Target           |   |
//! |      | Environment      |   |
//! |      | (Elements &      |   |
//! |      |  values)         |   |
//! |      +-------+----------+   |
//! |              |              |
//! |              | Collect      |
//! |              | Claims(3)    |
//! |              v              |
//! |      +------------------+   |
//! |      | Attesting        |   |
//! |      | Environment      |   |
//! |      +--------+---------+   |
//! |            ^  |             |
//! |            |  |             |
//! +------------+--+-------------+
//!              |  |
//!  Attestation |  |   Evidence(4)
//!  Request(2)  |  |
//!              |  v
//!      +----------------+   Nonce(1)  +------------+
//!      |                |<------------|            |
//!      |    Presenter   |             |  Verifier  |
//!      |                |------------>|            |
//!      +----------------+ Evidence(5) +------------+
//!                                       ^       |
//!                                       |       |
//!                                  Appraisal    |
//!                                  Policy       |
//!                                               V
//!                                           Attestation
//!                                           Result
//! ~~~
//!
//! [`verify`] verifies decoded Evidence of any format, as from [`decode_as`](crate::formats::decode_as). A Verifier
//! that knows the format can instead call the format's own type, for PKIX Evidence
//! [`PkixEvidence::verify`](crate::formats::pkixevidence::PkixEvidence::verify) (see
//! [`crate::formats::pkixevidence`]). Verification checks
//! signatures, signer identity, AK certificate key usage and EKU, and certification paths. It does not evaluate
//! nonces or appraise claims, and does not check revocation (CRL or OCSP). [`pinned_key`] and [`add_distinct`] help
//! build the trust that verification takes.
//!
//! The `id-kp-attestationKey` EKU is still a placeholder OID (see [`crate::formats::pkixevidence`]), which limits
//! interoperability until the draft assigns it.
//!
//! ```
//! use attest::crypto::x509::TrustedKeysAndCerts;
//! use attest::formats::pkixevidence::PkixEvidence;
//! use attest::verifier::pinned_key;
//! # use attest::crypto::ak::AkSigner;
//! # use attest::formats::pkixevidence::PkixEvidenceBuilder;
//! # use attest::{Signer, SigningAlg, SigningKey};
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let ak = SigningKey::generate(SigningAlg::Ecdsa(256))?;
//! # let spki = ak.subject_public_key_info_der()?;
//! # let mut builder = PkixEvidenceBuilder::from_json_with_types(r#"{"key":[{"key_identifier":"k1"}]}"#, None, None)?;
//! # builder.add_signer(AkSigner::from_spki(spki.clone()).with_key(&ak))?;
//! # let received = builder.sign()?.to_der()?;
//! # let time = 0;
//! let ak_keys = [pinned_key(&spki)?];
//! let trust = TrustedKeysAndCerts { ak_keys: &ak_keys, ak_certificates: &[], trust_anchors: &[] };
//! let verified = PkixEvidence::from_der(&received, None, None)?
//!     .verify(&trust, None, None, time)
//!     .map_err(|failed| format!("{:?}", failed.report))?;
//! // The "key" element, and "transaction", which holds the time that signing added.
//! assert_eq!(verified.elements().len(), 2);
//! # Ok(())
//! # }
//! ```

use bouncycastle_utils::ct;

use crate::crypto::x509::{public_key_spki_der, Certificate, SubjectPublicKey, TrustedKeysAndCerts};
use crate::crypto::{CryptoError, PublicKey};
pub use crate::crypto::key_resolver::{KeyIdResolver, ResolvedKey};
#[cfg(feature = "allow_lenient_parsing")]
pub use crate::formats::ParsingMode;
use crate::formats::pkixevidence::{EkTrust, PkixEvidence, VerificationReport, Verified};
use crate::formats::{AttestationData, FormatError};

/// What [`verify`] found, by format.
pub enum Outcome<'a> {
    /// The verified Evidence, which holds its report, or the report of the failed attempt.
    PkixEvidence(Result<PkixEvidence<'a, Verified>, VerificationReport>),
}

impl Outcome<'_> {
    pub fn passed(&self) -> bool {
        match self {
            Self::PkixEvidence(result) => result.is_ok(),
        }
    }

    /// The format's verification report, as pretty JSON.
    pub fn report_json(&self) -> Result<String, serde_json::Error> {
        match self {
            Self::PkixEvidence(Ok(evidence)) => serde_json::to_string_pretty(evidence.report()),
            Self::PkixEvidence(Err(report)) => serde_json::to_string_pretty(report),
        }
    }

    /// The verified Evidence as JSON; `None` if it did not pass.
    pub fn verified_json(&self) -> Option<Result<String, FormatError>> {
        match self {
            Self::PkixEvidence(result) => result.as_ref().ok().map(|evidence| evidence.to_json()),
        }
    }
}

/// Verifies `data` against the trust given, at `time` (Unix seconds). `ek_trust` is for countersignatures.
///
/// `None` if `data` has nothing to verify: only signed Evidence does.
pub fn verify<'a>(
    data: &AttestationData<'a>,
    trust: &TrustedKeysAndCerts<'_>,
    resolver: Option<&KeyIdResolver>,
    ek_trust: Option<&EkTrust<'_>>,
    time: u64,
) -> Option<Outcome<'a>> {
    match data {
        AttestationData::SignedPkixEvidence(evidence) => Some(Outcome::PkixEvidence(
            evidence.clone().verify(trust, resolver, ek_trust, time).map_err(|failed| failed.report),
        )),
        AttestationData::PkixEvidence(_) => None,
    }
}

/// Parses a bare public key to pin (DER `SubjectPublicKeyInfo` or PEM `PUBLIC KEY`; certificates are rejected), for
/// [`TrustedKeysAndCerts::ak_keys`](crate::crypto::x509::TrustedKeysAndCerts) or
/// [`EkTrust::ek_keys`](crate::formats::pkixevidence::EkTrust::ek_keys).
pub fn pinned_key(key: &[u8]) -> Result<SubjectPublicKey, CryptoError> {
    let spki_der = public_key_spki_der(key)?;
    let public_key = PublicKey::from_spki_der(&spki_der)?;
    Ok(SubjectPublicKey { spki_der, public_key })
}

/// Adds those of `certificates` that are not in `list` yet. Verification tries a limited number of certificates for a
/// key ID, so a list given to it should not repeat them.
pub fn add_distinct(list: &mut Vec<Certificate>, certificates: Vec<Certificate>) {
    for certificate in certificates {
        // Compared against every certificate, rather than stopping at the first match.
        if !list.iter().fold(false, |found, existing| found | ct::ct_eq_bytes(existing.der(), certificate.der())) {
            list.push(certificate);
        }
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
