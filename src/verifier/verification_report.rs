//! The report that verification produces. It is meant to be common to every Evidence format.

use serde::Serialize;

// TODO(maintainer): `VerificationReport` is generic over its format-specific `details`, but its
// `countersignatures` and `ignored` fields are common to every format and still use two types that
// `formats::pkixevidence` defines, `CountersignatureReport` and `UnrecognizedItem`. So `verifier`
// and `formats::pkixevidence` still depend on each other. Think about whether that is acceptable,
// or whether those two types should move here and be made format-independent.
use crate::formats::pkixevidence::CountersignatureReport;
#[cfg(feature = "allow_lenient_parsing")]
use crate::formats::pkixevidence::errors::UnrecognizedItem;
#[cfg(feature = "allow_lenient_parsing")]
use crate::formats::ParsingMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    /// The success state. All other states represent an error.
    Ok,
    /// The Evidence or the signer's key or certificate is unusable, so the signature could not be
    /// checked properly. Points to a producer bug or corrupted transport.
    Malformed,
    /// The signature could not be checked because this library does not support the signature
    /// algorithm or the signing key's algorithm.
    Unsupported,
    /// The signature fails to verify for this content under the provided signer key.
    /// Points to tampering or a substituted key.
    InvalidSignature,
    /// The signature was partially verified: the signature verifies under the provided signing key,
    /// but the signing key does not chain to a trust anchor. For production uses, this should be
    /// considered equivalent to `InvalidSignature`, but is provided separately for debugging
    /// purposes.
    ValidButUntrusted,
    /// The Evidence is unsigned; it does not have an attached signature, so there is nothing to
    /// check.
    NoSignature,
    /// Only for a countersignature: no EK trust was given, so it was listed and not checked.
    /// Nothing in it is to be believed.
    NotVerified,
}

/// The outcome of verifying the signature of the Evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignatureReport {
    /// The subject DN of the AK certificate. `None` for an uncertified AK, for an AK trusted
    /// because its key is in `ak_keys`, or if no certificate was established.
    pub signer: Option<String>,
    /// The subject DN of the trust anchor that the AK certificate chains to. `None` for a key or
    /// certificate from the key ID resolver, and for a key in `ak_keys`.
    pub trust_anchor: Option<String>,
    pub status: SignatureStatus,
    pub status_msg: Option<String>,
}

/// The outcome of verifying Evidence.
/// The report is split into two parts:
/// * Generic attributes that should apply to all Evidence.
/// * Additional format-specific details represented by the generic parameter `D`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerificationReport<D> {
    /// The verification time, in seconds since the Unix epoch.
    pub verification_time: u64,
    /// The report on the one `SignerInfo`.
    pub signature: SignatureReport,
    /// Every countersignature on the `SignerInfo`, in order of appearance. They never affect
    /// whether the Evidence passes: see [`CountersignatureReport`].
    pub countersignatures: Vec<CountersignatureReport>,

    /// The mode the Evidence was decoded with.
    ///
    /// Only available with the `allow_lenient_parsing` feature. Without it every report is Strict.
    #[cfg(feature = "allow_lenient_parsing")]
    pub parsing_mode: ParsingMode,

    /// What decoding accepted although it was not recognized; see `PkixEvidence::unrecognized`
    /// (PKIX Evidence). It does not stop verification: whether to accept Evidence that has such
    /// items is the caller's policy.
    ///
    /// Only available with the `allow_lenient_parsing` feature.
    #[cfg(feature = "allow_lenient_parsing")]
    pub ignored: Vec<UnrecognizedItem>,

    /// Additional format-specific details; schema of this section will vary by format.
    pub format_specific_details: D,
}
