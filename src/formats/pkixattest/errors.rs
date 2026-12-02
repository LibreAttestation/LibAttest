use std::fmt;
use crate::crypto::CryptoError;
use crate::formats::pkixattest::asn1;

/// An error from building, signing or encoding PKIX Evidence (draft-ietf-rats-pkix-key-attestation-08).
///
/// Errors from parsing received Evidence are [`ParseError`](super::ParseError)s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PkixAttestError {
    /// The Element or Claim type that you attempted to add already exists and duplicates are not allowed.
    DuplicateNotAllowed,

    /// A Claim config's canonical or alternate name conflicts with another known Claim name.
    DuplicateClaimName,

    /// An Element config's name conflicts with the name of another known Element type.
    DuplicateElementName,

    /// A Claim was added to an Element type to which it cannot belong.
    ClaimElementMismatch,

    /// The provided element type is not known; its configuration may need to be loaded first.
    ElementTypeUnknown,

    /// The provided Claim is not in the list of known Claims; its configuration may need to be loaded first.
    ClaimTypeUnknown,

    /// A claim that takes a value was given none.
    MissingClaimValue,

    /// A claim's value does not match the type registered for its claim type, or is otherwise invalid
    /// (for example a malformed SubjectPublicKeyInfo).
    InvalidClaimValue,

    /// A value that must be DER is not a single, well-formed DER encoding: the value of a claim
    /// whose type is not registered, or a DER `AlgorithmIdentifier` passed in by a caller.
    InvalidDerValue,

    /// An element or claim type is not a valid object identifier for this format.
    InvalidObjectIdentifier,

    /// The platform's FIPS 140 level claim is not between 1 and 4.
    InvalidFipsLevel,

    /// The platform's Common Criteria EAL claim is not a valid `EAL1`–`EAL7` level, for a scheme
    /// that uses EAL levels.
    InvalidCcEalLevel,

    /// A key element claims `device-bound` together with a claim that contradicts it: not local,
    /// extractable, or not never-extractable.
    ContradictoryDeviceBound,

    /// An element has no claims.
    EmptyElement,

    /// The Evidence has no elements.
    NoReportedElements,

    /// A key element has no `key_identifier` claim, which is mandatory.
    MissingKeyIdentifier,

    /// Two key elements have the same `key_identifier`.
    DuplicateKeyIdentifier,

    /// Every AK leaf certificate included in the Evidence must have the same subject DN (RFC 5280 §7.1 matching).
    MultipleAKCertificateDNsMustMatch,

    /// An evidence structure failed validation for a reason that has no more specific error here,
    /// for example a problem with a signature block.
    EvidenceValidation(asn1::EvidenceValidationError),

    /// Failed to DER-encode the TBS evidence.
    TbsEncoding,

    /// Failed to DER-encode the evidence.
    EvidenceEncoding,

    /// An invalid or non-canonical DER certificate was supplied.
    InvalidCertificate,

    /// A supplied key ID was empty.
    EmptyKeyId,

    /// The signer returned an empty signature.
    EmptySignature,

    /// `add_signer` was given an AK whose SPKI is already the value of an `ak-spki` claim in the
    /// builder, whether from an earlier signer or from a claim added in any other way.
    DuplicateSigner,

    /// `add_signer` was given a key whose public key is not the SPKI of the AK it is for.
    SignerKeyMismatch,

    /// `sign()` was called on a builder with no registered signers.
    NoSigners,

    /// The SPKI names no signer of this Evidence, or a signer that already has its signature.
    UnknownSigner,

    /// The Evidence cannot be encoded while a registered signer is still waiting for its signature.
    PendingSigners,

    /// An error from the cryptographic layer while creating or validating a signature.
    Crypto(CryptoError),
}

impl From<CryptoError> for PkixAttestError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

impl From<asn1::EvidenceValidationError> for PkixAttestError {
    fn from(error: asn1::EvidenceValidationError) -> Self {
        use asn1::EvidenceValidationError as Validation;
        match error {
            Validation::NoReportedElements => Self::NoReportedElements,
            Validation::EmptyElement => Self::EmptyElement,
            Validation::InvalidObjectIdentifier => Self::InvalidObjectIdentifier,
            Validation::InvalidClaimValue => Self::InvalidClaimValue,
            Validation::ClaimElementMismatch => Self::ClaimElementMismatch,
            Validation::InvalidFipsLevel => Self::InvalidFipsLevel,
            Validation::InvalidCcEalLevel => Self::InvalidCcEalLevel,
            Validation::ContradictoryDeviceBound => Self::ContradictoryDeviceBound,
            Validation::MissingKeyIdentifier => Self::MissingKeyIdentifier,
            Validation::DuplicateKeyIdentifier => Self::DuplicateKeyIdentifier,
            Validation::DuplicateElement | Validation::DuplicateClaim => Self::DuplicateNotAllowed,
            other => Self::EvidenceValidation(other),
        }
    }
}

impl fmt::Display for PkixAttestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::DuplicateNotAllowed => "This element or claim type is already present, and duplicates are not allowed.",
            Self::DuplicateClaimName => "The claim name conflicts with the name of another known claim.",
            Self::DuplicateElementName => "The element name conflicts with the name of another known element type.",
            Self::ClaimElementMismatch => "The claim cannot belong to this element type.",
            Self::ElementTypeUnknown => "The element type is not known; its configuration may need to be loaded first.",
            Self::ClaimTypeUnknown => "The claim type is not known; its configuration may need to be loaded first.",
            Self::MissingClaimValue => "The claim requires a value, but none was given.",
            Self::InvalidClaimValue => "The claim value is not valid for its claim type.",
            Self::InvalidDerValue => "The value is not a single, well-formed DER encoding.",
            Self::InvalidObjectIdentifier => "The element or claim type is not a valid object identifier.",
            Self::InvalidFipsLevel => "The FIPS 140 level must be between 1 and 4.",
            Self::InvalidCcEalLevel => "The Common Criteria EAL level must be one of EAL1 to EAL7.",
            Self::ContradictoryDeviceBound => {
                "A device-bound key cannot also be non-local, extractable, or not never-extractable."
            }
            Self::EmptyElement => "An element must contain at least one claim.",
            Self::NoReportedElements => "The Evidence must contain at least one element.",
            Self::MissingKeyIdentifier => "Mandatory claim \"key_identifier\" is missing.",
            Self::DuplicateKeyIdentifier => {
                "Two key elements have the same identifier; each \"key_identifier\" must be unique."
            }
            Self::MultipleAKCertificateDNsMustMatch => {
                "The subjects of all AK certificates included in the Evidence must match."
            }
            Self::EvidenceValidation(error) => return write!(formatter, "The Evidence failed validation: {error:?}."),
            Self::TbsEncoding => "Failed to DER-encode the TBS Evidence.",
            Self::EvidenceEncoding => "Failed to DER-encode the Evidence.",
            Self::InvalidCertificate => "The certificate is invalid or not canonical DER.",
            Self::EmptyKeyId => "The key ID must not be empty.",
            Self::EmptySignature => "The signer returned an empty signature.",
            Self::DuplicateSigner => {
                "The signer's SPKI is already the value of an ak-spki claim in the Evidence."
            }
            Self::SignerKeyMismatch => "The signing key does not match the AK's SubjectPublicKeyInfo.",
            Self::NoSigners => "No signers are registered; call add_signer first.",
            Self::UnknownSigner => "No pending signer of this Evidence has the given AK public key.",
            Self::PendingSigners => "One or more signers have not yet provided a signature.",
            Self::Crypto(error) => return write!(formatter, "A cryptographic operation failed: {error}."),
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for PkixAttestError {}
