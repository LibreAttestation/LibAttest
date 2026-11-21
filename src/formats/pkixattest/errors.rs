use std::fmt;
use crate::crypto::CryptoError;
use crate::formats::pkixattest::asn1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PkixAttestError {
    /// The library does not support the thing you requested.
    NotImplemented,

    /// The Element or Claim type that you attempted to add already exists and duplicates are not allowed.
    DuplicateNotAllowed,

    /// A Claim config's canonical or alternate name conflicts with another known Claim name.
    DuplicateClaimName,

    #[deprecated(note = "use ClaimElementMismatch")]
    AttributeEntityMismatch,

    /// An Claim was attempted to be added to an Element type to which it cannot belong.
    ClaimElementMismatch,

    #[deprecated(note = "use ElementTypeUnknown")]
    EntityTypeUnknown,

    /// The provided element type is not known; its configuration may need to be loaded first.
    ElementTypeUnknown,

    #[deprecated(note = "use ClaimTypeUnknown")]
    AttributeTypeUnknown,

    /// The provided Claim is not in the list of known Claims, perhaps you need to load its config first?
    ClaimTypeUnknown,

    /// A claim has no value, or its DER does not match the type registered for its OID.
    MissingClaimValue,
    InvalidClaimValue,
    InvalidDerValue,
    InvalidObjectIdentifier,
    InvalidFipsLevel,
    InvalidCcEalLevel,
    ContradictoryDeviceBound,
    EmptyElement,
    NoReportedElements,
    MissingKeyIdentifier,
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

    /// An error from the cryptographic layer while creating or validating a signature.
    Crypto(CryptoError),

    /// Some other error occured, description contained inside.
    OtherError(String),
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
        match self {
            Self::MultipleAKCertificateDNsMustMatch => formatter.write_str(
                "the subjects of all AK certificates included in the evidence must match (MultipleAKCertificateDNsMustMatch)",
            ),
            Self::TbsEncoding => formatter.write_str("failed to DER-encode TBS evidence"),
            Self::EvidenceEncoding => formatter.write_str("failed to DER-encode evidence"),
            Self::InvalidCertificate => formatter.write_str("invalid or non-canonical DER certificate"),
            Self::EmptyKeyId => formatter.write_str("the key ID must not be empty"),
            Self::EmptySignature => formatter.write_str("signer returned an empty signature"),
            Self::EvidenceValidation(error) => write!(formatter, "invalid evidence: {error:?}"),
            Self::Crypto(error) => write!(formatter, "{error}"),
            Self::OtherError(description) => formatter.write_str(description),
            other => write!(formatter, "{other:?}"),
        }
    }
}

impl std::error::Error for PkixAttestError {}
