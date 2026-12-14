use std::fmt;
use crate::crypto::CryptoError;
use crate::formats::pkixattest_cms::asn1;
use crate::formats::pkixattest_cms::parser::UnrecognizedItem;

/// An error from building, signing, encoding or decoding CMS-based PKIX Evidence
/// (draft-ietf-rats-pkix-key-attestation, `cms` branch).
///
/// A variant exists only where a caller would act differently on it; the detail (what was wrong
/// and where) is in the message. Tests that must tell two failures of one variant apart match a
/// substring of its message.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PkixAttestError {
    /// A builder or signing call was given input that cannot be used, for example a duplicate
    /// claim, an invalid claim value, a key that does not match its certificate, or an empty key
    /// ID. The caller fixes the input.
    InvalidInput(String),

    /// A claim type that the registry does not know. The caller may skip the claim.
    ClaimTypeUnknown(String),

    /// Received Evidence is not valid DER, is not canonical DER, has trailing data, or contains a
    /// certificate that does not parse. The input is corrupt.
    InvalidEncoding(String),

    /// Received Evidence is well-formed, but violates a requirement of the draft.
    ProfileViolation(String),

    /// Evidence contains an element or claim that this decoding does not recognize and was asked
    /// to reject.
    Unrecognized(UnrecognizedItem),

    // Phase 2: no code produces `Incomplete` or `Signer` until `sign()` exists.

    /// The Evidence cannot be encoded while a registered signer is still waiting for its
    /// signature. Attach the missing signature made elsewhere, for example in an offboard HSM.
    Incomplete(String),

    /// A local signer failed, or returned an empty signature.
    Signer(String),
}

/// Constructors for the messages that more than one place raises, so that each text exists once.
/// Each is a [`PkixAttestError::InvalidInput`], except `claim_type_unknown` and `profile_violation`,
/// which are the variant they are named for.
impl PkixAttestError {
    pub(crate) fn duplicate_not_allowed() -> Self {
        Self::InvalidInput("This element or claim type is already present, and duplicates are not allowed.".into())
    }

    pub(crate) fn claim_element_mismatch() -> Self {
        Self::InvalidInput("The claim cannot belong to this element type.".into())
    }

    pub(crate) fn element_type_unknown() -> Self {
        Self::InvalidInput("The element type is not known; its configuration may need to be loaded first.".into())
    }

    pub(crate) fn claim_type_unknown() -> Self {
        Self::ClaimTypeUnknown("The claim type is not known; its configuration may need to be loaded first.".into())
    }

    pub(crate) fn invalid_claim_value() -> Self {
        Self::InvalidInput("The claim value is not valid for its claim type.".into())
    }

    pub(crate) fn invalid_der_value() -> Self {
        Self::InvalidInput("The value is not a single, well-formed DER encoding.".into())
    }

    pub(crate) fn invalid_object_identifier() -> Self {
        Self::InvalidInput("The element or claim type is not a valid object identifier.".into())
    }

    pub(crate) fn empty_element() -> Self {
        Self::InvalidInput("An element must contain at least one claim.".into())
    }

    pub(crate) fn payload_encoding() -> Self {
        Self::InvalidInput("Failed to DER-encode the Evidence payload.".into())
    }

    pub(crate) fn evidence_encoding() -> Self {
        Self::InvalidInput("Failed to DER-encode the Evidence.".into())
    }

    pub(crate) fn no_reported_elements() -> Self {
        Self::InvalidInput("The Evidence must contain at least one element.".into())
    }

    pub(crate) fn missing_claim_value() -> Self {
        Self::InvalidInput("The claim requires a value, but none was given.".into())
    }

    pub(crate) fn empty_key_id() -> Self {
        Self::InvalidInput("The key ID must not be empty.".into())
    }

    pub(crate) fn signer_key_mismatch() -> Self {
        Self::InvalidInput("The signing key does not match the AK's SubjectPublicKeyInfo.".into())
    }

    /// A cryptographic failure while checking a builder's or signer's input.
    pub(crate) fn crypto_input(error: CryptoError) -> Self {
        Self::InvalidInput(format!("A cryptographic operation failed: {error}."))
    }

    /// A requirement of the draft that decoded Evidence violates.
    pub(crate) fn profile_violation(error: asn1::EvidenceValidationError) -> Self {
        Self::ProfileViolation(format!("invalid PKIX Evidence: {error:?}"))
    }
}

/// The error of the builder: [`asn1::EvidenceValidationError`] is rendered as an
/// [`PkixAttestError::InvalidInput`]. Decoding renders it as a
/// [`PkixAttestError::ProfileViolation`] instead.
impl From<asn1::EvidenceValidationError> for PkixAttestError {
    fn from(error: asn1::EvidenceValidationError) -> Self {
        use asn1::EvidenceValidationError as Validation;
        let message = match error {
            Validation::NoReportedElements => "The Evidence must contain at least one element.",
            Validation::EmptyElement => "An element must contain at least one claim.",
            Validation::InvalidObjectIdentifier => "The element or claim type is not a valid object identifier.",
            Validation::InvalidClaimValue => "The claim value is not valid for its claim type.",
            Validation::ClaimElementMismatch => "The claim cannot belong to this element type.",
            Validation::InvalidFipsLevel => "The FIPS 140 level must be between 1 and 4.",
            Validation::InvalidCcEalLevel => "The Common Criteria EAL level must be one of EAL1 to EAL7.",
            Validation::ContradictoryDeviceBound => {
                "A device-bound key cannot also be non-local, extractable, or not never-extractable."
            }
            Validation::MissingKeyIdentifier => "Mandatory claim \"key_identifier\" is missing.",
            Validation::DuplicateKeyIdentifier => {
                "Two key elements have the same identifier; each \"key_identifier\" must be unique."
            }
            Validation::DuplicateElement | Validation::DuplicateClaim => {
                "This element or claim type is already present, and duplicates are not allowed."
            }
            other => return Self::InvalidInput(format!("The Evidence failed validation: {other:?}.")),
        };
        Self::InvalidInput(message.to_string())
    }
}

impl fmt::Display for PkixAttestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(message)
            | Self::ClaimTypeUnknown(message)
            | Self::InvalidEncoding(message)
            | Self::ProfileViolation(message)
            | Self::Incomplete(message)
            | Self::Signer(message) => formatter.write_str(message),
            Self::Unrecognized(item) => write!(formatter, "unrecognized {item}"),
        }
    }
}

impl std::error::Error for PkixAttestError {}
