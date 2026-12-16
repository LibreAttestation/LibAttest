use std::fmt;
use crate::crypto::CryptoError;
use crate::formats::pkixattest_cms::parser::UnrecognizedItem;

/// An error from building, signing, encoding or decoding CMS-based PKIX Evidence
/// (draft-ietf-rats-pkix-key-attestation, `cms` branch).
///
/// A variant exists only where a caller would act differently on it; the detail is in its payload.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PkixAttestError {
    /// The Evidence breaks a rule of the draft, whether it was received (the input is malformed and is rejected) or
    /// is being built (the caller's input would make it so, and is refused). This includes DER that is corrupt or
    /// not canonical.
    InvalidEvidence(EvidenceValidationError),

    /// An element or claim type that the registry does not know, named by its name or OID: given to the builder,
    /// or found by a Strict decoder. The caller may skip it, or register the type.
    UnknownType(String),

    /// A type given to [`KnownElementTypes::add`](super::KnownElementTypes::add) or
    /// [`KnownClaimTypes::add`](super::KnownClaimTypes::add) has a name that another known type already has.
    RegistryConflict(String),

    // Phase 2: no code produces `Incomplete` until `sign()` exists.

    /// The Evidence cannot be encoded while a registered signer is still waiting for its
    /// signature. Attach the missing signature made elsewhere, for example in an offboard HSM.
    Incomplete(String),

    /// The signer's key or certificate cannot be used (a cryptographic operation on it failed), or a local signer
    /// failed or returned an empty signature.
    Signer(String),
}

/// Specific detail on why the Evidence is malformed: one variant per rule of the draft that LibAttest checks,
/// in the CMS envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceValidationError {
    /// When decoding: not DER, not canonical DER, not the type it should be, or with data after it.
    /// When encoding: it could not be encoded.
    InvalidEncoding,

    // ---- the CMS envelope ----
    /// `ContentInfo.contentType` is not `id-signedData`.
    ContentInfoContentType,
    /// `SignedData.version` is not 3.
    SignedDataVersion,
    /// `SignedData.crls` is present.
    CrlsPresent,
    /// An element of `SignedData.certificates` uses an alternative of `CertificateChoices` other than `certificate` (X.509).
    CertificateAlternative,
    /// `SignedData.signerInfos` does not have exactly one `SignerInfo`. The builder raises it for a second signer.
    SignerInfoCount,
    /// `SignedData.digestAlgorithms` does not contain the `SignerInfo`'s digest algorithm.
    DigestAlgorithmMissing,
    /// A `digestAlgorithms` entry that is not the `SignerInfo`'s. Accepted in every mode: no decoder raises it.
    UnusedDigestAlgorithm,
    /// `encapContentInfo.eContentType` is not `id-ct-pkixEvidence`.
    EContentType,
    /// `encapContentInfo.eContent` is absent (detached content).
    EContentAbsent,
    /// `SignerInfo.version` does not match its `sid`: 1 for `issuerAndSerialNumber`, 3 for `subjectKeyIdentifier`.
    SignerInfoVersion,
    /// `SignerInfo.sid` names, by `issuerAndSerialNumber`, a certificate that is not in `SignedData.certificates`.
    SidCertificateNotIncluded,
    /// `SignerInfo.signedAttrs` is absent.
    SignedAttrsAbsent,
    /// `signedAttrs` has other than exactly one `content-type` or `message-digest` attribute.
    SignedAttributeCount,
    /// A `content-type`, `message-digest` or `signing-certificate-v2` attribute has other than exactly one value.
    AttributeValueCount,
    /// The `content-type` signed attribute is not `id-ct-pkixEvidence`.
    ContentTypeAttribute,
    /// A signed attribute that the profile does not list, `signing-time` among them. Rejected by Strict decoding.
    UnlistedSignedAttribute,
    /// An unsigned attribute other than `countersignature`. Rejected by Strict decoding.
    UnlistedUnsignedAttribute,

    // ---- the PkixEvidence payload ----
    /// `PkixEvidence.version` is not 1.
    UnsupportedVersion,
    /// `reportedElements` is empty: the Evidence must report at least one element.
    NoReportedElements,
    /// A `ReportedElement` has no claims: each element must contain at least one claim.
    EmptyElement,
    /// An element or claim type is not a valid OID: fewer than two arcs, a first arc above 2, or a second arc of
    /// 40 or more under a first arc of 0 or 1.
    InvalidObjectIdentifier,
    /// A claim value that is not valid for its claim type, or, for a claim type the registry does not know, not
    /// one well-formed DER value.
    InvalidClaimValue,
    /// A claim type that takes a value was given none.
    MissingClaimValue,
    /// A known claim type in an element of a type other than the one it belongs to, for example a key claim in the
    /// `platform` element.
    ClaimElementMismatch,
    /// The `platform` element's `fipslevel` claim is not 1 to 4.
    InvalidFipsLevel,
    /// The `platform` element's `cceallevel` claim is not in the syntax of the draft's section 5.1.5, when its
    /// `ccscheme` begins with `ISO15408`, `CCRA` or `EUCC`; see `valid_cc_eal_level` in `asn1.rs`.
    InvalidCcEalLevel,
    /// A `key` element claims `device-bound` but also claims that the key is not `local`, is `extractable`, or is
    /// not `never-extractable`.
    ContradictoryDeviceBound,
    /// A second element of a type that may appear only once: the `transaction` or `platform` element, or a custom
    /// element type whose registry entry does not allow duplicates.
    DuplicateElement,
    /// A second claim of a type that may appear only once in its element.
    DuplicateClaim,
    /// A `key` element has no `key_identifier` claim, which is mandatory.
    MissingKeyIdentifier,
    /// Two `key` elements have the same `key_identifier`: each key's identifier must be unique in the Evidence.
    DuplicateKeyIdentifier,

    // ---- the signer ----
    /// A key ID that is empty.
    EmptyKeyId,
    /// The signing key's SPKI is not the AK's.
    SignerKeyMismatch,
}

impl fmt::Display for EvidenceValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for EvidenceValidationError {}

impl From<EvidenceValidationError> for PkixAttestError {
    fn from(error: EvidenceValidationError) -> Self {
        Self::InvalidEvidence(error)
    }
}

/// What a Strict decoder rejects: an element or claim that the registries do not know is
/// [`PkixAttestError::UnknownType`]; anything else is something the profile does not list.
impl From<UnrecognizedItem> for PkixAttestError {
    fn from(item: UnrecognizedItem) -> Self {
        use EvidenceValidationError as Invalid;
        match item {
            UnrecognizedItem::Element(_) | UnrecognizedItem::Claim { .. } => Self::UnknownType(item.to_string()),
            UnrecognizedItem::SignedAttribute(_) => Invalid::UnlistedSignedAttribute.into(),
            UnrecognizedItem::UnsignedAttribute(_) => Invalid::UnlistedUnsignedAttribute.into(),
            UnrecognizedItem::DigestAlgorithm(_) => Invalid::UnusedDigestAlgorithm.into(),
        }
    }
}

/// A cryptographic failure on the signer's key or certificate.
impl From<CryptoError> for PkixAttestError {
    fn from(error: CryptoError) -> Self {
        Self::Signer(format!("A cryptographic operation on the signer's key or certificate failed: {error}."))
    }
}

impl fmt::Display for PkixAttestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEvidence(error) => write!(formatter, "invalid Evidence: {error}"),
            Self::UnknownType(what) => write!(formatter, "{what} is not in the registry"),
            Self::RegistryConflict(message) | Self::Incomplete(message) | Self::Signer(message) => {
                formatter.write_str(message)
            }
        }
    }
}

impl std::error::Error for PkixAttestError {}
