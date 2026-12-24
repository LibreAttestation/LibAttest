use std::fmt;
use crate::crypto::CryptoError;
use rasn::prelude::ObjectIdentifier;
use serde::ser::{Serialize, SerializeStruct, Serializer};

/// An error from building, signing, encoding or decoding PKIX Evidence
/// (draft-ietf-rats-pkix-key-attestation-09).
///
/// A variant exists only where a caller would act differently on it; the detail is in its payload.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PkixEvidenceError {
    /// The Evidence breaks a rule of the draft, whether it was received (the input is malformed and
    /// is rejected) or is being built (the caller's input would make it so, and is refused). This
    /// includes DER that is corrupt or not canonical.
    InvalidEvidence(EvidenceValidationError),

    /// Something in received Evidence that a Strict decoder does not recognize: an element or claim
    /// type that the registries do not know, or an attribute that the profile does not list. It is
    /// the item that `StrictIgnoreUnrecognized` or `Lenient` decoding would have skipped and listed
    /// in `unrecognized()`. The caller may register the type, or decode in a less strict mode.
    Unrecognized(UnrecognizedItem),

    /// The builder was given an element or claim type, by name or OID, that the local registry does
    /// not have a mapping for. The string is what the caller gave, for example `claim "foo"` or
    /// `element 1.2.3`. The caller may skip it, or register the type.
    UnregisteredType(String),

    /// A type given to [`KnownElementTypes::add`](super::known_elements::KnownElementTypes::add) or
    /// [`KnownClaimTypes::add`](super::known_claims::KnownClaimTypes::add) has a name or OID that already exists
    /// in the local registry.
    RegistryConflict(String),

    /// The Evidence cannot be encoded while a registered signer is still waiting for its
    /// externally-generated signature. Attach the missing signature made elsewhere, for example in
    /// an offboard HSM.
    Incomplete(String),

    /// Signature generation failed -- due to an error with the signer's or countersigner's key,
    /// certificate, or from the underlying cryptographic module. This includes an AK of a key type
    /// with no known CMS digest algorithm, and asking for, or attaching, an external signature when
    /// no signer is pending.
    Signer(String),
}

/// Specific detail on why the Evidence is malformed: one variant per rule of the draft that
/// LibAttest checks, in the CMS envelope.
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
    /// An element of `SignedData.certificates` uses an alternative of `CertificateChoices` other
    /// than `certificate` (X.509).
    CertificateAlternative,
    /// `SignedData.signerInfos` does not have exactly one `SignerInfo`. The builder raises it for a
    /// second signer.
    SignerInfoCount,
    /// `SignedData.digestAlgorithms` does not contain the `SignerInfo`'s digest algorithm.
    DigestAlgorithmMissing,
    /// `encapContentInfo.eContentType` is not `id-ct-pkixEvidence`.
    EContentType,
    /// `encapContentInfo.eContent` is absent (detached content).
    EContentAbsent,
    /// `SignerInfo.version` does not match its `sid`: 1 for `issuerAndSerialNumber`, 3 for
    /// `subjectKeyIdentifier`.
    SignerInfoVersion,
    /// `SignerInfo.sid` names, by `issuerAndSerialNumber`, a certificate that is not in
    /// `SignedData.certificates`.
    SidCertificateNotIncluded,
    /// `SignerInfo.signedAttrs` is absent.
    SignedAttrsAbsent,
    /// `signedAttrs` has other than exactly one `content-type` or `message-digest` attribute, or
    /// more than one `signing-certificate-v2`. `countersign()` raises it for an extra signed
    /// attribute of a type that it sets itself or that a countersignature's `signedAttrs` must not
    /// have.
    SignedAttributeCount,
    /// A `content-type`, `message-digest` or `signing-certificate-v2` attribute has other than
    /// exactly one value.
    AttributeValueCount,
    /// The `content-type` signed attribute is not `id-ct-pkixEvidence`.
    ContentTypeAttribute,

    // ---- the PkixEvidence payload ----
    /// `PkixEvidence.version` is not 1.
    UnsupportedVersion,
    /// `reportedElements` is empty: the Evidence must report at least one element.
    NoReportedElements,
    /// A `ReportedElement` has no claims: each element must contain at least one claim.
    EmptyElement,
    /// An element or claim type is not a valid OID: fewer than two arcs, a first arc above 2, or a
    /// second arc of 40 or more under a first arc of 0 or 1.
    InvalidObjectIdentifier,
    /// A claim value that is not valid for its claim type, or, for a claim type the registry does
    /// not know, not one well-formed DER value.
    InvalidClaimValue,
    /// A claim type that takes a value was given none.
    MissingClaimValue,
    /// A known claim type in an element of a type other than the one it belongs to, for example a
    /// key claim in the `platform` element.
    ClaimElementMismatch,
    /// The `platform` element's `fipslevel` claim is not 1 to 4.
    InvalidFipsLevel,
    /// The `platform` element's `cceallevel` claim is not in the syntax of the draft's section
    /// 5.1.5, when its `ccscheme` begins with `ISO15408`, `CCRA` or `EUCC`; see
    /// `valid_cc_eal_level` in `asn1.rs`.
    InvalidCcEalLevel,
    /// A `key` element claims `device-bound` but also claims that the key is not `local`, is
    /// `extractable`, or is not `never-extractable`.
    ContradictoryDeviceBound,
    /// A second element of a type that may appear only once: the `transaction` or `platform`
    /// element, or a custom element type whose registry entry does not allow duplicates.
    DuplicateElement,
    /// A second claim of a type that may appear only once in its element.
    DuplicateClaim,
    /// A `key` element has no `key_identifier` claim, which is mandatory.
    MissingKeyIdentifier,
    /// Two `key` elements have the same `key_identifier`: each key's identifier must be unique in
    /// the Evidence.
    DuplicateKeyIdentifier,

    // ---- the signer ----
    /// A key ID that is empty.
    EmptyKeyId,
    /// The signing key's SPKI is not the AK's.
    SignerKeyMismatch,
    /// A key ID for a certified AK that is not its certificate's Subject Key Identifier, so that
    /// the `sid` would not identify the certificate.
    SignerKeyIdMismatch,
}

impl fmt::Display for EvidenceValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for EvidenceValidationError {}

impl From<EvidenceValidationError> for PkixEvidenceError {
    fn from(error: EvidenceValidationError) -> Self {
        Self::InvalidEvidence(error)
    }
}

/// What a Strict decoder rejects.
impl From<UnrecognizedItem> for PkixEvidenceError {
    fn from(item: UnrecognizedItem) -> Self {
        Self::Unrecognized(item)
    }
}

/// A cryptographic failure on the signer's key or certificate.
impl From<CryptoError> for PkixEvidenceError {
    fn from(error: CryptoError) -> Self {
        Self::Signer(format!("A cryptographic operation on the signer's key or certificate failed: {error}."))
    }
}

impl fmt::Display for PkixEvidenceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEvidence(error) => write!(formatter, "invalid Evidence: {error}"),
            Self::Unrecognized(item) => write!(formatter, "unrecognized {item}"),
            Self::UnregisteredType(what) => write!(formatter, "{what} is not in the registry"),
            Self::RegistryConflict(message) | Self::Incomplete(message) | Self::Signer(message) => {
                formatter.write_str(message)
            }
        }
    }
}

impl std::error::Error for PkixEvidenceError {}

/// Something in received Evidence that this module's decoders do not recognize, and that a decoding
/// mode may skip.
///
/// It is shown with dotted OIDs, as `Display` text and as JSON, for example
/// `{"type": "signed_attribute", "oid": "1.2.840.113549.1.9.5"}` or
/// `{"type": "claim", "element_type": "...", "claim_type": "..."}`.
///
/// There is no signer in the attribute variants: the Evidence has exactly one `SignerInfo`, and the
/// attributes of a countersignature's `SignerInfo` are never reported (they are exempt in every
/// mode).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnrecognizedItem {
    /// An element type that the registry does not know.
    Element(ObjectIdentifier),
    /// A claim type that the registry does not know, in a known element.
    Claim {
        element_type: ObjectIdentifier,
        claim_type: ObjectIdentifier,
    },
    /// A signed attribute of the `SignerInfo` other than `content-type`, `message-digest` and
    /// `signing-certificate-v2`. That includes `signing-time`, which the draft forbids but which
    /// LibAttest never reads.
    SignedAttribute(ObjectIdentifier),
    /// An unsigned attribute of the `SignerInfo` other than `countersignature`.
    UnsignedAttribute(ObjectIdentifier),
}

impl fmt::Display for UnrecognizedItem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Element(element_type) => write!(formatter, "element {element_type}"),
            Self::Claim { element_type, claim_type } => {
                write!(formatter, "claim {claim_type} in element {element_type}")
            }
            Self::SignedAttribute(oid) => write!(formatter, "signed attribute {oid}"),
            Self::UnsignedAttribute(oid) => write!(formatter, "unsigned attribute {oid}"),
        }
    }
}

impl Serialize for UnrecognizedItem {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let (kind, fields): (&str, Vec<(&str, String)>) = match self {
            Self::Element(element_type) => ("element", vec![("element_type", element_type.to_string())]),
            Self::Claim { element_type, claim_type } => (
                "claim",
                vec![("element_type", element_type.to_string()), ("claim_type", claim_type.to_string())],
            ),
            Self::SignedAttribute(oid) => ("signed_attribute", vec![("oid", super::oids::describe_oid(oid))]),
            Self::UnsignedAttribute(oid) => ("unsigned_attribute", vec![("oid", super::oids::describe_oid(oid))]),
        };
        let mut item = serializer.serialize_struct("UnrecognizedItem", fields.len() + 1)?;
        item.serialize_field("type", kind)?;
        for (name, value) in &fields {
            item.serialize_field(name, value)?;
        }
        item.end()
    }
}
