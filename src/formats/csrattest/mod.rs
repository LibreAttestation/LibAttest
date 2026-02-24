//! ASN.1 structures for the CSR Attestation attribute and CRMF extension.
//!
//! This module implements the data types defined in
//! [draft-ietf-lamps-csr-attestation-22], which describes how to embed
//! attestation evidence inside a PKCS#10 Certificate Signing Request (CSR)
//! or a Certificate Request Message Format (CRMF) request.
//!
//! # Key types
//!
//! - [`AttestationBundle`] – the top-level container placed in a CSR attribute
//!   (`id-aa-attestation`) or CRMF extension.  It holds one or more
//!   [`AttestationStatement`]s and an optional bag of certificates for
//!   chain building.
//! - [`AttestationStatement`] – a single attestation payload together with the
//!   OID that identifies its format (e.g. TPM 2.0, DICE).
//! - [`LimitedCertChoices`] – a restricted `CertificateChoices` CHOICE that
//!   admits only standard X.509 certificates and the open
//!   [`OtherCertificateFormat`] alternative.
//!
//! # Standards references
//!
//! - [draft-ietf-lamps-csr-attestation-22] – CSR Attestation (LAMPS WG)
//! - [RFC 5280] – Internet X.509 PKI Certificate and CRL Profile
//! - [RFC 6268] – Additional New ASN.1 Modules for the CMS (defines
//!   `OtherCertificateFormat` and the full `CertificateChoices` CHOICE)
//!
//! [draft-ietf-lamps-csr-attestation-22]: https://datatracker.ietf.org/doc/draft-ietf-lamps-csr-attestation/
//! [RFC 5280]: https://www.rfc-editor.org/rfc/rfc5280
//! [RFC 6268]: https://www.rfc-editor.org/rfc/rfc6268

// TODO: remove this as the code matures
#![allow(dead_code)]

/// A lookup table of the OID values of every supported format.
/// ... or would it be better to hold these within each format module?
// pub const Vec<ObjectIdentifier> OID_TABLE = {}

use rasn::prelude::*;
use rasn_pkix::Certificate;
use std::path::Path;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Errors that can occur when loading or parsing a CSR.
#[derive(Debug)]
pub enum CSRError {
    /// DER decoding failed.
    DerDecode(String),
    /// PEM decoding failed (bad Base64 or UTF-8).
    PemDecode(String),
    /// File I/O error.
    Io(String),
    /// No attribute with the given OID was found in the CSR.
    MissingAttribute(ObjectIdentifier),
    /// The OID appears more than once as a distinct attribute entry.
    DuplicateAttribute(ObjectIdentifier),
    /// The attribute is present, but its `attrValues` SET OF is empty.
    EmptyAttributeValues(ObjectIdentifier),
    /// The attribute's `attrValues` SET OF contains more than one entry.
    TooManyAttributeValues { oid: ObjectIdentifier, count: usize },
}

impl std::fmt::Display for CSRError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CSRError::DerDecode(msg) => write!(f, "DER decode failed: {msg}"),
            CSRError::PemDecode(msg) => write!(f, "PEM decode failed: {msg}"),
            CSRError::Io(msg) => write!(f, "IO error: {msg}"),
            CSRError::MissingAttribute(oid) => {
                write!(f, "no attribute with OID {oid:?} found in CSR")
            }
            CSRError::DuplicateAttribute(oid) => {
                write!(f, "OID {oid:?} appears more than once in CSR attributes")
            }
            CSRError::EmptyAttributeValues(oid) => {
                write!(f, "attribute {oid:?} is present but its attrValues SET OF is empty")
            }
            CSRError::TooManyAttributeValues { oid, count } => {
                write!(f, "attribute {oid:?} has {count} values in its SET OF; expected exactly 1")
            }
        }
    }
}

impl std::error::Error for CSRError {}

// ---------------------------------------------------------------------------
// PKCS#10 ASN.1 types (minimal subset needed for CSR loading)
// ---------------------------------------------------------------------------

/// Minimal PKCS#10 `CertificationRequest` structure (RFC 2986).
///
/// ```asn1
/// CertificationRequest ::= SEQUENCE {
///   certificationRequestInfo  CertificationRequestInfo,
///   signatureAlgorithm        AlgorithmIdentifier,
///   signature                 BIT STRING
/// }
/// ```
#[derive(Debug, Clone, AsnType, Decode)]
pub struct CertificationRequest {
    pub certification_request_info: CertificationRequestInfo,
    pub signature_algorithm: rasn_pkix::AlgorithmIdentifier,
    pub signature: BitString,
}

/// `CertificationRequestInfo` – the signed portion of a PKCS#10 CSR.
///
/// ```asn1
/// CertificationRequestInfo ::= SEQUENCE {
///   version       INTEGER { v1(0) },
///   subject       Name,
///   subjectPKInfo SubjectPublicKeyInfo,
///   attributes    [0] IMPLICIT SET OF Attribute OPTIONAL
/// }
/// ```
#[derive(Debug, Clone, AsnType, Decode)]
pub struct CertificationRequestInfo {
    pub version: Integer,
    pub subject: rasn_pkix::Name,
    pub subject_pk_info: rasn_pkix::SubjectPublicKeyInfo,
    #[rasn(tag(0))]
    pub attributes: SetOf<rasn_pkix::Attribute>,
}

// ---------------------------------------------------------------------------
// OID
// ---------------------------------------------------------------------------

/// id-aa-attestation OBJECT IDENTIFIER ::= { id-aa 59 }
/// id-aa = { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs-9(9) smime(16) attributes(2) }
pub const ID_AA_ATTESTATION: &Oid = rasn::oid!("1.2.840.113549.1.9.16.2.59");

// ---------------------------------------------------------------------------
// OtherCertificateFormat  (from RFC 6268 / CMS)
/// ```asn1
///   OtherCertificateFormat ::= SEQUENCE {
///     otherCertFormat  OBJECT IDENTIFIER,
///     otherCert        ANY DEFINED BY otherCertFormat
///   }
/// ```
// ---------------------------------------------------------------------------

/// Carries a non-X.509 certificate in an open `ANY` value paired with its
/// format OID.  Corresponds to `OtherCertificateFormat` in RFC 6268.
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
pub struct OtherCertificateFormat {
    /// Identifies the format of the certificate carried in `other_cert`.
    #[rasn(identifier = "otherCertFormat")]
    pub other_cert_format: ObjectIdentifier,

    /// The certificate bytes, encoded in whatever format `other_cert_format`
    /// identifies.  Modelled as `Any` because the inner type is open
    /// (TYPE-IDENTIFIER / open type).
    #[rasn(identifier = "otherCert")]
    pub other_cert: Any,
}

impl OtherCertificateFormat {
    pub fn new(other_cert_format: ObjectIdentifier, other_cert: Any) -> Self {
        Self {
            other_cert_format,
            other_cert,
        }
    }
}

// ---------------------------------------------------------------------------
// LimitedCertChoices
//
//   LimitedCertChoices ::= CertificateChoices
//     (WITH COMPONENTS { certificate, other })
//
// draft-ietf-lamps-csr-attestation-22, Section 4.1, Figure 2.
// This is CertificateChoices restricted to only `certificate` and `other`;
// the obsolete alternatives (extendedCertificate, v1AttrCert, v2AttrCert)
// are excluded.
//
// Encoding note: `other` carries a [3] IMPLICIT tag, matching the position
// of the `other` alternative in the full CertificateChoices CHOICE as
// defined in RFC 6268.
// ---------------------------------------------------------------------------

/// `CertificateChoices` restricted to `certificate` and `other`.
///
/// - `Certificate`  – standard X.509 certificate (RFC 5280).
/// - `Other`        – any non-X.509 certificate format, tagged `[3] IMPLICIT`
///   to preserve wire-compatibility with the full `CertificateChoices` CHOICE
///   from CMS (RFC 6268).
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
#[rasn(choice)]
pub enum LimitedCertChoices {
    /// Standard X.509v3 certificate.
    Certificate(Certificate),

    /// Non-X.509 certificate, wrapped with its format OID.
    /// The `[3] IMPLICIT` tag matches position 5 of the full
    /// `CertificateChoices` CHOICE (RFC 6268).
    #[rasn(tag(context, 3))]
    Other(OtherCertificateFormat),
}
// TODO: would this be better as an enum?

// ---------------------------------------------------------------------------
// AttestationStatement
/// ```asn1
///   AttestationStatement ::= SEQUENCE {
///     type            OBJECT IDENTIFIER,
///     bindsPublicKey  [0] BOOLEAN DEFAULT TRUE,
///     stmt            ANY DEFINED BY type,
///     attrs           [1] Attributes OPTIONAL
///   }
/// ```
// draft-ietf-lamps-csr-attestation-22, Section 4, Figure 1.
//
// The `type` / `stmt` pair is an open type (TYPE-IDENTIFIER).  Because rasn
// does not yet support open types natively, `stmt` is held as raw `Any` bytes
// so that callers can decode it with the correct type once `type` is known.
// `attrs` is similarly held as raw `Any` to avoid pulling in the full CMS
// `Attributes` machinery; callers that need structured attributes can decode
// it themselves.
// ---------------------------------------------------------------------------

/// One attestation statement inside an [`AttestationBundle`].
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
pub struct AttestationStatement {
    /// OID that identifies the attestation format (e.g. TPM, DICE, …).
    #[rasn(identifier = "type")]
    pub attest_type: ObjectIdentifier,

    /// When `true` (the default), the attestation is cryptographically bound
    /// to the subject public key of the enclosing CSR.
    /// Encoded as `[0] BOOLEAN DEFAULT TRUE`.
    #[rasn(tag(context, 0), default = "default_binds_public_key", identifier = "bindsPublicKey")]
    pub binds_public_key: bool,

    /// The raw attestation payload.  Its concrete type is determined by
    /// `attest_type`.  Held as `Any` (open type).
    #[rasn(identifier = "stmt")]
    pub stmt: Any,

    /// Optional additional attributes.  A SET OF `Attribute` values as defined
    /// in PKIX (RFC 5280 / RFC 2985).
    #[rasn(tag(context, 1), identifier = "attrs")]
    pub attrs: Option<SetOf<rasn_pkix::Attribute>>,
}

fn default_binds_public_key() -> bool {
    true
}

impl AttestationStatement {
    pub fn new(attest_type: ObjectIdentifier, binds_public_key: bool, stmt: Any, attrs: Option<SetOf<rasn_pkix::Attribute>>) -> Self {
        Self {
            attest_type,
            binds_public_key,
            stmt,
            attrs,
        }
    }
}
// TODO: create structs / enums to hold all the data

// ---------------------------------------------------------------------------
// AttestationBundle
// draft-ietf-lamps-csr-attestation-22, Section 4.1, Figure 2.
// This is the structure placed inside a PKCS#10 attribute or a CRMF extension.
// ---------------------------------------------------------------------------

/// Top-level structure placed in a CSR attribute (`id-aa-attestation`) or
/// CRMF extension.  Bundles one or more [`AttestationStatement`]s and an
/// optional bag of certificates for chain building.
///
/// ```asn1
///   AttestationBundle ::= SEQUENCE {
///     attestations  SEQUENCE SIZE (1..MAX) OF AttestationStatement,
///     certs         SEQUENCE SIZE (1..MAX) OF LimitedCertChoices OPTIONAL
///   }
/// ```
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
pub struct AttestationBundle {
    /// One or more attestation statements.
    /// Constraint: SIZE (1..MAX).
    #[rasn(size("1.."), identifier = "attestations")]
    pub attestations: SequenceOf<AttestationStatement>,

    /// Optional bag of certificates useful for path-building when verifying
    /// the attestation statements.
    /// Constraint: SIZE (1..MAX) when present.
    #[rasn(size("1.."), identifier = "certs")]
    pub certs: Option<SequenceOf<LimitedCertChoices>>,
}

impl AttestationBundle {
    pub fn new(attestations: SequenceOf<AttestationStatement>, certs: Option<SequenceOf<LimitedCertChoices>>) -> Self {
        Self { attestations, certs }
    }
}

// ---------------------------------------------------------------------------
// Helper types for creating / parsing CSRs
// ---------------------------------------------------------------------------

/// Options to use when creating a CSR or CSR attribute / extension.
pub struct CreateOptions {
    /// The subject DN to use when creating the CSR.
    /// Ignored when creating only a P10 Attr or CRMF Extn.
    pub subject_dn: Option<String>, // TODO: use a proper DN type

    /// The subject public key to include in the CSR.
    /// Ignored when creating only a P10 Attr or CRMF Extn.
    pub subject_pub_key: Option<Vec<u8>>, // TODO: use a proper pubkey type

    /// The subject private key used to sign the CSR.
    /// Ignored when creating only a P10 Attr or CRMF Extn.
    pub subject_priv_key: Option<Vec<u8>>, // TODO: use a proper privkey type

    /// The OID that labels the attestation payload in the CSR Attr / Extn.
    /// If `None`, the format sniffer will be used to detect the format.
    /// An unrecognised OID causes the raw bytes to be embedded verbatim.
    pub oid: Option<ObjectIdentifier>,
}

/// Options to use when parsing a CSR.
pub struct ParseOptions {
    /// When `true`, verify that the subject public key of the CSR matches the
    /// subject public key embedded in the attestation data.
    /// Has no effect when parsing a raw P10 Attr or CRMF Extn.
    /// TODO: default to `true`
    pub check_pub_key: bool,
}

// ---------------------------------------------------------------------------
// Public API stubs
// ---------------------------------------------------------------------------

// TODO: if no OID is provided, invoke formats::sniffer to detect the format.

/// Build a PKCS#10 (`P10`) CSR attribute containing `attestation_data`.
pub fn create_p10_attr(_attestation_data: &[u8], _opts: &CreateOptions) -> AttestationBundle {
    todo!()
}

/// Build a full PKCS#10 CSR wrapping `attestation_data`.
pub fn create_p10(_attestation_data: &[u8], _opts: &CreateOptions) -> AttestationBundle {
    todo!()
}

/// Build a CRMF extension containing `attestation_data`.
pub fn create_crmf_extn(_attestation_data: &[u8], _opts: &CreateOptions) -> AttestationBundle {
    todo!()
}

/// Build a full CRMF request wrapping `attestation_data`.
pub fn create_crmf(_attestation_data: &[u8], _opts: &CreateOptions) -> AttestationBundle {
    todo!()
}

// ---------------------------------------------------------------------------
// CSR loading
// ---------------------------------------------------------------------------

/// Load a PKCS#10 CSR from a file.
///
/// `is_pem` controls how the file is interpreted:
/// - `None`        — auto-detect: files with a `.pem` extension are treated as
///   PEM, all others as DER.
/// - `Some(true)`  — force PEM decoding.
/// - `Some(false)` — force DER decoding.
pub fn load_csr(path: impl AsRef<Path>, is_pem: Option<bool>) -> Result<CertificationRequest, CSRError> {
    let path = path.as_ref();

    let use_pem = match is_pem {
        Some(v) => v,
        None => path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("pem"))
            .unwrap_or(false),
    };

    let data = std::fs::read(path).map_err(|e| CSRError::Io(e.to_string()))?;

    if use_pem {
        load_pem_csr(&data)
    } else {
        load_der_csr(&data)
    }
}

/// Decode a DER-encoded PKCS#10 CSR.
fn load_der_csr(der: &[u8]) -> Result<CertificationRequest, CSRError> {
    rasn::der::decode::<CertificationRequest>(der).map_err(|e| CSRError::DerDecode(e.to_string()))
}

/// Decode a PEM-encoded PKCS#10 CSR.
///
/// Strips `-----BEGIN/END CERTIFICATE REQUEST-----` headers, Base64-decodes
/// the body, then passes the result to [`load_der_csr`].
fn load_pem_csr(pem: &[u8]) -> Result<CertificationRequest, CSRError> {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64;

    let pem_str = std::str::from_utf8(pem).map_err(|e| CSRError::PemDecode(e.to_string()))?;

    let body: String = pem_str
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();

    let der = BASE64
        .decode(body)
        .map_err(|e| CSRError::PemDecode(e.to_string()))?;

    load_der_csr(&der)
}

// ---------------------------------------------------------------------------
// CSR attribute access
// ---------------------------------------------------------------------------

/// Return the single `attrValues` entry for the attribute identified by `oid`.
///
/// # Errors
///
/// - [`CSRError::MissingAttribute`] – no attribute with `oid` is present.
/// - [`CSRError::DuplicateAttribute`] – `oid` appears as more than one
///   distinct attribute entry.
/// - [`CSRError::EmptyAttributeValues`] – the attribute is present but its
///   `attrValues` SET OF is empty.
/// - [`CSRError::TooManyAttributeValues`] – the attribute's `attrValues`
///   SET OF contains more than one entry.
pub fn get_csr_attribute_by_oid(
    csr: &CertificationRequest,
    oid: &Oid,
) -> Result<Any, CSRError> {
    let all_attrs = csr.certification_request_info.attributes.to_vec();
    let matching: Vec<&rasn_pkix::Attribute> = all_attrs
        .into_iter()
        .filter(|a| &a.r#type == oid)
        .collect();

    match matching.len() {
        0 => Err(CSRError::MissingAttribute(oid.to_owned())),
        1 => {
            let values = matching[0].values.to_vec();
            match values.len() {
                0 => Err(CSRError::EmptyAttributeValues(oid.to_owned())),
                1 => Ok(values[0].clone()),
                n => Err(CSRError::TooManyAttributeValues {
                    oid: oid.to_owned(),
                    count: n,
                }),
            }
        }
        _ => Err(CSRError::DuplicateAttribute(oid.to_owned())),
    }
}

/// Extract and decode the `id-aa-attestation` attribute from a CSR as an
/// [`AttestationBundle`].
///
/// This is a convenience wrapper around [`get_csr_attribute_by_oid`] that
/// uses [`ID_AA_ATTESTATION`] as the target OID and DER-decodes the resulting
/// value as an [`AttestationBundle`].
///
/// # Errors
///
/// Returns any [`CSRError`] produced by [`get_csr_attribute_by_oid`], or
/// [`CSRError::DerDecode`] if the attribute value is not a valid
/// `AttestationBundle` encoding.
pub fn get_attestation_bundle(csr: &CertificationRequest) -> Result<AttestationBundle, CSRError> {
    let raw = get_csr_attribute_by_oid(csr, ID_AA_ATTESTATION)?;
    rasn::der::decode::<AttestationBundle>(raw.as_bytes())
        .map_err(|e| CSRError::DerDecode(format!("AttestationBundle: {e}")))
}

/// Errors that can occur when loading a certificate chain from an
/// [`AttestationBundle`].
#[derive(Debug)]
pub enum CertLoadError {
    /// The input slice was empty; at least one [`LimitedCertChoices`] entry is
    /// required.
    EmptyChain,
    /// One of the entries is an `Other` (non-X.509) certificate, which cannot
    /// be loaded into a plain [`Certificate`] chain.  The index of the
    /// offending entry is included.
    UnsupportedCertFormat(usize),
}

impl std::fmt::Display for CertLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CertLoadError::EmptyChain => {
                write!(f, "certificate chain is empty; at least one entry is required")
            }
            CertLoadError::UnsupportedCertFormat(idx) => {
                write!(
                    f,
                    "entry {idx} is a non-X.509 OtherCertificateFormat, \
                     which is not supported in a plain certificate chain"
                )
            }
        }
    }
}

impl std::error::Error for CertLoadError {}

/// Extract every X.509 [`Certificate`] from a slice of [`LimitedCertChoices`].
///
/// Iterates the slice in order.  Each `Certificate` variant is collected
/// directly; each `Other` variant causes an immediate
/// [`CertLoadError::UnsupportedCertFormat`] carrying the (0-based) index of
/// the offending entry.  Returns [`CertLoadError::EmptyChain`] when `seq` is
/// empty.
///
/// The returned `Vec` preserves the original order and can be used directly
/// as a path-building chain when verifying an [`AttestationStatement`].
pub fn load_cert_chain_from_seq_of_limitedcertchoices(
    seq: &[LimitedCertChoices],
) -> Result<Vec<Certificate>, CertLoadError> {
    if seq.is_empty() {
        return Err(CertLoadError::EmptyChain);
    }

    seq.iter()
        .enumerate()
        .map(|(idx, entry)| match entry {
            LimitedCertChoices::Certificate(cert) => Ok(cert.clone()),
            LimitedCertChoices::Other(_) => Err(CertLoadError::UnsupportedCertFormat(idx)),
        })
        .collect()
}



// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // Fixtures – paths are relative to this source file.
    const EXAMPLE_PEM: &[u8] =
        include_bytes!("../../../data/test_data/tpm2.0-csr-example.pem");
    const NEG_DUPLICATE_ATTR_PEM: &[u8] =
        include_bytes!("../../../data/test_data/tpm2.0-neg-extra-attr-csr.pem");
    const NEG_BAD_SIG_PEM: &[u8] =
        include_bytes!("../../../data/test_data/tpm2.0-neg-bad-tpm-sig-csr.pem");

    // ── AttestationBundle (DER) ──────────────────────────────────────────────

    /// **GIVEN** a valid DER-encoded `AttestationBundle` file on disk,
    ///
    /// **WHEN** the file is read and decoded with `rasn::der::decode`,
    ///
    /// **THEN** decoding succeeds and the bundle contains at least one
    /// [`AttestationStatement`].
    #[test]
    fn test_load_tpm2_attestation_bundle_der() {
        let der_bytes = std::fs::read("data/test_data/tpm2.0_AttestationBundle.der")
            .expect("Failed to read tpm2.0_AttestationBundle.der");

        let bundle = rasn::der::decode::<AttestationBundle>(&der_bytes)
            .expect("Failed to decode AttestationBundle from DER");

        assert!(
            !bundle.attestations.is_empty(),
            "AttestationBundle must contain at least one AttestationStatement"
        );
    }

    /// **GIVEN** a valid DER-encoded `AttestationBundle` file on disk whose
    /// `certs` field is populated with X.509 certificates,
    ///
    /// **WHEN** the bundle is decoded and `load_cert_chain_from_seq_of_limitedcertchoices`
    /// is called on its `certs` sequence,
    ///
    /// **THEN** the call succeeds and returns a non-empty `Vec<Certificate>`
    /// whose length matches the number of entries in the `certs` field.
    #[test]
    fn test_load_cert_chain_from_attestation_bundle_der() {
        let der_bytes = std::fs::read("data/test_data/tpm2.0_AttestationBundle.der")
            .expect("Failed to read tpm2.0_AttestationBundle.der");

        let bundle = rasn::der::decode::<AttestationBundle>(&der_bytes)
            .expect("Failed to decode AttestationBundle from DER");

        let certs_seq = bundle
            .certs
            .as_ref()
            .expect("AttestationBundle must contain a certs field for this test");

        let chain = load_cert_chain_from_seq_of_limitedcertchoices(certs_seq)
            .expect("should extract X.509 certificate chain from AttestationBundle");

        assert!(
            !chain.is_empty(),
            "certificate chain must contain at least one entry"
        );
        assert_eq!(
            chain.len(),
            certs_seq.len(),
            "extracted chain length must match the number of certs entries in the bundle"
        );
        assert_eq!(
            chain.len(),
            2,
            "expected 2 certificates in the chain based on the test fixture; got {}",
            chain.len()
        );
    }

    // ── CSR loading ──────────────────────────────────────────────────────────

    /// **GIVEN** a well-formed PEM-encoded PKCS#10 CSR as a byte slice,
    ///
    /// **WHEN** `load_pem_csr` is called with that slice,
    ///
    /// **THEN** the CSR is decoded without error and carries the PKCS#10 v1
    /// version field (integer value `0`).
    #[test]
    fn test_load_pem_csr() {
        let csr = load_pem_csr(EXAMPLE_PEM).expect("should parse PEM CSR");
        assert_eq!(csr.certification_request_info.version, Integer::from(0));
    }

    /// **GIVEN** a path to a PEM-encoded CSR file whose extension is `.pem`,
    ///
    /// **WHEN** `load_csr` is called with `is_pem = None`,
    ///
    /// **THEN** the format is auto-detected from the extension, the file is
    /// decoded as PEM, and the resulting CSR carries the PKCS#10 v1 version
    /// field (integer value `0`).
    #[test]
    fn test_load_csr_auto_detects_pem_by_extension() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/data/test_data/tpm2.0-csr-example.pem"
        );
        let csr = load_csr(path, None).expect("should detect and parse PEM CSR");
        assert_eq!(csr.certification_request_info.version, Integer::from(0));
    }

    /// **GIVEN** a path to a PEM-encoded CSR file,
    ///
    /// **WHEN** `load_csr` is called with `is_pem = Some(true)`,
    ///
    /// **THEN** the file is decoded as PEM regardless of its extension and the
    /// resulting CSR carries the PKCS#10 v1 version field (integer value `0`).
    #[test]
    fn test_load_csr_explicit_pem() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/data/test_data/tpm2.0-csr-example.pem"
        );
        let csr = load_csr(path, Some(true)).expect("should parse PEM CSR");
        assert_eq!(csr.certification_request_info.version, Integer::from(0));
    }

    // ── get_csr_attribute_by_oid ─────────────────────────────────────────────

    /// **GIVEN** a well-formed CSR containing exactly one `id-aa-attestation`
    /// attribute with exactly one value,
    ///
    /// **WHEN** `get_csr_attribute_by_oid` is called with `ID_AA_ATTESTATION`,
    ///
    /// **THEN** the call succeeds and returns a non-empty `Any` value.
    #[test]
    fn test_get_csr_attribute_by_oid_returns_value() {
        let csr = load_pem_csr(EXAMPLE_PEM).expect("should parse PEM CSR");
        let value = get_csr_attribute_by_oid(&csr, ID_AA_ATTESTATION)
            .expect("should find id-aa-attestation attribute");
        assert!(!value.as_bytes().is_empty(), "attribute value must not be empty");
    }

    /// **GIVEN** a well-formed CSR that does not contain an attribute with a
    /// particular OID,
    ///
    /// **WHEN** `get_csr_attribute_by_oid` is called with that OID,
    ///
    /// **THEN** the call returns `CsrError::MissingAttribute`.
    #[test]
    fn test_get_csr_attribute_by_oid_missing_oid() {
        let csr = load_pem_csr(EXAMPLE_PEM).expect("should parse PEM CSR");
        let absent_oid = ObjectIdentifier::new_unchecked(std::borrow::Cow::Borrowed(&[9, 9, 9]));
        let err = get_csr_attribute_by_oid(&csr, &absent_oid)
            .expect_err("should fail for an OID that is not present");
        assert!(
            matches!(err, CSRError::MissingAttribute(_)),
            "expected MissingAttribute, got {err:?}"
        );
    }

    /// **GIVEN** a CSR in which the `id-aa-attestation` OID appears as two
    /// separate attribute entries (`tpm2.0-neg-extra-attr-csr.pem`),
    ///
    /// **WHEN** `get_csr_attribute_by_oid` is called with `ID_AA_ATTESTATION`,
    ///
    /// **THEN** the call returns `CsrError::DuplicateAttribute`.
    #[test]
    fn test_get_csr_attribute_by_oid_duplicate_attribute() {
        let csr = load_pem_csr(NEG_DUPLICATE_ATTR_PEM).expect("should parse PEM CSR");
        let err = get_csr_attribute_by_oid(&csr, ID_AA_ATTESTATION)
            .expect_err("should fail for a duplicated OID");
        assert!(
            matches!(err, CSRError::DuplicateAttribute(_)),
            "expected DuplicateAttribute, got {err:?}"
        );
    }

    // ── get_attestation_bundle ───────────────────────────────────────────────

    /// **GIVEN** a well-formed CSR containing a valid `id-aa-attestation`
    /// attribute,
    ///
    /// **WHEN** `get_attestation_bundle` is called,
    ///
    /// **THEN** the call succeeds and the returned [`AttestationBundle`]
    /// contains at least one [`AttestationStatement`].
    #[test]
    fn test_get_attestation_bundle_succeeds() {
        let csr = load_pem_csr(EXAMPLE_PEM).expect("should parse PEM CSR");
        let bundle = get_attestation_bundle(&csr)
            .expect("should decode AttestationBundle from id-aa-attestation attribute");
        assert!(
            !bundle.attestations.is_empty(),
            "AttestationBundle must contain at least one AttestationStatement"
        );
    }

    /// **GIVEN** a CSR whose `id-aa-attestation` attribute contains an
    /// [`AttestationBundle`] with an intentionally invalid TPM signature
    /// (`tpm2.0-neg-bad-tpm-sig-csr.pem`),
    ///
    /// **WHEN** `get_attestation_bundle` is called,
    ///
    /// **THEN** the call succeeds — bundle decoding does not verify signatures —
    /// and the returned bundle contains at least one [`AttestationStatement`].
    #[test]
    fn test_get_attestation_bundle_bad_sig_still_decodes() {
        let csr = load_pem_csr(NEG_BAD_SIG_PEM).expect("should parse PEM CSR");
        let bundle = get_attestation_bundle(&csr)
            .expect("bundle decode should succeed even with an invalid TPM signature");
        assert!(
            !bundle.attestations.is_empty(),
            "AttestationBundle must contain at least one AttestationStatement"
        );
    }

    /// **GIVEN** a CSR in which `id-aa-attestation` appears twice
    /// (`tpm2.0-neg-extra-attr-csr.pem`),
    ///
    /// **WHEN** `get_attestation_bundle` is called,
    ///
    /// **THEN** the call returns `CsrError::DuplicateAttribute`.
    #[test]
    fn test_get_attestation_bundle_duplicate_attribute() {
        let csr = load_pem_csr(NEG_DUPLICATE_ATTR_PEM).expect("should parse PEM CSR");
        let err = get_attestation_bundle(&csr)
            .expect_err("should fail when id-aa-attestation appears twice");
        assert!(
            matches!(err, CSRError::DuplicateAttribute(_)),
            "expected DuplicateAttribute, got {err:?}"
        );
    }
}
