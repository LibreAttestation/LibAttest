//! The draft's CMS profile, as checks on decoded Evidence.
//!
//! The draft states the profile in prose only, so what the model's shape ([`asn1`]) does not express is checked
//! here: versions, attribute counts, the `version`/`sid` pairing and the opaque slots. Each check is one function,
//! and its doc comment quotes the draft sentence it implements, so the code can be audited against the text rule by
//! rule.
//!
//! Every function here is the same in every decoding mode. A broken rule is [`PkixAttestError::ProfileViolation`];
//! input that is not DER, or that does not decode as its ASN.1 type, is [`PkixAttestError::InvalidEncoding`].
//! Encoding errors are found before profile rules: the opaque slots are checked for well-formedness first, since
//! the rules read them (see [`decode_signed_data`]).
//!
//! What a less strict mode may skip (unrecognized attributes, elements and claims) is not decided here: these
//! functions accept it, and the decoders in `pkix_evidence.rs` and `pkix_evidence/lenient.rs` decide, from
//! [`parser`](super::parser)'s lists.
//!
//! The draft's SHOULDs are not checked, and so cannot fail: a certified signer without `signing-certificate-v2`,
//! and a `digestAlgorithms` entry that is not the `SignerInfo`'s.

use bouncycastle_utils::ct;
use rasn::prelude::{Integer, ObjectIdentifier, OctetString};

use crate::codecs::der::{check_tlv, decode_der_exact, encode};
use crate::crypto::x509::Certificate as CryptoCertificate;
use crate::formats::pkixattest_cms::{asn1, oids, PkixAttestError};

/// Evidence that passed every rule of the profile, with the parts that later steps need.
pub(super) struct ValidatedEvidence {
    pub(super) signed_data: asn1::SignedData,
    pub(super) payload: asn1::PkixEvidence,
    /// The `eContent` bytes: the DER of `payload`.
    pub(super) payload_der: Vec<u8>,
    /// The certificates of `SignedData.certificates`, in the order they were read.
    pub(super) certificates: Vec<CryptoCertificate>,
}

/// Checks the profile on `content_info`, which must already be canonical DER.
///
/// Items that a less strict decoding mode may skip are accepted here; see the module documentation.
pub(super) fn validate_profile(content_info: &asn1::ContentInfo) -> Result<ValidatedEvidence, PkixAttestError> {
    check_content_type(content_info)?;
    let signed_data = decode_signed_data(content_info)?;
    check_signed_data_version(&signed_data)?;
    check_crls_absent(&signed_data)?;
    let certificates = check_certificate_choices(&signed_data)?;
    let signer_info = check_one_signer_info(&signed_data)?;
    check_digest_algorithms(&signed_data, signer_info)?;
    let payload_der = check_encapsulated_content(&signed_data)?;
    check_signer_version(signer_info)?;
    check_sid_certificate_included(signer_info, &certificates)?;
    check_signed_attributes(signer_info)?;
    let payload = check_payload(&payload_der)?;
    Ok(ValidatedEvidence { signed_data, payload, payload_der, certificates })
}

/// The one `SignerInfo` of Evidence that passed [`validate_profile`].
pub(super) fn only_signer_info(signed_data: &asn1::SignedData) -> Option<&asn1::SignerInfo> {
    match signed_data.signer_infos.to_vec()[..] {
        [signer_info] => Some(signer_info),
        _ => None,
    }
}

/// > "`contentType` MUST be `id-signedData` (1.2.840.113549.1.7.2)."
///
/// This is checked before the content is decoded, so that content of another type is never read as a `SignedData`.
fn check_content_type(content_info: &asn1::ContentInfo) -> Result<(), PkixAttestError> {
    if content_info.content_type != *oids::ID_SIGNED_DATA {
        return Err(PkixAttestError::ProfileViolation(format!(
            "ContentInfo.contentType: {}, expected id-signedData ({})",
            content_info.content_type,
            *oids::ID_SIGNED_DATA
        )));
    }
    Ok(())
}

/// > "`content` MUST contain a `SignedData`." and "The complete `ContentInfo` MUST be DER encoded."
///
/// The `content` slot is checked for well-formedness first: exactly one TLV, with definite and minimal lengths,
/// nested to the bottom. That one check covers every other opaque slot inside it (`certificates` and `crls`
/// elements, `issuerAndSerialNumber.issuer`, attribute values, and what is nested in them such as
/// `signing-certificate-v2`'s `policies`), which the model never decodes, so comparing a re-encoding could not see
/// inside them. The content is then decoded, and must re-encode to the same bytes (which also catches a `SET OF`
/// that is not in DER order).
fn decode_signed_data(content_info: &asn1::ContentInfo) -> Result<asn1::SignedData, PkixAttestError> {
    let der = content_info.content.as_bytes();
    check_slot("ContentInfo.content", der)?;
    decode_canonical(der, "ContentInfo.content", "a SignedData")
}

/// > "`version` MUST be 3. This follows from `eContentType` being a value other than `id-data`."
fn check_signed_data_version(signed_data: &asn1::SignedData) -> Result<(), PkixAttestError> {
    if signed_data.version != Integer::from(3) {
        return Err(PkixAttestError::ProfileViolation(format!(
            "SignedData.version: {}, expected 3",
            signed_data.version
        )));
    }
    Ok(())
}

/// > "`crls` MUST be absent."
fn check_crls_absent(signed_data: &asn1::SignedData) -> Result<(), PkixAttestError> {
    if signed_data.crls.is_some() {
        return Err(PkixAttestError::ProfileViolation("SignedData.crls: present, expected absent".into()));
    }
    Ok(())
}

/// > "`certificates`, when present, MUST use only the `certificate` alternative of `CertificateChoices`; the
/// > `extendedCertificate`, `v1AttrCert`, `v2AttrCert` and `other` alternatives MUST NOT be used."
///
/// The alternatives are told apart by tag: the `certificate` alternative is a universal SEQUENCE, the others are
/// `[0]` to `[3]`. Every certificate must also parse as an X.509 certificate, in canonical DER. Returns them in the
/// order they were read.
fn check_certificate_choices(signed_data: &asn1::SignedData) -> Result<Vec<CryptoCertificate>, PkixAttestError> {
    const UNIVERSAL_CONSTRUCTED_SEQUENCE: u8 = 0x30;
    const ALTERNATIVES: [&str; 4] = ["extendedCertificate", "v1AttrCert", "v2AttrCert", "other"];

    let mut certificates = Vec::new();
    for (index, element) in signed_data.certificates.iter().flat_map(|elements| elements.to_vec()).enumerate() {
        let der = element.as_bytes();
        let tag = der[0]; // `decode_signed_data` has found every slot to be a well-formed TLV.
        if tag != UNIVERSAL_CONSTRUCTED_SEQUENCE {
            let context_alternative = tag & 0xc0 == 0x80 && (tag & 0x1f) < 4;
            return Err(if context_alternative {
                PkixAttestError::ProfileViolation(format!(
                    "SignedData.certificates[{index}]: the {} alternative of CertificateChoices (tag [{}]) is not allowed, only certificate",
                    ALTERNATIVES[usize::from(tag & 0x1f)],
                    tag & 0x1f
                ))
            } else {
                PkixAttestError::InvalidEncoding(format!(
                    "SignedData.certificates[{index}]: tag {tag:#04x} is not a CertificateChoices alternative"
                ))
            });
        }
        certificates.push(CryptoCertificate::from_der(der).map_err(|error| {
            PkixAttestError::InvalidEncoding(format!("SignedData.certificates[{index}] is not a valid certificate: {error}"))
        })?);
    }
    Ok(certificates)
}

/// > "`signerInfos` MUST contain exactly one `SignerInfo`, which is the signature by the Attestation Key of the
/// > Attester." and "Parsers MAY accept Evidence containing multiple `SignerInfo` values where the semantics are
/// > defined elsewhere [...]. Otherwise, parsers MUST reject Evidence containing more than one `SignerInfo`."
///
/// LibAttest defines no such semantics, so more than one is rejected.
fn check_one_signer_info(signed_data: &asn1::SignedData) -> Result<&asn1::SignerInfo, PkixAttestError> {
    only_signer_info(signed_data).ok_or_else(|| {
        PkixAttestError::ProfileViolation(format!(
            "SignedData.signerInfos: {} entries, expected exactly one",
            signed_data.signer_infos.len()
        ))
    })
}

/// > "`digestAlgorithms` MUST contain the digest algorithm of the `SignerInfo`, and SHOULD NOT contain any other
/// > algorithm."
///
/// Only the MUST is checked. An entry is the `SignerInfo`'s if its whole `AlgorithmIdentifier` encodes to the
/// same bytes as the `SignerInfo`'s `digestAlgorithm`. Any other entry is accepted in every mode, and reported by
/// `unrecognized()`.
fn check_digest_algorithms(signed_data: &asn1::SignedData, signer_info: &asn1::SignerInfo) -> Result<(), PkixAttestError> {
    // TODO: (review question 4) Is an exact match of the whole `AlgorithmIdentifier` right, or should it be by OID?
    //   Today: if one of the two has NULL parameters and the other has none, they do not match, and the Evidence
    //   is rejected in every mode.
    //   But RFC 5754 section 2 has receivers accept both forms for SHA-2, so this could reject valid CMS from
    //   other producers.
    //   Suggestion: compare the `algorithm` OIDs only, here and in `unused_digest_algorithms` in
    //   pkix_evidence/lenient.rs. See also draft-ambiguities.md question 15.
    let encode_algorithm = |algorithm| {
        encode(algorithm).map_err(|error| PkixAttestError::InvalidEncoding(format!("digest algorithm: {error}")))
    };
    let signer_digest = encode_algorithm(&signer_info.digest_algorithm)?;
    let mut contained = false;
    for algorithm in signed_data.digest_algorithms.to_vec() {
        // Compared against every entry, not stopping at the first match.
        contained |= ct::ct_eq_bytes(&encode_algorithm(algorithm)?, &signer_digest);
    }
    if !contained {
        return Err(PkixAttestError::ProfileViolation(format!(
            "SignedData.digestAlgorithms: does not contain the SignerInfo's digest algorithm {}",
            signer_info.digest_algorithm.algorithm
        )));
    }
    Ok(())
}

/// > "`encapContentInfo.eContentType` MUST be `id-ct-pkixEvidence`. `encapContentInfo.eContent` MUST be present
/// > and MUST contain exactly one DER-encoded `PkixEvidence`."
///
/// This checks the type and the presence, and returns the `eContent` bytes. [`check_payload`] checks that they are
/// one `PkixEvidence`.
fn check_encapsulated_content(signed_data: &asn1::SignedData) -> Result<Vec<u8>, PkixAttestError> {
    let encapsulated = &signed_data.encap_content_info;
    if encapsulated.e_content_type != *oids::ID_CT_PKIX_EVIDENCE {
        return Err(PkixAttestError::ProfileViolation(format!(
            "encapContentInfo.eContentType: {}, expected id-ct-pkixEvidence ({})",
            encapsulated.e_content_type,
            *oids::ID_CT_PKIX_EVIDENCE
        )));
    }
    match &encapsulated.e_content {
        Some(content) => Ok(content.to_vec()),
        None => Err(PkixAttestError::ProfileViolation(
            "encapContentInfo.eContent: absent, expected the PkixEvidence (detached content is not allowed)".into(),
        )),
    }
}

/// > "`version` MUST be 1 when `sid` uses `issuerAndSerialNumber` and MUST be 3 when `sid` uses
/// > `subjectKeyIdentifier`."
fn check_signer_version(signer_info: &asn1::SignerInfo) -> Result<(), PkixAttestError> {
    let (expected, form) = match signer_info.sid {
        asn1::SignerIdentifier::IssuerAndSerialNumber(_) => (1, "issuerAndSerialNumber"),
        asn1::SignerIdentifier::SubjectKeyIdentifier(_) => (3, "subjectKeyIdentifier"),
    };
    if signer_info.version != Integer::from(expected) {
        return Err(PkixAttestError::ProfileViolation(format!(
            "SignerInfo.version: {}, expected {expected} for a sid of {form}",
            signer_info.version
        )));
    }
    Ok(())
}

/// > "When the Attestation Key is certified by an X.509 certificate, `sid` MUST identify that AK certificate,
/// > using either `issuerAndSerialNumber` or `subjectKeyIdentifier`, and that AK certificate MUST be included in
/// > `SignedData.certificates`."
///
/// For `issuerAndSerialNumber` the certificate is identified by itself, so one with that issuer and serial number
/// must be included (issuer DER and serial number are compared byte for byte). A `subjectKeyIdentifier` that
/// matches no included certificate is not an error here: the draft's "environments where X.509 certificates are
/// not used" identify the key by a `subjectKeyIdentifier` alone, and the Verifier gets the key by other means.
fn check_sid_certificate_included(
    signer_info: &asn1::SignerInfo,
    certificates: &[CryptoCertificate],
) -> Result<(), PkixAttestError> {
    let asn1::SignerIdentifier::IssuerAndSerialNumber(sid) = &signer_info.sid else {
        return Ok(());
    };
    let serial = encode(&sid.serial_number)
        .map_err(|error| PkixAttestError::InvalidEncoding(format!("SignerInfo.sid serialNumber: {error}")))?;
    let mut included = false;
    for certificate in certificates {
        let describe = |error| PkixAttestError::InvalidEncoding(format!("included certificate: {error}"));
        let issuer_matches = ct::ct_eq_bytes(&certificate.issuer_der().map_err(describe)?, sid.issuer.as_bytes());
        let serial_matches = ct::ct_eq_bytes(&certificate.serial_number_der().map_err(describe)?, &serial);
        included |= issuer_matches & serial_matches;
    }
    if !included {
        return Err(PkixAttestError::ProfileViolation(
            "SignerInfo.sid: issuerAndSerialNumber names a certificate that is not in SignedData.certificates".into(),
        ));
    }
    Ok(())
}

/// > "`signedAttrs` MUST be present, and MUST be as described in [Signed Attributes]." with "The
/// > `SignerInfo.signedAttrs` MUST contain: exactly one `content-type` attribute, whose value is
/// > `id-ct-pkixEvidence`; and, exactly one `message-digest` attribute."
///
/// Each of these attributes has one value (RFC 5652 sections 11.1 and 11.2). When `signing-certificate-v2` is
/// present its value must decode as a `SigningCertificateV2`; its absence is accepted ("SHOULD", not "MUST").
///
/// > "`signedAttrs` MUST NOT contain a `signing-time` attribute as this data is included explicitly within the
/// > `PkixEvidence.transaction.timestamp`."
///
/// That MUST is the one that a less strict mode relaxes: LibAttest never reads `signing-time`, so Lenient ignores
/// and reports it, and Strict rejects it as unrecognized (`parser::unrecognized_attribute_items` lists it). So it,
/// like every other signed attribute, is accepted here; see the module documentation.
fn check_signed_attributes(signer_info: &asn1::SignerInfo) -> Result<(), PkixAttestError> {
    let Some(attributes) = &signer_info.signed_attrs else {
        return Err(PkixAttestError::ProfileViolation("SignerInfo.signedAttrs: absent, expected present".into()));
    };
    let attributes = attributes.to_vec();

    let content_type = single_attribute(&attributes, &oids::ID_CONTENT_TYPE, "content-type")?;
    let content_type: ObjectIdentifier = decode_canonical(content_type.as_bytes(), "the content-type value", "an OBJECT IDENTIFIER")?;
    if content_type != *oids::ID_CT_PKIX_EVIDENCE {
        return Err(PkixAttestError::ProfileViolation(format!(
            "signedAttrs content-type: {content_type}, expected id-ct-pkixEvidence ({})",
            *oids::ID_CT_PKIX_EVIDENCE
        )));
    }

    let message_digest = single_attribute(&attributes, &oids::ID_MESSAGE_DIGEST, "message-digest")?;
    decode_canonical::<OctetString>(message_digest.as_bytes(), "the message-digest value", "an OCTET STRING")?;

    // TODO: (review question 1) Should more than one `signing-certificate-v2` attribute be rejected?
    //   Today: any number is accepted in every mode, and each one must decode. The draft only says the signed
    //   attributes "SHOULD contain exactly one".
    //   But RFC 5035 forbids more than one instance, and the draft says a Verifier "MUST check it according to
    //   RFC 5035" when it is present.
    //   Suggestion: reject a second one here as a `ProfileViolation`. See also draft-ambiguities.md question 17.
    for attribute in attributes.iter().filter(|attribute| attribute.attr_type == *oids::ID_AA_SIGNING_CERTIFICATE_V2) {
        let value = one_value(attribute, "signing-certificate-v2")?;
        decode_canonical::<asn1::SigningCertificateV2>(value.as_bytes(), "the signing-certificate-v2 value", "a SigningCertificateV2")?;
    }
    Ok(())
}

/// The value of the one attribute of type `oid` in `attributes`.
fn single_attribute<'a>(
    attributes: &[&'a asn1::Attribute],
    oid: &ObjectIdentifier,
    name: &str,
) -> Result<&'a rasn::prelude::Any, PkixAttestError> {
    let mut matching = attributes.iter().filter(|attribute| attribute.attr_type == *oid);
    match (matching.next(), matching.next()) {
        (Some(attribute), None) => one_value(attribute, name),
        (None, _) => Err(PkixAttestError::ProfileViolation(format!("signedAttrs: no {name} attribute, expected exactly one"))),
        (Some(_), Some(_)) => {
            let count = attributes.iter().filter(|attribute| attribute.attr_type == *oid).count();
            Err(PkixAttestError::ProfileViolation(format!("signedAttrs: {count} {name} attributes, expected exactly one")))
        }
    }
}

/// The single value of `attribute`.
fn one_value<'a>(attribute: &'a asn1::Attribute, name: &str) -> Result<&'a rasn::prelude::Any, PkixAttestError> {
    match attribute.attr_values.to_vec()[..] {
        [value] => Ok(value),
        _ => Err(PkixAttestError::ProfileViolation(format!(
            "signedAttrs {name}: {} values, expected exactly one",
            attribute.attr_values.len()
        ))),
    }
}

/// > "`encapContentInfo.eContent` [...] MUST contain exactly one DER-encoded `PkixEvidence`."
///
/// The bytes must decode as one canonical-DER `PkixEvidence` with nothing after it, and pass its structural
/// validation (claim types, duplicates, FIPS and Common Criteria levels, `device-bound`, and so on).
fn check_payload(payload_der: &[u8]) -> Result<asn1::PkixEvidence, PkixAttestError> {
    let payload: asn1::PkixEvidence = decode_canonical(payload_der, "eContent", "a PkixEvidence")?;
    payload.validate().map_err(PkixAttestError::profile_violation)?;
    Ok(payload)
}

/// An opaque slot must be exactly one well-formed DER TLV.
fn check_slot(name: &str, der: &[u8]) -> Result<(), PkixAttestError> {
    check_tlv(der).map_err(|error| PkixAttestError::InvalidEncoding(format!("{name}: {error}")))
}

/// Decodes `der` as a `T` with nothing after it, and requires that `T` re-encodes to the same bytes.
fn decode_canonical<T: rasn::Decode + rasn::Encode>(der: &[u8], name: &str, expected: &str) -> Result<T, PkixAttestError> {
    let value = decode_der_exact::<T>(der)
        .map_err(|error| PkixAttestError::InvalidEncoding(format!("{name} is not {expected}: {error}")))?;
    let reencoded = encode(&value).map_err(|error| PkixAttestError::InvalidEncoding(format!("{name}: {error}")))?;
    if !ct::ct_eq_bytes(&reencoded, der) {
        return Err(PkixAttestError::InvalidEncoding(format!("{name} is not canonical DER")));
    }
    Ok(value)
}
