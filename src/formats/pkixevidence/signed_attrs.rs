//! Helpers for creating and parsing the signed attributes on a CMS `SignerInfo`.
//! The parts of a `SignerInfo` that come from the signer's key: its digest algorithm and its `sid`,
//! and the signed attributes: building them, and encoding them for signing.

use rasn::prelude::{Any, Integer, ObjectIdentifier, OctetString, SetOf};

use crate::codecs::cms::digest_algorithm_for;
use crate::codecs::der::{decode_der_exact, encode, encode_any};
use crate::crypto::ak::Ak;
use crate::crypto::x509::{rfc5280_key_identifier, Certificate as CryptoCertificate};
use crate::crypto::{digest, DigestAlgorithm};
use crate::formats::pkixevidence::{asn1, oids};
use crate::formats::pkixevidence::errors::{EvidenceValidationError as Invalid, PkixEvidenceError};

/// The digest algorithm of the signer with this key: the Attester's, or a countersigner's.
/// [`PkixEvidenceError::Signer`] for a key type that has none.
pub(super) fn signer_digest(ak: &Ak) -> Result<DigestAlgorithm, PkixEvidenceError> {
    digest_algorithm_for(&ak.spki_der()?).ok_or_else(|| {
        PkixEvidenceError::Signer("No CMS digest algorithm is known for the signer's key type.".to_string())
    })
}

/// The `sid` that names `ak`; see [`PkixEvidenceBuilder::sign`].
pub(super) fn signer_identifier(ak: &Ak, key_id: Option<&[u8]>) -> Result<asn1::SignerIdentifier, PkixEvidenceError> {
    let subject_key_identifier = match (key_id, ak) {
        (Some(key_id), _) => key_id.to_vec(),
        (None, Ak::Spki(spki)) => rfc5280_key_identifier(spki)?,
        (None, Ak::Certificate { certificate, .. }) => {
            return Ok(asn1::SignerIdentifier::IssuerAndSerialNumber(asn1::IssuerAndSerialNumber {
                issuer: Any::new(certificate.issuer_der()?),
                serial_number: decode_der_exact::<Integer>(&certificate.serial_number_der()?)
                    .map_err(|_| Invalid::InvalidEncoding)?,
            }));
        }
    };
    Ok(asn1::SignerIdentifier::SubjectKeyIdentifier(OctetString::from(subject_key_identifier)))
}

/// The signed attributes over the `eContent` octets `payload_der`: `content-type`, `message-digest`
/// and, for a certified AK, `signing-certificate-v2`. Nothing else, and in particular never
/// `signing-time`.
///
/// > "The `SignerInfo.signedAttrs` MUST contain: exactly one `content-type` attribute, whose value
/// > is `id-ct-pkixEvidence`; and, exactly one `message-digest` attribute."
///
/// The `ESSCertIDv2` (RFC 5035) is the SHA-256 hash of the certificate's DER, which is the default
/// `hashAlgorithm` and so is omitted. `issuerSerial` and `policies` are optional and omitted:
/// `certHash` alone identifies the certificate.
pub(super) fn build(
    digest_algorithm: DigestAlgorithm,
    payload_der: &[u8],
    certificate: Option<&CryptoCertificate>,
) -> Result<SetOf<asn1::Attribute>, PkixEvidenceError> {
    let message_digest = OctetString::from(digest(digest_algorithm, payload_der));
    let mut attributes = vec![
        attribute(&oids::ID_CONTENT_TYPE, value(&*oids::ID_CT_PKIX_EVIDENCE)?),
        attribute(&oids::ID_MESSAGE_DIGEST, value(&message_digest)?),
    ];
    if let Some(certificate) = certificate {
        attributes.push(signing_certificate_attribute(certificate)?);
    }
    Ok(SetOf::from_vec(attributes))
}

/// The signed attributes of a countersignature over `signature`, the contents octets of the
/// countersigned `SignerInfo.signature`: `message-digest`, `signing-certificate-v2` for a
/// countersigner with a certificate, and `extra`. There is no `content-type` (RFC 5652 section
/// 11.4).
pub(super) fn build_countersignature(
    digest_algorithm: DigestAlgorithm,
    signature: &[u8],
    certificate: Option<&CryptoCertificate>,
    extra: &[asn1::Attribute],
) -> Result<SetOf<asn1::Attribute>, PkixEvidenceError> {
    let message_digest = OctetString::from(digest(digest_algorithm, signature));
    let mut attributes = vec![attribute(&oids::ID_MESSAGE_DIGEST, value(&message_digest)?)];
    if let Some(certificate) = certificate {
        attributes.push(signing_certificate_attribute(certificate)?);
    }
    attributes.extend_from_slice(extra);
    Ok(SetOf::from_vec(attributes))
}

/// `signing-certificate-v2` naming `certificate` alone.
fn signing_certificate_attribute(certificate: &CryptoCertificate) -> Result<asn1::Attribute, PkixEvidenceError> {
    let signing_certificate = asn1::SigningCertificateV2 {
        certs: vec![asn1::EssCertIdV2 {
            // The DEFAULT, which the encoder therefore omits.
            hash_algorithm: asn1::sha256_algorithm_identifier(),
            cert_hash: OctetString::from(digest(DigestAlgorithm::Sha256, certificate.der())),
            issuer_serial: None,
        }],
        policies: None,
    };
    Ok(attribute(&oids::ID_AA_SIGNING_CERTIFICATE_V2, value(&signing_certificate)?))
}

/// The message that a signature of `signer_info` is made over: its signed attributes, DER-encoded.
///
/// RFC 5652 section 5.4: "A separate encoding of the signedAttrs field is performed for message
/// digest calculation. The IMPLICIT [0] tag in the signedAttrs is not used for the message digest
/// calculation; rather, an EXPLICIT SET OF tag is used." So although the `SignerInfo` holds the
/// attributes under the tag `[0]` (`0xA0`), what is signed starts with the universal `SET OF` tag
/// (`0x31`); the length and contents are the same. Encoding the attributes on their own, outside
/// the `SignerInfo`, gives that tag, and `rasn` puts the elements in DER order.
///
/// This is the one place this is done. Local and external signing use it, and so must verification.
pub(crate) fn signed_attrs_tbs(signer_info: &asn1::SignerInfo) -> Result<Vec<u8>, PkixEvidenceError> {
    let attributes = signer_info.signed_attrs.as_ref().ok_or(Invalid::SignedAttrsAbsent)?;
    encode(attributes).map_err(|_| Invalid::InvalidEncoding.into())
}

fn attribute(attr_type: &ObjectIdentifier, value: Any) -> asn1::Attribute {
    asn1::Attribute { attr_type: attr_type.clone(), attr_values: SetOf::from_vec(vec![value]) }
}

fn value<T: rasn::Encode>(value: &T) -> Result<Any, PkixEvidenceError> {
    encode_any(value).map_err(|_| Invalid::InvalidEncoding.into())
}

#[cfg(test)]
#[path = "tests/signed_attrs_tests.rs"]
mod signed_attrs_tests;
