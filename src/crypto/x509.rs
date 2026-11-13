//! X.509 certificates, CSRs and a small local test CA, implemented with RustCrypto's `x509-cert`.
//!
//! The local CA exists for testing only. It keeps no issuance database and is not a production CA.

use super::mldsa::algorithm_identifier;
use super::{CryptoError, ExtensionRequests, KeyUsageBit, Signer, SigningAlg};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use bouncycastle_core::traits::RNG;
use der::asn1::{BitString, ObjectIdentifier, OctetString, SetOfVec};
use der::flagset::FlagSet;
use der::{Any, Decode, Encode, Tag, Tagged};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x509_cert::certificate::{TbsCertificate, Version};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages};
use x509_cert::name::Name;
use x509_cert::request::{CertReq, CertReqInfo, ExtensionReq};
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::{Time, Validity};

const OID_BASIC_CONSTRAINTS: &str = "2.5.29.19";
const OID_KEY_USAGE: &str = "2.5.29.15";
const OID_EXTENDED_KEY_USAGE: &str = "2.5.29.37";

fn encoding(error: der::Error) -> CryptoError {
    CryptoError::Encoding(error.to_string())
}

/// A parsed X.509 certificate. Only canonical DER is accepted, so [`Certificate::der`] returns
/// exactly the bytes that were parsed. Parsing is not trust or path validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    der: Vec<u8>,
    inner: x509_cert::Certificate,
}

impl Certificate {
    /// Parse exactly one canonical DER certificate.
    pub fn from_der(der: &[u8]) -> Result<Self, CryptoError> {
        let invalid = |e: String| CryptoError::InvalidCertificate(e);
        let inner = x509_cert::Certificate::from_der(der).map_err(|e| invalid(e.to_string()))?;
        let reencoded = inner.to_der().map_err(|e| invalid(e.to_string()))?;
        if reencoded != der {
            return Err(invalid("non-canonical DER encoding".into()));
        }
        Ok(Self {
            der: der.to_vec(),
            inner,
        })
    }

    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// The subject name in RFC 4514 form, for display only.
    pub fn subject_string(&self) -> String {
        self.inner.tbs_certificate.subject.to_string()
    }

    /// Complete DER `SubjectPublicKeyInfo` of the certified key.
    pub fn subject_public_key_info_der(&self) -> Result<Vec<u8>, CryptoError> {
        self.inner
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .map_err(encoding)
    }

    /// The signature algorithm of the certified public key.
    pub fn signing_alg(&self) -> Result<SigningAlg, CryptoError> {
        let oid = self.inner.tbs_certificate.subject_public_key_info.algorithm.oid.to_string();
        SigningAlg::from_oid(&oid).ok_or(CryptoError::UnsupportedCertificateAlgorithm(oid))
    }

    /// Validity bounds as seconds since the Unix epoch.
    pub fn validity_unix_seconds(&self) -> (u64, u64) {
        let validity = &self.inner.tbs_certificate.validity;
        (
            validity.not_before.to_unix_duration().as_secs(),
            validity.not_after.to_unix_duration().as_secs(),
        )
    }

    /// Check that this certificate certifies the signer's public key and algorithm.
    /// This is neither signature verification nor trust validation. Any doubt fails closed.
    pub fn check_matches_signer(&self, signer: &dyn Signer) -> Result<(), CryptoError> {
        let spki = &self.inner.tbs_certificate.subject_public_key_info;
        if spki.algorithm != algorithm_identifier(signer.algorithm()) {
            return Err(CryptoError::CertificateAlgorithmMismatch);
        }
        let signer_spki = signer
            .subject_public_key_info_der()
            .map_err(|e| CryptoError::CertificateKeyComparison(e.to_string()))?;
        let certificate_spki = self
            .subject_public_key_info_der()
            .map_err(|e| CryptoError::CertificateKeyComparison(e.to_string()))?;
        if signer_spki == certificate_spki {
            Ok(())
        } else {
            Err(CryptoError::CertificateKeyMismatch)
        }
    }

    /// Compare the subject names of two certificates using the RFC 5280 §7.1 matching rules:
    /// attribute types are compared by OID, string values with case folding and whitespace
    /// normalization regardless of their string type, and multi-valued RDNs as sets. Returns an
    /// error, not `false`, when a name cannot be compared safely.
    pub fn subject_matches(&self, other: &Certificate) -> Result<bool, CryptoError> {
        names_match(&self.inner.tbs_certificate.subject, &other.inner.tbs_certificate.subject)
    }
}

fn names_match(a: &Name, b: &Name) -> Result<bool, CryptoError> {
    let a = canonical_name(a)?;
    let b = canonical_name(b)?;
    Ok(a == b)
}

fn canonical_name(name: &Name) -> Result<Vec<Vec<(String, Vec<u8>)>>, CryptoError> {
    let mut rdns = Vec::new();
    for rdn in name.0.iter() {
        let mut attributes = Vec::new();
        for attribute in rdn.0.iter() {
            attributes.push((attribute.oid.to_string(), canonical_value(&attribute.value)?));
        }
        attributes.sort();
        rdns.push(attributes);
    }
    Ok(rdns)
}

fn canonical_value(value: &Any) -> Result<Vec<u8>, CryptoError> {
    let comparison_error = |what: &str| CryptoError::DnComparison(format!("undecodable {what} attribute value"));
    let bytes = value.value();
    let text: Option<String> = match value.tag() {
        Tag::Utf8String | Tag::PrintableString | Tag::Ia5String => Some(
            String::from_utf8(bytes.to_vec()).map_err(|_| comparison_error("UTF-8/printable/IA5 string"))?,
        ),
        Tag::TeletexString => Some(bytes.iter().map(|&b| b as char).collect()),
        Tag::BmpString => {
            if bytes.len() % 2 != 0 {
                return Err(comparison_error("BMP string"));
            }
            let units: Vec<u16> = bytes.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
            Some(String::from_utf16(&units).map_err(|_| comparison_error("BMP string"))?)
        }
        // UniversalString has no named tag in `der`.
        _ if value.tag().octet() == 0x1c => {
            if bytes.len() % 4 != 0 {
                return Err(comparison_error("Universal string"));
            }
            let mut text = String::new();
            for chunk in bytes.chunks(4) {
                let code = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                text.push(char::from_u32(code).ok_or_else(|| comparison_error("Universal string"))?);
            }
            Some(text)
        }
        _ => None,
    };
    match text {
        Some(text) => {
            let folded = text.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
            let mut out = vec![b's'];
            out.extend_from_slice(folded.as_bytes());
            Ok(out)
        }
        None => {
            let mut out = vec![b'r'];
            out.extend(value.to_der().map_err(|_| comparison_error("non-string"))?);
            Ok(out)
        }
    }
}

/// Parse certificates from the content of a file, detecting the format by content rather than name.
/// DER input is one or more concatenated certificates; PEM input is one or more `CERTIFICATE` blocks.
/// Anything else, including unrelated PEM blocks or stray text, is rejected.
pub fn parse_certificates(input: &[u8]) -> Result<Vec<Certificate>, CryptoError> {
    let invalid = |e: &str| CryptoError::InvalidCertificate(e.to_string());
    let trimmed = input.trim_ascii_start();
    if trimmed.is_empty() {
        return Err(invalid("empty certificate input"));
    }
    let mut certificates = Vec::new();
    if trimmed.starts_with(b"-----BEGIN") {
        let text = std::str::from_utf8(trimmed).map_err(|_| invalid("PEM input is not text"))?;
        for der in parse_pem_blocks(text)? {
            certificates.push(Certificate::from_der(&der)?);
        }
    } else {
        let mut rest = input;
        while !rest.is_empty() {
            let length = der_element_length(rest).ok_or_else(|| invalid("malformed DER certificate"))?;
            certificates.push(Certificate::from_der(&rest[..length])?);
            rest = &rest[length..];
        }
    }
    Ok(certificates)
}

fn der_element_length(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 2 || bytes[0] != 0x30 {
        return None;
    }
    let (header, length) = match bytes[1] {
        n if n < 0x80 => (2, n as usize),
        0x80 => return None,
        n => {
            let count = (n & 0x7f) as usize;
            if count > 4 || bytes.len() < 2 + count {
                return None;
            }
            (2 + count, bytes[2..2 + count].iter().fold(0usize, |acc, &b| (acc << 8) | b as usize))
        }
    };
    let total = header.checked_add(length)?;
    (total <= bytes.len()).then_some(total)
}

fn parse_pem_blocks(text: &str) -> Result<Vec<Vec<u8>>, CryptoError> {
    let invalid = |e: &str| CryptoError::InvalidCertificate(e.to_string());
    let mut blocks = Vec::new();
    let mut body: Option<String> = None;
    for line in text.lines().map(str::trim) {
        match &mut body {
            None => {
                if line.is_empty() {
                    continue;
                }
                match line.strip_prefix("-----BEGIN ").and_then(|l| l.strip_suffix("-----")) {
                    Some("CERTIFICATE") => body = Some(String::new()),
                    Some(_) => return Err(invalid("unrelated PEM block")),
                    None => return Err(invalid("unexpected text outside a PEM block")),
                }
            }
            Some(buffer) => {
                if line == "-----END CERTIFICATE-----" {
                    let der = BASE64_STANDARD
                        .decode(buffer.as_bytes())
                        .map_err(|_| invalid("malformed PEM base64"))?;
                    blocks.push(der);
                    body = None;
                } else if line.starts_with("-----") {
                    return Err(invalid("mismatched PEM block"));
                } else {
                    buffer.push_str(line);
                }
            }
        }
    }
    if body.is_some() {
        return Err(invalid("unterminated PEM block"));
    }
    if blocks.is_empty() {
        return Err(invalid("no certificate found"));
    }
    Ok(blocks)
}

fn parse_name(dn: &str) -> Result<Name, CryptoError> {
    Name::from_str(dn).map_err(|e| CryptoError::InvalidDistinguishedName(format!("{dn:?}: {e}")))
}

fn sign_bits(signer: &dyn Signer, message: &[u8]) -> Result<BitString, CryptoError> {
    let signature = signer.sign(message)?;
    if signature.is_empty() {
        return Err(CryptoError::Signing("empty signature".into()));
    }
    BitString::from_bytes(&signature).map_err(encoding)
}

fn signer_algorithm(signer: &dyn Signer) -> AlgorithmIdentifierOwned {
    algorithm_identifier(signer.algorithm())
}

fn extension<T: Encode>(oid: &str, critical: bool, value: &T) -> Result<Extension, CryptoError> {
    Ok(Extension {
        extn_id: ObjectIdentifier::new_unwrap(oid),
        critical,
        extn_value: OctetString::new(value.to_der().map_err(encoding)?).map_err(encoding)?,
    })
}

fn requested_extensions(requests: &ExtensionRequests) -> Result<Vec<Extension>, CryptoError> {
    let mut extensions = Vec::new();
    if !requests.key_usage.is_empty() {
        extensions.push(key_usage_extension(&requests.key_usage)?);
    }
    if !requests.extended_key_usage.is_empty() {
        let mut oids = Vec::new();
        for oid in &requests.extended_key_usage {
            let oid = ObjectIdentifier::new(oid)
                .map_err(|e| CryptoError::Encoding(format!("invalid extended key usage OID {oid:?}: {e}")))?;
            if !oids.contains(&oid) {
                oids.push(oid);
            }
        }
        extensions.push(extension(
            OID_EXTENDED_KEY_USAGE,
            requests.extended_key_usage_critical,
            &ExtendedKeyUsage(oids),
        )?);
    }
    Ok(extensions)
}

fn key_usage_extension(bits: &[KeyUsageBit]) -> Result<Extension, CryptoError> {
    let mut flags = FlagSet::<KeyUsages>::default();
    for bit in bits {
        flags |= match bit {
            KeyUsageBit::DigitalSignature => KeyUsages::DigitalSignature,
            KeyUsageBit::KeyCertSign => KeyUsages::KeyCertSign,
        };
    }
    extension(OID_KEY_USAGE, true, &KeyUsage(flags))
}

fn basic_constraints(ca: bool) -> Result<Extension, CryptoError> {
    extension(
        OID_BASIC_CONSTRAINTS,
        true,
        &BasicConstraints {
            ca,
            path_len_constraint: None,
        },
    )
}

/// Create a PKCS#10 CSR for `signer`'s public key, with a proof-of-possession signature over the
/// DER `CertificationRequestInfo`. With empty `extensions`, no extension request is included.
/// `subject_dn` is an RFC 4514 string such as `CN=Attestation Key,O=Example\, Inc.`.
pub fn create_csr(signer: &dyn Signer, subject_dn: &str, extensions: &ExtensionRequests) -> Result<Vec<u8>, CryptoError> {
    let subject = parse_name(subject_dn)?;
    let public_key =
        SubjectPublicKeyInfoOwned::from_der(&signer.subject_public_key_info_der()?).map_err(encoding)?;
    let mut attributes = SetOfVec::new();
    let requested = requested_extensions(extensions)?;
    if !requested.is_empty() {
        let attribute = x509_cert::attr::Attribute::try_from(ExtensionReq(requested)).map_err(encoding)?;
        attributes.insert(attribute).map_err(encoding)?;
    }
    let info = CertReqInfo {
        version: x509_cert::request::Version::V1,
        subject,
        public_key,
        attributes,
    };
    let signature = sign_bits(signer, &info.to_der().map_err(encoding)?)?;
    CertReq {
        info,
        algorithm: signer_algorithm(signer),
        signature,
    }
    .to_der()
    .map_err(encoding)
}

/// A positive, nonzero 16-octet serial number from the OS-seeded Bouncy Castle RNG.
fn random_serial() -> Result<SerialNumber, CryptoError> {
    let mut rng = bouncycastle_rng::DefaultRNG::default();
    let mut bytes = rng
        .next_bytes(16)
        .map_err(|e| CryptoError::Randomness(format!("{e:?}")))?;
    if bytes.len() != 16 {
        return Err(CryptoError::Randomness("short read from the random number generator".into()));
    }
    // Clear the sign bit and set the next one so the integer is positive, nonzero and 16 octets.
    bytes[0] = (bytes[0] & 0x7f) | 0x40;
    SerialNumber::new(&bytes).map_err(encoding)
}

fn unix_now() -> Result<u64, CryptoError> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| CryptoError::Encoding(e.to_string()))?
        .as_secs())
}

fn time(seconds: u64) -> Result<Time, CryptoError> {
    Time::try_from(UNIX_EPOCH + Duration::from_secs(seconds)).map_err(encoding)
}

fn assemble(
    signer: &dyn Signer,
    serial_number: SerialNumber,
    issuer: Name,
    subject: Name,
    validity: Validity,
    subject_public_key_info: SubjectPublicKeyInfoOwned,
    extensions: Vec<Extension>,
) -> Result<Certificate, CryptoError> {
    let signature_algorithm = signer_algorithm(signer);
    let tbs_certificate = TbsCertificate {
        version: Version::V3,
        serial_number,
        signature: signature_algorithm.clone(),
        issuer,
        validity,
        subject,
        subject_public_key_info,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions),
    };
    let signature = sign_bits(signer, &tbs_certificate.to_der().map_err(encoding)?)?;
    let certificate = x509_cert::Certificate {
        tbs_certificate,
        signature_algorithm,
        signature,
    };
    Certificate::from_der(&certificate.to_der().map_err(encoding)?)
}

/// Create a self-signed CA certificate (CA basic constraints, `keyCertSign`) valid for `validity_days`.
///
/// **For development and testing only.** This is not a production CA; never use it to issue
/// certificates that anything should trust.
pub fn create_test_ca_certificate(signer: &dyn Signer, subject_dn: &str, validity_days: u32) -> Result<Certificate, CryptoError> {
    let subject = parse_name(subject_dn)?;
    let now = unix_now()?;
    let validity = Validity {
        not_before: time(now)?,
        not_after: time(now + u64::from(validity_days) * 86_400)?,
    };
    let public_key =
        SubjectPublicKeyInfoOwned::from_der(&signer.subject_public_key_info_der()?).map_err(encoding)?;
    assemble(
        signer,
        random_serial()?,
        subject.clone(),
        subject,
        validity,
        public_key,
        vec![basic_constraints(true)?, key_usage_extension(&[KeyUsageBit::KeyCertSign])?],
    )
}

/// **For development and testing only**, together with [`create_test_ca_certificate`].
///
/// Issue an end-entity certificate for `subject_spki_der` from `ca`, signed by `ca_signer`, which must
/// hold the CA certificate's key. The validity is `validity_days` from now, never extending past the
/// CA certificate's own validity.
pub fn issue_certificate(
    ca: &Certificate,
    ca_signer: &dyn Signer,
    subject_dn: &str,
    subject_spki_der: &[u8],
    extensions: &ExtensionRequests,
    validity_days: u32,
) -> Result<Certificate, CryptoError> {
    ca.check_matches_signer(ca_signer)?;
    let subject = parse_name(subject_dn)?;
    let public_key = SubjectPublicKeyInfoOwned::from_der(subject_spki_der).map_err(encoding)?;
    let (ca_not_before, ca_not_after) = ca.validity_unix_seconds();
    let not_before = unix_now()?.max(ca_not_before);
    let not_after = (not_before + u64::from(validity_days) * 86_400).min(ca_not_after);
    if not_before >= not_after {
        return Err(CryptoError::InvalidCertificate("the CA certificate is not currently valid".into()));
    }
    let mut all_extensions = vec![basic_constraints(false)?];
    all_extensions.extend(requested_extensions(extensions)?);
    assemble(
        ca_signer,
        random_serial()?,
        ca.inner.tbs_certificate.subject.clone(),
        subject,
        Validity {
            not_before: time(not_before)?,
            not_after: time(not_after)?,
        },
        public_key,
        all_extensions,
    )
}
