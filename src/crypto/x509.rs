//! X.509 certificates, CSRs and a small local test CA, implemented with RustCrypto's `x509-cert`.
//!
//! The local CA exists for testing only. It keeps no issuance database and is not a production CA.

use super::{CryptoError, ExtensionRequests, KeyUsageBit, PublicKey, Signer, SigningAlg};
use bouncycastle_utils::ct;
use bouncycastle_core::traits::{HashOneShot, RNGExt};
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_pqc::mldsa::{MLDSA44_PK_LEN, MLDSA65_PK_LEN, MLDSA87_PK_LEN};
use der::asn1::{BitString, ObjectIdentifier, OctetString, SetOfVec, UtcTime};
use der::flagset::FlagSet;
use der::{Any, Decode, Encode, Tag, Tagged};
use pkcs8::DecodePublicKey;
use rsa::traits::PublicKeyParts;
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x509_cert::certificate::{TbsCertificate, Version};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::name::{GeneralName, GeneralNames};
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, CertificatePolicies, ExtendedKeyUsage, InhibitAnyPolicy, KeyUsage,
    KeyUsages, NameConstraints, PolicyConstraints, PolicyMappings, SubjectAltName, SubjectKeyIdentifier,
};
use x509_cert::name::Name;
use x509_cert::request::{CertReq, CertReqInfo, ExtensionReq};
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::{Time, Validity};
use crate::codecs;
use crate::codecs::der::{decode_der_exact, is_canonical_der};

// TODO: surely these exist in the X.509 library and don't need to be hard-coded here?
const OID_BASIC_CONSTRAINTS: &str = "2.5.29.19";
const OID_KEY_USAGE: &str = "2.5.29.15";
const OID_EXTENDED_KEY_USAGE: &str = "2.5.29.37";
const OID_SUBJECT_KEY_IDENTIFIER: &str = "2.5.29.14";
const OID_AUTHORITY_KEY_IDENTIFIER: &str = "2.5.29.35";
const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";

/// A pinned AK public key supplied out of band. A signer using it is trusted without a path.
pub struct SubjectPublicKey {
    pub spki_der: Vec<u8>,
    pub public_key: PublicKey,
}

/// Everything the caller configured to decide trust.
pub struct TrustedKeysAndCerts<'a> {
    pub ak_keys: &'a [SubjectPublicKey],
    /// These are not explicitly trusted TAs, but are provided to facilitate path-building.
    pub ak_certificates: &'a [Certificate],
    pub trust_anchors: &'a [Certificate],
}

// TODO: that's a weird function name
fn encoding(error: der::Error) -> CryptoError {
    CryptoError::Encoding(error.to_string())
}

/// True if `certificate` is in `list`. Every entry is compared, rather than stopping at the first
/// match.
pub fn contains_certificate<'a>(list: impl IntoIterator<Item = &'a Certificate>, certificate: &Certificate) -> bool {
    list.into_iter().fold(false, |found, existing| found | existing.same_der(certificate))
}

/// Adds those of `certificates` that are not in `list` yet. Verification tries a limited number of
/// certificates for a key ID, so a list given to it should not repeat them.
pub fn add_distinct_certificate(list: &mut Vec<Certificate>, certificates: Vec<Certificate>) {
    for certificate in certificates {
        if !contains_certificate(list.iter(), &certificate) {
            list.push(certificate);
        }
    }
}

/// `leaf` and then each certificate of `chain`, each distinct certificate once.
pub(crate) fn distinct_certificates(leaf: &Certificate, chain: &[Certificate]) -> Vec<Certificate> {
    let mut certificates = vec![leaf.clone()];
    for intermediate in chain {
        if !contains_certificate(certificates.iter(), intermediate) {
            certificates.push(intermediate.clone());
        }
    }
    certificates
}

/// A parsed X.509 certificate. Only canonical DER is accepted, so [`Certificate::der`] returns
/// exactly the bytes that were parsed. Parsing is neither verification nor path validation.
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
        if let Some(extensions) = &inner.tbs_certificate.extensions {
            let mut seen = std::collections::HashSet::new();
            for extension in extensions {
                if !seen.insert(extension.extn_id) {
                    return Err(invalid(format!("duplicate extension {}", extension.extn_id)));
                }
            }
        }
        let reencoded = inner.to_der().map_err(|e| invalid(e.to_string()))?;
        if !ct::ct_eq_bytes(&reencoded, der) {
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

    /// True if `other` is the same certificate: the same DER, compared in constant time.
    pub fn same_der(&self, other: &Certificate) -> bool {
        ct::ct_eq_bytes(self.der(), other.der())
    }

    /// True if the certificate has a Subject Key Identifier extension, and it is `key_id`. False
    /// if it has none, or the extension cannot be read.
    pub fn has_subject_key_identifier(&self, key_id: &[u8]) -> bool {
        let identifier = self.subject_key_identifier().ok().flatten();
        identifier.is_some_and(|identifier| ct::ct_eq_bytes(identifier.0.as_bytes(), key_id))
    }

    pub fn to_rasn_certificate(&self) -> Result<rasn_pkix::Certificate, CryptoError> {
        let err_msg = "Failed to encode certificate".to_string();
        if !is_canonical_der::<rasn_pkix::Certificate>(self.der()) {
            return Err(CryptoError::Encoding(err_msg));
        }
        decode_der_exact::<rasn_pkix::Certificate>(self.der()).map_err(|_| CryptoError::Encoding(err_msg))
    }

    /// Complete DER `SubjectPublicKeyInfo` of the certified key.
    pub fn subject_public_key_info_der(&self) -> Result<Vec<u8>, CryptoError> {
        self.inner
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .map_err(encoding)
    }

    /// The signing profile inferred from the certified public key's complete SPKI.
    pub fn signing_alg(&self) -> Result<SigningAlg, CryptoError> {
        signing_alg_from_spki(&self.inner.tbs_certificate.subject_public_key_info)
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
    /// This is neither signature verification nor path validation. Any doubt fails closed.
    pub fn check_matches_signer(&self, signer: &dyn Signer) -> Result<(), CryptoError> {
        let spki = &self.inner.tbs_certificate.subject_public_key_info;
        if self.signing_alg()? != signer.algorithm() {
            return Err(CryptoError::CertificateAlgorithmMismatch);
        }
        let signer_spki = signer
            .subject_public_key_info_der()
            .map_err(|e| CryptoError::CertificateKeyComparison(e.to_string()))?;
        let signer_spki = SubjectPublicKeyInfoOwned::from_der(&signer_spki)
            .map_err(|e| CryptoError::CertificateKeyComparison(e.to_string()))?;
        if public_keys_match(spki, &signer_spki, signer.algorithm())? {
            Ok(())
        } else {
            Err(CryptoError::CertificateKeyMismatch)
        }
    }

    pub(crate) fn subject_name(&self) -> &Name {
        &self.inner.tbs_certificate.subject
    }

    pub(crate) fn subject_is_empty(&self) -> bool {
        self.inner.tbs_certificate.subject.is_empty()
    }

    /// Decode the certificate's Key Usage extension, rejecting duplicates and malformed values.
    pub fn key_usage(&self) -> Result<Option<KeyUsage>, CryptoError> {
        self.extension("2.5.29.15")
            .map(|value| value.map(|(_, extension)| extension))
    }

    /// Decode the certificate's Extended Key Usage extension.
    pub fn extended_key_usage(&self) -> Result<Option<ExtendedKeyUsage>, CryptoError> {
        self.extension("2.5.29.37")
            .map(|value| value.map(|(_, extension)| extension))
    }

    /// Return the criticality of an extension identified by its dotted-decimal OID.
    pub fn extension_critical(&self, oid: &str) -> Result<Option<bool>, CryptoError> {
        self.extension_by_oid(oid)
            .map(|extension| extension.map(|extension| extension.critical))
    }

    /// Decode Basic Constraints, rejecting duplicate and malformed extension values.
    pub fn basic_constraints(&self) -> Result<Option<BasicConstraints>, CryptoError> {
        self.extension("2.5.29.19")
            .map(|value| value.map(|(_, extension)| extension))
    }

    pub(crate) fn extension<T: for<'a> Decode<'a>>(&self, oid: &str) -> Result<Option<(bool, T)>, CryptoError> {
        let Some(extension) = self.extension_by_oid(oid)? else {
            return Ok(None);
        };
        let value = T::from_der(extension.extn_value.as_bytes())
            .map_err(|error| CryptoError::InvalidCertificate(format!("invalid extension {oid}: {error}")))?;
        Ok(Some((extension.critical, value)))
    }

    pub(crate) fn extensions(&self) -> &[Extension] {
        self.inner.tbs_certificate.extensions.as_deref().unwrap_or(&[])
    }

    pub(crate) fn subject_alt_names(&self) -> Result<Option<SubjectAltName>, CryptoError> {
        self.extension("2.5.29.17")
            .map(|value| value.map(|(_, extension)| extension))
    }

    pub(crate) fn subject_key_identifier(&self) -> Result<Option<SubjectKeyIdentifier>, CryptoError> {
        self.extension("2.5.29.14")
            .map(|value| value.map(|(_, extension)| extension))
    }

    pub(crate) fn authority_key_identifier(&self) -> Result<Option<AuthorityKeyIdentifier>, CryptoError> {
        self.extension("2.5.29.35")
            .map(|value| value.map(|(_, extension)| extension))
    }

    pub(crate) fn name_constraints(&self) -> Result<Option<(bool, NameConstraints)>, CryptoError> {
        self.extension("2.5.29.30")
    }

    pub(crate) fn certificate_policies(&self) -> Result<Option<(bool, CertificatePolicies)>, CryptoError> {
        self.extension("2.5.29.32")
    }

    pub(crate) fn policy_mappings(&self) -> Result<Option<(bool, PolicyMappings)>, CryptoError> {
        self.extension("2.5.29.33")
    }

    pub(crate) fn policy_constraints(&self) -> Result<Option<(bool, PolicyConstraints)>, CryptoError> {
        self.extension("2.5.29.36")
    }

    pub(crate) fn inhibit_any_policy(&self) -> Result<Option<(bool, InhibitAnyPolicy)>, CryptoError> {
        self.extension("2.5.29.54")
    }

    /// Whether this certificate's issuer name is `issuer`'s subject name, using the RFC 5280 §7.1
    /// matching rules: attribute types are compared by OID, string values with case folding and
    /// whitespace normalization regardless of their string type, and multi-valued RDNs as sets.
    /// Returns an error, not `false`, when a name cannot be compared safely.
    pub(crate) fn issuer_matches(&self, issuer: &Certificate) -> Result<bool, CryptoError> {
        names_match(
            &self.inner.tbs_certificate.issuer,
            &issuer.inner.tbs_certificate.subject,
        )
    }

    pub(crate) fn issuer_matches_name(&self, name: &Name) -> Result<bool, CryptoError> {
        names_match(&self.inner.tbs_certificate.issuer, name)
    }

    pub(crate) fn authority_issuer_matches(&self, names: &GeneralNames) -> Result<bool, CryptoError> {
        for name in names {
            if let GeneralName::DirectoryName(name) = name {
                if self.issuer_matches_name(name)? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    pub(crate) fn is_self_issued(&self) -> Result<bool, CryptoError> {
        names_match(&self.inner.tbs_certificate.issuer, &self.inner.tbs_certificate.subject)
    }

    /// The DER of the issuer `Name`, as it is in the certificate.
    pub(crate) fn issuer_der(&self) -> Result<Vec<u8>, CryptoError> {
        self.inner.tbs_certificate.issuer.to_der().map_err(encoding)
    }

    /// The DER `INTEGER` of the serial number, as it is in the certificate.
    pub(crate) fn serial_number_der(&self) -> Result<Vec<u8>, CryptoError> {
        self.inner.tbs_certificate.serial_number.to_der().map_err(encoding)
    }

    pub(crate) fn serial_number_matches(&self, serial: &x509_cert::serial_number::SerialNumber) -> bool {
        ct::ct_eq_bytes(self.inner.tbs_certificate.serial_number.as_bytes(), serial.as_bytes())
    }

    pub(crate) fn verify_signed_by(&self, issuer: &Certificate) -> Result<(), CryptoError> {
        let tbs_algorithm_der = self.inner.tbs_certificate.signature.to_der().map_err(encoding)?;
        let algorithm_der = self.inner.signature_algorithm.to_der().map_err(encoding)?;
        if !ct::ct_eq_bytes(&tbs_algorithm_der, &algorithm_der) {
            return Err(CryptoError::InvalidCertificate(
                "TBSCertificate and Certificate signature algorithms differ".into(),
            ));
        }
        let tbs_der = self.inner.tbs_certificate.to_der().map_err(encoding)?;
        let signature = self.inner.signature.as_bytes().ok_or(CryptoError::InvalidSignature)?;
        let public_key = super::PublicKey::from_spki_der(&issuer.subject_public_key_info_der()?)?;
        public_key.verify(&algorithm_der, &tbs_der, signature)
    }

    fn extension_by_oid(&self, oid: &str) -> Result<Option<&Extension>, CryptoError> {
        let oid = ObjectIdentifier::from_str(oid)
            .map_err(|error| CryptoError::InvalidCertificate(format!("invalid extension OID {oid}: {error}")))?;
        let mut matches = self.extensions().iter().filter(|extension| extension.extn_id == oid);
        let extension = matches.next();
        if matches.next().is_some() {
            return Err(CryptoError::InvalidCertificate(format!("duplicate extension {oid}")));
        }
        Ok(extension)
    }
}

fn names_match(a: &Name, b: &Name) -> Result<bool, CryptoError> {
    let a = canonical_name(a)?;
    let b = canonical_name(b)?;
    Ok(a == b)
}

pub(crate) fn name_is_within(name: &Name, base: &Name) -> Result<bool, CryptoError> {
    let name = canonical_name(name)?;
    let base = canonical_name(base)?;
    Ok(name.starts_with(&base))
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
        Tag::Utf8String | Tag::PrintableString | Tag::Ia5String => {
            Some(String::from_utf8(bytes.to_vec()).map_err(|_| comparison_error("UTF-8/printable/IA5 string"))?)
        }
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

pub(super) fn signing_alg_from_spki(spki: &SubjectPublicKeyInfoOwned) -> Result<SigningAlg, CryptoError> {
    let oid = spki.algorithm.oid.to_string();
    if let Some(algorithm) = SigningAlg::from_oid(&oid) {
        if spki.algorithm.parameters.is_some() {
            return Err(CryptoError::InvalidCertificate(
                "ML-DSA SPKI parameters must be absent".into(),
            ));
        }
        let public_key = spki.subject_public_key.as_bytes().ok_or_else(|| {
            CryptoError::InvalidCertificate("ML-DSA public key BIT STRING is not octet-aligned".into())
        })?;
        let expected_length = match algorithm {
            SigningAlg::MlDsa44 => MLDSA44_PK_LEN,
            SigningAlg::MlDsa65 => MLDSA65_PK_LEN,
            SigningAlg::MlDsa87 => MLDSA87_PK_LEN,
            _ => unreachable!(),
        };
        if public_key.len() != expected_length {
            return Err(CryptoError::InvalidCertificate(format!(
                "invalid ML-DSA public-key length: expected {expected_length}, got {}",
                public_key.len()
            )));
        }
        return Ok(algorithm);
    }

    match oid.as_str() {
        OID_RSA_ENCRYPTION => {
            if let Some(parameters) = &spki.algorithm.parameters {
                if !ct::ct_eq_bytes(&parameters.to_der().map_err(encoding)?, &[0x05, 0x00]) {
                    return Err(CryptoError::InvalidCertificate(
                        "unsupported RSA SPKI parameters".into(),
                    ));
                }
            }
            let der = spki.to_der().map_err(encoding)?;
            let key = rsa::RsaPublicKey::from_public_key_der(&der)
                .map_err(|e| CryptoError::InvalidCertificate(format!("invalid RSA SubjectPublicKeyInfo: {e}")))?;
            let bits = key.n().bits();
            let bits = u16::try_from(bits).map_err(|_| CryptoError::UnsupportedCertificateAlgorithm(oid.clone()))?;
            let algorithm = SigningAlg::RsaPss(bits);
            if algorithm.is_supported_profile() {
                Ok(algorithm)
            } else {
                Err(CryptoError::UnsupportedCertificateAlgorithm(format!(
                    "{oid} with {bits}-bit modulus"
                )))
            }
        }
        OID_EC_PUBLIC_KEY => {
            let parameters =
                spki.algorithm.parameters.as_ref().ok_or_else(|| {
                    CryptoError::InvalidCertificate("EC SPKI requires a named-curve parameter".into())
                })?;
            let parameters_der = parameters.to_der().map_err(encoding)?;
            let curve = ObjectIdentifier::from_der(&parameters_der)
                .map_err(|e| CryptoError::InvalidCertificate(format!("invalid EC named-curve parameter: {e}")))?
                .to_string();
            let algorithm = match curve.as_str() {
                "1.3.132.0.33" => SigningAlg::Ecdsa(224),
                "1.2.840.10045.3.1.7" => SigningAlg::Ecdsa(256),
                "1.3.132.0.34" => SigningAlg::Ecdsa(384),
                "1.3.132.0.35" => SigningAlg::Ecdsa(521),
                _ => return Err(CryptoError::UnsupportedCertificateAlgorithm(curve)),
            };
            let point = spki.subject_public_key.as_bytes().ok_or_else(|| {
                CryptoError::InvalidCertificate("EC public key BIT STRING is not octet-aligned".into())
            })?;
            validate_ec_point(algorithm, point)?;
            Ok(algorithm)
        }
        _ => Err(CryptoError::UnsupportedCertificateAlgorithm(oid)),
    }
}

fn validate_ec_point(algorithm: SigningAlg, point: &[u8]) -> Result<(), CryptoError> {
    let invalid = |e: &dyn std::fmt::Display| CryptoError::InvalidCertificate(format!("invalid EC public point: {e}"));
    match algorithm {
        SigningAlg::Ecdsa(224) => p224::ecdsa::VerifyingKey::from_sec1_bytes(point)
            .map(|_| ())
            .map_err(|e| invalid(&e)),
        SigningAlg::Ecdsa(256) => p256::ecdsa::VerifyingKey::from_sec1_bytes(point)
            .map(|_| ())
            .map_err(|e| invalid(&e)),
        SigningAlg::Ecdsa(384) => p384::ecdsa::VerifyingKey::from_sec1_bytes(point)
            .map(|_| ())
            .map_err(|e| invalid(&e)),
        SigningAlg::Ecdsa(521) => p521::ecdsa::VerifyingKey::from_sec1_bytes(point)
            .map(|_| ())
            .map_err(|e| invalid(&e)),
        _ => Err(CryptoError::UnsupportedAlgorithmProfile(algorithm)),
    }
}

fn public_keys_match(
    certificate_spki: &SubjectPublicKeyInfoOwned,
    signer_spki: &SubjectPublicKeyInfoOwned,
    algorithm: SigningAlg,
) -> Result<bool, CryptoError> {
    if signing_alg_from_spki(signer_spki)? != algorithm {
        return Ok(false);
    }
    match algorithm {
        SigningAlg::RsaPss(_) => {
            let certificate_der = certificate_spki.to_der().map_err(encoding)?;
            let signer_der = signer_spki.to_der().map_err(encoding)?;
            let certificate_key = rsa::RsaPublicKey::from_public_key_der(&certificate_der).map_err(|e| {
                CryptoError::CertificateKeyComparison(format!("invalid RSA certificate public key: {e}"))
            })?;
            let signer_key = rsa::RsaPublicKey::from_public_key_der(&signer_der)
                .map_err(|e| CryptoError::CertificateKeyComparison(format!("invalid RSA signer public key: {e}")))?;
            // `&`, not `&&`: both comparisons are always made.
            Ok(ct::ct_eq_bytes(&certificate_key.n().to_bytes_be(), &signer_key.n().to_bytes_be())
                & ct::ct_eq_bytes(&certificate_key.e().to_bytes_be(), &signer_key.e().to_bytes_be()))
        }
        SigningAlg::Ecdsa(_) => {
            Ok(ct::ct_eq_bytes(
                &ec_uncompressed_point(certificate_spki, algorithm)?,
                &ec_uncompressed_point(signer_spki, algorithm)?,
            ))
        }
        SigningAlg::MlDsa44 | SigningAlg::MlDsa65 | SigningAlg::MlDsa87 => {
            let same_key = match (
                certificate_spki.subject_public_key.as_bytes(),
                signer_spki.subject_public_key.as_bytes(),
            ) {
                (Some(certificate_key), Some(signer_key)) => ct::ct_eq_bytes(certificate_key, signer_key),
                (certificate_key, signer_key) => certificate_key.is_none() && signer_key.is_none(),
            };
            Ok(same_key & (certificate_spki.algorithm == signer_spki.algorithm))
        }
    }
}

fn ec_uncompressed_point(spki: &SubjectPublicKeyInfoOwned, algorithm: SigningAlg) -> Result<Vec<u8>, CryptoError> {
    let point = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| CryptoError::CertificateKeyComparison("EC public key BIT STRING is not octet-aligned".into()))?;
    let invalid =
        |e: &dyn std::fmt::Display| CryptoError::CertificateKeyComparison(format!("invalid EC public point: {e}"));
    match algorithm {
        SigningAlg::Ecdsa(224) => p224::ecdsa::VerifyingKey::from_sec1_bytes(point)
            .map(|key| key.to_encoded_point(false).as_bytes().to_vec())
            .map_err(|e| invalid(&e)),
        SigningAlg::Ecdsa(256) => p256::ecdsa::VerifyingKey::from_sec1_bytes(point)
            .map(|key| key.to_encoded_point(false).as_bytes().to_vec())
            .map_err(|e| invalid(&e)),
        SigningAlg::Ecdsa(384) => p384::ecdsa::VerifyingKey::from_sec1_bytes(point)
            .map(|key| key.to_encoded_point(false).as_bytes().to_vec())
            .map_err(|e| invalid(&e)),
        SigningAlg::Ecdsa(521) => p521::ecdsa::VerifyingKey::from_sec1_bytes(point)
            .map(|key| key.to_encoded_point(false).as_bytes().to_vec())
            .map_err(|e| invalid(&e)),
        _ => Err(CryptoError::UnsupportedAlgorithmProfile(algorithm)),
    }
}

/// Parse certificates from the content of a file, detecting the format by content rather than name.
/// DER input is one or more concatenated certificates; PEM input is one or more `CERTIFICATE`
/// blocks. Anything else, including unrelated PEM blocks or stray text, is rejected.
pub fn parse_certificates(input: &[u8]) -> Result<Vec<Certificate>, CryptoError> {
    let invalid = |e: &str| CryptoError::InvalidCertificate(e.to_string());
    let trimmed = input.trim_ascii_start();
    if trimmed.is_empty() {
        return Err(invalid("empty certificate input"));
    }
    let mut certificates = Vec::new();
    if trimmed.starts_with(b"-----BEGIN") {
        let text = std::str::from_utf8(trimmed).map_err(|_| invalid("PEM input is not text"))?;
        for (_, der) in parse_pem_blocks(text, &["CERTIFICATE"])? {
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

/// Extract a bare public key's DER `SubjectPublicKeyInfo` from the content of a file, detecting the
/// format by content: DER SPKI or exactly one PEM `PUBLIC KEY` block. Certificates are rejected;
/// they are not bare keys. The SPKI itself is not checked here; see [`super::PublicKey`].
pub fn public_key_spki_der(input: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let invalid = |e: &str| CryptoError::InvalidPublicKey(e.to_string());
    let trimmed = input.trim_ascii_start();
    if trimmed.is_empty() {
        return Err(invalid("empty public key input"));
    }
    if trimmed.starts_with(b"-----BEGIN") {
        let text = std::str::from_utf8(trimmed).map_err(|_| invalid("PEM input is not text"))?;
        if text.contains("-----BEGIN CERTIFICATE-----") {
            return Err(invalid("input is a certificate, not a bare public key"));
        }
        let mut blocks = parse_pem_blocks(text, &["PUBLIC KEY"])?;
        if blocks.len() != 1 {
            return Err(invalid("expected exactly one PEM PUBLIC KEY block"));
        }
        return Ok(blocks.remove(0).1);
    }
    if Certificate::from_der(input).is_ok() {
        return Err(invalid("input is a certificate, not a bare public key"));
    }
    Ok(input.to_vec())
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
            (
                2 + count,
                bytes[2..2 + count]
                    .iter()
                    .fold(0usize, |acc, &b| (acc << 8) | b as usize),
            )
        }
    };
    let total = header.checked_add(length)?;
    (total <= bytes.len()).then_some(total)
}

fn parse_pem_blocks(text: &str, labels: &[&'static str]) -> Result<Vec<(&'static str, Vec<u8>)>, CryptoError> {
    let invalid = |e: &str| CryptoError::InvalidCertificate(e.to_string());
    let mut blocks = Vec::new();
    let mut body: Option<(&'static str, String)> = None;
    for line in text.lines().map(str::trim) {
        match &mut body {
            None => {
                if line.is_empty() {
                    continue;
                }
                match line.strip_prefix("-----BEGIN ").and_then(|l| l.strip_suffix("-----")) {
                    Some(label) => match labels.iter().find(|accepted| **accepted == label) {
                        Some(accepted) => body = Some((accepted, String::new())),
                        None => return Err(invalid("unrelated PEM block")),
                    },
                    None => return Err(invalid("unexpected text outside a PEM block")),
                }
            }
            Some((label, buffer)) => {
                if line.strip_prefix("-----END ").and_then(|l| l.strip_suffix("-----")) == Some(*label) {
                    let der = codecs::base64::decode(buffer).map_err(|_| invalid("malformed PEM base64"))?;
                    blocks.push((*label, der));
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
        return Err(invalid("no PEM block found"));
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

fn signer_algorithm(signer: &dyn Signer) -> Result<AlgorithmIdentifierOwned, CryptoError> {
    AlgorithmIdentifierOwned::from_der(&signer.algorithm_identifier_der()).map_err(encoding)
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
    // draft-ietf-rats-pkix-key-attestation-09: the KeyUsage extension MUST have digitalSignature
    // set, whatever else was requested.
    let mut key_usage = requests.key_usage.clone();
    if !key_usage.contains(&KeyUsageBit::DigitalSignature) {
        key_usage.push(KeyUsageBit::DigitalSignature);
    }
    extensions.push(key_usage_extension(&key_usage)?);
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
/// DER `CertificationRequestInfo`. The extension request always includes a KeyUsage with
/// `digitalSignature` set (draft-ietf-rats-pkix-key-attestation-09). `subject_dn` is an RFC 4514
/// string such as `CN=Attestation Key,O=Example\, Inc.`.
pub fn create_csr(
    signer: &dyn Signer,
    subject_dn: &str,
    extensions: &ExtensionRequests,
) -> Result<Vec<u8>, CryptoError> {
    let subject = parse_name(subject_dn)?;
    let public_key = SubjectPublicKeyInfoOwned::from_der(&signer.subject_public_key_info_der()?).map_err(encoding)?;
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
        algorithm: signer_algorithm(signer)?,
        signature,
    }
    .to_der()
    .map_err(encoding)
}

/// A positive, nonzero 16-octet serial number from the OS-seeded Bouncy Castle RNG.
fn random_serial() -> Result<SerialNumber, CryptoError> {
    let mut rng = bouncycastle_rng::DefaultRNG::default();
    // `next_array` fails, rather than returning a partly filled array, on a short draw.
    let mut bytes = rng
        .next_array::<16>()
        .map_err(|e| CryptoError::Randomness(format!("{e:?}")))?;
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

/// RFC 5280 section 4.1.2.5: validity dates through 2049 are UTCTime, 2050 and later
/// GeneralizedTime.
///
/// `Time::try_from(SystemTime)` always yields GeneralizedTime, and the crate's own
/// `rfc5280_adjust_utc_time` is private to its certificate builder, so the choice is made here
/// with the crate's `UtcTime` type, whose `MAX_YEAR` is 2049.
fn time(seconds: u64) -> Result<Time, CryptoError> {
    let general = Time::try_from(UNIX_EPOCH + Duration::from_secs(seconds)).map_err(encoding)?;
    let date = general.to_date_time();
    if date.year() <= UtcTime::MAX_YEAR {
        Ok(Time::UtcTime(UtcTime::from_date_time(date).map_err(encoding)?))
    } else {
        Ok(general)
    }
}

/// How far before now the test CA helpers start a certificate's validity, so that a certificate
/// issued a moment after a caller reads the clock is already valid at that time.
const TEST_CERT_BACKDATE_SECONDS: u64 = 5 * 60;

/// The validity of a test certificate issued now by a CA valid from `ca_not_before` to
/// `ca_not_after` (or a self-signed one, with no limits): from 5 minutes ago to `lifetime` from
/// now, within the CA's own validity.
fn test_validity(lifetime: Duration, ca_not_before: u64, ca_not_after: u64) -> Result<Validity, CryptoError> {
    let now = unix_now()?;
    let not_before = now.saturating_sub(TEST_CERT_BACKDATE_SECONDS).max(ca_not_before);
    let not_after = now.saturating_add(lifetime.as_secs()).min(ca_not_after);
    if not_before >= not_after {
        return Err(CryptoError::InvalidCertificate("the CA certificate is not currently valid".into()));
    }
    Ok(Validity { not_before: time(not_before)?, not_after: time(not_after)? })
}

/// The key identifier of a DER `SubjectPublicKeyInfo` by RFC 5280 section 4.2.1.2 method (1): "the
/// 160-bit SHA-1 hash of the value of the BIT STRING subjectPublicKey (excluding the tag, length,
/// and number of unused bits)".
pub(crate) fn rfc5280_key_identifier(spki_der: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let spki = SubjectPublicKeyInfoOwned::from_der(spki_der)
        .map_err(|error| CryptoError::InvalidPublicKey(error.to_string()))?;
    Ok(SHA1::hash(spki.subject_public_key.raw_bytes()))
}

/// RFC 7093 section 2 method 1: the leftmost 160 bits of the SHA-256 of the subjectPublicKey BIT
/// STRING value.
fn key_identifier(spki: &SubjectPublicKeyInfoOwned) -> Result<OctetString, CryptoError> {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(spki.subject_public_key.raw_bytes());
    OctetString::new(&digest[..20]).map_err(encoding)
}

fn subject_key_identifier_extension(key_id: &OctetString) -> Result<Extension, CryptoError> {
    extension(OID_SUBJECT_KEY_IDENTIFIER, false, &SubjectKeyIdentifier(key_id.clone()))
}

fn authority_key_identifier_extension(key_id: &OctetString) -> Result<Extension, CryptoError> {
    extension(
        OID_AUTHORITY_KEY_IDENTIFIER,
        false,
        &AuthorityKeyIdentifier {
            key_identifier: Some(key_id.clone()),
            authority_cert_issuer: None,
            authority_cert_serial_number: None,
        },
    )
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
    let signature_algorithm = signer_algorithm(signer)?;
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

/// Create a self-signed CA certificate (CA basic constraints, `keyCertSign` and `digitalSignature`)
/// valid from 5 minutes ago to `lifetime` from now, with matching subject and authority key
/// identifiers.
///
/// **For development and testing only.** This is not a production CA; never use it to issue
/// certificates that anything should trust.
pub fn create_test_ca_certificate(
    signer: &dyn Signer,
    subject_dn: &str,
    lifetime: Duration,
) -> Result<Certificate, CryptoError> {
    let subject = parse_name(subject_dn)?;
    let validity = test_validity(lifetime, 0, u64::MAX)?;
    let public_key = SubjectPublicKeyInfoOwned::from_der(&signer.subject_public_key_info_der()?).map_err(encoding)?;
    let key_id = key_identifier(&public_key)?;
    assemble(
        signer,
        random_serial()?,
        subject.clone(),
        subject,
        validity,
        public_key,
        vec![
            basic_constraints(true)?,
            key_usage_extension(&[KeyUsageBit::DigitalSignature, KeyUsageBit::KeyCertSign])?,
            subject_key_identifier_extension(&key_id)?,
            authority_key_identifier_extension(&key_id)?,
        ],
    )
}

/// **For development and testing only**, together with [`create_test_ca_certificate`].
///
/// Issue an end-entity certificate for `subject_spki_der` from `ca`, signed by `ca_signer`, which
/// must hold the CA certificate's key. The validity is from 5 minutes ago to `lifetime` from now,
/// never extending past the CA certificate's own validity.
pub fn issue_certificate(
    ca: &Certificate,
    ca_signer: &dyn Signer,
    subject_dn: &str,
    subject_spki_der: &[u8],
    extensions: &ExtensionRequests,
    lifetime: Duration,
) -> Result<Certificate, CryptoError> {
    ca.check_matches_signer(ca_signer)?;
    let subject = parse_name(subject_dn)?;
    let public_key = SubjectPublicKeyInfoOwned::from_der(subject_spki_der).map_err(encoding)?;
    let (ca_not_before, ca_not_after) = ca.validity_unix_seconds();
    let validity = test_validity(lifetime, ca_not_before, ca_not_after)?;
    let ca_key_id = match ca.subject_key_identifier()? {
        Some(ski) => ski.0,
        None => key_identifier(&ca.inner.tbs_certificate.subject_public_key_info)?,
    };
    let mut all_extensions = vec![basic_constraints(false)?];
    all_extensions.extend(requested_extensions(extensions)?);
    all_extensions.push(subject_key_identifier_extension(&key_identifier(&public_key)?)?);
    all_extensions.push(authority_key_identifier_extension(&ca_key_id)?);
    assemble(
        ca_signer,
        random_serial()?,
        ca.inner.tbs_certificate.subject.clone(),
        subject,
        validity,
        public_key,
        all_extensions,
    )
}

#[cfg(test)]
pub(crate) fn issue_test_certificate(
    ca: &Certificate,
    ca_signer: &dyn Signer,
    subject_dn: &str,
    subject_spki_der: &[u8],
    is_ca: bool,
    path_len: Option<u8>,
    extra_extensions: Vec<Extension>,
) -> Result<Certificate, CryptoError> {
    ca.check_matches_signer(ca_signer)?;
    let subject = parse_name(subject_dn)?;
    let public_key = SubjectPublicKeyInfoOwned::from_der(subject_spki_der).map_err(encoding)?;
    let (ca_not_before, ca_not_after) = ca.validity_unix_seconds();
    let validity = test_validity(Duration::from_secs(60 * 60), ca_not_before, ca_not_after)?;
    let mut extensions = vec![extension(
        OID_BASIC_CONSTRAINTS,
        true,
        &BasicConstraints {
            ca: is_ca,
            path_len_constraint: path_len,
        },
    )?];
    if is_ca {
        extensions.push(key_usage_extension(&[KeyUsageBit::KeyCertSign])?);
    }
    extensions.extend(extra_extensions);
    assemble(
        ca_signer,
        random_serial()?,
        ca.inner.tbs_certificate.subject.clone(),
        subject,
        validity,
        public_key,
        extensions,
    )
}

#[cfg(test)]
pub(crate) fn test_extension<T: Encode>(oid: &str, critical: bool, value: &T) -> Result<Extension, CryptoError> {
    extension(oid, critical, value)
}

#[cfg(test)]
mod time_tests {
    use super::*;

    #[test]
    fn utctime_through_2049_and_generalizedtime_from_2050() {
        // 2049-12-31T23:59:59Z is the last UTCTime; 2050-01-01T00:00:00Z the first GeneralizedTime.
        let last_utc = time(2_524_607_999).unwrap();
        let first_general = time(2_524_608_000).unwrap();
        assert!(matches!(last_utc, Time::UtcTime(_)));
        assert!(matches!(first_general, Time::GeneralTime(_)));
        assert_eq!(last_utc.to_der().unwrap()[0], 0x17);
        assert_eq!(first_general.to_der().unwrap()[0], 0x18);
        assert!(matches!(time(unix_now().unwrap()).unwrap(), Time::UtcTime(_)));
    }
}
