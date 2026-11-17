//! Assembly of signed PKIX Evidence (draft-ietf-rats-pkix-key-attestation-08).
//!
//! Signing, key handling and X.509 work are delegated to [`crate::crypto`]; this module only
//! assembles the draft's ASN.1 structures from complete DER produced there.
//!
//! The Evidence signature covers only the DER `TbsEvidence`, not signer metadata or certificates.
//! Including a certificate is not trust validation.

use super::{PkixAttestErrorCode, asn1};
use crate::crypto::{self, CryptoError, ExtensionRequests, KeyUsageBit, Signer};
use crate::crypto::x509::Certificate as CryptoCertificate;
use rasn::prelude::OctetString;
use rasn_pkix::{AlgorithmIdentifier, Certificate, SubjectPublicKeyInfo};
use std::fmt;

/// Provisional, non-interoperable placeholder for draft-08's unassigned `id-kp-attestationKey`
/// (`TBDMOD2` in sections 7-8). This private-enterprise arc is not an IANA assignment.
pub const ATTESTATION_KEY_EKU_PLACEHOLDER_OID: &str = "1.3.6.1.4.1.32473.100.9999";

/// Certificate extensions that draft-08 §3.2 requires of an AK certificate:
///
/// > "The Attester's signing key ... certificate MUST contain an Extended Key Usage extension
/// > containing id-kp-attestationKey, and a Key Usage extension with digitalSignature."
/// >
/// > "When id-kp-attestationKey is the only EKU, the EKU SHOULD be critical; when combined with
/// > other attestation-related EKUs, it SHOULD NOT be critical."
///
/// (Paraphrased from the draft; consult §3.2 for the normative text when adding profiles.)
pub fn extension_requests() -> ExtensionRequests {
    ExtensionRequests {
        key_usage: vec![KeyUsageBit::DigitalSignature],
        extended_key_usage: vec![ATTESTATION_KEY_EKU_PLACEHOLDER_OID.to_string()],
        extended_key_usage_critical: true,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigningError {
    InvalidTbs(PkixAttestErrorCode),
    /// A PKIX-specific error such as `MultipleAKCertificateDNsMustMatch`.
    Pkix(PkixAttestErrorCode),
    TbsEncoding,
    InvalidCertificate,
    /// A supplied key ID was empty.
    EmptyKeyId,
    EmptySignature,
    EvidenceEncoding,
    EvidenceValidation(asn1::EvidenceValidationError),
    Crypto(CryptoError),
}

impl From<CryptoError> for SigningError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

impl fmt::Display for SigningError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTbs(error) => write!(formatter, "invalid TBS evidence: {error:?}"),
            Self::Pkix(PkixAttestErrorCode::MultipleAKCertificateDNsMustMatch) => formatter
                .write_str("the subjects of all AK certificates included in the evidence must match (MultipleAKCertificateDNsMustMatch)"),
            Self::Pkix(error) => write!(formatter, "{error:?}"),
            Self::TbsEncoding => formatter.write_str("failed to DER-encode TBS evidence"),
            Self::InvalidCertificate => formatter.write_str("invalid or non-canonical DER certificate"),
            Self::EmptyKeyId => formatter.write_str("the key ID must not be empty"),
            Self::EmptySignature => formatter.write_str("signer returned an empty signature"),
            Self::EvidenceEncoding => formatter.write_str("failed to DER-encode evidence"),
            Self::EvidenceValidation(error) => write!(formatter, "invalid signed evidence: {error:?}"),
            Self::Crypto(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for SigningError {}

fn to_rasn_certificate(certificate: &CryptoCertificate) -> Result<Certificate, SigningError> {
    if !super::is_canonical_der::<Certificate>(certificate.der()) {
        return Err(SigningError::InvalidCertificate);
    }
    super::decode_der_exact::<Certificate>(certificate.der()).ok_or(SigningError::InvalidCertificate)
}

/// Signed PKIX Evidence: a frozen TBS plus one or more signature blocks.
#[derive(Debug, Clone)]
pub struct SignedEvidence {
    tbs: asn1::TbsEvidence,
    tbs_der: Vec<u8>,
    signatures: Vec<asn1::SignatureBlock>,
    intermediates: Vec<Certificate>,
    /// Leaf certificates included in signer identifiers, kept for subject comparison.
    leaves: Vec<CryptoCertificate>,
}

impl SignedEvidence {
    /// Freeze `tbs` (which is validated and DER-encoded exactly once). No signatures yet.
    pub fn new(tbs: asn1::TbsEvidence) -> Result<Self, SigningError> {
        tbs.validate()
            .map_err(|e| SigningError::InvalidTbs(PkixAttestErrorCode::OtherError(format!("{e:?}"))))?;
        let tbs_der = rasn::der::encode(&tbs).map_err(|_| SigningError::TbsEncoding)?;
        Ok(Self {
            tbs,
            tbs_der,
            signatures: Vec::new(),
            intermediates: Vec::new(),
            leaves: Vec::new(),
        })
    }

    pub fn tbs_der(&self) -> &[u8] {
        &self.tbs_der
    }

    pub fn signature_count(&self) -> usize {
        self.signatures.len()
    }

    /// Append one signature block over the frozen TBS DER.
    ///
    /// The signer identifier carries the supplied `key_id` (exact octets) and the AK certificate
    /// when present; a derived SPKI is included only when neither is available. The key ID
    /// suppresses only the SPKI. When a certificate is supplied, its key and algorithm must match
    /// the signing key, and its subject must match every previously included leaf subject.
    /// On any error, `self` is unchanged.
    pub fn sign(
        &mut self,
        key: &dyn Signer,
        ak_cert: Option<&CryptoCertificate>,
        ak_cert_chain: Option<&[&CryptoCertificate]>,
        key_id: Option<&[u8]>,
    ) -> Result<(), SigningError> {
        if matches!(key_id, Some([])) {
            return Err(SigningError::EmptyKeyId);
        }
        if let Some(certificate) = ak_cert {
            certificate.check_matches_signer(key)?;
            for previous in &self.leaves {
                if !previous.subject_matches(certificate)? {
                    return Err(SigningError::Pkix(
                        PkixAttestErrorCode::MultipleAKCertificateDNsMustMatch,
                    ));
                }
            }
        }

        let mut intermediates = self.intermediates.clone();
        for certificate in ak_cert_chain.unwrap_or(&[]) {
            let certificate = to_rasn_certificate(certificate)?;
            if !intermediates.contains(&certificate) {
                intermediates.push(certificate);
            }
        }

        let certificate = ak_cert.map(to_rasn_certificate).transpose()?;
        let subject_public_key_info = if key_id.is_none() && certificate.is_none() {
            let der = key.subject_public_key_info_der()?;
            Some(rasn::der::decode::<SubjectPublicKeyInfo>(&der).map_err(|_| SigningError::InvalidCertificate)?)
        } else {
            None
        };
        let algorithm = rasn::der::decode::<AlgorithmIdentifier>(&key.algorithm_identifier_der())
            .map_err(|_| SigningError::EvidenceEncoding)?;

        let signature_value = key.sign(&self.tbs_der)?;
        if signature_value.is_empty() {
            return Err(SigningError::EmptySignature);
        }
        let sid = asn1::SignerIdentifier::new(
            key_id.map(OctetString::from_slice),
            subject_public_key_info,
            certificate,
        );
        let block = asn1::SignatureBlock::new(sid, algorithm, OctetString::from(signature_value));

        let mut signatures = self.signatures.clone();
        signatures.push(block);
        let candidate = asn1::Evidence::new(
            self.tbs.clone(),
            signatures.clone(),
            (!intermediates.is_empty()).then(|| intermediates.clone()),
        );
        candidate.validate().map_err(SigningError::EvidenceValidation)?;
        rasn::der::encode(&candidate).map_err(|_| SigningError::EvidenceEncoding)?;

        self.signatures = signatures;
        self.intermediates = intermediates;
        if let Some(certificate) = ak_cert {
            self.leaves.push(certificate.clone());
        }
        Ok(())
    }

    /// The assembled Evidence.
    pub fn evidence(&self) -> asn1::Evidence {
        asn1::Evidence::new(
            self.tbs.clone(),
            self.signatures.clone(),
            (!self.intermediates.is_empty()).then(|| self.intermediates.clone()),
        )
    }

    /// DER-encode the complete Evidence. Repeatable; reuses the frozen TBS.
    pub fn encode(&self) -> Result<Vec<u8>, SigningError> {
        let evidence = self.evidence();
        evidence.validate().map_err(SigningError::EvidenceValidation)?;
        rasn::der::encode(&evidence).map_err(|_| SigningError::EvidenceEncoding)
    }
}
