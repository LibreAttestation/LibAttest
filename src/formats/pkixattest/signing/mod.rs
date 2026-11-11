use super::{PkixAttest, PkixAttestErrorCode, asn1};
use crate::SigningAlg;
use rasn::prelude::OctetString;
use rasn_pkix::{AlgorithmIdentifier, Certificate};
use std::fmt;

pub mod mldsa_signer;

/// A signer capable of producing a signature over the DER-encoded TBS evidence.
pub trait EvidenceSigner {
    fn algorithm_identifier(&self) -> AlgorithmIdentifier;
    fn sign(&self, tbs_der: &[u8]) -> Result<Vec<u8>, SigningError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigningError {
    InvalidTbs(PkixAttestErrorCode),
    TbsEncoding,
    InvalidCertificate,
    EmptySignature,
    EvidenceValidation(asn1::EvidenceValidationError),
    InvalidKeyLength {
        algorithm: SigningAlg,
        actual_length: usize,
    },
    InvalidPrivateKey,
    SigningFailure(String),
}

impl fmt::Display for SigningError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTbs(error) => write!(formatter, "invalid TBS evidence: {error:?}"),
            Self::TbsEncoding => formatter.write_str("failed to DER-encode TBS evidence"),
            Self::InvalidCertificate => formatter.write_str("invalid or non-canonical DER certificate"),
            Self::EmptySignature => formatter.write_str("signer returned an empty signature"),
            Self::EvidenceValidation(error) => write!(formatter, "invalid signed evidence: {error:?}"),
            Self::InvalidKeyLength {
                algorithm,
                actual_length,
            } => {
                write!(formatter, "invalid {algorithm:?} private-key length: {actual_length}")
            }
            Self::InvalidPrivateKey => formatter.write_str("invalid ML-DSA private key"),
            Self::SigningFailure(error) => write!(formatter, "signing failed: {error}"),
        }
    }
}

impl std::error::Error for SigningError {}

pub(super) fn sign(
    builder: &PkixAttest,
    signer: &dyn EvidenceSigner,
    certificate_der: &[u8],
) -> Result<asn1::Evidence, SigningError> {
    let tbs = builder.to_tbs_evidence().map_err(SigningError::InvalidTbs)?;
    let tbs_der = rasn::der::encode(&tbs).map_err(|_| SigningError::TbsEncoding)?;
    let certificate = decode_certificate(certificate_der)?;
    let signature_value = signer.sign(&tbs_der)?;
    if signature_value.is_empty() {
        return Err(SigningError::EmptySignature);
    }

    let signer_identifier = asn1::SignerIdentifier::new(None, None, Some(certificate));
    let signature_block = asn1::SignatureBlock::new(
        signer_identifier,
        signer.algorithm_identifier(),
        OctetString::from(signature_value),
    );
    let evidence = asn1::Evidence::new(tbs, vec![signature_block], None);
    evidence
        .validate_with_oid_root(&builder.oid_root)
        .map_err(SigningError::EvidenceValidation)?;
    Ok(evidence)
}

fn decode_certificate(certificate_der: &[u8]) -> Result<Certificate, SigningError> {
    if !super::is_canonical_der::<Certificate>(certificate_der) {
        return Err(SigningError::InvalidCertificate);
    }
    super::decode_der_exact::<Certificate>(certificate_der).ok_or(SigningError::InvalidCertificate)
}
