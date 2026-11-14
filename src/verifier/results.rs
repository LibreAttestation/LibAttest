use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    Valid,
    Invalid,
    Unsupported,
    Unverifiable,
    Untrusted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", content = "details", rename_all = "snake_case")]
pub enum FailReason {
    Malformed(String),
    Signature(usize),
    Untrusted { signature: usize, reason: String },
    UnverifiableKeyId(usize),
    KeyUsage(usize),
    SignerIdentityMismatch,
    SignerPublicKeyMismatch(usize),
    NoValidSignature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignatureReport {
    pub index: usize,
    pub signer: Option<String>,
    pub algorithm: String,
    pub status: SignatureStatus,
    pub path_subjects: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AkSpkiReport {
    /// Base64 DER SPKIs matched to a successfully verified signer.
    pub matched: Vec<String>,
    /// Base64 DER SPKIs not backed by a successfully verified signer.
    pub unbacked: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UnrecognizedReport {
    Element { oid: String },
    Claim { element_oid: String, claim_oid: String },
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VerificationReport {
    pub format: String,
    pub verified: bool,
    pub signatures: Vec<SignatureReport>,
    pub ak_spki: AkSpkiReport,
    pub claims: BTreeMap<String, Vec<Value>>,
    pub unrecognized: Vec<UnrecognizedReport>,
    pub warnings: Vec<String>,
    pub failures: Vec<FailReason>,
}

impl VerificationReport {
    pub fn passed(&self) -> bool {
        self.verified
    }

    pub fn encode(&self, encoding: ResultEncoding) -> Result<Vec<u8>, serde_json::Error> {
        match encoding {
            ResultEncoding::Json => serde_json::to_vec_pretty(self),
            ResultEncoding::Bool => Ok(if self.verified {
                b"true".to_vec()
            } else {
                b"false".to_vec()
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultEncoding {
    Json,
    Bool,
}
