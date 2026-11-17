
use serde::Serialize;

// TODO: go hunting through this file for stuff that's not used.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    /// The success state. All other states represent an error.
    Ok,
    Malformed,
    Unsupported,
    /// The signature in the SignatureBlock validates under the AK key in the SignatureBlock, but its DN does not match the other signers.
    SignerIdentityMismatch,
    /// The signature in the SignatureBlock validates under the AK key in the SignatureBlock, but does not chain to a provided trust anchor.
    ValidButUntrusted,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignatureReportV2 {
    pub signer: Option<String>,
    pub trust_anchor: Option<String>,
    pub algorithm: Option<String>,
    pub status: SignatureStatus,
    pub status_msg: Option<String>,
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
    pub success: bool,
    pub signatures: Vec<SignatureReportV2>,
    // TODO: Is it actually useful to try to return these?
    // pub unrecognized: Vec<UnrecognizedReport>,
    // pub warnings: Vec<String>,
    // pub failures: Vec<FailReason>,
}

impl VerificationReport {
    pub fn passed(&self) -> bool {
        self.success
    }

    pub fn encode(&self, encoding: ResultEncoding) -> Result<Vec<u8>, serde_json::Error> {
        match encoding {
            ResultEncoding::Json => serde_json::to_vec_pretty(self),
            ResultEncoding::Bool => Ok(if self.success {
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
