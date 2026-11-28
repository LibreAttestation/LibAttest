
use serde::Serialize;

pub use crate::formats::pkixattest::{SignatureReport, SignatureStatus};

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VerificationReport {
    pub success: bool,
    pub signatures: Vec<SignatureReport>,
}

impl VerificationReport {
    pub fn passed(&self) -> bool {
        self.success
    }

    pub fn encode(&self, encoding: ResultEncoding) -> Result<Vec<u8>, serde_json::Error> {
        match encoding {
            ResultEncoding::Json => serde_json::to_vec_pretty(self),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultEncoding {
    Json,
}
