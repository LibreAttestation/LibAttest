use serde::Serialize;

pub use crate::formats::pkixattest::{SignatureReport, SignatureStatus};
#[cfg(feature = "allow_lenient_parsing")]
use crate::formats::pkixattest::UnrecognizedItem;
#[cfg(feature = "allow_lenient_parsing")]
use crate::formats::Strictness;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VerificationReport {
    pub success: bool,
    pub signatures: Vec<SignatureReport>,

    /// The mode the Evidence was decoded with. In JSON, one of `"Strict"`, `"StrictIgnoreUnrecognized"` and
    /// `"Lenient"`.
    ///
    /// Only available with the `allow_lenient_parsing` feature. Without it every report is Strict.
    #[cfg(feature = "allow_lenient_parsing")]
    pub strictness: Strictness,

    /// The elements and claims that decoding skipped because they were not recognized, in document order. Always
    /// empty for Evidence decoded `Strict`. In JSON, each is `{"type": "element", "element_type": "1.2.3"}` or
    /// `{"type": "claim", "element_type": "1.2.3", "claim_type": "1.2.4"}`, with dotted OIDs.
    ///
    /// They are covered by the signatures, so they did not stop verification; whether to accept Evidence that has
    /// them is the caller's policy. Only available with the `allow_lenient_parsing` feature.
    #[cfg(feature = "allow_lenient_parsing")]
    pub ignored: Vec<UnrecognizedItem>,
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
