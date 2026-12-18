use serde::Serialize;

pub use crate::formats::pkixattest_cms::{CountersignatureReport, SignatureReport, SignatureStatus, UnrecognizedItem};
#[cfg(feature = "allow_lenient_parsing")]
use crate::formats::Strictness;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VerificationReport {
    pub success: bool,
    /// The AK signatures. CMS Evidence has exactly one.
    pub signatures: Vec<SignatureReport>,
    /// The countersignatures of CMS Evidence, in order of appearance; always empty for the earlier envelope. They
    /// never affect `success`: see [`CountersignatureReport`].
    pub countersignatures: Vec<CountersignatureReport>,

    /// The mode the Evidence was decoded with. In JSON, one of `"Strict"`, `"StrictIgnoreUnrecognized"` and
    /// `"Lenient"`.
    ///
    /// Only available with the `allow_lenient_parsing` feature. Without it every report is Strict.
    #[cfg(feature = "allow_lenient_parsing")]
    pub strictness: Strictness,

    /// What decoding accepted although it was not recognized, in document order: elements and claims, and in CMS
    /// Evidence then attributes of the `SignerInfo`. Always empty for Evidence decoded `Strict`. In JSON, each is,
    /// for example, `{"type": "element", "element_type": "1.2.3"}`,
    /// `{"type": "claim", "element_type": "1.2.3", "claim_type": "1.2.4"}` or
    /// `{"type": "signed_attribute", "oid": "1.2.5"}`, with dotted OIDs; see [`UnrecognizedItem`].
    ///
    /// None of them stops verification; whether to accept Evidence that has them is the caller's policy. Elements,
    /// claims and signed attributes are covered by the AK's signature, unsigned attributes are not. Only available with the `allow_lenient_parsing` feature.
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
