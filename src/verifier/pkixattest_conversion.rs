//! Converts what the `pkixattest` module reports into the report types of `pkixattest_cms`, which
//! [`VerificationReport`](super::VerificationReport) uses for both formats.

use crate::formats::pkixattest;
use crate::formats::pkixattest_cms::{SignatureReport, SignatureStatus};
#[cfg(feature = "allow_lenient_parsing")]
use crate::formats::pkixattest_cms::UnrecognizedItem;

pub(super) fn signature_report(report: pkixattest::SignatureReport) -> SignatureReport {
    let status = match report.status {
        pkixattest::SignatureStatus::Ok => SignatureStatus::Ok,
        pkixattest::SignatureStatus::Malformed => SignatureStatus::Malformed,
        pkixattest::SignatureStatus::InvalidSignature => SignatureStatus::InvalidSignature,
        pkixattest::SignatureStatus::Unsupported => SignatureStatus::Unsupported,
        pkixattest::SignatureStatus::SignerIdentityMismatch => SignatureStatus::SignerIdentityMismatch,
        pkixattest::SignatureStatus::ValidButUntrusted => SignatureStatus::ValidButUntrusted,
    };
    SignatureReport {
        signer: report.signer,
        trust_anchor: report.trust_anchor,
        algorithm: report.algorithm,
        status,
        status_msg: report.status_msg,
        // There is no `signing-certificate-v2` in this envelope.
        scv2_policies: None,
        scv2_issuer_serials: Vec::new(),
    }
}

/// Only decoding that skips items has any to convert.
#[cfg(feature = "allow_lenient_parsing")]
pub(super) fn unrecognized_item(item: pkixattest::UnrecognizedItem) -> UnrecognizedItem {
    match item {
        pkixattest::UnrecognizedItem::Element(element_type) => UnrecognizedItem::Element(element_type),
        pkixattest::UnrecognizedItem::Claim { element_type, claim_type } => {
            UnrecognizedItem::Claim { element_type, claim_type }
        }
    }
}
