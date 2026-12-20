//! # Attester
//!
//! The `attester` module provides building blocks for building an Attester according to the following general architecture diagram.
//! Specifically, it contains APIs for parsing Attestation Requests and assembling measured Claims into a standardized Evidence format.
//! 
//! 
//! ~~~text
//! +-----------------------------+
//! |  Attester (HSM)             |
//! |                             |
//! |      +------------------+   |
//! |      | Target           |   |
//! |      | Environment      |   |
//! |      | (Elements &      |   |
//! |      |  values)         |   |
//! |      +-------+----------+   |
//! |              |              |
//! |              | Collect      |
//! |              | Claims(3)    |
//! |              v              |
//! |      +------------------+   |
//! |      | Attesting        |   |
//! |      | Environment      |   |
//! |      +--------+---------+   |
//! |            ^  |             |
//! |            |  |             |
//! +------------+--+-------------+
//!              |  |
//!  Attestation |  |   Evidence(4)
//!  Request(2)  |  |
//!              |  v
//!      +----------------+   Nonce(1)  +------------+
//!      |                |<------------|            |
//!      |    Presenter   |             |  Verifier  |
//!      |                |------------>|            |
//!      +----------------+ Evidence(5) +------------+
//!                                       ^       |
//!                                       |       |
//!                                  Appraisal    |
//!                                  Policy       |
//!                                               V
//!                                           Attestation
//!                                           Result
//! ~~~
//!
//! [`attest_json_claims`] turns claims in JSON into Evidence of a chosen [`SupportedFormat`]. An Attester that wants more control
//! uses the format's own builder, for PKIX Evidence [`PkixEvidenceBuilder`] (see [`crate::formats::pkixevidence`]).
//! [`ClaimValue`], the value of a claim, is re-exported from [`crate::formats`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use crate::crypto::ak::AkSigner;
use crate::formats::pkixevidence::PkixEvidenceBuilder;
pub use crate::formats::ClaimValue;
use crate::formats::{EvidenceFormat, FormatError, SupportedFormat};

#[cfg(test)]
mod tests;

/// Why [`attest_json_claims`] failed.
#[derive(Debug, PartialEq)]
pub enum AttesterError {
    /// The claims could not be read.
    Claims(FormatError),
    /// The claims were read, but the Evidence could not be produced.
    Evidence(FormatError),
}

impl Display for AttesterError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Claims(e) => write!(f, "cannot read the claims: {e}"),
            Self::Evidence(e) => write!(f, "cannot produce the Evidence: {e}"),
        }
    }
}

impl Error for AttesterError {}

/// Turns the claims in `claims_json` into Evidence of `format`, adding the time if the claims have none.
///
/// With a `signer` the result is signed Evidence: DER, or with `pem` its PEM form. Without one it is the unsigned,
/// to-be-signed payload, which has no PEM form, so `pem` is then an error. See
/// [`PkixEvidenceBuilder::from_json_with_types`] for the form of the claims.
pub fn attest_json_claims(
    format: SupportedFormat,
    claims_json: &str,
    signer: Option<AkSigner>,
    pem: bool,
) -> Result<Vec<u8>, AttesterError> {
    match format {
        SupportedFormat::PkixEvidence => {
            let builder = PkixEvidenceBuilder::from_json(claims_json).map_err(AttesterError::Claims)?;
            pkix_evidence(builder, signer, pem).map_err(AttesterError::Evidence)
        }
    }
}

fn pkix_evidence<'ak>(
    mut builder: PkixEvidenceBuilder<'static, 'ak>,
    signer: Option<AkSigner<'ak>>,
    pem: bool,
) -> Result<Vec<u8>, FormatError> {
    let Some(signer) = signer else {
        // The payload as it would be signed.
        if builder.auto_add_timestamp {
            builder.add_timestamp(false)?;
        }
        if pem {
            return Err(FormatError::InvalidEncoding("unsigned Evidence has no PEM form".to_string()));
        }
        return EvidenceFormat::encode(&builder);
    };
    builder.add_signer(signer)?;
    let signed = builder.sign()?;
    if pem {
        return Ok(signed.to_pem()?.into_bytes());
    }
    Ok(signed.to_der()?)
}
