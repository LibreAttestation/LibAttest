//! PEM (RFC 7468), a passthrough to bc-rust's `bouncycastle_pkix::pem`.
//!
//! What is accepted is bc-rust's decision: the first block of the input, whose boundaries are lines
//! of their own and whose labels match; Base64 lines of any length, with whitespace among them; LF,
//! CRLF or CR line endings. Text outside the block is ignored. A block on one line is rejected.
//! Encoding writes RFC 7468's strict form: Base64 in lines of 64 characters, LF line endings.

use bouncycastle_pkix::pem;
use super::CodecError;

/// Encodes `der` as one PEM block. Fails if `label` is not a valid RFC 7468 label.
pub(crate) fn encode(label: &str, der: &[u8]) -> Result<String, CodecError> {
    pem::encode(label, der).map_err(|error| CodecError(error.to_string()))
}

/// Decodes the first PEM block of `input` to its label and contents. Checking the label is up to
/// the caller. Returns `(pem_label, der)`
#[allow(dead_code)]
pub(crate) fn decode(input: &[u8]) -> Result<(&str, Vec<u8>), CodecError> {
    let block = pem::parse(input).map_err(|error| CodecError(error.to_string()))?;
    let der = block.decode().map_err(|error| CodecError(error.to_string()))?;
    Ok((block.label(), der))
}

/// Decodes the first PEM block of `input` and checks it against the provided label.
/// Returns `(pem_label, der)`
pub(crate) fn decode_as(input: &[u8], label: &str) -> Result<Vec<u8>, CodecError> {
    let block = pem::parse(input).map_err(|error| CodecError(error.to_string()))?;
    if block.label() != label {
        return Err(CodecError(format!(
            "the PEM block is labelled {}, expected {}", block.label(), label
        )));
    }
    let der = block.decode().map_err(|error| CodecError(error.to_string()))?;
    Ok(der)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEM: &str = "-----BEGIN EVIDENCE-----\n\
                       AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4v\n\
                       MDEyMzQ1Njc4OTo7\n\
                       -----END EVIDENCE-----\n";

    fn der() -> Vec<u8> {
        (0..60).collect()
    }

    #[test]
    fn known_vector_round_trips_and_a_malformed_block_is_rejected() {
        assert_eq!(encode("EVIDENCE", &der()).unwrap(), PEM);
        assert_eq!(decode(PEM.as_bytes()).unwrap(), ("EVIDENCE", der()));
        assert!(decode(PEM.replace("AAEC", "AA*C").as_bytes()).is_err());
    }

    #[test]
    fn decode_ignores_whitespace_and_line_layout() {
        let accepted = [
            format!("  \n{PEM}\n\n"),
            PEM.replace('\n', "\r\n"),
            PEM.replace("4v\nMDEy", "4vMDEy"),
            PEM.replace("\nAAEC", "\n  AAEC").replace("8gIS", "8g  IS"),
            format!("text before\n{PEM}text after\n"),
        ];
        for text in accepted {
            assert_eq!(decode(text.as_bytes()).unwrap(), ("EVIDENCE", der()), "{text:?}");
        }
    }
}
