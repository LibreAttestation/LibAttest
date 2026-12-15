//! PEM (RFC 7468), implemented as a simple passthrough to the `der` crate's `pem` feature.
//!
//! What is accepted is the `der` crate's decision. Its decoder takes one block; text before the block is skipped, and
//! nothing but one line ending may follow it.

use der::pem::{self, LineEnding};

use super::CodecError;

/// Encodes `der` as one PEM block, with LF line endings. Fails if `label` is not a valid RFC 7468 label.
pub fn encode(label: &str, der: &[u8]) -> Result<String, CodecError> {
    pem::encode_string(label, LineEnding::LF, der).map_err(|error| CodecError(error.to_string()))
}

/// Decodes one PEM block to its label and contents. Checking the label is up to the caller.
pub fn decode(input: &[u8]) -> Result<(&str, Vec<u8>), CodecError> {
    pem::decode_vec(input).map_err(|error| CodecError(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vector_round_trips_and_a_malformed_block_is_rejected() {
        let der: Vec<u8> = (0..60).collect();
        let text = "-----BEGIN EVIDENCE-----\n\
                    AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4v\n\
                    MDEyMzQ1Njc4OTo7\n\
                    -----END EVIDENCE-----\n";
        assert_eq!(encode("EVIDENCE", &der).unwrap(), text);
        assert_eq!(decode(text.as_bytes()).unwrap(), ("EVIDENCE", der));
        assert!(decode(text.replace("AAEC", "AA*C").as_bytes()).is_err());
    }
}
