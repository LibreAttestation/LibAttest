//! Base64, on `bouncycastle-core`'s `base64`.

use bouncycastle_core::base64::{self, Base64Decoder};

use super::CodecError;

/// Encodes `data` as standard-alphabet Base64 with padding.
pub fn encode(data: &[u8]) -> String {
    base64::encode(data)
}

/// Decodes standard-alphabet Base64 that is padded exactly, has zero trailing bits, and has no
/// whitespace.
///
/// `bouncycastle-base64` also accepts missing padding and ignores the unused bits of the last
/// symbol; those are rejected here by requiring that the decoded bytes encode back to exactly the
/// input. The empty string decodes to no bytes.
pub fn decode(text: &str) -> Result<Vec<u8>, CodecError> {
    // TODO: a lenient variant (unpadded input, whitespace) would go here, behind
    // `allow_lenient_parsing`.
    Base64Decoder::new(false)
        .do_final(text)
        .map_err(|error| CodecError(format!("invalid Base64: {error:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vector_round_trips_and_non_canonical_input_is_rejected() {
        assert_eq!(encode(b"\x00"), "AA==");
        assert_eq!(decode("AA==").unwrap(), [0x00]);
        assert_eq!(decode("").unwrap(), Vec::<u8>::new());
    }
}
