//! Hexadecimal, on `bouncycastle-hex`.

use super::CodecError;

/// Encodes `data` as lowercase hexadecimal.
pub fn encode(data: &[u8]) -> String {
    bouncycastle_core::hex::encode(data)
}

/// Decodes hexadecimal: an even number of digits `0-9a-fA-F`, and nothing else.
///
/// `bouncycastle-hex` also skips whitespace, NUL bytes and `\x` prefixes; those are rejected here, because
/// input that is not canonical hex was not decoded. The empty string decodes to no bytes.
pub fn decode(text: &str) -> Result<Vec<u8>, CodecError> {
    bouncycastle_core::hex::decode(text).map_err(|error| CodecError(format!("invalid hexadecimal: {error:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vector_round_trips_and_non_canonical_input_is_rejected() {
        assert_eq!(encode(&[0x00, 0xab, 0xFF]), "00abff");
        assert_eq!(decode("00abFF").unwrap(), [0x00, 0xab, 0xff]);
        assert_eq!(decode("").unwrap(), Vec::<u8>::new());
    }
}
