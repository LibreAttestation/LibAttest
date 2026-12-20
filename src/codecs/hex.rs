//! Hexadecimal, on `bouncycastle-hex`.

use super::CodecError;

/// Encodes `data` as lowercase hexadecimal.
pub fn encode(data: &[u8]) -> String {
    bouncycastle_core::hex::encode(data)
}

/// Decodes hexadecimal with `bouncycastle-hex`.
pub fn decode(text: &str) -> Result<Vec<u8>, CodecError> {
    bouncycastle_core::hex::decode(text).map_err(|error| CodecError(format!("invalid hexadecimal: {error:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vector_round_trips() {
        assert_eq!(encode(&[0x00, 0xab, 0xFF]), "00abff");
        assert_eq!(decode("00abFF").unwrap(), [0x00, 0xab, 0xff]);
        assert_eq!(decode("").unwrap(), Vec::<u8>::new());
    }
}
