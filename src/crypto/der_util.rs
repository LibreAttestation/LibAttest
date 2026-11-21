//! Small DER helpers built on `rasn`, independent of any certificate or attestation format.

use super::CryptoError;

/// DER-encodes `value` and wraps the bytes as an ASN.1 `ANY`.
pub(crate) fn encode_any<T: rasn::Encode>(value: &T) -> Result<rasn::prelude::Any, CryptoError> {
    rasn::der::encode(value)
        .map(rasn::prelude::Any::new)
        .map_err(|error| CryptoError::Encoding(error.to_string()))
}

/// Decodes `der` as a `T`, requiring that the whole input is consumed (no trailing bytes).
pub(crate) fn decode_der_exact<T: rasn::Decode>(der: &[u8]) -> Option<T> {
    let (value, remainder) = rasn::der::decode_with_remainder::<T>(der).ok()?;
    if remainder.is_empty() { Some(value) } else { None }
}

/// True if `der` decodes as a `T` and re-encodes to exactly the same bytes.
pub(crate) fn is_canonical_der<T: rasn::Decode + rasn::Encode>(der: &[u8]) -> bool {
    decode_der_exact::<T>(der)
        .and_then(|value| rasn::der::encode(&value).ok())
        .is_some_and(|encoded| encoded == der)
}
