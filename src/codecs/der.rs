//! DER encoding and decoding on `rasn`, independent of any certificate or attestation format.
//!
//! These functions own the `rasn::der` encode and decode calls; the type definitions (and their
//! derives) stay in the modules that declare them.

use bouncycastle_utils::ct;

use super::CodecError;

/// DER-encodes `value`.
pub(crate) fn encode<T: rasn::Encode>(value: &T) -> Result<Vec<u8>, CodecError> {
    rasn::der::encode(value).map_err(|error| CodecError(error.to_string()))
}

/// DER-encodes `value` and wraps the bytes as an ASN.1 `ANY`.
pub(crate) fn encode_any<T: rasn::Encode>(value: &T) -> Result<rasn::prelude::Any, CodecError> {
    encode(value).map(rasn::prelude::Any::new)
}

/// Decodes the DER value at the start of `der` as a `T`, returning the bytes that follow it.
///
/// For callers that report trailing data in their own words; the others use [`decode_der_exact`].
pub(crate) fn decode_with_remainder<T: rasn::Decode>(der: &[u8]) -> Result<(T, &[u8]), CodecError> {
    // TODO: a BER variant would go here, behind `allow_lenient_parsing`.
    rasn::der::decode_with_remainder::<T>(der).map_err(|error| CodecError(error.to_string()))
}

/// Decodes `der` as a `T`, requiring that the whole input is consumed (no trailing bytes).
pub(crate) fn decode_der_exact<T: rasn::Decode>(der: &[u8]) -> Result<T, CodecError> {
    let (value, remainder) = decode_with_remainder::<T>(der)?;
    if remainder.is_empty() {
        Ok(value)
    } else {
        Err(CodecError(format!("{} bytes of trailing data after the DER value", remainder.len())))
    }
}

/// True if `der` decodes as a `T` and re-encodes to exactly the same bytes.
pub(crate) fn is_canonical_der<T: rasn::Decode + rasn::Encode>(der: &[u8]) -> bool {
    decode_der_exact::<T>(der)
        .and_then(|value| encode(&value))
        .is_ok_and(|encoded| ct::ct_eq_bytes(&encoded, der))
}

/// The `AlgorithmIdentifier` in `der`, or `None` if it is not one in DER: a well-formed TLV that
/// decodes and re-encodes to the same bytes.
pub(crate) fn decode_algorithm_identifier(der: &[u8]) -> Option<rasn_pkix::AlgorithmIdentifier> {
    // The parameters are opaque to the type, so comparing a re-encoding alone does not see inside
    // them.
    check_tlv(der).ok()?;
    if !is_canonical_der::<rasn_pkix::AlgorithmIdentifier>(der) {
        return None;
    }
    decode_der_exact(der).ok()
}

/// Deepest nesting of constructed values that [`check_tlv`] follows.
const MAX_TLV_DEPTH: usize = 64;

/// Checks, without a schema, that `bytes` is exactly one well-formed DER TLV and nothing else.
///
/// Every length must be definite and minimally encoded, a high tag number must be used only when
/// needed and be minimally encoded, and the end-of-contents marker is not a value. Constructed
/// values are checked recursively down to [`MAX_TLV_DEPTH`] levels. The contents of primitive
/// values are not examined: whether a `BOOLEAN` is `0x00` or `0xFF`, say, takes a schema.
pub(crate) fn check_tlv(bytes: &[u8]) -> Result<(), CodecError> {
    let consumed = check_one_tlv(bytes, 0)?;
    if consumed != bytes.len() {
        return Err(CodecError(format!("{} bytes of trailing data after the DER value", bytes.len() - consumed)));
    }
    Ok(())
}

/// Checks the TLV at the start of `bytes`, and returns its total length.
fn check_one_tlv(bytes: &[u8], depth: usize) -> Result<usize, CodecError> {
    let malformed = |what: &str| Err(CodecError(format!("malformed DER: {what}")));
    if depth > MAX_TLV_DEPTH {
        return malformed("constructed values nested too deeply");
    }
    let Some((&identifier, mut rest)) = bytes.split_first() else {
        return malformed("truncated: expected a tag");
    };
    let constructed = identifier & 0x20 != 0;
    if identifier & 0x1f == 0x1f {
        // High tag number form: base-128 digits, the last without the continuation bit.
        let mut number: u32 = 0;
        let mut digits = 0;
        loop {
            let Some((&byte, after)) = rest.split_first() else {
                return malformed("truncated tag");
            };
            rest = after;
            if digits == 0 && byte == 0x80 {
                return malformed("tag number is not minimally encoded");
            }
            digits += 1;
            number = match number.checked_mul(128).map(|n| n | u32::from(byte & 0x7f)) {
                Some(number) => number,
                None => return malformed("tag number is too large"),
            };
            if byte & 0x80 == 0 {
                break;
            }
        }
        if number < 0x1f {
            return malformed("tag number below 31 uses the high tag number form");
        }
    } else if identifier == 0x00 {
        return malformed("end-of-contents marker");
    }

    let Some((&first_length, after)) = rest.split_first() else {
        return malformed("truncated: expected a length");
    };
    rest = after;
    let length = if first_length < 0x80 {
        usize::from(first_length)
    } else if first_length == 0x80 {
        return malformed("indefinite length");
    } else {
        let count = usize::from(first_length & 0x7f);
        if first_length == 0xff || count > std::mem::size_of::<usize>() || rest.len() < count {
            return malformed("invalid or truncated length");
        }
        let (length_bytes, after) = rest.split_at(count);
        rest = after;
        if length_bytes[0] == 0 {
            return malformed("length is not minimally encoded");
        }
        let length = length_bytes.iter().fold(0usize, |length, &byte| (length << 8) | usize::from(byte));
        if length < 0x80 {
            return malformed("length is not minimally encoded");
        }
        length
    };
    if length > rest.len() {
        return malformed("length exceeds the available bytes");
    }
    if constructed {
        let mut content = &rest[..length];
        while !content.is_empty() {
            content = &content[check_one_tlv(content, depth + 1)?..];
        }
    }
    Ok(bytes.len() - rest.len() + length)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_tlv_accepts_one_minimal_tlv_and_rejects_the_rest() {
        // SEQUENCE { INTEGER 1, [31] primitive "" }, and a 128-byte OCTET STRING in long form.
        assert!(check_tlv(&[0x30, 0x03, 0x02, 0x01, 0x01]).is_ok());
        assert!(check_tlv(&[0x1f, 0x1f, 0x00]).is_ok());
        let mut long = vec![0x04, 0x81, 0x80];
        long.extend([0u8; 128]);
        assert!(check_tlv(&long).is_ok());

        let rejected: [(&[u8], &str); 8] = [
            (&[0x30, 0x03, 0x02, 0x01, 0x01, 0x00], "trailing"),
            (&[0x30, 0x80, 0x00, 0x00], "indefinite"),
            (&[0x04, 0x81, 0x01, 0x00], "minimally"),
            (&[0x04, 0x82, 0x00, 0x80], "minimally"),
            (&[0x1f, 0x80, 0x1f, 0x00], "minimally"),
            (&[0x1f, 0x05, 0x00], "high tag number"),
            (&[0x30, 0x04, 0x02, 0x01, 0x01], "exceeds"),
            // A bad TLV nested inside a constructed value.
            (&[0x30, 0x05, 0x30, 0x03, 0x04, 0x81, 0x01], "minimally"),
        ];
        for (input, expected) in rejected {
            let error = check_tlv(input).unwrap_err();
            assert!(error.0.contains(expected), "{input:02x?}: {error}");
        }
        // Nested deeper than the bound: SEQUENCE { SEQUENCE { ... NULL } }, lengths in minimal
        // form.
        let mut deep = vec![0x05, 0x00];
        for _ in 0..=MAX_TLV_DEPTH {
            let header = match deep.len() {
                length if length < 0x80 => vec![0x30, length as u8],
                length if length < 0x100 => vec![0x30, 0x81, length as u8],
                length => vec![0x30, 0x82, (length >> 8) as u8, length as u8],
            };
            deep = [header, deep].concat();
        }
        assert!(check_tlv(&deep).unwrap_err().0.contains("too deeply"));
    }
}
