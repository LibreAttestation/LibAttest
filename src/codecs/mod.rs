//! # Codecs
//!
//! Interoperability layer for general-purpose encoders and decoders to abstract away which underlying
//! library is used.
//!
//! # Errors
//!
//! Every codec fails with [`CodecError`], a message. Input that isn't in the encoding at all is malformed input for
//! that encoding and is reported the same way, and a decoder never returns `Ok` for input it didn't decode. Each
//! caller maps [`CodecError`] into its own error type. A caller that guesses the encoding decides which decoder to try
//! from the input itself, for example a leading `-----BEGIN ` for PEM, so that a broken PEM file is reported as
//! broken PEM, not as "not DER".

// TODO: `codecs` may inherit the library-wide `allow_lenient_parsing` feature to offer lenient modes of the
//      underlying parsing libraries (BER instead of DER, unpadded Base64, ...). Those would follow the pattern of
//      the format modules: the existing functions stay strict, and a gated `*_with(.., Strictness)` is added. Each
//      decoder carries a `TODO` at the site where that would go.

pub mod base64;
pub mod der;
pub mod hex;
pub mod pem;

use std::fmt;

/// Failure of any codec: the input is not valid in the encoding, or the value cannot be encoded.
///
/// The message says what was wrong, and where when that is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodecError(pub String);

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CodecError {}
