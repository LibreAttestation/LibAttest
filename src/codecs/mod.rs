//! # Codecs
//!
//! Interoperability layer for general-purpose encoders and decoders. Like [`crate::crypto`], it abstracts the
//! underlying libraries: it is the *only* place in the crate that calls an encoding backend's encode and decode
//! entry points. Today those are `rasn`'s DER codec ([`der`]), the `der` crate's `pem` feature ([`pem`]),
//! `bouncycastle-hex` ([`hex`]) and `bouncycastle-base64` ([`base64`]). Everything else calls `codecs`, so replacing a
//! backend requires no changes outside `src/codecs`. (Type *definitions* still use `rasn`'s derives, since a derive
//! is how an ASN.1 type is declared; X.509 parsing stays in [`crate::crypto`], on `x509-cert`.)
//!
//! `codecs` holds encoders and decoders that are general-purpose and not an Evidence format, whether they produce
//! bytes or text. Evidence formats live in [`crate::formats`] and are built on top of it. Like `crypto`, it knows
//! nothing about Evidence or any attestation format.
//!
//! # Strict by design
//!
//! Every decoder here is strict: it accepts only canonical input, and there is no lenient mode.
//!
//! - [`der`]: DER that re-encodes identically, with no trailing bytes;
//! - [`hex`]: an even number of hexadecimal digits, in either case, and nothing else (no whitespace, no `\x`);
//! - [`base64`]: the standard alphabet, padded, with zero trailing bits and no whitespace;
//! - [`pem`]: whatever the `der` crate's RFC 7468 decoder accepts, which includes text before the block. The caller
//!   checks the label.
//!
//! A caller that accepts looser input, such as the command-line tool ignoring whitespace in a pasted file,
//! normalises it before calling.
//!
//! # Errors
//!
//! Every codec fails with [`CodecError`], a message. Input that isn't in the encoding at all is malformed input for
//! that encoding and is reported the same way, and a decoder never returns `Ok` for input it didn't decode. Each
//! caller maps [`CodecError`] into its own error type. A caller that guesses the encoding decides which decoder to try
//! from the input itself, for example a leading `-----BEGIN ` for PEM, so that a broken PEM file is reported as
//! broken PEM, not as "not DER".

// TODO: `codecs` may inherit the library-wide `allow_lenient_parsing` feature to offer lenient modes of the
// underlying parsing libraries (BER instead of DER, unpadded Base64, ...). Those would follow the pattern of
// the format modules: the existing functions stay strict, and a gated `*_with(.., Strictness)` is added. Each
// decoder carries a `TODO` at the site where that would go.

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
