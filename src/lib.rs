//! LibAttest: building blocks for the RATS roles (Attester, Presenter, Verifier) and the
//! attestation data formats they exchange. Start with [`attester`], [`verifier`] and [`formats`].
//!
//! # Feature flags
//!
//! - `allow_lenient_parsing` (on by default): lenient parsers are more complex and often hide vulnerabilities,
//!   both inside this library and in the calling code that has to handle their more complex error cases.
//!   Turning the feature off (`default-features = false`) gives a build with smaller compiled code, less complex
//!   internal logic, and fewer footguns in the public API: every decoder is Strict, and the code that would
//!   accept anything else is not compiled.
//!
//!   Features change the API, not behaviour. An item that exists in both builds behaves identically in both. Code
//!   that wants Lenient parsing fails to compile without the feature, instead of silently behaving differently.
//!   Every item that needs the feature says so in its documentation. They are `Strictness` and what takes or returns
//!   it (the `*_with` decoders such as `EvidenceFormat::decode_with`, `decode_as_with` and `Verifier::new_with`, and
//!   the `strictness()` accessors), `unrecognized()` on decoded Evidence, the format sniffer
//!   (`formats::format_sniffer`), and the fields `strictness` and `ignored` of the verification reports.

// Module documentation lives in `//!` comments, so a broken link is a build error, not a stale page.
#![deny(rustdoc::broken_intra_doc_links)]

pub mod attester;
pub mod codecs;
pub mod crypto;
pub mod formats;
pub mod verifier;

pub use crypto::{AlgSource, Signer, SigningAlg, SigningKey};
// pub mod presenter;
