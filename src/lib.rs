//! LibAttest: building blocks for the RATS roles (Attester, Presenter, Verifier) and the
//! attestation data formats they exchange. Start with [`attester`], [`verifier`] and [`formats`].
//!
//! # Feature flags
//!
//! - `allow_lenient_parsing` (on by default): lenient parsers are more complex and often hide
//!   vulnerabilities, both inside this library and in the calling code that has to handle their
//!   more complex error cases. Turning the feature off (`default-features = false`) gives a build
//!   with smaller compiled code, less complex internal logic, and fewer footguns in the public API:
//!   every decoder is Strict, and the code that would accept anything else is not compiled.
//!
//!   Features change the API, not behaviour. An item that exists in both builds behaves identically
//!   in both. Code that wants Lenient parsing fails to compile without the feature, instead of
//!   silently behaving differently. Every item that needs the feature says so in its documentation.
//!   They are `ParsingMode` and what takes or returns it (the `*_with` decoders such as
//!   `EvidenceFormat::decode_with`, `decode_as_with`, and the `parsing_mode()` accessors),
//!   `unrecognized()` on decoded Evidence, the format sniffer (`formats::format_sniffer`), and the
//!   fields `parsing_mode` and `ignored` of the verification reports.
//!
//! - `low_memory` (off by default): where there are design choices that have significant affects
//!   on speed vs memory usage, both are implemented, gated by this feature. For example,
//!   signing, verifying, and encrypting with post-quantum cryptography can have significant memory
//!   overhead, and low memory (but slower) versions of the cryptographic primitives are used
//!   in low memory mode.
//!
//! # Terminology
//!
//! Throughout the library's public API and documentation an effort is made to use consistent
//! terminology. The overarching set of terminology, including the overall architecture of the
//! library follows the IETF's RFC 9334: Remote ATtestation procedureS (RATS) Architecture. In
//! particular, terms such as Evidence or Attestation Key are written capitalized when they are used
//! in conformance to RFC 9334.
//!
//! Each format will adhere to the terminology of its relevant specifications within its own APIs
//! and documentation.
//!
//! In addition, the following terms are defined as follows for use across the library:
//!
//! * **Appraise**: Evaluating Claims or Measurements against a given Appraisal Policy or
//!                 Reference Values.
//! * **Validate**: Checking conformance to rules: syntax, profile, required processing rules, etc.
//! * **Verify**: Check the cryptographic signature on Evidence as well as the overall act of
//!               establishing trust in the Attestation Key.
//!
//! The term "path validation", referring to checking an X.509 certificate chain, is defined in RFC
//! 5280 and is a noted exception to this terminology.
//!
//! Generally speaking, LibAttest takes responsibility for validation and verification, but leaves
//! Appraisal as the responsibility of the caller.

// Module documentation lives in `//!` comments, so a broken link is a build error, not a stale
// page.
#![deny(rustdoc::broken_intra_doc_links)]

pub mod attester;
pub mod codecs;
pub mod crypto;
pub mod formats;
pub mod verifier;

pub use crypto::{AlgSource, Signer, SigningAlg, SigningKey};
// pub mod presenter;
