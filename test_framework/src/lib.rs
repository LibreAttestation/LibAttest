//! Shared test helpers for LibAttest and its CLI. A dev-dependency only; nothing here is part of the library.
//!
//! - [`evidence_format_tests`]: the behaviour that every [`EvidenceFormat`](attest::formats::EvidenceFormat) must share.
//! - [`cms_checks`]: checks of CMS output against the RustCrypto `cms` crate, an implementation independent of
//!   LibAttest.

pub mod cms_checks;
pub mod evidence_format_tests;
