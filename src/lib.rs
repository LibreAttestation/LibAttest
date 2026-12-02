//! LibAttest: building blocks for the RATS roles (Attester, Presenter, Verifier) and the
//! attestation data formats they exchange. Start with [`attester`], [`verifier`] and [`formats`].

// Module documentation lives in `//!` comments, so a broken link is a build error, not a stale page.
#![deny(rustdoc::broken_intra_doc_links)]

pub mod attester;
pub mod crypto;
pub mod formats;
pub mod verifier;

pub use crypto::{AlgSource, Signer, SigningAlg, SigningKey};
// pub mod presenter;
