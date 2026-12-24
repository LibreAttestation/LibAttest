//! # Presenter
//!
//! The `presenter` module provides building blocks for building a Presenter according to the
//! following general architecture diagram. Specifically, it contains APIs for constructing
//! Attestation Requests and sending them to an Attester. Often, the format of the Attestation
//! Request and the transport mechanism will be proprietary, such as a proprietary HTTP REST API or
//! serial protocol. In this way, the `presenter` module can be thought of as a collection of device
//! drivers for retrieving Evidence from attestation-capable hardware.
//!
//! Also, as the name implies, the Presenter is responsible for presenting the Evidence to the
//! Verifier, which may involve bundling the Evidence into a Verifier-specific format or API, or
//! providing privacy-protecting functions such as deciding if a given Verifier is authorized to
//! view the given Evidence, performing Evidence Redaction, and so on.
//!
//! ~~~
//! +-----------------------------+
//! |  Attester (HSM)             |
//! |                             |
//! |      +------------------+   |
//! |      | Target           |   |
//! |      | Environment      |   |
//! |      | (Elements &      |   |
//! |      |  values)         |   |
//! |      +-------+----------+   |
//! |              |              |
//! |              | Collect      |
//! |              | Claims(3)    |
//! |              v              |
//! |      +------------------+   |
//! |      | Attesting        |   |
//! |      | Environment      |   |
//! |      +--------+---------+   |
//! |            ^  |             |
//! |            |  |             |
//! +------------+--+-------------+
//!              |  |
//!  Attestation |  |   Evidence(4)
//!  Request(2)  |  |
//!              |  v
//!      +----------------+   Nonce(1)  +------------+
//!      |                |<------------|            |
//!      |    Presenter   |             |  Verifier  |
//!      |                |------------>|            |
//!      +----------------+ Evidence(5) +------------+
//!                                       ^       |
//!                                       |       |
//!                                  Appraisal    |
//!                                  Policy       |
//!                                               V
//!                                           Attestation
//!                                           Result
//! ~~~
//!
//! Planned sub-modules (none is implemented yet, and this module isn't compiled; see `src/lib.rs`):
//!
//! - **pkix**: build a PKIX Key Attestation request, send it to an Attester, and present the
//!   resulting Evidence (draft-ietf-rats-pkix-key-attestation-09).
//! - **csr**: bundle Evidence into a CSR (draft-ietf-lamps-csr-attestation). It can be combined
//!   with the other sub-modules; the payload and OIDs are chosen by their options, and options set
//!   the CSR's subject public key, subject DN and signing key. Planned CLI form:
//!   `attesttool pres csr -csrKey <priv.key> -csrSubjDN <dn>`.
//! - **device**: query the hardware the tool runs on for attestation data in the device's native
//!   format. Some of these formats are proprietary, so support will vary by device.
//! - **fido2**: retrieve the attestation object of a local FIDO2 or passkey token.
//! - **tpm**: retrieve a local TPM's attestation (`tpm2_attest_certify`).

// TODO (tpm): see https://github.com/mwiseman-byid/csr-attestation-tpm-example for sample code.
// Avoid a dependency on the whole tpm2-tools project: only the tiny corner that requests the
// `tpm2_attest_certify` object from the local TPM is needed, and being open source it can be
// ported.