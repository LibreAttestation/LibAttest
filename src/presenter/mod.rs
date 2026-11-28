//! # Presenter
//!
//! The `presenter` module provides building blocks for building a Presenter according to the following general architecture diagram.
//! Specifically, it contains APIs for constructing Attestation Requests and sending them to an Attester.
//! Often, the format of the Attestation Request and the transport mechanism will be proprietary, such as a proprietary HTTP REST API or serial protocol.
//! In this way, the `presenter` module can be thought of as a collection of device drivers for retrieving Evidence from attestation-capable hardware.
//!
//! Also, as the name implies, the Presenter is responsible for presenting the Evidence to the Verifier,
//! which may involve bundling the Evidence into a Verifier-specific format or API, or providing privacy-protecting
//! functions such as deciding if a given Verifier is authorized to view the given Evidence, performing Evidence Redaction, and so on.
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