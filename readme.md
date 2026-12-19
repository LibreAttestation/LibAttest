# LibAttest

| :warning: EARLY ALPHA       |
|:----------------------------|
| This source code is in early alpha and is not stable or production-ready. |

The end-goal and vision of this project is to be a production-quality completely free open source LibAttest that implements all the standardized and proprietary attestation data formats, supported as:

* **Attesters**: collections of building blocks for producing attestations within embedded devices.
* **Verifiers**: collections of building blocks for relying parties.
* **Presenters**: collections of drivers for interacting with local attestation-capable hardware.

This library is being developed as embedded-friendly rust, and we plan to produce wrappers and publish it as a library for java, python, wasm / js, etc. See the ideas list for features here: [wiki/Big-TODO-List](https://github.com/LibreAttestation/LibAttest/wiki/Big-TODO-List).

## RATS Roles

The source code is structured according to the roles of the RATS Architecture [RFC9334]:

~~~aasvg
.------------------------------------.
| Attester (Device)                  |
|    .----------------.              |
|    | Target         |              |
|    | Environment    |              |
|    '--------------+-'              |
|                   |                |
|           Collect |                |
|      Measurements |                |
|                   |                |
|                   v                |
|       .-----------------------.    |
|       |      Attesting        |    |
|       |     Environment       |    |
|       '-----------------------'    |
|              ^    |                |
'--------------+----+----------------'
   Attestation |    | Attestation
       Request |    | 
               |    v
        .-----------------.                       .-----------------.
        |    Presenter    +---------------------->|     Verifier    |
        '-----------------'  Usage Protocol       '-----------------'
                              (TLS, CSR, etc)
~~~
{: #fig-arch title="Architecture"}

* **Attester**: This role includes the base code for producing attestations according to the supported formats with evidence or endorsement claims provided by the caller. This is intended to be a framework library to be embedded within a hardware product. It also includes complete attester implementations that can construct their own payloads:
  * **hsm_sim**: A simulator for development purposes where Evidence is signed by a signing key whose private key is published in the source code.
* **Presenter**: This role fulfills sits in between the Attester and the Verifier and may include functionality such as creating Attestation requests to be handed to the Attester, or embedding the returned attestation data object inside a carrier protocol such as a CSR. The exact behaviour of the presenter will vary by sub-module.
* **Verifier**: This role validates the Attestation object according to a given Appraisal Policy. The source code for this module holds verifier logic specific to each supported attestation data format, proprietary payload types, and named and custom appraisal policies.



All roles are included in the full library and CLI builds. Custom builds can choose which roles to include in order to optimize for lightweight devices that only fulfill certain RATS roles and want to optimize for codespace and generally reduce code surface against CVEs and reduce the amount of code that needs to be audited.


## Attestation Data Formats

While RATS Roles are generic across different remote attestation technologies, the actual attestation data format will vary by application; for example a network Hardware Security Module may attest cryptographic keys that it contains using the PKIXAttestation, whereas a FIDO2 token used for authenticating to a website may use a proprietary format wrapped in the Webauthn protocol.

This library aims to support a wide range of publicly standardized formats as well as a selection of proprietary formats.

As with Roles, all Formats are included in the full library and CLI builds, but custom builds can choose only a subset of message formats to include.
## Building

Building requires Rust 1.88 or newer and the local checkout at
`../../bouncycastle/bc-rust` relative to this repository (and, for the CLI crate, relative to `cli/`). The Cargo
dependencies use that checkout directly, so another environment must provide it at the same
relative path or adjust the dependency source.

The repository is a Cargo workspace of two packages:

- the library, at the root: package `libattest`, library `attest`;
- the command-line tool, in `cli/`: package and binary `attesttool`. It depends on the library with the
  `allow_lenient_parsing` feature forced on.

The workspace has no `default-members`, so a plain `cargo build`, `cargo test` or `cargo doc` at the root covers the
library only. Build or run the CLI with `-p attesttool` (or `--workspace`):

```
cargo build -p attesttool           # target/debug/attesttool
cargo run -p attesttool -- verify --help
```

## Documentation

Library documentation is in the code: run `cargo doc --open`. Each module's overview is its `//!`
doc comment, and its examples are compiled and run by `cargo test` as doctests. The command-line
tool is documented in [`cli/readme.md`](cli/readme.md).

## Running the tests

```
cargo test                          # the library, with its default features (allow_lenient_parsing)
cargo test --no-default-features    # the library without allow_lenient_parsing: Strict parsing only
cargo test --workspace              # the library and the CLI
cargo test -- --include-ignored     # everything, including the slow shell suites
```

`cargo test` and `cargo test --no-default-features` run the same suite; tests that need the feature are
`#[cfg(feature = "allow_lenient_parsing")]`. Cargo unifies features across the packages of one invocation, and the CLI
enables `allow_lenient_parsing`, so the library-only commands must not be run with `--workspace` or `-p attesttool`
when you want the feature off: that is why the workspace sets no `default-members`.

The CLI's tests (`cli/tests/cli_output_tests.rs`) are part of `cargo test --workspace`. The shell suites in
`cli/tests/` (driven by `shell_tests_pass`) take about half a minute, so a plain `cargo test --workspace` skips
them; run them with `cargo test --workspace -- --include-ignored`, or directly with `cli/tests/test_all.sh`. They
need Linux, bash and a built `attesttool`. Set `ATTESTTOOL_SLOW_TESTS=1` as well to include their RSA-3072 and
RSA-4096 cases.
