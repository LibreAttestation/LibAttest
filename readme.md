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
## Running the tests

```
cargo test                          # fast tests only
cargo test -- --include-ignored     # everything, including the slow shell suites
```

The shell suites in `src/cli/tests/` (driven by `shell_tests_pass`) take about half a minute, so a plain
`cargo test` skips them. They need Linux, bash and a built `attesttool`. Set `ATTESTTOOL_SLOW_TESTS=1`
as well to include their RSA-3072 and RSA-4096 cases.
