# Attest Tool TPM Presenter

A presenter implementation that can interact with a local TPM to retrieve the TPM's attestation.

TODO: go look at [https://github.com/mwiseman-byid/csr-attestation-tpm-example] for sample code. Ideally, I do not want a dependency on the whole tpm2-tools project since we only need the very tiny corner of it that can query the TPM for attestation data. I think the tpm2-tools thing is open source, so we should be able to figure out how to port over the core code that requests the `tpm2_attest_certify` object from the local TPM.