# LibAttest Formats

This module is common to all other modules and contains encoders / decoders for supported attestation data formats.


# Implemented Attestation data formats

* PKIX Attestation


## TODO

I think it makes more sense to compile out formats with the conditional compilation syntax, rather than making each one a separate crate. See https://doc.rust-lang.org/reference/conditional-compilation.html

Probably want a string-factory pattern so that callers are not hard-coded against the details of this library that might get compiled out.


Formats that could be implemented:

- [ ] Entity Attestation Token (EAT) as per [draft-ietf-rats-eat].
- [ ] Conceptual Message Wrapper (CMW) as per [draft-ietf-rats-msg-wrap].
- [ ] Crypto4A QASM Attest
- [ ] nShield Warrants
- [ ] CSR Attestation as per [draft-ietf-lamps-csr-attestation].
- [ ] tpm2_attest_certify as per the TPM2 spec.
- [ ] Webauthn, which is a framework and proprietary payload formats also need to be supported.
  - [ ] Android
  - [ ] Passkey
  - [ ] Yubico
- [ ] Windows Hello
- [ ] A24SI as per [draft-ietf-rats-ar4si-08]
