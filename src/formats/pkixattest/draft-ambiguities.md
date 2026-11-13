# Draft-08 ambiguities and author feedback

This file records focused clarification questions for the authors of
[draft-ietf-rats-pkix-key-attestation-08](https://datatracker.ietf.org/doc/html/draft-ietf-rats-pkix-key-attestation-08).
It distinguishes potentially unclear wording from choices the draft already
permits; it does not treat an implementation policy choice as a specification
defect.

## `keyId` resolution when another identifier is present

Section 5 permits a signer identifier containing a certificate, `subjectPublicKeyInfo`
(SPKI), and/or `keyId`. It says a verifier must obtain the public key through an
implementation-specific or out-of-band mechanism when `keyId` is used without a
certificate or SPKI. Section 6.4 instead says that if `keyId` is present, the
verifier must obtain its corresponding public key, without stating the same
condition.

**Question:** Is key resolution required whenever `keyId` is present, even when
the signer identifier also provides a certificate or SPKI that can verify the
signature, or only when `keyId` is the sole public-key reference? If a verifier
cannot resolve the `keyId` but can validate using the certificate or SPKI, must
it still treat the signature block as unverifiable?

## Identity consistency for certificate-free signers

Section 5 describes multiple signing certificates as having the same Attester
subject DN and distinct SPKIs. Section 6.4 requires rejection when multiple
signing certificates do not represent the same Attester identity. The draft
also permits SPKI-only and `keyId`-based signer identifiers, but these forms do
not necessarily provide a certificate subject DN.

**Question:** Is the same-Attester-identity requirement intentionally limited
to multiple certificate-bearing signers? If it is intended to cover
certificate-free or mixed signer identifiers too, what information or
comparison rule establishes that identity?