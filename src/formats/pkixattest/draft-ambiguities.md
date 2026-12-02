# Draft-08 ambiguities and author feedback

This file records focused clarification questions for the authors of
[draft-ietf-rats-pkix-key-attestation-08](https://datatracker.ietf.org/doc/html/draft-ietf-rats-pkix-key-attestation-08).
It distinguishes potentially unclear wording from choices the draft already
permits; it does not treat an implementation policy choice as a specification
defect.

## Are bare signing keys allowed?

Is there any good reason to support bare verification keys (ie not in a certificate)?
Parsing would get a lot simpler if we just banned those.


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

**Implementation choice:** This verifier resolves `keyId` only when it is the
sole public-key reference. When a mapping is supplied alongside a certificate
or SPKI, the mapped key must match that identifier; an absent mapping does not
override the certificate or SPKI.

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

## Consistency when both certificate and SPKI are present

Section 5 permits a `SignerIdentifier` to carry both a certificate and an
explicit `subjectPublicKeyInfo`. Section 6.4 describes verifying with either
source but does not state whether the verifier must compare them.

**Question:** When both identifiers are present, must the SPKI exactly match
the key in the certificate, and should a mismatch make the signature block
invalid even if one of the keys verifies the signature? This implementation
fails closed on any mismatch.

## Handling invalid signature blocks alongside valid blocks

Section 6.4 requires signature verification but does not clearly specify
whether every included signature block must verify or whether a verifier may
accept Evidence when at least one supported block verifies. The draft also
does not state whether a block using an unsupported algorithm should have the
same effect as a cryptographically invalid block.

**Question:** Is a valid block sufficient when another supported block has an
invalid signature, or must any invalid included block reject the Evidence? This
implementation rejects invalid, unverifiable, and untrusted blocks, while
tolerating unsupported-algorithm blocks only when another block validates.

## Embedded ak-spki is a pain for signers

It's very convenient for verifiers and the security model that every SignerInfo needs an `ak-spki` embedded within
the `Evidence`, but it's a pain from an API perspective because you have to pre-meditate all the signer AK's before
you start the signing phase, but I suppose this is unavoidable.