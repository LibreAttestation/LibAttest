# LibAttest PKIX Attest

Provides the ASN.1 model, strict parser, TBS evidence builder, and signing support for
[draft-ietf-rats-pkix-key-attestation-08](https://www.ietf.org/archive/id/draft-ietf-rats-pkix-key-attestation-08.txt).

## OID root

The draft leaves `id-evidence` unassigned. The root
`1.3.6.1.5.5.99999` in `oids::ID_EVIDENCE` is a **provisional local
placeholder**, not an IANA assignment and not suitable for production
interoperability. It is fixed in the library; there is no runtime root override
or OID rebasing API. When the draft receives an assigned root, update the OID
definitions in `oids.rs` and the associated known OIDs together.

Custom claims may still use caller-defined OIDs; they are retained as supplied
and are not rebased or treated as known claims under another root.

## Building

Building requires Rust 1.88 or newer and the local checkout at
`../../bouncycastle/bc-rust` relative to this repository. The Cargo dependencies
use that checkout directly, so another environment must provide it at the same
relative path or adjust the dependency source.

## Test CA and attestation-key certificates

`create_test_ca_certificate` and `issue_certificate` in `attest::crypto` are
development helpers for constructing a local ML-DSA CA and attestation-key
certificate. The end-entity profile includes `digitalSignature` key usage and
the attestation-key EKU placeholder used by the verifier.

Draft-08 does not assign a numeric OID to `id-kp-attestationKey`. The tests use
`1.3.6.1.4.1.32473.100.9999` as a clearly labeled placeholder under an
example/private enterprise arc. It is not a standardized or interoperable
assignment and must be replaced when the final identifier is assigned; it is
distinct from the provisional evidence OID root above.

These helpers are fixtures, not a production CA: they do not represent real
attester endorsement. The verifier checks certificate/key matching, trust and
path validation, but does not check revocation or perform appraisal. Treat
every `SigningKey` and seed as secret, use unpredictable seeds, and avoid
logging or unnecessary copies of key material.

## Signing

Signers are registered on the builder before the TBS is frozen, so that the Evidence can name every
signing key in a `transaction.ak-spki` claim (one per signer, added by `add_signer`). `sign()` then
signs with every signer that has a key. A signer registered without a key is pending, and its
signature can be made elsewhere (for example in an offboard HSM) and attached afterwards:

```rust
let mut builder = PkixEvidenceBuilder::new();
// ... claims ...
builder.add_signer(AkSigner::from_certificate(cert1, vec![intermediate]).with_key(&key1))?; // local key
builder.add_signer(AkSigner::from_spki(spki2.clone()).with_key_id(kid2))?;                 // key held elsewhere

let mut signed = builder.sign()?;              // signs with key1; the signer for spki2 is pending

let message = signed.to_be_signed(&spki2)?;    // the bytes for the offboard HSM to sign
let value = hsm.sign(&message)?;
signed.add_external_signature(&Ak::Spki(spki2), &hsm_algorithm_der, &value)?;

let der = signed.encode()?;                    // fails with PendingSigners while any signer is pending
```

- A signer is identified by its AK's SPKI. SPKIs must be unique among the builder's `ak-spki` claims,
  whatever their source (`DuplicateSigner`). `add_signer` leaves the builder unchanged on any error.
- Signature blocks are emitted in registration order, whatever order external signatures arrive in.
- `add_external_signature` is a supported pathway for algorithms LibAttest does not implement. It
  records the signature as given and does not verify it; a broken value is for a Verifier to reject.
- `sign(&self)` can be called again after fixing an error; the keys are not kept in its result.
- `SignedPkixEvidence` is not built from JSON; use `PkixEvidenceBuilder::from_json`, `add_signer`
  and `sign()`. `Attester::pkix_builder()` returns a builder holding an Attester's claims.

## Element and claim API names

The builder and ASN.1 model use the draft's `Element` and `Claim` terminology:
`add_element`, `add_claim_by_name`, `add_claim_by_oid`. The OID constants are named
after the draft's ASN.1 identifiers, upper-cased with underscores
(`id-evidence-claim-key-identifier` is `ID_EVIDENCE_CLAIM_KEY_IDENTIFIER`), so
they are `ID_EVIDENCE_ELEMENT_*` and `ID_EVIDENCE_CLAIM_*`.

The former `Entity` and `Attribute` names have been removed: the type aliases, the
`ID_PKIX_EVIDENCE_*` OID names and the deprecated error variants. When migrating,
note that `ClaimConfig::entity_type` is now `ClaimConfig::element_type`, and that
builder operations return `ClaimElementMismatch`, `ElementTypeUnknown` and
`ClaimTypeUnknown`.

This module does **not** verify evidence signatures, establish certificate
trust, check freshness, or implement appraisal policies. Use
[`attest::verifier::Verifier`](../../verifier/readme.md) for the supported
signature and trust checks; callers remain responsible for application-level
appraisal.