# LibAttest PKIX Attest

Provides the ASN.1 model and a TBS evidence builder for
[draft-ietf-rats-pkix-key-attestation-08](https://www.ietf.org/archive/id/draft-ietf-rats-pkix-key-attestation-08.txt).

## OID root

The draft leaves `id-evidence` unassigned. The default root
`1.3.6.1.5.5.99999` is a **provisional local placeholder**, not an IANA
assignment and not suitable for production interoperability. Use
`PkixAttest::with_oid_root` with a root agreed by all participants (or the
assigned root once available). `oids::rebase_oid` derives a corresponding OID
from any of the public default constants.

```rust
use attest::formats::{ClaimValue, pkixattest::PkixAttest};
use rasn::types::ObjectIdentifier;

// Example only: use a root agreed by the producer and verifier.
let root = ObjectIdentifier::new(vec![1, 3, 6, 1, 4, 1, 32473, 99]).unwrap();
let mut builder = PkixAttest::with_oid_root(root.clone()).unwrap();
builder.add_claim_by_name("key_identifier".into(), Some(ClaimValue::String("key-1".into()))).unwrap();
let tbs = builder.to_tbs_evidence().unwrap();
tbs.validate_with_oid_root(&root).unwrap();
```

## Values and validation

Known claims are encoded using their draft-defined ASN.1 types. SPKI claims
accept `ClaimValue::Bytes` containing a complete DER `SubjectPublicKeyInfo`;
`key_purpose` accepts a `ClaimValue::Array` of dotted OID strings. Unknown
claims can be added with `add_custom_claim_der`, preserving their complete DER
value without an OCTET STRING wrapper. The caller is responsible for validating
the semantics and canonical encoding of unknown claim types.

`add_claim_by_name` accepts both each claim's canonical name and configured
alternate names. Canonical names take precedence if an alternate name collides;
the known transaction timestamp claim also accepts the EAT `iat` name, since
draft-08 calls that claim `timestamp`. EAT names that already match the
corresponding draft-08 claim names do not add redundant alternate names. New
`ClaimConfig` values start with no alternate names, which can be added via the
public `alt_names` field.

`to_tbs_evidence` validates the completed TBS structure, including required key
identifiers and duplicate restrictions. Direct users of the public `asn1`
structures must call `TbsEvidence::validate` or `Evidence::validate` explicitly
after decoding and before encoding; Rasn's DER codec does not invoke these
checks automatically. When using a non-default root, call the corresponding
`validate_with_oid_root` method.

## Signing

`PkixAttest::sign` accepts an `EvidenceSigner` and one complete DER certificate,
and produces one signature block. `MlDsaSigner` supports ML-DSA-44, -65, and
-87 through the local Bouncy Castle Rust implementation. `MlDsaSigner::from_bytes`
requires an explicit `SigningAlg` and accepts either a 32-byte seed or the
selected algorithm's standard encoded private-key length; `MlDsaSigner::from_key`
borrows a generated `SigningKey` without serializing or copying it. Signing is
randomized pure ML-DSA with an empty context.

The certificate must be one complete canonical DER certificate. It is parsed
for inclusion only: signing does not verify the certificate, establish trust,
or check that its public key matches the private key. Evidence signatures cover
the DER-encoded TBS evidence, not the signature block or certificate. Public
signature verification and certificate/path validation are not implemented.

Building requires Rust 1.88 or newer and the local checkout at
`../../bouncycastle/bc-rust` relative to this repository. The Cargo dependencies
use that checkout directly, so another environment must provide it at the same
relative path or adjust the dependency source.

## Test CA and attestation-key certificates

The unit-test-only helpers in `src/formats/pkixattest/tests/create_ak.rs`
construct an ML-DSA CA and a separately keyed attestation-key end-entity
certificate using RustCrypto's X.509 structures. Both certificate TBS values
are signed with the same Bouncy Castle ML-DSA adapter used for evidence. The
end-entity profile includes critical `digitalSignature` key usage and a critical
EKU containing only the attestation-key purpose placeholder.

Draft-08 does not assign a numeric OID to `id-kp-attestationKey`. The tests use
`1.3.6.1.4.1.32473.100.1` as a clearly labeled placeholder under an
example/private enterprise arc. It is not a standardized or interoperable
assignment and must be replaced when the final identifier is assigned; it is
distinct from the provisional evidence OID root above.

These helpers are fixtures, not a production CA: they do not represent real
attester endorsement and do not implement certificate/private-key matching,
trust, revocation, path validation, or appraisal. Parsing a certificate and
verifying a signature do not establish trust or key ownership. Treat every
`SigningKey` and seed as secret, use unpredictable seeds, and avoid logging or
unnecessary copies of key material.

## Element and claim API names

The builder and ASN.1 model use the draft's `Element` and `Claim` terminology.
The former `Entity` and `Attribute` type names and builder methods remain as
compatibility aliases or deprecated wrappers; prefer `Element`, `Claim`,
`add_element`, `add_claim_by_name`, and `add_claim_by_oid`. Prefer the
`ID_EVIDENCE_ELEMENT_*` and `ID_EVIDENCE_CLAIM_*` OID names; previous
`ID_PKIX_EVIDENCE_ENTITY_*` and `ID_PKIX_EVIDENCE_ATTRIBUTE_*` names remain
available.

Some names cannot be aliased transparently: `ClaimConfig::entity_type` is now
`ClaimConfig::element_type`, and `ClaimType::PkixEntity` / `ClaimType::PkixAttribute`
are now `ClaimType::PkixElement` / `ClaimType::PkixClaim`. Update struct field
access and enum matches when migrating. The old error variants
`AttributeEntityMismatch`, `EntityTypeUnknown`, and `AttributeTypeUnknown` remain
available for source compatibility, but builder operations return
`ClaimElementMismatch`, `ElementTypeUnknown`, and `ClaimTypeUnknown` instead.

This module does **not** verify evidence signatures, establish trust in
certificates, check freshness, or implement the separate generic `Attester`
export. Callers must perform those security checks themselves.