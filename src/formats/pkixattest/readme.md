# LibAttest PKIX Attest

Provides the ASN.1 model and a TBS evidence builder for
[draft-ietf-rats-pkix-key-attestation-08](https://www.ietf.org/archive/id/draft-ietf-rats-pkix-key-attestation-08.txt).

## OID root

The draft leaves `id-evidence` unassigned. The root
`1.3.6.1.5.5.99999` in `oids::ID_PKIX_EVIDENCE` is a **provisional local
placeholder**, not an IANA assignment and not suitable for production
interoperability. It is fixed in the library; there is no runtime root override
or OID rebasing API. When the draft receives an assigned root, update the OID
definitions in `oids.rs` and the associated known OIDs together.

Custom claims may still use caller-defined OIDs; they are retained as supplied
and are not rebased or treated as known claims under another root.

## Values and validation

Known claims are encoded using their draft-defined ASN.1 types. SPKI claims
accept `ClaimValue::Bytes` containing a complete DER `SubjectPublicKeyInfo`;
`key_purpose` accepts a `ClaimValue::Array` of dotted OID strings. Unknown
claims can be added with `add_custom_claim_der`, preserving their complete DER
value without an OCTET STRING wrapper. The caller is responsible for validating
the semantics and canonical encoding of unknown claim types.

`add_claim_by_name` accepts both each claim's canonical name and configured
alternate names. Canonical and alternate names must be unique across all known
claim configs; comparisons are exact and case-sensitive. Adding or replacing a
config with a collision returns `PkixAttestErrorCode::DuplicateClaimName` and
leaves the config list unchanged. A replacement with the same OID is checked
against every other config before it is committed. The known transaction
timestamp claim accepts the EAT `iat` name, since draft-08 calls that claim
`timestamp`; EAT names that already match the corresponding draft-08 claim
names do not add redundant alternate names. New `ClaimConfig` values start with
no alternate names, which can be added via the public `alt_names` field.

`to_tbs_evidence` validates the completed TBS structure, including required key
identifiers and duplicate restrictions. Direct users of the public `asn1`
structures must call `TbsEvidence::validate` or `Evidence::validate` explicitly
after decoding and before encoding; Rasn's DER codec does not invoke these
checks automatically. Validation recognizes the fixed known OIDs from
`oids.rs`; unknown OIDs remain subject only to generic structural and DER
checks.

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