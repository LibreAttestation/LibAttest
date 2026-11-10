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

`to_tbs_evidence` validates the completed TBS structure, including required key
identifiers and duplicate restrictions. Direct users of the public `asn1`
structures must call `TbsEvidence::validate` or `Evidence::validate` explicitly
after decoding and before encoding; Rasn's DER codec does not invoke these
checks automatically. When using a non-default root, call the corresponding
`validate_with_oid_root` method.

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

This module does **not** create or verify signatures, establish trust in
certificates, check freshness, or implement the separate generic `Attester`
export. Callers must perform those security checks themselves.