# Implementation Plan: `pkixevidence`

Plan for a LibAttest format module implementing the CMS-based envelope of
draft-ietf-rats-pkix-key-attestation-09, as written on the `cms` branch of
`ietf-rats-wg/key-attestation` (commit `b80ef90`, 2026-12-10). The profile has exactly one `SignerInfo` (the
Attester's); countersignatures are the only way to add another signature.

The module is a proof of concept for how gracefully a strict, minimal, self-contained CMS parser handles real-world
CMS. It was developed as `pkixattest_cms` beside the envelope that preceded it, which Phase 6 deleted; the older text
of this plan uses those names. `pkixattest` was renamed `pkixevidence` on
2026-12-19.

**This file was compacted on 2026-12-18, after Phase 4.** The design and steps of Phases 0 to 4 are summarized; the
full text is at `git show fb3ac11:src/formats/pkixattest_cms/implementation_plan.md`. The code, its doc comments and its
tests are the record of what was built.

## 0. Status and how to resume

Last updated 2026-12-23, when the maintainer finished the code review of Phases 2 to 7. Update this section at the end of every phase, along with anything the phase made untrue.

**Start here:** read all of §0, then §7 Phase 8. The maintainer's full manual code review of Phases 2 to 7 is finished.

| Phase | State | Commit on `cms` |
|---|---|---|
| 0 Clone and scaffold | done, reviewed | `b2b069b` |
| 1 CMS ASN.1 model and profile validation | done, reviewed | `8f85f54`, review commits through `04e3673` |
| 2 Generation (signing) | done, reviewed | `1bcb599` |
| 3 Verification | done, reviewed | `9e6e8e0`, then `47555a1`, `7838b6c`, `efa1153`, `8dea2f6` |
| 4 Countersignatures | done, reviewed | `fb3ac11` |
| 5 Format, CLI and JSON integration | done, reviewed | "Phase 5: Format, CLI and JSON integration" |
| 6 Delete `pkixevidence` and rename | done, reviewed | "Phase 6: …", two commits: deletion, rename |
| 7 Remove the `Attester` and `Verifier` layers | done, reviewed | "Phase 7: …" |
| 8 Sample corpus | **next** | |
| 9 Incorporate draft ambiguities | not started | |
| 10 to 13 | not started | |

**Code review** (outside to inside) is finished for Phases 2 to 7, which covers every file those phases touched: the
CLI, the sample code, `attester`, `verifier`, `formats`, the whole of `pkixevidence` (`pkix_evidence.rs`, `verify.rs`,
`countersign.rs`, `json.rs`, `cms_profile.rs`, `signed_attrs.rs`, `asn1.rs`, the registries and `oids.rs`), `codecs/`,
`crypto/` and `test_framework/`. Its outcome is in the code and in the commits `abcae35` to `b03221f` on `cms`
(the API slimmed down; `EvidenceFormat` on every state; the `low_memory` feature; the helpers moved to `crypto/`,
`codecs/` and `asn1.rs`; `crypto::ct_eq_bytes`), and the decisions that came out of it are in §0.1, §0.7 and §2.

**What works today.** `pkixevidence` is the only PKIX Evidence format (`SupportedFormat::PkixEvidence`, CLI
`--format pkix-evidence`): it is sniffed, built, signed, decoded, verified and countersigned through the library and the
CLI, and signed Evidence has a JSON form. There is no `Attester` or `Verifier` struct (Phase 7).

### 0.1 Questions and decisions

No question is open. Questions 5 to 7 and four on Phase 4 were answered on 2026-12-18, each as suggested; Phase 7
removed the `Verifier` that 5 and 6 are about:

- **5:** there is one set of report types, this module's.
- **6:** claims come only from `PkixEvidence<Verified>`; Evidence that fails gives none.
- **7:** unverified Evidence shows its claims, marked `"verified": false`. The maintainer considered redacting them in
  `to_json` of `Unverified` (so that the JSON could not lead a caller to act on unverified claims) and decided on
  2026-12-22 to leave it. Instead `EvidenceFormat::to_json` and the `Unverified` implementation carry a
  "Security Considerations" section, and so do the module docs. `--display-no-verify` keeps its behaviour.
- A countersigner certificate for a pinned EK key is returned in the report.
- A bad countersignature whose `sid` is derived from a pinned EK key is `InvalidSignature`.
- SCv2 `policies` and `issuerSerial` of a countersignature are reported.
- `CountersignatureReport` keeps `sid`, `digest_algorithm` and `unsigned_attrs`.

**For the maintainer's code review** (current behaviour, none blocking):

- A certificate in `trust.ak_certificates` replaces the included one only without `signing-certificate-v2`, which
  LibAttest's own Evidence always has. It also serves when the Evidence omits the certificate, although the draft says
  that a certified AK's certificate must be included. `ak_certificates` are not used as intermediates.
- A certified AK pinned in `trust.ak_keys` still needs the attestation KU and EKU (stricter than `pkixevidence`), and its
  validity period is not checked.
- `add_external_signature(signature_algorithm_der, signature_value)` takes no `&Ak`: there is one signer, so there is
  nothing to choose (`pending_signers()` became `is_signature_pending()`, 2026-12-22). It still rejects an empty signature and a non-DER signature `AlgorithmIdentifier`, although
  input through the external signer is otherwise never checked.
- `PinnedKeyResolver` omits RFC 7093 method 4, which names no hash.
- `VerificationFailed` implements `Display` and `std::error::Error` (2026-12-22), so that `verify(..)?` works into
  `Box<dyn Error>`; that needs `'reg: 'static`, which holds for the built-in registries. Clippy's `result_large_err`
  still applies to it.
- The re-exports in `mod.rs` are gone (2026-12-22): `asn1`, `errors`, `known_claims` and
  `known_elements` are `pub mod`s, and their types are imported from them, for example
  `pkixevidence::errors::PkixEvidenceError` and `pkixevidence::asn1::SignerInfo`. `asn1` is public for advanced users who
  want to work with the ASN.1; `asn1::PkixEvidence` is only the signed payload, not the Evidence type of `pkix_evidence.rs`.
- The draft gaps in `draft-ambiguities.md` have not been sent to the draft's authors.
- JSON reports write byte fields (certificates, keys, attribute values) as arrays of integers, while the Evidence's own
  JSON form uses base64.
- With default options, `--ak-cert` does not find an uncertified signer whose certificate `create-ak` made: the derived
  key ID is SHA-1 based (RFC 5280 method 1), the certificate's Subject Key Identifier SHA-256 based (RFC 7093). `attest
  --key-id <SKI>` works around it.
- An empty key ID is not rejected on decoding (the deleted module rejected it).

**Decided** (all in the code):

- Review questions 1 to 4: a second `signing-certificate-v2` is rejected; SCv2 `policies` and `issuerSerial` are
  reported as raw DER (`scv2_policies`, `scv2_issuer_serials` for the AK, under `format_specific_details`; for a countersignature, the raw
  attribute in `format_specific_details.attrs`), not checked; no note for ESS v1; `digestAlgorithms` is
  matched by OID alone. LibAttest's own SCv2 omits `issuerSerial` and `policies`.
- An RSA-PSS hash follows the modulus size when producing (below 3072 bits SHA-256, below 4096 SHA-384, else SHA-512);
  verification accepts SHA-256/384/512 for any size. Input from an external signer is never checked when
  attached, so it must use the hash that goes with the key size, or verification fails.
- ECDSA verification takes SHA-256/384/512 from the algorithm identifier, on any curve, and it must be the
  `digestAlgorithm` (RFC 5753 section 2.1.1), as must an RSA-PSS hash (RFC 4056 section 3). **ecdsa-with-SHA1 and ecdsa-with-SHA224 are not supported.**
- `verify()` honors `trust.ak_keys` and `trust.ak_certificates`. No stock resolver is needed for pinned keys.
- An `issuerAndSerialNumber` identifies one certificate: the first match is used. A SKID tries at most 8.
- A key ID for a certified AK or EK must be its certificate's Subject Key Identifier (`SignerKeyIdMismatch`).
- A countersignature without `signedAttrs` is verified only after `Lenient` decoding, and is otherwise `Malformed`.
- `countersign()` adds SCv2 when there is a certificate, and verification checks it when present.
- An EK certificate for a pinned EK key needs no path, only KU `digitalSignature`. Nested countersignatures are not
  verified.
- A self-signed AK or EK certificate is trusted only if it is also a trust anchor (or its key is pinned).
- `bouncycastle-digest` is an accepted runtime dependency.

### 0.2 Working agreements

- **Ask when the plan is ambiguous or a decision comes up**, rather than choosing silently. Report any choice made where
  the plan is silent at the end of the phase.
- The maintainer asked for Sonnet sub-agents to do the implementation work, with the main session coordinating and
  checking their output against this plan.
- One commit per phase, on `cms`, with a short message such as "Phase 5: Format, CLI and JSON integration", so that
  each phase can be reviewed alone. A fix to an earlier phase is its own small commit. Don't push unless asked.

### 0.3 Checks to run before each commit

```sh
cargo test                          # the library
cargo test --no-default-features    # the library, Strict-only build
cargo test --features low_memory    # the library with the low-memory ML-DSA implementation (§3.5)
cargo test --workspace              # the library and the CLI
cargo doc --no-deps                 # no warnings, also with --no-default-features
cli/tests/test_all.sh               # when the CLI or anything it uses changed
dbg_tools/check_asn1.sh             # when the .asn file changed; needs the Glint checkout (GLINT_DIR)
```

There is deliberately no `default-members` in the workspace: building the CLI turns `allow_lenient_parsing` on for the
whole build, so the Strict-only run must not include it.

### 0.4 What later phases need to know about the code

- `PkixEvidence<'reg, S>` is `Unverified` or `Verified`. Claims are reachable only through
  `verify(self, trust, resolver, ek_trust, time)`, which returns `VerificationFailed { evidence, report }` on failure.
  `countersign()` and the external-signing calls exist only on `Unverified` (decision 14).
- `impl EvidenceFormat for PkixEvidence<'_, Unverified>`: `encode` is `to_der`, `decode` / `decode_with` read PEM
  or DER (a bare payload in PEM is rejected), `from_json` is an error. `EvidenceFormat` is implemented for every state (`impl<S: VerificationState> EvidenceFormat for PkixEvidence<'reg, S>`) with `type Decoded = PkixEvidence<'reg, Unverified>`, so `decode` gives `Unverified` whichever state it is called on, and `Verified` gets `to_json` (with the report, `"verified": true`) and `encode` from the same impl. Calling a static method of the trait needs the state spelled: `PkixEvidence::<Unverified>::decode(..)`.
- `PkixEvidenceBuilder::from_json` reads structured claims into a builder, and `sign()` adds
  the time. The builder takes exactly one `AkSigner` (`crypto::ak`). In the structured form every top-level key names an
  element type in the builder's registry, so a registered custom element type can be read as well as written (before
  2026-12-22 only `platform`, `transaction` and `key` could). An element is an object of claims or an array of such
  objects, whatever its type, and each goes to `add_element_with_claims`: the builder alone decides what the profile
  allows, for example `DuplicateElement` for a second element of a type that may not repeat, so `json.rs` has no
  profile rules of its own. Elements are added in document order; an unknown element name and a repeated top-level key
  are errors. `to_json` writes an array for an element type that may repeat and an object for one that may not.
- `VerificationReport` and `CountersignatureReport` are `Serialize`; `asn1::Attribute` serializes as `{oid, values}`, each value
  the base64 of its DER, like every other binary value in the JSON display (2026-12-22).
- The feature-gated parts are the inline `lenient` module of `pkix_evidence.rs`, and the report's `parsing_mode` and
  `ignored` fields.
- Errors of decoding are `FormatError`; `FormatError::PkixEvidenceError` holds this module's.

### 0.5 Leftovers for later phases

- Each format tests its own sniffing; `format_sniffer.rs` keeps only `sniffer_rejects_unrecognized_data`.
- **Phase 10:** `cargo-fuzz` isn't installed on the development machine, so the fuzz target is conditional on it.
  Countersignatures have not been checked against OpenSSL.

### 0.6 The pre-CMS module is gone

The envelope that preceded CMS was deleted in Phase 6; its last state is at `889822d`. Behaviour that went with it:
several AK signers, the `ak-spki` claim, signers identified by a bare public key, key IDs unrelated to a certified AK's
certificate, and decoding of Evidence in that envelope.

### 0.7 Lessons from review

The maintainer's review of Phases 0 and 1 corrected the patterns below. Follow them in every later phase.

**Errors**
- **One variant per thing the caller would act on differently,** from the caller's point of view, not the
  implementation's. Received Evidence and Evidence being built that break the same rule are the same error
  (`InvalidEvidence`), and so are envelope and payload rules, and corrupt DER: to the caller it is all "this Evidence
  is invalid". Which API they called tells them whether to reject it or fix their input.
- **No `String`s where the variant name says it all.** `EvidenceValidationError` variants are fieldless: no OIDs,
  versions, counts, paths or decoder messages. `Display` is the `Debug` form. Add a rule as a new variant, not as a
  message. `String` payloads are kept only where they tell the caller something they need (`UnregisteredType` echoes the
  name or OID the builder was given, which says which of several failed).
- **No duplicated message text** and no constructor helpers that each spell out a sentence. A rule's name exists once.
- **Keep symmetric cases symmetric.** An unknown element and an unknown claim are one variant: `Unrecognized` from
  Strict decoding, `UnregisteredType` from the builder. Everything Strict decoding rejects as unrecognized, elements,
  claims and attributes alike, is the one `Unrecognized` variant.
- **Reuse a variant across phases** rather than adding a near-copy: a second signer, and `sign()` with none, are
  `SignerInfoCount`, the same variant decoding raises. A crypto failure on the signer's key or certificate is
  `Signer`.
- **When an error is exactly a report item, carry the item.** What Strict decoding rejects is what a less strict mode
  reports in `unrecognized()`, so `Unrecognized(UnrecognizedItem)` carries the same item: don't flatten it to a
  string or spread it over unrelated variants. Don't bend the report type to fit other errors either: the builder's
  by-name lookups have no OID, so they are a separate `UnregisteredType(String)`.

**Code shape**
- **No abstraction for its own sake.** A helper with a generic `T` that has one instantiation, or closures that only
  vary one call, is worse than two short inline functions. A `const` cannot hold a `Vec` or `String`: use one private
  `fn` as the single source instead.
- **Use the short form `Type::method()`** with the trait in scope, not `<Type as Trait>::method()`. Watch for an
  inherent item of the same name shadowing the trait's, and never delete an inherent function that a trait impl calls
  without redirecting the impl (it would call itself).
- **Remove checks that a later call repeats** (for example builder pre-checks right before `validate()`), but keep
  the ones that catch input early while it is added piece by piece.
- **Lenient-only code** goes in an inline `#[cfg(feature = "allow_lenient_parsing")] mod lenient { … }` in the file
  it belongs to.
- **Read the data once; record while validating.** When a later step needs to know what validation saw, collect it in
  the same pass rather than walking the structure again. `first_unrecognized`, `unrecognized()` and
  `unused_digest_algorithms` each re-walked the Evidence; now `decode_and_validate_profile` lists each item as it
  reads it, and everything else reads that list.
- **No intermediate struct that mirrors the final one.** Build the real type directly (with `pub(super)` fields if a
  sibling module builds it), rather than a carrier struct and a constructor that copies it across
  (`ValidatedEvidence` and `PkixEvidence::new` were removed).
- **No needless copies or re-encodings.** Compare the bytes already in hand rather than decoding and re-encoding them
  to canonicalise (decoding already enforces DER; `canonical_spki` was removed). Return borrowed data where the
  source owns it (`Ak::spki_der()` returns a `Cow`). Don't store a copy of bytes another field already holds (the
  `payload_der` field was removed on 2026-12-23 for that reason: `payload_der()` reads `eContent` from `signed_data`).
- **Code that isn't specific to a format goes in a shared module,** not in the format that first needed it: `Ak` and
  `AkSigner` are in `crypto::ak`, and their docs name no format.
- **Descriptive lifetime names** that say what is borrowed (`'reg`, `'ak`), not `'a` / `'k`.
- **Rust API conventions:** getters have no `get_` prefix. Write `std::` paths for now; the `core::` / `alloc::`
  conversion is Phase 12.

**Security and API shape**
- **Make the safe path the only one the types allow.** When misuse is the easiest code to write (decoding Evidence and
  reading its claims without verifying), put the rule in the types, not in the docs (decision 14). For every new
  public accessor, ask what a hurried caller would write with it.
- **Report only what a caller can act on.** An item in a report is something a parsing mode decides on. Data that
  is unsigned and unused is ignored, not listed: extra `digestAlgorithms` entries were dropped from
  `UnrecognizedItem`.

**Tests**
- **A test must check something independent of the code under test.** Restating a constant table against itself, or a
  drift guard between two modules that may diverge, proves nothing. Check against the draft's text or an independent
  implementation (the `cms` crate, OpenSSL). The OID self-checks, the drift guards and the `ID_CT_PKIX_EVIDENCE` row
  of `cms_oid_tests` were removed for this reason.

**Codecs and encodings**
- **Don't hand-write codec logic** that a dependency has; check bc-rust first (PEM is a thin shim over
  `bouncycastle_pkix::pem`). If a shim grows past a few lines, stop and ask.
- **A format handles its own transport encodings.** `decode` / `decode_with` accept DER or PEM; PEM output is the
  type's own `to_pem`. Callers outside the format (`formats/mod.rs`, the CLI) never call a PEM helper, and codecs are
  not re-exported through `formats` (PEM is a codec, not a format).
- **Don't decode twice to find out what something is.** If a caller only needs to know the encoding to choose its
  output, find another way (the CLI's `verify` writes a report, so it never needed to know about PEM input).

**The draft**
- **Cite the draft, not the code.** A doc comment that states a rule quotes the draft's text, with its section, and
  says where the code goes further. Check the draft before describing a format: the code may be right for the wrong
  reason, or wrong.

**Process**
- **Never chain a commit after the tests in one command.** Run every check in §0.3, read the results, then commit.
- **Time-dependent tests must not be flaky.** Test certificates start 5 minutes in the past, with a lifetime the
  caller chooses (`CERT_LIFETIME`, one hour, in tests).
- **Check `cargo doc` in both configurations.** Public docs must not link to private items.
- **The maintainer often has uncommitted edits.** Work with them; never revert them.
- **Check a sub-agent's claims.** One reported ECDSA test vectors as tested when no test read them. Confirm that each
  claimed test exists and runs, and that each new fixture is read.
- **After a rename or a behaviour change, grep the docs too:** doc comments, module docs and this plan, not just the
  code. Stale text survived twice in the review (the `lenient` module's note on digest algorithms, and
  `validate_profile` in this plan).
- **When the maintainer renames something, finish the rename everywhere** (the `'reg` / `'ak` lifetimes,
  `decode_and_validate_profile`).

## 1. What the draft requires

This is a summary of the draft text. The draft is normative; this list is a checklist.

**Design goal**
- The profile exists so that producers and consumers in constrained environments can implement only the small
  subset of CMS it describes, without a full CMS library.
- Producers MUST NOT use any CMS feature the profile doesn't explicitly allow.
- Parsers MAY reject Evidence that doesn't conform, or MAY silently ignore unrecognized attributes and parse
  as if the profile were respected. The choice should be left to callers of LibAttest and documented plainly.

**Content**
- `id-ct-pkixEvidence` is a content type under the S/MIME `ct` arc (`1.2.840.113549.1.9.16.1.TBD`).
  The IANA section names a **prototyping value**, `1.3.6.1.4.1.32473.100.9998` (RFC 5612 documentation arc).
- `PkixEvidence ::= SEQUENCE { version INTEGER (1), reportedElements SEQUENCE SIZE (1..MAX) OF ReportedElement }`.
  This encodes byte-for-byte like `TbsEvidence` in LibAttest's `pkixevidence` module.
- `ReportedElement`, `ReportedClaim` (`value` **not** OPTIONAL), and the element and claim OIDs and rules match the
  `pkixevidence` module, with one exception: the `ak-spki` claim no longer exists in this draft. `key-spki` is a
  `SubjectPublicKeyInfo`.

**CMS structures and the ASN.1 module**
- `ContentInfo`, `SignedData`, `EncapsulatedContentInfo`, `SignerInfo` and the other CMS types are used **as
  defined in RFC 5652**. The draft defines no CMS types of its own; it only says how their fields are populated.
- The profile is stated in prose, alongside an informal (non-ASN.1) summary of the four structures. There is no
  machine-readable form of it: the permitted signed and unsigned attributes, the `version`/`sid` pairing, the
  absence of `crls` and the mandatory `eContent` and `signedAttrs` are all prose rules.
- The ASN.1 module defines only `id-ct-pkixEvidence`, `ct-pkixEvidence` (added to RFC 6268's `ContentSet`),
  `PkixEvidence` and the claims model. It imports `SubjectPublicKeyInfo` (RFC 5912) and `CONTENT-TYPE` (RFC 6268),
  nothing else. SCv2 is cited from RFC 5035.

**Envelope**
- A `ContentInfo` MUST be present, with `contentType` = `id-signedData` and `content` a `SignedData`, which
  encapsulates `PkixEvidence`. The whole `ContentInfo` is DER. `SignedData.version` = 3.
- `digestAlgorithms` contains the digest algorithm of the `SignerInfo`, and SHOULD NOT contain any other.
- `eContentType` = `id-ct-pkixEvidence`. `eContent` is present and holds exactly one DER `PkixEvidence`.
- `certificates` uses only the `certificate` choice. `crls` is absent.
- `signerInfos` has **exactly one** entry: the signature by the Attester's Attestation Key.
- No PKCS #7 compatibility.

**`SignerInfo`**
- `version` 1 with `issuerAndSerialNumber`, or 3 with `subjectKeyIdentifier`.
- **Certified AK:** `sid` identifies the AK certificate, which MUST be in `certificates`.
  KU `digitalSignature` and EKU `id-kp-attestationKey` are required.
- **Uncertified AK:** `sid` is a `subjectKeyIdentifier`, an opaque identifier shared with the Verifier.
  `certificates` may be absent. The Evidence then carries no SPKI for the AK at all; the Verifier obtains the key
  out of band.
- `signedAttrs` MUST contain exactly one `content-type` (= `id-ct-pkixEvidence`) and exactly one `message-digest`.
- `signing-certificate-v2` (RFC 5035) SHOULD be present when `sid` identifies a certificate.
- `signing-time` MUST NOT be present. The time belongs in the `transaction.timestamp` claim.
- Generators SHOULD NOT add other signed attributes (RFC 5752 `multiple-signatures` is no longer named by the
  draft, so it is just another unrecognized attribute). Verifiers MAY ignore unrecognized ones, or MAY reject
  them as malformed.
- `unsignedAttrs` may only contain `countersignature` attributes (RFC 5652 §11.4).

**Multiple signers**
- Producers MUST NOT emit more than one `SignerInfo`. Parties other than the Attester countersign instead.
- Parsers MAY accept several `SignerInfo`s where the semantics are defined elsewhere (and/or mode, DN matching,
  cross-binding attributes such as RFC 5752). Otherwise they MUST reject. LibAttest implements no such semantics, so
  more than one `SignerInfo` is a `InvalidEvidence` in every mode.

**Countersignatures**
- A third party Endorser MAY countersign the `SignerInfo`. Countersigners are not Attesters, so
  the AK KU/EKU rules don't apply to them. The draft defines no processing rules; it is Verifier policy.
  Implementations or specifications that use countersignatures SHOULD include a signed attribute in the
  countersignature's `SignerInfo` that tells the Verifier which type of countersignature it is, and so which rules
  apply. Verifiers that don't implement countersignatures MUST ignore `unsignedAttrs`.
- HSM vendors MAY put proprietary attributes in the countersignature's `SignerInfo`, and a generic parser MAY ignore them.
- Removing a countersignature can't be detected, since `unsignedAttrs` aren't signed.

**Verification**
- The Verifier MUST validate the `ContentInfo` against the profile (DER, content types, `eContent`, certificate choices, versions, exactly one `SignerInfo`). Non-conforming Evidence MUST be rejected.
- For the `SignerInfo`: check `content-type` and `message-digest`; obtain the key (certificate, or out of band for a SKID); check SCv2 if present; verify the signature; for a certificate, check KU, EKU and the certification path. If no trusted key can be obtained, the `SignerInfo` fails.
- **The Evidence MUST be rejected if the `SignerInfo` fails.**
- Then parse `eContent` as exactly one DER `PkixEvidence` and process its elements and claims.
- Countersignatures are processed according to Verifier policy.

**Encoding:** Output can be raw DER, hex, base64, or PEM with label `EVIDENCE`.

## 2. Decisions

Confirmed 2026-11-27 unless dated. The numbers are cited elsewhere.

1. **Module:** `pkixattest_cms`, in `src/formats/pkixattest_cms/`.
2. **Clone, self-contained.** It imports nothing from `pkixevidence`, and the two may diverge (§0.6). The `ak-spki` claim
   exists only in `pkixevidence`.
3. **CMS ASN.1 is hand-written and light:** `rasn` derives only, no third-party CMS crate at run time. It models the
   profile, not RFC 5652. Out-of-profile positions are opaque `ANY` slots that are never decoded.
   `pkix_key_attest_2026_self_contained.asn` is the reference; `asn1.rs` is transcribed from it, so update the `.asn`
   file first. Profile rules that the types don't express are in `cms_profile.rs`, each quoting the draft.
4. **Provisional content-type OID:** `1.3.6.1.4.1.32473.100.9998` (the EKU placeholder is `…100.9999`).
5. **Acceptance:** the Evidence passes only if its one `SignerInfo` is `Ok`. Looser policy is applied through the trust
   inputs, never by reading claims of Evidence that failed.
6. **Three modes: Lenient, Strict, StrictIgnoreUnrecognized.**

   | Out-of-profile feature | Draft | Lenient | Strict | StrictIgnoreUnrecognized |
   |---|---|---|---|---|
   | Unrecognized signed attribute (incl. `cmsAlgorithmProtect`, `smimeCapabilities`, ESS `signing-certificate` v1, RFC 5752 `multiple-signatures`, private OIDs) | Generators SHOULD NOT; Verifiers MAY ignore or MAY reject | **Ignore**: verify normally and list it in the report | **Reject** (`Unrecognized`) | **Reject** (`Unrecognized`) |
   | Unrecognized unsigned attribute (anything other than `countersignature`) | MUST contain only countersignatures; Verifiers that don't process countersignatures MUST ignore `unsignedAttrs` | **Ignore and report** as a profile deviation | **Reject** (`Unrecognized`) | **Reject** (`Unrecognized`) |
   | Proprietary signed attribute inside a countersignature's `SignerInfo` | Vendors MAY add them; generic parsers MAY ignore | **Ignore**: not interpreted, returned in the countersignature report for the caller (§8) | **Ignore**: explicitly permitted; same report | **Ignore**, as Strict |
   | Unrecognized element inside `PkixEvidence` | Presenters don't disclose what they can't parse | **Ignore and report** (as `pkixevidence` does) | **Reject** (`Unrecognized`) | **Ignore and report** |
   | Unrecognized claim inside `PkixEvidence` | Verifiers SHOULD ignore it, unless local policy requires rejection | **Ignore and report** | **Reject** (`Unrecognized`) | **Ignore and report** |
   | Extra `digestAlgorithms` entry | SHOULD NOT | **Ignore** | **Ignore**: a SHOULD NOT, not outside the ASN.1 | **Ignore** |
   | `signing-certificate-v2` absent with a certified signer | SHOULD | **Accept** | **Accept** | **Accept** |
   | `signing-time` present | MUST NOT | **Ignore and report**: the Evidence's time is `transaction.timestamp`, and the attribute is never read | **Reject** (`Unrecognized`) | **Reject** (`Unrecognized`) |
   | `crls` present; non-`certificate` `CertificateChoices`; `eContent` absent; `signedAttrs` absent; `eContentType` ≠ `id-ct-pkixEvidence`; `SignedData.version` ≠ 3; `signerInfos` count ≠ 1 (the draft lets a parser accept several only with semantics defined elsewhere, and LibAttest defines none); missing/duplicate `content-type` or `message-digest`; BER (non-DER) encoding | MUST | **Reject** (`InvalidEvidence`; `InvalidEncoding` for BER) | **Reject** (same) | **Reject** (same) |


7. **`from_der` is always Strict; Lenient is opt-in and can be compiled out** (§3).
8. **Independent CMS parser in tests:** RustCrypto's `cms` crate, a dev-dependency only. All Evidence LibAttest produces
   must parse with it (§6.2). It is imported only in the `test_framework` crate (`libattest-test-framework`), and in Phase 8's sample generator.
9. **PEM:** label `EVIDENCE`, through `codecs::pem` (bc-rust). Each signed type's decoder accepts PEM or DER.
10. **Few error types:** a new variant only when the caller would act differently (§8.1).
11. **Sample generators are Phase 8;** the corpus test is deferred (§5.2).
12. **`src/codecs/`** is the only place that calls encoding backends (DER, PEM, hex, Base64, CMS helpers). Its decoders
    are strict.
13. **Byte-exact matches use `crate::crypto::ct_eq_bytes`,** comparing against every candidate.
14. **Claims of received Evidence are reachable only through verification** (2026-12-17), by the state type parameter of
    `PkixEvidence` (§0.4), enforced by a `compile_fail` doctest. `pkixevidence` keeps its own API.

## 3. Lenient / Strict mode

**Strict is the default** and Lenient is opt-in, for every Evidence format.

### 3.1 The rule

```rust
// src/formats/mod.rs, shared by both format modules; re-exported by verifier
#[cfg(feature = "allow_lenient_parsing")]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParsingMode {
    /// Reject data that is not in canonical form and fully parsable.
    /// Due to the inherent complexity of lenient parsing, this mode presents a much smaller code surface both within
    /// the library, and in the error handling code of calling applications.
    /// This mode is beneficial for applications that are either sensitive to code size or that wish to hedge against
    /// vulnerabilities by reducing code complexity. 
    Strict,
    /// Still parses strictly, except that it gracefully skips unrecognized claims, elements, etc.
    /// They are still reported.
    StrictIgnoreUnrecognized,
    /// Accept recognizable data, even if slightly malformed or contains unrecognized extensions.
    Lenient,
}
```

- **Every decoder is a pair.** `from_der(der, …)` is always Strict. `from_der_with(der, parsing_mode, …)` takes the mode
  explicitly and exists only with `allow_lenient_parsing`. `from_pem` / `from_pem_with` follow the same pattern. The
  two modules' signatures are identical. This library-wide style point needs to be recorded in STYLE_AND_QUALITY.md.
- **`ParsingMode` has no `Default`.** A caller who wants Lenient says so at the call site; there is no implicit mode to
  get wrong.
- **In this plan, the parsing mode governs only items a format's rules allow a receiver to skip,** plus one forbidden but
  harmless attribute. Unknown elements, claims and attributes are the skippable items. The exception is `signing-time`:
  the draft forbids it (MUST NOT), but LibAttest never reads it, because the Evidence's time is the
  `transaction.timestamp` claim. Lenient ignores and reports it, so stock CMS output (which adds it by default) can be
  verified; Strict rejects it. Apart from that, the parsing mode never relaxes a MUST here: malformed, forbidden or
  non-canonical input is rejected in every mode, with the same error.
- **Over time, the same flag will also cover input that is technically malformed but can still be parsed**, for
  example BER where DER is required, or an `AlgorithmIdentifier` with NULL parameters where they should be absent
  (and the reverse; not digest algorithms, which every mode matches by OID alone). That is out of scope here; when it comes, it goes behind the same `ParsingMode::Lenient` and the
  same `allow_lenient_parsing` feature (§3.4), with Strict unchanged. It may reach down into `codecs` (decision 12).
  Lenient tolerance of malformed input is reported the same way as skipped items, so a caller can always see what was
  accepted that Strict would have rejected.
- **Lenient** accepts such items, and `unrecognized()` lists each one as the module's own `UnrecognizedItem`.
  **Strict** fails decoding at the first one found, with `PkixEvidenceError::Unrecognized` carrying that same item.
  **StrictIgnoreUnrecognized** behaves like Strict, except that unrecognized elements and claims are accepted and
  listed by `unrecognized()`, as in Lenient. It is meant for Verifiers that want the strict envelope but follow the
  draft's SHOULD for claims, and treat unrecognized elements the same way. It needs the same skip-and-report code as Lenient, so it is gated behind
  `allow_lenient_parsing` like the rest of `ParsingMode`. A Strict-only build therefore rejects unrecognized claims
  and elements; for claims the draft permits this as local policy.
- **Generation is always strict.** LibAttest never emits malformed, forbidden or non-canonical output. This is enforced
  by tests: every round-trip test decodes its own output with `from_der`, and also parses it with the `cms` crate (§6.2).
- **Custom elements and claims are not a deviation.** They are a deliberate extension point of the draft. `sign()`
  accepts any that are in the registries the caller gave the builder, in every build. (`add_claim_by_config`, which took
  a claim type that wasn't in the registry, was removed on 2026-12-23: a claim type has to be registered first, so that it
  can be read back and rendered like any other.) A receiver whose registries have the same configs recognizes them, in Strict
  mode too.

### 3.2 Where it applies

| Place | Strict (always available) | Choice (with `allow_lenient_parsing`) |
|---|---|---|
| `pkixevidence` | `PkixEvidence`: `from_der`, `from_pem` | `from_der_with`, `from_pem_with`, `parsing_mode()`, `unrecognized()` |
| `EvidenceFormat` trait | `decode(data)` | `decode_with(data, parsing_mode)` |
| `formats::decode_as` (moved out of the sniffer) | `decode_as(bytes, format)` | `decode_as_with(bytes, format, parsing_mode)` |
| `format_sniffer` | — (the module isn't compiled) | `decode_with_sniffer(bytes)`, unchanged; decodes Lenient |
| CLI (own crate, Phase 0.8) | — | always `ParsingMode::Lenient`; `verify` prints the unrecognized items. No parsing mode option |
| Generation (`sign()`, `add_external_signature`, `encode()`) | once nothing is pending, the complete Evidence is re-decoded in debug builds (`cfg(debug_assertions)`), with every check of `from_der` except that its elements and claims are in the registries (§3.1). The check sits in the format module, which does the signing. | — |
| CLI `countersign` | decodes its input with `from_der` (Phase 5): out-of-profile input is refused | — |
| `plainjson`, structured JSON input (`from_json`) | not affected | not affected |

Custom claim and element registries (`PkixEvidenceBuilder::new_with_registries`) are a separate axis: they decide what
counts as *recognized*. The parsing mode decides what to do with the rest.

### 3.3 Order of work

The shared parts were done in Phase 0. Every later phase follows the same pattern.

### 3.4 The `allow_lenient_parsing` Cargo feature

Default on. Without it, `ParsingMode`, every `*_with` function, `parsing_mode()`, `unrecognized()`, the format sniffer and
the report fields `parsing_mode` and `ignored` are not compiled. **Behaviour doesn't change with the feature, only the API
does.** Lenient code stays in separate items (inline `mod lenient`), and every gated item's doc comment says that it
needs the feature. The CLI always enables it. See `STYLE_AND_QUALITY.md`.

### 3.5 The `low_memory` Cargo feature (2026-12-23)

Off by default; `attesttool` doesn't enable it, so the CLI uses the faster, larger ML-DSA. It selects bc-rust's
`mldsa_lowmemory` in place of `mldsa`, in `src/crypto/mldsa.rs` only (the one file that imports it). Measured on a
release build, ML-DSA-44 `sign()` takes 30.7 KB of stack instead of 114.7 KB, and `add_signer` with a key 22 KB instead
of 94.8 KB. bc-rust's own figures say signing is about four times slower and ML-DSA-44 verifying about 25% slower;
other algorithms are not affected. **It is the one feature that changes behaviour,** for ML-DSA private keys only: the
key is a seed, so a generated key is exported in the `seed` form; seed and seed-plus-expanded PKCS#8 keys import (the
expanded half is checked against the seed); an expanded-only key is `InvalidPrivateKey`. Not checked: that the two
builds verify each other's signatures. The low-memory key's `*_SK_LEN` constants are the seed length, so
`mldsa.rs` uses the `*_FULL_SK_LEN` names, which both modules have; using the wrong one wrote the seed under the
expanded tag and compiled.

## 4. Module layout

```
src/formats/pkixevidence/
  mod.rs              module docs, the `pub mod` declarations, AK certificate checks
  errors.rs  oids.rs  known_claims.rs  known_elements.rs  json.rs
  asn1.rs             payload and light CMS model (from the .asn file)
  cms_profile.rs      rules that hold in every mode
  signed_attrs.rs     signed attributes and the bytes that are signed
  pkix_evidence.rs    builder and PkixEvidence; decoding, signing, the lenient module
  verify.rs           verify(), states and reports
  countersign.rs      countersign(), EkTrust, CountersignatureReport
  tests/              builder, custom claim, sign/verify and cms-crate integration tests ([[test]] in Cargo.toml);
                      unit tests for asn1, verify, countersign, draft09; fixtures/
  draft-ambiguities.md, pkix_key_attest_2026_self_contained.asn
```

## 5. Test fixtures and samples

### 5.1 Test fixtures

A checked-in test PKI in `tests/fixtures/`, so that no test generates keys or certificates. `README.md` there records the
OpenSSL commands.

### 5.2 Samples, and the deferred corpus

**Phase 8** generates the samples that go into the draft: in-profile ones with the CLI, and out-of-profile ones with a
generator that lives with the tests. Unlike the fixtures (§5.1), its keys and certificates are generated by running it,
and are not test inputs.

Decided for Phase 8:
- **CMS library:** the `cms` crate that is already a dev-dependency (decision 8). The generator of out-of-profile
  samples imports it as well as `test_framework/src/cms_checks.rs`, and adds no new dependency.
- **PEM:** `generate_rfc_samples.sh` uses `openssl` for its keys and certificates, in PEM. The Rust generator uses
  existing dependencies.
- **EK certificates:** how the CLI and library handle them is settled in Phases 4 and 5.
- **Certificate lifetime:** the sample certificates, from both generators, are valid for 10 years.
- **The generator's `main.rs`** is an `[[example]]` target, which can use dev-dependencies.

**Still deferred, to a follow-up plan:** negative (out-of-profile or malformed) samples for every profile rule, and a
data-driven test that runs a corpus in each `ParsingMode`. That test is where every profile rule gets a negative
test, and where the proof of concept measures how Lenient and Strict mode handle real-world CMS. The earlier design
(layout, manifest, generator and initial sample set) is in this file's history at commit `d5bf361`.

## 6. Testing

**Philosophy: one exemplar per class of bug** (`STYLE_AND_QUALITY.md`). Tests decode Strict, use one algorithm per
family, use the fixtures and a fixed time, run offline, and pass with and without default features. Negative tests for
the individual profile rules come with the deferred corpus (§5.2).

### 6.1 Test catalogue

The rows for Phases 0 to 4 are done; their tests are in the code.

| Phase | Class of bug | Exemplar | Where |
|---|---|---|---|
| 5 | the sniffer misidentifies CMS Evidence | signed CMS as DER and as PEM sniffs as CMS (Phase 5.2) | `sign_verify_tests.rs` |
| 5 | a CLI path is broken | one round trip per new command and format (`attest --format pkix-attest-cms` → `verify`, `countersign` → `verify`; the existing `pkix-evidence` CLI tests stay as they are), one with `-p`; one `verify` of an uncertified signer with `--ak-key`; one with `--ek-key`, showing the countersignature's status in the output without affecting the exit code; one rejected flag combination (`-p` with `-x`); CLI output through §6.2 once | `cli/tests/` |

### 6.2 Parsing LibAttest output with the `cms` crate

`assert_parses_as_cms(der, expected)` and `assert_countersignatures_parse_as_cms` in the `test_framework` crate (`libattest-test-framework`), which
integration tests include with `#[path]`. Phase 5 calls it once on CLI output.

## 7. Phases

Each phase ends with the checks of §0.3 and is a separate commit, its message naming the phase number and title.

### Phases 0 to 4 (done)

- **0, clone and scaffold:** the module, one signer, CMS OIDs, `codecs` with PEM, the CLI as its own crate in `cli/`
  (package `attesttool`), and `ParsingMode` with `allow_lenient_parsing`.
- **1, ASN.1 model and profile validation:** `asn1.rs`, `cms_profile.rs`, decoding in all modes.
- **2, signing:** signed attributes, `sign()`, external signatures, `Attester::pkix_cms_builder()`, test PKI.
- **3, verification:** `PinnedKeyResolver`, `verify()`, the verification state (decision 14).
- **4, countersignatures:** `countersign()`, `EkTrust` and the countersignature report. EK trust is separate from AK
  trust. A countersignature never affects the verification result.

### Phase 5: Format, CLI and JSON integration (done)

1. **`formats/mod.rs`:**
   - add `SupportedFormat::PkixAttestCms`;
   - add `AttestationData::PkixEvidenceCms(pkixattest_cms::PkixEvidenceBuilder<'a, 'a>)` (unsigned) and
     `SignedPkixEvidenceCms(pkixattest_cms::PkixEvidence<'a, Unverified>)` (decision 14);
   - `EvidenceFormat` is already implemented for both (the signed `PkixEvidence`'s impl was done ahead of this
     phase, §0.4). What is left of it here: `to_json` for signed Evidence, which returns `InvalidEncoding` until
     this phase gives it a JSON form (it has a `TODO`);
   - name the format metadata `"PkixAttestCms"`.
2. **`format_sniffer.rs`** (gated, Lenient): try CMS first. An unsigned payload is
   byte-identical in both formats, so the sniffer keeps returning the pre-CMS builder for bare payloads until
   `pkixattest` is deleted; `decode_as(PkixAttestCms)` returns the CMS module's builder. Document that. Each signed decoder unwraps its own PEM
   (decision 9), so a PEM `EVIDENCE` block is sniffed as either format by its content.
   - **Test it in this module's integration tests**, not in `format_sniffer.rs`: each format tests its own sniffing,
     so that the sniffer's tests don't grow with every format (`format_sniffer.rs` keeps only the test that input in
     no known format is `None`). In `sign_verify_tests.rs`, gated on `allow_lenient_parsing`: signed CMS Evidence,
     as DER and as PEM, sniffs as the CMS signed variant. Don't test where an unsigned payload goes: that depends on
     `pkixattest`, and changes when it is deleted.
3. **Verifier:** wire `ParsedEvidence::PkixAttestCms` into `verifier/mod.rs`, through `Verifier::new` (Strict) and
   `Verifier::new_with` (§3.2) (moved from Phase 3, 2026-12-17). `VerificationReport` gains the unrecognized items from the format's report (§3.2). For countersignatures, add `add_ek_key`, `add_ek_certificates`,
   and `add_ek_trust_anchors`, which build the
   `EkTrust` (§8), alongside the
   existing AK methods, whose keys and certificates it passes to `verify()` in `TrustedKeysAndCerts`, and the
   resolver from `set_key_id_resolver`, if one is set. No stock resolver is needed: `verify()` finds pinned keys by
   their key IDs itself (Phase 3). `pkix-attest` Evidence keeps today's behaviour (the `pkixattest` stock resolver is withdrawn, §0.6). How the report carries CMS results without
   changing `pkixattest`'s types is review question 5, and how it hands out verified claims is review question 6
   (§0.1). Calling none of them keeps generic mode. `VerificationReport` gains `countersignatures`.
4. **JSON** (how unverified Evidence shows its claims is review question 7):
   `{"PkixEvidence": {…}, "signerInfo": {sid, digestAlgorithm, signatureAlgorithm, signedAttrs, unsignedAttrs, countersignatures}, "certificates": [...], "ignored": [...]}`.
5. **CLI:**
   - `--format pkix-attest-cms` for `attest`, `verify` and `create-ak`, and a new `countersign` command (below);
   - `--tbs-only` emits the unsigned payload;
   - `verify` prints the ignored items;
   - `--pem` / `-p` (Phase 0) works for `attest --format pkix-attest-cms` and for `countersign`. `verify` and
     `countersign` accept PEM input.

   **One AK when signing (`attest`).** A CMS Evidence has exactly one `SignerInfo`, so `attest --format
   pkix-attest-cms` takes one `--signer` group; more than one is a usage error (the pre-CMS format keeps
   accepting several). `attest_cmd.rs`'s `sign_pkix` already reads the key, turns the group into an `AkSigner` and
   registers it with `add_signer`; the CMS path reuses that code with the CMS module's types:
   - a group with `--ak-cert-file` gets an `issuerAndSerialNumber` `sid`, and its `--cert-chain-file`s go into
     `certificates`;
   - a group with `--ak-cert-file` and `--key-id` gets a `subjectKeyIdentifier` `sid`, and `--key-id` must be the
     certificate's Subject Key Identifier: any other is an error (`SignerKeyIdMismatch`, §0.1);
   - a group with only `--key-id` gets a `subjectKeyIdentifier` `sid`;
   - a group with neither gets a `subjectKeyIdentifier` `sid` derived from the key (RFC 5280 method 1),
     since CMS cannot carry a bare SPKI in `sid`. `verify --verbose` shows the derived value.

   **AK trust when verifying (`verify`).** One invocation supplies trust for whichever kind of signer the Evidence
   has:
   - `--ak-key FILE`, repeatable: pinned raw AK public keys. `verify()` matches an uncertified signer's SKID to a
     key by derived SKID (Phase 3), so no SKID-to-key mapping is needed on the command line, and trusts a certified
     signer's pinned key without a path. A signer whose SKID isn't derived from its key can't be verified with
     `--ak-key`;
   - `--ak-cert FILE` and `--ca-certs FILE`, repeatable, as today, for a certified signer;
   - the current rule that `--ak-key` excludes `--ak-cert` and `--ca-certs` is lifted, so one trust configuration
     can serve both kinds of Evidence. `TrustedKeysAndCerts` already holds all three lists, so `pkix-attest` is
     unaffected;
   - the report names the trust source that was used for the signer.

   **Multiple EKs for countersignatures (`verify`).** These fill `EkTrust` (§8) and switch verification to
   validating mode. They are separate options so that EK trust and AK trust never mix:
   - `--ek-key FILE`, repeatable: pinned raw EK public keys (DER SPKI or PEM `PUBLIC KEY`);
   - `--ek-cert FILE`, repeatable: EK certificates for countersigners whose certificates aren't in the Evidence,
     and intermediates for them;
   - `--ek-ca-certs FILE`, repeatable: trust anchors for EK certificates, checked with the built-in rules;
   - countersignatures never affect the exit code (§0.1). `verify` prints each one's status, EK identity and
     attributes, and the JSON output carries the full `CountersignatureReport`, for a caller's own policy;
   - without any EK option (generic mode), countersignatures are listed as not verified, and the exit code depends
     on the AK signatures alone.

   **`countersign` command.** Adds a countersignature to existing Evidence, as an Endorser would:
   - input: `-i FILE` or stdin, with the same encoding detection as `verify`. The input must parse as
     `pkix-attest-cms` with `from_der`, which is Strict. Countersigning out-of-profile Evidence would produce output that
     LibAttest itself rejects in Strict mode (§3.1), so it is refused;
   - EK: `--ek-key FILE` (private key, PKCS#8 DER or ML-DSA seed, as for `attest`), and one of `--ek-cert-file FILE`
     or `--sig-alg`. `--key-id HEX` gives a SKID `sid` when there is no certificate. `--cert-chain-file FILE`,
     repeatable, adds intermediates to `SignedData.certificates`;
   - `--attr OID=HEX`, repeatable: an extra signed attribute with a DER-encoded value, for vendor attributes such as
     a cluster assertion;
   - output: the countersigned Evidence on stdout, with `-x`, `-b` or `-p` as for `attest`. Without one of them, the
     output uses the encoding the input was detected in, so PEM in gives PEM out;
   - it does not verify the AK signatures. An Endorser that should only endorse valid Evidence pipes it through
     `verify` first; `cli_examples.md` shows that;
   - multiple Endorsers: run `countersign` once per EK. Each run appends; existing countersignatures are kept.
6. **Docs and tests:**
   - the CLI row of §6.1;
   - a CMS section in `cli/samples/cli_examples.md` (updated for the CLI move in Phase 0);
   - a Security Considerations section in `pkixattest_cms`'s `//!` docs for decision 14: decoding doesn't verify, and
     claims come only from `PkixEvidence<'reg, Verified>`;
   - list the format in `formats`' module docs (`src/formats/mod.rs`), and document `pkixattest_cms`'s
     `ParsingMode` option in its own `//!` docs (`pkixattest`'s were done in Phase 0), with a doctest that decodes with `from_der_with`;
   - document `Verifier::new` (Strict) and `Verifier::new_with` in `verifier`'s module docs, and the
     `allow_lenient_parsing` feature in the crate docs: the "Feature flags" section and the note in every gated
     item's doc comment, as described in §3.4.

### Phase 6: Delete `pkixattest` and rename `pkixattest_cms` (done)

The CMS module becomes the only PKIX Evidence format, under the name `pkixattest`. It comes after Phase 5, so that
everything that uses the old module already has a CMS path.

1. **Before deleting, check what would be lost.** Go through `pkixattest`'s tests (`tests/`, and the inline ones) and
   its `draft-ambiguities.md`, and port whatever the CMS module lacks. List for the maintainer any behaviour that goes
   away (for example several AK signers) before removing it.
2. **Delete** `src/formats/pkixattest/`, its `[[test]]` targets in `Cargo.toml`, and everything outside it that only
   serves it: the `Attester`'s pre-CMS builder and its JSON base, the `AttestationData` variants, `FormatError`'s
   variant, the `decode_as` and sniffer paths (bare payloads now decode as the CMS module's builder), the `Verifier`'s
   path and the conversions into the CMS report types (question 5), the CLI's pre-CMS signing with several signers, and
   their tests. Delete the payload-equality test in `asn1.rs`.
3. **Rename,** with `git mv` for the directory so that history follows. Do the deletion and the rename as two commits,
   so that the rename can be reviewed alone.

   | From | To |
   |---|---|
   | `formats::pkixattest_cms` | `formats::pkixattest` |
   | `SupportedFormat::PkixAttestCms`, format name `"PkixAttestCms"` | `SupportedFormat::PkixAttest`, `"PkixAttest"` |
   | `AttestationData::PkixEvidenceCms`, `SignedPkixEvidenceCms` | `PkixEvidence`, `SignedPkixEvidence` |
   | `Attester::pkix_cms_builder` | `Attester::pkix_builder` |
   | CLI `--format pkix-attest-cms` | `--format pkix-attest` (no alias) |

   Apply the same to any other name with `cms` in it only to tell the two apart. Names that describe CMS itself
   (`codecs::cms`, `cms_crate_tests.rs`) stay.
4. **Cleanup:**
   - remove `SignatureStatus::SignerIdentityMismatch` (§8.1);
   - remove the "pre-CMS" comparisons from comments and docs;
   - update `docs/`, `cli/readme.md`, `dbg_tools/`, `.gitignore` and the module docs of `formats` and `verifier`;
   - update this plan, which moves with the directory: §0.6, the later phases and §8.
5. **Done when** `git grep -niE 'pkix.?attest.?cms|pkix_cms|pre.?cms'` finds only history in this plan, and the checks
   of §0.3 pass.

### Phase 7: Remove the `Attester` and `Verifier` layers (done)

Decided 2026-12-18. `Attester` and `Verifier` wrap one format in a second public API without abstracting it: signing
goes to the PKIX builder anyway, and flat claims can't express several keys. The CLI uses `PkixEvidenceBuilder` and
`PkixEvidence` directly. **The `attester` and `verifier` modules stay,** as the home of traits and utilities specific
to producing and to verifying Evidence.

1. **Attester:** remove the `Attester` struct. Move what the CLI still needs into utilities in `attester`: reading the
   flat `claims` JSON (the sample claim files use it) and structured JSON into a `PkixEvidenceBuilder`, and adding the
   timestamp. The HSM simulator builds its claims on the builder.
2. **Verifier:** remove the `Verifier` struct and `VerifiedAttestationData`, including `from_evidence`. The CLI calls
   `PkixEvidence::verify`, with its own `TrustedKeysAndCerts` and `EkTrust`. Keep in `verifier` whatever of its
   helpers is still of use, such as pinning a public key and dropping duplicate certificates.
3. **Fix the timestamp bug:** `{"claims":{"iat":1700000000}}` (or `timestamp`) fails with `InvalidClaimValue`, because
   the integer is never read as a time. Add a test.
4. Port the tests of both modules that cover behaviour that stays, and update the module docs, the crate docs,
   `docs/` and `cli/readme.md`. List for the maintainer any behaviour that goes away. This supersedes the answers to
   review questions 5 and 6 (§0.1) where they concern the `Verifier`.

**Answered 2026-12-19:**
- `verify` prints this module's `VerificationReport`; the second type, in `verifier`, is gone. (Superseded 2026-12-22:
  `VerificationReport<D>` now lives in `verifier::verification_report`, with the format's own fields in
  `format_specific_details`; see §8.) The maintainer's
  reasoning: do the simplest thing until there is a second format to find the common elements of. A format-neutral
  report is what the IETF RATS WG calls Attestation Results, which has standardized and other formats, and building
  that out is a later project.
- The two modules hold nothing beyond what the CLI and tests need. No new traits.

**Later, 2026-12-19:** plain JSON was removed from the library, leaving `pkixevidence` as the only format, and
`attester::attest` and `verifier::verify` now dispatch on the format, for callers that only know it at run time.

### Phase 8: Sample corpus

This plan will create generators for the samples that will go into the RFC draft. Samples are split into in-profile samples that can be generated with the CLI, and out-of-profile samples that require a full CMS library, and are generated by a utility that lives with the unit tests.

All certificates created for these samples (CA, AK, and EK) should have a lifetime of 10 years. Create them using attesttool's CSR generator, and openssl for creating the CA and certificates.

#### In-profile samples

These should all have json blobs in `cli/samples/pkixevidence`, and there should be a `cli/samples/pkixevidence/generate_rfc_samples.sh` that generates them using attesttool commands. The script should generate the necessary AK, EK, and CA keys and certs and leave them on disk. All output is PEM.

1. Basic single-key attestation: contains one Platform Element and one Key Element -- the `single_key_attestation.json` that is already there should do.
2. Multi-key attestation: one Platform Element and two Key Elements. The `multi_key_attestation.json` that is already there should do.
3. Counter-signed: use the claims from `single_key_attestation.json`, but apply a counter-signature from an EK.

#### Out-of-profile samples

These will require a full CMS library as a dev dependency, and so should be generated as part of the pkixevidence/tests, plus a small main.rs that generates the samples to disk. It should generate the necessary AK, EK, and CA keys and certs and leave them on disk. All output is PEM.

All samples are based on the same claim set as `single_key_attestation.json`. All unrecognized items should use OIDs under 1.3.6.1.4.1.32473, the IANA documentation arc, assigned as .1, .2, .3, etc. All payloads within unrecognized claims should be OCTET STRING containing 0xDEADBEEF

1. Unregistered Element containing an unregistered claim.
2. Unregistered Claims inside both the Platform and Key elements.
3. Unregistered SignerInfo signed attr.

### Phase 9: Incorporate draft ambiguities

Take the current list of draft ambiguities, `draft-ambiguities.md`, and spin a new version of the IETF draft that
resolves them: `draft-ietf-rats-pkix-key-attestation-10`, from the `cms` branch of `ietf-rats-wg/key-attestation`,
which is where the `-09` text this plan follows lives. Doing it after Phase 8 means that the new draft can carry the
sample corpus, and doing it before Phase 10 means that interop runs against the text that will be submitted.

LibAttest has to pick a behaviour for every ambiguity in order to be implemented at all, and the Strict and Lenient
modes and the tests encode those picks. This phase turns each pick into a proposal in the draft's own words.

1. **Triage every entry.** Each question in `draft-ambiguities.md` becomes one of:
   - *withdrawn*: the draft has dropped the text it was about (questions 5, 7 and 8 already are);
   - *answered*: the authors have answered it, so record the answer, and the section of the draft that it is to change;
   - *open*: it needs a proposal. Start from the entry's **Suggestion** and the **LibAttest** behaviour, and write the
     replacement text (a change to a normative sentence, a new sentence, or an ASN.1 change).
2. **Group the changes by what they do to a conforming implementation.** Separate editorial fixes (typos and stale
   cross-references, question 14) from changes that pick a behaviour (for example question 1, whether an extra signed
   attribute conforms, and question 18, whether a countersignature needs `signedAttrs`) and from changes that would
   make something that conforms today stop conforming. Say which each one is, since the authors and the working group
   will want to discuss the last two apart from the rest.
3. **Edit the draft source** on a branch of `ietf-rats-wg/key-attestation`:
   - the prose of each affected section;
   - the ASN.1 module, and keep `pkix_key_attest_2026_self_contained.asn` identical to it;
   - the sample data (`sampledata/`) regenerated from the Phase 8 corpus, in-profile and out-of-profile, with the
     out-of-profile ones marked as such;
   - the change log of the new version, with one line per resolved question.
4. **Check the draft against the implementation.** The ASN.1 module compiles with an ASN.1 compiler, and
   `pkixevidence` parses and verifies every sample of the new `sampledata/` in its default mode (Strict, unless the
   new text makes a sample Lenient-only, and then the draft must say so).
5. **Send it to the authors** as a pull request or an issue per group of changes, with the matching section of
   `draft-ambiguities.md` quoted in each. The authors submit the new version to the datatracker; LibAttest does not.
6. **Bring LibAttest back in line** with what was accepted:
   - rename the draft version everywhere it is named (it is `-09` today, in the docs and code comments);
   - for each ambiguity that was resolved, delete its entry from `draft-ambiguities.md` and change the Strict and
     Lenient behaviour, the tests and the doc comments that cite its question number if the new text differs from the
     LibAttest pick; for each that was not, keep the entry, with the authors' response;
   - re-run Phase 8's generators against the new text.

Done when every entry in `draft-ambiguities.md` is withdrawn, resolved in the new draft text, or kept with a reason,
the new draft's samples verify, and LibAttest's docs name the new version.

### Phase 10: Interop, hardening, and docs

1. **Interop:**
   - verify LibAttest output with `openssl cms -verify -inform DER -binary -CAfile root.crt -purpose any`
     (`-purpose any` because of the placeholder EKU);
   - run this in a dev script;
   - the `cms` crate checks (§6.2) already run in `cargo test`. OpenSSL adds a second, C implementation, with full
     signature and path verification.
2. **Hardening:**
   - size caps on `eContent` and `certificates`;
   - caps on the number of `SignerInfo`s, countersignatures and attributes (each signature costs a
     verification, a DoS concern for verifiers inside an HSM). The `SignerInfo` itself needs no cap: more than one is
     rejected at decode time;
   - a fuzz target on `PkixEvidence::from_der` in every mode if `cargo-fuzz` is set up, and in the
     Strict-only build.
3. **docs:** add `#[forbid(missing_docs)]` to lib.rs and add any missing docstrings.

### Phase 11: feature = "json"

Add a cargo feature that guards all json-based processing. Intended for embedded systems, this reduces the library down to bare accessor APIs.

### Phase 12: no_std + alloc

Have the entire library build in no_std. Since we make heavy use of vec for lists of claims, etc, we need an allocator. This phase involves doing some research to find a well-supported basic arena allocator crate that can be a library dependency only in no_std build mode. There should be a compile-time parameter for how much stack memory to assign to the arena allocator. Public documentation should clearly state how the allocator works and how to tune the amount of memory assigned to it in order to cover the necessary constructors.

#### Phase 12a: Pass for memory efficiency

Measured on 2026-12-23 (release build, ML-DSA-44, a bare SPKI AK, two claims, with a throwaway
`examples/profile_sign.rs` that counts heap with a global allocator and finds the stack high-water by painting it; it
is not committed). Stack is the deepest call chain, not a sum. **Before the changes below:** `sign()` 109 KB, of which
`key.sign()` alone is 108 KB (bc-rust's `sign_internal`); with no private key `sign()` was 43.8 KB for ML-DSA and 28.6 KB
for ECDSA, nearly all of it `PublicKey::from_spki_der` (34.5 KB and 19.3 KB), which `digest_algorithm_for` called only to
learn the algorithm. Heap peak was about 4 KB for a 2.8 KB result, and about 150 B per claim. Done:

- `digest_algorithm_for` reads the algorithm from the SPKI (`crypto::signing_alg_from_spki_der`) and no longer builds
  the key: ECDSA `sign()` 28.6 KB to 5.6 KB. The key is not validated in `sign()` any more.
- The `payload_der` field of `PkixEvidence` is gone, and the decoder borrows `eContent` instead of copying it.
- `PkixEvidence` holds `elements: Vec<Element>` in place of the decoded `asn1::PkixEvidence`, built once by moving the
  decoded or signed payload's elements (`Element::from_reported`). So `Verified::elements()` returns `&[Element]` like
  the builder's, and `get_element_by_name/oid` return references; before, each call cloned every claim.
- `countersign()` assigns the new `signed_data` and certificates directly (insertion order, which has no meaning) and
  reads the result back through `decode_checked` in debug builds only.
- `low_memory` (§3.5).

Not done, and the findings: `get_tbs()` stays `&self` and clones the claims (a move would need `&mut self` and an exact
undo, for about 150 B per claim); `sign()` could move the elements instead of cloning them (small, and needs `self` to be
taken apart); and `add_signer` with an ML-DSA key derives the public key to check it against the SPKI (93 KB on the default
implementation).

In this phase, we attempt to reduce the dynamic memory footprint of the library's core data structures.
Builder interface objects inherently require dynamic memory usage and then an encoding phase at the end, but parsers could be done more cleverly either using the `zerocopy` crate, or a similar approach that attempts to leave large content in its enceded form and only keep a pointer structure to it and do just-in-time decoding. Exact design pattern to be sorted out as part of this phase.

### Phase 13: Add evidence encryption to draft and implementation

TODO

## 8. Public API sketch

What Phase 5 wires up. `cargo doc` has the rest.

```rust
pub mod pkixevidence {
    pub struct PkixEvidenceBuilder;    // from_json_with_registries, add_signer(AkSigner), sign(self)
    pub struct PkixEvidence<'reg, S: VerificationState>;
    // Unverified: from_der, from_pem (+ *_with), is_signature_pending, to_be_signed, add_external_signature,
    //             countersign(key, cert, key_id, chain, extra_signed_attrs)
    // Both:       to_der, to_pem, signer_info, certificates,
    //             verify(trust, resolver, ek_trust, time)   (so Verified Evidence can be verified again, for
    //             example with an `EkTrust` after an AK-only verification; it replaces the report)
    // Verified:   elements (a slice), get_element_by_name, get_element_by_oid (both give references), report,
    //             into_unverified
    // Builder:    new_with_registries, from_json_with_registries, add_claim_by_name/oid, add_element (the type
    //             must be in the builder's registry, and the element made from its registries),
    //             add_element_with_claims (always a new element), new_element_from_string, elements (a slice),
    //             get_element_by_name/oid, `replace_if_dup` (a pub field; there is no setter).
    //             Gone (2026-12-23): add_claim_by_config, add_claim_to_element, to_payload_evidence
    //             (`get_tbs()` instead)
    // Element:    claims, oid, add_claim_by_name/oid(name, value, replace_if_dup), get_claim_by_name/oid
    //             (-> Result<Option<ClaimValue>>), and `ClaimValue::as_str()`. Raw DER claims are only in
    //             `asn1`; `Element::add_claim` and `set_oid` are gone, so an element's type is fixed
    // Paths:      pkixevidence::{asn1, errors, known_claims, known_elements} are pub mods; there are no
    //             re-exports of their types

    pub struct EkTrust<'ek> {          // all three empty, or no EkTrust: countersignatures are listed, not verified
        pub ek_keys: &'ek [SubjectPublicKey],
        pub ek_certificates: &'ek [Certificate],   // also intermediates
        pub trust_anchors: &'ek [Certificate],
    }
    // In `verifier::verification_report` (2026-12-22):
    //   SignatureReport                 signer, trust_anchor, status, status_msg
    //   VerificationReport<D>           verification_time, signature, countersignatures, parsing_mode, ignored,
    //                                   format_specific_details: D
    // In `pkixevidence`:
    pub type PkixEvidenceVerificationReport = VerificationReport<PkixVerificationReportDetails>;
    pub struct PkixVerificationReportDetails;  // algorithm, scv2_policies, scv2_issuer_serials (of the AK's signature)
    pub struct CountersignatureReport; // status: SignatureStatus (`NotVerified`: no EK trust), and what it covers.
                                       // `format_specific_details: Option<PkixCountersignatureDetails>` holds what is
                                       // CMS's own: `sid`, `digest_algorithm`, `algorithm`, and the raw `attrs` and
                                       // `unsigned_attrs` (with the `signing-certificate-v2`). It is `None`, and
                                       // left out of the JSON, for `NotVerified`: an unchecked countersignature is
                                       // reported as present and nothing more.
}
```

### 8.1 Error types

The error types decision 10 calls for.

- **`PkixEvidenceError`** (a single error type covering building, parsing and signing):

  | Variant | Covers | What the caller does |
  |---|---|---|
  | `InvalidEvidence(EvidenceValidationError)` | every rule of the draft that the Evidence breaks, received or being built, in the CMS envelope or the payload, including DER that is corrupt or not canonical. `EvidenceValidationError` (in `errors.rs`, public) has one fieldless variant per rule (the name is the meaning); its `Display` is its `Debug` | reject the Evidence, or fix what is being built |
  | `Unrecognized(UnrecognizedItem)` | what Strict decoding rejects: an element or claim type the registries don't know, or an attribute the profile doesn't list. The item is the one `StrictIgnoreUnrecognized` or `Lenient` would list in `unrecognized()` (and so in the verifier's `ignored`) | register the type, or decode in a less strict mode |
  | `UnregisteredType(String)` | the builder was given an element or claim type, by name or OID, that its registry doesn't know; the string is what the caller gave. It isn't an `UnrecognizedItem`: a name has no OID, and `add_claim_by_oid` doesn't know the claim's element | skip it, or register it. |
  | `RegistryConflict(String)` | a type added to `KnownElementTypes` or `KnownClaimTypes` with a name another type has | fix the registry |
  | `Incomplete(String)` | `encode()` or `evidence()` while a signer is pending  | attach the missing signatures with `add_external_signature` |
  | `Signer(String)` | a crypto operation on the signer's key or certificate failed (including a key that doesn't match its certificate), an AK with no known CMS digest, or a local `Signer` failed or returned an empty signature | retry or report |

  Received and built Evidence share `InvalidEvidence`: to the caller, either way the Evidence breaks the draft, and
  which API they called says whether to reject it or fix their input. A second signer is
  `SignerInfoCount`, and so is `sign()` with none, the same variant that
  decoding uses. `UnrecognizedItem` is the lenient report (`unrecognized()`), and Strict decoding's error carries the same
  item as `Unrecognized`.
- **Verification** uses `SignatureStatus` (`Ok`, `Malformed`, `InvalidSignature`, `Unsupported`,
  `ValidButUntrusted`, `NoSignature` for a signer whose signature isn't attached yet, and `NotVerified`, only for a
  countersignature that no EK trust was given for), with the detail in
  `status_msg`. `Unsupported` and `ValidButUntrusted` stay separate because the caller can
  act on them: accept a looser policy, or add trust. `InvalidSignature` stays separate from `Malformed` because a
  bad signature is a security event, not a producer bug.
- **Countersignatures** reuse `SignatureStatus` too: `NotVerified` means that no EK trust was given (generic mode), and
  its `status_msg` says so. It was `Option<SignatureStatus>` with `None` until 2026-12-22, which gave a reader two
  nulls and no explanation. There is no separate countersignature status type.
  An unchecked countersignature is only listed: with no EK trust it is not even decoded, so a `NotVerified`
  report has no `ek_*` fields and no `format_specific_details`, and one that cannot be decoded looks the same as one that
  can. With EK trust, `format_specific_details` is always present, also for `Malformed`.
- **PEM** errors have no variant of their own: they are `FormatError::InvalidEncoding(String)`, like other input that
  can't be decoded. PEM is a codec, not a format.

## 9. Changes outside the new module

Still to do.

| File | Change |
|---|---|
| `src/formats/mod.rs`, `format_sniffer.rs`, and `mod lenient` in `pkixevidence/pkix_evidence.rs` (once `lenient.rs`) | `SupportedFormat::PkixEvidence`, `AttestationData` variants, `decode_as` / `decode_as_with` for CMS; the sniffer tries CMS first (Phase 5) |
| `cli/` | `--format pkix-evidence` across `attest`, `verify` and `create-ak`; one signer for CMS; `verify` trust options (`--ak-key` combinable with `--ak-cert` / `--ca-certs`) and EK options (`--ek-key`, `--ek-cert`, `--ek-ca-certs`); new `countersign` command (`countersign_cmd.rs`) (Phase 5.5) |
| `cli/tests/` | CMS round trips; OpenSSL interop script (Phases 5 and 7) |
| `cli/samples/pkixevidence/` | `generate_rfc_samples.sh`, which makes the in-profile samples (Phase 8) |
| `src/formats/pkixevidence/tests/` | the generator of out-of-profile samples and its `main.rs`, with an `[[example]]` target in `Cargo.toml` (Phase 8) |
| `src/formats/mod.rs`, `src/verifier/mod.rs` (`//!` docs) | list the new format and document its `ParsingMode` option (Phase 5.6) |

## 10. Draft questions

Ambiguities and contradictions in the draft are tracked in `draft-ambiguities.md`, each with the behaviour LibAttest
uses until the authors answer. Add new ones there as implementation turns them up.
