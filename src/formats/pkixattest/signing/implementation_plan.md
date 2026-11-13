# Goal and scope

Compatibility is not a requirement: APIs, CLI names, and internal structure may
change without preserving old behavior solely for backward compatibility.
Prefer the minimum code and fewest abstraction layers that meet this scope. Do
not retain old APIs, type paths, wrappers, re-exports, or CLI aliases solely
for compatibility; preserve the backend-independent crypto boundary and the
PKIX wire behavior required by this plan.

Start at the CLI and work down through `Attester` to `formats/pkixattest`,
connecting the existing ML-DSA signer to complete, DER-encoded PKIX Evidence.
Provide a signed typestate and CLI support for appending multiple PKIX
signatures. Provide AK generation, a CSR for a new or existing AK, and an
optional local CA that issues the AK certificate. Keep signature
verification, certificate trust/path validation, and appraisal out of scope.

The existing algorithms are ML-DSA-44, -65, and -87. Retain randomized pure
ML-DSA with an empty context, and the local Bouncy Castle dependency. Use
RustCrypto's X.509 structures for CSR and certificate construction, bridged to
`rasn-pkix` by complete DER as needed. As part of this work, move all crypto algorithm
and X.509 code into a new src/crypto module for better modularity; expose traits as
necessary to keep the choice of underlying crypto and X.509 libraries separated from
the rest of the code.

## Current starting point

- `src/signing.rs` already defines `SigningAlg` and `SigningKey`.
  `pkixattest/signing/mldsa_signer.rs` imports seeds or full raw private keys
  and implements `EvidenceSigner`.
- `PkixAttest::sign(signer, certificate_der)` already signs the DER TBS and
  returns a validated `asn1::Evidence`; it requires a certificate and does not
  include intermediates. `Attester::set_signing_key` is a stub, and
  `Attester::encode(PkixAttest)` currently returns unsigned TBS DER; replace
  this ambiguous unsigned-output entry point with `Attester::encode_unsigned`.
- The builder and ASN.1 validation already use fixed known OIDs from
  `pkixattest/oids.rs`; there is no runtime Evidence OID-root override or
  root-parameterized validation path.
- `pkixattest/tests/create_ak.rs` has test-only CA/EE construction, key
  generation, SPKI encoding, and certificate signing. It uses a test EKU OID
  and a deterministic test serial counter, not a production CA profile.
  `x509-cert`, `der`, and `spki` are currently dev-dependencies.
- The public PKIX ASN.1 model currently embeds `rasn-pkix` certificate, SPKI,
  and algorithm identifier types, and `EvidenceSigner` returns an
  `rasn-pkix` algorithm identifier. These are existing wire/API dependencies,
  not yet a backend-independent crypto boundary.
- CLI simulator and JSON input use separate paths; both must pass their loaded
  signing inputs to the same signing flow. The PKIX builder already converts
  string `hwmodel` to UTF-8 bytes.
  JSON numeric `iat` is currently parsed as an integer, not a `Time`, and
  fractional numbers panic. `ClaimValue::Time(u64)` also cannot represent
  negative or fractional Unix seconds, which JWT NumericDate permits.
- The CLI already writes raw binary output, provides mutually exclusive `-x`
  hex and `-b` Base64 flags, and sends verbose diagnostics to stderr. Preserve
  these behaviors while adding signed output and proper error exit statuses.
- Built-in PKIX claim configs remain runtime `LazyLock` values with owned
  `String` and `Vec<String>` names. Their canonical and alternate names are
  declared in shared const metadata, which initializes the runtime configs and
  `KNOWN_CLAIMS` and is checked for collisions at compile time. Runtime config
  additions and same-OID replacements already use the same collision checker;
  both `add_known_claim_config` and its deprecated `add_known_attribute_config`
  wrapper currently return `Result<(), PkixAttestErrorCode>`. Do not retain the
  deprecated wrapper solely for compatibility; keep the collision rules for
  every registration API that remains supported.

## 1. CLI: signing evidence

- Add `attest --sig-alg` for the supported `SigningAlg` values and require an
  explicit algorithm for each PKIX signer, including full keys: a 32-byte seed
  does not identify its ML-DSA parameter set. Add `--ak-key` for an AK private
  key, `--ak-cert-file` for its certificate, and repeatable `--cert-chain-file`
  for its optional supporting certificates. Add `--key-id` as a singleton
  per-signer option and reject repeats. Decode it as case-insensitive
  hexadecimal into the exact octets, retaining leading zeros; reject empty,
  odd-length, or non-hexadecimal input before writing output. An invalid explicit
  key or certificate path is an error, never a reason to fall back. A provided
  `--key-id` supplies the key ID and suppresses only the derived SPKI; an
  available AK certificate is still included, as specified in section 5.
- Preserve the convenient ungrouped single-signer form: if `--ak-key` is
  omitted, look for `./ak.priv`, reporting an actionable error pointing to
  `attesttool attester create-ak` if it is missing. Load an explicitly supplied
  AK certificate or, if none was specified, `./ak.crt` when present; its
  absence alone is not an error. Apply this certificate loading and discovery
  regardless of whether `--key-id` is provided. Include any loaded certificate
  alongside the key ID and apply the certificate checks in section 5. Repeated
  chain files belong to this signer.
- For multiple signers, use a repeatable `--signer` group marker. Each
  marker starts a signer whose following `--sig-alg`, `--ak-key`, optional
  `--ak-cert-file`, optional `--key-id`, and zero or more `--cert-chain-file`
  options apply until the next marker. Require an explicit algorithm and key
  file in every group; do not apply the single-signer key or certificate
  defaults to groups. Allow one explicit group as well as many, reject an empty
  group, repeated singleton options within a group, or signer-specific options
  before the first marker in grouped mode. Do not mix grouped and ungrouped
  signer options. Parse occurrences in command-line order, including
  `--option=value`, rather than zipping independent lists or associating
  certificates by their positions.
  For example:

  ```sh
  attesttool attest --sim hsm-sim --format pkix-attest \
    --signer --sig-alg ml-dsa-44 --ak-key first.priv \
    --ak-cert-file first.crt --cert-chain-file first-chain.pem \
    --signer --sig-alg ml-dsa-65 --ak-key second.priv \
    --ak-cert-file second.crt --key-id 00A1fF \
    --cert-chain-file second-chain.pem
  ```

  The second signer demonstrates that `--key-id` suppresses derived SPKI but
  coexists with the supplied certificate; its identifier carries both the
  decoded key-ID octets and certificate, and no derived SPKI.

  Global options may appear between signer options without changing the current
  group. Ignore signing options for `plain-json`, which has no signing
  implementation; `--tbs-only` does not load signing inputs. Document the
  grouping, defaults, and examples in CLI help and documentation.

- Accept a single DER or PEM certificate as the AK certificate. Accept DER
  certificates, single PEM certificates, and PEM bundles in each chain file;
  combine the certificates from repeatable options. Reject malformed input,
  unrelated PEM blocks, and multiple certificates in the AK certificate file
  rather than silently selecting or discarding data. Detect formats by content,
  not filename; generated certificate files use the `.crt` extension and
  contain DER, but explicit certificate paths are not restricted by extension.
- Add `--tbs-only` as an explicit PKIX debugging mode that outputs unsigned
  DER `TbsEvidence`, not signed `Evidence`. It uses the validated TBS path
  and calls
  `Attester::encode_unsigned(SupportedFormat::PkixAttest)`. It needs no
  signing algorithm, private key, or certificate; do not load them merely to
  output the TBS.
  Reject this PKIX-only option for other formats. Normal `plain-json` output
  remains unsigned JSON and uses
  `Attester::encode_unsigned(SupportedFormat::PlainJSON)`;
  normal PKIX output is signed and encoded only by `SignedAttestation`.
- Output binary PKIX Evidence or TBS as raw DER bytes by default, without a
  debug representation or appended newline. Preserve the existing mutually
  exclusive `-x` hex and `-b` Base64 encodings; either applies to the output
  bytes. Keep plain-JSON output as JSON by default and send diagnostics and
  verbose output to stderr so stdout remains usable as an artifact.
- Use dashed words for all clap long flags, including existing flags: for
  example, rename `--infile` to `--in-file`, and use `--priv-key-file` in
  `create-ak`. Document the selected flag names in help and examples; do not
  add old long-name aliases solely for backward compatibility.
- For normal PKIX output, both JSON and simulator paths construct an editable
  `Attester` and sign once per configured group in command-line order: the first
  call produces a `SignedAttestation`, and later calls append to it. Borrow each
  key and its optional certificates for its call; do not retain the key or
  references in either attestation state; load and release private keys one at
  a time. Parse and validate the grouping before signing, and write no Evidence
  to stdout unless every signer and final encoding succeeds. Propagate loading,
  signing, encoding, and output errors to a nonzero CLI exit status. Add help
  text for all new and renamed flags.
- For PKIX JSON input, interpret `iat` permissively as a timestamp. Support
  Unix seconds and JWT [NumericDate](https://www.rfc-editor.org/rfc/rfc7519#section-2)
  JSON numbers, including signed and fractional seconds; JWT `iat` is a
  NumericDate, not a date string. Also accept RFC 3339 date-time strings as a
  documented non-JWT convenience. Normalize to UTC and preserve representable
  fractional precision when encoding the PKIX GeneralizedTime; reject invalid
  or unrepresentable values explicitly rather than panic or silently round.
  Parse decimal values without losing precision through binary floating-point
  conversion. Extend the time representation and JSON parsing as needed without
  changing the interpretation of unrelated claims or silently replacing an
  invalid supplied `iat` with an automatic timestamp.

## 2. CLI: AK and CSR creation

- Add `attesttool attester create-ak` (clap's kebab-case spelling of
  `create_ak`) with `--sig-alg` defaulting to ML-DSA-44, optional
  `--priv-key-file`, AK DN, `--create-test-ca`, CA DN, format profile flags, and
  `--force`. Supply help for each argument. The CLI defaults the AK DN to
  `CN=Attestation Key` and the test CA DN to `CN=TEST CA -- DO NOT TRUST`;
  allow callers to override each. Both generated certificates have a 30-day
  validity, with the AK validity contained within the CA validity.
- Add `--pkix-attest` to select the PKIX AK certificate profile, leaving room
  for additional independent format flags later. Pass the selected profiles to
  the shared creation API. With no profile flag, select no profile; a CSR then
  requests no EKUs or other extensions, as specified in section 3.
- Without `--priv-key-file`, generate an AK and write its raw full ML-DSA
  private key as `./ak.priv`. With `--priv-key-file`, accept the selected
  algorithm's raw seed or full private key, derive its matching public key,
  and leave the input in place without writing another `ak.priv`. Never
  output `ak.pub`.
- Without `--create-test-ca`, output a signed `./ak.csr` in raw DER. With
  `--create-test-ca`, do not create a CSR: generate a separate CA keypair with the
  selected algorithm, write its raw full private key to `./ca.priv` and its
  self-signed certificate to `./ca.crt`, and issue `./ak.crt` for the AK.
  Both certificate files are raw DER. An unrelated pre-existing `ak.csr` is
  not deleted in CA mode; likewise, non-output files are not changed.
- Unless `--force` is supplied, an existing intended output is an error with
  a nonzero exit status. Check the complete output set before writing; with
  `--force`, replace only intended outputs and never overwrite the imported
  private-key input, even when its path aliases an output. Protect private-key
  files with restrictive permissions, avoid logging secret material, and
  report I/O, DN parsing, randomness, and signing errors concisely.
- Recommend accepting RFC 4514 DN strings in the public certificate/CSR
  creation API and parsing them within `src/crypto`, rather than exposing a
  backend-specific structured DN. The existing RustCrypto
  [`Name`/`RdnSequence`](https://docs.rs/x509-cert/0.2.5/x509_cert/name/struct.RdnSequence.html)
  implements `FromStr` for this representation. Document supported syntax and
  escaping, propagate parse errors, and test multi-RDN and escaped values; a
  string is convenient input but is not a canonical identity representation.

## 3. Shared crypto and certificate management

- Create `src/crypto` as the sole implementation location for cryptographic
  algorithms and X.509 operations. Move `SigningAlg`, `SigningKey`, ML-DSA
  import/generation and signing, public-key handling, algorithm identifiers,
  and the reusable CSR/certificate assembly and parsing code there. Separate
  generic signing and certificate operations from PKIX Evidence assembly; do
  not make the crypto layer depend on the PKIX format. Design the boundary so
  replacing the crypto or X.509 backend requires no changes outside
  `src/crypto`; explain this goal in a module doc comment in its `mod.rs`.
- Define backend-independent traits and data contracts for key generation and
  import, signing, public-key/SPKI derivation and access, CSR and certificate
  creation, and certificate parsing/DER conversion as needed. For every
  supported import, including seed and full-key inputs for all three ML-DSA
  sets, derive the public key and expose its complete canonical DER
  `SubjectPublicKeyInfo`. Keep Bouncy Castle and RustCrypto types inside their
  implementations rather than requiring them in new `Attester`, CLI, or
  format-facing APIs. Support the selected algorithm, signing errors, requested
  extensions, and complete DER through the boundary; do not expose private-key
  bytes unnecessarily. The PKIX adapter decodes the SPKI DER into
  `rasn_pkix::SubjectPublicKeyInfo`; do not wrap the SPKI in an OCTET STRING.
  Let the PKIX Evidence adapter consume these contracts rather than implement
  ML-DSA or X.509 operations.
- Represent draft-08 PKIX ASN.1 in the format module using the `rasn-pkix`
  wire types. Use a small PKIX adapter as needed to translate the
  backend-independent signer's algorithm identifier into the PKIX type and
  delegate signing; do not make `src/crypto` depend on PKIX. Bridge complete
  DER for certificates, with actual X.509 parsing and construction owned by
  `src/crypto`. Expose the backend-independent crypto contracts directly;
  source-level PKIX APIs and type paths may change as needed without
  compatibility re-exports. Move today's public `SigningKey` variants, which
  expose Bouncy Castle types, behind the backend-independent boundary.
- Expose a backend-independent certificate subject-DN comparison operation from
  `src/crypto`; keep X.509 name parsing and matching inside that module. Apply
  the distinguished-name comparison rules in
  [RFC 5280 §7.1](https://www.rfc-editor.org/rfc/rfc5280#section-7.1), not
  formatted DN strings or byte-for-byte certificate/subject DER equality.
  Propagate an error when a subject cannot be compared safely; do not treat an
  indeterminate comparison as a match or report it as a definite mismatch.
- Keep `Attester` and the CLI responsible for orchestration, not crypto or
  certificate implementations. Move existing `attester::crypto` and
  `attester::cert_management` functionality into `src/crypto`; do not retain
  compatibility facades solely to preserve old paths. Promote the necessary
  RustCrypto dependencies from dev-dependencies. Reuse the fixture's DER
  assembly approach, but replace
  test-only choices and propagate errors. Move reusable fixture key and X.509
  construction into `src/crypto`; keep test-only assertions and inputs in the
  tests. Implement per-algorithm key generation using the selected backend's
  native keygen. The Bouncy Castle ML-DSA private-key trait exposes `derive_pk`
  for full keys; seed import uses `keygen_from_seed`. Derive the public key for
  all currently supported imports and reject invalid inputs. Avoid promising
  public-key derivation for future algorithms until their backends support it.
- When an AK certificate is supplied for signing, compare its public key and
  public-key algorithm with the public key and algorithm derived from the
  signing key. Implement this through backend-independent `src/crypto`
  contracts, including for seed and full-key inputs. Fail closed on a mismatch
  or unsupported/indeterminate comparison, return a meaningful error before
  invoking the signer, and do not produce a signature. This proves only that
  the certificate contains the signing key's public key; it is not signature
  verification, certificate trust validation, or subject-DN identity matching.
- Generate certificate serial numbers with Bouncy Castle's OS-seeded
  `bouncycastle-rng` and propagate entropy/RNG errors. Use positive, nonzero
  serials no longer than 20 DER INTEGER octets, with sufficient random entropy
  to make collisions unlikely. Document that this local CA is for
  testing and does not maintain a production issuance database.
- Construct a PKCS#10 CSR with the AK's subject and SPKI, requested extensions,
  signature algorithm, and a proof-of-possession signature over the DER
  CertificationRequestInfo. The optional local CA issues a certificate directly
  via `--create-test-ca` from the generated or imported AK's subject, public key,
  and selected profile, skipping CSR generation. No interface for issuing
  externally supplied CSRs is needed.
- Represent the caller's format selection as a collection of distinct enum
  values, rather than a single enum of booleans: define a public
  `#[non_exhaustive]` format-profile enum with only `PkixAttest` initially,
  and accept a slice or collection of these values in the orchestration API.
  Distinct values permit multiple independent selections as formats are added.
  The [Rust Reference](https://doc.rust-lang.org/reference/attributes/type_system.html#the-non_exhaustive-attribute)
  specifies that downstream crates must include a wildcard when matching a
  non-exhaustive enum; within this crate, matches remain exhaustive. Adding the
  annotation after publishing an exhaustive enum can itself break downstream
  matches, so apply it from the outset. The CLI maps each profile flag, starting
  with `--pkix-attest`, to this collection. With no profile flags, pass an empty
  collection; a CSR then requests no EKUs or other extensions.
- Let the PKIX format module declare its KU/EKU requirements as
  backend-independent extension data. Pass the selected requirements to
  `src/crypto` for CSR or locally issued certificate construction, keeping
  PKIX-specific policy out of that module. Repeated entries for the same
  profile in the API must not duplicate extensions. Defer rules for composing
  or resolving conflicts between different profiles until a second profile
  exists; do not implement a generalized merge policy now.

## 4. PKIX certificate profile and draft limitations

- For an AK signing PKIX Evidence, [draft-08 §3.2](https://www.ietf.org/archive/id/draft-ietf-rats-pkix-key-attestation-08.txt)
  requires an EKU containing
  `id-kp-attestationKey` and KU with `digitalSignature`. When this is the only
  EKU, the EKU SHOULD be critical; when combined with other attestation-related
  EKUs, it SHOULD NOT be critical. When the PKIX profile is selected, request
  these extensions in the CSR or include them in the issued AK certificate. Add
  appropriate CA basic constraints and certificate-signing key usage to the
  local CA. The in-source-code documentation should quote the normative requirements from the internet-draft so that these rules are at-hand when we add additional profiles in the future.
- `id-kp-attestationKey` is still `TBDMOD2` in draft-08 §7–8. Use
  `1.3.6.1.4.1.32473.100.9999` as the clearly documented, non-interoperable
  placeholder EKU whenever the PKIX profile is selected; callers do not supply
  a separate OID or opt in to this placeholder. This is not an IANA assignment.
  Replace the fixture's test-only `1.3.6.1.4.1.32473.100.1` with this value.
  The draft's `id-evidence` root is also unassigned. Use the fixed provisional
  `1.3.6.1.5.5.99999` root from `pkixattest/oids.rs`; it is not an IANA
  assignment. Do not expose runtime root configuration or OID rebasing. When an
  assigned root becomes available, update the constants and known OIDs in the
  library together; arbitrary custom claim OIDs remain unchanged.
  Validation recognizes known types by their complete fixed OIDs. Unknown OIDs
  are not rebased or interpreted as known types, so type-specific checks may
  not apply; generic structural and DER checks still apply.

## 5. Attester and PKIX Evidence assembly

- Introduce an editable `Attester` and a format-bound `SignedAttestation`
  typestate. The following signatures are illustrative; error type names and
  exact API details may change during implementation:

  ```rust
  Attester::sign(self, format, key: &SigningKey,
      ak_cert: Option<&Certificate>, ak_cert_chain: Option<&[&Certificate]>,
      key_id: Option<&[u8]>)
      -> Result<SignedAttestation, SignFailure>;
  SignedAttestation::sign(&mut self, key: &SigningKey,
      ak_cert: Option<&Certificate>, ak_cert_chain: Option<&[&Certificate]>,
      key_id: Option<&[u8]>)
      -> Result<(), SigningError>;
  SignedAttestation::encode(&self) -> Result<Vec<u8>, FormatError>;
  SignedAttestation::remove_signature(self) -> Attester;
  ```

  Use the backend-independent `src/crypto` key and certificate contracts.
  Borrow the key, certificates, and optional key-ID bytes only for each signing
  call; do not clone or retain the private key or retain borrowed references.
  The signed result may own copies of public certificate data and must own any
  key-ID bytes stored in the ASN.1 `keyId` OCTET STRING. Propagate structured
  errors without hard-coding ML-DSA or an X.509 backend into the Evidence
  builder.
- On successful first signing, freeze the claims, selected format, automatic
  timestamp, and exact TBS DER in the signed state. Expose no claim mutation
  API or mutable access to the frozen signed data. First-sign failure returns
  the original, unchanged editable `Attester`, including when preparing a
  candidate automatic timestamp fails; no signing material is retained.
  Encoding is repeatable and does not regenerate the timestamp or TBS. Removing
  signatures discards all blocks and returns an editable `Attester` containing
  the frozen timestamp, so it can be edited and signed again.
- SignedAttestation should itself expose a `.sign()`, but without the `format` argument since the format is frozen. Document that the behaviour is format-specific, and a `SignFailure::MultipleSignaturesNotSupported` is a possible behaviour. For PKIX, append one `SignatureBlock` on every successful subsequent sign
  call over exactly the same frozen TBS DER. Add supplied intermediate
  certificates transactionally, preserving previously supplied certificates
  and avoiding exact-DER duplicates. On any failure, including certificate
  conversion, signing, validation, or encoding, leave all existing signed
  state unchanged. A future single-signature format should reject a second
  signing call instead of silently replacing its signature; `plain-json`
  remains unsigned and must reject signing.
- [Draft-08 §§5 and 6.4](https://datatracker.ietf.org/doc/html/draft-ietf-rats-pkix-key-attestation-08)
  permit a signer identifier to carry a certificate, `subjectPublicKeyInfo`
  (SPKI), and/or `keyId`, with at least one identifier present. A key ID does
  not require a certificate, and a certificate and key ID may coexist. For
  each signing call, include the exact supplied `key_id` bytes in
  `SignerIdentifier.keyId` when present. Reject an empty supplied key ID before
  invoking the signer, even when a certificate is present; do not treat it as
  an omitted key ID or fall back to another identifier. On first-sign failure,
  return the original unchanged Attester; on append failure, leave the signed
  state unchanged. Also include the supplied or selected AK certificate when
  present; the key ID suppresses only a derived SPKI, not the certificate. If
  no key ID is supplied, include the certificate when available; derive and
  include the complete SPKI only when neither a key ID nor certificate is
  available. Apply these four combinations independently to each signer,
  including every appended signature. Do not require a key ID to equal the
  certificate's subject key identifier.

  Section 5 describes key-ID resolution when no certificate or SPKI is
  present, while §6.4 says a verifier must resolve every present key ID even
  when another identifier is provided. Retain this wording difference and its
  potential clarification question in
  [draft-ambiguities.md](../draft-ambiguities.md). Public-key resolution,
  signature verification, and certificate trust remain out of scope. A key ID
  or SPKI is not itself a trust or identity assertion. CLI hex decoding is
  case-insensitive, preserves leading zeros, and rejects empty, odd-length, or
  non-hexadecimal input before output.

- When an AK certificate is included in a signer identifier, compare its public key and algorithm to
  those derived from the signing key through `src/crypto` before invoking the
  signer. Reject a mismatch and fail closed if comparison is unsupported or
  indeterminate, with a meaningful error propagated through the library and
  CLI. Apply this to the first signature and every appended signature; on
  failure, preserve all existing signed state. This key match is separate from
  the multiple-signer subject-DN rule below, signature verification, and
  certificate trust validation.
- Multiple signing certificates actually included in signer identifiers must
  represent the same Attester identity under
  [draft-08 §5](https://www.ietf.org/archive/id/draft-ietf-rats-pkix-key-attestation-08.txt);
  it describes the same subject DN with distinct SPKIs. Before signing or
  appending, compare the subject of each AK leaf certificate that will be
  included with the subjects of all previously included signing certificates
  using the `src/crypto` comparison operation. Do not compare intermediate CA
  certificates. If subjects differ,
  return a dedicated `PkixAttestErrorCode::MultipleAKCertificateDNsMustMatch`
  (or an equivalently named PKIX error), preserving it through the library and
  CLI error paths and leaving the signed state unchanged. This check also applies
  when certificate-bearing signers are separated by certificate-free signers;
  do not infer a subject for a signer without a certificate. This is not forbidden by the spec, so itt is the verifier's responsibility to decide whether or not to accept it.
  Document that matching DNs alone do not establish identity, certificate trust,
  or key matching, and that certificate-free signers cannot be checked this way.
  The existing `PkixAttest::sign` creates new single-signature Evidence; extend
  the assembly path to support append rather than treating that capability as
  already implemented.
- Provide the explicit unsigned API `Attester::encode_unsigned(format)`.
  For PKIX it builds and validates `TbsEvidence` and returns its DER; for
  `plain-json` it returns unsigned JSON. The CLI's `--tbs-only` calls this
  API for PKIX and requires no signing inputs. Normal PKIX CLI output is signed
  Evidence and is encoded only through `SignedAttestation::encode`; unsigned
  TBS bytes must never be presented as complete Evidence.
- Preserve automatic timestamp semantics with the explicit API: when enabled,
  `Attester::encode_unsigned` adds `iat` only if no timestamp is already
  present; the timestamp remains in the editable `Attester`, so later unsigned
  encodes do not add another or regenerate it. First signing prepares the same
  timestamp in its candidate snapshot and commits it only on success; on
  failure, it returns the unchanged editable `Attester`. Successful first
  signing freezes the claims, timestamp, and TBS DER; subsequent signing and
  `SignedAttestation::encode` reuse that frozen value.
- Validate and DER-encode `TbsEvidence`, sign the frozen DER, construct each
  `SignatureBlock`, and validate the resulting Evidence using the fixed known
  OIDs from `pkixattest/oids.rs`. DER-encode full `Evidence` as `Vec<u8>` and
  ensure its TBS encoding matches the frozen signed bytes. Reject invalid TBS,
  missing signer identifier, malformed/non-canonical certificates, empty
  signatures, RNG failures, and DER encoding failures. Do not silently return
  unsigned TBS as signed Evidence.
- The leaf AK certificate, when supplied, belongs in
  `SignerIdentifier.certificate`; any supplied intermediate CA certificates
  go in `Evidence.intermediateCertificates`. The draft does not require the
  intermediates to be ordered or a trust anchor to be included. Parsing a
  certificate is not trust validation; the Evidence signature covers only
  the TBS, not signer metadata or certificates.
- Preserve the implemented `known_claims.rs` `const fn` and compile-time assertion that
  reject duplicate built-in canonical and alternate names, including all
  collision pairings within and across claims. Compare names exactly as the
  case-sensitive lookup does; retain `eat::EAT_IAT_NAME` for the `iat` alias.
  The shared const metadata initializes runtime `ClaimConfig` values and
  populates `KNOWN_CLAIMS`, so built-in definitions cannot drift from the
  checked names. Runtime additions and same-OID replacements already pass the
  candidate's canonical and alternate names through the same duplicate checker
  before mutating the config list. They reject canonical/canonical,
  canonical/alternate, and alternate/alternate collisions both within the
  candidate and against existing configs with
  `PkixAttestErrorCode::DuplicateClaimName`; a replacement excludes only the
  config it replaces. Every supported registration method must propagate
  `PkixAttestErrorCode::DuplicateClaimName`; the deprecated wrapper need not be
  retained solely for compatibility. Preserve the exact, case-sensitive
  collision and lookup semantics.

## 6. Acceptance tests

- Before implementation, establish the existing test baseline; some current
  attester tests expect the former `PkixAttest encoding not yet implemented`
  error, while the branch now returns TBS DER from `Attester::encode`. Update
  them to exercise `Attester::encode_unsigned`: PKIX returns unsigned TBS DER
  and plain JSON returns unsigned JSON. Signed Evidence is encoded only through
  `SignedAttestation::encode`; retain coverage of claim dispatch and errors.
- For each ML-DSA set, generate AKs and import both raw seeds and full private
  keys; with the PKIX profile selected, produce a CSR or local CA/AK
  certificates in separate runs. Decode
  them, inspect DN, matching SPKI, KU/EKU, constraints, serial, 30-day validity,
  and algorithm identifiers, and check signature presence and length. Use a
  recording signer to check the exact DER signed and that the returned
  signature is assembled into each CSR and certificate.
- Test required AK inputs, missing/invalid files, wrong algorithm or key
  length, malformed key/certificate, unavailable randomness, bad DN, and safe
  output-file behavior. Test raw private-key export/import, DER artifacts,
  DER/PEM certificate inputs and PEM chains; reject malformed and ambiguous
  input. Exercise existing-key creation without changing or copying that key.
- For all three ML-DSA sets, verify matching certificates with both seed and
  full-key inputs. Reject a different key of the same algorithm, a certificate
  public-key algorithm mismatch, and unsupported or indeterminate comparison
  before invoking the signer. Check that errors reach both the library and CLI.
  Failed first signing returns the unchanged editable `Attester`; failed append
  leaves every existing signature block, certificate, TBS, and timestamp
  unchanged. CLI failures exit nonzero and emit no partial Evidence on stdout.
- Check the exact output set for both modes and fresh/imported AKs, including
  the absence of `ak.pub` and of a newly generated CSR in CA mode. Verify DN
  defaults, overrides, multi-RDN/escaped names, serial constraints and RNG
  failures, output collision handling with and without `--force`, and protection
  against overwriting an imported key even through an aliased path.
- Exercise the `--pkix-attest` flag and the profile collection API in both CSR
  and CA modes; assert the PKIX-requested KU/EKU extensions appear once even
  with repeated API entries, including the exact placeholder EKU
  `1.3.6.1.4.1.32473.100.9999`, documented as non-interoperable and not an IANA
  assignment. Cover the no-profile default and verify that a default CSR
  requests no EKUs or other extensions. Add downstream compile-pass coverage
  for a wildcard match and compile-fail coverage for an exhaustive match without
  one; document the enum's extensibility. Do not invent tests for future
  profile-conflict policy.
- Exercise CLI defaults and explicit flags: ML-DSA-44 default for `create-ak`,
  required signing algorithm, default and explicit AK key/certificate paths,
  explicit missing- and malformed-certificate errors even when `--key-id` is
  supplied, optional certificate absence, chain loading, `--key-id` as a
  per-signer singleton, and ignored plain-JSON signing flags. Check
  case-insensitive hexadecimal decoding, exact octets including leading zeros,
  and rejection of empty, odd-length, or non-hexadecimal input with a nonzero
  status and empty stdout. Cover both simulator and JSON input paths, grouped
  and ungrouped signing, and reject a repeated `--key-id` within a signer. In
  ungrouped mode, cover explicit certificates and `./ak.crt` discovery with and
  without `--key-id`; grouped signers use only explicitly supplied
  certificates. Check dashed long names, help, and nonzero exit status on
  errors.
- Decode signed CLI output and `SignedAttestation::encode` output as
  `asn1::Evidence`, check the signer ID, optional intermediates, the fixed
  provisional element and claim OIDs from `pkixattest/oids.rs`, and expected
  signature lengths for all three parameter sets. Confirm an ungrouped CLI
  signer produces one block. Separately decode
  `Attester::encode_unsigned(SupportedFormat::PkixAttest)` as `TbsEvidence`
  and `Attester::encode_unsigned(SupportedFormat::PlainJSON)` as unsigned
  JSON. Use a recording signer to assert the exact encoded TBS is signed and
  its output is embedded. Test missing signer/certificate cases according to
  the decisions above, error propagation, and plain-JSON behavior. Exercise
  both simulator and JSON entry points with valid PKIX claims and existing
  `hwmodel` handling.
- Preserve regression coverage for fixed known OID validation and custom OIDs:
  custom OIDs remain unchanged and do not acquire known-type rules merely by
  resembling a known OID under another root.
- Exercise multiple CLI signer groups on both input paths with different
  algorithms, keys, same-subject leaf certificates, and overlapping and
  distinct chains.
  Decode the resulting Evidence and check block order, each signer's algorithm
  and leaf, all intermediates with exact-DER duplicates removed, and test-only
  verification of every signature over the same encoded TBS. Cover mixed DER and
  PEM chain inputs, `--option value` and `--option=value`, and global options
  between groups.
  Reject empty or incomplete groups, misplaced or repeated singleton options,
  bad key/algorithm combinations, malformed or missing later-signer files, and
  mismatched leaf subjects; failures must return nonzero without emitting
  partial Evidence; the key/certificate mismatch and DN mismatch must each be
  reported as such. Confirm TBS mode does not load signing inputs and plain
  JSON ignores signing inputs.
- For all three ML-DSA sets and both seed and full-key inputs, exercise all four
  signer-identifier combinations through direct library calls and the CLI:
  key ID plus certificate (both present, no SPKI), key ID alone (no certificate
  or SPKI), certificate alone (no key ID or SPKI), and neither supplied (the
  derived SPKI alone). Confirm exact key-ID bytes, including leading zeros, and
  do not require a key ID to equal the certificate's subject key identifier.
  Retain certificate-free SPKI and key-ID coverage. For the CLI, exercise all
  four combinations on both simulator and JSON input paths, with grouped and
  ungrouped signers where applicable. Cover explicit certificates and
  `./ak.crt` discovery for ungrouped signers, with and without a key ID; grouped
  signers have no certificate default. Reject missing and malformed explicitly
  named certificates with and without a key ID, through both input paths and
  in grouped and ungrouped modes. Test case-insensitive hex such as `00A1fF`,
  preserve its leading zero byte, and reject empty, odd-length, and
  non-hexadecimal input without output. Check that `00` is a valid one-byte key
  ID, not an empty key ID. In direct library calls, reject `Some(&[])` with
  and without a certificate on both first signing and append, without invoking
  the signer or changing the original Attester or signed state; `None` retains
  the certificate/SPKI selection described above. In mixed groups, vary
  `--key-id` positions and ensure it stays with its signer; reject a duplicate
  within one signer. Verify that
  matching and mismatched key/certificate pairs are checked when key IDs are
  present. Check multiple-certificate subject-DN enforcement when each
  certificate-bearing signer also supplies a key ID. A mismatched
  key/certificate and differing certificate subject DNs must fail before
  signing; cover failed first signing with the original Attester unchanged,
  failed append with all signed state unchanged, and CLI failure without
  partial output.
- Sign PKIX Evidence multiple times with recording signers; check every block
  covers the same frozen TBS bytes and encoding is repeatable. Check previously
  supplied intermediates are preserved and exact-DER duplicates are omitted.
  Test failed first signing returns the original unchanged editable attester;
  failed append, including certificate and signer errors, leaves all signed
  state unchanged. Test that the automatic timestamp is frozen across signing
  and repeated encoding. Use compile-fail coverage to establish that signed
  state exposes no claim mutation; repeated unsigned encoding does not add or
  regenerate an automatic timestamp. Remove all signatures, confirm the frozen
  timestamp is retained, edit, and re-sign.
  Test signing an unsupported single-signature format a second time is rejected
  if such a format is implemented, and plain-JSON signing is rejected.
- Test AK subject matching independently of certificate DER, issuers, SPKIs, and
  intermediate subjects: different leaf certificates with matching subjects
  succeed, while a different leaf subject returns
  `PkixAttestErrorCode::MultipleAKCertificateDNsMustMatch` before invoking the
  signer and leaves all blocks, intermediates, frozen TBS, and timestamp
  unchanged. Check propagation through the library and CLI. Exercise RFC 5280
  DN matching with equivalent supported string encodings, case and whitespace,
  multi-valued RDNs, and genuinely different RDNs; an uncomparable subject must
  fail closed with a distinct comparison error. If certificate-free signers are
  supported, test them before and between certificate-bearing signers and ensure
  a later mismatch against any prior certificate is still rejected; do not claim
  identity was checked for signers without certificates.
- Check raw stdout bytes decode directly as signed Evidence or, with
  `--tbs-only`, as unsigned `TbsEvidence`; plain JSON output remains unsigned
  JSON. Ensure TBS output needs no signing material and is never mistaken for
  signed Evidence. Decode `-x` and `-b` back to the same bytes, reject their
  simultaneous use, and verify diagnostics do not pollute stdout.
- Test JSON `iat` as whole, negative, and fractional Unix seconds, including
  JWT NumericDate, plus RFC 3339 strings with offsets and fractions. Compare
  the encoded GeneralizedTime to the expected UTC instant; check invalid,
  out-of-range, and unrepresentable inputs fail without panic, rounding, or an
  automatic replacement. Preserve plain-JSON and unrelated-claim behavior.
- Test the shared interfaces with a backend-independent test implementation,
  and exercise the real Bouncy Castle/RustCrypto implementations through those
  interfaces. Ensure callers outside `src/crypto` need no new backend-specific
  types, aside from existing PKIX ASN.1 compatibility interfaces.
- Preserve existing coverage of the shared duplicate checker and built-in
  metadata, including unique names and collisions. Preserve runtime registration
  tests for canonical/canonical,
  canonical/alternate, and alternate/alternate conflicts, case sensitivity,
  repeated aliases and aliases equal to their own canonical name, cross-config
  aliases, successful same-OID replacement, and unchanged state after rejected
  additions or replacements. Add compile-fail coverage proving a
  duplicate triggers the const assertion during compilation, and retain all
  built-in names, aliases, and lookup behavior.
- Do not add signature verification, trust/path validation, or appraisal as
  part of this work. Preserve existing cryptographic verification tests and
  adapt them to moved code as necessary without weakening their assertions.
- Run focused crypto/certificate, PKIX, attester, and CLI tests, then the full
  suite and relevant formatting/whitespace checks. Document public APIs,
  security boundaries, file formats, provisional OIDs, and CLI examples.

## 7. CLI shell smoke tests

- Add `cli/tests/` at the repository root for small Bash `.sh` tests of the
  `attesttool` command-line interface, following the local `bc-rust/cli/tests/`
  example. Keep these tests lightweight: check representative command behavior,
  not exhaustive combinations or cryptographic correctness. Retain the Rust
  integration and unit tests for detailed encoding and security assertions.
- Provide a `test_all.sh` runner that builds `attesttool` with
  `cargo build --bin attesttool` by default, or uses a caller-supplied
  `ATTESTTOOL` binary path without rebuilding. Find the repository and binary
  independently of the caller's working directory; run the individual
  `test_*.sh` files, report passes and failures, and exit nonzero on build or
  test failure. Document the runner, binary override, and shell/tool
  prerequisites in the CLI documentation.
- Use a small shared `lib.sh` only where useful for command, output, and
  expected-error assertions. Isolate each test in its own temporary working
  directory so default key and certificate paths cannot touch the caller's files;
  clean up only test-created files, including private keys. Report useful
  diagnostics on failure, and ensure failures inside test functions cannot be
  masked by Bash's conditional `set -e` behavior.
- Smoke-test help and the implemented command paths: simulator and JSON input
  for `attest`, plain JSON, unsigned `--tbs-only`, and signed PKIX output
  using explicitly supplied generated keys and certificates, including a
  representative two-signer invocation with matching AK subjects. Include a
  `--key-id 00A1fF` smoke test with a valid AK certificate; check the decoded
  key ID and certificate are both present and SPKI is absent from that signer
  identifier. Also smoke-test the certificate-free derived-SPKI default.
  Check success, nonempty/appropriate output, raw versus `-x`/`-b` formatting,
  and representative errors such as conflicting output flags, missing key
  files, invalid hex with no output, and mismatched included AK subjects with
  no partial output. Do not compare independently randomized signatures
  byte-for-byte.
- Exercise `attester create-ak` in both CSR and local CA modes in separate
  temporary directories; check the expected output files and a representative
  overwrite refusal. In the default CSR mode, verify that no EKUs or other
  extensions are requested; with `--pkix-attest`, check for the documented
  non-interoperable EKU placeholder `1.3.6.1.4.1.32473.100.9999` (not an IANA
  assignment). Check `verify` help only while verification remains
  unimplemented; do not imply it verifies evidence.
- Run `cli/tests/test_all.sh` as part of CLI acceptance, in addition to the
  existing Rust tests. These shell scripts are added during implementation, not
  by this plan-only change.