# Plan: signer registration and external signatures for `pkixattest`

A refactor of the signing API in `src/formats/pkixattest`, done on `main`. It registers every signer before the
payload is frozen, signs with every local key in one call, and lets signatures made elsewhere (for example in an
offboard HSM) be attached afterwards.

## 1. Why

Today, signing is one call per key, and each call both signs and adds a signature block:

```rust
let mut signed = builder.sign(&key1, Some(&cert1), Some(&chain1), None)?;  // freezes the TBS, first signature
signed.sign(&key2, Some(&cert2), None, None)?;                             // each further signature
```

Two things don't fit that shape:

- **`ak-spki` claims.** The `transaction.ak-spki` claim names an Attestation Key inside the signed TBS. To claim every
  signing key, the full set of signers has to be known *before* the TBS is frozen, but today the TBS freezes at the
  first `sign` call. So LibAttest never adds `ak-spki` claims itself.
- **Keys that aren't local.** An AK in an offboard HSM can't be called through the `Signer` trait. The caller needs
  the bytes to sign, and a way to attach the signature value it gets back.

## 2. The new shape

Three steps: register every signer on the unsigned builder; sign with every key that is present; attach any remaining
signatures from outside.

```rust
let mut builder = PkixEvidenceBuilder::new();
// … claims …
builder.add_signer(AkSigner::from_certificate(cert1, vec![int1]).with_key(&key1))?;   // local key
builder.add_signer(AkSigner::from_spki(spki2.clone()).with_key_id(kid2))?;           // key held elsewhere

let mut signed = builder.sign()?;              // signs with key1; the signer for spki2 is pending

let message = signed.to_be_signed(&spki2)?;    // bytes for the offboard HSM
let value = hsm.sign(&message)?;
signed.add_external_signature(&Ak::Spki(spki2), &hsm_algorithm_der, &value)?;

let der = signed.encode()?;                // fails while any signer is still pending
```

### 2.1 Registering a signer

```rust
/// One Attestation Key that will sign the Evidence, and how it is identified.
pub struct AkSigner<'k> {
    ak: Ak,
    key_id: Option<Vec<u8>>,
    key: Option<&'k dyn Signer>,
}

pub enum Ak {
    /// A certified AK. `chain` holds intermediates to carry in `intermediateCertificates`.
    Certificate { certificate: Certificate, chain: Vec<Certificate> },
    /// An uncertified AK, as a DER SubjectPublicKeyInfo.
    Spki(Vec<u8>),
}

impl<'k> AkSigner<'k> {
    /// A certified AK. `chain` holds intermediate CA certificates to carry in the Evidence's
    /// `intermediateCertificates`; don't include the trust anchor.
    pub fn from_certificate(certificate: Certificate, chain: Vec<Certificate>) -> Self;

    /// An uncertified AK, given as its DER SubjectPublicKeyInfo. The key's algorithm needn't be one
    /// LibAttest supports, if the signature is added with `add_external_signature`.
    pub fn from_spki(spki_der: Vec<u8>) -> Self;

    /// Adds a key ID to the signer identifier. With an SPKI-only AK, it replaces the SPKI in the
    /// identifier.
    pub fn with_key_id(self, key_id: Vec<u8>) -> Self;

    /// Attaches the private key, so `sign()` signs for this AK without requiring a separate call to `add_external_signature`.
    pub fn with_key(self, key: &'k dyn Signer) -> Self;
}

impl<'a, 'k> PkixEvidenceBuilder<'a, 'k> {
    pub fn add_signer(&mut self, signer: AkSigner<'k>) -> Result<(), PkixAttestError>;
}
```

**A signer is identified by its AK's SPKI.** SPKIs are unique among a builder's signers (`DuplicateSigner`), so the
SPKI is the key that `to_be_signed` and `add_external_signature` use to name a pending signer. There is no separate
handle type, and nothing extra is encoded in the Evidence. `add_signer` stores the SPKI in canonical DER (decoded and
re-encoded), and every lookup canonicalizes its argument the same way before an exact byte comparison, so two valid
encodings of the same key, such as RSA parameters given as NULL or absent, still match.

`add_signer` runs every check that doesn't need a signature, then adds one `ak-spki` claim (the AK's SPKI) to the
transaction element, creating the element if needed. On any error the builder is unchanged. The checks are today's
`sign` checks, moved earlier, plus two new ones:

- the builder's element registry defines the transaction element, where the `ak-spki` claim goes (today's
  `ElementTypeUnknown`). A registry built from scratch without it can't have signers; otherwise its signed Evidence
  would carry an element it doesn't recognize, and `to_json` would fail on it;
- `key_id`, if given, is not empty (today's `EmptyKeyId`);
- with a key and a certificate: the certificate matches the key (`Certificate::check_matches_signer`, as today);
- with a key and an SPKI: the key's SPKI equals it;
- with a certificate: its subject DN matches every previously registered certificate's (`check_signer_subject`, as
  today);
- **new:** the SPKI differs from the value of every `ak-spki` claim already in the builder, which covers every
  previously registered signer as well as claims added in other ways (see below);
- **new:** the SPKI is a well-formed DER SubjectPublicKeyInfo. Its algorithm is not checked: an AK whose key type
  LibAttest doesn't support can still be registered and signed for externally, since the external path only handles
  bytes.

KU and EKU are not checked when signing, as today; the verifier checks them.

The signer identifier written for each signer follows today's rule: the `keyId` if given, and the certificate if
given; the SPKI only when there is neither.

**`ak-spki` claims from other sources.** `add_signer` is not the only way an `ak-spki` claim can get into a builder:
one can also be added with the claim methods (`add_claim`, `add_claim_by_name`, …), come from JSON input, or come
from a builder decoded from `TbsEvidence` DER. These are all allowed, and such a claim needn't belong to a signer: the
-08 draft doesn't forbid an `ak-spki` claim for a key that doesn't sign. The one rule is that `add_signer` doesn't
collide with them: if the new signer's SPKI equals the value of **any** `ak-spki` claim already in the builder,
whatever its source, `add_signer` fails with `DuplicateSigner` and the builder is unchanged. The comparison uses the
canonical DER described above.

**The builder gains a lifetime for keys.** `PkixEvidenceBuilder<'a>` becomes `PkixEvidenceBuilder<'a, 'k>`. `'a` is
the claim registries, as today, and `'k` is the borrowed keys. Keys aren't kept after `sign` returns, so
`SignedPkixEvidence<'a>` keeps its single lifetime. A builder with no keys (decoded, or held in `AttestationData`) is
`PkixEvidenceBuilder<'a, 'a>`.

### 2.2 `sign`: every local key at once

```rust
impl<'a, 'k> PkixEvidenceBuilder<'a, 'k> {
    pub fn sign(&self) -> Result<SignedPkixEvidence<'a>, PkixAttestError>;
}
```

- Builds and freezes the TBS, which already contains every `ak-spki` claim.
- Signs, in registration order, with every signer that has a key. A signer without a key is **pending** in the
  result.
- If no signer has a key, the result has no signature blocks and every signer is pending.
- It takes `&self`, not `self`. The result owns its own frozen TBS, so the builder can't change it. If a key fails,
  `sign` returns the error and produces nothing, and the caller can fix the input and call `sign` again.
- With no registered signers it is an error. Unsigned output stays the job of the existing unsigned path
  (`Attester::encode_unsigned`, the CLI's `--tbs-only`), which encodes the TBS, not a `SignedPkixEvidence`.

### 2.3 Signatures made elsewhere

```rust
impl<'a> SignedPkixEvidence<'a> {
    /// DER of the frozen TbsEvidence.
    pub fn tbs_der(&self) -> Result<Vec<u8>, PkixAttestError>;   // exists today

    /// Signers still waiting for a signature.
    pub fn pending_signers(&self) -> Vec<Ak>;

    /// The exact bytes that the signer with this AK SPKI must sign.
    pub fn to_be_signed(&self, ak_spki_der: &[u8]) -> Result<Vec<u8>, PkixAttestError>;

    /// Attach a signature made elsewhere for the pending signer with this AK SPKI.
    ///
    /// This is a supported pathway for signatures whose algorithm LibAttest doesn't implement:
    /// the AK's SPKI, `signature_algorithm_der` and `signature_value` are handled as bytes, so any
    /// algorithm an external signer (such as an HSM) supports can be used. The signature is not
    /// verified: it is recorded as given, and a broken value is for a Verifier to reject.
    pub fn add_external_signature(
        &mut self,
        ak: &Ak,
        signature_algorithm_der: &[u8],
        signature_value: &[u8],
    ) -> Result<(), PkixAttestError>;
}
```

- **`to_be_signed(ak_spki_der)`** returns `tbs_der()`: in this format every signer signs the TBS. It takes a signer anyway,
  so that a future format whose signers sign different bytes can expose the same API, and callers written against
  `pkixattest` won't need to change.
- The bytes are the *message*, not a hash. An HSM interface that only accepts a pre-computed digest hashes the
  message itself, with the hash the signature algorithm names.
- **`ak`** names the pending signer. It is matched by its SPKI (from the certificate for `Ak::Certificate`), using the
  canonical-DER comparison of §2.1; the rest of the `Ak` (the certificate and chain) isn't compared. The usual source
  is `pending_signers()`, which returns each pending signer's `Ak` as registered, with its SPKI in canonical DER.
- **`signature_algorithm_der`** is the DER `AlgorithmIdentifier` to record, and is required: the external signer chose
  the algorithm, so the caller states it. LibAttest doesn't derive a default.
- **No verification.** The signature value is recorded as given. LibAttest doesn't check it against the AK's key,
  so the external path works for algorithms LibAttest doesn't implement. A broken value produces Evidence that a
  Verifier rejects; detecting it is the caller's responsibility, not LibAttest's.
- `ak` must name a pending signer of this object; otherwise `UnknownSigner`. An empty `signature_value` is rejected
  with `EmptySignature`, as today.
- On success the signer is no longer pending and its signature block is appended in registration order. On any error
  the object is unchanged.

**DER output fails while any signer is pending.** Encoding a `SignedPkixEvidence` that still has one or more pending
signers returns `PendingSigners`, so half-signed Evidence can't be emitted by accident. This applies to every path
that produces the complete Evidence:
- `SignedPkixEvidence::encode()` and `EvidenceFormat::encode` (`src/formats/pkixattest/pkix_evidence.rs`);
- `evidence()`, which today returns the assembled `asn1::Evidence` that a caller could encode themselves. It becomes
  `fn evidence(&self) -> Result<asn1::Evidence, PkixAttestError>` and fails the same way, so it can't be used to bypass
  the check;
- anything built on those, such as the attester's output and the CLI's `attest`.

`tbs_der()` and `to_be_signed()` are not affected: they export the unsigned TBS, which is exactly what an external
signer needs while signers are pending.

### 2.4 What goes away or changes

- `PkixEvidenceBuilder::sign(self, key, ak_cert, ak_cert_chain, key_id)` and `SignedPkixEvidence::sign(&mut self, key,
  ak_cert, ak_cert_chain, key_id)` are removed. Callers use `add_signer` and `sign()`.
- `SignedPkixEvidence::new(tbs, …)` is **removed**. There is no way to make a `SignedPkixEvidence` around
  `add_signer`: it comes only from `PkixEvidenceBuilder::sign()` (which builds the struct directly, inside the module)
  or from `from_der`. Its current callers change:
  - `PkixEvidenceBuilder::sign` and `Attester::start_pkix_signing`: replaced by the new `sign()` and `pkix_builder()`;
  - `EvidenceFormat::from_json` for `SignedPkixEvidence`, which today builds signed Evidence with no signature blocks
    from JSON: it returns an error saying that signed Evidence is built with `PkixEvidenceBuilder::from_json`,
    `add_signer` and `sign()`. `PkixEvidenceBuilder::from_json` is unchanged;
  - tests in `pkix_evidence.rs` and `verify.rs` that use `new` to get unsigned Evidence: ported to the builder.
- `Attester::start_pkix_signing()` becomes `Attester::pkix_builder()`. It adds the automatic timestamp and returns the
  builder, on which the caller calls `add_signer` and `sign`.
- `SignedPkixEvidence::from_der` is unchanged. Decoded Evidence has no pending signers, and can't gain any: its TBS,
  and so its set of `ak-spki` claims, is already fixed.
- **Output changes.** Evidence signed through this API contains one `ak-spki` claim per signer, which today's Evidence
  doesn't. The -08 draft defines the claim, so this is valid -08 Evidence, but the sample Evidence in `docs/` and any
  byte-for-byte test expectations change.

## 3. Callers

- **CLI `attest`** (`src/cli/attest_cmd.rs`). Each signer's key file is read **once**: the CLI loads every signer's
  key and keeps it in memory, registers each signer with `add_signer(… .with_key(&key))` (a certificate signer from its
  certificate and chain, any other from the SPKI derived from the loaded key), then calls `sign()` once. All keys are
  in memory together until `sign()` returns; today's one-key-at-a-time behaviour is given up so that no key file is
  read twice. The CLI's options and output format don't change, apart from the added `ak-spki` claims.
- **Attester** (`src/attester/mod.rs`): `pkix_builder()` as in §2.4.
- **`formats/mod.rs`:** `AttestationData::PkixEvidence(PkixEvidenceBuilder<'a>)` becomes
  `PkixEvidenceBuilder<'a, 'a>`.
- **Tests that call the old `sign`:** `pkix_evidence.rs`, `verify.rs`, `tests/test_custom_claim_types.rs`,
  `src/verifier/tests.rs`, `src/attester/tests/mod.rs`, `src/formats/format_sniffer.rs` and the CLI tests. They are
  ported to `add_signer` + `sign()`. A small test helper that registers a certificate-and-key signer and signs keeps
  the ports short.

## 4. Errors

New `PkixAttestError` variants, in the existing style of one variant per failure:

| Variant | When |
|---|---|
| `DuplicateSigner` | `add_signer` with an SPKI that already appears in an `ak-spki` claim of the builder, from a previous `add_signer` or from any other source |
| `SignerKeyMismatch` | `add_signer` with a key whose SPKI isn't the AK's (for a certificate, today's `CryptoError` from `check_matches_signer` is kept) |
| `NoSigners` | `sign()` with no registered signers |
| `UnknownSigner` | an SPKI that names no signer of this object, or one that isn't pending |
| `PendingSigners` | `encode()`, `EvidenceFormat::encode` or `evidence()` while any signer is pending |

Existing variants keep their meaning: `EmptyKeyId`, `EmptySignature`, `MultipleAKCertificateDNsMustMatch`,
`InvalidCertificate`, and `Crypto` for a local key that fails to sign.

## 5. Order of work

Each step ends with `cargo test` green.

1. `Ak`, `AkSigner`; the `'k` lifetime on the builder; `add_signer` with its checks and
   the `ak-spki` insertion, including the collision check against existing `ak-spki` claims. The old `sign` methods still
   exist at this point.
2. `sign(&self)`, producing every local signature and recording pending signers; `to_be_signed`, `pending_signers`
   and `add_external_signature`; `encode()`, `EvidenceFormat::encode` and `evidence()` refusing pending signers.
3. Port the attester, the CLI (§3) and the tests; remove the old `sign` methods, `start_pkix_signing` and
   `SignedPkixEvidence::new`; make `EvidenceFormat::from_json` for `SignedPkixEvidence` return an error.
4. Update `src/formats/pkixattest/readme.md`, `docs/cli_examples.md` and `docs/usage_examples.md` for the new API and
   the added `ak-spki` claims.

## 6. Tests

One test per class of bug; more can be added later where `cargo mutants` shows gaps.

| Class of bug | Test |
|---|---|
| `add_signer` accepts what it shouldn't | a key that doesn't match the certificate; a second certificate with a different subject DN; the same SPKI twice. Each leaves the builder unchanged |
| `ak-spki` claims don't match the signers | two registered signers give exactly two `ak-spki` claims in the TBS that is signed |
| `add_signer` collides with an `ak-spki` claim it didn't add | after adding an `ak-spki` claim with `add_claim_by_name`, `add_signer` with the same SPKI fails with `DuplicateSigner`, and the builder is unchanged |
| `sign` skips or mis-signs a local key | two signers with keys: both signature blocks verify, nothing is pending |
| the external path is wrong | one local and one external signer: `to_be_signed`, a separate `Signer`, `add_external_signature`; the result verifies with the existing verifier |
| half-signed Evidence is emitted | with a pending signer, `EvidenceFormat::encode` fails with `PendingSigners`, and so does `evidence()` |
| the CLI loses behaviour | the existing CLI round trips pass, with multiple signers |
