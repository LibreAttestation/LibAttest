# LibAttest CLI

The command-line wrapper, in its own crate (package and binary `attesttool`) in the workspace of the library. Build
and run it with `cargo build -p attesttool` / `cargo run -p attesttool -- ...` (or `--workspace`): the workspace has
no `default-members`, so a plain `cargo build` at the root builds only the library. The CLI always enables the
library's `allow_lenient_parsing` feature and decodes with `ParsingMode::Lenient`.

## Attester

`attesttool attest --sig-alg` accepts `mldsa44`, `mldsa65`, `mldsa87`,
`rsa2048`, `rsa3072`, `rsa4096`, `p224`, `p256`, `p384`, and `p521`.
RSA profiles use RSA-PSS with a hash that follows the modulus size (`rsa2048`
SHA-256, `rsa3072` SHA-384, `rsa4096` SHA-512); ECDSA profiles use the
curve-specific SHA-2 digest.

Signed Evidence is checked before it is written: `attest` decodes its own output with the library's Strict
`PkixEvidence::from_der` and fails, writing nothing, if that is rejected.

`--format` is `plain-json` (the default) or `pkix-evidence`, PKIX Key Attestation Evidence in the draft's CMS
envelope. That Evidence has exactly one signer, so there is at most one `--signer`. `attest create-ak --format
pkix-evidence` selects its AK certificate profile.

The output is raw DER by default. `-x` writes it as lowercase hex, `-b` as Base64, and
`-p` / `--pem` as PEM: one block labelled `EVIDENCE` (RFC 7468: 64-column lines, LF
line endings, a final newline). These three options exclude each other. Only signed
pkix-evidence Evidence has a PEM form, so `--pem` is an error with `--tbs-only` or with
plain JSON.

Private-key files are unencrypted PKCS#8 DER. ML-DSA imports also accept an
exact 32-byte raw seed for the selected parameter set; standalone raw expanded
ML-DSA keys are not accepted. `attesttool attest create-ak` writes PKCS#8 DER
to `ak.priv` and, when creating a test CA, `ca.priv`. Existing raw expanded
key files must be converted to RFC 9881 PKCS#8 or replaced.

## Verifier

```text
attesttool verify [-f pkix-evidence] [-i FILE]
  [--ca-certs FILE]... [--ak-cert FILE]... [--ak-key FILE]...
  [--ek-ca-certs FILE]... [--ek-cert FILE]... [--ek-key FILE]...
  [--at-time TIME] [--display | --display-no-verify] [-v]
```

- Input is read from stdin unless `-i FILE` is supplied. Its encoding is
  detected: PEM if it begins with `-----BEGIN ` (after any whitespace), otherwise
  hexadecimal if it decodes as hex, otherwise Base64 if it decodes as Base64,
  otherwise raw DER. Whitespace in hex or Base64 input is ignored. PEM must be
  exactly one block labelled `EVIDENCE` holding signed Evidence, with nothing
  but whitespace around it; any other label, several blocks, or an unsigned
  payload is an error (exit 2). `-v` names the detected
  encoding.
- `--ca-certs` is a bag of CA certificates (DER, PEM, or a PEM bundle) used
  for path building; each is accepted as a trust anchor. It may be repeated.
  Trust anchors are not inferred from the Evidence.
- `--ak-cert` supplies AK certificates (DER, PEM, or a PEM bundle) for a signer
  identified only by a key ID, which must be the certificate's Subject Key
  Identifier, and may be repeated. They
  are validated like a certificate in the Evidence. Without `--ca-certs` the
  validation still runs and is reported, but the result is untrusted (exit 1).
  That includes a self-signed AK certificate: to trust one, also pass it to
  `--ca-certs`.
- `--ak-key` pins a bare public key (DER `SubjectPublicKeyInfo` or PEM
  `PUBLIC KEY`; exactly one per file, certificates are rejected) that is
  trusted as given. It may be repeated. It finds a signer without a certificate
  only by a key ID derived from the key, which is what `attest` uses unless
  given `--key-id`.
- `--ek-ca-certs` (trust anchors), `--ek-cert` (certificates not in the Evidence,
  and intermediates) and `--ek-key` (pinned EK public keys) are the trust for
  countersignatures, apart from the AK's. They may be repeated. Countersignatures never affect the exit
  code: each one's status, EK identity and attributes are written to stderr, and
  the JSON report has them under `countersignatures`. Without any `--ek` option
  they are listed as not verified.
- `--at-time` sets the path-validation time (default: now). Accepted forms,
  tried in this order:

  | Form | Example | Notes |
  |---|---|---|
  | Unix seconds | `1794651240` | all digits |
  | Certificate time | `20261114101400Z`, `261114101400Z` | GeneralizedTime / UTCTime; the `Z` is required |
  | RFC 3339 / ISO 8601 | `2026-11-14T10:14:00Z`, `2026-11-14T11:14:00+01:00` | `T` or space separator, optional fractional seconds |
  | Date and time, no offset | `2026-11-14T10:14:00`, `2026-11-14 10:14` | read as UTC |
  | Date only | `2026-11-14` | midnight UTC |
  | RFC 2822 | `Sat, 14 Nov 2026 10:14:00 +0000` | as printed by `date -R` |

  Ambiguous forms such as `11/14/2026`, and times before 1970, are rejected
  with exit code 2.
- Evidence is decoded Lenient (there is no parsing mode option). Elements and claims that this tool does not
  recognize (and attributes) are accepted, and reported twice: as `Warning: ignored unrecognized ...`
  lines on stderr, and in the JSON report under `ignored`, with dotted OIDs. The report's `parsing_mode` says how the Evidence was decoded.
- The JSON report always goes to stdout, whether or not verification passes;
  diagnostics and optional progress go to stderr. It holds the verification
  `time` (Unix seconds), `signature` (the AK's: `status`, `status_msg`, `signer`,
  `trust_anchor`, ...), `countersignatures`, `parsing_mode` and `ignored`.
  `--display` prints it under `verification`, beside `format` and `evidence`.
- Exit code `0` means verified, `1` means verification failed, and `2` means
  usage or input error.
- What `--display-no-verify` shows has not been verified, and must not be relied
  on. For PKIX Evidence it says so: a warning on stderr, and `"verified": false`
  in the document. `--display` shows `"verified": true` under `evidence` only for
  Evidence that passed.

### Example

```bash
attesttool attest create-ak --create-test-ca --format pkix-evidence
attesttool attest --sim hsm-sim --format pkix-evidence --cert-chain-file ca.crt > evidence.der
attesttool verify --ca-certs ca.crt -i evidence.der
```

### TODO -- missing features

Config file.
One of the missing features is that we can produce Evidence whose signer has a `--key-id` of our own choosing and no certificate, but we can't verify it because we don't have a mechanism to look up a key by key ID (the API exposes a callback handler, but it's not wired through the CLI). A config file is the right place for that.

## Endorser

```text
attesttool countersign --ek-key FILE (--ek-cert-file FILE | --sig-alg ALG) [-i FILE]
  [--key-id HEX] [--cert-chain-file FILE]... [--attr OID=HEX]... [-x | -b | -p]
```

Adds a countersignature, made with an Endorsement Key, to signed pkix-evidence Evidence; countersignatures already
there are kept. The input's encoding is detected as for `verify`, and the output has the same encoding unless `-x`,
`-b` or `-p` is given. The input is decoded Strict. Nothing is verified. `--cert-chain-file` needs `--ek-cert-file`.
Errors exit with `1` (`2` for command-line usage errors). See [docs/cli_examples.md](../docs/cli_examples.md).

## Shell tests

`cli/tests/test_*.sh` exercise the binary end to end. `test_pkix_round_trip.sh`
attests every file in `cli/sample_claims` under a fresh test CA, once per
signing algorithm. It then checks that `attesttool verify` accepts the Evidence,
and that it rejects tampered Evidence, a wrong or missing trust anchor, and
malformed input. Run all of them, building first, with:

```
$ cli/tests/test_all.sh
```

Set `ATTESTTOOL` to test another binary (nothing is built). Set
`ATTESTTOOL_SLOW_TESTS=1` to include the RSA-3072/4096 round trips.