# LibAttest Verifier

The verifier currently supports PkixAttest Evidence only. It checks canonical
DER structure, signatures, signer identity, AK certificate usage, and trust
paths. It does not evaluate nonce or claim appraisal policies and does not
perform CRL/OCSP revocation checking.

## CLI

```text
attesttool verify [-f pkix-attest] [-i FILE]
  [[--ca-certs FILE]... [--ak-cert FILE]... | [--ak-key FILE]...]
  [--at-time TIME] [-v]
```

- Input is read from stdin unless `-i FILE` is supplied. Its encoding is
  detected: hexadecimal if it decodes as hex, otherwise Base64 if it decodes as
  Base64, otherwise raw DER. Whitespace in hex or Base64 input is ignored.
- `--ca-certs` is a bag of CA certificates (DER, PEM, or a PEM bundle) used
  for path building; each is accepted as a trust anchor. It may be repeated.
  Trust anchors are not inferred from the Evidence.
- `--ak-cert` supplies AK certificates (DER, PEM, or a PEM bundle) for signers
  identified only by a `keyId` or a bare public key, and may be repeated. They
  are validated like a certificate in the Evidence. Without `--ca-certs` the
  validation still runs and is reported, but the result is untrusted (exit 1)
  unless the AK certificate is self-signed.
- `--ak-key` pins a bare public key (DER `SubjectPublicKeyInfo` or PEM
  `PUBLIC KEY`; exactly one per file, certificates are rejected) that is
  trusted as given. It may be repeated, and cannot be combined with `--ak-cert`
  or `--ca-certs` (exit 2).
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
- The JSON report always goes to stdout; diagnostics and optional progress go
  to stderr.
- Exit code `0` means verified, `1` means verification failed, and `2` means
  usage or input error.

## Example

```bash
attesttool attest create-ak --create-test-ca --pkix-attest
attesttool attest --sim hsm-sim --format pkix-attest --cert-chain-file ca.crt > evidence.der
attesttool verify --ca-certs ca.crt -i evidence.der
```

The `id-kp-attestationKey` OID remains a provisional placeholder until the
draft assigns its final value; this currently limits interoperability.

