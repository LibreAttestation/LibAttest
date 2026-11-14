# LibAttest CLI

This module holds the command-line wrapper.

## Attester

`attesttool attest --sig-alg` accepts `mldsa44`, `mldsa65`, `mldsa87`,
`rsa2048`, `rsa3072`, `rsa4096`, `p224`, `p256`, `p384`, and `p521`.
RSA profiles use RSA-PSS with SHA-256; ECDSA profiles use the curve-specific
SHA-2 digest described in `src/crypto/implementation_plan.md`.

Private-key files are unencrypted PKCS#8 DER. ML-DSA imports also accept an
exact 32-byte raw seed for the selected parameter set; standalone raw expanded
ML-DSA keys are not accepted. `attesttool attest create-ak` writes PKCS#8 DER
to `ak.priv` and, when creating a test CA, `ca.priv`. Existing raw expanded
key files must be converted to RFC 9881 PKCS#8 or replaced.

```
$ attesttool att
```

## Presenter

```
$ attesttool pres
```


## Verifier

```
$ attesttool ver
```

## Shell tests

`src/cli/tests/test_*.sh` exercise the binary end to end. `test_pkix_round_trip.sh`
attests every file in `src/cli/sample_claims` under a fresh test CA, once per
signing algorithm. It then checks that `attesttool verify` accepts the Evidence,
and that it rejects tampered Evidence, a wrong or missing trust anchor, and
malformed input. Run all of them, building first, with:

```
$ src/cli/tests/test_all.sh
```

Set `ATTESTTOOL` to test another binary (nothing is built). Set
`ATTESTTOOL_SLOW_TESTS=1` to include the RSA-3072/4096 round trips.