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