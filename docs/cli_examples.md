## Generate and verify PkixAttest Evidence

Create a local test CA and attestation-key certificate, then sign simulator
Evidence and verify it against the CA:

```bash
attesttool attest create-ak --create-test-ca --pkix-attest
attesttool attest --sim hsm-sim --format pkix-attest --cert-chain-file ca.crt > evidence.der
attesttool verify --format pkix-attest --ca-certs ca.crt -i evidence.der
```

The verifier reads stdin by default, so the final command can also be piped:

```bash
attesttool attest --sim hsm-sim --format pkix-attest --cert-chain-file ca.crt \
  | attesttool verify --ca-certs ca.crt
```

The input encoding is detected: input that decodes as hexadecimal is hex,
otherwise input that decodes as Base64 is Base64, otherwise it is raw DER, so
the output of `attest -x` or `attest -b` can be verified as is. The JSON report
is always written to stdout; exit code `0` means verified and `1` means
verification failed. Usage or input errors return `2`.

## Signers without a certificate in the Evidence

When the Evidence identifies its signer only by a key ID or a bare public key,
supply the AK certificate out of band with `--ak-cert`. It is validated like a
certificate in the Evidence, so it must chain to `--ca-certs` (or be
self-signed):

```bash
attesttool attest --sim hsm-sim --format pkix-attest --ak-key ak.priv --sig-alg mldsa44 \
  --key-id deadbeef > keyid.der
attesttool verify --ak-cert ak.crt --ca-certs ca.crt -i keyid.der   # exit 0
attesttool verify --ak-cert ak.crt -i keyid.der                     # exit 1: untrusted
```

Alternatively, pin the bare AK public key (DER `SubjectPublicKeyInfo` or PEM
`PUBLIC KEY`) with `--ak-key`. It is trusted as given and cannot be combined
with `--ak-cert` or `--ca-certs`:

```bash
attesttool verify --ak-key ak.pub.pem -i keyid.der
```