## Generate and verify PkixAttest Evidence

Create a local test CA and attestation-key certificate, then sign simulator
Evidence and verify it against the CA:

```bash
attesttool attest create-ak --create-test-ca --pkix-attest
attesttool attest --sim hsm-sim --format pkix-attest --cert-chain-file ca.crt > evidence.der
attesttool verify --format pkix-attest --ca-certs ca.crt -i evidence.der
```

Each signer's public key is also named in the signed Evidence by a `transaction` `ak-spki` claim, which
`attest` adds automatically (one per signer, so two signers give two claims). Every signer must have
a different key. Every private key file is read once.

The verifier reads stdin by default, so the final command can also be piped:

```bash
attesttool attest --sim hsm-sim --format pkix-attest --cert-chain-file ca.crt \
  | attesttool verify --ca-certs ca.crt
```

The input encoding is detected: input that begins with `-----BEGIN ` (after any whitespace) is PEM,
otherwise input that decodes as hexadecimal is hex, otherwise input that decodes as Base64 is Base64,
otherwise it is raw DER, so the output of `attest -x`, `attest -b` or `attest -p` can be verified as is. The JSON report
is always written to stdout; exit code `0` means verified and `1` means
verification failed. Usage or input errors return `2`.

## Signers without a certificate in the Evidence

When the Evidence identifies its signer only by a key ID or a bare public key,
supply the AK certificate out of band with `--ak-cert`. It is validated like a
certificate in the Evidence, so it must chain to `--ca-certs`. A self-signed AK
certificate is no exception: to trust one, pass it to `--ca-certs` as well.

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
## Producing unsigned (to-be-signed) PkixAttest Evidence

`--tbs-only` skips the signing step and outputs the `TbsEvidence` structure that would have
been signed. It needs no key or certificate, so it is useful for debugging, or for handing to
an external signing service. Any key or certificate options are ignored:

```bash
# From the simulator
attesttool attest --sim hsm-sim --format pkix-attest --tbs-only > tbs.der

# From a claims file; -b writes Base64 instead of raw DER
attesttool attest --format pkix-attest --tbs-only -b \
  --in-file cli/sample_claims/pkixattest/single_key_attestation.json
```

Unsigned Evidence has no signatures, so it cannot be verified, but it can be displayed (see
[Inspecting Evidence without verifying](#inspecting-evidence-without-verifying)).

## Verifying with the format sniffer, or with an explicit format

Without `--format`, `verify` sniffs the format of the input: signed PkixAttest Evidence,
unsigned PkixAttest `TbsEvidence`, or plain JSON. A PEM block is unwrapped first, and holds signed Evidence only.
With `--format`, the input must be in exactly
that format, and anything else is an error (exit `2`).

```bash
# Setup: a test CA and AK certificate, and some signed Evidence
attesttool attest create-ak --create-test-ca --pkix-attest
attesttool attest --sim hsm-sim --format pkix-attest --cert-chain-file ca.crt > evidence.der

# Sniffed: the format is detected from the data
attesttool verify --ca-certs ca.crt -i evidence.der                          # exit 0

# Explicit: the data must be PkixAttest
attesttool verify --format pkix-attest --ca-certs ca.crt -i evidence.der     # exit 0
```

## Inspecting Evidence without verifying

`--display-no-verify` prints the detected format and the entire Evidence as JSON, and does
not verify anything. It works for any recognized format, including unsigned `TbsEvidence`. The
trust options (`--ca-certs`, `--ak-cert`, `--ak-key`, `--at-time`) are not accepted with it.

```bash
attesttool verify --display-no-verify -i tbs.der                  # sniffed
attesttool verify --display-no-verify --format pkix-attest -i tbs.der   # explicit
```

```json
{
  "evidence": {
    "platform": { "hwmodel": "QXR0ZXN0VG9vbCBIU00gU2ltdWxhdG9y", "swname": "libattest 0.1.0" },
    "transaction": { "timestamp": 1795315329 }
  },
  "format": { "name": "PkixAttest", "description": "..." }
}
```

Binary claims such as `hwmodel` are shown as Base64. For signed Evidence the claims appear
under `"TbsEvidence"`, followed by the signature blocks:

```bash
attesttool verify --display-no-verify -i evidence.der    # "TbsEvidence", "signatures", ...
```

`--display` is the full `verify`, with the same trust options and the same exit codes (`0`
verified, `1` verification failed), but it prints one JSON document with the format, the
entire Evidence, and the verification report instead of just the report. Only signed
PkixAttest Evidence is accepted. `--display` and `--display-no-verify` cannot be combined.

```bash
attesttool verify --display --ca-certs ca.crt -i evidence.der
#   { "evidence": {...}, "format": {...}, "verification": { "success": true, "signatures": [...] } }
```

## Key purposes

A key element's `key_purpose` claim lists what the key may be used for. In structured JSON it is a
list of the key capability names from draft-ietf-rats-pkix-key-attestation-08 (Table 3): `encrypt`,
`decrypt`, `wrap`, `unwrap`, `sign`, `sign-recover`, `verify`, `verify-recover`, `derive`,
`decapsulate` and `encapsulate`. Names are matched without regard to case, and the draft's ASN.1
names (`id-evidence-key-capability-sign`) are accepted too:

```json
{
  "key": [
    { "key_identifier": "17", "key_purpose": ["sign"], "key_spki": "..." },
    { "key_identifier": "18", "key_purpose": ["encrypt", "decrypt"], "key_spki": "..." }
  ]
}
```

The draft lets third parties define purposes of their own, so a dotted OID is also accepted (for
example `"1.2.3.4"`). The Evidence carries every purpose as an OID. When it is displayed, the
draft's capabilities are shown by name and any other OID stays dotted:

```bash
attesttool attest --format pkix-attest --in-file cli/sample_claims/pkixattest/multi_key_attestation.json > keys.der
attesttool verify --display-no-verify -i keys.der   # "key_purpose": ["sign"], ["encrypt", "decrypt"], ...
```

An unknown name is an error rather than being guessed at, and PKCS#11 attribute names such as
`CKA_SIGN` are not accepted.

## PKIX Evidence in a CMS envelope

`--format pkix-attest-cms` is the draft's CMS form: a CMS `SignedData` with exactly one signature by an Attestation
Key (AK), which Endorsers may countersign with an Endorsement Key (EK). Create a test CA and AK certificate, sign,
and verify:

```bash
attesttool attest create-ak --create-test-ca --format pkix-attest-cms --force
attesttool attest --sim hsm-sim --format pkix-attest-cms --cert-chain-file ca.crt > evidence.der
attesttool verify --ca-certs ca.crt -i evidence.der                                  # exit 0, format sniffed
attesttool verify --format pkix-attest-cms --ca-certs ca.crt -i evidence.der -v      # -v shows the signer's ID
```

`-p` writes PEM, which `verify` accepts as is:

```bash
attesttool attest --format pkix-attest-cms -p --cert-chain-file ca.crt \
  --in-file cli/sample_claims/pkixattest/single_key_attestation.json \
  | attesttool verify --ca-certs ca.crt
```

`--tbs-only` writes the unsigned `PkixEvidence` payload. Name the format when displaying it, since the payload alone
may look the same as that of `pkix-attest`:

```bash
attesttool attest --sim hsm-sim --format pkix-attest-cms --tbs-only > payload.der
attesttool verify --display-no-verify --format pkix-attest-cms -i payload.der
```

`--display-no-verify` shows claims that **have not been verified**: it warns on stderr, and the document says
`"verified": false`. `--display` verifies, and shows the Evidence as verified only if it passes:

```bash
attesttool verify --display-no-verify -i evidence.der          # "evidence": { "verified": false, ... }
attesttool verify --display --ca-certs ca.crt -i evidence.der  # "evidence": { "verified": true, ... }
```

### A signer without a certificate

Without a certificate the signer is named by a key ID derived from its key, and `--ak-key` pins the public key. A
`--key-id` of your own choosing cannot be matched with `--ak-key`.

```bash
# The AK's public key, taken from its certificate; any DER or PEM "PUBLIC KEY" will do.
openssl x509 -inform DER -in ak.crt -pubkey -noout > ak.pub.pem
attesttool attest --sim hsm-sim --format pkix-attest-cms --ak-key ak.priv --sig-alg mldsa44 > bare.der
attesttool verify --ak-key ak.pub.pem -i bare.der
```

With CMS Evidence, `--ak-key`, `--ak-cert` and `--ca-certs` may be combined, so one set of options serves certified and
uncertified signers.

### Countersignatures

An Endorser countersigns with its EK. Here the Endorser has a test CA of its own:

```bash
mkdir -p ek && (cd ek && attesttool attest create-ak --create-test-ca --pkix-attest --sig-alg p256 --ak-dn "CN=Endorser" --force)

# Verify first, then endorse: `countersign` itself verifies nothing.
attesttool verify --ca-certs ca.crt -i evidence.der > /dev/null \
  && attesttool countersign -i evidence.der --ek-key ek/ak.priv --ek-cert-file ek/ak.crt \
       --cert-chain-file ek/ca.crt --attr 1.3.6.1.4.1.32473.1=0c026869 > endorsed.der
```

`--attr OID=HEX` adds a signed attribute, here the UTF8String "hi" under a documentation OID. Run `countersign` once
for each Endorser. The output has the input's encoding, unless `-x`, `-b` or `-p` is given.

```bash
# A second Endorser, with a bare key, adds its countersignature; the output is PEM.
mkdir -p ek2 && (cd ek2 && attesttool attest create-ak --create-test-ca --pkix-attest --sig-alg p256 --force)
attesttool countersign -i endorsed.der --ek-key ek2/ak.priv --sig-alg p256 -p > endorsed-twice.pem
openssl x509 -inform DER -in ek2/ak.crt -pubkey -noout > ek2.pub.pem

# EK trust: --ek-ca-certs (trust anchors), --ek-key (pinned keys), --ek-cert (certificates not in the Evidence).
attesttool verify --ca-certs ca.crt --ek-ca-certs ek/ca.crt --ek-key ek2.pub.pem -i endorsed-twice.pem
```

Each countersignature's status, EK identity and attributes are written to stderr, and the report has them under
`countersignatures`. **They never change the exit code**: which countersignatures to require is your policy, to apply
to the report. Without any `--ek` option they are listed as not verified, and what they say is not to be believed.
