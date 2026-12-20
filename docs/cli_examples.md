# PKIX Evidence

`--format pkix-evidence` is PKIX Key Attestation Evidence: a CMS `SignedData` with exactly one signature by an
Attestation Key (AK), which Endorsers may [countersign](#countersignatures) with an Endorsement Key (EK).

Create a local test CA and attestation-key certificate, then sign the sample
claims and verify it against the CA:

```bash
attesttool attest create-ak --create-test-ca --format pkix-evidence
attesttool attest --format pkix-evidence -i cli/sample_claims/pkixevidence/single_key_attestation.json --cert-chain-file ca.crt > evidence.der

# Verify the cryptographic signature and return a verification report
cat evidence.der| attesttool verify --format pkix-evidence --ca-certs ca.crt

# --display returns a full json representation of the decoded evidence
cat evidence.der| attesttool verify --format pkix-evidence --ca-certs ca.crt --display
```

As with all `attesttool` commands, the verifier reads stdin by default, so the final command can also be piped:

```bash
attesttool attest --format pkix-evidence -i cli/sample_claims/pkixevidence/single_key_attestation.json --cert-chain-file ca.crt \
  | attesttool verify --ca-certs ca.crt
```

Or read from a file:

```bash
attesttool verify --ca-certs ca.crt -i evidence.der
```

`-p` writes PEM:

```bash
attesttool attest --format pkix-evidence -p --cert-chain-file ca.crt \
  -i cli/sample_claims/pkixevidence/single_key_attestation.json \
  | attesttool verify --ca-certs ca.crt
```
Notice that `attesttool verify` automatically detects and decodes the PEM wrapper.
So the output of `attest -x`, `attest -b` or `attest -p` can be verified as is. The JSON report
is always written to stdout; exit code `0` means signature verified and `1` means
verification failed. Usage or input errors return `2`.

## Signers without a certificate in the Evidence

Evidence signed without `--ak-cert-file` identifies its signer only by a key ID. By default the key ID is derived
from the AK's public key, and `--ak-key` pins that key (DER `SubjectPublicKeyInfo` or PEM `PUBLIC KEY`), which is
trusted as given:

```bash
# The AK's public key, taken from its certificate; any DER or PEM "PUBLIC KEY" will do.
openssl x509 -inform DER -in ak.crt -pubkey -noout > ak.pub.pem
attesttool attest --format pkix-evidence -i cli/sample_claims/pkixevidence/single_key_attestation.json --ak-key ak.priv --sig-alg mldsa44 > bare.der
attesttool verify --ak-key ak.pub.pem -i bare.der
```

To supply the AK certificate out of band with `--ak-cert` instead, the key ID must be the certificate's Subject Key
Identifier, so give it with `--key-id`. The certificate is validated like a certificate in the Evidence, so it must
chain to `--ca-certs`. A self-signed AK certificate is no exception: to trust one, pass it to `--ca-certs` as well.

```bash
ski=$(openssl x509 -inform DER -in ak.crt -noout -ext subjectKeyIdentifier | sed -n 2p | tr -d ' :')
attesttool attest --format pkix-evidence -i cli/sample_claims/pkixevidence/single_key_attestation.json --ak-key ak.priv --sig-alg mldsa44 \
  --key-id "$ski" > keyid.der
attesttool verify --ak-cert ak.crt --ca-certs ca.crt -i keyid.der   # exit 0
attesttool verify --ak-cert ak.crt -i keyid.der                     # exit 1: untrusted
```

`--ak-key`, `--ak-cert` and `--ca-certs` may be combined, so one set of options serves certified and uncertified
signers. `--ak-key` finds a signer only by a key ID derived from the key: a `--key-id` of your own choosing cannot be
matched from the command line.

## Producing unsigned (to-be-signed) PKIX Evidence

`--tbs-only` skips the signing step and outputs the `PkixEvidence` payload that would have
been signed. It needs no key or certificate, so it is useful for debugging, or for handing to
an external signing service. Any key or certificate options are ignored:

```bash
attesttool attest --format pkix-evidence --tbs-only \
  --in-file cli/sample_claims/pkixevidence/single_key_attestation.json > tbs.der

# -b writes Base64 instead of raw DER
attesttool attest --format pkix-evidence --tbs-only -b \
  --in-file cli/sample_claims/pkixevidence/single_key_attestation.json
```

Unsigned Evidence has no signatures, so it cannot be verified, but it can be displayed (see
[Inspecting Evidence without verifying](#inspecting-evidence-without-verifying)).

## Verifying with the format sniffer, or with an explicit format

Without `--format`, `verify` sniffs the format of the input: signed PKIX Evidence,
or the unsigned `PkixEvidence` payload. A PEM block is unwrapped first, and holds signed Evidence only.
With `--format`, the input must be in exactly
that format, and anything else is an error (exit `2`).

```bash
# Setup: a test CA and AK certificate, and some signed Evidence
attesttool attest create-ak --create-test-ca --format pkix-evidence --force
attesttool attest --format pkix-evidence -i cli/sample_claims/pkixevidence/single_key_attestation.json --cert-chain-file ca.crt > evidence.der

# Sniffed: the format is detected from the data
attesttool verify --ca-certs ca.crt -i evidence.der                          # exit 0

# Explicit: the data must be pkix-evidence
attesttool verify --format pkix-evidence --ca-certs ca.crt -i evidence.der     # exit 0
```

## Inspecting Evidence without verifying

`--display-no-verify` prints the detected format and the entire Evidence as JSON, and does
not verify anything. It works for any recognized format, including an unsigned payload. The
trust options (`--ca-certs`, `--ak-cert`, `--ak-key`, the `--ek` options and `--at-time`) are not accepted with it.
What it shows **has not been verified**: it warns on stderr, and the document says `"verified": false`.

```bash
attesttool verify --display-no-verify -i tbs.der                  # sniffed
attesttool verify --display-no-verify --format pkix-evidence -i tbs.der   # explicit
```

```json
{
  "evidence": {
    "platform": { "hwmodel": "QXR0ZXN0VG9vbCBIU00gU2ltdWxhdG9y", "swname": "attesttool 0.1.0" },
    "transaction": { "timestamp": 1795315329 }
  },
  "format": { "name": "PkixEvidence", "description": "..." },
  "verified": false
}
```

Binary claims such as `hwmodel` are shown as Base64. For signed Evidence the claims appear
under `"PkixEvidence"`, beside `"signerInfo"`, the certificates and `"verified": false`:

```bash
attesttool verify --display-no-verify -i evidence.der    # "evidence": { "verified": false, "PkixEvidence", ... }
```

`--display` is the full `verify`, with the same trust options and the same exit codes (`0`
verified, `1` verification failed), but it prints one JSON document with the format, the
entire Evidence, and the verification report instead of just the report. Only signed
PKIX Evidence is accepted, and it is shown with `"verified": true` only if it passes. `--display` and `--display-no-verify` cannot be combined.

```bash
attesttool verify --display --ca-certs ca.crt -i evidence.der
#   { "evidence": { "verified": true, ... }, "format": {...}, "verification": { "verification_time": ..., "signature": { "status": "ok", ... }, ... } }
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
attesttool attest --format pkix-evidence --in-file cli/sample_claims/pkixevidence/multi_key_attestation.json > keys.der
attesttool verify --display-no-verify -i keys.der   # "key_purpose": ["sign"], ["encrypt", "decrypt"], ...
```

An unknown name is an error rather than being guessed at, and PKCS#11 attribute names such as
`CKA_SIGN` are not accepted.

## Countersignatures

An Endorser countersigns with its EK. Here the Endorser has a test CA of its own:

```bash
mkdir -p ek && (cd ek && attesttool attest create-ak --create-test-ca --format pkix-evidence --sig-alg p256 --ak-dn "CN=Endorser" --force)

# Verify first to ensure that the evidence you're counter-signing is correct and trusted, then endorse: `countersign` itself verifies nothing.
attesttool verify --ca-certs ca.crt -i evidence.der > /dev/null \
  && attesttool countersign -i evidence.der --ek-key ek/ak.priv --ek-cert-file ek/ak.crt \
       --cert-chain-file ek/ca.crt --attr 1.3.6.1.4.1.32473.1=0c026869 > endorsed.der
```

`--attr OID=HEX` adds a signed attribute, here the UTF8String "hi" under a documentation OID. Run `countersign` once
for each Endorser. The output has the input's encoding, unless `-x`, `-b` or `-p` is given.

```bash
# A second Endorser, with a bare key, adds its countersignature; the output is PEM.
mkdir -p ek2 && (cd ek2 && attesttool attest create-ak --create-test-ca --format pkix-evidence --sig-alg p256 --force)
attesttool countersign -i endorsed.der --ek-key ek2/ak.priv --sig-alg p256 -p > endorsed-twice.pem
openssl x509 -inform DER -in ek2/ak.crt -pubkey -noout > ek2.pub.pem

# EK trust: --ek-ca-certs (trust anchors), --ek-key (pinned keys), --ek-cert (certificates not in the Evidence).
attesttool verify --ca-certs ca.crt --ek-ca-certs ek/ca.crt --ek-key ek2.pub.pem -i endorsed-twice.pem
```

Each countersignature's status, EK identity and attributes are written to stderr, and the report has them under
`countersignatures`. **They never change the exit code**: which countersignatures to require is your policy, to apply
to the report. Without any `--ek` option they are listed as not verified, and what they say is not to be believed.
