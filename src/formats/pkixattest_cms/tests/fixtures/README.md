# Test fixtures

A small test-only PKI for the `pkixattest_cms` tests. The files are checked in so that no test generates keys or
certificates. **Regenerating them is a deliberate act.** The private keys are for tests only.

```
root.crt -> int.crt -> ak-ecdsa, ak-mldsa44, ak-rsapss, ak-ed25519, ak-no-eku, countersigner
ak-ecdsa-selfsigned.crt                      a second, self-signed certificate for ak-ecdsa.key, with the same Subject
                                             Key Identifier, which chains to no trust anchor
uncertified-ak.key / uncertified-ak.spki     an AK with no certificate (ECDSA P-256)
ak-rsa3072.key, ak-rsa4096.key               RSA AKs with no certificate, for the hash that follows the modulus size
```

Certificates are PEM. Keys (PKCS#8) and the SPKI are PEM too. The CA private keys are not kept.

`ak-ed25519` has an algorithm that LibAttest does not implement, `ak-no-eku` lacks `id-kp-attestationKey`, and
`countersigner` is not an AK (no attestation EKU).

## Commands

Made with OpenSSL 4.0.4, in this directory:

```sh
EKU=1.3.6.1.4.1.32473.100.9999          # the placeholder id-kp-attestationKey
DAYS=36500                               # 100 years, so that tests don't expire
work=$(mktemp -d)

ec()  { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1"; }

# Root and intermediate CA
ec "$work/root.key"
openssl req -new -x509 -key "$work/root.key" -subj "/CN=Test Root CA" -days $DAYS -sha256 -out root.crt \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"

printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > "$work/ca.ext"
ec "$work/int.key"
openssl req -new -key "$work/int.key" -subj "/CN=Test Intermediate CA" -out "$work/int.csr"
openssl x509 -req -in "$work/int.csr" -CA root.crt -CAkey "$work/root.key" -days $DAYS -sha256 \
    -extfile "$work/ca.ext" -out int.crt

# Leaf certificates: leaf NAME SUBJECT EXTENSION-FILE, from NAME.key
printf 'keyUsage=critical,digitalSignature\nextendedKeyUsage=critical,%s\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' $EKU > "$work/ak.ext"
printf 'keyUsage=critical,digitalSignature\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > "$work/no-eku.ext"
leaf() {
    openssl req -new -key "$1.key" -subj "$2" -out "$work/$1.csr"
    openssl x509 -req -in "$work/$1.csr" -CA int.crt -CAkey "$work/int.key" -days $DAYS -sha256 \
        -extfile "$3" -out "$1.crt"
}

ec ak-ecdsa.key
openssl genpkey -algorithm ML-DSA-44 -out ak-mldsa44.key
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out ak-rsapss.key
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out ak-rsa3072.key
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out ak-rsa4096.key
openssl genpkey -algorithm ED25519 -out ak-ed25519.key
ec ak-no-eku.key
ec countersigner.key

for name in ak-ecdsa ak-mldsa44 ak-rsapss ak-ed25519; do leaf $name "/CN=Test Attester" "$work/ak.ext"; done
leaf ak-no-eku "/CN=Test Attester" "$work/no-eku.ext"
leaf countersigner "/CN=Test Endorser" "$work/no-eku.ext"

ec uncertified-ak.key
openssl pkey -in uncertified-ak.key -pubout -out uncertified-ak.spki

rm -r "$work"
```

Three self-signed certificates for `countersigner.key` were added for the countersignature tests:

```
countersigner-selfsigned.crt   a second certificate with countersigner.crt's Subject Key Identifier
countersigner-no-ds.crt        the same, without the digitalSignature key usage
countersigner-no-ski.crt       with digitalSignature, without a Subject Key Identifier
```

```sh
endorser() {                             # endorser FILE KEY-USAGE EXTENSION...
    openssl req -new -x509 -key countersigner.key -subj "/CN=Test Endorser" -days 36500 -sha256 -out "$1" \
        -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,$2" "${@:3}"
}
endorser countersigner-selfsigned.crt digitalSignature -addext "subjectKeyIdentifier=hash"
endorser countersigner-no-ds.crt keyAgreement -addext "subjectKeyIdentifier=hash"
endorser countersigner-no-ski.crt digitalSignature -addext "subjectKeyIdentifier=none" \
    -addext "authorityKeyIdentifier=none"
```

`ak-ecdsa-selfsigned.crt` was added later, from the existing `ak-ecdsa.key`:

```sh
openssl req -new -x509 -key ak-ecdsa.key -subj "/CN=Test Attester" -days 36500 -sha256 -out ak-ecdsa-selfsigned.crt \
    -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,digitalSignature" \
    -addext "extendedKeyUsage=critical,1.3.6.1.4.1.32473.100.9999" -addext "subjectKeyIdentifier=hash"
```
