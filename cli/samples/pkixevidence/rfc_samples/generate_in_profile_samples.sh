#!/usr/bin/env bash
# Generates the in-profile PKIX Evidence samples for the RFC draft, with attesttool and openssl.
#
#   cli/samples/pkixevidence/rfc_samples/generate_in_profile_samples.sh [OUT_DIR]
#
# OUT_DIR defaults to target/rfc_samples under the repository root, and is created if needed. The
# script leaves every key and certificate it makes on disk beside the samples, so that the samples
# can be verified and explained; it refuses to overwrite an OUT_DIR that already holds output, so
# remove it first. The keys are for samples only, and are not secret.
#
# Everything the script writes for the draft is PEM: the CA, the certificates, the private keys
# (PKCS#8) and the Evidence. attesttool's own working files, which are DER, are in OUT_DIR/work.
# Every certificate is valid for 10 years. Certificates are made by openssl, from CSRs that
# attesttool wrote; the CA is made by openssl.
#
# Samples (the claims are in this directory):
#   1  single_key_attestation.pem   one Platform Element and one Key Element
#   2  multi_key_attestation.pem    one Platform Element and two Key Elements
#   3  countersigned_attestation.pem  sample 1, countersigned by an EK
#
# The out-of-profile samples are made by generate_out_of_profile_samples.rs, from the AK and the CA
# that this script leaves in OUT_DIR, so run this script first.
#
# Set ATTESTTOOL to use another binary than target/debug/attesttool, and OPENSSL likewise.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../../../.." && pwd)"
# The claims files are in the directory above this one.
CLAIMS_DIR="$(cd "$HERE/.." && pwd)"
ATTESTTOOL="${ATTESTTOOL:-$REPO_ROOT/target/debug/attesttool}"
OPENSSL="${OPENSSL:-openssl}"
OUT="${1:-$REPO_ROOT/target/rfc_samples}"
DAYS=3650
# The algorithm of the CA and the AK. OpenSSL names it differently from attesttool.
SIG_ALG=mldsa44
OPENSSL_ALG=ML-DSA-44

if [ ! -x "$ATTESTTOOL" ]; then
    echo "attesttool not found at $ATTESTTOOL -- run \`cargo build\` first" >&2
    exit 2
fi
if [ -e "$OUT/ca.crt" ]; then
    echo "$OUT already holds samples; remove it first" >&2
    exit 2
fi
mkdir -p "$OUT/work"
OUT="$(cd "$OUT" && pwd)"
WORK="$OUT/work"

# ---- keys and certificates -----------------------------------------------------------------

# The CA: a self-signed certificate, made by openssl. Writes ca.key and ca.crt, as PEM.
make_ca() {
    "$OPENSSL" genpkey -algorithm "$OPENSSL_ALG" -out "$OUT/ca.key"
    "$OPENSSL" req -x509 -new -key "$OUT/ca.key" -subj "/CN=Sample CA -- DO NOT TRUST" -days "$DAYS" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -addext "subjectKeyIdentifier=hash" -out "$OUT/ca.crt"
}

# The AK: attesttool writes its private key and a CSR with the extensions of an AK certificate, and
# openssl has the CA issue the certificate from it. Writes ak.key and ak.crt as PEM, and
# work/ak.priv (DER, which attesttool takes) and work/ak.csr.
make_ak() {
    (cd "$WORK" && "$ATTESTTOOL" attest create-ak --format pkix-evidence --sig-alg "$SIG_ALG" \
        --ak-dn "CN=Sample Attestation Key" --force)
    "$OPENSSL" pkey -inform DER -in "$WORK/ak.priv" -outform PEM -out "$OUT/ak.key"
    issue_certificate "$WORK/ak.csr" "$OUT/ak.crt"
}

# The EK of an Endorser: attesttool writes its private key and a CSR, and the CA issues the
# certificate. An EK certificate needs the digitalSignature key usage, and nothing else, so the
# extensions come from here and not from the CSR. Writes ek.key and ek.crt as PEM, and work/ek.priv
# (DER) and work/ek.csr.
make_ek() {
    (cd "$WORK" && "$ATTESTTOOL" endorse create-ek --sig-alg "$SIG_ALG" --ek-dn "CN=Sample Endorsement Key" --force)
    "$OPENSSL" pkey -inform DER -in "$WORK/ek.priv" -outform PEM -out "$OUT/ek.key"
    printf 'keyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\nsubjectKeyIdentifier=hash\n' \
        > "$WORK/ek-ext.cnf"
    "$OPENSSL" x509 -req -inform DER -in "$WORK/ek.csr" -CA "$OUT/ca.crt" -CAkey "$OUT/ca.key" -CAcreateserial \
        -CAserial "$WORK/ca.srl" -days "$DAYS" -extfile "$WORK/ek-ext.cnf" -out "$OUT/ek.crt"
}

# Has the CA issue a certificate for a DER CSR, copying its extensions. $1: the CSR, $2: the
# certificate to write, as PEM.
issue_certificate() {
    "$OPENSSL" x509 -req -inform DER -in "$1" -CA "$OUT/ca.crt" -CAkey "$OUT/ca.key" -CAcreateserial \
        -CAserial "$WORK/ca.srl" -days "$DAYS" -copy_extensions copy -out "$2"
}

# ---- samples ---------------------------------------------------------------------------------

# Signs the claims in $2 with the AK, and writes the Evidence as PEM to $1. The Evidence carries the
# AK's certificate, which chains to ca.crt. Further arguments are given to `attest`.
attest() {
    local out=$1 claims=$2
    shift 2
    echo "Writing $out"
    "$ATTESTTOOL" attest --format pkix-evidence --pem -i "$CLAIMS_DIR/$claims" --ak-key "$WORK/ak.priv" \
        --ak-cert-file "$OUT/ak.crt" "$@" > "$out"
}

# Checks that a sample verifies against the CA, so that no sample is published that does not.
# Further arguments are given to `verify`.
check() {
    local sample=$1
    shift
    "$ATTESTTOOL" verify --ca-certs "$OUT/ca.crt" "$@" -i "$sample" > /dev/null
}

# Sample 1: a basic single-key attestation, one Platform Element and one Key Element.
sample_1() {
    attest "$OUT/single_key_attestation.pem" single_key_attestation.json
    check "$OUT/single_key_attestation.pem"
}

# Sample 2: a multi-key attestation, one Platform Element and two Key Elements.
sample_2() {
    attest "$OUT/multi_key_attestation.pem" multi_key_attestation.json
    check "$OUT/multi_key_attestation.pem"
}

# Sample 3: sample 1, countersigned by an EK. The EK's certificate is from the same CA as the AK's,
# so ca.crt is the trust anchor of both signatures. The countersigned Evidence is PEM, like its
# input.
sample_3() {
    local out="$OUT/countersigned_attestation.pem"
    echo "Writing $out"
    "$ATTESTTOOL" endorse countersign -i "$OUT/single_key_attestation.pem" --ek-key "$WORK/ek.priv" \
        --ek-cert-file "$OUT/ek.crt" > "$out"
    check "$out" --ek-ca-certs "$OUT/ca.crt"
    # `verify` succeeds whatever became of a countersignature, so look at its report.
    "$ATTESTTOOL" verify --ca-certs "$OUT/ca.crt" --ek-ca-certs "$OUT/ca.crt" -i "$out" \
        | grep -q '"status": "ok"' || { echo "sample 3: no countersignature verified" >&2; exit 1; }
}

make_ca
make_ak
make_ek
sample_1
sample_2
sample_3

echo "Samples, keys and certificates are in $OUT"
