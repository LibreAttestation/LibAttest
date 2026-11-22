#!/usr/bin/env bash
# Full pipeline through the binary, one step feeding the next:
#
#   1. `attesttool attest create-ak --create-test-ca`   -> test CA + AK certificate (ca.crt, ak.crt)
#   2. `attesttool attest -f pkix-attest -i <sample>`    -> PKIX Evidence over each file in
#                                                           src/cli/sample_claims (incl. pkixattest/)
#   3. `attesttool verify --ca-certs ca.crt`             -> exit 0
#
# What is asserted is `verify`'s exit code (0 verified, 1 verification failed, 2 input error), never
# the report text: what goes in is what `attest` produced, and the answer is the exit code.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# `evidence_for CA_DIR CLAIMS_FILE OUT [OPTION...]` writes Evidence over CLAIMS_FILE to OUT.
evidence_for() {
    local dir=$1 claims=$2 out=$3
    shift 3
    attest_sample "$dir" "$claims" "$@" >"$out" 2>"$LAST_STDERR" \
        || fail "attesting $(basename "$claims") failed: $(cat "$LAST_STDERR")"
    [ -s "$out" ] || fail "attesting $(basename "$claims") produced no Evidence"
}

# `pipeline SIG_ALG` runs create CA + AK, attest and verify over every sample claims file.
pipeline() {
    local claims name
    make_test_ca "$TMP/ca" --sig-alg "$1"
    for f in ak.priv ak.crt ca.priv ca.crt; do
        [ -s "$TMP/ca/$f" ] || fail "create-ak --create-test-ca did not write $f"
    done
    while read -r claims; do
        name=$(basename "$claims" .json)
        evidence_for "$TMP/ca" "$claims" "$TMP/$name.der"
        expect_exit 0 "$name must verify (exit 0)" \
            "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/$name.der"
    done < <(sample_claims_files)
}

test_pipeline_mldsa44() { pipeline mldsa44; }
test_pipeline_mldsa65() { pipeline mldsa65; }
test_pipeline_mldsa87() { pipeline mldsa87; }
test_pipeline_rsa2048() { pipeline rsa2048; }
test_pipeline_p224() { pipeline p224; }
test_pipeline_p256() { pipeline p256; }
test_pipeline_p384() { pipeline p384; }
test_pipeline_p521() { pipeline p521; }

if [ "${ATTESTTOOL_SLOW_TESTS:-0}" = 1 ]; then
    test_pipeline_rsa3072() { pipeline rsa3072; }
    test_pipeline_rsa4096() { pipeline rsa4096; }
fi

# The generated certificates must be RFC 5280 shaped: validity present, SKI/AKI that chain.
test_generated_certificates_are_rfc5280_shaped() {
    command -v openssl >/dev/null || { echo "skipped: no openssl" >&2; return 0; }
    make_test_ca "$TMP/ca" --sig-alg p256
    local cert text
    for cert in ca ak; do
        text=$(openssl x509 -inform DER -in "$TMP/ca/$cert.crt" -noout -text 2>&1) \
            || fail "$cert.crt is not parseable by openssl: $text"
        printf '%s' "$text" | grep -q "Not Before" || fail "$cert.crt has no notBefore"
        printf '%s' "$text" | grep -q "Not After" || fail "$cert.crt has no notAfter"
        printf '%s' "$text" | grep -q "Subject Key Identifier" || fail "$cert.crt has no SKI"
        printf '%s' "$text" | grep -q "Authority Key Identifier" || fail "$cert.crt has no AKI"
    done
    local ca_ski ak_aki
    ca_ski=$(openssl x509 -inform DER -in "$TMP/ca/ca.crt" -noout -ext subjectKeyIdentifier | sed -n 2p | tr -d ' ')
    ak_aki=$(openssl x509 -inform DER -in "$TMP/ca/ak.crt" -noout -ext authorityKeyIdentifier | sed -n 2p | tr -d ' ')
    assert_eq "$ak_aki" "$ca_ski" "AK AKI must equal CA SKI"
    openssl verify -attime "$(date +%s)" -CAfile <(openssl x509 -inform DER -in "$TMP/ca/ca.crt") \
        <(openssl x509 -inform DER -in "$TMP/ca/ak.crt") >/dev/null 2>"$LAST_STDERR" \
        || fail "openssl cannot chain ak.crt to ca.crt: $(cat "$LAST_STDERR")"
}

# Evidence survives re-encoding: hex and Base64 of the DER verify to the same result.
test_evidence_encodings_round_trip() {
    local claims
    claims="$SAMPLE_CLAIMS/simple_platform_attestation.json"
    make_test_ca "$TMP/ca" --sig-alg p256
    evidence_for "$TMP/ca" "$claims" "$TMP/e.der"
    evidence_for "$TMP/ca" "$claims" "$TMP/e.hex" -x
    evidence_for "$TMP/ca" "$claims" "$TMP/e.b64" -b
    local enc
    for enc in der hex b64; do
        expect_exit 0 "$enc Evidence must verify" \
            "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/e.$enc"
    done
    expect_exit 0 "stdin Evidence must verify" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" <"$TMP/e.der"
}

test_every_sample_with_two_signers() {
    local claims name
    make_test_ca "$TMP/a" --sig-alg p256
    make_test_ca "$TMP/b" --sig-alg mldsa65
    while read -r claims; do
        name=$(basename "$claims" .json)
        "$ATTESTTOOL" attest -f pkix-attest -i "$claims" \
            --signer --ak-key "$TMP/a/ak.priv" --ak-cert-file "$TMP/a/ak.crt" --cert-chain-file "$TMP/a/ca.crt" \
            --signer --ak-key "$TMP/b/ak.priv" --ak-cert-file "$TMP/b/ak.crt" --cert-chain-file "$TMP/b/ca.crt" \
            >"$TMP/$name.der" 2>"$LAST_STDERR" || fail "two-signer attest of $name failed: $(cat "$LAST_STDERR")"
        expect_exit 0 "$name two-signer Evidence must verify" \
            "$ATTESTTOOL" verify --ca-certs "$TMP/a/ca.crt" --ca-certs "$TMP/b/ca.crt" -i "$TMP/$name.der"
        # Every signature must pass, so each signer is needed: trusting only one of the CAs fails.
        expect_exit 1 "$name must not verify when only signer b's CA is trusted" \
            "$ATTESTTOOL" verify --ca-certs "$TMP/a/ca.crt" -i "$TMP/$name.der"
        expect_exit 1 "$name must not verify when only signer a's CA is trusted" \
            "$ATTESTTOOL" verify --ca-certs "$TMP/b/ca.crt" -i "$TMP/$name.der"
    done < <(sample_claims_files)
}

test_wrong_ca_fails_verification() {
    make_test_ca "$TMP/ca" --sig-alg p256
    make_test_ca "$TMP/other" --sig-alg p256
    evidence_for "$TMP/ca" "$SAMPLE_CLAIMS/simple_platform_attestation.json" "$TMP/e.der"
    # The Evidence carries the real CA as an intermediate, so only the trust anchor differs.
    expect_exit 1 "a different CA must not be trusted" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/other/ca.crt" -i "$TMP/e.der"
}

test_tampered_evidence_fails_verification() {
    make_test_ca "$TMP/ca" --sig-alg p256
    evidence_for "$TMP/ca" "$SAMPLE_CLAIMS/simple_platform_attestation.json" "$TMP/e.der"
    local off
    off=$(offset_of "$TMP/e.der" "$(sed -n 's/.*"hwmodel": *"\([^"]*\)".*/\1/p' \
        "$SAMPLE_CLAIMS/simple_platform_attestation.json" | head -n 1)")
    [ -n "$off" ] || fail "could not find the hwmodel claim in the Evidence"
    flip_byte "$TMP/e.der" "$off"
    expect_exit 1 "tampered Evidence must not verify" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/e.der"
}

test_garbage_evidence_is_an_input_error() {
    make_test_ca "$TMP/ca" --sig-alg p256
    printf 'not evidence' >"$TMP/junk"
    expect_exit 2 "garbage input is a usage/input error" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/junk"
}

run_all
