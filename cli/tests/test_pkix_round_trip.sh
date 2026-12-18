#!/usr/bin/env bash
# `attesttool attest` and `attesttool verify`, end to end through the binary: every sample claims
# file in cli/sample_claims is attested as PKIX Evidence under a freshly made test CA, and the
# Evidence must verify against that CA -- and stop verifying when the Evidence is tampered with,
# the trust anchor is wrong or missing, or the verification time is outside the certificates'
# validity.
#
# These are round-trip tests: what goes into `verify` is what `attest` produced, and the only thing
# asserted is `verify`'s answer, its exit code: 0 verified, 1 verification failed, 2 usage or input
# error. Nothing here reads the report or any other output text, so the tests do not break when
# the wording or layout of the output changes. Where a test needs to show *why* verification
# failed, it does so with a control: the same Evidence verifies when given the right trust input
# and fails when given the wrong one, so the signature is good and the trust decision is what failed.
#
# RSA-3072 and RSA-4096 key generation takes minutes in a debug build; those round trips run only
# with ATTESTTOOL_SLOW_TESTS=1.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# `sample_hwmodel CLAIMS_FILE` prints the hwmodel of a sample claims file as it appears in the Evidence
# attested from it. hwmodel is a bytes claim: a flat sample gives it as text, which is used as the
# bytes, and a structured sample (one with a top-level "platform") gives it as base64.
sample_hwmodel() {
    local value
    value=$(sed -n 's/.*"hwmodel": *"\([^"]*\)".*/\1/p' "$1" | head -n 1)
    if grep -q '"platform"' "$1"; then
        printf '%s' "$value" | base64 -d
    else
        printf '%s' "$value"
    fi
}

# `verify_sample_round_trip CA_DIR CLAIMS_FILE` attests CLAIMS_FILE and verifies the result.
verify_sample_round_trip() {
    local dir=$1 claims=$2 name
    name=$(basename "$claims" .json)
    attest_sample "$dir" "$claims" >"$TMP/$name.der" 2>"$LAST_STDERR" \
        || fail "attesting $name failed: $(cat "$LAST_STDERR")"
    expect_exit 0 "$name must verify" \
        "$ATTESTTOOL" verify --ca-certs "$dir/ca.crt" -i "$TMP/$name.der"
}

# `export_ak_spki CA_DIR OUT` writes, as DER, the public key of CA_DIR's AK. This is test setup, not an
# assertion: a key to pin with --ak-key, taken from the AK certificate with openssl.
export_ak_spki() {
    openssl x509 -inform DER -in "$1/ak.crt" -noout -pubkey | sed '/-----/d' | base64 -d >"$2"
    [ -s "$2" ] || fail "could not read the public key from $1/ak.crt"
}

# `ak_ski CA_DIR` prints, in hex, the Subject Key Identifier of CA_DIR's AK certificate.
ak_ski() {
    openssl x509 -inform DER -in "$1/ak.crt" -noout -ext subjectKeyIdentifier | sed -n 2p | tr -d ' :'
}

# `round_trip SIG_ALG` runs the round trip of every sample claims file for one AK algorithm.
round_trip() {
    local claims
    make_test_ca "$TMP/ca" --sig-alg "$1"
    while read -r claims; do
        verify_sample_round_trip "$TMP/ca" "$claims"
    done < <(sample_claims_files)
}

test_round_trip_mldsa44() {
    round_trip mldsa44
}

test_round_trip_mldsa65() {
    round_trip mldsa65
}

test_round_trip_mldsa87() {
    round_trip mldsa87
}

test_round_trip_rsa2048() {
    round_trip rsa2048
}

if [ "${ATTESTTOOL_SLOW_TESTS:-0}" = 1 ]; then
    test_round_trip_rsa3072() {
        round_trip rsa3072
    }

    test_round_trip_rsa4096() {
        round_trip rsa4096
    }
fi

test_round_trip_p224() {
    round_trip p224
}

test_round_trip_p256() {
    round_trip p256
}

test_round_trip_p384() {
    round_trip p384
}

test_round_trip_p521() {
    round_trip p521
}

test_round_trip_through_a_pipe() {
    make_test_ca "$TMP/ca"
    # With pipefail, a failure of either command fails the pipeline.
    set -o pipefail
    attest_sample "$TMP/ca" "$SAMPLE_CLAIMS/simple_platform_attestation.json" \
        | "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" >/dev/null \
        || fail "Evidence piped from attest must verify"
}

# verify detects hex and Base64 input itself; the -x / -b flags belong to attest only.
test_round_trip_hex_and_base64() {
    local enc claims="$SAMPLE_CLAIMS/pkixattest/multi_key_attestation.json"
    make_test_ca "$TMP/ca"
    for enc in -x -b; do
        attest_sample "$TMP/ca" "$claims" "$enc" >"$TMP/evidence$enc"
        expect_exit 0 "$enc Evidence must verify from a file" \
            "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/evidence$enc"
        expect_exit 0 "$enc Evidence must verify from stdin" \
            "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" <"$TMP/evidence$enc"
        expect_exit 2 "verify has no $enc flag" \
            "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/evidence$enc" "$enc"
    done
    # Line-wrapped Base64, as from `base64` without -w0, is detected too.
    base64 -d <"$TMP/evidence-b" | base64 >"$TMP/evidence.wrapped"
    expect_exit 0 "line-wrapped Base64 Evidence must verify" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/evidence.wrapped"
}

# `verify` answers with an exit code and also prints a report to stdout, whether or not the Evidence
# verified. What the report says is not checked here, only that there is one.
test_exit_codes_and_a_report_on_stdout() {
    local rc=0
    make_test_ca "$TMP/ca"
    make_test_ca "$TMP/other"
    attest_sample "$TMP/ca" "$SAMPLE_CLAIMS/pkixattest/single_key_attestation.json" >"$TMP/evidence.der"

    "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/evidence.der" >"$TMP/ok.out" \
        || fail "trusted Evidence must exit 0"
    [ -s "$TMP/ok.out" ] || fail "verify printed nothing for Evidence that verified"

    "$ATTESTTOOL" verify --ca-certs "$TMP/other/ca.crt" -i "$TMP/evidence.der" >"$TMP/bad.out" || rc=$?
    assert_eq "$rc" 1 "untrusted Evidence exits 1"
    [ -s "$TMP/bad.out" ] || fail "verify printed nothing for Evidence that did not verify"

    expect_exit 2 "verify has no -o option" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/evidence.der" -o bool
}

test_tampered_claims_do_not_verify() {
    local claims name offset hwmodel
    make_test_ca "$TMP/ca"
    while read -r claims; do
        name=$(basename "$claims" .json)
        hwmodel=$(sample_hwmodel "$claims")
        attest_sample "$TMP/ca" "$claims" >"$TMP/$name.der"
        offset=$(offset_of "$TMP/$name.der" "$hwmodel")
        [ -n "$offset" ] || fail "$name Evidence should contain the hwmodel '$hwmodel'"
        flip_byte "$TMP/$name.der" "$offset"

        expect_exit 1 "tampered $name must not verify" \
            "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/$name.der"
    done < <(sample_claims_files)
}

test_tampered_signature_does_not_verify() {
    local size
    make_test_ca "$TMP/ca" --sig-alg p256
    # Without intermediates, the Evidence ends in the signature value.
    "$ATTESTTOOL" attest --format pkix-attest-cms --in-file "$SAMPLE_CLAIMS/simple_platform_attestation.json" \
        --ak-key "$TMP/ca/ak.priv" --ak-cert-file "$TMP/ca/ak.crt" >"$TMP/evidence.der"
    expect_exit 0 "untampered Evidence verifies" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/evidence.der"
    size=$(wc -c <"$TMP/evidence.der")
    flip_byte "$TMP/evidence.der" $((size - 1))
    expect_exit 1 "a modified signature must not verify" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/evidence.der"
}

test_another_ca_is_not_trusted() {
    make_test_ca "$TMP/ca"
    make_test_ca "$TMP/other"
    attest_sample "$TMP/ca" "$SAMPLE_CLAIMS/simple_platform_attestation.json" >"$TMP/evidence.der"
    expect_exit 1 "another CA must not be a trust anchor" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/other/ca.crt" -i "$TMP/evidence.der"

    expect_exit 0 "either anchor in a repeated --ca-certs may be the trusted one" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/other/ca.crt" --ca-certs "$TMP/ca/ca.crt" -i "$TMP/evidence.der"
}

test_no_trust_anchor_is_not_trusted() {
    make_test_ca "$TMP/ca"
    attest_sample "$TMP/ca" "$SAMPLE_CLAIMS/simple_platform_attestation.json" >"$TMP/evidence.der"
    expect_exit 1 "an intermediate carried in the Evidence is not a trust anchor" \
        "$ATTESTTOOL" verify -i "$TMP/evidence.der"
}

test_verification_time_outside_validity_fails() {
    make_test_ca "$TMP/ca"
    attest_sample "$TMP/ca" "$SAMPLE_CLAIMS/simple_platform_attestation.json" >"$TMP/evidence.der"
    expect_exit 1 "Evidence must not verify before the certificates are valid" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/evidence.der" --at-time 1
    expect_exit 0 "Evidence verifies at an explicit current time" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/evidence.der" --at-time "$(date +%s)"

    # --at-time also accepts dates in several written forms.
    expect_exit 1 "a date-only time before the certificates fails" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/evidence.der" --at-time 2000-01-01
    expect_exit 1 "a certificate-format time before the certificates fails" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/evidence.der" --at-time 20000101000000Z
    expect_exit 0 "an RFC 3339 current time verifies" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/evidence.der" \
        --at-time "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    expect_exit 0 "an RFC 2822 current time (date -R) verifies" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/evidence.der" --at-time "$(date -R)"
    expect_exit 0 "a UTC date and time without an offset verifies" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/evidence.der" \
        --at-time "$(date -u '+%Y-%m-%d %H:%M:%S')"
    expect_exit 2 "an ambiguous date is a usage error" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/evidence.der" --at-time 11/14/2026
}

# `attest_uncertified CA_DIR OUT [OPTION...]` writes Evidence signed with CA_DIR/ak.priv that carries no
# certificate: its signer is identified by a key ID alone.
attest_uncertified() {
    local dir=$1 out=$2
    shift 2
    "$ATTESTTOOL" attest --format pkix-attest-cms --in-file "$SAMPLE_CLAIMS/simple_platform_attestation.json" \
        --ak-key "$dir/ak.priv" --sig-alg mldsa44 "$@" >"$out" 2>"$LAST_STDERR" \
        || fail "attesting without a certificate failed: $(cat "$LAST_STDERR")"
}

# A signer without a certificate is trusted only when its key is pinned (--ak-key) or its certificate is
# supplied (--ak-cert) and chains to a trust anchor. By default the key ID is derived from the key.
test_uncertified_signer_round_trip() {
    command -v openssl >/dev/null || { echo "skipped: no openssl" >&2; return 0; }
    make_test_ca "$TMP/ca"
    make_test_ca "$TMP/other"
    attest_uncertified "$TMP/ca" "$TMP/bare.der"
    export_ak_spki "$TMP/ca" "$TMP/ak.spki"

    expect_exit 1 "an uncertified signer is not trusted on its own" \
        "$ATTESTTOOL" verify -i "$TMP/bare.der"
    expect_exit 0 "an uncertified signer verifies with its pinned --ak-key" \
        "$ATTESTTOOL" verify --ak-key "$TMP/ak.spki" -i "$TMP/bare.der"
    { echo "-----BEGIN PUBLIC KEY-----"; base64 -w 64 "$TMP/ak.spki"; echo "-----END PUBLIC KEY-----"; } \
        >"$TMP/ak.pub.pem"
    expect_exit 0 "an uncertified signer verifies with a PEM --ak-key" \
        "$ATTESTTOOL" verify --ak-key "$TMP/ak.pub.pem" -i "$TMP/bare.der"
    expect_exit 2 "--ak-key does not accept a certificate" \
        "$ATTESTTOOL" verify --ak-key "$TMP/ca/ak.crt" -i "$TMP/bare.der"
    expect_exit 0 "--ak-key combines with --ak-cert and --ca-certs" \
        "$ATTESTTOOL" verify --ak-key "$TMP/ak.spki" --ak-cert "$TMP/ca/ak.crt" --ca-certs "$TMP/ca/ca.crt" \
        -i "$TMP/bare.der"

    export_ak_spki "$TMP/other" "$TMP/other.spki"
    expect_exit 1 "an uncertified signer does not verify against a different pinned key" \
        "$ATTESTTOOL" verify --ak-key "$TMP/other.spki" -i "$TMP/bare.der"

    expect_exit 2 "--verification-key no longer exists" \
        "$ATTESTTOOL" verify --verification-key deadbeef="$TMP/ak.spki" -i "$TMP/bare.der"
}

# A signer identified only by a key ID cannot be verified without something that says which key it
# is. `verify` finds a pinned key only by a key ID derived from it, and a certificate only by its
# Subject Key Identifier.
test_key_id_only_signer_fails_without_a_matching_key() {
    command -v openssl >/dev/null || { echo "skipped: no openssl" >&2; return 0; }
    make_test_ca "$TMP/ca"
    make_test_ca "$TMP/other"
    attest_uncertified "$TMP/ca" "$TMP/keyid.der" --key-id DEADBEEF
    export_ak_spki "$TMP/ca" "$TMP/ak.spki"
    expect_exit 1 "a keyId-only signer without an AK key or certificate cannot be verified" \
        "$ATTESTTOOL" verify -i "$TMP/keyid.der"
    expect_exit 1 "a key ID that is not derived from the key does not find the pinned --ak-key" \
        "$ATTESTTOOL" verify --ak-key "$TMP/ak.spki" -i "$TMP/keyid.der"
    expect_exit 1 "a keyId-only signer does not verify with a different AK certificate" \
        "$ATTESTTOOL" verify --ak-cert "$TMP/other/ak.crt" --ca-certs "$TMP/other/ca.crt" -i "$TMP/keyid.der"
}

# With the AK certificate's Subject Key Identifier as its key ID, the signer is found by the certificate
# as well as by the key.
test_key_id_only_signer_round_trip() {
    command -v openssl >/dev/null || { echo "skipped: no openssl" >&2; return 0; }
    make_test_ca "$TMP/ca"
    make_test_ca "$TMP/other"
    attest_uncertified "$TMP/ca" "$TMP/keyid.der" --key-id "$(ak_ski "$TMP/ca")"
    export_ak_spki "$TMP/ca" "$TMP/ak.spki"

    expect_exit 0 "a keyId-only signer verifies with its pinned --ak-key" \
        "$ATTESTTOOL" verify --ak-key "$TMP/ak.spki" -i "$TMP/keyid.der"
    expect_exit 0 "a keyId-only signer verifies with its DER --ak-cert and CA" \
        "$ATTESTTOOL" verify --ak-cert "$TMP/ca/ak.crt" --ca-certs "$TMP/ca/ca.crt" -i "$TMP/keyid.der"
    { echo "-----BEGIN CERTIFICATE-----"; base64 -w 64 "$TMP/ca/ak.crt"; echo "-----END CERTIFICATE-----"; } \
        >"$TMP/ak.crt.pem"
    expect_exit 0 "a keyId-only signer verifies with its PEM --ak-cert and CA" \
        "$ATTESTTOOL" verify --ak-cert "$TMP/ak.crt.pem" --ca-certs "$TMP/ca/ca.crt" -i "$TMP/keyid.der"
    expect_exit 1 "an --ak-cert without CA certificates is untrusted" \
        "$ATTESTTOOL" verify --ak-cert "$TMP/ca/ak.crt" -i "$TMP/keyid.der"
    # Control for the trust decision: the same Evidence and --ak-cert, with another root.
    expect_exit 1 "a correctly signed keyId-only signer whose --ak-cert does not chain to the root fails" \
        "$ATTESTTOOL" verify --ak-cert "$TMP/ca/ak.crt" --ca-certs "$TMP/other/ca.crt" -i "$TMP/keyid.der"
}

# A correctly signed Evidence whose signer does not chain to the given root CA must fail on trust, not
# because of its signature. Both are exit 1, so this is shown with controls: the same Evidence
# verifies when given the right trust input, so its signature is good, and fails when given a wrong one.
test_correctly_signed_but_not_chained_to_ca() {
    make_test_ca "$TMP/ca"
    make_test_ca "$TMP/other"

    # Signer identified by its AK certificate (issued by ca), with only `other` as the root.
    attest_sample "$TMP/ca" "$SAMPLE_CLAIMS/simple_platform_attestation.json" >"$TMP/cert.der"
    expect_exit 0 "control: the certificate signer verifies against its own root" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/cert.der"
    expect_exit 1 "a correctly signed AK certificate that does not chain to the root fails" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/other/ca.crt" -i "$TMP/cert.der"

    # A signer with no certificate cannot chain to any root, including the CA that issued a certificate
    # for its key; it is trusted only when pinned, which is also the control that its signature is good.
    command -v openssl >/dev/null || { echo "skipped: no openssl" >&2; return 0; }
    attest_uncertified "$TMP/ca" "$TMP/bare.der"
    export_ak_spki "$TMP/ca" "$TMP/ak.spki"
    expect_exit 0 "control: the uncertified signer verifies when its key is pinned" \
        "$ATTESTTOOL" verify --ak-key "$TMP/ak.spki" -i "$TMP/bare.der"
    for root in other ca; do
        expect_exit 1 "a correctly signed uncertified signer does not chain to the $root root" \
            "$ATTESTTOOL" verify --ca-certs "$TMP/$root/ca.crt" -i "$TMP/bare.der"
    done
}

test_malformed_evidence_is_an_input_error() {
    local size
    make_test_ca "$TMP/ca"
    attest_sample "$TMP/ca" "$SAMPLE_CLAIMS/simple_platform_attestation.json" >"$TMP/evidence.der"
    size=$(wc -c <"$TMP/evidence.der")

    head -c $((size - 1)) "$TMP/evidence.der" >"$TMP/truncated.der"
    expect_exit 2 "truncated Evidence is an input error" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/truncated.der"

    { cat "$TMP/evidence.der"; printf '\0'; } >"$TMP/trailing.der"
    expect_exit 2 "trailing data after the Evidence is an input error" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/trailing.der"

    "$ATTESTTOOL" attest --format pkix-attest-cms --tbs-only --in-file "$SAMPLE_CLAIMS/simple_platform_attestation.json" \
        >"$TMP/tbs.der"
    expect_exit 2 "an unsigned payload is not Evidence" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/tbs.der"

    expect_exit 2 "an unknown flag is a usage error" "$ATTESTTOOL" verify --no-such-flag
}

run_all
