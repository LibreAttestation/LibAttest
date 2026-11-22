#!/usr/bin/env bash
# `attesttool attest` and `attesttool verify`, end to end through the binary: every sample claims
# file in src/cli/sample_claims is attested as PKIX Evidence under a freshly made test CA, and the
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
#
# Round trips that are known not to work yet run only with ATTESTTOOL_KNOWN_GAPS=1: today, a signer
# identified only by a key ID (`attest --key-id`) is not matched against `verify --ak-key` or
# `--ak-cert` (the Rust test `verify_resolves_keyid_only_signers_with_ak_key_and_ak_cert` is ignored
# for the same reason). They are written as the round trips they should be, so that when the feature
# lands they are switched on by deleting the `if` that gates them.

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

# `export_signer_spki EVIDENCE OUT` writes, as DER, the public key of an Evidence whose signer is
# identified by a bare public key. This is test setup, not an assertion: a key to pin with --ak-key
# has to come from somewhere, and the Evidence is the only place that has it. It reads the field the
# draft names `subjectPublicKeyInfo` from the displayed Evidence.
export_signer_spki() {
    local b64
    b64=$("$ATTESTTOOL" verify --display-no-verify -i "$1" \
        | sed -n 's/.*"subjectPublicKeyInfo": *"\([^"]*\)".*/\1/p' | head -n 1)
    [ -n "$b64" ] || fail "could not read the signer's public key from $1"
    printf '%s' "$b64" | base64 -d >"$2"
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
    "$ATTESTTOOL" attest --format pkix-attest --in-file "$SAMPLE_CLAIMS/simple_platform_attestation.json" \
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

test_multiple_signers_round_trip() {
    make_test_ca "$TMP/a" --sig-alg mldsa44
    make_test_ca "$TMP/b" --sig-alg p384
    "$ATTESTTOOL" attest --format pkix-attest --in-file "$SAMPLE_CLAIMS/pkixattest/multi_key_attestation.json" \
        --signer --ak-key "$TMP/a/ak.priv" --ak-cert-file "$TMP/a/ak.crt" --cert-chain-file "$TMP/a/ca.crt" \
        --signer --ak-key "$TMP/b/ak.priv" --ak-cert-file "$TMP/b/ak.crt" --cert-chain-file "$TMP/b/ca.crt" \
        >"$TMP/evidence.der"

    expect_exit 0 "both signers must verify" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/a/ca.crt" --ca-certs "$TMP/b/ca.crt" -i "$TMP/evidence.der"

    # Every signature must pass, so trusting only one of the two CAs fails the Evidence, whichever one.
    expect_exit 1 "a signer whose CA is not trusted fails the Evidence (signer b)" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/a/ca.crt" -i "$TMP/evidence.der"
    expect_exit 1 "a signer whose CA is not trusted fails the Evidence (signer a)" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/b/ca.crt" -i "$TMP/evidence.der"
}

# A signer identified by a bare public key carried in the Evidence is trusted only when its key is
# pinned (--ak-key) or its certificate is supplied (--ak-cert) and chains to a trust anchor.
test_bare_key_signer_round_trip() {
    make_test_ca "$TMP/ca"
    make_test_ca "$TMP/other"
    "$ATTESTTOOL" attest --format pkix-attest --in-file "$SAMPLE_CLAIMS/simple_platform_attestation.json" \
        --ak-key "$TMP/ca/ak.priv" --sig-alg mldsa44 >"$TMP/spki.der"
    export_signer_spki "$TMP/spki.der" "$TMP/ak.spki"

    expect_exit 1 "a bare public key is not trusted on its own" \
        "$ATTESTTOOL" verify -i "$TMP/spki.der"
    expect_exit 0 "a bare-key signer verifies with its pinned --ak-key" \
        "$ATTESTTOOL" verify --ak-key "$TMP/ak.spki" -i "$TMP/spki.der"
    { echo "-----BEGIN PUBLIC KEY-----"; base64 -w 64 "$TMP/ak.spki"; echo "-----END PUBLIC KEY-----"; } \
        >"$TMP/ak.pub.pem"
    expect_exit 0 "a bare-key signer verifies with a PEM --ak-key" \
        "$ATTESTTOOL" verify --ak-key "$TMP/ak.pub.pem" -i "$TMP/spki.der"
    expect_exit 2 "--ak-key does not accept a certificate" \
        "$ATTESTTOOL" verify --ak-key "$TMP/ca/ak.crt" -i "$TMP/spki.der"

    # A different key pinned: the signature does not verify under it.
    "$ATTESTTOOL" attest --format pkix-attest --in-file "$SAMPLE_CLAIMS/simple_platform_attestation.json" \
        --ak-key "$TMP/other/ak.priv" --sig-alg mldsa44 >"$TMP/other-spki.der"
    export_signer_spki "$TMP/other-spki.der" "$TMP/other.spki"
    expect_exit 1 "a bare-key signer does not verify against a different pinned key" \
        "$ATTESTTOOL" verify --ak-key "$TMP/other.spki" -i "$TMP/spki.der"

    expect_exit 0 "a bare-key signer verifies with its --ak-cert and CA" \
        "$ATTESTTOOL" verify --ak-cert "$TMP/ca/ak.crt" --ca-certs "$TMP/ca/ca.crt" -i "$TMP/spki.der"
    expect_exit 1 "an --ak-cert without CA certificates is untrusted (it is not self-signed)" \
        "$ATTESTTOOL" verify --ak-cert "$TMP/ca/ak.crt" -i "$TMP/spki.der"

    expect_exit 2 "--ak-key conflicts with --ak-cert" \
        "$ATTESTTOOL" verify --ak-key "$TMP/ak.spki" --ak-cert "$TMP/ca/ak.crt" -i "$TMP/spki.der"
    expect_exit 2 "--ak-key conflicts with --ca-certs" \
        "$ATTESTTOOL" verify --ak-key "$TMP/ak.spki" --ca-certs "$TMP/ca/ca.crt" -i "$TMP/spki.der"
    expect_exit 2 "--verification-key no longer exists" \
        "$ATTESTTOOL" verify --verification-key deadbeef="$TMP/ak.spki" -i "$TMP/spki.der"
}

# A signer identified only by a key ID cannot be verified without something that says which key it
# is. These hold today; the cases where the key or certificate is supplied are in
# test_key_id_only_signer_round_trip below.
test_key_id_only_signer_fails_without_a_matching_key() {
    make_test_ca "$TMP/ca"
    make_test_ca "$TMP/other"
    "$ATTESTTOOL" attest --format pkix-attest --in-file "$SAMPLE_CLAIMS/simple_platform_attestation.json" \
        --ak-key "$TMP/ca/ak.priv" --sig-alg mldsa44 --key-id DEADBEEF >"$TMP/keyid.der"
    expect_exit 1 "a keyId-only signer without an AK key or certificate cannot be verified" \
        "$ATTESTTOOL" verify -i "$TMP/keyid.der"
    expect_exit 1 "a keyId-only signer does not verify with a different AK certificate" \
        "$ATTESTTOOL" verify --ak-cert "$TMP/other/ak.crt" --ca-certs "$TMP/other/ca.crt" -i "$TMP/keyid.der"
}

if [ "${ATTESTTOOL_KNOWN_GAPS:-0}" = 1 ]; then
    # What `attest --key-id` produces should round-trip through the key or certificate that `verify`
    # is given for it. Today `verify` does not match a keyId-only signer against either.
    test_key_id_only_signer_round_trip() {
        make_test_ca "$TMP/ca"
        "$ATTESTTOOL" attest --format pkix-attest --in-file "$SAMPLE_CLAIMS/simple_platform_attestation.json" \
            --ak-key "$TMP/ca/ak.priv" --sig-alg mldsa44 >"$TMP/spki.der"
        export_signer_spki "$TMP/spki.der" "$TMP/ak.spki"
        "$ATTESTTOOL" attest --format pkix-attest --in-file "$SAMPLE_CLAIMS/simple_platform_attestation.json" \
            --ak-key "$TMP/ca/ak.priv" --sig-alg mldsa44 --key-id DEADBEEF >"$TMP/keyid.der"

        expect_exit 0 "a keyId-only signer verifies with its pinned --ak-key" \
            "$ATTESTTOOL" verify --ak-key "$TMP/ak.spki" -i "$TMP/keyid.der"
        { echo "-----BEGIN PUBLIC KEY-----"; base64 -w 64 "$TMP/ak.spki"; echo "-----END PUBLIC KEY-----"; } \
            >"$TMP/ak.pub.pem"
        expect_exit 0 "a keyId-only signer verifies with a PEM --ak-key" \
            "$ATTESTTOOL" verify --ak-key "$TMP/ak.pub.pem" -i "$TMP/keyid.der"

        expect_exit 0 "a keyId-only signer verifies with its DER --ak-cert and CA" \
            "$ATTESTTOOL" verify --ak-cert "$TMP/ca/ak.crt" --ca-certs "$TMP/ca/ca.crt" -i "$TMP/keyid.der"
        { echo "-----BEGIN CERTIFICATE-----"; base64 -w 64 "$TMP/ca/ak.crt"; echo "-----END CERTIFICATE-----"; } \
            >"$TMP/ak.crt.pem"
        expect_exit 0 "a keyId-only signer verifies with its PEM --ak-cert and CA" \
            "$ATTESTTOOL" verify --ak-cert "$TMP/ak.crt.pem" --ca-certs "$TMP/ca/ca.crt" -i "$TMP/keyid.der"
        expect_exit 1 "an --ak-cert without CA certificates is untrusted (it is not self-signed)" \
            "$ATTESTTOOL" verify --ak-cert "$TMP/ca/ak.crt" -i "$TMP/keyid.der"

        # Control for the trust decision: the same Evidence and --ak-cert, with another root.
        make_test_ca "$TMP/other"
        expect_exit 1 "a correctly signed keyId-only signer whose --ak-cert does not chain to the root fails" \
            "$ATTESTTOOL" verify --ak-cert "$TMP/ca/ak.crt" --ca-certs "$TMP/other/ca.crt" -i "$TMP/keyid.der"
    }
fi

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

    # Signer identified by a bare public key carried in the Evidence. A bare key has no certificate,
    # so it cannot chain to any root, including the CA that issued its certificate; it is trusted
    # only when pinned, which is also the control that its signature is good.
    "$ATTESTTOOL" attest --format pkix-attest --in-file "$SAMPLE_CLAIMS/simple_platform_attestation.json" \
        --ak-key "$TMP/ca/ak.priv" --sig-alg mldsa44 >"$TMP/spki.der"
    export_signer_spki "$TMP/spki.der" "$TMP/ak.spki"
    expect_exit 0 "control: the bare-key signer verifies when its key is pinned" \
        "$ATTESTTOOL" verify --ak-key "$TMP/ak.spki" -i "$TMP/spki.der"
    for root in other ca; do
        expect_exit 1 "a correctly signed bare key does not chain to the $root root" \
            "$ATTESTTOOL" verify --ca-certs "$TMP/$root/ca.crt" -i "$TMP/spki.der"
    done

    # The bare-key signer with the AK certificate given out of band (--ak-cert): the certificate is
    # path-validated, so a correctly signed Evidence still fails when the AK certificate does not
    # chain to the given root. (The keyId-only version is in test_key_id_only_signer_round_trip.)
    expect_exit 0 "control: the bare-key signer with --ak-cert verifies against its own root" \
        "$ATTESTTOOL" verify --ak-cert "$TMP/ca/ak.crt" --ca-certs "$TMP/ca/ca.crt" -i "$TMP/spki.der"
    expect_exit 1 "a correctly signed bare-key signer whose --ak-cert does not chain to the root fails" \
        "$ATTESTTOOL" verify --ak-cert "$TMP/ca/ak.crt" --ca-certs "$TMP/other/ca.crt" -i "$TMP/spki.der"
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

    "$ATTESTTOOL" attest --format pkix-attest --tbs-only --in-file "$SAMPLE_CLAIMS/simple_platform_attestation.json" \
        >"$TMP/tbs.der"
    expect_exit 2 "an unsigned TbsEvidence is not Evidence" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/tbs.der"

    expect_exit 2 "an unknown flag is a usage error" "$ATTESTTOOL" verify --no-such-flag
}

run_all
