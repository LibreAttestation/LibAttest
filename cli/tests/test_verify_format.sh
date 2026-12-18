#!/usr/bin/env bash
# `attesttool verify` and its format handling. Without --format the format is sniffed from the
# data; with --format the data must be in exactly that format, and any mismatch is a usage/input
# error (exit 2) that prints nothing on stdout. Only signed PKIX Evidence can be verified, so
# --display needs it too; --display-no-verify shows any format. The cases below mix the formats
# that `attesttool attest` can produce -- signed Evidence, the unsigned payload (--tbs-only) and plain JSON --
# with every --format value, and with the three modes of `verify`.
#
# Like the other suites, these assert on exit codes, and on consistency between invocations; never
# on the wording or layout of what is printed. Two things follow:
#   * Exit 2 is both "the data is not in that format" and "the options are wrong", so each rejection
#     is paired with a control: the same options accepted for data that is in the right format.
#     That is what shows the rejection is about the data.
#   * Where the displayed output matters, the test checks that a value read from the input file at
#     run time appears in it, or that two ways of asking give identical output.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

CLAIMS="$SAMPLE_CLAIMS/pkixattest/single_key_attestation.json"

# `claim_value FILE NAME` prints the string value of the first "NAME": "..." in a JSON file.
claim_value() {
    sed -n "s/.*\"$2\": *\"\\([^\"]*\\)\".*/\\1/p" "$1" | head -n 1
}

# Makes the three kinds of evidence, once per test, under $TMP: signed.der, tbs.der and plain.json,
# a test CA in $TMP/ca, and the values to look for in what is displayed: $TMP/vendor and
# $TMP/hwmodel, read from the files the evidence was made from.
make_inputs() {
    make_test_ca "$TMP/ca"
    attest_sample "$TMP/ca" "$CLAIMS" >"$TMP/signed.der" 2>"$LAST_STDERR" \
        || fail "signed evidence: $(cat "$LAST_STDERR")"
    "$ATTESTTOOL" attest --format pkix-attest-cms --tbs-only --in-file "$CLAIMS" >"$TMP/tbs.der" 2>"$LAST_STDERR" \
        || fail "unsigned payload: $(cat "$LAST_STDERR")"
    "$ATTESTTOOL" attest --sim hsm-sim --format plain-json >"$TMP/plain.json" 2>"$LAST_STDERR" \
        || fail "plain json: $(cat "$LAST_STDERR")"
    [ -s "$TMP/signed.der" ] && [ -s "$TMP/tbs.der" ] && [ -s "$TMP/plain.json" ] \
        || fail "an input file is empty"
    claim_value "$CLAIMS" vendor >"$TMP/vendor"
    claim_value "$TMP/plain.json" hwmodel >"$TMP/hwmodel"
    [ -s "$TMP/vendor" ] && [ -s "$TMP/hwmodel" ] || fail "could not read a claim value from the inputs"
}

# `expect_accepted FILE MESSAGE VERIFY_ARG...` requires `verify` to exit 0 on FILE.
expect_accepted() {
    local file=$1 msg=$2
    shift 2
    expect_exit 0 "$msg" "$ATTESTTOOL" verify "$@" <"$file"
}

# `expect_rejected FILE MESSAGE VERIFY_ARG...` requires `verify` on FILE to exit 2 and to print
# nothing on stdout. Pair each use with an `expect_accepted` of the same options (see above).
expect_rejected() {
    local file=$1 msg=$2 rc=0
    shift 2
    "$ATTESTTOOL" verify "$@" <"$file" >"$TMP/stdout" 2>"$LAST_STDERR" || rc=$?
    [ "$rc" -eq 2 ] || fail "$msg (expected exit 2, got $rc; stderr: $(cat "$LAST_STDERR"))"
    assert_empty "$TMP/stdout" "$msg must not print a report"
}

# `contains_value FILE VALUE_FILE MESSAGE` requires the text in VALUE_FILE to appear in FILE.
contains_value() {
    grep -qF -- "$(cat "$2")" "$1" || fail "$3 (the output does not contain '$(cat "$2")')"
}

# ---- controls: the right format is accepted ------------------------------------------------------

test_signed_evidence_verifies_with_matching_or_no_format() {
    make_inputs
    expect_accepted "$TMP/signed.der" "sniffed format" --ca-certs "$TMP/ca/ca.crt"
    expect_accepted "$TMP/signed.der" "--format pkix-attest-cms" --format pkix-attest-cms --ca-certs "$TMP/ca/ca.crt"
}

# --display does the verification too: it exits as `verify` does, and prints a document either way.
test_display_verifies_as_well() {
    make_inputs
    expect_accepted "$TMP/signed.der" "--display with the CA" --display --ca-certs "$TMP/ca/ca.crt"
    expect_exit 1 "--display without a trust anchor exits 1" \
        "$ATTESTTOOL" verify --display <"$TMP/signed.der"
    "$ATTESTTOOL" verify --display <"$TMP/signed.der" >"$TMP/untrusted.out" || true
    [ -s "$TMP/untrusted.out" ] || fail "--display printed nothing when verification failed"
}

test_display_no_verify_accepts_each_matching_format() {
    make_inputs
    expect_accepted "$TMP/signed.der" "signed, sniffed" --display-no-verify
    expect_accepted "$TMP/signed.der" "signed as pkix-attest-cms" --format pkix-attest-cms --display-no-verify
    expect_accepted "$TMP/tbs.der" "tbs, sniffed" --display-no-verify
    expect_accepted "$TMP/tbs.der" "tbs as pkix-attest-cms" --format pkix-attest-cms --display-no-verify
    expect_accepted "$TMP/plain.json" "plain, sniffed" --display-no-verify
    expect_accepted "$TMP/plain.json" "plain as plain-json" --format plain-json --display-no-verify
}

# Sniffing the format and being told it must give the same answer.
test_sniffed_and_explicit_formats_agree() {
    local file format
    make_inputs
    for file in signed.der:pkix-attest-cms tbs.der:pkix-attest-cms plain.json:plain-json; do
        format=${file#*:}
        file=${file%%:*}
        "$ATTESTTOOL" verify --display-no-verify <"$TMP/$file" >"$TMP/sniffed.out"
        "$ATTESTTOOL" verify --display-no-verify --format "$format" <"$TMP/$file" >"$TMP/explicit.out"
        cmp -s "$TMP/sniffed.out" "$TMP/explicit.out" \
            || fail "$file: --format $format shows something different from sniffing"
    done
}

# What was attested is what is displayed: values read from the files the data was made from.
test_display_shows_the_attested_claims() {
    make_inputs
    for file in signed.der tbs.der; do
        "$ATTESTTOOL" verify --display-no-verify <"$TMP/$file" >"$TMP/shown.out"
        contains_value "$TMP/shown.out" "$TMP/vendor" "$file --display-no-verify shows the vendor claim"
    done
    "$ATTESTTOOL" verify --display --ca-certs "$TMP/ca/ca.crt" <"$TMP/signed.der" >"$TMP/shown.out"
    contains_value "$TMP/shown.out" "$TMP/vendor" "--display shows the vendor claim"
    "$ATTESTTOOL" verify --display-no-verify <"$TMP/plain.json" >"$TMP/shown.out"
    contains_value "$TMP/shown.out" "$TMP/hwmodel" "plain json is displayed with its claims"
}

# ---- --format that does not match the data -------------------------------------------------------

test_signed_evidence_is_not_plain_json() {
    make_inputs
    expect_accepted "$TMP/signed.der" "control: verify as pkix-attest-cms" --format pkix-attest-cms --ca-certs "$TMP/ca/ca.crt"
    expect_rejected "$TMP/signed.der" "verify signed evidence as plain-json" --format plain-json --ca-certs "$TMP/ca/ca.crt"
    expect_accepted "$TMP/signed.der" "control: --display as pkix-attest-cms" \
        --format pkix-attest-cms --display --ca-certs "$TMP/ca/ca.crt"
    expect_rejected "$TMP/signed.der" "--display signed evidence as plain-json" \
        --format plain-json --display --ca-certs "$TMP/ca/ca.crt"
    expect_accepted "$TMP/signed.der" "control: --display-no-verify as pkix-attest-cms" \
        --format pkix-attest-cms --display-no-verify
    expect_rejected "$TMP/signed.der" "--display-no-verify signed evidence as plain-json" \
        --format plain-json --display-no-verify
}

test_unsigned_payload_is_not_plain_json() {
    make_inputs
    expect_accepted "$TMP/tbs.der" "control: --display-no-verify as pkix-attest-cms" --format pkix-attest-cms --display-no-verify
    expect_rejected "$TMP/tbs.der" "--display-no-verify the unsigned payload as plain-json" --format plain-json --display-no-verify
    expect_rejected "$TMP/tbs.der" "verify the unsigned payload as plain-json" --format plain-json
}

test_plain_json_is_not_pkix_attest() {
    make_inputs
    expect_accepted "$TMP/plain.json" "control: --display-no-verify as plain-json" --format plain-json --display-no-verify
    expect_rejected "$TMP/plain.json" "--display-no-verify plain json as pkix-attest-cms" \
        --format pkix-attest-cms --display-no-verify
    expect_rejected "$TMP/plain.json" "verify plain json as pkix-attest-cms" --format pkix-attest-cms
    expect_rejected "$TMP/plain.json" "--display plain json as pkix-attest-cms" --format pkix-attest-cms --display
}

test_garbage_matches_no_format() {
    make_inputs
    printf 'definitely not evidence' >"$TMP/garbage"
    # The options used here are all accepted for real data in the tests above.
    expect_rejected "$TMP/garbage" "garbage, sniffed"
    expect_rejected "$TMP/garbage" "garbage, --display-no-verify" --display-no-verify
    expect_rejected "$TMP/garbage" "garbage as pkix-attest-cms" --format pkix-attest-cms
    expect_rejected "$TMP/garbage" "garbage as plain-json" --format plain-json
}

# A mismatch must be caught before any trust material is read, so it is reported even when the
# options that go with a successful verification are given.
test_mismatch_is_reported_with_trust_options() {
    local now
    make_inputs
    now=$(date +%s)
    expect_accepted "$TMP/signed.der" "control: the same trust options with matching data" \
        --format pkix-attest-cms --ca-certs "$TMP/ca/ca.crt" --at-time "$now"
    expect_rejected "$TMP/plain.json" "plain json as pkix-attest-cms, with trust" \
        --format pkix-attest-cms --ca-certs "$TMP/ca/ca.crt" --at-time "$now"
    expect_rejected "$TMP/signed.der" "signed evidence as plain-json, with trust" \
        --format plain-json --ca-certs "$TMP/ca/ca.crt" --at-time "$now"
}

# ---- data that has the right format but cannot be verified ---------------------------------------

test_unsigned_payload_cannot_be_verified() {
    make_inputs
    expect_accepted "$TMP/tbs.der" "control: the same data is fine to display" --display-no-verify
    expect_rejected "$TMP/tbs.der" "verify the unsigned payload, sniffed" --ca-certs "$TMP/ca/ca.crt"
    expect_rejected "$TMP/tbs.der" "verify the unsigned payload as pkix-attest-cms" --format pkix-attest-cms
    expect_rejected "$TMP/tbs.der" "--display the unsigned payload" --format pkix-attest-cms --display
}

test_plain_json_cannot_be_verified() {
    make_inputs
    expect_accepted "$TMP/plain.json" "control: the same data is fine to display" --display-no-verify
    expect_rejected "$TMP/plain.json" "verify plain json, sniffed"
    expect_rejected "$TMP/plain.json" "verify plain json as plain-json" --format plain-json
    expect_rejected "$TMP/plain.json" "--display plain json" --format plain-json --display
}

run_all
