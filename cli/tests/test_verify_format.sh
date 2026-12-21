#!/usr/bin/env bash
# `attesttool verify` and its format handling. Without --format the format is sniffed from the
# data; with --format the data must be in exactly that format, and any mismatch is a usage/input
# error (exit 2) that prints nothing on stdout. The cases below mix signed Evidence and the unsigned
# payload (--tbs-only), which `attesttool attest` makes only for external signers and which `verify`
# does not accept in any mode, with every --format value, and with the three modes of `verify`.
#
# Like the other suites, these assert on exit codes, and on consistency between invocations; never
# on the wording or layout of what is printed. Two things follow:
#   * Exit 2 is both "the data is not in that format" and "the options are wrong", so each rejection
#     is paired with a control: the same options accepted for data that is in the right format.
#     That is what shows the rejection is about the data.
#   * Where the displayed output matters, the test checks that a value read from the input file at
#     run time appears in it, or that two ways of asking give identical output.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

CLAIMS="$SAMPLE_CLAIMS/pkixevidence/single_key_attestation.json"

# `claim_value FILE NAME` prints the string value of the first "NAME": "..." in a JSON file.
claim_value() {
    sed -n "s/.*\"$2\": *\"\\([^\"]*\\)\".*/\\1/p" "$1" | head -n 1
}

# Makes the two kinds of input, once per test, under $TMP: signed.der and tbs.der,
# a test CA in $TMP/ca, and the values to look for in what is displayed: $TMP/vendor and
# $TMP/hwmodel, read from the files the evidence was made from.
make_inputs() {
    make_test_ca "$TMP/ca"
    attest_sample "$TMP/ca" "$CLAIMS" >"$TMP/signed.der" 2>"$LAST_STDERR" \
        || fail "signed evidence: $(cat "$LAST_STDERR")"
    "$ATTESTTOOL" attest --format pkix-evidence --tbs-only --in-file "$CLAIMS" >"$TMP/tbs.der" 2>"$LAST_STDERR" \
        || fail "unsigned payload: $(cat "$LAST_STDERR")"
    [ -s "$TMP/signed.der" ] && [ -s "$TMP/tbs.der" ] \
        || fail "an input file is empty"
    claim_value "$CLAIMS" vendor >"$TMP/vendor"
    claim_value "$CLAIMS" hwmodel >"$TMP/hwmodel"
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
    expect_accepted "$TMP/signed.der" "--format pkix-evidence" --format pkix-evidence --ca-certs "$TMP/ca/ca.crt"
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
    expect_accepted "$TMP/signed.der" "signed as pkix-evidence" --format pkix-evidence --display-no-verify
}

# Sniffing the format and being told it must give the same answer.
test_sniffed_and_explicit_formats_agree() {
    local file format
    make_inputs
    for file in signed.der:pkix-evidence; do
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
    "$ATTESTTOOL" verify --display-no-verify <"$TMP/signed.der" >"$TMP/shown.out"
    contains_value "$TMP/shown.out" "$TMP/vendor" "--display-no-verify shows the vendor claim"
    "$ATTESTTOOL" verify --display --ca-certs "$TMP/ca/ca.crt" <"$TMP/signed.der" >"$TMP/shown.out"
    contains_value "$TMP/shown.out" "$TMP/vendor" "--display shows the vendor claim"
}

test_garbage_matches_no_format() {
    make_inputs
    printf 'definitely not evidence' >"$TMP/garbage"
    # The options used here are all accepted for real data in the tests above.
    expect_rejected "$TMP/garbage" "garbage, sniffed"
    expect_rejected "$TMP/garbage" "garbage, --display-no-verify" --display-no-verify
    expect_rejected "$TMP/garbage" "garbage as pkix-evidence" --format pkix-evidence
}

# ---- the unsigned payload is not Evidence ------------------------------------------------------

test_unsigned_payload_is_not_accepted_in_any_mode() {
    make_inputs
    expect_accepted "$TMP/signed.der" "control: signed Evidence is accepted" --display-no-verify
    expect_rejected "$TMP/tbs.der" "display the unsigned payload, sniffed" --display-no-verify
    expect_rejected "$TMP/tbs.der" "display the unsigned payload as pkix-evidence" --format pkix-evidence --display-no-verify
    expect_rejected "$TMP/tbs.der" "verify the unsigned payload, sniffed" --ca-certs "$TMP/ca/ca.crt"
    expect_rejected "$TMP/tbs.der" "verify the unsigned payload as pkix-evidence" --format pkix-evidence
    expect_rejected "$TMP/tbs.der" "--display the unsigned payload" --format pkix-evidence --display
}

run_all
