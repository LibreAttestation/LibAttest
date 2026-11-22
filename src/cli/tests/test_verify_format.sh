#!/usr/bin/env bash
# `attesttool verify` and its format handling. Without --format the format is sniffed from the
# data; with --format the data must be in exactly that format, and any mismatch is a usage/input
# error (exit 2) that prints nothing on stdout. Only signed PkixAttest Evidence can be verified, so
# --display needs it too; --display-no-verify shows any format. The cases below mix the formats
# that `attesttool attest` can produce -- signed Evidence, unsigned TbsEvidence and plain JSON --
# with every --format value, and with the three modes of `verify`.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

CLAIMS="$SAMPLE_CLAIMS/pkixattest/single_key_attestation.json"

# Makes the three kinds of evidence, once per test, under $TMP: signed.der, tbs.der and plain.json,
# and a test CA in $TMP/ca.
make_inputs() {
    make_test_ca "$TMP/ca"
    attest_sample "$TMP/ca" "$CLAIMS" >"$TMP/signed.der" 2>"$LAST_STDERR" \
        || fail "signed evidence: $(cat "$LAST_STDERR")"
    "$ATTESTTOOL" attest --format pkix-attest --tbs-only --in-file "$CLAIMS" >"$TMP/tbs.der" 2>"$LAST_STDERR" \
        || fail "tbs evidence: $(cat "$LAST_STDERR")"
    "$ATTESTTOOL" attest --sim hsm-sim --format plain-json >"$TMP/plain.json" 2>"$LAST_STDERR" \
        || fail "plain json: $(cat "$LAST_STDERR")"
    [ -s "$TMP/signed.der" ] && [ -s "$TMP/tbs.der" ] && [ -s "$TMP/plain.json" ] \
        || fail "an input file is empty"
}

# `expect_mismatch FILE STDERR_TEXT MESSAGE VERIFY_ARG...` runs `verify` on FILE and requires a clean
# failure: exit 2, nothing on stdout, and STDERR_TEXT in the error. Checking the text matters: a
# usage error (such as clap rejecting a combination of options) also exits 2, and must not be
# mistaken for the failure under test.
expect_mismatch() {
    local file=$1 text=$2 msg=$3 rc=0
    shift 3
    "$ATTESTTOOL" verify "$@" <"$file" >"$TMP/stdout" 2>"$LAST_STDERR" || rc=$?
    [ "$rc" -eq 2 ] || fail "$msg (expected exit 2, got $rc; stderr: $(cat "$LAST_STDERR"))"
    assert_empty "$TMP/stdout" "$msg must not print a report"
    assert_stderr_has "$text"
}

# ---- controls: the right format is accepted ------------------------------------------------------

test_signed_evidence_verifies_with_matching_or_no_format() {
    make_inputs
    expect_ok "sniffed format" "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" <"$TMP/signed.der" >"$TMP/r1.json"
    assert_report "$TMP/r1.json" '"success": true' "sniffed signed evidence verifies"
    expect_ok "--format pkix-attest" "$ATTESTTOOL" verify --format pkix-attest --ca-certs "$TMP/ca/ca.crt" \
        <"$TMP/signed.der" >"$TMP/r2.json"
    assert_report "$TMP/r2.json" '"success": true' "signed evidence verifies as pkix-attest"
}

test_display_no_verify_accepts_each_matching_format() {
    make_inputs
    expect_ok "signed, sniffed" "$ATTESTTOOL" verify --display-no-verify <"$TMP/signed.der" >"$TMP/o.json"
    assert_report "$TMP/o.json" '"name": "PkixAttest"' "signed evidence is PkixAttest"
    assert_report "$TMP/o.json" '"signatures"' "signed evidence shows its signatures"
    expect_ok "tbs as pkix-attest" "$ATTESTTOOL" verify --display-no-verify --format pkix-attest <"$TMP/tbs.der" >"$TMP/o.json"
    assert_report "$TMP/o.json" '"key_identifier"' "unsigned evidence is displayed"
    ! json_has "$TMP/o.json" '"signatures"' || fail "unsigned evidence has no signatures to display"
    expect_ok "plain, sniffed" "$ATTESTTOOL" verify --display-no-verify <"$TMP/plain.json" >"$TMP/o.json"
    assert_report "$TMP/o.json" '"name": "PlainJson"' "plain json is PlainJson"
    expect_ok "plain as plain-json" "$ATTESTTOOL" verify --display-no-verify --format plain-json <"$TMP/plain.json" >"$TMP/o.json"
    assert_report "$TMP/o.json" '"hwmodel"' "plain json claims are displayed"
}

# ---- --format that does not match the data -------------------------------------------------------

test_signed_evidence_is_not_plain_json() {
    make_inputs
    expect_mismatch "$TMP/signed.der" "not valid PlainJSON" "verify signed evidence as plain-json" \
        --format plain-json
    expect_mismatch "$TMP/signed.der" "not valid PlainJSON" "--display signed evidence as plain-json" \
        --format plain-json --display
    expect_mismatch "$TMP/signed.der" "not valid PlainJSON" "--display-no-verify signed evidence as plain-json" \
        --format plain-json --display-no-verify
}

test_tbs_evidence_is_not_plain_json() {
    make_inputs
    expect_mismatch "$TMP/tbs.der" "not valid PlainJSON" "verify tbs evidence as plain-json" \
        --format plain-json
    expect_mismatch "$TMP/tbs.der" "not valid PlainJSON" "--display-no-verify tbs evidence as plain-json" \
        --format plain-json --display-no-verify
}

test_plain_json_is_not_pkix_attest() {
    make_inputs
    expect_mismatch "$TMP/plain.json" "not valid PkixAttest" "verify plain json as pkix-attest" \
        --format pkix-attest
    expect_mismatch "$TMP/plain.json" "not valid PkixAttest" "--display plain json as pkix-attest" \
        --format pkix-attest --display
    expect_mismatch "$TMP/plain.json" "not valid PkixAttest" "--display-no-verify plain json as pkix-attest" \
        --format pkix-attest --display-no-verify
}

test_garbage_matches_no_format() {
    make_inputs
    printf 'definitely not evidence' >"$TMP/garbage"
    expect_mismatch "$TMP/garbage" "not in any recognized" "garbage, sniffed"
    expect_mismatch "$TMP/garbage" "not in any recognized" "garbage, --display-no-verify" --display-no-verify
    expect_mismatch "$TMP/garbage" "not valid PkixAttest" "garbage as pkix-attest" --format pkix-attest
    expect_mismatch "$TMP/garbage" "not valid PlainJSON" "garbage as plain-json" --format plain-json
}

# A mismatch must be caught before any trust material is read, so it is reported even when the
# options that go with a successful verification are given.
test_mismatch_is_reported_with_trust_options() {
    make_inputs
    expect_mismatch "$TMP/plain.json" "not valid PkixAttest" "plain json as pkix-attest, with trust" \
        --format pkix-attest --ca-certs "$TMP/ca/ca.crt" --at-time 2030-01-01
    expect_mismatch "$TMP/signed.der" "not valid PlainJSON" "signed evidence as plain-json, with trust" \
        --format plain-json --ca-certs "$TMP/ca/ca.crt"
}

# ---- data that has the right format but cannot be verified ---------------------------------------

test_unsigned_tbs_evidence_cannot_be_verified() {
    make_inputs
    expect_mismatch "$TMP/tbs.der" "unsigned PkixAttest TbsEvidence cannot be verified" \
        "verify tbs evidence, sniffed" --ca-certs "$TMP/ca/ca.crt"
    expect_mismatch "$TMP/tbs.der" "cannot be verified" "verify tbs evidence as pkix-attest" \
        --format pkix-attest
    expect_mismatch "$TMP/tbs.der" "use --display-no-verify" "--display tbs evidence" \
        --format pkix-attest --display
}

test_plain_json_cannot_be_verified() {
    make_inputs
    expect_mismatch "$TMP/plain.json" "PlainJson data cannot be verified" "verify plain json, sniffed"
    expect_mismatch "$TMP/plain.json" "cannot be verified" "verify plain json as plain-json" \
        --format plain-json
    expect_mismatch "$TMP/plain.json" "use --display-no-verify" "--display plain json" \
        --format plain-json --display
}

run_all
