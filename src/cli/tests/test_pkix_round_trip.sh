#!/usr/bin/env bash
# `attesttool attest` and `attesttool verify`, end to end through the binary: every sample claims
# file in src/cli/sample_claims is attested as PKIX Evidence under a freshly made test CA, and the
# Evidence must verify against that CA -- and stop verifying when the Evidence is tampered with,
# the trust anchor is wrong or missing, or the verification time is outside the certificates'
# validity. Exit codes: 0 verified, 1 verification failed, 2 usage or input error.
#
# RSA-3072 and RSA-4096 key generation takes minutes in a debug build; those round trips run only
# with ATTESTTOOL_SLOW_TESTS=1.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# `sample_hwmodel CLAIMS_FILE` prints the hwmodel string of a sample claims file.
sample_hwmodel() {
    sed -n 's/.*"hwmodel": *"\([^"]*\)".*/\1/p' "$1" | head -n 1
}

# `verify_sample_round_trip CA_DIR CLAIMS_FILE` attests CLAIMS_FILE and checks the JSON report.
verify_sample_round_trip() {
    local dir=$1 claims=$2 name hwmodel
    name=$(basename "$claims" .json)
    attest_sample "$dir" "$claims" >"$TMP/$name.der" 2>"$LAST_STDERR" \
        || fail "attesting $name failed: $(cat "$LAST_STDERR")"

    expect_ok "$name must verify" \
        "$ATTESTTOOL" verify --ca-certs "$dir/ca.crt" -i "$TMP/$name.der" >"$TMP/$name.json"
    assert_report "$TMP/$name.json" '"format": "pkix-attest"' "$name format"
    assert_report "$TMP/$name.json" '"verified": true' "$name verified"
    assert_report "$TMP/$name.json" '"status": "valid"' "$name signature status"
    assert_report "$TMP/$name.json" '"CN=TEST CA -- DO NOT TRUST"' "$name path reaches the test CA"
    ! json_has "$TMP/$name.json" '"status": "(invalid|untrusted|unverifiable)"' \
        || fail "$name has a failing signature block: $(cat "$TMP/$name.json")"

    hwmodel=$(sample_hwmodel "$claims")
    if [ -n "$hwmodel" ]; then
        assert_report "$TMP/$name.json" "\"$(printf '%s' "$hwmodel" | base64 -w0)\"" \
            "$name hwmodel claim round-trips"
    fi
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
    attest_sample "$TMP/ca" "$SAMPLE_CLAIMS/simple_platform_attestation.json" \
        | "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" >"$TMP/report.json"
    assert_report "$TMP/report.json" '"verified": true' "piped Evidence verifies"
}

# verify detects hex and Base64 input itself; the -x / -b flags belong to attest only.
test_round_trip_hex_and_base64() {
    local enc claims="$SAMPLE_CLAIMS/pkixattest/multi_key_attestation.json"
    make_test_ca "$TMP/ca"
    for enc in -x -b; do
        attest_sample "$TMP/ca" "$claims" "$enc" >"$TMP/evidence$enc"
        expect_ok "$enc Evidence must verify from a file" \
            "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/evidence$enc" >"$TMP/file$enc.json"
        assert_report "$TMP/file$enc.json" '"verified": true' "$enc file report"
        expect_ok "$enc Evidence must verify from stdin" \
            "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" <"$TMP/evidence$enc" >"$TMP/stdin$enc.json"
        assert_report "$TMP/stdin$enc.json" '"verified": true' "$enc stdin report"
        expect_exit 2 "verify has no $enc flag" \
            "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/evidence$enc" "$enc"
    done
    # Line-wrapped Base64, as from `base64` without -w0, is detected too.
    base64 -d <"$TMP/evidence-b" | base64 >"$TMP/evidence.wrapped"
    expect_ok "line-wrapped Base64 Evidence must verify" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/evidence.wrapped" >"$TMP/wrapped.json"
    assert_report "$TMP/wrapped.json" '"verified": true' "wrapped Base64 report"
}

test_report_is_always_printed() {
    make_test_ca "$TMP/ca"
    make_test_ca "$TMP/other"
    attest_sample "$TMP/ca" "$SAMPLE_CLAIMS/pkixattest/single_key_attestation.json" >"$TMP/evidence.der"

    "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/evidence.der" >"$TMP/ok.json" \
        || fail "trusted Evidence must exit 0"
    assert_report "$TMP/ok.json" '"verified": true' "report on success"

    local rc=0
    "$ATTESTTOOL" verify --ca-certs "$TMP/other/ca.crt" -i "$TMP/evidence.der" >"$TMP/bad.json" || rc=$?
    assert_eq "$rc" 1 "untrusted Evidence exits 1"
    assert_report "$TMP/bad.json" '"verified": false' "report on failure"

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
        "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/$name.der" >"$TMP/$name.json" || true
        assert_report "$TMP/$name.json" '"verified": false' "tampered $name report"
        assert_report "$TMP/$name.json" '"status": "invalid"' "tampered $name signature status"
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
    "$ATTESTTOOL" verify --ca-certs "$TMP/other/ca.crt" -i "$TMP/evidence.der" >"$TMP/report.json" || true
    assert_report "$TMP/report.json" '"status": "untrusted"' "signature status without the issuing CA"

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

    expect_ok "both signers must verify" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/a/ca.crt" --ca-certs "$TMP/b/ca.crt" -i "$TMP/evidence.der" \
        >"$TMP/report.json"
    assert_report "$TMP/report.json" '"verified": true' "two-signer report"
    assert_eq "$(grep -c '"status": "valid"' "$TMP/report.json")" 2 "both signature blocks are valid"

    expect_exit 1 "a signer whose CA is not trusted fails the Evidence" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/a/ca.crt" -i "$TMP/evidence.der"
}

test_key_id_signer_round_trip() {
    local spki
    make_test_ca "$TMP/ca"
    # Evidence signed with only a public key reports that key, which becomes the out-of-band key.
    "$ATTESTTOOL" attest --format pkix-attest --in-file "$SAMPLE_CLAIMS/simple_platform_attestation.json" \
        --ak-key "$TMP/ca/ak.priv" --sig-alg mldsa44 >"$TMP/spki.der"
    "$ATTESTTOOL" verify -i "$TMP/spki.der" >"$TMP/spki.json" || true
    assert_report "$TMP/spki.json" '"status": "untrusted"' "a bare public key is not trusted"
    spki=$(signer_spki_b64 "$TMP/spki.json")
    [ -n "$spki" ] || fail "the report should name the signer's SPKI: $(cat "$TMP/spki.json")"
    printf '%s' "$spki" | base64 -d >"$TMP/ak.spki"

    "$ATTESTTOOL" attest --format pkix-attest --in-file "$SAMPLE_CLAIMS/simple_platform_attestation.json" \
        --ak-key "$TMP/ca/ak.priv" --sig-alg mldsa44 --key-id DEADBEEF >"$TMP/keyid.der"
    expect_exit 0 "a keyId-only signer verifies with its pinned --ak-key" \
        "$ATTESTTOOL" verify --ak-key "$TMP/ak.spki" -i "$TMP/keyid.der"
    { echo "-----BEGIN PUBLIC KEY-----"; base64 -w 64 "$TMP/ak.spki"; echo "-----END PUBLIC KEY-----"; } \
        >"$TMP/ak.pub.pem"
    expect_exit 0 "a keyId-only signer verifies with a PEM --ak-key" \
        "$ATTESTTOOL" verify --ak-key "$TMP/ak.pub.pem" -i "$TMP/keyid.der"
    expect_exit 0 "an SPKI signer verifies with its pinned --ak-key" \
        "$ATTESTTOOL" verify --ak-key "$TMP/ak.spki" -i "$TMP/spki.der"
    expect_exit 2 "--ak-key does not accept a certificate" \
        "$ATTESTTOOL" verify --ak-key "$TMP/ca/ak.crt" -i "$TMP/keyid.der"

    expect_exit 0 "a keyId-only signer verifies with its DER --ak-cert and CA" \
        "$ATTESTTOOL" verify --ak-cert "$TMP/ca/ak.crt" --ca-certs "$TMP/ca/ca.crt" -i "$TMP/keyid.der"
    { echo "-----BEGIN CERTIFICATE-----"; base64 -w 64 "$TMP/ca/ak.crt"; echo "-----END CERTIFICATE-----"; } \
        >"$TMP/ak.crt.pem"
    expect_exit 0 "a keyId-only signer verifies with its PEM --ak-cert and CA" \
        "$ATTESTTOOL" verify --ak-cert "$TMP/ak.crt.pem" --ca-certs "$TMP/ca/ca.crt" -i "$TMP/keyid.der"
    expect_exit 0 "an SPKI signer verifies with its --ak-cert and CA" \
        "$ATTESTTOOL" verify --ak-cert "$TMP/ca/ak.crt" --ca-certs "$TMP/ca/ca.crt" -i "$TMP/spki.der"
    expect_exit 1 "an --ak-cert without CA certificates is untrusted (it is not self-signed)" \
        "$ATTESTTOOL" verify --ak-cert "$TMP/ca/ak.crt" -i "$TMP/keyid.der"
    "$ATTESTTOOL" verify --ak-cert "$TMP/ca/ak.crt" -i "$TMP/keyid.der" >"$TMP/no-ca.json" || true
    assert_report "$TMP/no-ca.json" '"status": "untrusted"' "an --ak-cert without CA certificates"
    assert_report "$TMP/no-ca.json" 'no trust anchor' "the report says why"

    expect_exit 1 "a keyId-only signer without an AK key or certificate is unverifiable" \
        "$ATTESTTOOL" verify -i "$TMP/keyid.der"
    make_test_ca "$TMP/other"
    expect_exit 1 "a keyId-only signer is unverifiable with a different pinned key" \
        "$ATTESTTOOL" verify --ak-cert "$TMP/other/ak.crt" --ca-certs "$TMP/other/ca.crt" -i "$TMP/keyid.der"

    expect_exit 2 "--ak-key conflicts with --ak-cert" \
        "$ATTESTTOOL" verify --ak-key "$TMP/ak.spki" --ak-cert "$TMP/ca/ak.crt" -i "$TMP/keyid.der"
    expect_exit 2 "--ak-key conflicts with --ca-certs" \
        "$ATTESTTOOL" verify --ak-key "$TMP/ak.spki" --ca-certs "$TMP/ca/ca.crt" -i "$TMP/keyid.der"
    expect_exit 2 "--verification-key no longer exists" \
        "$ATTESTTOOL" verify --verification-key deadbeef="$TMP/ak.spki" -i "$TMP/keyid.der"
}

# A correctly signed Evidence whose signer does not chain to the given root CA must fail as
# untrusted, not as a bad signature: the signature verifies, only the trust decision fails.
test_correctly_signed_but_not_chained_to_ca() {
    make_test_ca "$TMP/ca"
    make_test_ca "$TMP/other"

    # Signer identified by its AK certificate (issued by ca), with only `other` as the root.
    attest_sample "$TMP/ca" "$SAMPLE_CLAIMS/simple_platform_attestation.json" >"$TMP/cert.der"
    expect_exit 0 "control: the certificate signer verifies against its own root" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/cert.der"
    expect_exit 1 "a correctly signed AK certificate that does not chain to the root fails" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/other/ca.crt" -i "$TMP/cert.der"
    "$ATTESTTOOL" verify --ca-certs "$TMP/other/ca.crt" -i "$TMP/cert.der" >"$TMP/cert.json" || true
    assert_report "$TMP/cert.json" '"verified": false' "certificate signer report"
    assert_report "$TMP/cert.json" '"status": "untrusted"' "certificate signer is untrusted"
    assert_report "$TMP/cert.json" '"type": "untrusted"' "certificate signer fails on trust"
    assert_report "$TMP/cert.json" '"type": "no_valid_signature"' "no signature block is valid"
    ! json_has "$TMP/cert.json" '"(status|type)": "(invalid|signature)"' \
        || fail "the signature itself should have verified: $(cat "$TMP/cert.json")"
    ! json_has "$TMP/cert.json" '"CN=TEST CA -- DO NOT TRUST"' \
        || fail "no path should be reported: $(cat "$TMP/cert.json")"

    # Signer identified by a bare public key carried in the Evidence. A bare key has no
    # certificate, so it cannot chain to any root, including the CA that issued its certificate.
    "$ATTESTTOOL" attest --format pkix-attest --in-file "$SAMPLE_CLAIMS/simple_platform_attestation.json" \
        --ak-key "$TMP/ca/ak.priv" --sig-alg mldsa44 >"$TMP/spki.der"
    for root in other ca; do
        expect_exit 1 "a correctly signed bare key does not chain to the $root root" \
            "$ATTESTTOOL" verify --ca-certs "$TMP/$root/ca.crt" -i "$TMP/spki.der"
        "$ATTESTTOOL" verify --ca-certs "$TMP/$root/ca.crt" -i "$TMP/spki.der" >"$TMP/spki-$root.json" || true
        assert_report "$TMP/spki-$root.json" '"status": "untrusted"' "bare key with the $root root is untrusted"
        assert_report "$TMP/spki-$root.json" '"type": "untrusted"' "bare key with the $root root fails on trust"
        ! json_has "$TMP/spki-$root.json" '"(status|type)": "(invalid|signature)"' \
            || fail "the bare-key signature itself should have verified: $(cat "$TMP/spki-$root.json")"
    done

    # Signers identified by a bare key or only a keyId, with the AK certificate given out of band
    # (--ak-cert): the certificate is path-validated, so a correctly signed Evidence still fails
    # when the AK certificate does not chain to the given root.
    "$ATTESTTOOL" attest --format pkix-attest --in-file "$SAMPLE_CLAIMS/simple_platform_attestation.json" \
        --ak-key "$TMP/ca/ak.priv" --sig-alg mldsa44 --key-id DEADBEEF >"$TMP/keyid.der"
    for evidence in spki keyid; do
        expect_exit 0 "control: the $evidence signer with --ak-cert verifies against its own root" \
            "$ATTESTTOOL" verify --ak-cert "$TMP/ca/ak.crt" --ca-certs "$TMP/ca/ca.crt" -i "$TMP/$evidence.der"
        expect_exit 1 "a correctly signed $evidence signer whose --ak-cert does not chain to the root fails" \
            "$ATTESTTOOL" verify --ak-cert "$TMP/ca/ak.crt" --ca-certs "$TMP/other/ca.crt" -i "$TMP/$evidence.der"
        "$ATTESTTOOL" verify --ak-cert "$TMP/ca/ak.crt" --ca-certs "$TMP/other/ca.crt" -i "$TMP/$evidence.der" \
            >"$TMP/akcert-$evidence.json" || true
        assert_report "$TMP/akcert-$evidence.json" '"status": "untrusted"' "$evidence signer with --ak-cert is untrusted"
        assert_report "$TMP/akcert-$evidence.json" '"type": "untrusted"' "$evidence signer with --ak-cert fails on trust"
        ! json_has "$TMP/akcert-$evidence.json" '"(status|type)": "(invalid|signature|unverifiable)"' \
            || fail "the $evidence signature itself should have verified: $(cat "$TMP/akcert-$evidence.json")"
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

    "$ATTESTTOOL" attest --format pkix-attest --tbs-only --in-file "$SAMPLE_CLAIMS/simple_platform_attestation.json" \
        >"$TMP/tbs.der"
    expect_exit 2 "an unsigned TbsEvidence is not Evidence" \
        "$ATTESTTOOL" verify --ca-certs "$TMP/ca/ca.crt" -i "$TMP/tbs.der"

    expect_exit 2 "an unknown flag is a usage error" "$ATTESTTOOL" verify --no-such-flag
}

run_all
