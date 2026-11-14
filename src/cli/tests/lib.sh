# Shared helpers for the attesttool CLI shell tests. Sourced by each test_*.sh; not run directly.
#
# A test file defines functions named test_* and ends with `run_all`. Each test runs in its own
# subshell under `set -e`, so any failing command or assertion fails that test and no other, and
# every key, certificate and piece of Evidence it needs is made by the binary itself: test CAs
# from `attesttool attest create-ak --create-test-ca`, Evidence from `attesttool attest`.
#
# Scratch files live under /tmp/attesttool-cli-tests/<test file>.<random>/, one subdirectory per
# test, which $TMP points at while the test runs. The whole directory is removed when every test
# in the file passed, and left in place -- with its path printed -- when any failed, so the files
# a failing test was working on can be inspected.
#
# The binary is target/debug/attesttool, relative to the repository root; set ATTESTTOOL to
# override.

set -u

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$TESTS_DIR/../../.." && pwd)"
SAMPLE_CLAIMS="$REPO_ROOT/src/cli/sample_claims"
ATTESTTOOL="${ATTESTTOOL:-$REPO_ROOT/target/debug/attesttool}"

if [ ! -x "$ATTESTTOOL" ]; then
    echo "attesttool binary not found at $ATTESTTOOL -- run \`cargo build\` first" >&2
    exit 2
fi

SCRATCH_ROOT=/tmp/attesttool-cli-tests
mkdir -p "$SCRATCH_ROOT"
SCRATCH="$(mktemp -d "$SCRATCH_ROOT/$(basename "$0" .sh).XXXXXXXX")"

PASS=0
FAIL=0

# ---- running --------------------------------------------------------------------------------

# Runs one test function in a subshell, in its own scratch subdirectory, and records the result.
# A test's stderr is shown only when it fails.
run_test() {
    local name=$1
    local dir="$SCRATCH/$name"
    local rc
    mkdir -p "$dir"
    # The subshell must not be the condition of the `if`: bash ignores `set -e` everywhere inside
    # an `if` condition, even when set within it, which would let every assertion but the last
    # in a test pass silently. Take the status first, then test it.
    ( set -e; TMP="$dir"; LAST_STDERR="$dir/.last_stderr"; cd "$dir"; "$name" ) 2>"$dir/.stderr"
    rc=$?
    if [ "$rc" -eq 0 ]; then
        PASS=$((PASS + 1))
        echo "ok   $name"
    else
        FAIL=$((FAIL + 1))
        echo "FAIL $name"
        sed 's/^/     | /' "$dir/.stderr"
    fi
}

# Runs every function named test_* defined so far, then prints a summary. The scratch directory
# is removed only if everything passed. Exits non-zero if any test failed, which is what
# test_all.sh counts.
run_all() {
    local t
    for t in $(compgen -A function test_); do
        run_test "$t"
    done
    echo "$(basename "$0"): $PASS passed, $FAIL failed"
    if [ "$FAIL" -eq 0 ]; then
        rm -rf "$SCRATCH"
        return 0
    fi
    echo "scratch files left in $SCRATCH"
    return 1
}

# ---- inputs ---------------------------------------------------------------------------------

# Every sample claims file the CLI ships with.
sample_claims_files() {
    printf '%s\n' "$SAMPLE_CLAIMS"/*.json "$SAMPLE_CLAIMS"/pkixattest/*.json
}

# `make_test_ca DIR [OPTION...]` writes ak.priv, ak.crt, ca.priv and ca.crt into DIR using the
# PKIX attestation AK certificate profile.
make_test_ca() {
    local dir=$1
    shift
    mkdir -p "$dir"
    ( cd "$dir" && "$ATTESTTOOL" attest create-ak --create-test-ca --pkix-attest "$@" ) \
        >/dev/null 2>"$LAST_STDERR" || fail "create-ak failed: $(cat "$LAST_STDERR")"
}

# `attest_sample CA_DIR CLAIMS_FILE [OPTION...]` prints PKIX Evidence over CLAIMS_FILE, signed
# with CA_DIR/ak.priv and CA_DIR/ak.crt and carrying CA_DIR/ca.crt as an intermediate.
attest_sample() {
    local dir=$1 claims=$2
    shift 2
    "$ATTESTTOOL" attest --format pkix-attest --in-file "$claims" \
        --ak-key "$dir/ak.priv" --ak-cert-file "$dir/ak.crt" --cert-chain-file "$dir/ca.crt" "$@"
}

# ---- bytes ----------------------------------------------------------------------------------

# `byte_at FILE OFFSET` prints the decimal value of the byte at OFFSET (0-based).
byte_at() {
    od -An -tu1 -j "$2" -N 1 "$1" | tr -d ' '
}

# `flip_byte FILE OFFSET [MASK]` XORs the byte at OFFSET with MASK, 0x01 by default, in place.
flip_byte() {
    local file=$1 offset=$2 mask=${3:-1} byte
    byte=$(byte_at "$file" "$offset")
    printf "\\$(printf '%03o' $((byte ^ mask)))" | dd of="$file" bs=1 seek="$offset" conv=notrunc status=none
}

# `offset_of FILE TEXT` prints the 0-based offset of the first occurrence of TEXT in FILE.
offset_of() {
    LC_ALL=C grep -obUaF -- "$2" "$1" | head -n 1 | cut -d: -f1
}

# ---- reports --------------------------------------------------------------------------------

# `json_has FILE PATTERN` succeeds when the pretty-printed JSON report FILE has a line matching
# the extended regular expression PATTERN.
json_has() {
    grep -Eq -- "$2" "$1"
}

# `signer_spki_b64 REPORT` prints the Base64 SPKI of the first `spki:` signer in REPORT.
signer_spki_b64() {
    sed -n 's/.*"signer": "spki:\([^"]*\)".*/\1/p' "$1" | head -n 1
}

# ---- assertions -----------------------------------------------------------------------------

fail() {
    echo "assertion failed: $*" >&2
    return 1
}

assert_eq() {
    [ "$1" = "$2" ] || fail "$3 (expected '$2', got '$1')"
}

assert_empty() {
    [ ! -s "$1" ] || fail "$2 ($1 is not empty: $(head -c 200 "$1"))"
}

# `assert_report FILE PATTERN MESSAGE` asserts that the JSON report FILE matches PATTERN.
assert_report() {
    json_has "$1" "$2" || fail "$3 (report has no line matching '$2': $(cat "$1"))"
}

# `expect_exit CODE MESSAGE CMD...` runs CMD, which must exit with CODE. Its stderr is saved for
# assert_stderr_has; its stdout is discarded. Inherits stdin, so `expect_exit 1 "..." cmd <file`
# works.
expect_exit() {
    local code=$1 msg=$2 rc=0
    shift 2
    "$@" >/dev/null 2>"$LAST_STDERR" || rc=$?
    [ "$rc" -eq "$code" ] || fail "$msg (expected exit $code, got $rc: $*; stderr: $(cat "$LAST_STDERR"))"
}

# Runs a command that must succeed, saving its stderr for assert_stderr_has.
expect_ok() {
    local msg=$1
    shift
    "$@" 2>"$LAST_STDERR" || fail "$msg (command failed: $*; stderr: $(cat "$LAST_STDERR"))"
}

assert_stderr_has() {
    grep -q -- "$1" "$LAST_STDERR" || fail "stderr should mention '$1', got: $(cat "$LAST_STDERR")"
}
