#!/usr/bin/env bash
# Validates the reference ASN.1 of the pkixattest_cms model with Glint (an ASN.1 checker): `parse` covers X.680
# syntax, `check --deny-warnings` adds the semantic checks of X.680-X.683. Both must exit 0.
#
# Glint is cloned at /home/dev/git/TurboLight/glint by default; set GLINT_DIR to use another checkout. Set
# CARGO_TARGET_DIR to build Glint somewhere other than inside its checkout.
#
# The Glint commit the file was last validated with is recorded at the top of the .asn file; this script says so
# if the checkout differs.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
asn="$repo_root/src/formats/pkixattest_cms/pkix_key_attest_2026_self_contained.asn"
glint_dir="${GLINT_DIR:-/home/dev/git/TurboLight/glint}"

commit="$(git -C "$glint_dir" rev-parse HEAD)"
recorded="$(grep -o 'commit [0-9a-f]\{40\}' "$asn" | head -n 1 | cut -d' ' -f2)"
if [ "$commit" != "$recorded" ]; then
    echo "note: Glint is at $commit; $(basename "$asn") records $recorded. Update the file's header if it passes." >&2
fi

cd "$glint_dir"
echo "== glint-asn1 parse"
cargo run --quiet -p glint-asn1 -- parse "$asn"
echo "== glint-asn1 check --deny-warnings"
cargo run --quiet -p glint-asn1 -- check "$asn" --deny-warnings
echo "OK"
