#!/usr/bin/env bash
#
# Checks that vendor/kopis is what vendor/README.md says it is.
#
#   scripts/check-vendor.sh              offline: every file matches vendor/kopis.sha256, and
#                                        there are no missing or extra files
#   scripts/check-vendor.sh --upstream   needs network: rebuilds the expected tree from upstream
#                                        kopis-rs at the pinned commit (plus patches/kopis/*.patch,
#                                        if any) and compares it with vendor/kopis byte for byte
#   scripts/check-vendor.sh --regen      rewrites vendor/kopis.sha256 from the current tree
#                                        (maintainers only, after an intentional change)

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

UPSTREAM_URL="https://github.com/rozbb/kopis-rs.git"
UPSTREAM_COMMIT="86094b47dbffb57c0d6230fb98897af363dfef57"

# The upstream paths that are vendored. Everything else upstream ships (the Lean proofs, the
# SIMD-model test vectors, CI configuration, contributor notes) is left out; see vendor/README.md.
UPSTREAM_PATHS=(
    Cargo.toml
    Cargo.lock
    LICENSE-3RD-PARTY.txt
    LICENSE-APACHE
    LICENSE-MIT
    README.md
    bench.sh
    benches
    build.rs
    ct-check
    ct-check.sh
    src
    tests/known_answer_tests.rs
    tests/test_vectors-kopis512.jsonl
    tests/test_vectors-kopis768.jsonl
    tests/test_vectors-kopis1024.jsonl
)

VENDOR_DIR="vendor/kopis"
MANIFEST="vendor/kopis.sha256"
PATCH_DIR="patches/kopis"

# Prints "<sha256>  ./<path>" for every vendored file, in a locale-independent order. Build
# output under target/ is not part of the vendored tree.
manifest_of() {
    (
        cd "$1"
        find . -type f ! -path './target/*' -print0 | LC_ALL=C sort -z | xargs -0 sha256sum
    )
}

mode="${1:-}"
case "$mode" in
    "")
        if diff <(manifest_of "$VENDOR_DIR") "$MANIFEST"; then
            echo "vendor-check: OK ($(wc -l < "$MANIFEST") files match $MANIFEST)"
        else
            echo "vendor-check: FAIL: $VENDOR_DIR differs from $MANIFEST" >&2
            echo "  '<' lines are the tree as it is now, '>' lines are what is recorded." >&2
            exit 1
        fi
        ;;

    --regen)
        manifest_of "$VENDOR_DIR" > "$MANIFEST"
        echo "vendor-check: wrote $MANIFEST ($(wc -l < "$MANIFEST") files)"
        ;;

    --upstream)
        tmp="$(mktemp -d)"
        trap 'rm -rf "$tmp"' EXIT

        echo "vendor-check: fetching $UPSTREAM_URL @ $UPSTREAM_COMMIT"
        git clone --quiet --filter=blob:none --no-checkout "$UPSTREAM_URL" "$tmp/upstream"
        mkdir "$tmp/expected"
        git -C "$tmp/upstream" archive "$UPSTREAM_COMMIT" -- "${UPSTREAM_PATHS[@]}" \
            | tar -x -C "$tmp/expected"

        shopt -s nullglob
        patches=("$PATCH_DIR"/*.patch)
        shopt -u nullglob
        for p in "${patches[@]}"; do
            echo "vendor-check: applying $p"
            patch --quiet -p1 -d "$tmp/expected" -i "$PWD/$p"
        done

        if diff -r --exclude=target "$tmp/expected" "$VENDOR_DIR"; then
            echo "vendor-check: OK ($VENDOR_DIR == upstream @ ${UPSTREAM_COMMIT:0:7} + ${#patches[@]} patch(es))"
        else
            echo "vendor-check: FAIL: $VENDOR_DIR is not upstream @ ${UPSTREAM_COMMIT:0:7} + patches" >&2
            exit 1
        fi
        ;;

    *)
        sed -n '3,11p' "$0" >&2
        exit 2
        ;;
esac
