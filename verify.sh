#!/bin/sh
set -eu
tree=$(git write-tree)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git archive "$tree" > "$tmp/source.tar"
cd "$tmp"
tar xf source.tar
cargo test --offline --quiet
cargo clippy --offline --all-targets -- -D warnings
cargo run --offline --quiet -- examples/handoff.px
cargo run --offline --quiet -- judge examples/judge.px
cargo run --offline --quiet -- project audit
if [ -f .ael/system.k ]; then
    cargo run --offline --quiet -- project export-ael > generated.k
    diff -u .ael/system.k generated.k
fi
node web/build.mjs
node web/test.mjs
echo "Verified tree $tree"
