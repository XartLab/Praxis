#!/bin/sh
# Optional experiment on a disposable snapshot of the index.
set -eu
export AEL_NO_DAEMON=1
tree=$(git write-tree)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git archive "$tree" > "$tmp/source.tar"
cd "$tmp"
tar xf source.tar
git init -q
git add -f .
git -c user.name=Praxis -c user.email=local@example.invalid -c core.hooksPath=/dev/null commit -qm baseline
ael check --strict --depth
cargo build --offline --quiet
px=target/debug/praxis
spec=examples/handoff.px
term=examples/rebuild.proof.px
"$px" check "$spec" "$term"
tail -n +2 "$term" > short.px
ael check --strict
if "$px" check "$spec" short.px > diagnostic 2>&1; then
    echo "PX accepted a missing assumption" >&2
    exit 1
fi
grep -F '缺少 Timing' diagnostic

expect_drift() {
    if ael check --strict > diagnostic 2>&1; then
        echo "AEL missed $1" >&2
        exit 1
    fi
    grep -F "$1" diagnostic
    git show HEAD:src/proof.rs > src/proof.rs
}

sed 's/pub(super) fn check(/pub(crate) fn check(/' src/proof.rs > changed
mv changed src/proof.rs
expect_drift drift/signature-changed

sed '/let mut known = c.have.clone();/a\
    let _ = crate::handoff::vote(1, 1);
' src/proof.rs > changed
mv changed src/proof.rs
cargo test --offline --quiet
expect_drift arch/forbidden-dep

sed '/fn missing_or_forged() {/a\
        assert_eq!(1, 1);
' src/proof.rs > changed
mv changed src/proof.rs
expect_drift drift/verifier-modified
ael check --strict
echo "Verified PX and AEL boundaries on $tree"
