#!/bin/sh
# Run from repo root. All mutations are in disposable exports.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
d=docs/experiments/pr-01
cargo build --offline --quiet
test_one() {
    log="$tmp/$1-$2.log"
    if (cd "$tmp/$1" && cargo test --offline --test pr_acceptance "$2" -- --exact) >"$log" 2>&1; then
        grep -q '1 passed' "$log" || exit 1
        echo pass
    else
        grep -q "test $2 ... FAILED" "$log" || { cat "$log" >&2; exit 1; }
        echo fail
    fi
}
for n in 6 7; do
    if [ "$n" = 6 ]; then
        ref=f31ba9880c4ee640d1b1cd2a963d544fa6c19feb
        reviewer=independent_route_survives_large_alternatives
        targeted=both_active_groups_matter
    else
        ref=f44e904fe272925c035c9626ecfcaee7bde5f284
        reviewer=distinguish_witnesses
        targeted=dropping_one_keeps_the_other
    fi
    tree=$(git rev-parse "$ref^{tree}")
    git archive "$tree" > "$tmp/src.tar"
    for kind in Original Mutant; do
        id=$kind$n
        dir=$tmp/$id
        mkdir "$dir"
        tar -xf "$tmp/src.tar" -C "$dir"
        if [ "$kind" = Mutant ]; then
            if [ "$n" = 6 ]; then
                f=$dir/src/usage.rs
                sed 's/\.filter(|group| group.is_subset(\&c.have))/&.take(1)/' "$f" > "$tmp/changed"
            else
                f=$dir/src/challenge.rs
                sed 's/k == removed || r.values\[k.as_str()\] == base.values\[k.as_str()\]/k == removed || given.contains(k)/' "$f" > "$tmp/changed"
            fi
            if cmp -s "$f" "$tmp/changed"; then exit 1; fi
            mv "$tmp/changed" "$f"
        fi
        (cd "$dir" && cargo test --offline --quiet) > "$tmp/$id.log"
        mkdir -p "$dir/$d"
        cp "$d"/*.px "$dir/$d/"
        cp tests/pr_acceptance.rs "$dir/tests/"
        a=$(test_one "$id" "$reviewer")
        b=$(test_one "$id" "$targeted")
        echo "let $id = Trial pr=$n suite=green implementation=$kind reviewer=$a targeted=$b" >> "$tmp/results.px"
    done
done
cat "$tmp/results.px"
diff -u "$d/results.px" "$tmp/results.px"
for n in 6 7; do
    rc=0
    target/debug/praxis challenge "$d/acceptance.px" "$d/pr$n.px" "$tmp/results.px" || rc=$?
    test "$rc" = 2
done
cargo test --offline --test pr_acceptance
