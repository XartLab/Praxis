#!/usr/bin/env bash
# Praxis (PX 0.5) Zero-Compromise Development & Soundness Gate (`./devloop.sh`)
# Modeled directly after anthropics/rattle (`antt/devloop.sh`), upgraded for Phase 4 (10 Gates):
#   1. Reject ambient RUSTFLAGS / CARGO_ENCODED_RUSTFLAGS (no silent flag override)
#   2. Static TCB boundary audit (0 external crates, 0 unsafe, 0 I/O in praxis-kernel & praxis-tools,
#      praxis-core isolated from praxis-tools/CLI, release overflow-checks = true, doc budgets)
#   3. `debug-only-places` registry audit (`docs/DEBUG_ONLY_CHECKS.md`)
#   4. `TrustedAdmission::granted_by_user` call-site allowlist audit (exact 4 sites)
#   5. Static `recursion-audit` TCB bounded-recursion registry (`docs/RECURSION_AUDIT.md`)
#   6. Full offline workspace build + test suite under `-D warnings`
#      (plus 100,000-trial `--release` differential oracle stress run under `--stress`)
#   7. Live Agent Skill Worked Example + `praxis-core --cross-check` + `--version` build-ID check
#   8. Byte-identical determinism diff + `schedule_oracle` (`--jobs 1` vs `--jobs 4` witness invariance)
#   9. Automated kernel soundness mutation suite (54/54 clean-compiling mutants must be KILLED)
#  10. 100% offline second-level compilation & `Cargo.lock` TCB budget hard gate
#      (0 external packages, isolated cold clean build <= 15.0s, warm incremental rebuild <= 3.0s)
#
# Usage:
#   ./devloop.sh                   # Full 10-gate release verification (10k oracle + 54/54 mutants + compile budget)
#   ./devloop.sh --stress          # Full 10-gate + 100,000-trial `--release` oracle & algebraic-law stress run
#   ./devloop.sh --quick           # Skip Gates 9–10 (prints mandatory QUICK_SKIP footer)
#   ./devloop.sh --affected [BASE] # Fail-Closed affected-file router (`git diff --no-renames`; escalates any kernel/manifest/unknown edit to full 10 gates)

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
QUICK=0
STRESS=0
AFFECTED=0
AFFECTED_BASE="HEAD"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --quick) QUICK=1 ;;
    --stress) STRESS=1 ;;
    --affected)
      AFFECTED=1
      if [ "$#" -ge 2 ] && [[ "$2" != --* ]]; then
        AFFECTED_BASE="$2"
        shift
      fi
      ;;
    -h|--help)
      echo "Usage: ./devloop.sh [--quick] [--stress] [--affected [BASE]]"
      exit 0
      ;;
    *)
      echo "error: unknown flag '$1'" >&2
      exit 2
      ;;
  esac
  shift
done

# Auto-discover sandbox rustup/cargo if not already on PATH.
if ! command -v cargo >/dev/null 2>&1 && [ -x /tmp/cargo/bin/cargo ]; then
  export RUSTUP_HOME="${RUSTUP_HOME:-/tmp/rustup}"
  export CARGO_HOME="${CARGO_HOME:-/tmp/cargo}"
  export PATH="/tmp/cargo/bin:$PATH"
fi

# Optional Fail-Closed `--affected` lane classifier (modeled on arena0/scripts/check-affected.sh).
# Any git error, empty repo metadata, Cargo manifest/lock, kernel/core/devloop change, or unknown path
# escalates Fail-Closed to `full` (all 10 gates).
AFFECTED_LANE="full"
if [ "$AFFECTED" -eq 1 ]; then
  AFFECTED_LANE="$(python3 - "$ROOT" "$AFFECTED_BASE" <<'PY'
import subprocess, sys

root, base = sys.argv[1], sys.argv[2]
try:
    diff = subprocess.run(
        ["git", "diff", "--name-only", "--no-renames", base],
        cwd=root, capture_output=True, text=True, check=True,
    )
    status = subprocess.run(
        ["git", "status", "--porcelain", "--untracked-files=all"],
        cwd=root, capture_output=True, text=True, check=True,
    )
except Exception:
    print("full")
    sys.exit(0)

changed = set()
for line in diff.stdout.splitlines():
    p = line.strip()
    if p:
        changed.add(p)
for line in status.stdout.splitlines():
    if len(line) >= 4:
        p = line[3:].strip()
        if " -> " in p:
            print("full")
            sys.exit(0)
        if p:
            changed.add(p)

if not changed:
    print("full")
    sys.exit(0)

docs_only = True
cli_only = True
for p in sorted(changed):
    if p in ("AGENTS.md", "README.md") or p.startswith(("docs/", "skills/", "examples/")):
        continue
    docs_only = False
    if p.startswith(("src/", "tests/")):
        continue
    cli_only = False
    break

if docs_only:
    print("docs")
elif cli_only:
    print("cli")
else:
    print("full")
PY
)"
  echo "[Affected Router] base=${AFFECTED_BASE} -> lane=${AFFECTED_LANE} (Fail-Closed)"
fi

# Gate 1: Reject ambient RUSTFLAGS / CARGO_ENCODED_RUSTFLAGS (Rattle/AnTT discipline).
echo "[Gate 1/10] Checking ambient RUSTFLAGS hygiene..."
if [ -n "${RUSTFLAGS:-}" ] || [ -n "${CARGO_ENCODED_RUSTFLAGS:-}" ]; then
  echo "FAIL [Gate 1]: ambient RUSTFLAGS or CARGO_ENCODED_RUSTFLAGS is set. Unset them before running ./devloop.sh." >&2
  exit 1
fi

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/praxis_target}"

# Gates 2–5: Fast static TCB audits (run concurrently in parallel background lanes).
TMP_LANE_DIR="$(mktemp -d /tmp/praxis_devloop.XXXXXX)"
trap 'rm -rf "$TMP_LANE_DIR"' EXIT

echo "[Gates 2-5/10] Running parallel static TCB, debug-only, TrustedAdmission, and recursion audits..."

# Lane A: Gate 2 (TCB boundaries, zero external crates, exact dep closure, zero unsafe, zero I/O, budgets)
python3 - "$ROOT" >"$TMP_LANE_DIR/gate2.log" 2>&1 <<'PY' &
import json, pathlib, re, subprocess, sys

root = pathlib.Path(sys.argv[1])

# 2a. Release overflow-checks = true in root Cargo.toml
root_toml = (root / "Cargo.toml").read_text(encoding="utf-8")
if not re.search(r"\[profile\.release\][\s\S]*?overflow-checks\s*=\s*true", root_toml):
    sys.exit("FAIL [Gate 2a]: [profile.release] overflow-checks = true missing in Cargo.toml")

# 2b. Zero external crates across all Cargo.toml manifests
allowed_local = {"praxis-kernel", "praxis-tools"}
for toml_path in [
    root / "Cargo.toml",
    root / "crates/praxis-kernel/Cargo.toml",
    root / "crates/praxis-core/Cargo.toml",
    root / "crates/praxis-tools/Cargo.toml",
]:
    txt = toml_path.read_text(encoding="utf-8")
    in_deps = False
    for line in txt.splitlines():
        s = line.strip()
        if s.startswith("["):
            in_deps = s in ("[dependencies]", "[dev-dependencies]", "[build-dependencies]")
            continue
        if in_deps and s and not s.startswith("#") and "=" in s:
            dep = s.split("=", 1)[0].strip()
            if dep not in allowed_local:
                sys.exit(f"FAIL [Gate 2b]: forbidden external dependency '{dep}' in {toml_path}")
            if "path" not in s:
                sys.exit(f"FAIL [Gate 2b]: dependency '{dep}' in {toml_path} must be a local path dep")

# 2c. praxis-core must depend ONLY on praxis-kernel (never praxis CLI or praxis-tools)
core_toml = (root / "crates/praxis-core/Cargo.toml").read_text(encoding="utf-8")
if re.search(r"^\s*praxis(?:-tools)?\s*=", core_toml, re.M):
    sys.exit("FAIL [Gate 2c]: praxis-core must not depend on root praxis or praxis-tools crate")

# 2d. `#![forbid(unsafe_code)]` in every crate root and zero `unsafe` keywords in src/crates
crate_roots = [
    root / "crates/praxis-kernel/src/lib.rs",
    root / "crates/praxis-core/src/lib.rs",
    root / "crates/praxis-core/src/main.rs",
    root / "crates/praxis-tools/src/lib.rs",
    root / "src/lib.rs",
    root / "src/main.rs",
]
for cr in crate_roots:
    if "#![forbid(unsafe_code)]" not in cr.read_text(encoding="utf-8"):
        sys.exit(f"FAIL [Gate 2d]: missing #![forbid(unsafe_code)] in {cr}")

for rs in list((root / "crates").rglob("*.rs")) + list((root / "src").rglob("*.rs")):
    for lineno, line in enumerate(rs.read_text(encoding="utf-8").splitlines(), 1):
        code = line.split("//", 1)[0]
        if "#![forbid(unsafe_code)]" in code:
            continue
        if re.search(r"\bunsafe\b", code):
            sys.exit(f"FAIL [Gate 2d]: unsafe keyword found at {rs.relative_to(root)}:{lineno}")

# 2e. Zero std::fs / std::process / std::net in BOTH crates/praxis-kernel/src and crates/praxis-tools/src
forbidden_io = re.compile(r"\bstd::(?:fs|process|net)\b|\bFile::open\b|\bCommand::new\b")
for pure_sub in ["crates/praxis-kernel/src", "crates/praxis-tools/src"]:
    for rs in (root / pure_sub).rglob("*.rs"):
        for lineno, line in enumerate(rs.read_text(encoding="utf-8").splitlines(), 1):
            code = line.split("//", 1)[0]
            if forbidden_io.search(code):
                sys.exit(f"FAIL [Gate 2e]: forbidden I/O in {pure_sub} at {rs.relative_to(root)}:{lineno}: {line.strip()}")

# 2f. Skill & AGENTS.md line budgets (all role-separated skills <= 260L, AGENTS.md <= 20L)
agents_lines = len((root / "AGENTS.md").read_text(encoding="utf-8").splitlines())
if agents_lines > 20:
    sys.exit(f"FAIL [Gate 2f]: AGENTS.md exceeds 20-line budget ({agents_lines} lines)")
skill_paths = sorted((root / "skills").glob("*/SKILL.md"))
if len(skill_paths) < 4:
    sys.exit(f"FAIL [Gate 2f]: expected >= 4 role-separated skills under skills/*/SKILL.md, found {len(skill_paths)}")
skill_summary = []
for sp in skill_paths:
    n = len(sp.read_text(encoding="utf-8").splitlines())
    if n > 260:
        sys.exit(f"FAIL [Gate 2f]: {sp.relative_to(root)} exceeds 260-line budget ({n} lines)")
    skill_summary.append(f"{sp.parent.name}={n}L")

# 2g. Exact resolved 4-crate dependency closure via `cargo metadata --offline` (arena0 check-deps pattern)
meta_out = subprocess.run(
    ["cargo", "metadata", "--offline", "--format-version", "1"],
    cwd=root, capture_output=True, text=True,
)
if meta_out.returncode != 0:
    sys.exit(f"FAIL [Gate 2g]: cargo metadata --offline failed:\n{meta_out.stderr}")
meta = json.loads(meta_out.stdout)
expected_closure = {
    "praxis-kernel": set(),
    "praxis-core": {"praxis-kernel"},
    "praxis-tools": {"praxis-kernel"},
    "praxis": {"praxis-kernel", "praxis-tools"},
}
pkgs = {p["name"]: p for p in meta["packages"]}
if set(pkgs.keys()) != set(expected_closure.keys()):
    sys.exit(f"FAIL [Gate 2g]: unexpected package set in cargo metadata: {sorted(pkgs.keys())}")
for name, exp_deps in expected_closure.items():
    actual_deps = {d["name"] for d in pkgs[name]["dependencies"]}
    if actual_deps != exp_deps:
        sys.exit(f"FAIL [Gate 2g]: crate '{name}' dependency closure mismatch: actual={sorted(actual_deps)} vs expected={sorted(exp_deps)}")

print(f"  [Gate 2 OK] zero external crates, exact 4-crate dep closure locked, zero unsafe, zero I/O in praxis-kernel & praxis-tools, AGENTS.md={agents_lines}L, skills=[{', '.join(skill_summary)}]")
PY
PID_G2=$!

# Lane B: Gate 3 (`debug-only-places` registry audit)
python3 - "$ROOT" >"$TMP_LANE_DIR/gate3.log" 2>&1 <<'PY' &
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
doc = (root / "docs/DEBUG_ONLY_CHECKS.md").read_text(encoding="utf-8")
registered = set(re.findall(r"`((?:crates|src)/[^`]+:\d+)`", doc))

found = set()
pat = re.compile(r"\bdebug_assert(?:_eq|_ne)?!|\bdebug_assertions\b")
for rs in list((root / "crates").rglob("*.rs")) + list((root / "src").rglob("*.rs")):
    rel = rs.relative_to(root).as_posix()
    for lineno, line in enumerate(rs.read_text(encoding="utf-8").splitlines(), 1):
        code = line.split("//", 1)[0]
        if pat.search(code):
            found.add(f"{rel}:{lineno}")

unregistered = sorted(found - registered)
stale = sorted(registered - found)
if unregistered:
    sys.exit(f"FAIL [Gate 3]: unregistered debug-only check(s): {unregistered}")
if stale:
    sys.exit(f"FAIL [Gate 3]: stale entry in docs/DEBUG_ONLY_CHECKS.md: {stale}")
print(f"  [Gate 3 OK] {len(found)} debug-only check(s), 100% matched against docs/DEBUG_ONLY_CHECKS.md ({sorted(found)})")
PY
PID_G3=$!

# Lane C: Gate 4 (`TrustedAdmission::granted_by_user` call-site allowlist audit)
python3 - "$ROOT" >"$TMP_LANE_DIR/gate4.log" 2>&1 <<'PY' &
import pathlib, sys

root = pathlib.Path(sys.argv[1])
allowed_file = "crates/praxis-kernel/src/praxis.rs"
expected_count = 4

hits = []
for rs in list((root / "crates").rglob("*.rs")) + list((root / "src").rglob("*.rs")):
    rel = rs.relative_to(root).as_posix()
    for lineno, line in enumerate(rs.read_text(encoding="utf-8").splitlines(), 1):
        code = line.split("//", 1)[0]
        if "TrustedAdmission::granted_by_user(" in code:
            hits.append(f"{rel}:{lineno}")
            if rel != allowed_file:
                sys.exit(f"FAIL [Gate 4]: unauthorized TrustedAdmission::granted_by_user call at {rel}:{lineno}")

if len(hits) != expected_count:
    sys.exit(f"FAIL [Gate 4]: expected {expected_count} TrustedAdmission::granted_by_user call sites, found {len(hits)}: {hits}")
print(f"  [Gate 4 OK] exact {len(hits)} audited TrustedAdmission::granted_by_user call sites ({hits})")
PY
PID_G4=$!

# Lane D: Gate 5 (Static `recursion-audit` against docs/RECURSION_AUDIT.md)
python3 - "$ROOT" >"$TMP_LANE_DIR/gate5.log" 2>&1 <<'PY' &
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
doc = (root / "docs/RECURSION_AUDIT.md").read_text(encoding="utf-8")
registered = set(re.findall(r"`(crates/[^`]+:\d+)`\s*\(`([a-zA-Z_][a-zA-Z0-9_]*)`\)", doc))

str_lit = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])\'')
fn_def = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?fn\s+([a-zA-Z_][a-zA-Z0-9_]*)\b")
found = set()
for sub in ["crates/praxis-kernel/src", "crates/praxis-core/src", "crates/praxis-tools/src"]:
    for rs in sorted((root / sub).rglob("*.rs")):
        rel = rs.relative_to(root).as_posix()
        lines = rs.read_text(encoding="utf-8").splitlines()
        cur_fn, cur_start, brace, seen_open = None, 0, 0, False
        for i, l in enumerate(lines, 1):
            code_nostr = str_lit.sub('""', l).split("//", 1)[0]
            m = fn_def.match(code_nostr)
            if m and cur_fn is None:
                cur_fn, cur_start, brace, seen_open = m.group(1), i, 0, False
            if cur_fn is not None:
                opens, closes = code_nostr.count("{"), code_nostr.count("}")
                if opens > 0:
                    seen_open = True
                brace += opens - closes
                if i > cur_start and re.search(rf"\b{re.escape(cur_fn)}\s*\(", code_nostr):
                    if not re.search(rf"\.\s*{re.escape(cur_fn)}\s*\(", code_nostr) or re.search(rf"self\.\s*{re.escape(cur_fn)}\s*\(", code_nostr):
                        found.add((f"{rel}:{cur_start}", cur_fn))
                if seen_open and brace <= 0:
                    cur_fn, seen_open = None, False

unregistered = sorted(found - registered)
stale = sorted(registered - found)
if unregistered:
    sys.exit(f"FAIL [Gate 5]: unregistered recursive TCB function(s): {unregistered}")
if stale:
    sys.exit(f"FAIL [Gate 5]: stale entry in docs/RECURSION_AUDIT.md: {stale}")
print(f"  [Gate 5 OK] {len(found)} bounded recursive TCB helper(s), 100% matched against docs/RECURSION_AUDIT.md (0 recursion in gate/praxis/obs/mutate/vet/ref_oracle)")
PY
PID_G5=$!

LANE_FAIL=0
for p_name in "2:$PID_G2" "3:$PID_G3" "4:$PID_G4" "5:$PID_G5"; do
  g="${p_name%%:*}"
  pid="${p_name##*:}"
  if ! wait "$pid"; then
    cat "$TMP_LANE_DIR/gate${g}.log" >&2
    LANE_FAIL=1
  else
    cat "$TMP_LANE_DIR/gate${g}.log"
  fi
done
if [ "$LANE_FAIL" -ne 0 ]; then
  exit 1
fi

# Gate 6: Full offline workspace build + test suite (incl. 100k `--release` stress lane when `--stress` is set).
if [ "$AFFECTED_LANE" = "docs" ]; then
  echo "[Gate 6/10] Building binaries (docs-only --affected lane; full cargo test deferred)..."
  RUSTFLAGS="-D warnings" cargo build --workspace --offline --bins
else
  echo "[Gate 6/10] Building binaries and running full offline workspace test suite (-D warnings)..."
  RUSTFLAGS="-D warnings" cargo build --workspace --offline --bins
  RUSTFLAGS="-D warnings" cargo test --workspace --offline
  if [ "$STRESS" -eq 1 ]; then
    echo "[Gate 6b/10] Running 100,000-trial --release differential oracle & algebraic-law stress lane..."
    PRAXIS_ORACLE_TRIALS=100000 RUSTFLAGS="-D warnings" cargo test --release -p praxis-core --test algebraic_laws_and_oracle --offline -- --nocapture
  fi
fi

PRAXIS_BIN="$CARGO_TARGET_DIR/debug/praxis"
CORE_BIN="$CARGO_TARGET_DIR/debug/praxis-core"

# Gate 7: Embedded skill parity + Live Agent Skill Worked Example + 4 recipes + `praxis-core --cross-check` + `--version` build-ID + E_* error-catalog sync.
echo "[Gate 7/10] Verifying embedded skills parity, SKILL.md Worked Example + 4 recipes, praxis-core --cross-check, kernel build ID, and E_* error catalog sync..."
"$PRAXIS_BIN" skill verify --target skills --root "$ROOT" >/dev/null
for sk_name in praxis praxis-review praxis-kernel-dev praxis-init; do
  "$PRAXIS_BIN" skill show "$sk_name" > "$TMP_LANE_DIR/skill_${sk_name}.md"
  diff -u "$ROOT/skills/${sk_name}/SKILL.md" "$TMP_LANE_DIR/skill_${sk_name}.md"
done

python3 - "$ROOT/skills/praxis/SKILL.md" "$ROOT/skills/praxis/references/recipes.md" "$TMP_LANE_DIR" <<'PY'
import pathlib, re, sys
out_dir = pathlib.Path(sys.argv[3])

md = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
m = re.search(r"<!-- WORKED_EXAMPLE_START -->\s*```px\s*\n([\s\S]*?)```\s*<!-- WORKED_EXAMPLE_END -->", md)
if not m:
    sys.exit("FAIL [Gate 7]: could not locate WORKED_EXAMPLE_START..END block in skills/praxis/SKILL.md")
(out_dir / "worked_example.px").write_text(m.group(1), encoding="utf-8")

rec_md = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
recipes = re.findall(r"<!-- RECIPE_START:([a-zA-Z0-9_-]+) -->\s*```px\s*\n([\s\S]*?)```\s*<!-- RECIPE_END -->", rec_md)
if len(recipes) < 4:
    sys.exit(f"FAIL [Gate 7]: expected >= 4 machine-checked recipes in skills/praxis/references/recipes.md, found {len(recipes)}")
names = []
for name, body in recipes:
    (out_dir / f"recipe_{name}.px").write_text(body, encoding="utf-8")
    names.append(name)
(out_dir / "recipe_names.txt").write_text("\n".join(names) + "\n", encoding="utf-8")
PY

"$PRAXIS_BIN" check "$TMP_LANE_DIR/worked_example.px" --strict-jargon >/dev/null
"$PRAXIS_BIN" handback "$TMP_LANE_DIR/worked_example.px" --strict-jargon >/dev/null
"$CORE_BIN" "$TMP_LANE_DIR/worked_example.px" --cross-check --out-axioms "$TMP_LANE_DIR/worked.axioms" >/dev/null
grep -q "^kernel_checked: true$" "$TMP_LANE_DIR/worked.axioms"
grep -q "^kernel_build_id: [0-9a-f]\{64\}$" "$TMP_LANE_DIR/worked.axioms"

RECIPE_COUNT=0
while IFS= read -r rname; do
  [ -z "$rname" ] && continue
  "$PRAXIS_BIN" check "$TMP_LANE_DIR/recipe_${rname}.px" --strict-jargon >/dev/null
  "$PRAXIS_BIN" handback "$TMP_LANE_DIR/recipe_${rname}.px" --strict-jargon >/dev/null
  "$CORE_BIN" "$TMP_LANE_DIR/recipe_${rname}.px" --cross-check --out-axioms "$TMP_LANE_DIR/recipe_${rname}.axioms" >/dev/null
  grep -q "^kernel_checked: true$" "$TMP_LANE_DIR/recipe_${rname}.axioms"
  RECIPE_COUNT=$((RECIPE_COUNT + 1))
done < "$TMP_LANE_DIR/recipe_names.txt"

V_PRAXIS="$("$PRAXIS_BIN" --version)"
V_CORE="$("$CORE_BIN" --version)"
BID_P="$(echo "$V_PRAXIS" | sed -n 's/.*kernel_build_id: \([0-9a-f]\{64\}\).*/\1/p')"
BID_C="$(echo "$V_CORE" | sed -n 's/.*kernel_build_id: \([0-9a-f]\{64\}\).*/\1/p')"
if [ -z "$BID_P" ] || [ "$BID_P" != "$BID_C" ]; then
  echo "FAIL [Gate 7]: PRAXIS_KERNEL_BUILD_ID mismatch between praxis ('$BID_P') and praxis-core ('$BID_C')" >&2
  exit 1
fi

# Gate 7b: Bidirectional sync between Rust source `E_*` codes and `skills/praxis/references/errors.md`, plus exit codes 0/1/3/4.
python3 - "$ROOT" "$RECIPE_COUNT" <<'PY'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
recipe_count = int(sys.argv[2])
src_codes = set()
str_re = re.compile(r'"(?:\\.|[^"\\])*"')
code_re = re.compile(r'\b(E_[A-Z][A-Z0-9_]{2,})\b')
for sub in ["crates/praxis-kernel/src", "crates/praxis-core/src", "crates/praxis-tools/src", "src"]:
    for rs in (root / sub).rglob("*.rs"):
        txt = rs.read_text(encoding="utf-8")
        # Strip #[cfg(test)] mod tests tail so synthetic test codes don't pollute runtime catalog
        prod = txt.split("#[cfg(test)]", 1)[0]
        # Remove // comments line-by-line while preserving string literals
        clean_lines = []
        for line in prod.splitlines():
            trimmed = line.lstrip()
            if trimmed.startswith("//"):
                continue
            clean_lines.append(line)
        clean_prod = "\n".join(clean_lines)
        for lit in str_re.findall(clean_prod):
            for m in code_re.finditer(lit):
                src_codes.add(m.group(1))

err_md = (root / "skills/praxis/references/errors.md").read_text(encoding="utf-8")
doc_codes = set(re.findall(r"`(E_[A-Z0-9_]+)`", err_md))

missing_in_doc = sorted(src_codes - doc_codes)
stale_in_doc = sorted(doc_codes - src_codes)
if missing_in_doc:
    sys.exit(f"FAIL [Gate 7b]: E_* error codes in Rust source missing from skills/praxis/references/errors.md: {missing_in_doc}")
if stale_in_doc:
    sys.exit(f"FAIL [Gate 7b]: stale E_* error codes in skills/praxis/references/errors.md not found in Rust source: {stale_in_doc}")

for exit_code in ("0", "1", "3", "4"):
    if not re.search(rf"(?m)^\|\s*`?{exit_code}`?\s*\|", err_md):
        sys.exit(f"FAIL [Gate 7b]: exit code '{exit_code}' missing from skills/praxis/references/errors.md table")

print(f"  OK: 4/4 embedded skills byte-verified + SKILL.md Worked Example + {recipe_count}/4 recipes + praxis-core --cross-check + {len(src_codes)}/{len(doc_codes)} E_* codes & exit codes (0/1/3/4) synced")
PY
echo "  OK: build_id=${BID_P:0:12}.."

if [ "$AFFECTED_LANE" = "docs" ]; then
  echo "[Gates 8-10/10] SKIPPED due to --affected (lane=docs)"
  echo "SKIPPED_GATES: full-test-suite,determinism-oracle,kernel-mutation-tests,offline-compile-budget"
  echo "AFFECTED_SKIP: full-test-suite,determinism-oracle,kernel-mutation-tests,offline-compile-budget"
  exit 0
fi

# Gate 8: Byte-identical determinism diff + `schedule_oracle` (`--jobs 1` vs `--jobs 4` witness invariance).
echo "[Gate 8/10] Checking byte-identical determinism + schedule_oracle (--jobs 1 vs --jobs 4)..."
for target_px in "$ROOT/examples/v05/delegated_release.px" "$ROOT/examples/v05/historicity_and_broke.px" "$ROOT/examples/v05/tdx_conflict_grounded.px"; do
  "$PRAXIS_BIN" check "$target_px" --strict-jargon --json > "$TMP_LANE_DIR/c1.out"
  "$PRAXIS_BIN" check "$target_px" --strict-jargon --json > "$TMP_LANE_DIR/c2.out"
  diff -u "$TMP_LANE_DIR/c1.out" "$TMP_LANE_DIR/c2.out"

  "$PRAXIS_BIN" handback "$target_px" --strict-jargon --full > "$TMP_LANE_DIR/h1.out"
  "$PRAXIS_BIN" handback "$target_px" --strict-jargon --full > "$TMP_LANE_DIR/h2.out"
  diff -u "$TMP_LANE_DIR/h1.out" "$TMP_LANE_DIR/h2.out"

  "$CORE_BIN" "$target_px" --cross-check > "$TMP_LANE_DIR/k1.out"
  "$CORE_BIN" "$target_px" --cross-check > "$TMP_LANE_DIR/k2.out"
  diff -u "$TMP_LANE_DIR/k1.out" "$TMP_LANE_DIR/k2.out"
done

# Schedule oracle: run real `--witness-mutate` with `--jobs 1` vs `--jobs 4` and verify identical witness payload.
SCHED_DIR="$TMP_LANE_DIR/sched_oracle"
mkdir -p "$SCHED_DIR"
cat >"$SCHED_DIR/calc.py" <<'EOF'
def score(x, y):
    if x >= 10 and y != 0:
        return x + y
    return 0 if x <= 0 else x - y
EOF
cat >"$SCHED_DIR/test_calc.py" <<'EOF'
from calc import score
assert score(10, 5) == 15
assert score(10, 0) == 10
assert score(5, 2) == 3
assert score(0, 2) == 0
EOF
cat >"$SCHED_DIR/sched.px" <<'EOF'
tobe g_s "计分规则准确无误" by=owner
relation r_s "正常与边界输入下计分结果正确" { under=g_s, cancel="计分结果偏差", source="owner-req" }
subject s_s { kind=cases, run="python3 test_calc.py", scope="calc.py" }
claim c_s for r_s { modality=cases, subject=s_s, outcome=green, rev="v1" }
EOF
(cd "$SCHED_DIR" && "$PRAXIS_BIN" observe sched.px --subject s_s --rev v1 --witness-mutate --max-mutants 8 --seed 99 --jobs 1 --log j1.obs.jsonl >/dev/null)
(cd "$SCHED_DIR" && "$PRAXIS_BIN" observe sched.px --subject s_s --rev v1 --witness-mutate --max-mutants 8 --seed 99 --jobs 4 --log j4.obs.jsonl >/dev/null)
python3 - "$SCHED_DIR/j1.obs.jsonl" "$SCHED_DIR/j4.obs.jsonl" <<'PY'
import json, sys
j1 = json.loads(open(sys.argv[1]).read().strip())
j4 = json.loads(open(sys.argv[2]).read().strip())
for k in ("scope_sha256", "command_sha256", "kernel_build_id", "mut_engine", "mut_op", "mut_file", "mut_line", "mut_scope_sha256", "mut_tested", "mut_killed", "mut_survived", "mut_compile_err", "mut_timeout"):
    if j1.get(k) != j4.get(k):
        sys.exit(f"FAIL [Gate 8 schedule_oracle]: mismatch on '{k}': jobs=1={j1.get(k)} vs jobs=4={j4.get(k)}")
assert j1["mut_killed"] >= 1
print(f"  OK: byte-identical determinism + schedule_oracle (--jobs 1 == --jobs 4: {j1['mut_killed']}/{j1['mut_tested']} killed, witness={j1['mut_op']}@{j1['mut_file']}:{j1['mut_line']})")
PY

if [ "$AFFECTED_LANE" = "cli" ]; then
  echo "[Gates 9-10/10] SKIPPED due to --affected (lane=cli)"
  echo "SKIPPED_GATES: kernel-mutation-tests,offline-compile-budget"
  echo "AFFECTED_SKIP: kernel-mutation-tests,offline-compile-budget"
  exit 0
fi

if [ "$QUICK" -eq 1 ]; then
  echo "[Gates 9-10/10] SKIPPED due to --quick"
  echo "SKIPPED_GATES: kernel-mutation-tests,offline-compile-budget"
  echo "QUICK_SKIP: kernel-mutation-tests,offline-compile-budget"
  exit 0
fi

# Gate 9: Automated kernel & tools soundness mutation suite (56/56 clean-compiling mutants must be KILLED).
echo "[Gate 9/10] Running 56/56 automated kernel soundness mutation tests (clean-compiling mutants in /tmp)..."
MUT_STAGE="/tmp/praxis_mut_stage_$$"
MUT_TARGET="/tmp/praxis_mut_target"
COLD_TARGET="/tmp/praxis_cold_budget_$$"
mkdir -p "$MUT_STAGE"
trap 'rm -rf "$TMP_LANE_DIR" "$MUT_STAGE" "$COLD_TARGET"' EXIT

python3 - "$ROOT" "$MUT_STAGE" "$MUT_TARGET" <<'PY'
import os, pathlib, shutil, subprocess, sys

root = pathlib.Path(sys.argv[1])
stage = pathlib.Path(sys.argv[2])
mut_target = sys.argv[3]

for item in ["Cargo.toml", "Cargo.lock", "crates", "src", "tests", "examples", "skills"]:
    src = root / item
    if src.is_dir():
        shutil.copytree(src, stage / item, dirs_exist_ok=True)
    elif src.is_file():
        shutil.copy2(src, stage / item)

env = os.environ.copy()
env["CARGO_TARGET_DIR"] = mut_target
env["RUSTFLAGS"] = "-D warnings"

warm = subprocess.run(
    ["cargo", "build", "--workspace", "--offline", "--bins"],
    cwd=stage, env=env, capture_output=True, text=True
)
if warm.returncode != 0:
    sys.exit(f"FAIL [Gate 9]: warm mutation build failed:\n{warm.stderr}")

mutants = [
    # --- Phase 1 Kernel Soundness Mutants (M1..M8) ---
    (
        "M1_empty_check_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        '"true" | ":" | "exit 0" | "/bin/true" | "/usr/bin/true" | "echo ok" | "echo pass"',
        '"__never_match_noop__"',
        ["-p", "praxis", "--test", "kernel_v05"],
    ),
    (
        "M2_obs_chain_tamper_bypass",
        "crates/praxis-kernel/src/obs.rs",
        "if rec.record_hash != recomputed {",
        "if false && rec.record_hash != recomputed {",
        ["-p", "praxis", "--test", "hardening_rattle_ssot"],
    ),
    (
        "M3_stale_obs_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "else if rec.command_sha256 != cur_cmd_sha\n                                        || rec.artifact_sha256 != cur_art_sha\n                                        || scope_drifted",
        "else if false && (rec.command_sha256 != cur_cmd_sha || rec.artifact_sha256 != cur_art_sha || scope_drifted)",
        ["-p", "praxis", "--test", "hardening_rattle_ssot"],
    ),
    (
        "M4_require_obs_log_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "} else if opts.require_obs_log {",
        "} else if false && opts.require_obs_log {",
        ["-p", "praxis", "--test", "hardening_rattle_ssot"],
    ),
    (
        "M5_seen_green_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "if c.outcome == Some(Outcome::Red) && c.verdict.is_supporting() {",
        "if false && c.outcome == Some(Outcome::Red) && c.verdict.is_supporting() {",
        ["-p", "praxis", "--test", "kernel_v05"],
    ),
    (
        "M6_bfs_taint_isolation_bypass",
        "crates/praxis-kernel/src/gate.rs",
        "if visited_downstream.insert(dep_rel.clone()) {",
        "if false && visited_downstream.insert(dep_rel.clone()) {",
        ["-p", "praxis", "--test", "hardening_rattle_ssot"],
    ),
    (
        "M7_vague_lock_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "if rel.determinacy == Determinacy::Vague",
        "if false && rel.determinacy == Determinacy::Vague",
        ["-p", "praxis", "--test", "hardening_rattle_ssot"],
    ),
    (
        "M8_the_net_overclaim_bypass",
        "crates/praxis-tools/src/render.rs",
        "if lower_body.contains(&phrase.to_ascii_lowercase()) {",
        "if false && lower_body.contains(&phrase.to_ascii_lowercase()) {",
        ["-p", "praxis", "--test", "hardening_rattle_ssot"],
    ),
    # --- Phase 2 Kernel Soundness Mutants (M9..M16) ---
    (
        "M9_scope_sha256_stale_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "cur_scope_sha.is_empty() || rec.scope_sha256 != cur_scope_sha",
        "false && (cur_scope_sha.is_empty() || rec.scope_sha256 != cur_scope_sha)",
        ["-p", "praxis", "--test", "fuzz_and_phase2"],
    ),
    (
        "M10_invalid_scope_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "if let Some(err_msg) = invalid_scope_subjects.get(&subj.id) {",
        "if let Some(err_msg) = invalid_scope_subjects.get(&subj.id).filter(|_| false) {",
        ["-p", "praxis", "--test", "fuzz_and_phase2"],
    ),
    (
        "M11_git_anchor_bypass_audit_omission",
        "crates/praxis-kernel/src/praxis.rs",
        "if opts.git_anchor_bypass {",
        "if false && opts.git_anchor_bypass {",
        ["-p", "praxis", "--test", "fuzz_and_phase2"],
    ),
    (
        "M12_spec_pins_empty_bypass",
        "crates/praxis-kernel/src/pin.rs",
        "compute_pins_pure(prog, &ArtifactMap::new())",
        "{ let _ = prog; BTreeMap::new() }",
        ["-p", "praxis", "--test", "fuzz_and_phase2"],
    ),
    (
        "M13_require_seen_red_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "} else if opts.require_seen_red {",
        "} else if false && opts.require_seen_red {",
        ["-p", "praxis", "--test", "fuzz_and_phase2"],
    ),
    (
        "M14_seen_red_outcome_validation_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "|| red_rec.outcome != Outcome::Red",
        "|| (false && red_rec.outcome != Outcome::Red)",
        ["-p", "praxis", "--test", "fuzz_and_phase2"],
    ),
    (
        "M15_morphological_code_leak_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "bytes.windows(2).any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())",
        "false && bytes.windows(2).any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())",
        ["-p", "praxis", "--test", "fuzz_and_phase2"],
    ),
    (
        "M16_the_net_opening_count_bypass",
        "crates/praxis-tools/src/render.rs",
        "if m != expected_held.len() || n != total_rels {",
        "if false && (m != expected_held.len() || n != total_rels) {",
        ["-p", "praxis", "--test", "fuzz_and_phase2"],
    ),
    # --- Phase 3 Kernel Soundness Mutants (M17..M24) ---
    (
        "M17_mw_killed_zero_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "let inv3_nonempty_clean = mw.killed >= 1",
        "let inv3_nonempty_clean = true || mw.killed >= 1",
        ["-p", "praxis", "--test", "phase3_mutation_and_ablation"],
    ),
    (
        "M18_mw_same_scope_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "&& mw.mutated_scope_sha256 != cur_scope_sha\n                                        && mw.mutated_scope_sha256 != red_rec.scope_sha256;",
        "&& (true || (mw.mutated_scope_sha256 != cur_scope_sha && mw.mutated_scope_sha256 != red_rec.scope_sha256));",
        ["-p", "praxis", "--test", "phase3_mutation_and_ablation"],
    ),
    (
        "M19_require_mutation_witness_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "if opts.require_mutation_witness {\n                                            // I18 strict lane:",
        "if false && opts.require_mutation_witness {\n                                            // I18 strict lane:",
        ["-p", "praxis", "--test", "phase3_mutation_and_ablation"],
    ),
    (
        "M20_calibration_measured_upgrade_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "a.calibration = EvidenceCalibration::Measured;",
        "a.calibration = EvidenceCalibration::Manual;",
        ["-p", "praxis", "--test", "phase3_mutation_and_ablation"],
    ),
    (
        "M21_the_net_roundtrip_broke_bypass",
        "crates/praxis-tools/src/render.rs",
        'if *ever_broke && !item.raw_line.contains("历史曾破损") {',
        'if false && *ever_broke && !item.raw_line.contains("历史曾破损") {',
        ["-p", "praxis", "--test", "phase3_mutation_and_ablation"],
    ),
    (
        "M22_the_net_boundary_disclosure_bypass",
        "crates/praxis-tools/src/render.rs",
        "if proposed_count > 0 || hole_count > 0 || bypass_count > 0 {\n            match &parsed.boundary_note {",
        "if false && (proposed_count > 0 || hole_count > 0 || bypass_count > 0) {\n            match &parsed.boundary_note {",
        ["-p", "praxis", "--test", "phase3_mutation_and_ablation"],
    ),
    (
        "M23_mutate_arid_test_block_bypass",
        "crates/praxis-tools/src/mutate.rs",
        "if cfg.arid_filter && test_lines[line_idx] {",
        "if false && cfg.arid_filter && test_lines[line_idx] {",
        ["-p", "praxis-tools", "--test", "tools_algebraic_laws"],
    ),
    (
        "M24_self_loop_taint_seed_bypass",
        "crates/praxis-kernel/src/gate.rs",
        "cycle_nodes.insert(r.id.clone());",
        "let _ = &r.id;",
        ["-p", "praxis-core", "--test", "algebraic_laws_and_oracle"],
    ),
    # --- Phase 4 Kernel Soundness Mutants (M25..M32) ---
    (
        "M25_slot_match_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "record_slot == required_slot",
        "{ let _ = (record_slot, required_slot); true }",
        ["-p", "praxis", "--test", "phase4_antt_depth"],
    ),
    (
        "M26_without_holes_contamination_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "has_trusted_admissions || has_sorry_or_hole",
        "{ let _ = (has_trusted_admissions, has_sorry_or_hole); false }",
        ["-p", "praxis", "--test", "phase4_antt_depth"],
    ),
    (
        "M27_kill_ratio_threshold_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "compute_kill_ratio_pct(mw) >= (min_pct as usize)",
        "{ let _ = (mw, min_pct); true }",
        ["-p", "praxis", "--test", "phase4_antt_depth"],
    ),
    (
        "M28_kill_ratio_timeout_denominator_pollution",
        "crates/praxis-kernel/src/obs.rs",
        "let evaluable = mw.killed.saturating_add(mw.survived);",
        "let evaluable = mw.killed.saturating_add(mw.survived).saturating_add(mw.compile_errors).saturating_add(mw.timeouts);",
        ["-p", "praxis", "--test", "phase4_antt_depth"],
    ),
    (
        "M29_diff_changed_lines_filter_bypass",
        "crates/praxis-tools/src/mutate.rs",
        "if !is_changed {",
        "if false && !is_changed {",
        ["-p", "praxis", "--test", "phase4_antt_depth"],
    ),
    (
        "M30_diff_dev_null_deletion_leak",
        "crates/praxis-tools/src/mutate.rs",
        'if trimmed == "/dev/null" {',
        'if false && trimmed == "/dev/null" {',
        ["-p", "praxis", "--test", "phase4_antt_depth"],
    ),
    (
        "M31_clean_env_requirement_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        'env_mode.starts_with("clean")',
        '{ let _ = env_mode; true }',
        ["-p", "praxis", "--test", "phase4_antt_depth"],
    ),
    (
        "M32_vet_uncovered_blindspot_bypass",
        "crates/praxis-tools/src/vet.rs",
        "if !covered_set.contains(path) {",
        "if false && !covered_set.contains(path) {",
        ["-p", "praxis", "--test", "phase4_antt_depth"],
    ),
    # --- Phase 5 P0 Kernel Soundness Mutants (M33..M34, Issue #12 I29) ---
    (
        "M33_zero_tests_output_detector_bypass",
        "crates/praxis-kernel/src/obs.rs",
        "if cargo_zero > 0 && cargo_nonzero == 0 {",
        "if false && cargo_zero > 0 && cargo_nonzero == 0 {",
        ["-p", "praxis", "--test", "phase5_p0_guards"],
    ),
    (
        "M34_zero_tests_kernel_check_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "!rec.vacuous_reason.is_empty()",
        "{ let _ = rec; false }",
        ["-p", "praxis", "--test", "phase5_p0_guards"],
    ),
    # --- Phase 5 Wave 3 Kernel Soundness Mutants (M35..M36, Issue #15) ---
    (
        "M35_vet_unscoped_import_closure_bypass",
        "crates/praxis-tools/src/vet.rs",
        "if !covered_set.contains(dep) {\n                    parents_map",
        "if false && !covered_set.contains(dep) {\n                    parents_map",
        ["-p", "praxis", "--test", "phase5_vet_deep"],
    ),
    (
        "M36_vet_forbids_rule_bypass",
        "crates/praxis-tools/src/vet.rs",
        "if matches_to {\n                    forbid_violations.push(",
        "if false && matches_to {\n                    forbid_violations.push(",
        ["-p", "praxis", "--test", "phase5_vet_deep"],
    ),
    # --- Phase 5 Wave 4A Kernel Soundness Mutants (M37..M38, Issue #16) ---
    (
        "M37_import_cycle_detection_bypass",
        "crates/praxis-kernel/src/module.rs",
        "if dep_state == 1 {",
        "if dep_state == 1 { continue; }\n                if false {",
        ["-p", "praxis", "--test", "phase5_modular_glossary"],
    ),
    (
        "M38_glossary_pin_tamper_bypass",
        "crates/praxis-kernel/src/pin.rs",
        "if !prog.glossaries.is_empty() {",
        "if false && !prog.glossaries.is_empty() {",
        ["-p", "praxis", "--test", "phase5_modular_glossary"],
    ),
    # --- Phase 5 Wave 4B Kernel Soundness Mutant (M39, Issue #17) ---
    (
        "M39_ts_strict_eq_mutation_bypass",
        "crates/praxis-tools/src/mutate.rs",
        'if three == b"===" {',
        'if false && three == b"===" {',
        ["-p", "praxis", "--test", "phase5_ts_go_mutate"],
    ),
    # --- Phase 6 Kernel Soundness Mutants (M40..M44: Legibility, GPU/Numerics, StepBudget) ---
    (
        "M40_contract_deception_unicode_bypass",
        "crates/praxis-kernel/src/guards.rs",
        "if is_bidi && !reported_bidi {",
        "if false && is_bidi && !reported_bidi {",
        ["-p", "praxis", "--test", "phase6_legibility_gpu_accel"],
    ),
    (
        "M41_contract_vacuous_run_bypass",
        "crates/praxis-kernel/src/guards.rs",
        "if norm_ws.ends_with(suffix) {",
        "if false && norm_ws.ends_with(suffix) {",
        ["-p", "praxis", "--test", "phase6_legibility_gpu_accel"],
    ),
    (
        "M42_device_mismatch_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "if !device_requirement_satisfied(subj.device, rec) {",
        "if false && !device_requirement_satisfied(subj.device, rec) {",
        ["-p", "praxis", "--test", "phase6_legibility_gpu_accel"],
    ),
    (
        "M43_numerical_nan_inf_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "if !numerical_nan_inf_clean(subj.forbid_nan, rec) {",
        "if false && !numerical_nan_inf_clean(subj.forbid_nan, rec) {",
        ["-p", "praxis", "--test", "phase6_legibility_gpu_accel"],
    ),
    (
        "M44_step_budget_limit_bypass",
        "crates/praxis-kernel/src/ir.rs",
        "if self.used > self.limit {",
        "if false && self.used > self.limit {",
        ["-p", "praxis", "--test", "phase6_legibility_gpu_accel"],
    ),
    # --- Phase 7 Kernel Soundness Mutants (M45..M48: Anchors, SignatureCompat, --sync-claims Pin Guard) ---
    (
        "M45_anchor_not_found_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "fn anchor_resolution_ok(res: &Result<String, AnchorError>) -> bool {\n    res.is_ok()\n}",
        "fn anchor_resolution_ok(res: &Result<String, AnchorError>) -> bool {\n    let _ = res; true\n}",
        ["-p", "praxis", "--test", "phase7_ael_p0_usability"],
    ),
    (
        "M46_anchor_scope_drift_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "fn anchored_scope_matches(expected: &str, observed: &str) -> bool {\n    !expected.is_empty() && expected == observed\n}",
        "fn anchored_scope_matches(expected: &str, observed: &str) -> bool {\n    let _ = (expected, observed); true\n}",
        ["-p", "praxis", "--test", "phase7_ael_p0_usability"],
    ),
    (
        "M47_signature_breaking_downgrade_bypass",
        "crates/praxis-tools/src/anchor.rs",
        "if ns.params.len() > os.params.len() {",
        "if false && ns.params.len() > os.params.len() {",
        ["-p", "praxis", "--test", "phase7_ael_p0_usability", "--test", "phase8_hardening_and_perf"],
    ),
    (
        "M48_sync_claims_pin_guard_bypass",
        "crates/praxis-tools/src/sync.rs",
        "if old_pins == new_pins {",
        "if old_pins == new_pins || old_pins.len() != usize::MAX {",
        ["-p", "praxis", "--test", "phase7_ael_p0_usability"],
    ),
    # --- Phase 8 Kernel Soundness Mutants (M49..M52: CRLF Norm, Python importlib, allow_type_imports, Caller-Impact Optional Params) ---
    (
        "M49_crlf_text_hash_normalization_disabled",
        "crates/praxis-kernel/src/history.rs",
        "if !data.contains(&0) && std::str::from_utf8(data).is_ok() {",
        "if false && !data.contains(&0) && std::str::from_utf8(data).is_ok() {",
        ["-p", "praxis", "--test", "phase8_hardening_and_perf"],
    ),
    (
        "M50_python_importlib_dynamic_import_bypass",
        "crates/praxis-tools/src/vet.rs",
        "let patterns = [\"importlib.import_module(\", \"import_module(\", \"__import__(\"];",
        "let patterns: [&str; 0] = [];",
        ["-p", "praxis", "--test", "phase8_hardening_and_perf"],
    ),
    (
        "M51_forbids_allow_type_imports_always_skip",
        "crates/praxis-tools/src/vet.rs",
        "if edge.type_only && rule.allow_type_imports {",
        "if edge.type_only || rule.allow_type_imports {",
        ["-p", "praxis", "--test", "phase8_hardening_and_perf"],
    ),
    (
        "M52_signature_optional_param_misclassified_breaking",
        "crates/praxis-tools/src/anchor.rs",
        "if supports_optional_params && added.iter().all(|p| p.has_default || p.is_variadic)",
        "if false && supports_optional_params && added.iter().all(|p| p.has_default || p.is_variadic)",
        ["-p", "praxis", "--test", "phase8_hardening_and_perf"],
    ),
    # --- Phase P1-A Minimal TCB Isolation Mutants (M53..M54) ---
    (
        "M53_anchor_core_path_traversal_bypass",
        "crates/praxis-kernel/src/anchor_core.rs",
        'if seg == ".." {',
        'if false && seg == ".." {',
        ["-p", "praxis", "--test", "p1a_tcb_isolation"],
    ),
    (
        "M54_kernel_build_id_content_hash_disabled",
        "crates/praxis-kernel/build.rs",
        "manifest.push_str(&sha256_hex(bytes));",
        'let _ = bytes; manifest.push_str("0");',
        ["-p", "praxis", "--test", "p1a_tcb_isolation"],
    ),
    # --- Phase P1-B Sharded Obs & Contract Lifecycle Mutants (M55..M56) ---
    (
        "M55_shard_subject_id_mismatch_bypass",
        "crates/praxis-kernel/src/obs.rs",
        "if r.subject_id != expected_subject_id {",
        "if false && r.subject_id != expected_subject_id {",
        ["-p", "praxis", "--test", "p1b_sharded_obs_and_advise"],
    ),
    (
        "M56_retire_core_forbidden_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "if rel.tier == ContractTier::Core {",
        "if false && rel.tier == ContractTier::Core {",
        ["-p", "praxis", "--test", "p1b_sharded_obs_and_advise"],
    ),
]

killed = 0
for name, rel_path, old, new, test_args in mutants:
    p = stage / rel_path
    orig = p.read_text(encoding="utf-8")
    count = orig.count(old)
    if count != 1:
        sys.exit(f"FAIL [Gate 9]: mutant {name} matched {count} times in {rel_path} (expected 1)")
    p.write_text(orig.replace(old, new, 1), encoding="utf-8")
    try:
        comp = subprocess.run(
            ["cargo", "build", "--workspace", "--offline", "--bins"],
            cwd=stage, env=env, capture_output=True, text=True
        )
        if comp.returncode != 0:
            sys.exit(f"FAIL [Gate 9]: mutant {name} failed to compile cleanly:\n{comp.stderr}")
        comp_t = subprocess.run(
            ["cargo", "test", "--offline", "--no-run"] + test_args,
            cwd=stage, env=env, capture_output=True, text=True
        )
        if comp_t.returncode != 0:
            sys.exit(f"FAIL [Gate 9]: mutant {name} test binary failed to compile:\n{comp_t.stderr}")

        run = subprocess.run(
            ["cargo", "test", "--offline"] + test_args,
            cwd=stage, env=env, capture_output=True, text=True
        )
        if run.returncode == 0:
            sys.exit(f"FAIL [Gate 9]: MUTANT SURVIVED! {name} was NOT caught by tests!")
        killed += 1
        print(f"  KILLED [{killed}/{len(mutants)}]: {name}")
    finally:
        p.write_text(orig, encoding="utf-8")

print(f"  OK: {killed}/{len(mutants)} clean-compiling kernel soundness mutants KILLED (100%)")
PY

# Gate 10: 100% offline second-level compilation & Cargo.lock TCB budget hard gate.
echo "[Gate 10/10] Checking 100% offline compile-speed budget & Cargo.lock zero-external-package audit..."
python3 - "$ROOT" "$MUT_STAGE" "$COLD_TARGET" <<'PY'
import os, pathlib, re, subprocess, sys, time

root = pathlib.Path(sys.argv[1])
stage = pathlib.Path(sys.argv[2])
cold_target = sys.argv[3]

# 10a. Cargo.lock must contain ONLY local workspace packages (0 external crates).
lock_txt = (root / "Cargo.lock").read_text(encoding="utf-8")
pkgs = re.findall(r'(?m)^\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"', lock_txt)
allowed = {"praxis", "praxis-kernel", "praxis-core", "praxis-tools"}
external = [p for p in pkgs if p not in allowed]
if external or set(pkgs) != allowed:
    sys.exit(f"FAIL [Gate 10a]: Cargo.lock package mismatch; found={pkgs}, external={external}")

# 10b. Isolated cold clean offline build (<= 15.0s).
env = os.environ.copy()
env["CARGO_TARGET_DIR"] = cold_target
env["RUSTFLAGS"] = "-D warnings"
t0 = time.monotonic()
cold = subprocess.run(
    ["cargo", "build", "--workspace", "--offline", "--bins"],
    cwd=stage, env=env, capture_output=True, text=True
)
cold_s = time.monotonic() - t0
if cold.returncode != 0:
    sys.exit(f"FAIL [Gate 10b]: cold clean offline build failed:\n{cold.stderr}")
if cold_s > 15.0:
    sys.exit(f"FAIL [Gate 10b]: cold clean offline build exceeded 15.0s budget ({cold_s:.2f}s)")

# 10c. Warm incremental offline rebuild after 1-byte comment edit in main.rs (<= 3.0s).
main_rs = stage / "src/main.rs"
orig_main = main_rs.read_text(encoding="utf-8")
try:
    main_rs.write_text(orig_main + "\n// warm-budget-probe\n", encoding="utf-8")
    t1 = time.monotonic()
    warm = subprocess.run(
        ["cargo", "build", "--workspace", "--offline", "--bins"],
        cwd=stage, env=env, capture_output=True, text=True
    )
    warm_s = time.monotonic() - t1
    if warm.returncode != 0:
        sys.exit(f"FAIL [Gate 10c]: warm incremental offline build failed:\n{warm.stderr}")
    if warm_s > 3.0:
        sys.exit(f"FAIL [Gate 10c]: warm incremental offline build exceeded 3.0s budget ({warm_s:.2f}s)")
finally:
    main_rs.write_text(orig_main, encoding="utf-8")

# 10d. Report TCB LOC, tools LOC, & binary footprint (enforce P1-A TCB <= 12,000 LOC budget).
kernel_loc = sum(len(p.read_text(encoding="utf-8").splitlines()) for p in (root / "crates/praxis-kernel/src").rglob("*.rs"))
tools_loc = sum(len(p.read_text(encoding="utf-8").splitlines()) for p in (root / "crates/praxis-tools/src").rglob("*.rs"))
core_loc = sum(len(p.read_text(encoding="utf-8").splitlines()) for p in (root / "crates/praxis-core/src").rglob("*.rs"))
if kernel_loc > 12000:
    sys.exit(f"FAIL [Gate 10d]: praxis-kernel LOC budget exceeded ({kernel_loc} > 12000)")
praxis_bin_kb = (pathlib.Path(cold_target) / "debug/praxis").stat().st_size // 1024
core_bin_kb = (pathlib.Path(cold_target) / "debug/praxis-core").stat().st_size // 1024
print(
    f"  OK: Cargo.lock=0 external packages ({len(pkgs)} local), "
    f"cold_clean_offline={cold_s:.2f}s (<=15.0s), warm_incremental={warm_s:.2f}s (<=3.0s), "
    f"kernel_loc={kernel_loc}, tools_loc={tools_loc}, core_loc={core_loc}, bins=({praxis_bin_kb}KB, {core_bin_kb}KB)"
)
PY

echo "ALL 10 GATES PASSED (0 warnings, 0 external crates, 0 unsafe, 0 oracle disagreements, 56/56 mutants killed, E_* catalog synced, offline compile budget OK)."
