#!/usr/bin/env bash
# Praxis (PX 0.5) Zero-Compromise Development & Soundness Gate (`./devloop.sh`)
# Modeled directly after anthropics/rattle (`antt/devloop.sh`):
#   1. Reject ambient RUSTFLAGS / CARGO_ENCODED_RUSTFLAGS (no silent flag override)
#   2. Static TCB boundary audit (0 external crates, 0 unsafe, 0 I/O in praxis-kernel,
#      praxis-core isolated from CLI/runner/render, release overflow-checks = true)
#   3. `debug-only-places` registry audit (`docs/DEBUG_ONLY_CHECKS.md`)
#   4. `TrustedAdmission::granted_by_user` call-site allowlist audit
#   5. Full offline workspace build + tests under RUSTFLAGS="-D warnings"
#   6. Live Agent Skill Worked Example check (`skills/praxis/SKILL.md`)
#   7. Byte-identical determinism diff (`check`, `handback`, `praxis-core`)
#   8. Automated kernel soundness mutation suite (16/16 clean-compiling mutants must be KILLED)
#
# Usage:
#   ./devloop.sh          # Full 8-gate release verification
#   ./devloop.sh --quick  # Skip Gate 8 (prints mandatory QUICK_SKIP footer)

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
QUICK=0
for arg in "$@"; do
  case "$arg" in
    --quick) QUICK=1 ;;
    -h|--help)
      echo "Usage: ./devloop.sh [--quick]"
      exit 0
      ;;
    *)
      echo "error: unknown flag '$arg'" >&2
      exit 2
      ;;
  esac
done

# Auto-discover sandbox rustup/cargo if not already on PATH.
if ! command -v cargo >/dev/null 2>&1 && [ -x /tmp/cargo/bin/cargo ]; then
  export RUSTUP_HOME="${RUSTUP_HOME:-/tmp/rustup}"
  export CARGO_HOME="${CARGO_HOME:-/tmp/cargo}"
  export PATH="/tmp/cargo/bin:$PATH"
fi

# Gate 1: Reject ambient RUSTFLAGS / CARGO_ENCODED_RUSTFLAGS (Rattle/AnTT discipline).
echo "[Gate 1/8] Checking ambient RUSTFLAGS hygiene..."
if [ -n "${RUSTFLAGS:-}" ] || [ -n "${CARGO_ENCODED_RUSTFLAGS:-}" ]; then
  echo "FAIL [Gate 1]: ambient RUSTFLAGS or CARGO_ENCODED_RUSTFLAGS is set. Unset them before running ./devloop.sh." >&2
  exit 1
fi

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/praxis_target}"

# Gate 2: Static TCB & dependency isolation audit.
echo "[Gate 2/8] Auditing TCB boundaries, zero external crates, zero unsafe, and release overflow-checks..."
python3 - "$ROOT" <<'PY'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])

# 2a. Release overflow-checks = true in root Cargo.toml
root_toml = (root / "Cargo.toml").read_text(encoding="utf-8")
if not re.search(r"\[profile\.release\][\s\S]*?overflow-checks\s*=\s*true", root_toml):
    sys.exit("FAIL [Gate 2a]: [profile.release] overflow-checks = true missing in Cargo.toml")

# 2b. Zero external crates across all Cargo.toml manifests
allowed_local = {"praxis-kernel"}
for toml_path in [
    root / "Cargo.toml",
    root / "crates/praxis-kernel/Cargo.toml",
    root / "crates/praxis-core/Cargo.toml",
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

# 2c. praxis-core must depend ONLY on praxis-kernel (never praxis CLI/runner/render)
core_toml = (root / "crates/praxis-core/Cargo.toml").read_text(encoding="utf-8")
if re.search(r"^\s*praxis\s*=", core_toml, re.M):
    sys.exit("FAIL [Gate 2c]: praxis-core must not depend on root praxis crate")

# 2d. `#![forbid(unsafe_code)]` in every crate root and zero `unsafe` keywords in src/crates
crate_roots = [
    root / "crates/praxis-kernel/src/lib.rs",
    root / "crates/praxis-core/src/main.rs",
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

# 2e. Zero std::fs / std::process / std::net in crates/praxis-kernel
forbidden_io = re.compile(r"\bstd::(?:fs|process|net)\b|\bFile::open\b|\bCommand::new\b")
for rs in (root / "crates/praxis-kernel/src").rglob("*.rs"):
    for lineno, line in enumerate(rs.read_text(encoding="utf-8").splitlines(), 1):
        code = line.split("//", 1)[0]
        if forbidden_io.search(code):
            sys.exit(f"FAIL [Gate 2e]: forbidden I/O in praxis-kernel at {rs.relative_to(root)}:{lineno}: {line.strip()}")

# 2f. Skill & AGENTS.md line budgets
agents_lines = len((root / "AGENTS.md").read_text(encoding="utf-8").splitlines())
skill_lines = len((root / "skills/praxis/SKILL.md").read_text(encoding="utf-8").splitlines())
if agents_lines > 20:
    sys.exit(f"FAIL [Gate 2f]: AGENTS.md exceeds 20-line budget ({agents_lines} lines)")
if skill_lines > 260:
    sys.exit(f"FAIL [Gate 2f]: skills/praxis/SKILL.md exceeds 260-line budget ({skill_lines} lines)")

print(f"  OK: zero external crates, zero unsafe, zero I/O in praxis-kernel, AGENTS.md={agents_lines}L, SKILL.md={skill_lines}L")
PY

# Gate 3: `debug-only-places` registry audit.
echo "[Gate 3/8] Auditing debug_assert! and cfg(debug_assertions) against docs/DEBUG_ONLY_CHECKS.md..."
python3 - "$ROOT" <<'PY'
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
print(f"  OK: {len(found)} debug-only check(s), 100% matched against docs/DEBUG_ONLY_CHECKS.md ({sorted(found)})")
PY

# Gate 4: `TrustedAdmission::granted_by_user` call-site allowlist audit.
echo "[Gate 4/8] Auditing TrustedAdmission::granted_by_user call-site allowlist..."
python3 - "$ROOT" <<'PY'
import pathlib, sys

root = pathlib.Path(sys.argv[1])
# Single-point allowlist: ONLY crates/praxis-kernel/src/praxis.rs may invoke TrustedAdmission::granted_by_user,
# and exact count must remain 4 (SpecEditBypass, GitAnchorBypass, UnloggedPaperGreen w/ log, UnloggedPaperGreen w/o log).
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
print(f"  OK: exact {len(hits)} audited TrustedAdmission::granted_by_user call sites ({hits})")
PY

# Gate 5: Full offline workspace build + tests under `-D warnings`.
echo "[Gate 5/8] Building binaries and running full offline workspace test suite (-D warnings)..."
RUSTFLAGS="-D warnings" cargo build --workspace --offline --bins
RUSTFLAGS="-D warnings" cargo test --workspace --offline

PRAXIS_BIN="$CARGO_TARGET_DIR/debug/praxis"
CORE_BIN="$CARGO_TARGET_DIR/debug/praxis-core"

# Gate 6: Live Agent Skill Worked Example verification.
echo "[Gate 6/8] Verifying live Worked Example extracted from skills/praxis/SKILL.md..."
TMP_SKILL_DIR="$(mktemp -d /tmp/praxis_skill_check.XXXXXX)"
trap 'rm -rf "$TMP_SKILL_DIR"' EXIT

python3 - "$ROOT/skills/praxis/SKILL.md" "$TMP_SKILL_DIR/worked_example.px" <<'PY'
import pathlib, re, sys
md = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
m = re.search(r"<!-- WORKED_EXAMPLE_START -->\s*```px\s*\n([\s\S]*?)```\s*<!-- WORKED_EXAMPLE_END -->", md)
if not m:
    sys.exit("FAIL [Gate 6]: could not locate WORKED_EXAMPLE_START..END block in skills/praxis/SKILL.md")
pathlib.Path(sys.argv[2]).write_text(m.group(1), encoding="utf-8")
PY

"$PRAXIS_BIN" check "$TMP_SKILL_DIR/worked_example.px" --strict-jargon >/dev/null
"$PRAXIS_BIN" handback "$TMP_SKILL_DIR/worked_example.px" --strict-jargon >/dev/null
"$CORE_BIN" "$TMP_SKILL_DIR/worked_example.px" --out-axioms "$TMP_SKILL_DIR/worked.axioms" >/dev/null
grep -q "^kernel_checked: true$" "$TMP_SKILL_DIR/worked.axioms"
echo "  OK: SKILL.md Worked Example passed praxis check --strict-jargon, handback (The Net), and praxis-core"

# Gate 7: Byte-identical determinism diff across two independent runs.
echo "[Gate 7/8] Checking byte-identical determinism across repeated runs..."
for target_px in "$ROOT/examples/v05/delegated_release.px" "$ROOT/examples/v05/historicity_and_broke.px" "$ROOT/examples/v05/tdx_conflict_grounded.px"; do
  "$PRAXIS_BIN" check "$target_px" --strict-jargon --json > "$TMP_SKILL_DIR/c1.out"
  "$PRAXIS_BIN" check "$target_px" --strict-jargon --json > "$TMP_SKILL_DIR/c2.out"
  diff -u "$TMP_SKILL_DIR/c1.out" "$TMP_SKILL_DIR/c2.out"

  "$PRAXIS_BIN" handback "$target_px" --strict-jargon --full > "$TMP_SKILL_DIR/h1.out"
  "$PRAXIS_BIN" handback "$target_px" --strict-jargon --full > "$TMP_SKILL_DIR/h2.out"
  diff -u "$TMP_SKILL_DIR/h1.out" "$TMP_SKILL_DIR/h2.out"

  "$CORE_BIN" "$target_px" > "$TMP_SKILL_DIR/k1.out"
  "$CORE_BIN" "$target_px" > "$TMP_SKILL_DIR/k2.out"
  diff -u "$TMP_SKILL_DIR/k1.out" "$TMP_SKILL_DIR/k2.out"
done
echo "  OK: byte-identical determinism verified on check --json, handback --full, and praxis-core"

# Gate 8: Automated kernel soundness mutation suite (16/16 mutants must compile cleanly and be KILLED).
if [ "$QUICK" -eq 1 ]; then
  echo "[Gate 8/8] SKIPPED due to --quick"
  echo "QUICK_SKIP: kernel-mutation-tests"
  exit 0
fi

echo "[Gate 8/8] Running 16/16 automated kernel soundness mutation tests (clean-compiling mutants in /tmp)..."
MUT_STAGE="/tmp/praxis_mut_stage_$$"
MUT_TARGET="/tmp/praxis_mut_target"
mkdir -p "$MUT_STAGE"
trap 'rm -rf "$TMP_SKILL_DIR" "$MUT_STAGE"' EXIT

python3 - "$ROOT" "$MUT_STAGE" "$MUT_TARGET" <<'PY'
import os, pathlib, shutil, subprocess, sys

root = pathlib.Path(sys.argv[1])
stage = pathlib.Path(sys.argv[2])
mut_target = sys.argv[3]

# Copy clean source tree into /tmp staging dir (excluding target/bundle/.git).
for item in ["Cargo.toml", "Cargo.lock", "crates", "src", "tests", "examples"]:
    src = root / item
    if src.is_dir():
        shutil.copytree(src, stage / item, dirs_exist_ok=True)
    elif src.is_file():
        shutil.copy2(src, stage / item)

env = os.environ.copy()
env["CARGO_TARGET_DIR"] = mut_target
env["RUSTFLAGS"] = "-D warnings"

# Warm build binaries once inside mutation target dir.
warm = subprocess.run(
    ["cargo", "build", "--workspace", "--offline", "--bins"],
    cwd=stage, env=env, capture_output=True, text=True
)
if warm.returncode != 0:
    sys.exit(f"FAIL [Gate 8]: warm mutation build failed:\n{warm.stderr}")

mutants = [
    # --- Phase 1 Kernel Soundness Mutants (M1..M8) ---
    (
        "M1_empty_check_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        '"true" | ":" | "exit 0" | "/bin/true" | "/usr/bin/true" | "echo ok" | "echo pass"',
        '"__never_match_noop__"',
        ["--test", "kernel_v05"],
    ),
    (
        "M2_obs_chain_tamper_bypass",
        "crates/praxis-kernel/src/obs.rs",
        "if rec.record_hash != recomputed {",
        "if false && rec.record_hash != recomputed {",
        ["--test", "hardening_rattle_ssot"],
    ),
    (
        "M3_stale_obs_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "else if rec.command_sha256 != cur_cmd_sha\n                                        || rec.artifact_sha256 != cur_art_sha\n                                        || scope_drifted",
        "else if false && (rec.command_sha256 != cur_cmd_sha || rec.artifact_sha256 != cur_art_sha || scope_drifted)",
        ["--test", "hardening_rattle_ssot"],
    ),
    (
        "M4_require_obs_log_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "} else if opts.require_obs_log {",
        "} else if false && opts.require_obs_log {",
        ["--test", "hardening_rattle_ssot"],
    ),
    (
        "M5_seen_green_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "if c.outcome == Some(Outcome::Red) && c.verdict.is_supporting() {",
        "if false && c.outcome == Some(Outcome::Red) && c.verdict.is_supporting() {",
        ["--test", "kernel_v05"],
    ),
    (
        "M6_bfs_taint_isolation_bypass",
        "crates/praxis-kernel/src/gate.rs",
        "if visited_downstream.insert(dep_rel.clone()) {",
        "if false && visited_downstream.insert(dep_rel.clone()) {",
        ["--test", "hardening_rattle_ssot"],
    ),
    (
        "M7_vague_lock_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "if rel.determinacy == Determinacy::Vague",
        "if false && rel.determinacy == Determinacy::Vague",
        ["--test", "hardening_rattle_ssot"],
    ),
    (
        "M8_the_net_overclaim_bypass",
        "crates/praxis-kernel/src/render.rs",
        "if lower_body.contains(&phrase.to_ascii_lowercase()) {",
        "if false && lower_body.contains(&phrase.to_ascii_lowercase()) {",
        ["--test", "hardening_rattle_ssot"],
    ),
    # --- Phase 2 Kernel Soundness Mutants (M9..M16) ---
    (
        "M9_scope_sha256_stale_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "cur_scope_sha.is_empty() || rec.scope_sha256 != cur_scope_sha",
        "false && (cur_scope_sha.is_empty() || rec.scope_sha256 != cur_scope_sha)",
        ["--test", "fuzz_and_phase2"],
    ),
    (
        "M10_invalid_scope_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "if let Some(err_msg) = invalid_scope_subjects.get(&subj.id) {",
        "if let Some(err_msg) = invalid_scope_subjects.get(&subj.id).filter(|_| false) {",
        ["--test", "fuzz_and_phase2"],
    ),
    (
        "M11_git_anchor_bypass_audit_omission",
        "crates/praxis-kernel/src/praxis.rs",
        "if opts.git_anchor_bypass {",
        "if false && opts.git_anchor_bypass {",
        ["--test", "fuzz_and_phase2"],
    ),
    (
        "M12_spec_pins_empty_bypass",
        "crates/praxis-kernel/src/pin.rs",
        "compute_pins_pure(prog, &ArtifactMap::new())",
        "{ let _ = prog; BTreeMap::new() }",
        ["--test", "fuzz_and_phase2"],
    ),
    (
        "M13_require_seen_red_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "} else if opts.require_seen_red {",
        "} else if false && opts.require_seen_red {",
        ["--test", "fuzz_and_phase2"],
    ),
    (
        "M14_seen_red_outcome_validation_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "|| red_rec.outcome != Outcome::Red",
        "|| (false && red_rec.outcome != Outcome::Red)",
        ["--test", "fuzz_and_phase2"],
    ),
    (
        "M15_morphological_code_leak_bypass",
        "crates/praxis-kernel/src/praxis.rs",
        "bytes.windows(2).any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())",
        "false && bytes.windows(2).any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())",
        ["--test", "fuzz_and_phase2"],
    ),
    (
        "M16_the_net_opening_count_bypass",
        "crates/praxis-kernel/src/render.rs",
        "if m != expected_held.len() || n != total_rels {",
        "if false && (m != expected_held.len() || n != total_rels) {",
        ["--test", "fuzz_and_phase2"],
    ),
]

killed = 0
for name, rel_path, old, new, test_args in mutants:
    p = stage / rel_path
    orig = p.read_text(encoding="utf-8")
    count = orig.count(old)
    if count != 1:
        sys.exit(f"FAIL [Gate 8]: mutant {name} matched {count} times in {rel_path} (expected 1)")
    p.write_text(orig.replace(old, new, 1), encoding="utf-8")
    try:
        # Step A: mutant MUST compile cleanly under -D warnings (compile errors do NOT count as kills!).
        comp = subprocess.run(
            ["cargo", "build", "--workspace", "--offline", "--bins"],
            cwd=stage, env=env, capture_output=True, text=True
        )
        if comp.returncode != 0:
            sys.exit(f"FAIL [Gate 8]: mutant {name} failed to compile cleanly:\n{comp.stderr}")
        comp_t = subprocess.run(
            ["cargo", "test", "--offline", "--no-run"] + test_args,
            cwd=stage, env=env, capture_output=True, text=True
        )
        if comp_t.returncode != 0:
            sys.exit(f"FAIL [Gate 8]: mutant {name} test binary failed to compile:\n{comp_t.stderr}")

        # Step B: runtime test execution MUST fail (KILLED).
        run = subprocess.run(
            ["cargo", "test", "--offline"] + test_args,
            cwd=stage, env=env, capture_output=True, text=True
        )
        if run.returncode == 0:
            sys.exit(f"FAIL [Gate 8]: MUTANT SURVIVED! {name} was NOT caught by tests!")
        killed += 1
        print(f"  KILLED [{killed}/{len(mutants)}]: {name}")
    finally:
        p.write_text(orig, encoding="utf-8")

print(f"  OK: {killed}/{len(mutants)} clean-compiling kernel soundness mutants KILLED (100%)")
PY

echo "ALL 8 GATES PASSED (0 warnings, 0 external crates, 0 unsafe, 16/16 mutants killed)."
