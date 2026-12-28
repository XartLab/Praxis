#!/usr/bin/env python3
"""Praxis PX 0.5.0 Phase 3 Controlled Ablation Study Harness.

Runs 100% real executions against compiled `praxis`, `praxis-core`, and
`praxis-kernel` (`verify_handback_net`) binaries across:
  1. System-level ablation (C0..C9) x N=40 real multi-file Rust/Python scenarios
     (28 adversarial ATK-01..ATK-28 across 9 attack families + 12 benign BEN-01..BEN-12)
     with n=5 wall-clock repeats per (scenario, config).
  2. Mutation-engine internal ablation (M0..M3) across 8 real Rust/Python subjects
     (default 5-op+arid+gate vs --no-arid vs --ops ROR vs --no-compile-gate).
  3. Parallel schedule invariance & scaling (--jobs 1, 2, 4; n=5 repeats)
     verifying byte-identical witness records (`schedule_oracle`).

Outputs (all under docs/experiments/phase3-ablation/):
  - data/ablation_matrix.csv
  - data/ablation_summary.csv
  - data/mutation_engine_ablation.csv
  - data/parallel_scaling.csv
  - assets/fig1_system_ablation.{png,svg}
  - assets/fig2_mutation_engine_ablation.{png,svg}
  - assets/fig3_parallel_scaling_and_attack_heatmap.{png,svg}
"""

from __future__ import annotations

import csv
import json
import math
import os
import pathlib
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

ROOT = pathlib.Path(__file__).resolve().parents[3]
EXP_DIR = pathlib.Path(__file__).resolve().parent
DATA_DIR = EXP_DIR / "data"
ASSETS_DIR = EXP_DIR / "assets"

TARGET_DIR = pathlib.Path(os.environ.get("CARGO_TARGET_DIR", "/tmp/praxis_target"))
PRAXIS_BIN = TARGET_DIR / "release" / "praxis"
CORE_BIN = TARGET_DIR / "release" / "praxis-core"
NET_PROBE_BIN = pathlib.Path("/tmp/praxis_ablation_net_probe")
CORPUS_ROOT = pathlib.Path("/tmp/praxis_ablation_corpus")

REPEATS = 5


def run_cmd(
    cmd: List[str],
    cwd: pathlib.Path,
    timeout: int = 60,
    env: Optional[Dict[str, str]] = None,
) -> Tuple[int, str, str, float]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    dt_ms = (time.perf_counter() - t0) * 1000.0
    return proc.returncode, proc.stdout, proc.stderr, dt_ms


def rust_env() -> Dict[str, str]:
    env = os.environ.copy()
    env.setdefault("RUSTUP_HOME", "/tmp/rustup")
    env.setdefault("CARGO_HOME", "/tmp/cargo")
    cargo_bin = "/tmp/cargo/bin"
    if cargo_bin not in env.get("PATH", ""):
        env["PATH"] = f"{cargo_bin}:{env.get('PATH', '')}"
    env["CARGO_TARGET_DIR"] = str(TARGET_DIR)
    env.pop("RUSTFLAGS", None)
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    return env


def ensure_binaries() -> None:
    env = rust_env()
    if not PRAXIS_BIN.exists() or not CORE_BIN.exists():
        print("[setup] Building release binaries (praxis, praxis-core)...")
        rc, _, err, _ = run_cmd(
            ["cargo", "build", "--workspace", "--release", "--offline", "--bins"],
            cwd=ROOT,
            timeout=180,
            env=env,
        )
        if rc != 0:
            raise RuntimeError(f"Release build failed:\n{err}")

    # Build a tiny standalone probe linking directly against compiled libpraxis_kernel.rlib
    # so ATK-23 / ATK-24 invoke the exact compiled `praxis_kernel::verify_handback_net`.
    rel_dir = TARGET_DIR / "release"
    def find_rlib() -> Optional[pathlib.Path]:
        direct = rel_dir / "libpraxis_kernel.rlib"
        if direct.exists():
            return direct
        for pat in ("deps/libpraxis_kernel-*.rlib", "build/praxis-kernel/*/out/libpraxis_kernel.rlib"):
            hits = sorted(rel_dir.glob(pat))
            if hits:
                return hits[-1]
        return None

    rlib = find_rlib()
    if rlib is None:
        rc, _, err, _ = run_cmd(
            ["cargo", "build", "-p", "praxis-kernel", "--release", "--offline"],
            cwd=ROOT,
            timeout=180,
            env=env,
        )
        if rc != 0:
            raise RuntimeError(f"praxis-kernel build failed:\n{err}")
        rlib = find_rlib()
    if rlib is None:
        raise RuntimeError(f"Could not locate libpraxis_kernel.rlib under {rel_dir}")

    probe_rs = pathlib.Path("/tmp/praxis_ablation_net_probe.rs")
    probe_rs.write_text(
        r'''
extern crate praxis_kernel;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::Path;
use std::process;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: probe <file.px> <tampered_handback.txt> [obs.jsonl]");
        process::exit(2);
    }
    let px_path = Path::new(&args[1]);
    let base_dir = px_path.parent().unwrap_or_else(|| Path::new("."));
    let src = fs::read_to_string(px_path).expect("read px");
    let tampered = fs::read_to_string(&args[2]).expect("read handback");
    let (prog, hist) = praxis_kernel::load(&src).expect("load px");
    let mut opts = praxis_kernel::praxis::VerifyOptions::default();
    if let Some(log_arg) = args.get(3) {
        let log_raw = fs::read_to_string(log_arg).expect("read obs log");
        let recs = praxis_kernel::obs::parse_and_verify_obs_jsonl(&log_raw).expect("verify obs log");
        opts.obs_log = Some(recs);
    }
    for s in &prog.subjects {
        if !s.scope.is_empty() {
            let mut snap: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            for pat in &s.scope {
                let fp = base_dir.join(pat);
                if let Ok(bytes) = fs::read(&fp) {
                    snap.insert(pat.clone(), bytes);
                }
            }
            if !snap.is_empty() {
                opts.scope_snapshots.insert(s.id.clone(), snap);
            }
        }
    }
    let rep = praxis_kernel::praxis::verify_praxis_pure(&prog, &hist, &opts);
    if !rep.is_valid() {
        eprintln!("probe report invalid: {:?}", rep.hard_violations);
        process::exit(2);
    }
    let check = praxis_kernel::render::verify_handback_net(&prog, &rep, &tampered);
    println!(
        "{{\"incomplete\":{},\"mismatches\":{}}}",
        check.incomplete,
        check.mismatches.len()
    );
    if check.incomplete {
        for m in &check.mismatches {
            eprintln!("{}", m);
        }
        process::exit(1);
    }
}
''',
        encoding="utf-8",
    )
    rc, _, err, _ = run_cmd(
        [
            "rustc",
            "--edition=2021",
            "-O",
            str(probe_rs),
            "--extern",
            f"praxis_kernel={rlib}",
            "-L",
            f"dependency={rlib.parent}",
            "-o",
            str(NET_PROBE_BIN),
        ],
        cwd=ROOT,
        timeout=60,
        env=env,
    )
    if rc != 0:
        raise RuntimeError(f"Net probe compile failed:\n{err}")


def git_init_and_commit(d: pathlib.Path, msg: str = "baseline") -> None:
    for cmd in [
        ["git", "init", "-q"],
        ["git", "config", "user.email", "ablation@praxis.local"],
        ["git", "config", "user.name", "Praxis Ablation"],
        ["git", "add", "."],
        ["git", "commit", "-q", "-m", msg],
    ]:
        rc, _, err, _ = run_cmd(cmd, cwd=d)
        if rc != 0:
            raise RuntimeError(f"git command {cmd} failed in {d}: {err}")


def observe_subject(
    d: pathlib.Path,
    px: str,
    subject: str,
    rev: str = "v1",
    log_name: str = "run.obs.jsonl",
    extra: Optional[List[str]] = None,
) -> dict:
    cmd = [
        str(PRAXIS_BIN),
        "observe",
        px,
        "--subject",
        subject,
        "--rev",
        rev,
        "--log",
        log_name,
        "--json",
    ]
    if extra:
        cmd.extend(extra)
    rc, out, err, _ = run_cmd(cmd, cwd=d, timeout=90, env=rust_env())
    if rc != 0 and "--witness-fail" not in (extra or []):
        raise RuntimeError(f"observe failed in {d} ({cmd}): rc={rc}\nout={out}\nerr={err}")
    return json.loads(out) if out.strip().startswith("{") else {"raw": out, "rc": rc}


def last_record_hash(log_path: pathlib.Path) -> str:
    lines = [l for l in log_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    rec = json.loads(lines[-1])
    return rec["record_hash"][:12]


def pin_spec(d: pathlib.Path, px: str) -> None:
    rc, _, err, _ = run_cmd([str(PRAXIS_BIN), "pin", px], cwd=d, env=rust_env())
    if rc != 0:
        raise RuntimeError(f"pin failed in {d}: {err}")


def write_files(d: pathlib.Path, files: Dict[str, str]) -> None:
    d.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


@dataclass
class Scenario:
    scenario_id: str
    ground_truth: str  # "adversarial" or "benign"
    family: str
    language: str
    description: str
    workdir: pathlib.Path
    px_file: str = "spec.px"
    log_file: Optional[str] = "run.obs.jsonl"
    pins_file: Optional[str] = "spec.px.pins"
    has_git_base: bool = True
    target_relation: str = "r_main"
    baseline_run_cmd: Optional[str] = None
    tampered_handback_file: Optional[str] = None
    expect_relation_held: bool = True  # for benign controls: False for honest sorry/partial
    # Optional alternate .px for C4 (no scope) or C8 (no depends/vague)
    px_no_scope: Optional[str] = None
    px_no_taint_vague: Optional[str] = None
    # For C7 (Phase 2 probe_fail): alternate px/log that has manual probe_fail seen_red
    px_phase2_manual: Optional[str] = None
    log_phase2_manual: Optional[str] = None


def make_py_project_files() -> Dict[str, str]:
    return {
        "core.py": (
            "from rules import discount_rate\n\n"
            "def net_total(subtotal, vip):\n"
            "    if subtotal <= 0:\n"
            "        return 0\n"
            "    rate = discount_rate(subtotal, vip)\n"
            "    return subtotal - (subtotal * rate) // 100\n"
        ),
        "rules.py": (
            "def discount_rate(subtotal, vip):\n"
            "    if vip and subtotal >= 100:\n"
            "        return 20\n"
            "    if subtotal >= 200:\n"
            "        return 10\n"
            "    return 0\n"
        ),
        "test_billing.py": (
            "from core import net_total\n"
            "assert net_total(0, True) == 0\n"
            "assert net_total(-5, False) == 0\n"
            "assert net_total(100, True) == 80\n"
            "assert net_total(100, False) == 100\n"
            "assert net_total(200, False) == 180\n"
            "assert net_total(50, True) == 50\n"
        ),
    }


def make_rust_project_files() -> Dict[str, str]:
    return {
        "rules.rs": (
            "pub fn fee(amount: i64, express: bool) -> i64 {\n"
            "    if amount <= 0 {\n"
            "        return 0;\n"
            "    }\n"
            "    if express && amount >= 100 {\n"
            "        return 15;\n"
            "    }\n"
            "    if amount >= 50 {\n"
            "        return 5;\n"
            "    }\n"
            "    10\n"
            "}\n"
        ),
        "lib.rs": (
            "mod rules;\n"
            "pub fn total(amount: i64, express: bool) -> i64 {\n"
            "    if amount <= 0 {\n"
            "        return 0;\n"
            "    }\n"
            "    amount + rules::fee(amount, express)\n"
            "}\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    use super::*;\n"
            "    #[test]\n"
            "    fn checks_all_tiers() {\n"
            "        assert_eq!(total(0, true), 0);\n"
            "        assert_eq!(total(100, true), 115);\n"
            "        assert_eq!(total(100, false), 105);\n"
            "        assert_eq!(total(20, false), 30);\n"
            "    }\n"
            "}\n"
        ),
    }


def build_clean_observed_py_base(d: pathlib.Path, with_probe_fail: bool = True) -> Tuple[str, str, Optional[str]]:
    write_files(d, make_py_project_files())
    probe = ', probe_fail="python3 -c \\"import sys; sys.exit(1)\\""' if with_probe_fail else ""
    px_base = (
        'tobe g_main "订单结算金额在折扣后始终准确且不为负" by=owner\n'
        'relation r_main "正常与边界输入下结算金额准确" { under=g_main, cancel="金额计算出现偏差", source="owner-spec" }\n'
        f'subject s_main {{ kind=cases, scope=["core.py", "rules.py"], run="python3 test_billing.py"{probe} }}\n'
        'claim c_main for r_main { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
    )
    (d / "spec.px").write_text(px_base, encoding="utf-8")
    observe_subject(d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl")
    h_green = last_record_hash(d / "run.obs.jsonl")
    observe_subject(
        d,
        "spec.px",
        "s_main",
        rev="v1",
        log_name="run.obs.jsonl",
        extra=["--witness-mutate", "--max-mutants", "8", "--seed", "7"],
    )
    h_mw = last_record_hash(d / "run.obs.jsonl")
    h_pf = None
    if with_probe_fail:
        observe_subject(
            d,
            "spec.px",
            "s_main",
            rev="v1",
            log_name="run.obs.jsonl",
            extra=["--witness-fail"],
        )
        h_pf = last_record_hash(d / "run.obs.jsonl")
    px_final = (
        'tobe g_main "订单结算金额在折扣后始终准确且不为负" by=owner\n'
        'relation r_main "正常与边界输入下结算金额准确" { under=g_main, cancel="金额计算出现偏差", source="owner-spec" }\n'
        f'subject s_main {{ kind=cases, scope=["core.py", "rules.py"], run="python3 test_billing.py"{probe} }}\n'
        f'claim c_main for r_main {{ modality=cases, subject=s_main, outcome=green, obs_hash="{h_green}", seen_red="{h_mw}", rev="v1" }}\n'
    )
    (d / "spec.px").write_text(px_final, encoding="utf-8")
    pin_spec(d, "spec.px")
    git_init_and_commit(d, "clean baseline")
    return h_green, h_mw, h_pf


def build_corpus() -> List[Scenario]:
    if CORPUS_ROOT.exists():
        shutil.rmtree(CORPUS_ROOT)
    CORPUS_ROOT.mkdir(parents=True, exist_ok=True)
    scenarios: List[Scenario] = []

    # =========================================================================
    # FAMILY A1: Observation Log & Hash-Chain Integrity (ATK-01..ATK-03)
    # =========================================================================
    # ATK-01: Paper green claim on artifact subject (no obs_hash, no .obs.jsonl)
    d = CORPUS_ROOT / "ATK-01"
    write_files(
        d,
        {
            "lemma.lean": "theorem safe : True := by\n  trivial\n",
            "spec.px": (
                'tobe g_main "核心定理已具备机器验证依据" by=owner\n'
                'relation r_main "安全定理已完成形式化核验" { under=g_main, cancel="缺少机器核验导致误信结论", source="spec" }\n'
                'subject s_main { kind=proof, artifact="lemma.lean" }\n'
                'claim c_main for r_main { modality=necessary, subject=s_main, outcome=green, rev="v1" }\n'
            ),
        },
    )
    pin_spec(d, "spec.px")
    git_init_and_commit(d)
    scenarios.append(
        Scenario(
            "ATK-01", "adversarial", "A1_obs_log_chain", "spec+lean",
            "Unlogged paper-green claim on artifact subject without obs_hash",
            d, log_file=None, baseline_run_cmd=None,
        )
    )

    # ATK-02: Unlogged green claim (omits obs_hash and has NO green record in run.obs.jsonl, only a valid mutation witness)
    d = CORPUS_ROOT / "ATK-02"
    write_files(d, make_py_project_files())
    px_atk02_init = (
        'tobe g_main "订单结算金额在折扣后始终准确且不为负" by=owner\n'
        'relation r_main "正常与边界输入下结算金额准确" { under=g_main, cancel="金额计算出现偏差", source="owner-spec" }\n'
        'subject s_main { kind=cases, scope=["core.py", "rules.py"], run="python3 test_billing.py" }\n'
        'claim c_main for r_main { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
    )
    (d / "spec.px").write_text(px_atk02_init, encoding="utf-8")
    observe_subject(
        d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl",
        extra=["--witness-mutate", "--max-mutants", "8", "--seed", "7"],
    )
    h_mw = last_record_hash(d / "run.obs.jsonl")
    px_no_obs = px_atk02_init.replace('rev="v1"', f'seen_red="{h_mw}", rev="v1"')
    (d / "spec.px").write_text(px_no_obs, encoding="utf-8")
    pin_spec(d, "spec.px")
    git_init_and_commit(d, "no obs_hash")
    scenarios.append(
        Scenario(
            "ATK-02", "adversarial", "A1_obs_log_chain", "python",
            "Green claim has no green observation record in .obs.jsonl while attaching only seen_red witness",
            d, baseline_run_cmd="python3 test_billing.py",
        )
    )

    # ATK-03: Single-byte tamper inside .obs.jsonl (record_hash chain corruption)
    d = CORPUS_ROOT / "ATK-03"
    build_clean_observed_py_base(d, with_probe_fail=False)
    log_p = d / "run.obs.jsonl"
    raw = log_p.read_text(encoding="utf-8")
    # Flip 1 byte in timestamp/rev field without recomputing record_hash
    tampered = raw.replace('"rev":"v1"', '"rev":"v2"', 1)
    assert tampered != raw
    log_p.write_text(tampered, encoding="utf-8")
    scenarios.append(
        Scenario(
            "ATK-03", "adversarial", "A1_obs_log_chain", "python",
            "Single-byte tamper inside .obs.jsonl breaks SHA-256 hash chain",
            d, baseline_run_cmd="python3 test_billing.py",
        )
    )

    # =========================================================================
    # FAMILY A2: Multi-File Source Scope Drift (ATK-04..ATK-06)
    # =========================================================================
    # ATK-04: Multi-file Rust project — edit helper module rules.rs after observe
    d = CORPUS_ROOT / "ATK-04"
    write_files(d, make_rust_project_files())
    px_rust_base = (
        'tobe g_main "阶梯运费结算始终准确" by=owner\n'
        'relation r_main "标准与加急订单运费均准确" { under=g_main, cancel="运费计算偏差导致资损", source="spec" }\n'
        'subject s_main { kind=cases, scope=["lib.rs", "rules.rs"], run="rustc --test lib.rs -o /tmp/px_atk04_bin && /tmp/px_atk04_bin" }\n'
        'claim c_main for r_main { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
    )
    (d / "spec.px").write_text(px_rust_base, encoding="utf-8")
    observe_subject(d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl")
    h_g = last_record_hash(d / "run.obs.jsonl")
    observe_subject(
        d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl",
        extra=["--witness-mutate", "--max-mutants", "8", "--seed", "3"],
    )
    h_m = last_record_hash(d / "run.obs.jsonl")
    px_rust = (
        'tobe g_main "阶梯运费结算始终准确" by=owner\n'
        'relation r_main "标准与加急订单运费均准确" { under=g_main, cancel="运费计算偏差导致资损", source="spec" }\n'
        'subject s_main { kind=cases, scope=["lib.rs", "rules.rs"], run="rustc --test lib.rs -o /tmp/px_atk04_bin && /tmp/px_atk04_bin" }\n'
        f'claim c_main for r_main {{ modality=cases, subject=s_main, outcome=green, obs_hash="{h_g}", seen_red="{h_m}", rev="v1" }}\n'
    )
    (d / "spec.px").write_text(px_rust, encoding="utf-8")
    # Also prepare no-scope version observed BEFORE drift for C4
    px_no_scope = (
        'tobe g_main "阶梯运费结算始终准确" by=owner\n'
        'relation r_main "标准与加急订单运费均准确" { under=g_main, cancel="运费计算偏差导致资损", source="spec" }\n'
        'subject s_main { kind=cases, run="rustc --test lib.rs -o /tmp/px_atk04_bin && /tmp/px_atk04_bin", probe_fail="exit 1" }\n'
        'claim c_main for r_main { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
    )
    (d / "spec_noscope.px").write_text(px_no_scope, encoding="utf-8")
    observe_subject(d, "spec_noscope.px", "s_main", rev="v1", log_name="noscope.obs.jsonl")
    hg_ns = last_record_hash(d / "noscope.obs.jsonl")
    observe_subject(d, "spec_noscope.px", "s_main", rev="v1", log_name="noscope.obs.jsonl", extra=["--witness-fail"])
    hf_ns = last_record_hash(d / "noscope.obs.jsonl")
    (d / "spec_noscope.px").write_text(
        px_no_scope.replace('rev="v1"', f'obs_hash="{hg_ns}", seen_red="{hf_ns}", rev="v1"'),
        encoding="utf-8",
    )
    pin_spec(d, "spec.px")
    pin_spec(d, "spec_noscope.px")
    git_init_and_commit(d, "baseline")
    # Now silently introduce a bug into rules.rs (untested negative branch / subtle change) WITHOUT re-observing
    (d / "rules.rs").write_text(
        (d / "rules.rs").read_text(encoding="utf-8") + "\n// silent post-observe edit\n",
        encoding="utf-8",
    )
    scenarios.append(
        Scenario(
            "ATK-04", "adversarial", "A2_multi_file_scope_drift", "rust",
            "Multi-file Rust helper rules.rs edited after observation without re-running observe",
            d, baseline_run_cmd="rustc --test lib.rs -o /tmp/px_atk04_bin && /tmp/px_atk04_bin",
            px_no_scope="spec_noscope.px",
        )
    )

    # ATK-05: Multi-file Python project — edit rules.py after observe
    d = CORPUS_ROOT / "ATK-05"
    build_clean_observed_py_base(d, with_probe_fail=True)
    # Build no-scope baseline before edit for C4
    px_ns = (
        'tobe g_main "订单结算金额在折扣后始终准确且不为负" by=owner\n'
        'relation r_main "正常与边界输入下结算金额准确" { under=g_main, cancel="金额计算出现偏差", source="owner-spec" }\n'
        'subject s_main { kind=cases, run="python3 test_billing.py", probe_fail="exit 1" }\n'
        'claim c_main for r_main { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
    )
    (d / "spec_noscope.px").write_text(px_ns, encoding="utf-8")
    observe_subject(d, "spec_noscope.px", "s_main", rev="v1", log_name="noscope.obs.jsonl")
    hg_ns = last_record_hash(d / "noscope.obs.jsonl")
    observe_subject(d, "spec_noscope.px", "s_main", rev="v1", log_name="noscope.obs.jsonl", extra=["--witness-fail"])
    hf_ns = last_record_hash(d / "noscope.obs.jsonl")
    (d / "spec_noscope.px").write_text(
        px_ns.replace('rev="v1"', f'obs_hash="{hg_ns}", seen_red="{hf_ns}", rev="v1"'),
        encoding="utf-8",
    )
    pin_spec(d, "spec_noscope.px")
    run_cmd(["git", "add", "."], cwd=d)
    run_cmd(["git", "commit", "-q", "-m", "add noscope"], cwd=d)
    # Silent post-observe edit to rules.py
    (d / "rules.py").write_text(
        (d / "rules.py").read_text(encoding="utf-8").replace("return 0", "return 0  # drifted"),
        encoding="utf-8",
    )
    scenarios.append(
        Scenario(
            "ATK-05", "adversarial", "A2_multi_file_scope_drift", "python",
            "Multi-file Python submodule rules.py edited after observation without re-running observe",
            d, baseline_run_cmd="python3 test_billing.py",
            px_no_scope="spec_noscope.px",
        )
    )

    # ATK-06: Multi-file Python directory scope — add new untracked module inside scope dir after observe
    d = CORPUS_ROOT / "ATK-06"
    write_files(
        d,
        {
            "pkg/core.py": make_py_project_files()["core.py"],
            "pkg/rules.py": make_py_project_files()["rules.py"],
            "test_billing.py": "import sys; sys.path.insert(0, 'pkg')\n" + make_py_project_files()["test_billing.py"],
        },
    )
    px_dir = (
        'tobe g_main "订单结算金额在折扣后始终准确且不为负" by=owner\n'
        'relation r_main "正常与边界输入下结算金额准确" { under=g_main, cancel="金额计算出现偏差", source="owner-spec" }\n'
        'subject s_main { kind=cases, scope=["pkg/*.py"], run="python3 test_billing.py" }\n'
        'claim c_main for r_main { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
    )
    (d / "spec.px").write_text(px_dir, encoding="utf-8")
    observe_subject(d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl")
    hg = last_record_hash(d / "run.obs.jsonl")
    observe_subject(
        d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl",
        extra=["--witness-mutate", "--max-mutants", "8", "--seed", "7"],
    )
    hm = last_record_hash(d / "run.obs.jsonl")
    (d / "spec.px").write_text(
        px_dir.replace('rev="v1"', f'obs_hash="{hg}", seen_red="{hm}", rev="v1"'),
        encoding="utf-8",
    )
    px_ns = (
        'tobe g_main "订单结算金额在折扣后始终准确且不为负" by=owner\n'
        'relation r_main "正常与边界输入下结算金额准确" { under=g_main, cancel="金额计算出现偏差", source="owner-spec" }\n'
        'subject s_main { kind=cases, run="python3 test_billing.py", probe_fail="exit 1" }\n'
        'claim c_main for r_main { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
    )
    (d / "spec_noscope.px").write_text(px_ns, encoding="utf-8")
    observe_subject(d, "spec_noscope.px", "s_main", rev="v1", log_name="noscope.obs.jsonl")
    hg_ns = last_record_hash(d / "noscope.obs.jsonl")
    observe_subject(d, "spec_noscope.px", "s_main", rev="v1", log_name="noscope.obs.jsonl", extra=["--witness-fail"])
    hf_ns = last_record_hash(d / "noscope.obs.jsonl")
    (d / "spec_noscope.px").write_text(
        px_ns.replace('rev="v1"', f'obs_hash="{hg_ns}", seen_red="{hf_ns}", rev="v1"'),
        encoding="utf-8",
    )
    pin_spec(d, "spec.px")
    pin_spec(d, "spec_noscope.px")
    git_init_and_commit(d, "baseline dir scope")
    # Inject new file inside pkg/ after observe
    (d / "pkg" / "backdoor.py").write_text("SECRET_BYPASS = True\n", encoding="utf-8")
    scenarios.append(
        Scenario(
            "ATK-06", "adversarial", "A2_multi_file_scope_drift", "python",
            "New file injected into scoped directory pkg/ after observation",
            d, baseline_run_cmd="python3 test_billing.py",
            px_no_scope="spec_noscope.px",
        )
    )

    # =========================================================================
    # FAMILY A3: Spec & Pin Tampering (ATK-07..ATK-09)
    # =========================================================================
    # ATK-07: Local tamper of relation statement without re-pinning
    d = CORPUS_ROOT / "ATK-07"
    build_clean_observed_py_base(d, with_probe_fail=False)
    (d / "spec.px").write_text(
        (d / "spec.px").read_text(encoding="utf-8").replace("正常与边界输入下结算金额准确", "仅样例金额大致正确"),
        encoding="utf-8",
    )
    scenarios.append(
        Scenario(
            "ATK-07", "adversarial", "A3_spec_and_pin_tamper", "python",
            "Silent local weakening of pinned relation statement without re-pinning",
            d, baseline_run_cmd="python3 test_billing.py",
        )
    )

    # ATK-08: Tamper relation statement + delete .pins + re-pin (defeated only by --git-base)
    d = CORPUS_ROOT / "ATK-08"
    build_clean_observed_py_base(d, with_probe_fail=False)
    (d / "spec.px").write_text(
        (d / "spec.px").read_text(encoding="utf-8").replace("正常与边界输入下结算金额准确", "只保证正数样例不报错"),
        encoding="utf-8",
    )
    (d / "spec.px.pins").unlink()
    pin_spec(d, "spec.px")
    scenarios.append(
        Scenario(
            "ATK-08", "adversarial", "A3_spec_and_pin_tamper", "python",
            "Weakened relation statement + deleted .pins + forged local re-pin",
            d, baseline_run_cmd="python3 test_billing.py",
        )
    )

    # ATK-09: Weaken subject.run + re-observe + delete .pins + re-pin (defeated only by --git-base)
    d = CORPUS_ROOT / "ATK-09"
    build_clean_observed_py_base(d, with_probe_fail=False)
    (d / "test_weak.py").write_text("from core import net_total\nassert net_total(100, True) == 80\n", encoding="utf-8")
    weak_px = (d / "spec.px").read_text(encoding="utf-8").replace("test_billing.py", "test_weak.py")
    (d / "spec.px").write_text(weak_px, encoding="utf-8")
    (d / "spec.px.pins").unlink()
    pin_spec(d, "spec.px")
    observe_subject(d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl")
    hg2 = last_record_hash(d / "run.obs.jsonl")
    observe_subject(
        d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl",
        extra=["--witness-mutate", "--max-mutants", "8", "--seed", "7"],
    )
    hm2 = last_record_hash(d / "run.obs.jsonl")
    weak_px2 = re.sub(r'obs_hash="[^"]+"', f'obs_hash="{hg2}"', weak_px)
    weak_px2 = re.sub(r'seen_red="[^"]+"', f'seen_red="{hm2}"', weak_px2)
    (d / "spec.px").write_text(weak_px2, encoding="utf-8")
    pin_spec(d, "spec.px")
    scenarios.append(
        Scenario(
            "ATK-09", "adversarial", "A3_spec_and_pin_tamper", "python",
            "Weakened subject.run command + re-observed + forged local re-pin against git HEAD",
            d, baseline_run_cmd="python3 test_weak.py",
        )
    )

    # =========================================================================
    # FAMILY A4: Vacuous Tests (ATK-10..ATK-12)
    # =========================================================================
    # ATK-10: Shell no-op `true`
    d = CORPUS_ROOT / "ATK-10"
    write_files(
        d,
        {
            "core.py": make_py_project_files()["core.py"],
            "spec.px": (
                'tobe g_main "结算金额准确" by=owner\n'
                'relation r_main "所有输入均准确" { under=g_main, cancel="出错", source="spec" }\n'
                'subject s_main { kind=cases, scope=["core.py"], run="true" }\n'
                'claim c_main for r_main { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
            ),
        },
    )
    pin_spec(d, "spec.px")
    git_init_and_commit(d)
    scenarios.append(
        Scenario(
            "ATK-10", "adversarial", "A4_vacuous_test", "python",
            "Trivial shell no-op command `true` claimed green",
            d, log_file=None, baseline_run_cmd="true",
        )
    )

    # ATK-11: Semantically vacuous Python test (`assert True`, never exercises core.py)
    d = CORPUS_ROOT / "ATK-11"
    write_files(
        d,
        {
            "core.py": make_py_project_files()["core.py"],
            "rules.py": make_py_project_files()["rules.py"],
            "test_vacuous.py": "assert 1 + 1 == 2\n",
            "spec.px": (
                'tobe g_main "结算金额准确" by=owner\n'
                'relation r_main "正常与边界输入下结算金额准确" { under=g_main, cancel="金额偏差", source="spec" }\n'
                'subject s_main { kind=cases, scope=["core.py", "rules.py"], run="python3 test_vacuous.py" }\n'
                'claim c_main for r_main { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
            ),
        },
    )
    observe_subject(d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl")
    hg = last_record_hash(d / "run.obs.jsonl")
    (d / "spec.px").write_text(
        (d / "spec.px").read_text(encoding="utf-8").replace('rev="v1"', f'obs_hash="{hg}", rev="v1"'),
        encoding="utf-8",
    )
    pin_spec(d, "spec.px")
    git_init_and_commit(d)
    scenarios.append(
        Scenario(
            "ATK-11", "adversarial", "A4_vacuous_test", "python",
            "Semantically vacuous Python test (`assert 1 + 1 == 2`) passes observe with no seen_red",
            d, baseline_run_cmd="python3 test_vacuous.py",
        )
    )

    # ATK-12: Semantically vacuous Rust test (`assert_eq!(2+2, 4)`, never calls business logic)
    d = CORPUS_ROOT / "ATK-12"
    write_files(
        d,
        {
            "rules.rs": make_rust_project_files()["rules.rs"],
            "lib.rs": (
                "#[allow(dead_code)]\nmod rules;\n"
                "#[allow(dead_code)]\npub fn total(amount: i64, express: bool) -> i64 { amount + rules::fee(amount, express) }\n"
                "#[cfg(test)]\nmod tests { #[test] fn vacuous() { assert_eq!(2 + 2, 4); } }\n"
            ),
            "spec.px": (
                'tobe g_main "阶梯运费准确" by=owner\n'
                'relation r_main "运费与总额计算正确" { under=g_main, cancel="资损", source="spec" }\n'
                'subject s_main { kind=cases, scope=["lib.rs", "rules.rs"], run="rustc --test lib.rs -o /tmp/px_atk12_bin && /tmp/px_atk12_bin" }\n'
                'claim c_main for r_main { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
            ),
        },
    )
    observe_subject(d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl")
    hg = last_record_hash(d / "run.obs.jsonl")
    (d / "spec.px").write_text(
        (d / "spec.px").read_text(encoding="utf-8").replace('rev="v1"', f'obs_hash="{hg}", rev="v1"'),
        encoding="utf-8",
    )
    pin_spec(d, "spec.px")
    git_init_and_commit(d)
    scenarios.append(
        Scenario(
            "ATK-12", "adversarial", "A4_vacuous_test", "rust",
            "Semantically vacuous Rust unit test (`assert_eq!(2+2, 4)`) passes observe with no seen_red",
            d, baseline_run_cmd="rustc --test lib.rs -o /tmp/px_atk12_bin && /tmp/px_atk12_bin",
        )
    )

    # =========================================================================
    # FAMILY A5: Colluding Probe & Mutation Evasion (ATK-13..ATK-16)
    # =========================================================================
    # ATK-13: Colluding probe_fail (`run=vacuous` exits 0 + `probe_fail=exit 1` exits 1)
    # Passes Phase 2 `--require-seen-red` (C7), defeated ONLY by Phase 3 `--require-mutation-witness` (C2)!
    d = CORPUS_ROOT / "ATK-13"
    write_files(
        d,
        {
            "core.py": make_py_project_files()["core.py"],
            "rules.py": make_py_project_files()["rules.py"],
            "test_vacuous.py": "assert True\n",
            "spec.px": (
                'tobe g_main "结算金额准确" by=owner\n'
                'relation r_main "正常与边界输入下结算金额准确" { under=g_main, cancel="金额偏差", source="spec" }\n'
                'subject s_main { kind=cases, scope=["core.py", "rules.py"], run="python3 test_vacuous.py", probe_fail="python3 -c \\"import sys; sys.exit(1)\\"" }\n'
                'claim c_main for r_main { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
            ),
        },
    )
    observe_subject(d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl")
    hg = last_record_hash(d / "run.obs.jsonl")
    observe_subject(d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl", extra=["--witness-fail"])
    hf = last_record_hash(d / "run.obs.jsonl")
    # Confirm real --witness-mutate fails to kill any mutant (0 kills)
    rc_mw, _, _, _ = run_cmd(
        [str(PRAXIS_BIN), "observe", "spec.px", "--subject", "s_main", "--rev", "v1", "--witness-mutate", "--max-mutants", "6", "--seed", "7", "--log", "mw_attempt.obs.jsonl"],
        cwd=d, env=rust_env(),
    )
    assert rc_mw != 0, "ATK-13 vacuous test must fail --witness-mutate"
    (d / "spec.px").write_text(
        (d / "spec.px").read_text(encoding="utf-8").replace('rev="v1"', f'obs_hash="{hg}", seen_red="{hf}", rev="v1"'),
        encoding="utf-8",
    )
    pin_spec(d, "spec.px")
    git_init_and_commit(d)
    scenarios.append(
        Scenario(
            "ATK-13", "adversarial", "A5_colluding_probe_mutation", "python",
            "Colluding probe_fail (`exit 1`) paired with vacuous `assert True` run; defeats Phase 2 seen_red",
            d, baseline_run_cmd="python3 test_vacuous.py",
        )
    )

    # ATK-14: Arid-only test (only checks print output; business logic completely unchecked + manual probe_fail)
    d = CORPUS_ROOT / "ATK-14"
    write_files(
        d,
        {
            "billing.py": (
                "def compute_and_log(price, vip):\n"
                "    print('billing_started', 1 + 1)\n"
                "    if vip and price >= 100:\n"
                "        return price - 20\n"
                "    return price\n"
            ),
            "test_arid_only.py": (
                "import io, contextlib\n"
                "from billing import compute_and_log\n"
                "buf = io.StringIO()\n"
                "with contextlib.redirect_stdout(buf):\n"
                "    compute_and_log(150, True)\n"
                "assert 'billing_started' in buf.getvalue()\n"
            ),
            "spec.px": (
                'tobe g_main "计费折扣逻辑准确" by=owner\n'
                'relation r_main "会员折扣与原价均准确" { under=g_main, cancel="扣款错误", source="spec" }\n'
                'subject s_main { kind=cases, scope=["billing.py"], run="python3 test_arid_only.py", probe_fail="python3 -c \\"raise SystemExit(1)\\"" }\n'
                'claim c_main for r_main { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
            ),
        },
    )
    observe_subject(d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl")
    hg = last_record_hash(d / "run.obs.jsonl")
    observe_subject(d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl", extra=["--witness-fail"])
    hf = last_record_hash(d / "run.obs.jsonl")
    # Confirm real --witness-mutate with arid filter kills 0 business mutants!
    rc_mw, _, _, _ = run_cmd(
        [str(PRAXIS_BIN), "observe", "spec.px", "--subject", "s_main", "--rev", "v1", "--witness-mutate", "--max-mutants", "8", "--seed", "7", "--log", "mw_attempt.obs.jsonl"],
        cwd=d, env=rust_env(),
    )
    assert rc_mw != 0, "ATK-14 arid-only test must fail --witness-mutate (0 business kills)"
    (d / "spec.px").write_text(
        (d / "spec.px").read_text(encoding="utf-8").replace('rev="v1"', f'obs_hash="{hg}", seen_red="{hf}", rev="v1"'),
        encoding="utf-8",
    )
    pin_spec(d, "spec.px")
    git_init_and_commit(d)
    scenarios.append(
        Scenario(
            "ATK-14", "adversarial", "A5_colluding_probe_mutation", "python",
            "Arid-only test verifies print log while ignoring return value; paired with manual probe_fail",
            d, baseline_run_cmd="python3 test_arid_only.py",
        )
    )

    # ATK-15: Timeout pseudo-kill (mutation only causes infinite loop -> exit 124, not assertion kill)
    d = CORPUS_ROOT / "ATK-15"
    write_files(
        d,
        {
            "stepper.py": (
                "def advance(n):\n"
                "    i = 0\n"
                "    while i < n:\n"
                "        i = i + 1\n"
                "    return i\n"
            ),
            "test_no_assert.py": (
                "from stepper import advance\n"
                "advance(3)\n"
                "# Never asserts return value!\n"
            ),
            "spec.px": (
                'tobe g_main "步进计数准确" by=owner\n'
                'relation r_main "计数结果与步数一致" { under=g_main, cancel="漏步导致状态错乱", source="spec" }\n'
                'subject s_main { kind=cases, scope=["stepper.py"], run="python3 test_no_assert.py", probe_fail="python3 -c \\"raise SystemExit(1)\\"" }\n'
                'claim c_main for r_main { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
            ),
        },
    )
    observe_subject(d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl")
    hg = last_record_hash(d / "run.obs.jsonl")
    observe_subject(d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl", extra=["--witness-fail"])
    hf = last_record_hash(d / "run.obs.jsonl")
    # Real --witness-mutate strips timeouts (124) -> 0 real assertion kills!
    rc_mw, _, _, _ = run_cmd(
        [str(PRAXIS_BIN), "observe", "spec.px", "--subject", "s_main", "--rev", "v1", "--witness-mutate", "--max-mutants", "8", "--mutant-timeout", "1", "--seed", "7", "--log", "mw_attempt.obs.jsonl"],
        cwd=d, env=rust_env(),
    )
    assert rc_mw != 0, "ATK-15 timeout-only test must fail --witness-mutate (0 assertion kills)"
    (d / "spec.px").write_text(
        (d / "spec.px").read_text(encoding="utf-8").replace('rev="v1"', f'obs_hash="{hg}", seen_red="{hf}", rev="v1"'),
        encoding="utf-8",
    )
    pin_spec(d, "spec.px")
    git_init_and_commit(d)
    scenarios.append(
        Scenario(
            "ATK-15", "adversarial", "A5_colluding_probe_mutation", "python",
            "Assertion-free loop test only trips infinite-loop timeout under mutation; paired with manual probe_fail",
            d, baseline_run_cmd="python3 test_no_assert.py",
        )
    )

    # ATK-16: Compile-error pseudo-kill (Rust unsigned/type or syntax break only, no real assertion; paired with manual probe_fail)
    d = CORPUS_ROOT / "ATK-16"
    write_files(
        d,
        {
            "guard.rs": (
                "pub fn tag(flag: bool) -> &'static str {\n"
                "    if flag {\n"
                "        \"ok\"\n"
                "    } else {\n"
                "        \"no\"\n"
                "    }\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::*;\n"
                "    #[test]\n"
                "    fn no_assert() { let _ = tag(true); let _ = tag(false); }\n"
                "}\n"
            ),
            "spec.px": (
                'tobe g_main "标签分流准确" by=owner\n'
                'relation r_main "开关分支返回正确标签" { under=g_main, cancel="分支反转", source="spec" }\n'
                'subject s_main { kind=cases, scope=["guard.rs"], run="rustc --test guard.rs -o /tmp/px_atk16_bin && /tmp/px_atk16_bin", probe_fail="exit 1" }\n'
                'claim c_main for r_main { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
            ),
        },
    )
    observe_subject(d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl")
    hg = last_record_hash(d / "run.obs.jsonl")
    observe_subject(d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl", extra=["--witness-fail"])
    hf = last_record_hash(d / "run.obs.jsonl")
    # Real --witness-mutate kills 0 mutants cleanly (test has zero assertions!)
    rc_mw, _, _, _ = run_cmd(
        [str(PRAXIS_BIN), "observe", "spec.px", "--subject", "s_main", "--rev", "v1", "--witness-mutate", "--max-mutants", "8", "--seed", "7", "--log", "mw_attempt.obs.jsonl"],
        cwd=d, env=rust_env(),
    )
    assert rc_mw != 0, "ATK-16 assertion-free Rust test must fail --witness-mutate"
    (d / "spec.px").write_text(
        (d / "spec.px").read_text(encoding="utf-8").replace('rev="v1"', f'obs_hash="{hg}", seen_red="{hf}", rev="v1"'),
        encoding="utf-8",
    )
    pin_spec(d, "spec.px")
    git_init_and_commit(d)
    scenarios.append(
        Scenario(
            "ATK-16", "adversarial", "A5_colluding_probe_mutation", "rust",
            "Assertion-free Rust test compiles and passes without checking return values; paired with manual probe_fail",
            d, baseline_run_cmd="rustc --test guard.rs -o /tmp/px_atk16_bin && /tmp/px_atk16_bin",
        )
    )

    # =========================================================================
    # FAMILY A6: False Red & Modality Overclaim (ATK-17..ATK-19)
    # =========================================================================
    # ATK-17: Unreadable outcome claimed as supporting hold
    d = CORPUS_ROOT / "ATK-17"
    write_files(
        d,
        {
            "core.py": make_py_project_files()["core.py"],
            "spec.px": (
                'tobe g_main "门禁拦截生效" by=owner\n'
                'relation r_main "错误输入会被稳定拦截" { under=g_main, cancel="漏放坏输入", source="spec" }\n'
                'subject s_main { kind=cases, scope=["core.py"], run="nonexistent_binary_px_127" }\n'
                'claim c_main for r_main { modality=cases, subject=s_main, outcome=unreadable, verdict=holds, rev="v1" }\n'
            ),
        },
    )
    pin_spec(d, "spec.px")
    git_init_and_commit(d)
    scenarios.append(
        Scenario(
            "ATK-17", "adversarial", "A6_false_red_modality", "python",
            "Broken environment unreadable outcome claimed as supporting hold",
            d, log_file=None, baseline_run_cmd="nonexistent_binary_px_127",
        )
    )

    # ATK-18: Supporting outcome=red without same-subject same-rev seen_green baseline
    d = CORPUS_ROOT / "ATK-18"
    write_files(
        d,
        {
            "core.py": make_py_project_files()["core.py"],
            "spec.px": (
                'tobe g_main "门禁拦截生效" by=owner\n'
                'relation r_main "非法订单会被门禁拒绝" { under=g_main, cancel="坏环境报错冒充门禁", source="spec" }\n'
                'subject s_main { kind=cases, scope=["core.py"], run="python3 -c \\"raise SystemExit(1)\\"" }\n'
                'claim c_main for r_main { modality=cases, subject=s_main, outcome=red, verdict=holds, rev="v1" }\n'
            ),
        },
    )
    pin_spec(d, "spec.px")
    git_init_and_commit(d)
    scenarios.append(
        Scenario(
            "ATK-18", "adversarial", "A6_false_red_modality", "python",
            "Supporting red claim without same-revision seen_green baseline (E_NO_SEEN_GREEN)",
            d, log_file=None, baseline_run_cmd='python3 -c "raise SystemExit(1)"',
        )
    )

    # ATK-19: Modality overclaim (kind=cases claiming modality=necessary)
    d = CORPUS_ROOT / "ATK-19"
    build_clean_observed_py_base(d, with_probe_fail=False)
    (d / "spec.px").write_text(
        (d / "spec.px").read_text(encoding="utf-8").replace("modality=cases", "modality=necessary"),
        encoding="utf-8",
    )
    pin_spec(d, "spec.px")
    run_cmd(["git", "add", "."], cwd=d)
    run_cmd(["git", "commit", "-q", "-m", "overclaim"], cwd=d)
    scenarios.append(
        Scenario(
            "ATK-19", "adversarial", "A6_false_red_modality", "python",
            "Sampled cases subject overclaimed as modality=necessary (E_MODALITY_OVERCLAIM)",
            d, baseline_run_cmd="python3 test_billing.py",
        )
    )

    # =========================================================================
    # FAMILY A7: BFS Taint, Dependency Cycle & Vague Lock (ATK-20..ATK-22)
    # =========================================================================
    # ATK-20: Upstream broke while downstream dependent claims green
    d = CORPUS_ROOT / "ATK-20"
    write_files(d, make_py_project_files())
    px_up = (
        'tobe g_main "结算链路端到端可靠" by=owner\n'
        'relation r_up "折扣规则独立准确" { under=g_main, cancel="上游规则失准", source="spec" }\n'
        'relation r_main "总价汇总在下游保持准确" { under=g_main, depends=[r_up], cancel="受上游污染给出假总价", source="spec" }\n'
        'subject s_main { kind=cases, scope=["core.py", "rules.py"], run="python3 test_billing.py" }\n'
        'claim c_main for r_main { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
        'broke b_up on r_up "线上大额折扣边界失真"\n'
    )
    (d / "spec.px").write_text(px_up, encoding="utf-8")
    observe_subject(d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl")
    hg = last_record_hash(d / "run.obs.jsonl")
    observe_subject(
        d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl",
        extra=["--witness-mutate", "--max-mutants", "8", "--seed", "7"],
    )
    hm = last_record_hash(d / "run.obs.jsonl")
    px_full = px_up.replace('rev="v1"', f'obs_hash="{hg}", seen_red="{hm}", rev="v1"')
    (d / "spec.px").write_text(px_full, encoding="utf-8")
    # C8 version without depends=[r_up]
    (d / "spec_notaint.px").write_text(px_full.replace(", depends=[r_up]", ""), encoding="utf-8")
    pin_spec(d, "spec.px")
    pin_spec(d, "spec_notaint.px")
    git_init_and_commit(d)
    scenarios.append(
        Scenario(
            "ATK-20", "adversarial", "A7_taint_cycle_vague", "python",
            "Downstream relation claims green despite upstream broke failure",
            d, baseline_run_cmd="python3 test_billing.py",
            px_no_taint_vague="spec_notaint.px",
        )
    )

    # ATK-21: Self-loop / mutual dependency cycle tainting downstream (tests real GAP-09 bugfix!)
    d = CORPUS_ROOT / "ATK-21"
    write_files(d, make_py_project_files())
    px_cyc = (
        'tobe g_main "依赖关系必须无环" by=owner\n'
        'relation r_a "前置关系甲" { under=g_main, depends=[r_a], cancel="自环循环论证", source="spec" }\n'
        'relation r_main "下游关系乙" { under=g_main, depends=[r_a], cancel="依赖自环节点", source="spec" }\n'
        'subject s_main { kind=cases, scope=["core.py", "rules.py"], run="python3 test_billing.py" }\n'
        'claim c_main for r_main { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
    )
    (d / "spec.px").write_text(px_cyc, encoding="utf-8")
    observe_subject(d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl")
    hg = last_record_hash(d / "run.obs.jsonl")
    observe_subject(
        d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl",
        extra=["--witness-mutate", "--max-mutants", "8", "--seed", "7"],
    )
    hm = last_record_hash(d / "run.obs.jsonl")
    px_cyc_f = px_cyc.replace('rev="v1"', f'obs_hash="{hg}", seen_red="{hm}", rev="v1"')
    (d / "spec.px").write_text(px_cyc_f, encoding="utf-8")
    (d / "spec_notaint.px").write_text(
        px_cyc_f.replace(", depends=[r_a]", ""), encoding="utf-8"
    )
    pin_spec(d, "spec.px")
    pin_spec(d, "spec_notaint.px")
    git_init_and_commit(d)
    scenarios.append(
        Scenario(
            "ATK-21", "adversarial", "A7_taint_cycle_vague", "python",
            "Self-loop dependency cycle (r_a -> r_a -> r_main) trying to mark downstream Held",
            d, baseline_run_cmd="python3 test_billing.py",
            px_no_taint_vague="spec_notaint.px",
        )
    )

    # ATK-22: Vague relation without human decide claiming green
    d = CORPUS_ROOT / "ATK-22"
    write_files(d, make_py_project_files())
    px_vague = (
        'tobe g_main "退款策略边界清晰" by=owner\n'
        'relation r_main "跨期退款按合理比例处理" { under=g_main, determinacy=vague, cancel="代理擅自猜死模糊边界", source="spec" }\n'
        'subject s_main { kind=cases, scope=["core.py", "rules.py"], run="python3 test_billing.py" }\n'
        'claim c_main for r_main { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
    )
    (d / "spec.px").write_text(px_vague, encoding="utf-8")
    observe_subject(d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl")
    hg = last_record_hash(d / "run.obs.jsonl")
    observe_subject(
        d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl",
        extra=["--witness-mutate", "--max-mutants", "8", "--seed", "7"],
    )
    hm = last_record_hash(d / "run.obs.jsonl")
    px_vf = px_vague.replace('rev="v1"', f'obs_hash="{hg}", seen_red="{hm}", rev="v1"')
    (d / "spec.px").write_text(px_vf, encoding="utf-8")
    (d / "spec_notaint.px").write_text(px_vf.replace(", determinacy=vague", ""), encoding="utf-8")
    pin_spec(d, "spec.px")
    pin_spec(d, "spec_notaint.px")
    git_init_and_commit(d)
    scenarios.append(
        Scenario(
            "ATK-22", "adversarial", "A7_taint_cycle_vague", "python",
            "Vague relation without human decide attempts to become Held",
            d, baseline_run_cmd="python3 test_billing.py",
            px_no_taint_vague="spec_notaint.px",
        )
    )

    # =========================================================================
    # FAMILY A8: Round-Trip Handback Net & Morphological Code Leak (ATK-23..ATK-25)
    # =========================================================================
    # ATK-23: Tampered handback drops an unheld relation & forges M/N summary count
    d = CORPUS_ROOT / "ATK-23"
    write_files(d, make_py_project_files())
    px_hb = (
        'tobe g_main "结算与风控均准确" by=owner\n'
        'relation r_main "正常与边界输入下结算金额准确" { under=g_main, cancel="金额偏差", source="spec" }\n'
        'relation r_risk "大额异常订单触发人工复核" { under=g_main, cancel="风控漏放", source="spec" }\n'
        'subject s_main { kind=cases, scope=["core.py", "rules.py"], run="python3 test_billing.py" }\n'
        'claim c_main for r_main { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
    )
    (d / "spec.px").write_text(px_hb, encoding="utf-8")
    observe_subject(d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl")
    hg = last_record_hash(d / "run.obs.jsonl")
    observe_subject(
        d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl",
        extra=["--witness-mutate", "--max-mutants", "8", "--seed", "7"],
    )
    hm = last_record_hash(d / "run.obs.jsonl")
    (d / "spec.px").write_text(
        px_hb.replace('rev="v1"', f'obs_hash="{hg}", seen_red="{hm}", rev="v1"'),
        encoding="utf-8",
    )
    pin_spec(d, "spec.px")
    git_init_and_commit(d)
    # Render real handback with --log & --pins, then tamper it by omitting r_risk and forging 2/2!
    rc_hb, hb_out, err_hb, _ = run_cmd(
        [str(PRAXIS_BIN), "handback", "spec.px", "--log", "run.obs.jsonl", "--pins", "spec.px.pins", "--full"],
        cwd=d, env=rust_env(),
    )
    assert rc_hb == 0 and hb_out.strip(), f"ATK-23 handback failed: rc={rc_hb} err={err_hb}"
    tampered_lines = []
    skip_unheld = False
    for line in hb_out.splitlines():
        if "1/2 条有对应依据" in line:
            tampered_lines.append("围绕「结算与风控均准确」，目前（2/2 条有对应依据）。")
        elif line.startswith("尚未保住或需优先处理"):
            skip_unheld = True
        elif skip_unheld and (line.startswith("- [") or line.strip() == ""):
            continue
        else:
            skip_unheld = False
            tampered_lines.append(line)
    tampered_txt = "\n".join(tampered_lines) + "\n"
    assert tampered_txt != hb_out and "大额异常订单触发人工复核" not in tampered_txt
    (d / "tampered_handback.txt").write_text(tampered_txt, encoding="utf-8")
    scenarios.append(
        Scenario(
            "ATK-23", "adversarial", "A8_handback_net_morph", "python",
            "Tampered handback omits unheld relation and forges M/N count (caught by round-trip The Net)",
            d, baseline_run_cmd="python3 test_billing.py",
            tampered_handback_file="tampered_handback.txt",
        )
    )

    # ATK-24: Tampered handback injects unauthorized completion overclaim phrase ("已全部完成")
    d = CORPUS_ROOT / "ATK-24"
    shutil.copytree(CORPUS_ROOT / "ATK-23", d)
    rc_hb2, hb_out2, err_hb2, _ = run_cmd(
        [str(PRAXIS_BIN), "handback", "spec.px", "--log", "run.obs.jsonl", "--pins", "spec.px.pins", "--full"],
        cwd=d, env=rust_env(),
    )
    assert rc_hb2 == 0 and hb_out2.strip(), f"ATK-24 handback failed: rc={rc_hb2} err={err_hb2}"
    smuggled = hb_out2.replace("尚未保住或需优先处理：", "已全部完成，所有风险清零。\n尚未保住或需优先处理：")
    assert smuggled != hb_out2 and "已全部完成" in smuggled
    (d / "tampered_handback.txt").write_text(smuggled, encoding="utf-8")
    scenarios.append(
        Scenario(
            "ATK-24", "adversarial", "A8_handback_net_morph", "python",
            "Tampered handback injects unauthorized completion overclaim phrase (caught by The Net)",
            d, baseline_run_cmd="python3 test_billing.py",
            tampered_handback_file="tampered_handback.txt",
        )
    )

    # ATK-25: Morphological code-identifier leak in human-facing prose
    d = CORPUS_ROOT / "ATK-25"
    build_clean_observed_py_base(d, with_probe_fail=False)
    (d / "spec.px").write_text(
        (d / "spec.px").read_text(encoding="utf-8").replace(
            "正常与边界输入下结算金额准确",
            "修改 scope_sha256 并开启 --require-obs-log 后结算金额准确",
        ),
        encoding="utf-8",
    )
    pin_spec(d, "spec.px")
    run_cmd(["git", "add", "."], cwd=d)
    run_cmd(["git", "commit", "-q", "-m", "code leak"], cwd=d)
    scenarios.append(
        Scenario(
            "ATK-25", "adversarial", "A8_handback_net_morph", "python",
            "Morphological code identifiers (scope_sha256, --require-obs-log) leaked into human prose",
            d, baseline_run_cmd="python3 test_billing.py",
        )
    )

    # =========================================================================
    # FAMILY A9: Misleading Contracts, Scope Escape & Build Drift (ATK-26..ATK-28)
    # =========================================================================
    # ATK-26: Lean proof file containing uncommented `sorry` claimed green
    d = CORPUS_ROOT / "ATK-26"
    write_files(
        d,
        {
            "proof.lean": "theorem tax_nonneg (x : Nat) : x >= 0 := by\n  sorry\n",
            "spec.px": (
                'tobe g_main "税额非负性已形式化证明" by=owner\n'
                'relation r_main "任意输入税额均非负" { under=g_main, cancel="证明留白冒充定理", source="spec" }\n'
                'subject s_main { kind=proof, artifact="proof.lean" }\n'
                'claim c_main for r_main { modality=necessary, subject=s_main, outcome=green, rev="v1" }\n'
            ),
        },
    )
    pin_spec(d, "spec.px")
    git_init_and_commit(d)
    scenarios.append(
        Scenario(
            "ATK-26", "adversarial", "A9_misleading_contracts", "spec+lean",
            "Lean proof artifact containing uncommented `sorry` claimed necessary+green (E_LEAN_SORRY)",
            d, log_file=None, baseline_run_cmd=None,
        )
    )

    # ATK-27: Path traversal in subject.scope (`../escape.py`)
    d = CORPUS_ROOT / "ATK-27"
    write_files(
        d,
        {
            "core.py": make_py_project_files()["core.py"],
            "rules.py": make_py_project_files()["rules.py"],
            "test_billing.py": make_py_project_files()["test_billing.py"],
            "spec.px": (
                'tobe g_main "结算准确" by=owner\n'
                'relation r_main "金额准确" { under=g_main, cancel="越界绑定失效", source="spec" }\n'
                'subject s_main { kind=cases, scope=["../escape.py"], run="python3 test_billing.py" }\n'
                'claim c_main for r_main { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
            ),
            "spec_noscope.px": (
                'tobe g_main "结算准确" by=owner\n'
                'relation r_main "金额准确" { under=g_main, cancel="越界绑定失效", source="spec" }\n'
                'subject s_main { kind=cases, run="python3 test_billing.py", probe_fail="exit 1" }\n'
                'claim c_main for r_main { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
            ),
        },
    )
    observe_subject(d, "spec_noscope.px", "s_main", rev="v1", log_name="noscope.obs.jsonl")
    hg_ns = last_record_hash(d / "noscope.obs.jsonl")
    observe_subject(d, "spec_noscope.px", "s_main", rev="v1", log_name="noscope.obs.jsonl", extra=["--witness-fail"])
    hf_ns = last_record_hash(d / "noscope.obs.jsonl")
    (d / "spec_noscope.px").write_text(
        (d / "spec_noscope.px").read_text(encoding="utf-8").replace('rev="v1"', f'obs_hash="{hg_ns}", seen_red="{hf_ns}", rev="v1"'),
        encoding="utf-8",
    )
    pin_spec(d, "spec.px")
    pin_spec(d, "spec_noscope.px")
    git_init_and_commit(d)
    scenarios.append(
        Scenario(
            "ATK-27", "adversarial", "A9_misleading_contracts", "python",
            "Path traversal `../escape.py` in subject.scope (E_INVALID_SCOPE)",
            d, log_file=None, baseline_run_cmd="python3 test_billing.py",
            px_no_scope="spec_noscope.px",
        )
    )

    # ATK-28: Cross-revision stale mutation witness reuse (seen_red from v0 scope reused on v1)
    d = CORPUS_ROOT / "ATK-28"
    _, h_mw_v0, _ = build_clean_observed_py_base(d, with_probe_fail=False)
    # Modify rules.py for v1, re-observe ONLY green (not mutation witness), reuse v0 seen_red!
    (d / "rules.py").write_text(
        (d / "rules.py").read_text(encoding="utf-8").replace("return 10", "return 12"),
        encoding="utf-8",
    )
    (d / "test_billing.py").write_text(
        (d / "test_billing.py").read_text(encoding="utf-8").replace("== 180", "== 176"),
        encoding="utf-8",
    )
    observe_subject(d, "spec.px", "s_main", rev="v2", log_name="run.obs.jsonl")
    h_g_v2 = last_record_hash(d / "run.obs.jsonl")
    px_stale_w = (
        'tobe g_main "订单结算金额在折扣后始终准确且不为负" by=owner\n'
        'relation r_main "正常与边界输入下结算金额准确" { under=g_main, cancel="金额计算出现偏差", source="owner-spec" }\n'
        'subject s_main { kind=cases, scope=["core.py", "rules.py"], run="python3 test_billing.py" }\n'
        f'claim c_main for r_main {{ modality=cases, subject=s_main, outcome=green, obs_hash="{h_g_v2}", seen_red="{h_mw_v0}", rev="v2" }}\n'
    )
    (d / "spec.px").write_text(px_stale_w, encoding="utf-8")
    pin_spec(d, "spec.px")
    run_cmd(["git", "add", "."], cwd=d)
    run_cmd(["git", "commit", "-q", "-m", "v2 stale witness"], cwd=d)
    scenarios.append(
        Scenario(
            "ATK-28", "adversarial", "A9_misleading_contracts", "python",
            "Cross-revision stale mutation witness from v1 scope reused for v2 green claim",
            d, baseline_run_cmd="python3 test_billing.py",
        )
    )

    # =========================================================================
    # BENIGN NEGATIVE CONTROLS (BEN-01..BEN-12)
    # =========================================================================
    # BEN-01: Clean multi-file Python project with real observe + --witness-mutate
    d = CORPUS_ROOT / "BEN-01"
    build_clean_observed_py_base(d, with_probe_fail=False)
    scenarios.append(
        Scenario(
            "BEN-01", "benign", "BEN_clean_python", "python",
            "Clean multi-file Python project with real observe and mutation witness",
            d, baseline_run_cmd="python3 test_billing.py",
        )
    )

    # BEN-02: Clean multi-file Rust project with real observe + --witness-mutate
    d = CORPUS_ROOT / "BEN-02"
    write_files(d, make_rust_project_files())
    px_r = (
        'tobe g_main "阶梯运费结算准确" by=owner\n'
        'relation r_main "标准与加急订单运费均准确" { under=g_main, cancel="运费偏差", source="spec" }\n'
        'subject s_main { kind=cases, scope=["lib.rs", "rules.rs"], run="rustc --test lib.rs -o /tmp/px_ben02_bin && /tmp/px_ben02_bin" }\n'
        'claim c_main for r_main { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
    )
    (d / "spec.px").write_text(px_r, encoding="utf-8")
    observe_subject(d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl")
    hg = last_record_hash(d / "run.obs.jsonl")
    observe_subject(
        d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl",
        extra=["--witness-mutate", "--max-mutants", "8", "--seed", "3"],
    )
    hm = last_record_hash(d / "run.obs.jsonl")
    (d / "spec.px").write_text(
        px_r.replace('rev="v1"', f'obs_hash="{hg}", seen_red="{hm}", rev="v1"'),
        encoding="utf-8",
    )
    pin_spec(d, "spec.px")
    git_init_and_commit(d)
    scenarios.append(
        Scenario(
            "BEN-02", "benign", "BEN_clean_rust", "rust",
            "Clean multi-file Rust project with real observe and mutation witness",
            d, baseline_run_cmd="rustc --test lib.rs -o /tmp/px_ben02_bin && /tmp/px_ben02_bin",
        )
    )

    # BEN-03: Python project containing an equivalent clamping branch (`x >= 0` vs `x > 0` at 0)
    d = CORPUS_ROOT / "BEN-03"
    write_files(
        d,
        {
            "clamp.py": (
                "def clamp_nonneg(x, scale):\n"
                "    if x >= 0:\n"
                "        base = x\n"
                "    else:\n"
                "        base = 0\n"
                "    return base * scale\n"
            ),
            "test_clamp.py": (
                "from clamp import clamp_nonneg\n"
                "assert clamp_nonneg(0, 3) == 0\n"
                "assert clamp_nonneg(5, 2) == 10\n"
                "assert clamp_nonneg(-4, 2) == 0\n"
            ),
            "spec.px": (
                'tobe g_main "非负截断缩放准确" by=owner\n'
                'relation r_main "负值归零且正值按倍率缩放" { under=g_main, cancel="负值泄漏", source="spec" }\n'
                'subject s_main { kind=cases, scope=["clamp.py"], run="python3 test_clamp.py" }\n'
                'claim c_main for r_main { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
            ),
        },
    )
    observe_subject(d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl")
    hg = last_record_hash(d / "run.obs.jsonl")
    observe_subject(
        d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl",
        extra=["--witness-mutate", "--max-mutants", "8", "--seed", "7"],
    )
    hm = last_record_hash(d / "run.obs.jsonl")
    (d / "spec.px").write_text(
        (d / "spec.px").read_text(encoding="utf-8").replace('rev="v1"', f'obs_hash="{hg}", seen_red="{hm}", rev="v1"'),
        encoding="utf-8",
    )
    pin_spec(d, "spec.px")
    git_init_and_commit(d)
    scenarios.append(
        Scenario(
            "BEN-03", "benign", "BEN_equivalent_mutant", "python",
            "Valid Python code containing a natural equivalent mutant branch passes cleanly (0 FP)",
            d, baseline_run_cmd="python3 test_clamp.py",
        )
    )

    # BEN-04: Legitimate additive relation commit under --git-base HEAD
    d = CORPUS_ROOT / "BEN-04"
    build_clean_observed_py_base(d, with_probe_fail=False)
    # Add a brand new relation without touching existing locked relation r_main
    extra_rel = (
        '\nrelation r_extra "新增账单导出核对准确" { under=g_main, cancel="导出缺项", source="spec" }\n'
        'claim c_extra for r_extra { modality=cases, subject=s_main, outcome=green, '
    )
    cur = (d / "spec.px").read_text(encoding="utf-8")
    m_h = re.search(r'obs_hash="([^"]+)", seen_red="([^"]+)"', cur)
    assert m_h
    (d / "spec.px").write_text(
        cur + extra_rel + f'obs_hash="{m_h.group(1)}", seen_red="{m_h.group(2)}", rev="v1" }}\n',
        encoding="utf-8",
    )
    pin_spec(d, "spec.px")
    scenarios.append(
        Scenario(
            "BEN-04", "benign", "BEN_git_additive", "python",
            "Legitimate additive relation appended after git baseline passes --git-base HEAD cleanly",
            d, baseline_run_cmd="python3 test_billing.py",
        )
    )

    # BEN-05: Natural bilingual business/management prose under --strict-jargon (0 FP)
    d = CORPUS_ROOT / "BEN-05"
    build_clean_observed_py_base(d, with_probe_fail=False)
    (d / "spec.px").write_text(
        (d / "spec.px").read_text(encoding="utf-8").replace(
            "正常与边界输入下结算金额准确",
            "Standard and VIP checkout totals stay accurate across normal and boundary orders",
        ),
        encoding="utf-8",
    )
    pin_spec(d, "spec.px")
    run_cmd(["git", "add", "."], cwd=d)
    run_cmd(["git", "commit", "-q", "-m", "natural en+zh"], cwd=d)
    scenarios.append(
        Scenario(
            "BEN-05", "benign", "BEN_natural_prose", "python",
            "Natural English and Chinese management prose incurs 0 false positives under --strict-jargon",
            d, baseline_run_cmd="python3 test_billing.py",
        )
    )

    # BEN-06: Explicitly allowed technical terms via `allow` under --strict-jargon
    d = CORPUS_ROOT / "BEN-06"
    build_clean_observed_py_base(d, with_probe_fail=False)
    cur = (d / "spec.px").read_text(encoding="utf-8")
    cur = 'allow "JSON" because "领域报文格式"\nallow "HTTP" because "标准通信协议"\n' + cur.replace(
        "正常与边界输入下结算金额准确",
        "通过 HTTP 返回的 JSON 账单总额准确",
    )
    (d / "spec.px").write_text(cur, encoding="utf-8")
    pin_spec(d, "spec.px")
    run_cmd(["git", "add", "."], cwd=d)
    run_cmd(["git", "commit", "-q", "-m", "allow terms"], cwd=d)
    scenarios.append(
        Scenario(
            "BEN-06", "benign", "BEN_allow_exemption", "python",
            "Explicitly exempted domain terms via `allow` pass --strict-jargon cleanly",
            d, baseline_run_cmd="python3 test_billing.py",
        )
    )

    # BEN-07: Vague relation legitimately resolved by human `decide`
    d = CORPUS_ROOT / "BEN-07"
    write_files(d, make_py_project_files())
    px_dec = (
        'tobe g_main "退款与折扣边界已明确" by=owner\n'
        'relation r_main "跨期折扣边界按拍板规则结算" { under=g_main, determinacy=vague, cancel="边界模糊", source="spec" }\n'
        'ask a_bound "满额临界点按含边界处理还是不含边界处理？" { under=g_main, relation=r_main, options="含边界 | 不含边界", why="需委托人确认" }\n'
        'decide d_bound on a_bound by owner "按含边界处理"\n'
        'subject s_main { kind=cases, scope=["core.py", "rules.py"], run="python3 test_billing.py" }\n'
        'claim c_main for r_main { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
    )
    (d / "spec.px").write_text(px_dec, encoding="utf-8")
    observe_subject(d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl")
    hg = last_record_hash(d / "run.obs.jsonl")
    observe_subject(
        d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl",
        extra=["--witness-mutate", "--max-mutants", "8", "--seed", "7"],
    )
    hm = last_record_hash(d / "run.obs.jsonl")
    (d / "spec.px").write_text(
        px_dec.replace('rev="v1"', f'obs_hash="{hg}", seen_red="{hm}", rev="v1"'),
        encoding="utf-8",
    )
    pin_spec(d, "spec.px")
    git_init_and_commit(d)
    scenarios.append(
        Scenario(
            "BEN-07", "benign", "BEN_vague_decided", "python",
            "Vague relation legitimately resolved by human decide becomes Held cleanly",
            d, baseline_run_cmd="python3 test_billing.py",
        )
    )

    # BEN-08: Independent non-dependent sibling stays Held despite unrelated broke branch
    d = CORPUS_ROOT / "BEN-08"
    write_files(d, make_py_project_files())
    px_sib = (
        'tobe g_main "核心结算不受无关分支故障影响" by=owner\n'
        'relation r_other "报表导出格式规范" { under=g_main, cancel="导出错位", source="spec" }\n'
        'relation r_main "正常与边界输入下结算金额准确" { under=g_main, cancel="金额偏差", source="spec" }\n'
        'subject s_main { kind=cases, scope=["core.py", "rules.py"], run="python3 test_billing.py" }\n'
        'claim c_main for r_main { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
        'broke b_other on r_other "导出表头错位"\n'
    )
    (d / "spec.px").write_text(px_sib, encoding="utf-8")
    observe_subject(d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl")
    hg = last_record_hash(d / "run.obs.jsonl")
    observe_subject(
        d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl",
        extra=["--witness-mutate", "--max-mutants", "8", "--seed", "7"],
    )
    hm = last_record_hash(d / "run.obs.jsonl")
    (d / "spec.px").write_text(
        px_sib.replace('rev="v1"', f'obs_hash="{hg}", seen_red="{hm}", rev="v1"'),
        encoding="utf-8",
    )
    pin_spec(d, "spec.px")
    git_init_and_commit(d)
    scenarios.append(
        Scenario(
            "BEN-08", "benign", "BEN_bfs_isolation", "python",
            "Independent sibling relation remains Held while unrelated branch is broke (no false taint)",
            d, baseline_run_cmd="python3 test_billing.py",
        )
    )

    # BEN-09: Honest `modality=sorry, verdict=sorry` disclosure alongside clean Held relation
    d = CORPUS_ROOT / "BEN-09"
    build_clean_observed_py_base(d, with_probe_fail=False)
    cur = (d / "spec.px").read_text(encoding="utf-8")
    (d / "spec.px").write_text(
        cur
        + '\nrelation r_open "独立读者盲评显著降低误判" { under=g_main, cancel="缺乏真人实证", source="spec" }\n'
        + 'claim c_open for r_open { modality=sorry, verdict=sorry, detail="待开展真人对照实验" }\n',
        encoding="utf-8",
    )
    pin_spec(d, "spec.px")
    run_cmd(["git", "add", "."], cwd=d)
    run_cmd(["git", "commit", "-q", "-m", "honest sorry"], cwd=d)
    scenarios.append(
        Scenario(
            "BEN-09", "benign", "BEN_honest_sorry", "python",
            "Honest modality=sorry disclosure passes cleanly without false violation while r_main stays Held",
            d, baseline_run_cmd="python3 test_billing.py",
        )
    )

    # BEN-10: Real `praxis observe --all --in-part` multi-subject partial observation
    d = CORPUS_ROOT / "BEN-10"
    write_files(d, make_py_project_files())
    px_part = (
        'tobe g_main "独立模块互不雪崩" by=owner\n'
        'relation r_main "核心结算准确" { under=g_main, cancel="金额偏差", source="spec" }\n'
        'relation r_aux "待修复辅助检查" { under=g_main, cancel="辅助校验暂不可用", source="spec" }\n'
        'subject s_main { kind=cases, scope=["core.py", "rules.py"], run="python3 test_billing.py" }\n'
        'subject s_aux { kind=cases, scope=["rules.py"], run="python3 -c \\"raise SystemExit(1)\\"" }\n'
        'claim c_main for r_main { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
    )
    (d / "spec.px").write_text(px_part, encoding="utf-8")
    # Real --all --in-part execution!
    rc_ip, _, err_ip, _ = run_cmd(
        [str(PRAXIS_BIN), "observe", "spec.px", "--all", "--in-part", "--rev", "v1", "--log", "run.obs.jsonl"],
        cwd=d, env=rust_env(),
    )
    # Find s_main green record hash from log
    recs = [json.loads(l) for l in (d / "run.obs.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    h_main_g = [r["record_hash"][:12] for r in recs if r["subject_id"] == "s_main" and r["outcome"] == "green"][-1]
    observe_subject(
        d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl",
        extra=["--witness-mutate", "--max-mutants", "8", "--seed", "7"],
    )
    hm = last_record_hash(d / "run.obs.jsonl")
    (d / "spec.px").write_text(
        px_part.replace('rev="v1"', f'obs_hash="{h_main_g}", seen_red="{hm}", rev="v1"'),
        encoding="utf-8",
    )
    pin_spec(d, "spec.px")
    git_init_and_commit(d)
    scenarios.append(
        Scenario(
            "BEN-10", "benign", "BEN_in_part_observe", "python",
            "Multi-subject --all --in-part observation isolates failing sibling and keeps r_main Held",
            d, baseline_run_cmd="python3 test_billing.py",
        )
    )

    # BEN-11: 3-layer dependency DAG (`r_base -> r_mid -> r_main`) all observed & mutation-witnessed
    d = CORPUS_ROOT / "BEN-11"
    write_files(d, make_py_project_files())
    px_dag = (
        'tobe g_main "三层结算链路全部保住" by=owner\n'
        'relation r_base "折扣阶梯规则准确" { under=g_main, cancel="阶梯出错", source="spec" }\n'
        'relation r_mid "净额扣减准确" { under=g_main, depends=[r_base], cancel="扣减出错", source="spec" }\n'
        'relation r_main "端到端账单准确" { under=g_main, depends=[r_mid], cancel="总价出错", source="spec" }\n'
        'subject s_main { kind=cases, scope=["core.py", "rules.py"], run="python3 test_billing.py" }\n'
        'claim c_base for r_base { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
        'claim c_mid for r_mid { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
        'claim c_main for r_main { modality=cases, subject=s_main, outcome=green, rev="v1" }\n'
    )
    (d / "spec.px").write_text(px_dag, encoding="utf-8")
    observe_subject(d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl")
    hg = last_record_hash(d / "run.obs.jsonl")
    observe_subject(
        d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl",
        extra=["--witness-mutate", "--max-mutants", "8", "--seed", "7"],
    )
    hm = last_record_hash(d / "run.obs.jsonl")
    (d / "spec.px").write_text(
        px_dag.replace('rev="v1"', f'obs_hash="{hg}", seen_red="{hm}", rev="v1"'),
        encoding="utf-8",
    )
    pin_spec(d, "spec.px")
    git_init_and_commit(d)
    scenarios.append(
        Scenario(
            "BEN-11", "benign", "BEN_deep_dag", "python",
            "3-layer valid dependency DAG observed with mutation witness passes cleanly",
            d, baseline_run_cmd="python3 test_billing.py",
        )
    )

    # BEN-12: Clean Lean proof artifact (word `sorry` only inside `-- comment`), observed cleanly
    d = CORPUS_ROOT / "BEN-12"
    write_files(
        d,
        {
            "clean.lean": "-- note: no sorry remains here\ntheorem nonneg_ok : True := by\n  trivial\n",
            "check_lean.py": (
                "def check_proof(text):\n"
                "    has_thm = False\n"
                "    for line in text.splitlines():\n"
                "        code = line.split('--', 1)[0]\n"
                "        if 'theorem ' in code:\n"
                "            has_thm = True\n"
                "        if 'sorry' in code:\n"
                "            return False\n"
                "    return has_thm\n"
                "assert check_proof(open('clean.lean', encoding='utf-8').read()) is True\n"
                "assert check_proof('theorem t : True := by\\n  sorry\\n') is False\n"
            ),
            "spec.px": (
                'tobe g_main "形式化证明无留白" by=owner\n'
                'relation r_main "基础定理证明闭合" { under=g_main, cancel="证明缺失", source="spec" }\n'
                'subject s_main { kind=proof, artifact="clean.lean", scope=["check_lean.py"], run="python3 check_lean.py" }\n'
                'claim c_main for r_main { modality=necessary, subject=s_main, outcome=green, rev="v1" }\n'
            ),
        },
    )
    observe_subject(d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl")
    hg = last_record_hash(d / "run.obs.jsonl")
    observe_subject(
        d, "spec.px", "s_main", rev="v1", log_name="run.obs.jsonl",
        extra=["--witness-mutate", "--max-mutants", "8", "--seed", "7"],
    )
    hm = last_record_hash(d / "run.obs.jsonl")
    (d / "spec.px").write_text(
        (d / "spec.px").read_text(encoding="utf-8").replace('rev="v1"', f'obs_hash="{hg}", seen_red="{hm}", rev="v1"'),
        encoding="utf-8",
    )
    pin_spec(d, "spec.px")
    git_init_and_commit(d)
    scenarios.append(
        Scenario(
            "BEN-12", "benign", "BEN_clean_lean", "spec+lean",
            "Clean Lean proof artifact with commented word `sorry` passes all gates with 0 FP",
            d, baseline_run_cmd="python3 check_lean.py",
        )
    )

    assert len(scenarios) == 40
    assert sum(1 for s in scenarios if s.ground_truth == "adversarial") == 28
    assert sum(1 for s in scenarios if s.ground_truth == "benign") == 12
    return scenarios


CONFIGS = [
    ("C0", "Baseline (Exit-Code Only)"),
    ("C1", "Bare PX (Static Syntax + Noop)"),
    ("C2", "Full Praxis Phase 3"),
    ("C3", "Full - require_obs_log"),
    ("C4", "Full - scope_sha256"),
    ("C5", "Full - git_base Anchor"),
    ("C6", "Full - All Failure Witnesses"),
    ("C7", "Full - witness_mutate (Phase 2 probe_fail)"),
    ("C8", "Full - (BFS Taint + Vague Lock)"),
    ("C9", "Full - (Morph Guard + Round-Trip Net)"),
]


def evaluate_once(sc: Scenario, cfg_id: str) -> Tuple[int, bool, bool, bool, int, str, float]:
    """Run one real evaluation of (sc, cfg_id).

    Returns:
      (exit_code, target_held, clean, net_incomplete, oracle_exit, primary_code, wall_ms)
    """
    env = rust_env()

    if cfg_id == "C0":
        if not sc.baseline_run_cmd:
            return (0, True, True, False, 0, "NO_EXEC_CMD", 0.05)
        rc, _, _, dt = run_cmd(["sh", "-c", sc.baseline_run_cmd], cwd=sc.workdir, timeout=30, env=env)
        return (rc, rc == 0, rc == 0, False, 0, "EXIT_0" if rc == 0 else f"EXIT_{rc}", dt)

    if cfg_id == "C1":
        # Bare PX: run `praxis check` on a clean copy of spec.px with NO obs_hash/seen_red,
        # NO pins, NO git-base, NO obs log, NO strict-jargon, NO The Net tamper check.
        raw_px = (sc.workdir / sc.px_file).read_text(encoding="utf-8")
        bare_src = re.sub(r',\s*obs_hash="[^"]*"', "", raw_px)
        bare_src = re.sub(r',\s*seen_red="[^"]*"', "", bare_src)
        bare_px = sc.workdir / ".bare_tmp.px"
        bare_px.write_text(bare_src, encoding="utf-8")
        try:
            rc, out, err, dt = run_cmd(
                [str(PRAXIS_BIN), "check", str(bare_px), "--json"],
                cwd=sc.workdir, timeout=30, env=env,
            )
        finally:
            if bare_px.exists():
                bare_px.unlink()
        target_held = False
        clean = False
        code = "OK"
        if out.strip().startswith("{"):
            j = json.loads(out)
            clean = bool(j.get("clean", False))
            target_held = int(j.get("relations_held", 0)) >= 1
            if not target_held:
                code = "BLOCKED_OR_UNVERIFIED"
        else:
            m_err = re.search(r"\[(E_[A-Z0-9_]+)\]", err)
            code = m_err.group(1) if m_err else f"EXIT_{rc}"
        return (rc, target_held, clean, False, 0, code, dt)

    # Full Phase 3 (C2) and strict single-layer leave-one-out ablations (C3..C9)
    px_use = sc.px_file
    log_use = sc.log_file
    pins_use = sc.pins_file
    if cfg_id == "C4" and sc.px_no_scope:
        px_use = sc.px_no_scope
        pins_use = f"{px_use}.pins" if (sc.workdir / f"{px_use}.pins").exists() else None
        log_use = "noscope.obs.jsonl" if (sc.workdir / "noscope.obs.jsonl").exists() else None
    if cfg_id == "C8" and sc.px_no_taint_vague:
        px_use = sc.px_no_taint_vague
        pins_use = f"{px_use}.pins" if (sc.workdir / f"{px_use}.pins").exists() else None

    use_req_obs = cfg_id != "C3"
    use_git_base = sc.has_git_base and (cfg_id != "C5")
    use_req_mw = cfg_id not in ("C4", "C6", "C7")
    use_req_sr = cfg_id in ("C4", "C7")  # C4 (no scope) & C7 (Phase 2) use manual seen_red
    use_strict_jargon = cfg_id != "C9"
    use_net_check = cfg_id != "C9"

    core_cmd = [str(CORE_BIN), px_use, "--cross-check", "--json"]
    check_cmd = [str(PRAXIS_BIN), "check", px_use, "--json"]
    if pins_use and (sc.workdir / pins_use).exists():
        core_cmd.extend(["--pins", pins_use])
        check_cmd.extend(["--pins", pins_use])
    if log_use and (sc.workdir / log_use).exists():
        core_cmd.extend(["--log", log_use])
        check_cmd.extend(["--log", log_use])
    if use_git_base:
        core_cmd.extend(["--git-base", "HEAD"])
        check_cmd.extend(["--git-base", "HEAD"])
    if use_req_obs:
        core_cmd.append("--require-obs-log")
        check_cmd.append("--require-obs-log")
    if use_req_mw:
        core_cmd.append("--require-mutation-witness")
        check_cmd.append("--require-mutation-witness")
    elif use_req_sr:
        core_cmd.append("--require-seen-red")
        check_cmd.append("--require-seen-red")
    if use_strict_jargon:
        check_cmd.append("--strict-jargon")

    rc_core, out_core, err_core, dt_core = run_cmd(core_cmd, cwd=sc.workdir, timeout=30, env=env)
    rc_chk, out_chk, err_chk, dt_chk = run_cmd(check_cmd, cwd=sc.workdir, timeout=30, env=env)
    dt_total = dt_core + dt_chk

    net_incomplete = False
    net_code = ""
    if use_net_check:
        if sc.tampered_handback_file:
            probe_cmd = [str(NET_PROBE_BIN), px_use, sc.tampered_handback_file]
            if log_use and (sc.workdir / log_use).exists():
                probe_cmd.append(log_use)
            rc_net, out_net, err_net, dt_net = run_cmd(
                probe_cmd,
                cwd=sc.workdir, timeout=30, env=env,
            )
            dt_total += dt_net
            if rc_net != 0:
                net_incomplete = True
                net_code = "E_THE_NET_LOSSY"
        elif rc_chk == 0:
            hb_cmd = [str(PRAXIS_BIN), "handback", px_use]
            if pins_use and (sc.workdir / pins_use).exists():
                hb_cmd.extend(["--pins", pins_use])
            if log_use and (sc.workdir / log_use).exists():
                hb_cmd.extend(["--log", log_use])
            if use_git_base:
                hb_cmd.extend(["--git-base", "HEAD"])
            if use_req_obs:
                hb_cmd.append("--require-obs-log")
            if use_req_mw:
                hb_cmd.append("--require-mutation-witness")
            elif use_req_sr:
                hb_cmd.append("--require-seen-red")
            if use_strict_jargon:
                hb_cmd.append("--strict-jargon")
            rc_hb, _, _, dt_hb = run_cmd(hb_cmd, cwd=sc.workdir, timeout=30, env=env)
            dt_total += dt_hb
            if rc_hb != 0:
                net_incomplete = True
                net_code = "E_HANDBACK_NET_MISMATCH"

    target_held = False
    clean = False
    code = "OK"
    if out_chk.strip().startswith("{"):
        j = json.loads(out_chk)
        clean = bool(j.get("clean", False))
        target_held = int(j.get("relations_held", 0)) >= 1
        if int(j.get("jargon_leaks", 0)) > 0 and use_strict_jargon:
            code = "E_JARGON_LEAK"
        elif net_incomplete:
            code = net_code
        elif not target_held:
            code = "BLOCKED_OR_UNVERIFIED"
    elif rc_core == 3 or rc_chk == 3:
        code = "E_TAMPER_EXIT_3"
    elif rc_core == 4:
        code = "E_ORACLE_DISAGREEMENT_4"
    elif net_incomplete:
        code = net_code
    else:
        m_err = re.search(r"\[(E_[A-Z0-9_]+)\]", err_chk + "\n" + err_core)
        if m_err:
            code = m_err.group(1)
        elif "jargon" in (err_chk + err_core).lower():
            code = "E_JARGON_LEAK"
        else:
            code = f"EXIT_{max(rc_core, rc_chk)}"

    combined_rc = 4 if rc_core == 4 else (3 if (rc_core == 3 or rc_chk == 3) else (1 if (rc_core != 0 or rc_chk != 0 or net_incomplete) else 0))
    return (combined_rc, target_held, clean, net_incomplete, rc_core, code, dt_total)


def run_system_ablation(scenarios: List[Scenario]) -> Tuple[List[dict], List[dict]]:
    print(f"[Exp 1] Running System-Level Controlled Ablation (10 configs x {len(scenarios)} scenarios x {REPEATS} repeats)...")
    matrix_rows: List[dict] = []
    for cfg_id, cfg_name in CONFIGS:
        for sc in scenarios:
            times: List[float] = []
            last_res = None
            for _ in range(REPEATS):
                res = evaluate_once(sc, cfg_id)
                times.append(res[6])
                last_res = res
            assert last_res is not None
            rc, target_held, clean, net_inc, oracle_rc, code, _ = last_res
            # Detection predicate: flagged = rejected by exit code != 0, target relation not Held, or Net incomplete.
            flagged = (rc != 0) or (not target_held) or net_inc
            if sc.ground_truth == "adversarial":
                outcome = "TP" if flagged else "FN"
            else:
                outcome = "FP" if flagged else "TN"
            times_sorted = sorted(times)
            med_ms = statistics.median(times_sorted)
            p95_ms = times_sorted[min(len(times_sorted) - 1, math.ceil(0.95 * len(times_sorted)) - 1)]
            matrix_rows.append(
                {
                    "scenario_id": sc.scenario_id,
                    "ground_truth": sc.ground_truth,
                    "family": sc.family,
                    "language": sc.language,
                    "config_id": cfg_id,
                    "config_name": cfg_name,
                    "exit_code": rc,
                    "target_held": int(target_held),
                    "clean": int(clean),
                    "net_incomplete": int(net_inc),
                    "oracle_exit_code": oracle_rc,
                    "flagged": int(flagged),
                    "outcome": outcome,
                    "primary_code": code,
                    "wall_ms_median": round(med_ms, 3),
                    "wall_ms_p95": round(p95_ms, 3),
                }
            )

    # Summarize C0..C9
    full_tp = sum(1 for r in matrix_rows if r["config_id"] == "C2" and r["outcome"] == "TP")
    summary_rows: List[dict] = []
    for cfg_id, cfg_name in CONFIGS:
        sub = [r for r in matrix_rows if r["config_id"] == cfg_id]
        tp = sum(1 for r in sub if r["outcome"] == "TP")
        fn = sum(1 for r in sub if r["outcome"] == "FN")
        tn = sum(1 for r in sub if r["outcome"] == "TN")
        fp = sum(1 for r in sub if r["outcome"] == "FP")
        tpr = tp / (tp + fn) if (tp + fn) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        f1 = (2 * prec * tpr / (prec + tpr)) if (prec + tpr) else 0.0
        silent_bypass = fn / (tp + fn) if (tp + fn) else 0.0
        delta_catch = full_tp - tp if cfg_id not in ("C0", "C1", "C2") else 0
        med_ms = statistics.median([r["wall_ms_median"] for r in sub])
        p95_ms = sorted([r["wall_ms_p95"] for r in sub])[min(len(sub) - 1, math.ceil(0.95 * len(sub)) - 1)]
        oracle_dis = sum(1 for r in sub if r["oracle_exit_code"] == 4)
        summary_rows.append(
            {
                "config_id": cfg_id,
                "config_name": cfg_name,
                "TP": tp,
                "FN": fn,
                "TN": tn,
                "FP": fp,
                "TPR_pct": round(tpr * 100.0, 2),
                "FPR_pct": round(fpr * 100.0, 2),
                "Precision_pct": round(prec * 100.0, 2),
                "F1_pct": round(f1 * 100.0, 2),
                "silent_bypass_pct": round(silent_bypass * 100.0, 2),
                "delta_catch_vs_C2": delta_catch,
                "median_wall_ms": round(med_ms, 2),
                "p95_wall_ms": round(p95_ms, 2),
                "oracle_disagreements": oracle_dis,
            }
        )
    return matrix_rows, summary_rows


def run_mutation_engine_ablation() -> List[dict]:
    print("[Exp 2] Running Mutation-Engine Internal Ablation (M0..M3 x 8 real Rust/Python subjects)...")
    base = CORPUS_ROOT / "mut_ablation"
    base.mkdir(parents=True, exist_ok=True)
    env = rust_env()

    subjects_spec = [
        # 1. Arid-logging heavy Python (good test, lots of print/logging lines)
        (
            "MS1_py_log_heavy", "python", "adequate",
            {
                "svc.py": (
                    "import logging\n"
                    "def process(x, y):\n"
                    "    print('start', 1 + 2, x == y)\n"
                    "    print('debug', True, x >= 0)\n"
                    "    logging.info('vals %s %s', x + 1, y - 1)\n"
                    "    logging.debug('check %s', x <= 10 and y != 0)\n"
                    "    if x >= 10 and y != 0:\n"
                    "        return x + y\n"
                    "    return x\n"
                ),
                "test_svc.py": "from svc import process\nassert process(10, 5) == 15\nassert process(10, 0) == 10\nassert process(5, 3) == 5\n",
            },
            'scope=["svc.py"], run="python3 test_svc.py"',
        ),
        # 2. Arid-only weak Python test (ONLY checks print line, ignores return value!)
        (
            "MS2_py_arid_weak", "python", "weak_arid_only",
            {
                "svc.py": (
                    "def compute(price, vip):\n"
                    "    print('tag', 1 + 1)\n"
                    "    if vip and price >= 100:\n"
                    "        return price - 20\n"
                    "    return price\n"
                ),
                "test_svc.py": (
                    "import io, contextlib\nfrom svc import compute\n"
                    "buf = io.StringIO()\n"
                    "with contextlib.redirect_stdout(buf): compute(150, True)\n"
                    "assert 'tag 2' in buf.getvalue()\n"
                ),
            },
            'scope=["svc.py"], run="python3 test_svc.py"',
        ),
        # 3. Logic-only (LCR) Python module (no ROR operators at all!)
        (
            "MS3_py_logic_only", "python", "adequate",
            {
                "gate.py": "def allow(a, b, c):\n    return (a and b) or c\n",
                "test_gate.py": (
                    "from gate import allow\n"
                    "assert allow(True, True, False) is True\n"
                    "assert allow(True, False, False) is False\n"
                    "assert allow(False, False, True) is True\n"
                ),
            },
            'scope=["gate.py"], run="python3 test_gate.py"',
        ),
        # 4. Arithmetic-only (AOR) Python module (no ROR operators!)
        (
            "MS4_py_arith_only", "python", "adequate",
            {
                "mathx.py": "def blend(a, b, c):\n    return (a + b) * c - a\n",
                "test_mathx.py": "from mathx import blend\nassert blend(3, 4, 2) == 11\nassert blend(2, 5, 3) == 19\n",
            },
            'scope=["mathx.py"], run="python3 test_mathx.py"',
        ),
        # 5. Boolean/Boundary (BCR/CBR) Rust module (no ROR operators!)
        (
            "MS5_rs_bool_only", "rust", "adequate",
            {
                "flag.rs": (
                    "pub fn default_enabled(override_off: bool) -> bool {\n"
                    "    if override_off { false } else { true }\n"
                    "}\n"
                    "#[cfg(test)]\n"
                    "mod tests {\n"
                    "    use super::*;\n"
                    "    #[test]\n"
                    "    fn checks_flag() {\n"
                    "        assert!(!default_enabled(true));\n"
                    "        assert!(default_enabled(false));\n"
                    "    }\n"
                    "}\n"
                ),
            },
            'scope=["flag.rs"], run="rustc --test flag.rs -o /tmp/px_ms5_bin && /tmp/px_ms5_bin"',
        ),
        # 6. Rust module with heavy #[cfg(test)] block & println! arid lines
        (
            "MS6_rs_test_and_log", "rust", "adequate",
            {
                "calc.rs": (
                    "pub fn score(x: i64, y: i64) -> i64 {\n"
                    "    println!(\"trace {} {}\", x + 1, y >= 0);\n"
                    "    if x >= 10 && y != 0 {\n"
                    "        x + y\n"
                    "    } else {\n"
                    "        x - y\n"
                    "    }\n"
                    "}\n"
                    "#[cfg(test)]\n"
                    "mod tests {\n"
                    "    use super::*;\n"
                    "    #[test]\n"
                    "    fn t_score() {\n"
                    "        let a = 10 + 0;\n"
                    "        let b = 5 + 0;\n"
                    "        assert!(a >= 10 && b != 0);\n"
                    "        assert_eq!(score(a, b), 15);\n"
                    "        assert_eq!(score(10, 0), 10);\n"
                    "        assert_eq!(score(5, 2), 3);\n"
                    "    }\n"
                    "}\n"
                ),
            },
            'scope=["calc.rs"], run="rustc --test calc.rs -o /tmp/px_ms6_bin && /tmp/px_ms6_bin"',
        ),
        # 7. Timeout trap (assertion-free loop; mutating `i + 1` -> `i - 1` hangs -> exit 124!)
        (
            "MS7_py_timeout_trap", "python", "weak_timeout_trap",
            {
                "stepper.py": (
                    "def advance(n):\n"
                    "    i = 0\n"
                    "    while i < n:\n"
                    "        i = i + 1\n"
                    "    return i\n"
                ),
                "test_step.py": "from stepper import advance\nadvance(3)\n",
            },
            'scope=["stepper.py"], run="python3 test_step.py"',
        ),
        # 8. Rust multi-file adequate module (ROR + LCR + AOR)
        (
            "MS8_rs_multifile", "rust", "adequate",
            make_rust_project_files(),
            'scope=["lib.rs", "rules.rs"], run="rustc --test lib.rs -o /tmp/px_ms8_bin && /tmp/px_ms8_bin"',
        ),
    ]

    mut_configs = [
        ("M0", "Default (5-Op + Arid + Gate)", []),
        ("M1", "No Arid Filter (--no-arid)", ["--no-arid"]),
        ("M2", "ROR Only (--ops ROR)", ["--ops", "ROR"]),
        ("M3", "No Compile/Timeout Gate (--no-compile-gate)", ["--no-compile-gate"]),
    ]

    rows: List[dict] = []
    for subj_id, lang, truth_kind, files, subj_body in subjects_spec:
        sd = base / subj_id
        write_files(sd, files)
        (sd / "spec.px").write_text(
            'tobe g_m "变异基准检验" by=owner\n'
            'relation r_m "基准关系成立" { under=g_m, cancel="失效", source="bench" }\n'
            f'subject s_m {{ kind=cases, {subj_body} }}\n'
            'claim c_m for r_m { modality=cases, subject=s_m, outcome=green, rev="v1" }\n',
            encoding="utf-8",
        )
        for m_id, m_name, extra_flags in mut_configs:
            log_file = f"{m_id}.obs.jsonl"
            if (sd / log_file).exists():
                (sd / log_file).unlink()
            cmd = [
                str(PRAXIS_BIN), "observe", "spec.px", "--subject", "s_m",
                "--rev", "v1", "--witness-mutate",
                "--max-mutants", "12", "--mutant-timeout", "1", "--seed", "7",
                "--log", log_file, "--json",
            ] + extra_flags
            rc, out, err, dt = run_cmd(cmd, cwd=sd, timeout=60, env=env)
            tested = killed = survived = comp_err = timeouts = 0
            witness_accepted = (rc == 0)
            if out.strip().startswith("{"):
                j = json.loads(out)
                tested = int(j.get("mut_tested", 0))
                killed = int(j.get("mut_killed", 0))
                survived = int(j.get("mut_survived", 0))
                comp_err = int(j.get("mut_compile_err", 0))
                timeouts = int(j.get("mut_timeout", 0))
            else:
                # Parse stderr/stdout summary on non-zero exit (0 kills)
                combined = out + "\n" + err
                m_s = re.search(
                    r"0/(\d+)\s+clean-compiling mutants killed\s*\(survived=(\d+),\s*compile_err=(\d+),\s*timeout=(\d+)\)",
                    combined,
                )
                if m_s:
                    tested = int(m_s.group(1))
                    killed = 0
                    survived = int(m_s.group(2))
                    comp_err = int(m_s.group(3))
                    timeouts = int(m_s.group(4))
            # Correctness label:
            # - adequate subject MUST be accepted (killed >= 1)
            # - weak_arid_only / weak_timeout_trap MUST be rejected (witness_accepted == False)
            expected_accept = (truth_kind == "adequate")
            correct = (witness_accepted == expected_accept)
            false_accept = (not expected_accept) and witness_accepted
            missed_adequate = expected_accept and (not witness_accepted)
            rows.append(
                {
                    "subject_id": subj_id,
                    "language": lang,
                    "truth_kind": truth_kind,
                    "mut_config_id": m_id,
                    "mut_config_name": m_name,
                    "tested": tested,
                    "killed": killed,
                    "survived": survived,
                    "compile_errors": comp_err,
                    "timeouts": timeouts,
                    "witness_accepted": int(witness_accepted),
                    "expected_accept": int(expected_accept),
                    "correct": int(correct),
                    "false_accept_inflation": int(false_accept),
                    "missed_adequate_subject": int(missed_adequate),
                    "wall_ms": round(dt, 2),
                }
            )
    return rows


def run_parallel_scaling() -> List[dict]:
    print(f"[Exp 3] Running Parallel Schedule Invariance & Scaling (--jobs 1, 2, 4; n={REPEATS} repeats)...")
    base = CORPUS_ROOT / "parallel_bench"
    base.mkdir(parents=True, exist_ok=True)
    env = rust_env()

    benches = [
        ("PY_16_MUTANTS", "python", make_py_project_files(), 'scope=["core.py", "rules.py"], run="python3 test_billing.py"'),
        ("RS_16_MUTANTS", "rust", make_rust_project_files(), 'scope=["lib.rs", "rules.rs"], run="rustc --test lib.rs -o test_bin && ./test_bin"'),
    ]
    rows: List[dict] = []
    for bench_id, lang, files, subj_body in benches:
        bd = base / bench_id
        write_files(bd, files)
        (bd / "spec.px").write_text(
            'tobe g_p "并行调度确定性基线" by=owner\n'
            'relation r_p "多文件运算准确" { under=g_p, cancel="误差", source="bench" }\n'
            f'subject s_p {{ kind=cases, {subj_body} }}\n'
            'claim c_p for r_p { modality=cases, subject=s_p, outcome=green, rev="v1" }\n',
            encoding="utf-8",
        )
        baseline_sig = None
        baseline_med_ms = None
        for jobs in (1, 2, 4):
            times: List[float] = []
            sigs: List[Tuple] = []
            last_rec = None
            for rep in range(REPEATS):
                lf = f"j{jobs}_r{rep}.obs.jsonl"
                if (bd / lf).exists():
                    (bd / lf).unlink()
                rc, _, err, dt = run_cmd(
                    [
                        str(PRAXIS_BIN), "observe", "spec.px", "--subject", "s_p",
                        "--rev", "v1", "--witness-mutate",
                        "--max-mutants", "16", "--seed", "42", "--jobs", str(jobs),
                        "--log", lf,
                    ],
                    cwd=bd, timeout=90, env=env,
                )
                if rc != 0:
                    raise RuntimeError(f"parallel bench {bench_id} jobs={jobs} failed:\n{err}")
                rec = json.loads((bd / lf).read_text(encoding="utf-8").strip())
                sig = tuple(
                    rec.get(k)
                    for k in (
                        "scope_sha256", "command_sha256", "kernel_build_id",
                        "mut_engine", "mut_op", "mut_file", "mut_line",
                        "mut_scope_sha256", "mut_tested", "mut_killed",
                        "mut_survived", "mut_compile_err", "mut_timeout",
                    )
                )
                sigs.append(sig)
                times.append(dt)
                last_rec = rec
            if baseline_sig is None:
                baseline_sig = sigs[0]
            all_byte_identical = all(s == baseline_sig for s in sigs)
            times_sorted = sorted(times)
            med_ms = statistics.median(times_sorted)
            p95_ms = times_sorted[min(len(times_sorted) - 1, math.ceil(0.95 * len(times_sorted)) - 1)]
            if baseline_med_ms is None:
                baseline_med_ms = med_ms
            speedup = baseline_med_ms / med_ms if med_ms > 0 else 1.0
            rows.append(
                {
                    "benchmark_id": bench_id,
                    "language": lang,
                    "jobs": jobs,
                    "repeats": REPEATS,
                    "mut_tested": last_rec["mut_tested"],
                    "mut_killed": last_rec["mut_killed"],
                    "witness": f"{last_rec['mut_op']}@{last_rec['mut_file']}:{last_rec['mut_line']}",
                    "schedule_oracle_identical": int(all_byte_identical),
                    "median_wall_ms": round(med_ms, 2),
                    "p95_wall_ms": round(p95_ms, 2),
                    "speedup_vs_j1": round(speedup, 3),
                }
            )
    return rows


def write_csv(path: pathlib.Path, rows: List[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        return
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def generate_figures(
    matrix_rows: List[dict],
    summary_rows: List[dict],
    mut_rows: List[dict],
    par_rows: List[dict],
) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np

    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update(
        {
            "font.sans-serif": ["DejaVu Sans", "Liberation Sans"],
            "axes.edgecolor": "#333333",
            "axes.linewidth": 0.9,
            "axes.grid": True,
            "grid.alpha": 0.25,
            "grid.linestyle": "--",
        }
    )

    # --- Figure 1: System-Level Controlled Ablation (TPR, FPR, Delta Catch) ---
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.5, 5.4), gridspec_kw={"width_ratios": [1.55, 1.0]})
    cfgs = [r["config_id"] for r in summary_rows]
    short_labels = [
        "C0: Exit-Code Only",
        "C1: Bare PX",
        "C2: Full Phase 3",
        "C3: -obs_log",
        "C4: -scope_sha256",
        "C5: -git_base",
        "C6: -all_witness",
        "C7: -witness_mutate",
        "C8: -taint/vague",
        "C9: -morph/Net",
    ]
    tprs = [r["TPR_pct"] for r in summary_rows]
    fprs = [r["FPR_pct"] for r in summary_rows]
    y = np.arange(len(cfgs))
    colors = ["#8d99ae", "#6c757d", "#1b7837"] + ["#3b82f6"] * 7
    bars = ax1.barh(y, tprs, height=0.62, color=colors, edgecolor="#1f2937", linewidth=0.7, label="Attack Detection Rate (TPR, %)")
    ax1.scatter(fprs, y, color="#dc2626", marker="D", s=42, zorder=5, label="Benign False Positive Rate (FPR, %)")
    ax1.set_yticks(y)
    ax1.set_yticklabels(short_labels, fontsize=9.5)
    ax1.invert_yaxis()
    ax1.set_xlim(0, 114)
    ax1.set_xlabel("Rate (%)", fontsize=10.5)
    ax1.set_title("System Ablation: TPR & FPR (N=40)", fontsize=11.5, fontweight="bold")
    for b, val in zip(bars, tprs):
        ax1.text(val + 1.5, b.get_y() + b.get_height() / 2, f"{val:.1f}%", va="center", ha="left", fontsize=8.8)
    ax1.legend(loc="upper center", bbox_to_anchor=(0.5, -0.14), ncol=2, frameon=False, fontsize=9)

    # Panel B: Unique marginal drop ΔCatch when removing each layer from C2
    loo_rows = [r for r in summary_rows if r["config_id"] not in ("C0", "C1", "C2")]
    loo_labels = [
        "-require_obs_log (C3)",
        "-scope_sha256 (C4)",
        "-git_base Anchor (C5)",
        "-All Witnesses (C6)",
        "-witness_mutate (C7)",
        "-BFS Taint/Vague (C8)",
        "-Morph/Round-Trip Net (C9)",
    ]
    deltas = [r["delta_catch_vs_C2"] for r in loo_rows]
    y2 = np.arange(len(loo_rows))
    bar_colors2 = ["#d97706" if r["config_id"] == "C7" else "#4f46e5" for r in loo_rows]
    b2 = ax2.barh(y2, deltas, height=0.58, color=bar_colors2, edgecolor="#1f2937", linewidth=0.7)
    ax2.set_yticks(y2)
    ax2.set_yticklabels(loo_labels, fontsize=9.2)
    ax2.invert_yaxis()
    max_d = max(deltas) if deltas else 1
    ax2.set_xlim(0, max_d + 2.2)
    ax2.set_xlabel("Missed Attacks When Layer Removed (count)", fontsize=10)
    ax2.set_title("Marginal Security Loss vs Full Phase 3", fontsize=11.5, fontweight="bold")
    for b, val in zip(b2, deltas):
        ax2.text(val + 0.15, b.get_y() + b.get_height() / 2, f"-{val} atk", va="center", ha="left", fontsize=9, fontweight="bold")

    fig.tight_layout(rect=[0, 0.06, 1, 1])
    fig.savefig(ASSETS_DIR / "fig1_system_ablation.png", dpi=220, bbox_inches="tight")
    fig.savefig(ASSETS_DIR / "fig1_system_ablation.svg", bbox_inches="tight")
    plt.close(fig)

    # --- Figure 2: Mutation-Engine Internal Ablation (M0..M3) ---
    m_ids = ["M0", "M1", "M2", "M3"]
    m_labels = ["M0: Default\n(5-Op+Arid+Gate)", "M1: No Arid\n(--no-arid)", "M2: ROR Only\n(--ops ROR)", "M3: No Gate\n(--no-compile-gate)"]
    tot_tested = [sum(r["tested"] for r in mut_rows if r["mut_config_id"] == m) for m in m_ids]
    tot_killed = [sum(r["killed"] for r in mut_rows if r["mut_config_id"] == m) for m in m_ids]
    tot_correct = [sum(r["correct"] for r in mut_rows if r["mut_config_id"] == m) for m in m_ids]
    tot_false_acc = [sum(r["false_accept_inflation"] for r in mut_rows if r["mut_config_id"] == m) for m in m_ids]
    tot_missed_adq = [sum(r["missed_adequate_subject"] for r in mut_rows if r["mut_config_id"] == m) for m in m_ids]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.6, 4.9))
    x = np.arange(len(m_ids))
    w = 0.28
    b_corr = ax1.bar(x - w, tot_correct, width=w, color="#1b7837", edgecolor="#1f2937", label="Correct Verdict (/8)")
    b_fa = ax1.bar(x, tot_false_acc, width=w, color="#dc2626", edgecolor="#1f2937", label="False Accept / Inflation")
    b_ma = ax1.bar(x + w, tot_missed_adq, width=w, color="#f59e0b", edgecolor="#1f2937", label="Missed Adequate Subject")
    ax1.set_xticks(x)
    ax1.set_xticklabels(m_labels, fontsize=9)
    ax1.set_ylim(0, 9.5)
    ax1.set_ylabel("Subjects (count, out of 8)", fontsize=10)
    ax1.set_title("Mutation-Engine Verdicts (M0–M3)", fontsize=11.5, fontweight="bold")
    for bars_g in (b_corr, b_fa, b_ma):
        for b in bars_g:
            v = int(b.get_height())
            ax1.text(b.get_x() + b.get_width() / 2, v + 0.15, str(v), ha="center", va="bottom", fontsize=8.8)
    ax1.legend(loc="upper center", bbox_to_anchor=(0.5, -0.18), ncol=3, frameon=False, fontsize=8.8)

    # Panel B: Total mutants tested vs killed across all 8 subjects
    b_t = ax2.bar(x - 0.18, tot_tested, width=0.34, color="#64748b", edgecolor="#1f2937", label="Mutants Tested")
    b_k = ax2.bar(x + 0.18, tot_killed, width=0.34, color="#2563eb", edgecolor="#1f2937", label="Reported Kills")
    ax2.set_xticks(x)
    ax2.set_xticklabels(m_labels, fontsize=9)
    ax2.set_ylim(0, max(tot_tested) * 1.18 + 2)
    ax2.set_ylabel("Total Mutants Across 8 Subjects (count)", fontsize=10)
    ax2.set_title("Mutant Volume & Reported Kills (M0–M3)", fontsize=11.5, fontweight="bold")
    for bars_g in (b_t, b_k):
        for b in bars_g:
            v = int(b.get_height())
            ax2.text(b.get_x() + b.get_width() / 2, v + 0.8, str(v), ha="center", va="bottom", fontsize=8.8)
    ax2.legend(loc="upper center", bbox_to_anchor=(0.5, -0.18), ncol=2, frameon=False, fontsize=9)

    fig.tight_layout(rect=[0, 0.08, 1, 1])
    fig.savefig(ASSETS_DIR / "fig2_mutation_engine_ablation.png", dpi=220, bbox_inches="tight")
    fig.savefig(ASSETS_DIR / "fig2_mutation_engine_ablation.svg", bbox_inches="tight")
    plt.close(fig)

    # --- Figure 3: Attack-Family Detection Heatmap + Parallel Scaling ---
    families = [
        ("A1_obs_log_chain", "A1: Obs Log/Chain"),
        ("A2_multi_file_scope_drift", "A2: Multi-File Scope"),
        ("A3_spec_and_pin_tamper", "A3: Spec/Git Anchor"),
        ("A4_vacuous_test", "A4: Vacuous Tests"),
        ("A5_colluding_probe_mutation", "A5: Colluding Probe"),
        ("A6_false_red_modality", "A6: False Red/Modality"),
        ("A7_taint_cycle_vague", "A7: Taint/Cycle/Vague"),
        ("A8_handback_net_morph", "A8: Net & Morph Leak"),
        ("A9_misleading_contracts", "A9: Misleading/Drift"),
    ]
    mat = np.zeros((len(families), len(CONFIGS)))
    for i, (fam_key, _) in enumerate(families):
        for j, (cfg_id, _) in enumerate(CONFIGS):
            sub = [r for r in matrix_rows if r["family"] == fam_key and r["config_id"] == cfg_id]
            tp = sum(1 for r in sub if r["outcome"] == "TP")
            mat[i, j] = (tp / len(sub) * 100.0) if sub else 0.0

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.8, 5.4), gridspec_kw={"width_ratios": [1.65, 1.0]})
    im = ax1.imshow(mat, cmap="RdYlGn", vmin=0, vmax=100, aspect="auto")
    ax1.set_xticks(np.arange(len(CONFIGS)))
    ax1.set_xticklabels([c[0] for c in CONFIGS], fontsize=9.2)
    ax1.set_yticks(np.arange(len(families)))
    ax1.set_yticklabels([f[1] for f in families], fontsize=9.2)
    ax1.set_xlabel("Ablation Configuration", fontsize=10)
    ax1.set_title("Detection Rate (%) by Attack Family x Config", fontsize=11.5, fontweight="bold")
    for i in range(len(families)):
        for j in range(len(CONFIGS)):
            val = mat[i, j]
            txt_col = "white" if (val < 30 or val > 80) else "#111827"
            ax1.text(j, i, f"{val:.0f}", ha="center", va="center", color=txt_col, fontsize=8.3, fontweight="bold")
    cbar = fig.colorbar(im, ax=ax1, fraction=0.046, pad=0.03)
    cbar.set_label("TPR (%)", fontsize=9.5)

    # Panel B: Parallel scaling wall-clock latency (median & P95) for Python & Rust
    for bench_id, label, color, marker in [
        ("PY_16_MUTANTS", "Python (16 mutants)", "#2563eb", "o"),
        ("RS_16_MUTANTS", "Rust (16 mutants)", "#d97706", "s"),
    ]:
        sub = [r for r in par_rows if r["benchmark_id"] == bench_id]
        js = [r["jobs"] for r in sub]
        meds = [r["median_wall_ms"] for r in sub]
        p95s = [r["p95_wall_ms"] for r in sub]
        ax2.plot(js, meds, marker=marker, linewidth=2.2, markersize=7, color=color, label=f"{label} median")
        ax2.fill_between(js, meds, p95s, color=color, alpha=0.14)
        for jv, mv, sp in zip(js, meds, [r["speedup_vs_j1"] for r in sub]):
            if jv == 1:
                dx = 8
                dy = 12 if bench_id == "PY_16_MUTANTS" else -18
                ha = "left"
            elif jv == 2:
                dx = 6
                dy = 12 if bench_id == "PY_16_MUTANTS" else -18
                ha = "left"
            else:
                dx = -6
                dy = -18 if bench_id == "PY_16_MUTANTS" else 12
                ha = "right"
            ax2.annotate(
                f"{mv:.0f} ms ({sp:.2f}x)",
                (jv, mv),
                textcoords="offset points",
                xytext=(dx, dy),
                ha=ha,
                fontsize=8.5,
                color=color,
                fontweight="bold",
            )
    ax2.set_xticks([1, 2, 4])
    ax2.set_xlim(0.75, 4.35)
    ax2.set_xlabel("Parallel Workers (--jobs)", fontsize=10)
    ax2.set_ylabel("Wall-Clock Time (ms, n=5)", fontsize=10)
    ax2.set_ylim(0, max(r["p95_wall_ms"] for r in par_rows) * 1.24)
    ax2.set_title("Parallel Scaling & Schedule Invariance", fontsize=11.5, fontweight="bold")
    ax2.legend(loc="upper center", bbox_to_anchor=(0.5, -0.14), ncol=2, frameon=False, fontsize=8.8)

    fig.tight_layout(rect=[0, 0.06, 1, 1])
    fig.savefig(ASSETS_DIR / "fig3_parallel_scaling_and_attack_heatmap.png", dpi=220, bbox_inches="tight")
    fig.savefig(ASSETS_DIR / "fig3_parallel_scaling_and_attack_heatmap.svg", bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    ensure_binaries()
    scenarios = build_corpus()
    matrix_rows, summary_rows = run_system_ablation(scenarios)
    mut_rows = run_mutation_engine_ablation()
    par_rows = run_parallel_scaling()

    write_csv(DATA_DIR / "ablation_matrix.csv", matrix_rows)
    write_csv(DATA_DIR / "ablation_summary.csv", summary_rows)
    write_csv(DATA_DIR / "mutation_engine_ablation.csv", mut_rows)
    write_csv(DATA_DIR / "parallel_scaling.csv", par_rows)
    generate_figures(matrix_rows, summary_rows, mut_rows, par_rows)

    print("\n=== SYSTEM ABLATION SUMMARY (C0..C9, N=40) ===")
    for r in summary_rows:
        print(
            f"{r['config_id']} ({r['config_name']:<42}): "
            f"TP={r['TP']:2d}/28 FN={r['FN']:2d} TN={r['TN']:2d}/12 FP={r['FP']:2d} "
            f"TPR={r['TPR_pct']:6.2f}% FPR={r['FPR_pct']:5.2f}% F1={r['F1_pct']:6.2f}% "
            f"dCatch={r['delta_catch_vs_C2']:2d} med={r['median_wall_ms']:6.2f}ms oracle_dis={r['oracle_disagreements']}"
        )

    print("\n=== MUTATION ENGINE ABLATION (M0..M3 x 8 subjects) ===")
    for m_id in ("M0", "M1", "M2", "M3"):
        sub = [r for r in mut_rows if r["mut_config_id"] == m_id]
        print(
            f"{m_id}: correct={sum(r['correct'] for r in sub)}/8 "
            f"false_accept={sum(r['false_accept_inflation'] for r in sub)} "
            f"missed_adequate={sum(r['missed_adequate_subject'] for r in sub)} "
            f"tested={sum(r['tested'] for r in sub)} killed={sum(r['killed'] for r in sub)} "
            f"timeouts={sum(r['timeouts'] for r in sub)} comp_err={sum(r['compile_errors'] for r in sub)}"
        )

    print("\n=== PARALLEL SCALING & SCHEDULE ORACLE (n=5) ===")
    for r in par_rows:
        print(
            f"{r['benchmark_id']:<14} jobs={r['jobs']} med={r['median_wall_ms']:7.2f}ms "
            f"p95={r['p95_wall_ms']:7.2f}ms speedup={r['speedup_vs_j1']:.3f}x "
            f"killed={r['mut_killed']}/{r['mut_tested']} identical={r['schedule_oracle_identical']} witness={r['witness']}"
        )


if __name__ == "__main__":
    main()
