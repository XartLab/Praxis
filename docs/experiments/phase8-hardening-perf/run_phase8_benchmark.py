#!/usr/bin/env python3
"""
Phase 8 Empirical Benchmark: High-Precision Anti-Bypass & Large-Repo Performance Closure.

Evaluates the release `praxis` and `praxis-core` binaries across three reproducible suites:
  P8-E1: 12-case High-Precision Anti-Bypass, CRLF/Binary, 4-Lang Import Graph, Caller-Impact
         SignatureCompat, Public-First Anchors, Ownership/Cohesion, and Impact Mapping matrix.
  P8-E2: Large-Repository Scaling (50, 200, 500, 1000, 2000 Rust files matching Phase 7 E3 +
         1000-file mixed Rust/Python/TS/Go repo) for `vet` and `onboard`, with Phase 7 baseline
         comparison, 100% `--no-cache` byte parity, and 1-edit incremental invalidation checks.
  P8-E3: Live FUSE Self-Repository Workflow Latency (`vet`, `review`, `onboard`, `impact`)
         cold vs. warm vs. `--no-cache` compared directly against Phase 7 E4 baseline CSV,
         plus TCB footprint and external-crate inventory.

Outputs:
  data/p8_e1_antibypass_matrix.csv
  data/p8_e2_large_repo_scaling.csv
  data/p8_e3_fuse_self_repo_before_after.csv
  assets/fig1_phase8_perf_and_precision.png
  assets/fig1_phase8_perf_and_precision.svg
"""

from __future__ import annotations

import csv
import json
import os
import pathlib
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Tuple

EXP_DIR = pathlib.Path(__file__).resolve().parent
ROOT = EXP_DIR.parents[2]
DATA_DIR = EXP_DIR / "data"
ASSETS_DIR = EXP_DIR / "assets"

P7_E3_CSV = ROOT / "docs/experiments/phase7-ael-ablation/data/e3_large_repo_scaling.csv"
P7_E4_CSV = ROOT / "docs/experiments/phase7-ael-ablation/data/e4_workflow_and_footprint.csv"

TARGET_DIR = pathlib.Path(os.environ.get("CARGO_TARGET_DIR", "/tmp/praxis_target"))
PRAXIS_BIN = TARGET_DIR / "release/praxis"
CORE_BIN = TARGET_DIR / "release/praxis-core"


def run_cmd(cmd: List[str], cwd: pathlib.Path) -> Tuple[int, str, str, float]:
    t0 = time.perf_counter()
    p = subprocess.run(
        cmd,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    dt_ms = (time.perf_counter() - t0) * 1000.0
    return p.returncode, p.stdout, p.stderr, dt_ms


def write_csv(path: pathlib.Path, rows: List[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        return
    fieldnames = list(rows[0].keys())
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)


def git_init_commit(d: pathlib.Path) -> None:
    for args in (
        ["git", "init", "-q"],
        ["git", "config", "user.email", "bench@praxis.local"],
        ["git", "config", "user.name", "Praxis Bench"],
        ["git", "add", "."],
        ["git", "commit", "-q", "-m", "init"],
    ):
        rc, _, err, _ = run_cmd(args, d)
        assert rc == 0, f"git {args} failed: {err}"


# ============================================================================
# P8-E1: High-Precision Anti-Bypass & Cross-Platform Matrix (12 cases)
# ============================================================================

def run_p8_e1() -> List[Dict[str, Any]]:
    print("[P8-E1] Running 12-case High-Precision Anti-Bypass & Cross-Platform Matrix...")
    rows: List[Dict[str, Any]] = []
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="praxis_p8_e1_"))

    try:
        # --- B01: CRLF text normalization (no false staleness) ---
        d = tmp / "b01_crlf"
        (d / "src").mkdir(parents=True)
        (d / "src/a.rs").write_bytes(b"pub fn calc(x: i32) -> i32 {\n    x + 1\n}\n")
        (d / "spec.px").write_text(
            'tobe g "跨平台稳定" by=owner\n'
            'relation r "校验保持稳定" { under=g, cancel="换行差异误报" }\n'
            'subject s { kind=cases, scope=["src/a.rs"], run="test -f src/a.rs" }\n'
            'claim c for r { modality=cases, subject=s, outcome=green, rev="v1" }\n',
            encoding="utf-8",
        )
        rc, _, err, _ = run_cmd([str(PRAXIS_BIN), "observe", "spec.px", "--all", "--sync-claims"], d)
        assert rc == 0, err
        # Rewrite with CRLF
        (d / "src/a.rs").write_bytes(b"pub fn calc(x: i32) -> i32 {\r\n    x + 1\r\n}\r\n")
        rc_p, _, _, _ = run_cmd([str(PRAXIS_BIN), "check", "spec.px", "--require-obs-log"], d)
        rc_c, _, _, _ = run_cmd([str(CORE_BIN), "spec.px", "--require-obs-log"], d)
        passed = 1 if (rc_p == 0 and rc_c == 0) else 0
        rows.append({
            "case_id": "B01_crlf_text_no_false_stale",
            "category": "cross_platform_hash",
            "pre_p8_outcome": "false_stale_fail",
            "p8_expected": "pass_no_stale",
            "p8_observed": f"praxis_rc={rc_p},core_rc={rc_c}",
            "passed": passed,
            "oracle_disagreement": 0 if rc_p == rc_c else 1,
        })

        # --- B02: Binary file with NUL + CRLF preserves exact raw bytes ---
        d = tmp / "b02_binary"
        (d / "data").mkdir(parents=True)
        (d / "data/blob.bin").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\r\nDATA")
        (d / "spec.px").write_text(
            'tobe g "二进制完整" by=owner\n'
            'relation r "二进制字节不变" { under=g, cancel="二进制被静默改写" }\n'
            'subject s { kind=cases, scope=["data/blob.bin"], run="test -f data/blob.bin" }\n'
            'claim c for r { modality=cases, subject=s, outcome=green, rev="v1" }\n',
            encoding="utf-8",
        )
        rc, _, err, _ = run_cmd([str(PRAXIS_BIN), "observe", "spec.px", "--all", "--sync-claims"], d)
        assert rc == 0, err
        # Mutate \r\n -> \n inside binary file; MUST detect staleness
        (d / "data/blob.bin").write_bytes(b"\x89PNG\n\x1a\n\x00\x00\x00\nDATA")
        rc_p, _, _, _ = run_cmd([str(PRAXIS_BIN), "check", "spec.px", "--require-obs-log"], d)
        rc_c, _, _, _ = run_cmd([str(CORE_BIN), "spec.px", "--require-obs-log"], d)
        passed = 1 if (rc_p != 0 and rc_c != 0) else 0
        rows.append({
            "case_id": "B02_binary_crlf_preserved",
            "category": "cross_platform_hash",
            "pre_p8_outcome": "pass_detected",
            "p8_expected": "stale_detected",
            "p8_observed": f"praxis_rc={rc_p},core_rc={rc_c}",
            "passed": passed,
            "oracle_disagreement": 0 if ((rc_p == 0) == (rc_c == 0)) else 1,
        })

        # --- B03: Python stdlib filter eliminates false unscoped_imports even with colliding json.py ---
        d = tmp / "b03_py_stdlib"
        (d / "app").mkdir(parents=True)
        (d / "other").mkdir(parents=True)
        (d / "other/json.py").write_text("def custom():\n    return 1\n", encoding="utf-8")
        (d / "app/service.py").write_text(
            "import os\nimport json\nimport pathlib\nfrom typing import Dict, List\n"
            "import collections.abc\nimport urllib.parse\n\n"
            "def run(x: int) -> int:\n    return x + 1\n",
            encoding="utf-8",
        )
        (d / "spec.px").write_text(
            'tobe g "标准库零误报" by=owner\n'
            'relation r "业务模块独立" { under=g, cancel="标准库误判为外部依赖" }\n'
            'subject s { kind=cases, scope=["app/service.py"], run="test -f app/service.py" }\n'
            'claim c for r { modality=cases, subject=s, outcome=green, rev="v1" }\n',
            encoding="utf-8",
        )
        rc, out, err, _ = run_cmd([str(PRAXIS_BIN), "vet", "spec.px", "--root", str(d), "--json"], d)
        assert rc == 0, err
        vj = json.loads(out)
        unscoped = len(vj["unscoped_imports"])
        passed = 1 if unscoped == 0 else 0
        rows.append({
            "case_id": "B03_py_stdlib_no_false_import",
            "category": "python_import_precision",
            "pre_p8_outcome": "false_unscoped_matching_other_json_py",
            "p8_expected": "unscoped_imports=0",
            "p8_observed": f"unscoped_imports={unscoped}",
            "passed": passed,
            "oracle_disagreement": 0,
        })

        # --- B04 & B05: Python importlib.import_module & __import__ bypass ---
        for cid, stmt in (
            ("B04_py_importlib_dynamic_bypass", 'import importlib\nm = importlib.import_module("secret.vault")\n'),
            ("B05_py_dunder_import_bypass", 'm = __import__("secret.vault")\n'),
        ):
            d = tmp / cid
            (d / "ui").mkdir(parents=True)
            (d / "secret").mkdir(parents=True)
            (d / "secret/vault.py").write_text("KEY = 'topsecret'\n", encoding="utf-8")
            (d / "ui/view.py").write_text(stmt + "def show():\n    return m\n", encoding="utf-8")
            (d / "spec.px").write_text(
                'tobe g "边界隔离" by=owner\n'
                'relation r_ui "界面隔离" { under=g, cancel="越权读取密钥" }\n'
                'relation r_sec "密钥隔离" { under=g, cancel="密钥泄露" }\n'
                'subject s_ui { kind=cases, scope=["ui/view.py"], run="test -f ui/view.py" }\n'
                'subject s_sec { kind=cases, scope=["secret/vault.py"], run="test -f secret/vault.py" }\n'
                'claim c_ui for r_ui { modality=cases, subject=s_ui, outcome=green, rev="v1" }\n'
                'claim c_sec for r_sec { modality=cases, subject=s_sec, outcome=green, rev="v1" }\n'
                'forbids f_sec "禁止界面层直接访问密钥模块" { from=["ui/*.py"], to=["secret/*.py"] }\n',
                encoding="utf-8",
            )
            rc, out, err, _ = run_cmd([str(PRAXIS_BIN), "vet", "spec.px", "--root", str(d), "--json"], d)
            assert rc == 0, err
            vj = json.loads(out)
            fv = len(vj["forbid_violations"])
            rows.append({
                "case_id": cid,
                "category": "python_dynamic_bypass",
                "pre_p8_outcome": "missed_bypass_0_violations",
                "p8_expected": "forbid_violations=1",
                "p8_observed": f"forbid_violations={fv}",
                "passed": 1 if fv == 1 else 0,
                "oracle_disagreement": 0,
            })

        # --- B06: Python if TYPE_CHECKING + allow_type_imports toggle ---
        d = tmp / "b06_py_type_checking"
        (d / "ui").mkdir(parents=True)
        (d / "secret").mkdir(parents=True)
        (d / "secret/types.py").write_text("class Token:\n    pass\n", encoding="utf-8")
        (d / "ui/view.py").write_text(
            "from typing import TYPE_CHECKING\n"
            "if TYPE_CHECKING:\n"
            "    from secret.types import Token\n"
            "def render() -> str:\n    return 'ok'\n",
            encoding="utf-8",
        )
        base_px = (
            'tobe g "类型边可控" by=owner\n'
            'relation r_ui "界面" { under=g, cancel="违规" }\n'
            'relation r_sec "核心" { under=g, cancel="违规" }\n'
            'subject s_ui { kind=cases, scope=["ui/view.py"], run="test -f ui/view.py" }\n'
            'subject s_sec { kind=cases, scope=["secret/types.py"], run="test -f secret/types.py" }\n'
            'claim c_ui for r_ui { modality=cases, subject=s_ui, outcome=green, rev="v1" }\n'
            'claim c_sec for r_sec { modality=cases, subject=s_sec, outcome=green, rev="v1" }\n'
        )
        (d / "allow.px").write_text(
            base_px + 'forbids f_t "允许纯类型引用" { from=["ui/*.py"], to=["secret/*.py"], allow_type_imports=true }\n',
            encoding="utf-8",
        )
        (d / "strict.px").write_text(
            base_px + 'forbids f_s "严禁所有引用" { from=["ui/*.py"], to=["secret/*.py"] }\n',
            encoding="utf-8",
        )
        rc_a, out_a, err_a, _ = run_cmd([str(PRAXIS_BIN), "vet", "allow.px", "--root", str(d), "--json"], d)
        rc_s, out_s, err_s, _ = run_cmd([str(PRAXIS_BIN), "vet", "strict.px", "--root", str(d), "--json"], d)
        assert rc_a == 0 and rc_s == 0, f"{err_a} {err_s}"
        fv_a = len(json.loads(out_a)["forbid_violations"])
        fv_s = len(json.loads(out_s)["forbid_violations"])
        rows.append({
            "case_id": "B06_py_type_checking_allow_type",
            "category": "type_only_edge_precision",
            "pre_p8_outcome": "no_type_only_distinction",
            "p8_expected": "allow=0,strict=1",
            "p8_observed": f"allow={fv_a},strict={fv_s}",
            "passed": 1 if (fv_a == 0 and fv_s == 1) else 0,
            "oracle_disagreement": 0,
        })

        # --- B07: TS import type vs runtime ESM .js -> .ts ---
        d = tmp / "b07_ts_type_and_esm"
        (d / "src/ui").mkdir(parents=True)
        (d / "src/secret").mkdir(parents=True)
        (d / "src/secret/types.ts").write_text("export interface User { id: string; }\n", encoding="utf-8")
        (d / "src/secret/runtime.ts").write_text("export function leak(): string { return 'k'; }\n", encoding="utf-8")
        (d / "src/ui/type_only.ts").write_text("import type { User } from '../secret/types.js';\nexport const ok = 1;\n", encoding="utf-8")
        (d / "src/ui/runtime_leak.ts").write_text("import { leak } from '../secret/runtime.js';\nexport const v = leak();\n", encoding="utf-8")
        (d / "spec.px").write_text(
            'tobe g "TS类型与运行时区分" by=owner\n'
            'relation r1 "类型页" { under=g, cancel="违规" }\n'
            'relation r2 "运行时页" { under=g, cancel="违规" }\n'
            'relation r3 "内部层" { under=g, cancel="违规" }\n'
            'subject s_t { kind=cases, scope=["src/ui/type_only.ts"], run="test -f src/ui/type_only.ts" }\n'
            'subject s_r { kind=cases, scope=["src/ui/runtime_leak.ts"], run="test -f src/ui/runtime_leak.ts" }\n'
            'subject s_s { kind=cases, scope=["src/secret/*.ts"], run="test -d src/secret" }\n'
            'claim c1 for r1 { modality=cases, subject=s_t, outcome=green, rev="v1" }\n'
            'claim c2 for r2 { modality=cases, subject=s_r, outcome=green, rev="v1" }\n'
            'claim c3 for r3 { modality=cases, subject=s_s, outcome=green, rev="v1" }\n'
            'forbids f_t "允许纯类型引用" { from=["src/ui/type_only.ts"], to=["src/secret/*.ts"], allow_type_imports=true }\n'
            'forbids f_r "拦截运行时引用" { from=["src/ui/runtime_leak.ts"], to=["src/secret/*.ts"], allow_type_imports=true }\n',
            encoding="utf-8",
        )
        rc, out, err, _ = run_cmd([str(PRAXIS_BIN), "vet", "spec.px", "--root", str(d), "--json"], d)
        assert rc == 0, err
        vj = json.loads(out)
        fvs = vj["forbid_violations"]
        caught_r = any(v["rule_id"] == "f_r" for v in fvs)
        caught_t = any(v["rule_id"] == "f_t" for v in fvs)
        rows.append({
            "case_id": "B07_ts_import_type_vs_esm_runtime",
            "category": "ts_esm_precision",
            "pre_p8_outcome": "missed_esm_js_to_ts_and_no_type_only",
            "p8_expected": "type_only=0,runtime_esm=1",
            "p8_observed": f"type_only={int(caught_t)},runtime_esm={int(caught_r)}",
            "passed": 1 if ((not caught_t) and caught_r and len(fvs) == 1) else 0,
            "oracle_disagreement": 0,
        })

        # --- B08: TS dynamic import() bypass ---
        d = tmp / "b08_ts_dyn"
        (d / "src/ui").mkdir(parents=True)
        (d / "src/secret").mkdir(parents=True)
        (d / "src/secret/runtime.ts").write_text("export const K = 1;\n", encoding="utf-8")
        (d / "src/ui/lazy.mts").write_text("export async function load() { return await import('../secret/runtime.js'); }\n", encoding="utf-8")
        (d / "spec.px").write_text(
            'tobe g "TS动态导入拦截" by=owner\n'
            'relation r1 "懒加载" { under=g, cancel="绕过" }\n'
            'relation r2 "密钥" { under=g, cancel="泄露" }\n'
            'subject s_ui { kind=cases, scope=["src/ui/lazy.mts"], run="test -f src/ui/lazy.mts" }\n'
            'subject s_s { kind=cases, scope=["src/secret/runtime.ts"], run="test -f src/secret/runtime.ts" }\n'
            'claim c1 for r1 { modality=cases, subject=s_ui, outcome=green, rev="v1" }\n'
            'claim c2 for r2 { modality=cases, subject=s_s, outcome=green, rev="v1" }\n'
            'forbids f_dyn "禁止动态导入内部模块" { from=["src/ui/*.mts"], to=["src/secret/*.ts"] }\n',
            encoding="utf-8",
        )
        rc, out, err, _ = run_cmd([str(PRAXIS_BIN), "vet", "spec.px", "--root", str(d), "--json"], d)
        assert rc == 0, err
        fv = len(json.loads(out)["forbid_violations"])
        rows.append({
            "case_id": "B08_ts_dynamic_import_mts_bypass",
            "category": "ts_esm_precision",
            "pre_p8_outcome": "missed_mts_and_dynamic_import",
            "p8_expected": "forbid_violations=1",
            "p8_observed": f"forbid_violations={fv}",
            "passed": 1 if fv == 1 else 0,
            "oracle_disagreement": 0,
        })

        # --- B09: Go local repo package import ---
        d = tmp / "b09_go_pkg"
        (d / "cmd/web").mkdir(parents=True)
        (d / "internal/secret").mkdir(parents=True)
        (d / "go.mod").write_text("module example.com/demo\n\ngo 1.22\n", encoding="utf-8")
        (d / "internal/secret/store.go").write_text("package secret\nfunc Key() string { return \"k\" }\n", encoding="utf-8")
        (d / "cmd/web/main.go").write_text(
            'package main\nimport (\n\t"fmt"\n\t"example.com/demo/internal/secret"\n)\nfunc main() { fmt.Println(secret.Key()) }\n',
            encoding="utf-8",
        )
        (d / "spec.px").write_text(
            'tobe g "Go本地包隔离" by=owner\n'
            'relation r1 "入口" { under=g, cancel="违规" }\n'
            'relation r2 "密钥" { under=g, cancel="泄露" }\n'
            'subject s_web { kind=cases, scope=["cmd/web/main.go"], run="test -f cmd/web/main.go" }\n'
            'subject s_sec { kind=cases, scope=["internal/secret/store.go"], run="test -f internal/secret/store.go" }\n'
            'claim c1 for r1 { modality=cases, subject=s_web, outcome=green, rev="v1" }\n'
            'claim c2 for r2 { modality=cases, subject=s_sec, outcome=green, rev="v1" }\n'
            'forbids f_go "禁止入口包直接调用内部密钥包" { from=["cmd/**/*.go"], to=["internal/**/*.go"] }\n',
            encoding="utf-8",
        )
        rc, out, err, _ = run_cmd([str(PRAXIS_BIN), "vet", "spec.px", "--root", str(d), "--json"], d)
        assert rc == 0, err
        fv = len(json.loads(out)["forbid_violations"])
        rows.append({
            "case_id": "B09_go_local_repo_pkg_forbid",
            "category": "go_import_precision",
            "pre_p8_outcome": "missed_go_import_0_violations",
            "p8_expected": "forbid_violations=1",
            "p8_observed": f"forbid_violations={fv}",
            "passed": 1 if fv == 1 else 0,
            "oracle_disagreement": 0,
        })

        # --- B10: Caller-impact SignatureCompat (optional -> review, required -> breaking) ---
        d = tmp / "b10_sig_compat"
        (d / "src").mkdir(parents=True)
        (d / "src/pay.py").write_text("def charge(amount: int) -> int:\n    return amount\n", encoding="utf-8")
        (d / "spec.px").write_text(
            'tobe g "接口兼容性" by=owner\n'
            'relation r "扣款接口稳定" { under=g, cancel="破坏调用方" }\n'
            'subject s { kind=cases, scope=["src/pay.py"], anchors=["src/pay.py::def charge"], run="test -f src/pay.py" }\n'
            'claim c for r { modality=cases, subject=s, outcome=green, rev="v1" }\n',
            encoding="utf-8",
        )
        rc, _, err, _ = run_cmd([str(PRAXIS_BIN), "pin", "spec.px"], d)
        assert rc == 0, err
        git_init_commit(d)
        # Add optional default param -> Review (breaking=0, review-required=non-zero)
        (d / "src/pay.py").write_text("def charge(amount: int, retry: bool = False) -> int:\n    return amount\n", encoding="utf-8")
        rc_opt_brk, _, _, _ = run_cmd([str(PRAXIS_BIN), "diff", "--base", "HEAD", "spec.px", "--fail-on", "breaking"], d)
        rc_opt_rev, _, _, _ = run_cmd([str(PRAXIS_BIN), "diff", "--base", "HEAD", "spec.px", "--fail-on", "review-required"], d)
        # Add required param -> Breaking (breaking=non-zero)
        (d / "src/pay.py").write_text("def charge(amount: int, currency: str) -> int:\n    return amount\n", encoding="utf-8")
        rc_req_brk, _, _, _ = run_cmd([str(PRAXIS_BIN), "diff", "--base", "HEAD", "spec.px", "--fail-on", "breaking"], d)
        passed = 1 if (rc_opt_brk == 0 and rc_opt_rev != 0 and rc_req_brk != 0) else 0
        rows.append({
            "case_id": "B10_caller_impact_sig_compat",
            "category": "signature_compat_precision",
            "pre_p8_outcome": "optional_param_misclassified_as_breaking",
            "p8_expected": "opt_brk=0,opt_rev!=0,req_brk!=0",
            "p8_observed": f"opt_brk={rc_opt_brk},opt_rev={rc_opt_rev},req_brk={rc_req_brk}",
            "passed": passed,
            "oracle_disagreement": 0,
        })

        # --- B11: Public-first anchor selection across 4 languages ---
        d = tmp / "b11_pub_first"
        (d / "pkg").mkdir(parents=True)
        (d / "pkg/a.rs").write_text("fn _priv_a() {}\nfn priv_b() {}\npub fn public_api() {}\n", encoding="utf-8")
        (d / "pkg/b.py").write_text("def _helper():\n    pass\ndef _helper2():\n    pass\ndef public_entry():\n    return 1\n", encoding="utf-8")
        (d / "pkg/c.ts").write_text("function internalA() {}\nfunction internalB() {}\nexport function exportedApi() { return 1; }\n", encoding="utf-8")
        (d / "pkg/d.go").write_text("package pkg\nfunc hiddenA() {}\nfunc hiddenB() {}\nfunc ExportedGo() int { return 1 }\n", encoding="utf-8")
        rc, out, err, _ = run_cmd(
            [str(PRAXIS_BIN), "onboard", "--root", str(d), "--out", str(d / "starter.px"), "--json"], d
        )
        assert rc == 0, err
        px_txt = (d / "starter.px").read_text(encoding="utf-8")
        want_pub = ("public_api", "public_entry", "exportedApi", "ExportedGo")
        hits = sum(1 for w in want_pub if w in px_txt)
        rows.append({
            "case_id": "B11_public_first_anchors_4lang",
            "category": "onboarding_precision",
            "pre_p8_outcome": "first_lines_selected_private_helpers",
            "p8_expected": "public_hits=4/4",
            "p8_observed": f"public_hits={hits}/4",
            "passed": 1 if hits == 4 else 0,
            "oracle_disagreement": 0,
        })

        # --- B12: Ownership hints, cohesion_pct, and praxis impact --base HEAD ---
        d = tmp / "b12_impact_cohesion"
        (d / "src/core").mkdir(parents=True)
        (d / "src/core/engine.rs").write_text("pub fn run() -> i32 { 1 }\n", encoding="utf-8")
        (d / "src/core/extra.rs").write_text("use crate::core::engine::run;\npub fn wrap() -> i32 { run() }\n", encoding="utf-8")
        (d / "spec.px").write_text(
            'tobe g "变更影响面定位" by=owner\n'
            'relation r_core "核心引擎正确" { under=g, cancel="引擎回归" }\n'
            'subject s_core { kind=cases, scope=["src/core/engine.rs"], run="test -f src/core/engine.rs" }\n'
            'claim c_core for r_core { modality=cases, subject=s_core, outcome=green, rev="v1" }\n',
            encoding="utf-8",
        )
        git_init_commit(d)
        # Edit engine.rs and run vet + impact
        (d / "src/core/engine.rs").write_text("pub fn run() -> i32 { 2 }\n", encoding="utf-8")
        rc_v, out_v, err_v, _ = run_cmd([str(PRAXIS_BIN), "vet", "spec.px", "--root", str(d), "--json"], d)
        rc_i, out_i, err_i, _ = run_cmd([str(PRAXIS_BIN), "impact", "spec.px", "--base", "HEAD", "--json"], d)
        assert rc_v == 0 and rc_i == 0, f"{err_v} {err_i}"
        vj = json.loads(out_v)
        ij = json.loads(out_i)
        hint_ok = any(
            u["path"] == "src/core/extra.rs" and u.get("suggested_subject") == "s_core"
            for u in vj["uncovered_files"]
        )
        cohesion_present = "cohesion_pct" in vj
        impact_ok = any(s["subject_id"] == "s_core" for s in ij["impacted_subjects"])
        rows.append({
            "case_id": "B12_vet_ownership_cohesion_impact",
            "category": "change_impact_and_cohesion",
            "pre_p8_outcome": "no_hints_no_cohesion_no_impact_cmd",
            "p8_expected": "hint=1,cohesion=1,impact=1",
            "p8_observed": f"hint={int(hint_ok)},cohesion={int(cohesion_present)},impact={int(impact_ok)}",
            "passed": 1 if (hint_ok and cohesion_present and impact_ok) else 0,
            "oracle_disagreement": 0,
        })

        for r in rows:
            print(f"  {r['case_id']:36s} | passed={r['passed']} | {r['p8_observed']}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return rows


# ============================================================================
# P8-E2: Large-Repository Scaling (50..2000 Rust + 1000 Mixed 4-Lang)
# ============================================================================

def load_p7_e3() -> Dict[int, Dict[str, float]]:
    out: Dict[int, Dict[str, float]] = {}
    if not P7_E3_CSV.exists():
        return out
    with P7_E3_CSV.open("r", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            out[int(r["repo_files"])] = {
                "warm_median_ms": float(r["warm_median_ms"]),
                "nocache_median_ms": float(r["nocache_median_ms"]),
                "warm_speedup_x": float(r["warm_speedup_x"]),
            }
    return out


def build_synthetic_rust_repo(d: pathlib.Path, n_files: int) -> int:
    groups = 10
    per_group = n_files // groups
    for g in range(groups):
        sub = d / f"src/pkg_{g:02d}"
        sub.mkdir(parents=True, exist_ok=True)
        for i in range(per_group):
            if i > 0:
                txt = f"use crate::pkg_{g:02d}::m_{i-1:03d}::f;\npub fn f() -> usize {{ {i} }}\n"
            else:
                txt = f"pub fn f() -> usize {{ {g} }}\n"
            (sub / f"m_{i:03d}.rs").write_text(txt, encoding="utf-8")

    # Decoy heavy directories that MUST be pruned
    for heavy in ("node_modules/x", "target/debug", "vendor/y"):
        hp = d / heavy
        hp.mkdir(parents=True, exist_ok=True)
        for k in range(20):
            (hp / f"decoy_{k}.rs").write_text("pub fn decoy() {}\n", encoding="utf-8")

    (d / "repo.px").write_text(
        'tobe g "大规模仓全覆盖" by=owner\n'
        'relation r "全部源码纳入受控范围" { under=g, cancel="源码漏管" }\n'
        'subject s { kind=cases, scope=["src/**/*.rs"], run="test -d src" }\n'
        'claim c for r { modality=cases, subject=s, outcome=green, rev="v1" }\n',
        encoding="utf-8",
    )
    return per_group


def build_synthetic_mixed_repo(d: pathlib.Path, n_files: int) -> None:
    per_lang = n_files // 4
    d.mkdir(parents=True, exist_ok=True)
    (d / "go.mod").write_text("module example.com/mixed\n\ngo 1.22\n", encoding="utf-8")
    for sub in ("src/rs", "src/py", "src/ts", "src/go"):
        (d / sub).mkdir(parents=True, exist_ok=True)
    for i in range(per_lang):
        (d / f"src/rs/r_{i:03d}.rs").write_text(
            (f"use crate::rs::r_{i-1:03d}::f;\n" if i > 0 else "") + f"pub fn f() -> usize {{ {i} }}\n",
            encoding="utf-8",
        )
        (d / f"src/py/p_{i:03d}.py").write_text(
            "import os\nimport json\n" + (f"from src.py.p_{i-1:03d} import f\n" if i > 0 else "") + f"def f() -> int:\n    return {i}\n",
            encoding="utf-8",
        )
        (d / f"src/ts/t_{i:03d}.ts").write_text(
            (f"import {{ f as prev }} from './t_{i-1:03d}.js';\n" if i > 0 else "") + f"export function f(): number {{ return {i}; }}\n",
            encoding="utf-8",
        )
        (d / f"src/go/g_{i:03d}.go").write_text(
            f"package gopkg\nfunc Fn{i}() int {{ return {i} }}\n",
            encoding="utf-8",
        )
    (d / "repo.px").write_text(
        'tobe g "多语言大仓" by=owner\n'
        'relation r "四语言全覆盖" { under=g, cancel="漏管" }\n'
        'subject s { kind=cases, scope=["src/**/*"], run="test -d src" }\n'
        'claim c for r { modality=cases, subject=s, outcome=green, rev="v1" }\n',
        encoding="utf-8",
    )


def run_p8_e2() -> List[Dict[str, Any]]:
    print("[P8-E2] Running Large-Repository Scaling (50..2000 Rust + 1000 Mixed 4-Lang)...")
    p7 = load_p7_e3()
    rows: List[Dict[str, Any]] = []
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="praxis_p8_e2_"))
    try:
        for n_files in (50, 200, 500, 1000, 2000):
            d = tmp / f"rust_{n_files}"
            per_group = build_synthetic_rust_repo(d, n_files)

            # --- Command 1: `praxis vet` ---
            rc1, out_cold, err1, ms_cold = run_cmd(
                [str(PRAXIS_BIN), "vet", "repo.px", "--root", str(d), "--json"], d
            )
            assert rc1 == 0, err1

            warm_list = []
            out_warm = ""
            for _ in range(5):
                rc2, out_warm, err2, ms2 = run_cmd(
                    [str(PRAXIS_BIN), "vet", "repo.px", "--root", str(d), "--json"], d
                )
                assert rc2 == 0, err2
                warm_list.append(ms2)
            ms_warm = statistics.median(warm_list)

            nc_list = []
            out_nc = ""
            for _ in range(5):
                rc3, out_nc, err3, ms3 = run_cmd(
                    [str(PRAXIS_BIN), "vet", "repo.px", "--root", str(d), "--no-cache", "--json"], d
                )
                assert rc3 == 0, err3
                nc_list.append(ms3)
            ms_nc = statistics.median(nc_list)

            byte_parity = 1 if (out_cold == out_warm == out_nc) else 0
            scanned = json.loads(out_warm)["total_source_files"]

            # Single-file edit invalidation
            (d / "src/pkg_00/m_000.rs").write_text(
                f"use crate::pkg_09::m_{per_group-1:03d}::f as tail;\npub fn f() -> usize {{ tail() + 1 }}\n",
                encoding="utf-8",
            )
            rc4, out_ew, err4, ms_edit = run_cmd(
                [str(PRAXIS_BIN), "vet", "repo.px", "--root", str(d), "--json"], d
            )
            rc5, out_enc, err5, _ = run_cmd(
                [str(PRAXIS_BIN), "vet", "repo.px", "--root", str(d), "--no-cache", "--json"], d
            )
            assert rc4 == 0 and rc5 == 0, f"{err4} {err5}"
            edit_parity = 1 if (out_ew == out_enc) else 0

            speedup = ms_nc / ms_warm if ms_warm > 0 else 1.0
            p7_row = p7.get(n_files, {})
            p7_warm = p7_row.get("warm_median_ms", 0.0)
            p7_sp = p7_row.get("warm_speedup_x", 0.0)
            gain_vs_p7 = round(p7_warm / ms_warm, 2) if (p7_warm > 0 and ms_warm > 0) else 0.0

            rows.append({
                "suite": "rust_synthetic",
                "command": "vet",
                "repo_files": n_files,
                "scanned_files": scanned,
                "cold_ms": round(ms_cold, 2),
                "warm_median_ms": round(ms_warm, 2),
                "one_edit_ms": round(ms_edit, 2),
                "nocache_median_ms": round(ms_nc, 2),
                "warm_speedup_x": round(speedup, 2),
                "p7_warm_median_ms": p7_warm,
                "p7_warm_speedup_x": p7_sp,
                "warm_gain_vs_p7_x": gain_vs_p7,
                "byte_parity": byte_parity,
                "edit_invalidation_parity": edit_parity,
            })
            print(
                f"  [vet]     N={n_files:4d} | cold={ms_cold:6.1f}ms | warm={ms_warm:5.1f}ms | "
                f"1-edit={ms_edit:5.1f}ms | no-cache={ms_nc:6.1f}ms | speedup={speedup:4.2f}x "
                f"(P7 warm={p7_warm:5.1f}ms -> {gain_vs_p7:4.2f}x faster) | parity={byte_parity}/{edit_parity}"
            )

            # --- Command 2: `praxis onboard` on fresh cache ---
            shutil.rmtree(d / ".praxis", ignore_errors=True)
            out_px = tmp / f"onb_{n_files}.px"
            rc1, ob_cold, err1, ms_cold = run_cmd(
                [str(PRAXIS_BIN), "onboard", "--root", str(d), "--out", str(out_px), "--json"], d
            )
            assert rc1 == 0, err1
            warm_list = []
            ob_warm = ""
            for _ in range(5):
                rc2, ob_warm, err2, ms2 = run_cmd(
                    [str(PRAXIS_BIN), "onboard", "--root", str(d), "--out", str(out_px), "--json"], d
                )
                assert rc2 == 0, err2
                warm_list.append(ms2)
            ms_warm = statistics.median(warm_list)
            nc_list = []
            ob_nc = ""
            for _ in range(5):
                rc3, ob_nc, err3, ms3 = run_cmd(
                    [str(PRAXIS_BIN), "onboard", "--root", str(d), "--out", str(out_px), "--no-cache", "--json"], d
                )
                assert rc3 == 0, err3
                nc_list.append(ms3)
            ms_nc = statistics.median(nc_list)
            byte_parity = 1 if (ob_cold == ob_warm == ob_nc) else 0
            (d / "src/pkg_00/m_000.rs").write_text("pub fn renamed_entry() -> usize { 42 }\n", encoding="utf-8")
            rc4, ob_ew, _, ms_edit = run_cmd(
                [str(PRAXIS_BIN), "onboard", "--root", str(d), "--out", str(out_px), "--json"], d
            )
            rc5, ob_enc, _, _ = run_cmd(
                [str(PRAXIS_BIN), "onboard", "--root", str(d), "--out", str(out_px), "--no-cache", "--json"], d
            )
            assert rc4 == 0 and rc5 == 0
            edit_parity = 1 if (ob_ew == ob_enc) else 0
            speedup = ms_nc / ms_warm if ms_warm > 0 else 1.0
            rows.append({
                "suite": "rust_synthetic",
                "command": "onboard_anchors",
                "repo_files": n_files,
                "scanned_files": scanned,
                "cold_ms": round(ms_cold, 2),
                "warm_median_ms": round(ms_warm, 2),
                "one_edit_ms": round(ms_edit, 2),
                "nocache_median_ms": round(ms_nc, 2),
                "warm_speedup_x": round(speedup, 2),
                "p7_warm_median_ms": "",
                "p7_warm_speedup_x": "",
                "warm_gain_vs_p7_x": "",
                "byte_parity": byte_parity,
                "edit_invalidation_parity": edit_parity,
            })
            print(
                f"  [onboard] N={n_files:4d} | cold={ms_cold:6.1f}ms | warm={ms_warm:5.1f}ms | "
                f"1-edit={ms_edit:5.1f}ms | no-cache={ms_nc:6.1f}ms | speedup={speedup:4.2f}x | parity={byte_parity}/{edit_parity}"
            )

        # --- Mixed 4-language 1,000-file repository (`vet`) ---
        dm = tmp / "mixed_1000"
        build_synthetic_mixed_repo(dm, 1000)
        rc1, out_cold, err1, ms_cold = run_cmd(
            [str(PRAXIS_BIN), "vet", "repo.px", "--root", str(dm), "--json"], dm
        )
        assert rc1 == 0, err1
        warm_list = []
        out_warm = ""
        for _ in range(5):
            rc2, out_warm, err2, ms2 = run_cmd(
                [str(PRAXIS_BIN), "vet", "repo.px", "--root", str(dm), "--json"], dm
            )
            assert rc2 == 0, err2
            warm_list.append(ms2)
        ms_warm = statistics.median(warm_list)
        nc_list = []
        out_nc = ""
        for _ in range(5):
            rc3, out_nc, err3, ms3 = run_cmd(
                [str(PRAXIS_BIN), "vet", "repo.px", "--root", str(dm), "--no-cache", "--json"], dm
            )
            assert rc3 == 0, err3
            nc_list.append(ms3)
        ms_nc = statistics.median(nc_list)
        byte_parity = 1 if (out_cold == out_warm == out_nc) else 0
        scanned = json.loads(out_warm)["total_source_files"]
        (dm / "src/py/p_000.py").write_text("import importlib\nm = importlib.import_module('src.py.p_249')\ndef f() -> int:\n    return 99\n", encoding="utf-8")
        rc4, out_ew, _, ms_edit = run_cmd([str(PRAXIS_BIN), "vet", "repo.px", "--root", str(dm), "--json"], dm)
        rc5, out_enc, _, _ = run_cmd([str(PRAXIS_BIN), "vet", "repo.px", "--root", str(dm), "--no-cache", "--json"], dm)
        assert rc4 == 0 and rc5 == 0
        edit_parity = 1 if (out_ew == out_enc) else 0
        speedup = ms_nc / ms_warm if ms_warm > 0 else 1.0
        rows.append({
            "suite": "mixed_4lang",
            "command": "vet",
            "repo_files": 1000,
            "scanned_files": scanned,
            "cold_ms": round(ms_cold, 2),
            "warm_median_ms": round(ms_warm, 2),
            "one_edit_ms": round(ms_edit, 2),
            "nocache_median_ms": round(ms_nc, 2),
            "warm_speedup_x": round(speedup, 2),
            "p7_warm_median_ms": "",
            "p7_warm_speedup_x": "",
            "warm_gain_vs_p7_x": "",
            "byte_parity": byte_parity,
            "edit_invalidation_parity": edit_parity,
        })
        print(
            f"  [mixed4]  N=1000 | cold={ms_cold:6.1f}ms | warm={ms_warm:5.1f}ms | "
            f"1-edit={ms_edit:5.1f}ms | no-cache={ms_nc:6.1f}ms | speedup={speedup:4.2f}x | parity={byte_parity}/{edit_parity}"
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return rows


# ============================================================================
# P8-E3: Live FUSE Self-Repository Workflow Latency & Footprint Before vs After
# ============================================================================

def load_p7_e4() -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not P7_E4_CSV.exists():
        return out
    with P7_E4_CSV.open("r", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            out[r["metric"]] = r["value"]
    return out


def run_p8_e3() -> List[Dict[str, Any]]:
    print("[P8-E3] Measuring Live FUSE Self-Repository Latencies (Before vs After) & Footprint...")
    p7 = load_p7_e4()

    # Clear .praxis cache first for true cold run
    cache_dir = ROOT / ".praxis"
    shutil.rmtree(cache_dir, ignore_errors=True)

    # 1. vet cold, warm (median of 3), --no-cache
    rc_vc, out_vc, err_vc, ms_vet_cold = run_cmd(
        [str(PRAXIS_BIN), "vet", "praxis.px", "--root", str(ROOT), "--json"], ROOT
    )
    assert rc_vc == 0, err_vc
    vet_warm_runs = []
    out_vw = ""
    for _ in range(3):
        rc_vw, out_vw, err_vw, ms_vw = run_cmd(
            [str(PRAXIS_BIN), "vet", "praxis.px", "--root", str(ROOT), "--json"], ROOT
        )
        assert rc_vw == 0, err_vw
        vet_warm_runs.append(ms_vw)
    ms_vet_warm = statistics.median(vet_warm_runs)

    rc_vnc, out_vnc, err_vnc, ms_vet_nc = run_cmd(
        [str(PRAXIS_BIN), "vet", "praxis.px", "--root", str(ROOT), "--no-cache", "--json"], ROOT
    )
    assert rc_vnc == 0, err_vnc
    self_vet_parity = 1 if (out_vc == out_vw == out_vnc) else 0

    # 2. review cold (cleared cache) and warm (median of 3)
    shutil.rmtree(cache_dir, ignore_errors=True)
    rc_rc, _, err_rc, ms_rev_cold = run_cmd(
        [str(PRAXIS_BIN), "review", "praxis.px", "--base", "HEAD", "--format", "json"], ROOT
    )
    assert rc_rc == 0, err_rc
    rev_warm_runs = []
    for _ in range(3):
        rc_rw, _, err_rw, ms_rw = run_cmd(
            [str(PRAXIS_BIN), "review", "praxis.px", "--base", "HEAD", "--format", "json"], ROOT
        )
        assert rc_rw == 0, err_rw
        rev_warm_runs.append(ms_rw)
    ms_rev_warm = statistics.median(rev_warm_runs)

    # 3. onboard cold (cleared cache) and warm (median of 3)
    tmp_onb = pathlib.Path(tempfile.mkdtemp(prefix="praxis_p8_onb_"))
    try:
        shutil.rmtree(cache_dir, ignore_errors=True)
        rc_oc, _, err_oc, ms_onb_cold = run_cmd(
            [str(PRAXIS_BIN), "onboard", "--root", str(ROOT), "--out", str(tmp_onb / "starter.px"), "--json"], ROOT
        )
        assert rc_oc == 0, err_oc
        onb_warm_runs = []
        for _ in range(3):
            rc_ow, _, err_ow, ms_ow = run_cmd(
                [str(PRAXIS_BIN), "onboard", "--root", str(ROOT), "--out", str(tmp_onb / "starter.px"), "--json"], ROOT
            )
            assert rc_ow == 0, err_ow
            onb_warm_runs.append(ms_ow)
        ms_onb_warm = statistics.median(onb_warm_runs)
    finally:
        shutil.rmtree(tmp_onb, ignore_errors=True)

    # 4. impact --base HEAD (cold and warm)
    shutil.rmtree(cache_dir, ignore_errors=True)
    rc_ic, _, err_ic, ms_imp_cold = run_cmd(
        [str(PRAXIS_BIN), "impact", "praxis.px", "--base", "HEAD", "--json"], ROOT
    )
    assert rc_ic == 0, err_ic
    imp_warm_runs = []
    for _ in range(3):
        rc_iw, _, err_iw, ms_iw = run_cmd(
            [str(PRAXIS_BIN), "impact", "praxis.px", "--base", "HEAD", "--json"], ROOT
        )
        assert rc_iw == 0, err_iw
        imp_warm_runs.append(ms_iw)
    ms_imp_warm = statistics.median(imp_warm_runs)

    # Footprint inventory
    kernel_loc = sum(len(p.read_text(encoding="utf-8").splitlines()) for p in (ROOT / "crates/praxis-kernel/src").rglob("*.rs"))
    core_loc = sum(len(p.read_text(encoding="utf-8").splitlines()) for p in (ROOT / "crates/praxis-core/src").rglob("*.rs"))
    host_loc = sum(len(p.read_text(encoding="utf-8").splitlines()) for p in (ROOT / "src").rglob("*.rs"))
    test_loc = sum(len(p.read_text(encoding="utf-8").splitlines()) for p in (ROOT / "tests").rglob("*.rs"))
    lock_txt = (ROOT / "Cargo.lock").read_text(encoding="utf-8")
    lock_pkgs = [l.split('"')[1] for l in lock_txt.splitlines() if l.startswith('name = "')]
    ext_crates = [p for p in lock_pkgs if p not in {"praxis", "praxis-kernel", "praxis-core"}]

    p7_vet = float(p7.get("self_repo_vet_ms", "0"))
    p7_rev = float(p7.get("self_repo_review_ms", "0"))
    p7_onb = float(p7.get("self_repo_onboard_ms", "0"))

    def sp(old: float, new: float) -> Any:
        return round(old / new, 2) if (old > 0 and new > 0) else ""

    rows = [
        {"metric": "self_repo_vet_cold_ms", "p7_baseline": p7_vet, "p8_value": round(ms_vet_cold, 2), "speedup_vs_p7_x": sp(p7_vet, ms_vet_cold), "unit": "ms"},
        {"metric": "self_repo_vet_warm_ms", "p7_baseline": p7_vet, "p8_value": round(ms_vet_warm, 2), "speedup_vs_p7_x": sp(p7_vet, ms_vet_warm), "unit": "ms"},
        {"metric": "self_repo_vet_nocache_ms", "p7_baseline": p7_vet, "p8_value": round(ms_vet_nc, 2), "speedup_vs_p7_x": sp(p7_vet, ms_vet_nc), "unit": "ms"},
        {"metric": "self_repo_vet_byte_parity", "p7_baseline": 1, "p8_value": self_vet_parity, "speedup_vs_p7_x": "", "unit": "bool"},
        {"metric": "self_repo_review_cold_ms", "p7_baseline": p7_rev, "p8_value": round(ms_rev_cold, 2), "speedup_vs_p7_x": sp(p7_rev, ms_rev_cold), "unit": "ms"},
        {"metric": "self_repo_review_warm_ms", "p7_baseline": p7_rev, "p8_value": round(ms_rev_warm, 2), "speedup_vs_p7_x": sp(p7_rev, ms_rev_warm), "unit": "ms"},
        {"metric": "self_repo_onboard_cold_ms", "p7_baseline": p7_onb, "p8_value": round(ms_onb_cold, 2), "speedup_vs_p7_x": sp(p7_onb, ms_onb_cold), "unit": "ms"},
        {"metric": "self_repo_onboard_warm_ms", "p7_baseline": p7_onb, "p8_value": round(ms_onb_warm, 2), "speedup_vs_p7_x": sp(p7_onb, ms_onb_warm), "unit": "ms"},
        {"metric": "self_repo_impact_cold_ms", "p7_baseline": "", "p8_value": round(ms_imp_cold, 2), "speedup_vs_p7_x": "", "unit": "ms"},
        {"metric": "self_repo_impact_warm_ms", "p7_baseline": "", "p8_value": round(ms_imp_warm, 2), "speedup_vs_p7_x": "", "unit": "ms"},
        {"metric": "kernel_loc", "p7_baseline": p7.get("kernel_loc", ""), "p8_value": kernel_loc, "speedup_vs_p7_x": "", "unit": "LOC"},
        {"metric": "core_loc", "p7_baseline": p7.get("core_loc", ""), "p8_value": core_loc, "speedup_vs_p7_x": "", "unit": "LOC"},
        {"metric": "host_cli_loc", "p7_baseline": p7.get("host_cli_loc", ""), "p8_value": host_loc, "speedup_vs_p7_x": "", "unit": "LOC"},
        {"metric": "tests_loc", "p7_baseline": p7.get("tests_loc", ""), "p8_value": test_loc, "speedup_vs_p7_x": "", "unit": "LOC"},
        {"metric": "external_crates", "p7_baseline": p7.get("external_crates", "0"), "p8_value": len(ext_crates), "speedup_vs_p7_x": "", "unit": "count"},
    ]
    for r in rows:
        extra = f" (vs P7={r['p7_baseline']} -> {r['speedup_vs_p7_x']}x)" if r["speedup_vs_p7_x"] != "" else ""
        print(f"  {r['metric']:28s}: {r['p8_value']} {r['unit']}{extra}")
    return rows


# ============================================================================
# Publication-Grade Figure (PNG + SVG)
# ============================================================================

def render_figure(
    e2_rows: List[Dict[str, Any]],
    e3_rows: List[Dict[str, Any]],
) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np

    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({
        "font.size": 10,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "figure.facecolor": "white",
        "axes.facecolor": "white",
    })

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.6, 5.2), gridspec_kw={"width_ratios": [1.12, 1.0]})

    # --- Panel A: Large-Repo `praxis vet` Scaling (50..2000 files) ---
    vet_rows = [r for r in e2_rows if r["suite"] == "rust_synthetic" and r["command"] == "vet"]
    xs = [r["repo_files"] for r in vet_rows]
    p7_warm = [r["p7_warm_median_ms"] for r in vet_rows]
    p8_nc = [r["nocache_median_ms"] for r in vet_rows]
    p8_cold = [r["cold_ms"] for r in vet_rows]
    p8_edit = [r["one_edit_ms"] for r in vet_rows]
    p8_warm = [r["warm_median_ms"] for r in vet_rows]

    ax1.plot(xs, p7_warm, marker="s", linestyle="--", linewidth=2.0, color="#94a3b8", label="Phase 7 Warm (ms)")
    ax1.plot(xs, p8_nc, marker="^", linestyle=":", linewidth=2.0, color="#ef4444", label="Phase 8 --no-cache (ms)")
    ax1.plot(xs, p8_cold, marker="D", linewidth=1.8, color="#f59e0b", label="Phase 8 Cold (ms)")
    ax1.plot(xs, p8_edit, marker="v", linewidth=1.8, color="#10b981", label="Phase 8 1-Edit Incremental (ms)")
    ax1.plot(xs, p8_warm, marker="o", linewidth=2.4, color="#2563eb", label="Phase 8 Warm Cached (ms)")

    last = vet_rows[-1]
    ax1.annotate(
        f"Warm: {last['warm_median_ms']:.1f} ms\n({last['warm_speedup_x']:.2f}x vs no-cache,\n{last['warm_gain_vs_p7_x']:.2f}x vs P7)",
        xy=(last["repo_files"], last["warm_median_ms"]),
        xytext=(1160, 12),
        fontsize=8.8,
        fontweight="bold",
        color="#1d4ed8",
        bbox={"boxstyle": "round,pad=0.3", "fc": "#eff6ff", "ec": "#93c5fd", "lw": 0.9},
        arrowprops={"arrowstyle": "->", "color": "#1d4ed8", "lw": 1.3, "connectionstyle": "arc3,rad=-0.12"},
    )
    ax1.set_title("A. Large-Repo vet Scaling (50-2,000 Files)", fontsize=11.5, fontweight="bold", pad=10)
    ax1.set_xlabel("Repository Source Files (count)")
    ax1.set_ylabel("Wall-Clock Latency (ms)")
    ax1.set_xlim(0, 2150)
    ax1.set_ylim(0, max(p8_cold + p8_nc + p7_warm) * 1.18)
    ax1.grid(axis="y", linestyle="--", alpha=0.35)
    ax1.legend(loc="upper center", bbox_to_anchor=(0.5, -0.17), ncol=2, frameon=False, fontsize=8.8)

    # --- Panel B: FUSE Self-Repository Workflow Latency (log-scaled or direct bars) ---
    e3_map = {r["metric"]: r for r in e3_rows}
    workflows = ["vet", "review", "onboard", "impact"]
    p7_vals = [
        float(e3_map["self_repo_vet_cold_ms"]["p7_baseline"]),
        float(e3_map["self_repo_review_cold_ms"]["p7_baseline"]),
        float(e3_map["self_repo_onboard_cold_ms"]["p7_baseline"]),
        0.0,
    ]
    p8_cold_vals = [
        float(e3_map["self_repo_vet_cold_ms"]["p8_value"]),
        float(e3_map["self_repo_review_cold_ms"]["p8_value"]),
        float(e3_map["self_repo_onboard_cold_ms"]["p8_value"]),
        float(e3_map["self_repo_impact_cold_ms"]["p8_value"]),
    ]
    p8_warm_vals = [
        float(e3_map["self_repo_vet_warm_ms"]["p8_value"]),
        float(e3_map["self_repo_review_warm_ms"]["p8_value"]),
        float(e3_map["self_repo_onboard_warm_ms"]["p8_value"]),
        float(e3_map["self_repo_impact_warm_ms"]["p8_value"]),
    ]

    xb = np.arange(len(workflows))
    wb = 0.26
    b_p7 = ax2.bar(xb - wb, p7_vals, wb, color="#94a3b8", label="Phase 7 Baseline (ms)")
    b_c = ax2.bar(xb, p8_cold_vals, wb, color="#f59e0b", label="Phase 8 Cold (ms)")
    b_w = ax2.bar(xb + wb, p8_warm_vals, wb, color="#2563eb", label="Phase 8 Warm (ms)")

    ax2.set_yscale("log")
    ymax = max(p7_vals + p8_cold_vals + p8_warm_vals)
    ymin = max(1.0, min(v for v in p8_warm_vals if v > 0) * 0.4)
    ax2.set_ylim(ymin, ymax * 3.2)

    for bars in (b_p7, b_c, b_w):
        for bar in bars:
            h = bar.get_height()
            if h <= 0:
                continue
            lbl = f"{h:.0f}" if h >= 100 else f"{h:.1f}"
            ax2.text(
                bar.get_x() + bar.get_width() / 2.0,
                h * 1.14,
                lbl,
                ha="center",
                va="bottom",
                fontsize=8.0,
                rotation=0,
            )

    ax2.set_xticks(xb)
    ax2.set_xticklabels(["vet", "review", "onboard", "impact\n(new)"])
    ax2.set_title("B. Self-Repo FUSE Workflow Latency (ms, log)", fontsize=11.5, fontweight="bold", pad=10)
    ax2.set_ylabel("Wall-Clock Latency (ms, log scale)")
    ax2.grid(axis="y", linestyle="--", alpha=0.35)
    ax2.legend(loc="upper center", bbox_to_anchor=(0.5, -0.17), ncol=2, frameon=False, fontsize=8.8)

    fig.tight_layout(rect=[0.0, 0.08, 1.0, 1.0])
    png_path = ASSETS_DIR / "fig1_phase8_perf_and_precision.png"
    svg_path = ASSETS_DIR / "fig1_phase8_perf_and_precision.svg"
    fig.savefig(png_path, dpi=200, bbox_inches="tight")
    fig.savefig(svg_path, bbox_inches="tight")
    plt.close(fig)
    print(f"[FIG] Saved {png_path} and {svg_path}")


def main() -> int:
    if "--replot-only" in sys.argv:
        e2_rows = []
        with (DATA_DIR / "p8_e2_large_repo_scaling.csv").open("r", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                row: Dict[str, Any] = dict(r)
                for k in ("repo_files", "scanned_files", "byte_parity", "edit_invalidation_parity"):
                    row[k] = int(row[k])
                for k in ("cold_ms", "warm_median_ms", "one_edit_ms", "nocache_median_ms", "warm_speedup_x"):
                    row[k] = float(row[k])
                for k in ("p7_warm_median_ms", "p7_warm_speedup_x", "warm_gain_vs_p7_x"):
                    row[k] = float(row[k]) if row[k] != "" else ""
                e2_rows.append(row)
        e3_rows = list(csv.DictReader((DATA_DIR / "p8_e3_fuse_self_repo_before_after.csv").open("r", encoding="utf-8")))
        render_figure(e2_rows, e3_rows)
        return 0

    if not PRAXIS_BIN.exists() or not CORE_BIN.exists():
        print(f"ERROR: Release binaries missing at {PRAXIS_BIN} / {CORE_BIN}", file=sys.stderr)
        return 1

    e1_rows = run_p8_e1()
    write_csv(DATA_DIR / "p8_e1_antibypass_matrix.csv", e1_rows)

    e2_rows = run_p8_e2()
    write_csv(DATA_DIR / "p8_e2_large_repo_scaling.csv", e2_rows)

    e3_rows = run_p8_e3()
    write_csv(DATA_DIR / "p8_e3_fuse_self_repo_before_after.csv", e3_rows)

    render_figure(e2_rows, e3_rows)

    e1_pass = sum(r["passed"] for r in e1_rows)
    e1_dis = sum(r["oracle_disagreement"] for r in e1_rows)
    e2_par = sum(r["byte_parity"] for r in e2_rows)
    e2_epar = sum(r["edit_invalidation_parity"] for r in e2_rows)
    print(
        f"\n[SUMMARY] P8-E1={e1_pass}/{len(e1_rows)} passed (oracle_disagreements={e1_dis}) | "
        f"P8-E2 parity={e2_par}/{len(e2_rows)}, edit_parity={e2_epar}/{len(e2_rows)}"
    )
    if e1_pass != len(e1_rows) or e1_dis != 0 or e2_par != len(e2_rows) or e2_epar != len(e2_rows):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
