# Phase 8 Empirical Benchmark Report: High-Precision Anti-Bypass & Large-Repo Performance Closure

**Date**: 2026-12-28  
**Target**: Praxis (`PX 0.5.0`, `crates/praxis-kernel`, `crates/praxis-core`, `praxis` CLI)  
**Harness**: `docs/experiments/phase8-hardening-perf/run_phase8_benchmark.py` (release binaries `praxis` and `praxis-core`, `0` external crates, `#![forbid(unsafe_code)]`, `[profile.release] overflow-checks = true`)  
**Phase 7 Baselines**: `docs/experiments/phase7-ael-ablation/data/e3_large_repo_scaling.csv`, `docs/experiments/phase7-ael-ablation/data/e4_workflow_and_footprint.csv`

---

## 1. Executive Summary

Phase 8 closed the remaining precision, anti-bypass, and large-repository / slow-filesystem performance gaps identified during our empirical audit against pure-static boundary systems (`0xff-ai/ael`) while strictly preserving Praxis's zero-dependency, zero-`unsafe`, zero-I/O kernel, and `praxis-core` oracle isolation guarantees:

- **P8-E1 (12-Case Anti-Bypass & Cross-Platform Matrix)**: **12/12 passed (100%)** with **0 `praxis-core` oracle disagreements**. Verified CRLF text hash normalization without corrupting binary-byte integrity, Python standard-library collision filtering (`other/json.py`), Python dynamic import bypass closure (`importlib.import_module` and `__import__`), Python `if TYPE_CHECKING:` + TypeScript `import type` vs. ESM `.js -> .ts` runtime and dynamic `import()` (`.mts`) under `allow_type_imports`, Go local repository package resolution, caller-impact `SignatureCompat` (`--fail-on breaking` vs. `--fail-on review-required`), 4-language public-first anchor selection (`4/4`), and `vet` ownership hints, cohesion reporting, and `praxis impact --base HEAD`.
- **P8-E2 (Large-Repository Scaling, 50–2,000 files)**: **11/11 byte parity (`100%`)** and **11/11 single-edit incremental invalidation parity (`100%`)** across `vet` and `onboard` on `50`–`2,000` Rust files plus a `1,000`-file mixed 4-language (Rust/Python/TS/Go) repository. At `2,000` Rust files, `vet` warm cache speedup rose from **1.16x** (Phase 7) to **1.80x** (`83.42 ms` warm vs. `149.94 ms` `--no-cache`; `1-edit = 82.80 ms`), `onboard` reached **2.14x** (`61.81 ms` warm vs. `132.44 ms` `--no-cache`), and `1,000`-file mixed 4-language `vet` reached **2.86x** (`47.37 ms` warm vs. `135.56 ms` `--no-cache`).
- **P8-E3 (Live FUSE Self-Repository Latency & TCB Footprint)**: On the real Praxis repository mounted on FUSE, `vet` warm latency dropped from **9,790.75 ms** (Phase 7) to **1,721.89 ms** (**5.69x faster**; cold `4,757.74 ms`, `2.06x`; `--no-cache` `4,351.79 ms`, `2.25x`; `byte_parity = 1`), `review` warm latency dropped from **9,638.40 ms** to **5,386.14 ms** (**1.79x faster**; cold `7,972.38 ms`, `1.21x`), and the new `impact --base HEAD` command completed in **265.67 ms** warm (`266.50 ms` cold). Independent verifier `praxis-core` remained unchanged at **2,145 LOC** with **0 external crates**.
- **Full 10-Gate Verification Suite (`./devloop.sh`)**: `76/76` workspace tests passed (`0` warnings), `52/52` clean-compiling kernel soundness mutants killed (`100%`, including new Phase 8 mutants `M49`–`M52` and strengthened `M47`), `cold_clean_offline = 9.90 s` (`<= 15.0 s`), `warm_incremental = 0.72 s` (`<= 3.0 s`).

![Figure 1: Phase 8 large-repository vet scaling (50-2,000 files) and live FUSE self-repository workflow latency compared against Phase 7 baselines](assets/fig1_phase8_perf_and_precision.png)

---

## 2. P8-E1: High-Precision Anti-Bypass & Cross-Platform Matrix (`n = 12`)

Source: `data/p8_e1_antibypass_matrix.csv`

| Case ID | Category | Pre-Phase 8 Behavior | Phase 8 Expected | Phase 8 Observed | Passed | Oracle Disagreements |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: |
| `B01_crlf_text_no_false_stale` | `cross_platform_hash` | `false_stale_fail` | `pass_no_stale` | `praxis_rc=0,core_rc=0` | 1 | 0 |
| `B02_binary_crlf_preserved` | `cross_platform_hash` | `pass_detected` | `stale_detected` | `praxis_rc=1,core_rc=1` | 1 | 0 |
| `B03_py_stdlib_no_false_import` | `python_import_precision` | `false_unscoped_matching_other_json_py` | `unscoped_imports=0` | `unscoped_imports=0` | 1 | 0 |
| `B04_py_importlib_dynamic_bypass` | `python_dynamic_bypass` | `missed_bypass_0_violations` | `forbid_violations=1` | `forbid_violations=1` | 1 | 0 |
| `B05_py_dunder_import_bypass` | `python_dynamic_bypass` | `missed_bypass_0_violations` | `forbid_violations=1` | `forbid_violations=1` | 1 | 0 |
| `B06_py_type_checking_allow_type` | `type_only_edge_precision` | `no_type_only_distinction` | `allow=0,strict=1` | `allow=0,strict=1` | 1 | 0 |
| `B07_ts_import_type_vs_esm_runtime` | `ts_esm_precision` | `missed_esm_js_to_ts_and_no_type_only` | `type_only=0,runtime_esm=1` | `type_only=0,runtime_esm=1` | 1 | 0 |
| `B08_ts_dynamic_import_mts_bypass` | `ts_esm_precision` | `missed_mts_and_dynamic_import` | `forbid_violations=1` | `forbid_violations=1` | 1 | 0 |
| `B09_go_local_repo_pkg_forbid` | `go_import_precision` | `missed_go_import_0_violations` | `forbid_violations=1` | `forbid_violations=1` | 1 | 0 |
| `B10_caller_impact_sig_compat` | `signature_compat_precision` | `optional_param_misclassified_as_breaking` | `opt_brk=0,opt_rev!=0,req_brk!=0` | `opt_brk=0,opt_rev=1,req_brk=1` | 1 | 0 |
| `B11_public_first_anchors_4lang` | `onboarding_precision` | `first_lines_selected_private_helpers` | `public_hits=4/4` | `public_hits=4/4` | 1 | 0 |
| `B12_vet_ownership_cohesion_impact` | `change_impact_and_cohesion` | `no_hints_no_cohesion_no_impact_cmd` | `hint=1,cohesion=1,impact=1` | `hint=1,cohesion=1,impact=1` | 1 | 0 |

---

## 3. P8-E2: Large-Repository Scaling & Cache Parity (`n = 5` repeats for warm / `--no-cache` medians)

Source: `data/p8_e2_large_repo_scaling.csv` (Phase 7 comparison from `docs/experiments/phase7-ael-ablation/data/e3_large_repo_scaling.csv`)

| Suite | Command | Repo Files (count) | Cold (ms) | Warm Median (ms) | 1-Edit (ms) | `--no-cache` Median (ms) | Warm Speedup (x) | P7 Warm (ms) | P7 Speedup (x) | Parity (Byte / Edit) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `rust_synthetic` | `vet` | 50 | 19.18 | 17.61 | 19.22 | 16.34 | 0.93x | 12.14 | 1.05x | 1 / 1 |
| `rust_synthetic` | `onboard_anchors` | 50 | 22.79 | 16.24 | 22.23 | 18.23 | 1.12x | — | — | 1 / 1 |
| `rust_synthetic` | `vet` | 200 | 30.53 | 19.75 | 20.75 | 31.05 | 1.57x | 24.53 | 1.07x | 1 / 1 |
| `rust_synthetic` | `onboard_anchors` | 200 | 22.52 | 21.68 | 65.92 | 23.71 | 1.09x | — | — | 1 / 1 |
| `rust_synthetic` | `vet` | 500 | 37.23 | 30.99 | 32.31 | 56.76 | 1.83x | 31.13 | 1.10x | 1 / 1 |
| `rust_synthetic` | `onboard_anchors` | 500 | 76.06 | 27.66 | 27.68 | 41.53 | 1.50x | — | — | 1 / 1 |
| `rust_synthetic` | `vet` | 1000 | 113.48 | 45.05 | 108.47 | 68.35 | 1.52x | 52.46 | 1.07x | 1 / 1 |
| `rust_synthetic` | `onboard_anchors` | 1000 | 59.61 | 40.48 | 54.34 | 71.70 | 1.77x | — | — | 1 / 1 |
| `rust_synthetic` | `vet` | 2000 | 153.10 | 83.42 | 82.80 | 149.94 | 1.80x | 93.27 | 1.16x | 1 / 1 |
| `rust_synthetic` | `onboard_anchors` | 2000 | 132.23 | 61.81 | 106.46 | 132.44 | 2.14x | — | — | 1 / 1 |
| `mixed_4lang` | `vet` | 1000 | 114.07 | 47.37 | 55.45 | 135.56 | 2.86x | — | — | 1 / 1 |

**Key Observations**:
- At small scale (`N = 50`), process spawn + `#praxis_repo_index_v2` deserialization overhead is comparable to raw I/O (`17.61 ms` vs. `16.34 ms`, `0.93x`), whereas from `N = 200` upward the cached import graph consistently delivers `1.52x`–`1.83x` on pure Rust repositories and **`2.86x`** on `1,000`-file mixed 4-language repositories where multi-language import extraction is heavier.
- Across all `11/11` configurations, cached output was **byte-identical** to `--no-cache`, and mutating a single file immediately invalidated only the modified entry while matching `--no-cache` byte-for-byte.

---

## 4. P8-E3: Live FUSE Self-Repository Latency Before vs. After & TCB Footprint (`n = 3` repeats for warm medians)

Source: `data/p8_e3_fuse_self_repo_before_after.csv` (Phase 7 comparison from `docs/experiments/phase7-ael-ablation/data/e4_workflow_and_footprint.csv`)

| Metric | Phase 7 Baseline | Phase 8 Value | Speedup vs. P7 | Unit |
| :--- | :---: | :---: | :---: | :---: |
| `self_repo_vet_cold_ms` | 9790.75 | 4757.74 | 2.06x | ms |
| `self_repo_vet_warm_ms` | 9790.75 | 1721.89 | 5.69x | ms |
| `self_repo_vet_nocache_ms` | 9790.75 | 4351.79 | 2.25x | ms |
| `self_repo_vet_byte_parity` | 1 | 1 | — | bool |
| `self_repo_review_cold_ms` | 9638.40 | 7972.38 | 1.21x | ms |
| `self_repo_review_warm_ms` | 9638.40 | 5386.14 | 1.79x | ms |
| `self_repo_onboard_cold_ms` | 1308.98 | 3859.83 | 0.34x* | ms |
| `self_repo_onboard_warm_ms` | 1308.98 | 1275.85 | 1.03x | ms |
| `self_repo_impact_cold_ms` | — | 266.50 | — | ms |
| `self_repo_impact_warm_ms` | — | 265.67 | — | ms |
| `kernel_loc` | 20558 | 21933 | — | LOC |
| `core_loc` | 2145 | 2145 | — | LOC |
| `host_cli_loc` | 9982 | 10291 | — | LOC |
| `tests_loc` | 8531 | 9458 | — | LOC |
| `external_crates` | 0 | 0 | — | count |

*\*Methodological Caveat*: In Phase 7 E4, `onboard` ran sequentially after `vet` without clearing `.praxis/`, so the `1,308.98 ms` Phase 7 measurement benefited from a pre-warmed repository index cache. In Phase 8 E3, `.praxis/` was explicitly purged prior to each cold measurement (`3,859.83 ms` cold vs. `1,275.85 ms` warm, `1.03x` faster than Phase 7's warm baseline).

---

## 5. Limitations & Remaining Scope

1. **Dynamic Indirection**: Computed string expressions in `importlib.import_module(var)` or `import(expr)` remain intentionally unresolved by pure static analysis; Praxis relies on execution-backed `subject` observation and mutation witnessing (`--witness-mutate`) to catch runtime regressions across dynamic dispatch.
2. **Real-World Large Open-Source Repositories**: Synthetic 50–2,000-file benchmarks and the 63-file self-repository validate scaling and FUSE latency closure; real-world open-source repositories comparable to `0xff-ai/ael-examples` (e.g., SQLite, Redis, Tokio, Preact) are scheduled as the next empirical phase.
3. **Independent Human Blind Evaluation (`r_first_glance_blind`)**: Remains honestly `sorry` (`N = 0`).
