#![forbid(unsafe_code)]

use praxis::anchor::{
    classify_signature_compat, extract_anchor_from_source, extract_candidate_anchors_for_file,
    parse_anchor_spec, SignatureCompat,
};
use praxis::diff::compute_change_impact_pure;
use praxis::history::sha256_normalized_text_or_raw;
use praxis::obs::compute_scope_sha256;
use praxis::pin::{compute_pins, verify_pins, EXIT_SPEC_TAMPER};
use praxis::praxis::{expand_scope_paths_for_program, VerifyOptions};
use praxis::repo_cache::{scan_repo_index, REPO_INDEX_CACHE_REL};
use praxis::vet::{extract_local_import_edges_pure, vet_program_deep_with_graph, ImportEdge};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn mk_tmp(tag: &str) -> PathBuf {
    let id = TMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "praxis_p8_{tag}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn praxis_bin() -> &'static str {
    env!("CARGO_BIN_EXE_praxis")
}

fn praxis_core_bin() -> PathBuf {
    let mut p = PathBuf::from(praxis_bin());
    p.set_file_name("praxis-core");
    p
}

fn git_init_and_commit(dir: &Path, msg: &str) {
    for args in [
        vec!["init", "-q"],
        vec!["config", "user.email", "test@praxis.local"],
        vec!["config", "user.name", "Praxis Test"],
        vec!["add", "."],
        vec!["commit", "-q", "-m", msg],
    ] {
        let out = Command::new("git")
            .args(&args)
            .current_dir(dir)
            .output()
            .expect("git command");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn p8_1_crlf_text_hash_normalization_and_binary_preservation() {
    // 1. Pure kernel: UTF-8 text LF vs CRLF produces identical SHA-256 and scope hash.
    let lf_bytes = b"def add(a, b):\n    return a + b\n";
    let crlf_bytes = b"def add(a, b):\r\n    return a + b\r\n";
    assert_eq!(
        sha256_normalized_text_or_raw(lf_bytes),
        sha256_normalized_text_or_raw(crlf_bytes),
        "UTF-8 text files must normalize CRLF -> LF identically"
    );

    let mut map_lf = BTreeMap::new();
    map_lf.insert("src/calc.py".to_string(), lf_bytes.to_vec());
    let mut map_crlf = BTreeMap::new();
    map_crlf.insert("src/calc.py".to_string(), crlf_bytes.to_vec());
    assert_eq!(
        compute_scope_sha256(&map_lf),
        compute_scope_sha256(&map_crlf),
        "compute_scope_sha256 must be CRLF-invariant for UTF-8 text"
    );

    // 2. Binary file containing NUL byte MUST NOT normalize CRLF -> LF.
    let bin_lf = b"\x89PNG\r\n\x1a\n\x00\x00\x00\r\nDATA";
    let bin_mut = b"\x89PNG\n\x1a\n\x00\x00\x00\nDATA";
    assert_ne!(
        sha256_normalized_text_or_raw(bin_lf),
        sha256_normalized_text_or_raw(bin_mut),
        "binary files containing NUL must hash exact raw bytes"
    );

    // 3. End-to-end CLI + praxis-core differential parity across LF -> CRLF line-ending flip.
    let dir = mk_tmp("crlf");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("src/calc.py"),
        "def add(a, b):\n    return a + b\n",
    )
    .unwrap();
    fs::write(
        dir.join("src/test_calc.py"),
        "import calc\nassert calc.add(2, 3) == 5\n",
    )
    .unwrap();
    let px = r#"tobe t_calc "Calculator adds integers" by=owner

relation r_calc "Addition holds" {
    under=t_calc,
    cancel="add returns wrong sum",
    source="spec-v1"
}

subject s_calc {
    kind=cases,
    scope=["src/calc.py"],
    run="python3 src/test_calc.py"
}

claim c_calc for r_calc {
    modality=cases,
    subject=s_calc,
    outcome=green,
    obs_hash="000000000000",
    rev="v1"
}
"#;
    let px_path = dir.join("praxis.px");
    fs::write(&px_path, px).unwrap();

    let pin_out = Command::new(praxis_bin())
        .args(["pin", px_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        pin_out.status.success(),
        "pin failed: {}",
        String::from_utf8_lossy(&pin_out.stderr)
    );

    let obs_out = Command::new(praxis_bin())
        .args([
            "observe",
            px_path.to_str().unwrap(),
            "--subject",
            "s_calc",
            "--sync-claims",
            "--rev",
            "v1",
        ])
        .output()
        .unwrap();
    assert!(
        obs_out.status.success(),
        "observe failed: {}",
        String::from_utf8_lossy(&obs_out.stderr)
    );

    // Flip src/calc.py to CRLF (simulating Windows Git checkout) without changing semantics.
    fs::write(
        dir.join("src/calc.py"),
        "def add(a, b):\r\n    return a + b\r\n",
    )
    .unwrap();

    let chk_out = Command::new(praxis_bin())
        .args(["check", px_path.to_str().unwrap(), "--require-obs-log"])
        .output()
        .unwrap();
    assert!(
        chk_out.status.success(),
        "CRLF flip must NOT cause false staleness in praxis check: {}",
        String::from_utf8_lossy(&chk_out.stderr)
    );

    // Also cross-check with independent praxis-core binary.
    let core_bin = praxis_core_bin();
    if core_bin.exists() {
        let core_out = Command::new(&core_bin)
            .args([px_path.to_str().unwrap(), "--require-obs-log"])
            .output()
            .unwrap();
        assert!(
            core_out.status.success(),
            "praxis-core must agree on CRLF-invariant scope hash: {}",
            String::from_utf8_lossy(&core_out.stderr)
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn p8_2_multilang_import_graph_python_importlib_stdlib_ts_type_only_and_go() {
    let mut repo_files: BTreeSet<String> = BTreeSet::new();
    for f in [
        "py/app.py",
        "py/secret.py",
        "py/types_only.py",
        "py/json.py",
        "web/ui.ts",
        "web/ui_runtime.ts",
        "web/core_api.ts",
        "web/secret.ts",
        "go/cmd/main.go",
        "go/internal/secret/secret.go",
    ] {
        repo_files.insert(f.to_string());
    }

    let mut contents: BTreeMap<String, String> = BTreeMap::new();
    contents.insert(
        "py/app.py".to_string(),
        r#"
import os
import json
import importlib
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import py.types_only

def load():
    mod = importlib.import_module("py.secret")
    return mod
"#
        .to_string(),
    );
    contents.insert("py/secret.py".to_string(), "VALUE = 42\n".to_string());
    contents.insert(
        "py/types_only.py".to_string(),
        "class Schema: pass\n".to_string(),
    );
    contents.insert("py/json.py".to_string(), "LOCAL = 1\n".to_string());

    // TS: `import type` with ESM `.js -> .ts` resolution (type-only!)
    contents.insert(
        "web/ui.ts".to_string(),
        "import type { CoreCfg } from './core_api.js';\nexport const x: CoreCfg | null = null;\n"
            .to_string(),
    );
    // TS: runtime dynamic `import("./secret.js")`
    contents.insert(
        "web/ui_runtime.ts".to_string(),
        "export async function leak() { return await import('./secret.js'); }\n".to_string(),
    );
    contents.insert(
        "web/core_api.ts".to_string(),
        "export interface CoreCfg { ok: boolean }\n".to_string(),
    );
    contents.insert(
        "web/secret.ts".to_string(),
        "export const SECRET = 'k';\n".to_string(),
    );

    // Go: local package import resolved via suffix match against repo paths
    contents.insert(
        "go/cmd/main.go".to_string(),
        r#"package main

import (
    "fmt"
    "example.com/myrepo/go/internal/secret"
)

func main() { fmt.Println(secret.Key) }
"#
        .to_string(),
    );
    contents.insert(
        "go/internal/secret/secret.go".to_string(),
        "package secret\nconst Key = 1\n".to_string(),
    );

    let graph = extract_local_import_edges_pure(&repo_files, &contents);

    let py_edges = graph.get("py/app.py").expect("py/app.py edges");
    assert!(
        py_edges.contains(&ImportEdge {
            target: "py/secret.py".to_string(),
            type_only: false,
        }),
        "importlib.import_module must produce a runtime edge to py/secret.py; got {:?}",
        py_edges
    );
    assert!(
        py_edges.contains(&ImportEdge {
            target: "py/types_only.py".to_string(),
            type_only: true,
        }),
        "TYPE_CHECKING import must produce a type_only edge; got {:?}",
        py_edges
    );
    assert!(
        !py_edges.iter().any(|e| e.target == "py/json.py"),
        "stdlib `import json` must not false-match py/json.py; got {:?}",
        py_edges
    );

    let ts_type_edges = graph.get("web/ui.ts").expect("web/ui.ts edges");
    assert_eq!(
        ts_type_edges,
        &vec![ImportEdge {
            target: "web/core_api.ts".to_string(),
            type_only: true,
        }],
        "TS `import type ... from './core_api.js'` must resolve to web/core_api.ts with type_only=true"
    );
    let ts_rt_edges = graph.get("web/ui_runtime.ts").expect("web/ui_runtime.ts edges");
    assert_eq!(
        ts_rt_edges,
        &vec![ImportEdge {
            target: "web/secret.ts".to_string(),
            type_only: false,
        }],
        "TS dynamic `import('./secret.js')` must resolve to web/secret.ts with type_only=false"
    );

    let go_edges = graph.get("go/cmd/main.go").expect("go/cmd/main.go edges");
    assert_eq!(
        go_edges,
        &vec![ImportEdge {
            target: "go/internal/secret/secret.go".to_string(),
            type_only: false,
        }],
        "Go local import must resolve to go/internal/secret/secret.go"
    );

    // Verify `forbids` enforcement with allow_type_imports = false vs true.
    let px_strict = r#"tobe t_iso "Layer boundaries hold" by=owner

relation r_iso "Boundary holds" {
    under=t_iso,
    cancel="layer crosses boundary",
    source="spec-v1"
}

subject s_all {
    kind=cases,
    scope=["py/*.py", "web/*.ts", "go/**/*.go"],
    run="true"
}

claim c_iso for r_iso {
    modality=cases,
    subject=s_all,
    outcome=green,
    rev="v1"
}

forbids f_py_secret "py app must not import py secret" {
    from=["py/app.py"],
    to=["py/secret.py"]
}

forbids f_py_types "py app type-only boundary" {
    from=["py/app.py"],
    to=["py/types_only.py"],
    allow_type_imports=false
}

forbids f_ts_types "web ui type-only boundary" {
    from=["web/ui.ts"],
    to=["web/core_api.ts"],
    allow_type_imports=false
}

forbids f_ts_rt "web runtime boundary" {
    from=["web/ui_runtime.ts"],
    to=["web/secret.ts"],
    allow_type_imports=true
}

forbids f_go_sec "go cmd must not import internal secret" {
    from=["go/cmd/**"],
    to=["go/internal/secret/**"]
}
"#;
    let (prog_strict, hist_strict) = praxis::load(px_strict).expect("parse strict");
    let mut scope_map = BTreeMap::new();
    scope_map.insert("s_all".to_string(), repo_files.clone());
    let vrep_strict = vet_program_deep_with_graph(
        &prog_strict,
        &hist_strict,
        &repo_files,
        &scope_map,
        &BTreeMap::new(),
        None,
        &graph,
        &[],
        &BTreeMap::new(),
        None,
    );
    let rule_ids_strict: BTreeSet<&str> = vrep_strict
        .forbid_violations
        .iter()
        .map(|v| v.rule_id.as_str())
        .collect();
    assert_eq!(
        rule_ids_strict,
        BTreeSet::from(["f_go_sec", "f_py_secret", "f_py_types", "f_ts_rt", "f_ts_types"]),
        "all 5 rules must trigger when allow_type_imports=false on type-only rules"
    );

    // Flip `allow_type_imports=false` -> `allow_type_imports=true` on f_py_types and f_ts_types
    let px_relaxed = px_strict.replace("allow_type_imports=false", "allow_type_imports=true");
    let (prog_relaxed, hist_relaxed) = praxis::load(&px_relaxed).expect("parse relaxed");
    let vrep_relaxed = vet_program_deep_with_graph(
        &prog_relaxed,
        &hist_relaxed,
        &repo_files,
        &scope_map,
        &BTreeMap::new(),
        None,
        &graph,
        &[],
        &BTreeMap::new(),
        None,
    );
    let rule_ids_relaxed: BTreeSet<&str> = vrep_relaxed
        .forbid_violations
        .iter()
        .map(|v| v.rule_id.as_str())
        .collect();
    assert_eq!(
        rule_ids_relaxed,
        BTreeSet::from(["f_go_sec", "f_py_secret", "f_ts_rt"]),
        "type-only imports allowed when allow_type_imports=true, while runtime imports still blocked"
    );

    // Anti-tamper pin guard: relaxing allow_type_imports MUST change the pinned hash!
    let pins_strict = compute_pins(&prog_strict, None);
    let pins_relaxed = compute_pins(&prog_relaxed, None);
    let drifts = verify_pins(&pins_strict, &pins_relaxed);
    assert!(
        !drifts.is_empty(),
        "relaxing allow_type_imports must trigger pin drift"
    );
    assert_eq!(EXIT_SPEC_TAMPER, 3);
}

#[test]
fn p8_3_caller_impact_signature_compat_diff_review_gate_and_public_anchors() {
    // 1. Python optional/default parameter addition -> Review (caller-compatible), required param -> Breaking.
    let py_spec = parse_anchor_spec("app.py::def compute").unwrap();
    let a_old = extract_anchor_from_source(
        &py_spec,
        "def compute(x: int) -> int:\n    return x + 1\n",
    )
    .unwrap();
    let a_opt = extract_anchor_from_source(
        &py_spec,
        "def compute(x: int, scale: int = 1) -> int:\n    return (x + 1) * scale\n",
    )
    .unwrap();
    let a_req = extract_anchor_from_source(
        &py_spec,
        "def compute(x: int, scale: int) -> int:\n    return (x + 1) * scale\n",
    )
    .unwrap();

    let (c_opt, r_opt) = classify_signature_compat(Some(&a_old), Some(&a_opt));
    assert_eq!(
        c_opt,
        SignatureCompat::Review,
        "appending Python default param must be Review, not Breaking: {r_opt}"
    );
    let (c_req, r_req) = classify_signature_compat(Some(&a_old), Some(&a_req));
    assert_eq!(
        c_req,
        SignatureCompat::Breaking,
        "appending required Python param must be Breaking: {r_req}"
    );

    // 2. TypeScript optional param (`?`) -> Review, required param -> Breaking.
    let ts_spec = parse_anchor_spec("api.ts::function greet").unwrap();
    let t_old = extract_anchor_from_source(
        &ts_spec,
        "export function greet(name: string): string { return name; }\n",
    )
    .unwrap();
    let t_opt = extract_anchor_from_source(
        &ts_spec,
        "export function greet(name: string, prefix?: string): string { return (prefix ?? '') + name; }\n",
    )
    .unwrap();
    let t_req = extract_anchor_from_source(
        &ts_spec,
        "export function greet(name: string, prefix: string): string { return prefix + name; }\n",
    )
    .unwrap();
    assert_eq!(
        classify_signature_compat(Some(&t_old), Some(&t_opt)).0,
        SignatureCompat::Review
    );
    assert_eq!(
        classify_signature_compat(Some(&t_old), Some(&t_req)).0,
        SignatureCompat::Breaking
    );

    // 3. Public-first anchor selection across Rust, Python, TS, Go.
    let rs_anchors = extract_candidate_anchors_for_file(
        "src/lib.rs",
        "fn helper_a() {}\nfn helper_b() {}\npub fn public_entry() {}\n",
        1,
    );
    assert_eq!(rs_anchors, vec!["src/lib.rs::fn public_entry"]);

    let py_anchors = extract_candidate_anchors_for_file(
        "pkg/mod.py",
        "def _private_one():\n    pass\ndef public_api():\n    pass\n",
        1,
    );
    assert_eq!(py_anchors, vec!["pkg/mod.py::def public_api"]);

    let ts_anchors = extract_candidate_anchors_for_file(
        "web/mod.ts",
        "function internalHelper() {}\nexport function publicHandler() {}\n",
        1,
    );
    assert_eq!(ts_anchors, vec!["web/mod.ts::function publicHandler"]);

    let go_anchors = extract_candidate_anchors_for_file(
        "pkg/mod.go",
        "package pkg\nfunc unexported() {}\nfunc Exported() {}\n",
        1,
    );
    assert_eq!(go_anchors, vec!["pkg/mod.go::func Exported"]);

    // 4. CLI `praxis diff --base HEAD --fail-on breaking` vs `--fail-on review-required`.
    let dir = mk_tmp("diff_review");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("src/app.py"),
        "def compute(x: int) -> int:\n    return x + 1\n",
    )
    .unwrap();
    let px = r#"tobe t_app "App computes" by=owner

relation r_app "Compute holds" {
    under=t_app,
    cancel="compute wrong",
    source="spec-v1"
}

subject s_app {
    kind=cases,
    scope=["src/app.py"],
    anchors=["src/app.py::def compute"],
    run="true"
}

claim c_app for r_app {
    modality=cases,
    subject=s_app,
    outcome=green,
    rev="v1"
}
"#;
    fs::write(dir.join("praxis.px"), px).unwrap();
    git_init_and_commit(&dir, "base");

    // Append optional default param (Review-only change, not Breaking)
    fs::write(
        dir.join("src/app.py"),
        "def compute(x: int, scale: int = 1) -> int:\n    return (x + 1) * scale\n",
    )
    .unwrap();

    let diff_brk = Command::new(praxis_bin())
        .args(["diff", "--base", "HEAD", "praxis.px", "--fail-on", "breaking", "--json"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        diff_brk.status.success(),
        "--fail-on breaking must pass on Review-only signature addition: {}",
        String::from_utf8_lossy(&diff_brk.stderr)
    );
    let brk_json = String::from_utf8_lossy(&diff_brk.stdout);
    assert!(
        brk_json.contains("\"has_anchor_review\":true"),
        "diff JSON must expose has_anchor_review:true; got {brk_json}"
    );

    let diff_rev = Command::new(praxis_bin())
        .args([
            "diff",
            "--base",
            "HEAD",
            "praxis.px",
            "--fail-on",
            "review-required",
        ])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        !diff_rev.status.success(),
        "--fail-on review-required must fail on Review signature change"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn p8_4_vet_ownership_hints_cohesion_and_change_impact_cli() {
    let dir = mk_tmp("impact_cohesion");
    fs::create_dir_all(dir.join("src/auth")).unwrap();
    fs::create_dir_all(dir.join("src/billing")).unwrap();
    fs::write(
        dir.join("src/auth/login.py"),
        "def login(user: str) -> bool:\n    return bool(user)\n",
    )
    .unwrap();
    // Uncovered file in src/auth that imports login.py -> ownership hint should suggest s_auth!
    fs::write(
        dir.join("src/auth/session.py"),
        "import src.auth.login\ndef start():\n    return src.auth.login.login('a')\n",
    )
    .unwrap();
    // Billing file importing auth (1 cross-subject edge) + intra-subject edge
    fs::write(
        dir.join("src/billing/invoice.py"),
        "import src.auth.login\nimport src.billing.tax\ndef bill():\n    return 1\n",
    )
    .unwrap();
    fs::write(dir.join("src/billing/tax.py"), "RATE = 0.1\n").unwrap();

    let px = r#"tobe t_auth "Auth holds" by=owner

relation r_auth "Login relation" {
    under=t_auth,
    cancel="login returns false",
    source="spec-v1"
}

subject s_auth {
    kind=cases,
    scope=["src/auth/login.py"],
    anchors=["src/auth/login.py::def login"],
    run="true"
}

claim c_auth for r_auth {
    modality=cases,
    subject=s_auth,
    outcome=green,
    rev="v1"
}

tobe t_bill "Billing holds" by=owner

relation r_bill "Invoice relation" {
    under=t_bill,
    cancel="bill fails",
    source="spec-v1"
}

subject s_bill {
    kind=cases,
    scope=["src/billing/*.py"],
    run="true"
}

claim c_bill for r_bill {
    modality=cases,
    subject=s_bill,
    outcome=green,
    rev="v1"
}
"#;
    fs::write(dir.join("praxis.px"), px).unwrap();
    git_init_and_commit(&dir, "init");

    // Run `praxis vet --json` and verify ownership hint + cohesion metrics
    let vet_out = Command::new(praxis_bin())
        .args(["vet", "praxis.px", "--json"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        vet_out.status.success(),
        "vet failed: {}",
        String::from_utf8_lossy(&vet_out.stderr)
    );
    let vet_json = String::from_utf8_lossy(&vet_out.stdout);
    assert!(
        vet_json.contains("\"suggested_subject\":\"s_auth\""),
        "uncovered src/auth/session.py should suggest s_auth; got: {vet_json}"
    );
    assert!(
        vet_json.contains("\"cohesion_pct\":50"),
        "expected 1 intra edge + 1 cross edge => cohesion_pct=50; got: {vet_json}"
    );

    // Edit src/auth/login.py with a breaking signature change + edit uncovered src/auth/session.py
    fs::write(
        dir.join("src/auth/login.py"),
        "def login(user: str, mfa_token: str) -> bool:\n    return bool(user) and bool(mfa_token)\n",
    )
    .unwrap();
    fs::write(
        dir.join("src/auth/session.py"),
        "import src.auth.login\ndef start():\n    return src.auth.login.login('a', 'b')\n",
    )
    .unwrap();

    // Pure kernel impact check
    let (prog, hist, _) = praxis::load_from_path(&dir.join("praxis.px")).unwrap();
    let scopes = expand_scope_paths_for_program(&prog, &dir);
    let changed_set = BTreeSet::from([
        "src/auth/login.py".to_string(),
        "src/auth/session.py".to_string(),
    ]);
    let imp = compute_change_impact_pure(
        &prog,
        &hist,
        &scopes,
        &changed_set,
        &BTreeMap::new(),
        &BTreeMap::new(),
        "praxis.px",
    );
    assert_eq!(imp.impacted_subjects.len(), 1);
    assert_eq!(imp.impacted_subjects[0].subject_id, "s_auth");
    assert_eq!(imp.directly_impacted_relations, vec!["r_auth"]);
    assert_eq!(imp.impacted_tobes, vec!["t_auth"]);
    assert_eq!(imp.uncovered_changed_files, vec!["src/auth/session.py"]);

    // CLI `praxis impact --base HEAD --json` and `--fail-on breaking`
    let imp_out = Command::new(praxis_bin())
        .args(["impact", "praxis.px", "--base", "HEAD", "--json"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        imp_out.status.success(),
        "praxis impact failed: {}",
        String::from_utf8_lossy(&imp_out.stderr)
    );
    let imp_json = String::from_utf8_lossy(&imp_out.stdout);
    assert!(imp_json.contains("\"has_breaking_anchor\":true"), "got: {imp_json}");
    assert!(imp_json.contains("\"subject_id\":\"s_auth\""), "got: {imp_json}");
    assert!(imp_json.contains("src/auth/session.py"), "got: {imp_json}");

    let imp_gate = Command::new(praxis_bin())
        .args([
            "impact",
            "praxis.px",
            "--base",
            "HEAD",
            "--fail-on",
            "breaking",
        ])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        !imp_gate.status.success(),
        "praxis impact --fail-on breaking must fail on breaking anchor diff"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn p8_5_warm_cache_vet_import_graph_parity_and_core_isolation() {
    let dir = mk_tmp("warm_vet_parity");
    fs::create_dir_all(dir.join("src/core")).unwrap();
    fs::create_dir_all(dir.join("src/ui")).unwrap();
    fs::create_dir_all(dir.join("py")).unwrap();

    // Generate 120 multi-language files across Rust, Python, TS
    for i in 0..40 {
        fs::write(
            dir.join(format!("src/core/mod_{i:02}.rs")),
            format!("pub fn core_{i}(x: i64) -> i64 {{ x + {i} }}\n"),
        )
        .unwrap();
        fs::write(
            dir.join(format!("src/ui/comp_{i:02}.ts")),
            format!(
                "import type {{ Cfg }} from './types_00.js';\nexport function ui_{i}(c?: Cfg) {{ return {i}; }}\n"
            ),
        )
        .unwrap();
        fs::write(
            dir.join(format!("py/worker_{i:02}.py")),
            format!("import os\ndef run_{i}():\n    return {i}\n"),
        )
        .unwrap();
    }
    fs::write(
        dir.join("src/ui/types_00.ts"),
        "export interface Cfg { id: number }\n",
    )
    .unwrap();
    fs::write(dir.join("py/secret.py"), "SECRET = 'top'\n").unwrap();

    let px = r#"tobe t_repo "Multi-lang repo contracts" by=owner

relation r_repo "Repo clean" {
    under=t_repo,
    cancel="violation found",
    source="spec-v1"
}

subject s_core {
    kind=cases,
    scope=["src/core/*.rs"],
    run="python3 -c 'assert 1 + 1 == 2'"
}

subject s_ui {
    kind=cases,
    scope=["src/ui/*.ts"],
    run="python3 -c 'assert 2 + 2 == 4'"
}

subject s_py {
    kind=cases,
    scope=["py/*.py"],
    run="python3 -c 'assert 3 + 3 == 6'"
}

claim c_core for r_repo { modality=cases, subject=s_core, outcome=green, rev="v1" }
claim c_ui for r_repo { modality=cases, subject=s_ui, outcome=green, rev="v1" }
claim c_py for r_repo { modality=cases, subject=s_py, outcome=green, rev="v1" }

forbids f_ui_types "UI type imports allowed" {
    from=["src/ui/*.ts"],
    to=["src/ui/types_00.ts"],
    allow_type_imports=true
}

forbids f_py_secret "Workers must not import py/secret.py" {
    from=["py/worker_*.py"],
    to=["py/secret.py"]
}
"#;
    let px_path = dir.join("praxis.px");
    fs::write(&px_path, px).unwrap();

    // Cold scan -> populates `.praxis/repo_index.v1.tsv` v2 with cached `vet_imports`.
    let cold_out = Command::new(praxis_bin())
        .args(["vet", "praxis.px", "--json"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        cold_out.status.success(),
        "cold vet failed: {}",
        String::from_utf8_lossy(&cold_out.stderr)
    );
    assert!(
        dir.join(REPO_INDEX_CACHE_REL).exists(),
        "cold vet must populate repo_index cache"
    );

    // Warm scan -> reads cached `vet_imports` with 0 misses
    let scan_warm = scan_repo_index(&dir, true, None).unwrap();
    assert_eq!(scan_warm.cache_misses, 0, "warm scan should have 0 misses");
    assert!(scan_warm.cache_hits >= 122);

    let warm_out = Command::new(praxis_bin())
        .args(["vet", "praxis.px", "--json"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(warm_out.status.success());

    let nocache_out = Command::new(praxis_bin())
        .args(["vet", "praxis.px", "--no-cache", "--json"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(nocache_out.status.success());

    assert_eq!(
        cold_out.stdout, warm_out.stdout,
        "warm cached vet JSON must be byte-identical to cold vet JSON"
    );
    assert_eq!(
        warm_out.stdout, nocache_out.stdout,
        "warm cached vet JSON must be byte-identical to --no-cache vet JSON"
    );

    // Now inject a single dynamic importlib violation into 1 file -> warm cache MUST invalidate & detect it!
    fs::write(
        dir.join("py/worker_05.py"),
        "import importlib\ndef run_5():\n    return importlib.import_module('py.secret')\n",
    )
    .unwrap();
    let warm_after = Command::new(praxis_bin())
        .args(["vet", "praxis.px", "--json"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let nocache_after = Command::new(praxis_bin())
        .args(["vet", "praxis.px", "--no-cache", "--json"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(
        warm_after.stdout, nocache_after.stdout,
        "incremental 1-edit warm vet must match --no-cache byte-for-byte"
    );
    let after_json = String::from_utf8_lossy(&warm_after.stdout);
    assert!(
        after_json.contains("\"rule_id\":\"f_py_secret\""),
        "dynamic importlib violation must be detected immediately after 1-file edit; got: {after_json}"
    );

    // Poison cache file and verify `verify_praxis_pure` / `praxis check` never trust `.praxis/repo_index.v1.tsv`!
    fs::write(dir.join(REPO_INDEX_CACHE_REL), "#corrupted_poison\t!!!\n").unwrap();
    let (prog, hist, _) = praxis::load_from_path(&px_path).unwrap();
    let mut opts = VerifyOptions::default();
    praxis::praxis::populate_artifacts_from_dir(&prog, &dir, &mut opts);
    let rep = praxis::praxis::verify_praxis_pure(&prog, &hist, &opts);
    assert!(rep.is_valid(), "kernel check must remain unaffected by poisoned cache");

    let _ = fs::remove_dir_all(&dir);
}
