//! Phase 5 Wave 3 integration tests (Issue #15):
//! - Pure-Rust local import extraction (Rust `mod`/`use crate::`/`super::` + Python `import`/`from ... import`)
//! - Iterative BFS unscoped transitive import closure detection
//! - Git cochange blindspot ranking (`--cochange-commits`)
//! - Optional architectural `forbids` rules in `.px` (pinned in `.pins`, enforced by `praxis vet` + SARIF)

use praxis::history::resolve_history;
use praxis::parser::parse_program;
use praxis::pin::{compute_spec_pins_pure, verify_pins};
use praxis::vet::{extract_local_imports_pure, path_matches_rule_pattern, vet_program_deep_pure};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn fresh_temp_dir(tag: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("praxis_p5w3_{tag}_{}_{}", std::process::id(), n));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn praxis_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_praxis"))
}

#[test]
fn pure_rust_and_python_import_closure_and_forbids_rules() {
    let px = r#"
tobe g_arch "核心域与边界规则在改动后持续有效" by=owner
relation r_domain "核心计费模块结果正确" { under=g_arch, cancel="计费出错", source="业务规范" }
subject s_domain { kind=cases, run="cargo test --offline", scope="src/domain/calc.rs" }
claim c_domain for r_domain { modality=cases, subject=s_domain, outcome=green, rev="v1" }
forbids f_domain_infra "领域层禁止直接依赖基础设施层" {
    from="src/domain/**",
    to="src/infra/**"
}
"#;
    let prog = parse_program(px).unwrap();
    assert_eq!(prog.forbids.len(), 1);
    let hist = resolve_history(&prog).unwrap();

    // Ensure `forbids` rule is cryptographically locked in spec pins.
    let pins1 = compute_spec_pins_pure(&prog);
    assert!(
        pins1.contains_key("forbids:f_domain_infra"),
        "forbids rule must be locked in spec pins"
    );
    let weakened_px = px.replace("src/infra/**", "src/never/**");
    let prog_weak = parse_program(&weakened_px).unwrap();
    let pins2 = compute_spec_pins_pure(&prog_weak);
    assert!(
        !verify_pins(&pins1, &pins2).is_empty(),
        "weakening a forbids rule must trigger pin drift"
    );

    // Construct a pure in-memory Rust + Python repository:
    //   src/domain/calc.rs (covered) -> imports src/domain/helper.rs (unscoped depth 1)
    //     -> imports src/infra/db.rs (unscoped depth 2 AND violates `f_domain_infra`!)
    //   py/api.py (covered) -> imports py/secret_util.py (unscoped depth 1)
    let mut repo_files = BTreeSet::new();
    for f in [
        "src/lib.rs",
        "src/domain/calc.rs",
        "src/domain/helper.rs",
        "src/infra/db.rs",
        "py/api.py",
        "py/secret_util.py",
    ] {
        repo_files.insert(f.to_string());
    }

    let mut contents = BTreeMap::new();
    contents.insert(
        "src/domain/calc.rs".to_string(),
        "use crate::domain::helper::round;\nuse super::super::infra::db;\npub fn total(x: i32) -> i32 { round(x) }\n".to_string(),
    );
    contents.insert(
        "src/domain/helper.rs".to_string(),
        "use crate::infra::db::query;\npub fn round(x: i32) -> i32 { x }\n".to_string(),
    );
    contents.insert("src/infra/db.rs".to_string(), "pub fn query() {}\n".to_string());
    contents.insert(
        "py/api.py".to_string(),
        "from .secret_util import compute\n".to_string(),
    );
    contents.insert(
        "py/secret_util.py".to_string(),
        "def compute(x): return x + 1\n".to_string(),
    );

    let graph = extract_local_imports_pure(&repo_files, &contents);
    assert!(graph["src/domain/calc.rs"].contains("src/domain/helper.rs"));
    assert!(graph["src/domain/helper.rs"].contains("src/infra/db.rs"));
    assert!(graph["py/api.py"].contains("py/secret_util.py"));

    let mut scopes = BTreeMap::new();
    let mut s_files = BTreeSet::new();
    s_files.insert("src/domain/calc.rs".to_string());
    s_files.insert("py/api.py".to_string());
    scopes.insert("s_domain".to_string(), s_files);

    let mut churn = BTreeMap::new();
    churn.insert("src/domain/helper.rs".to_string(), 7);
    churn.insert("src/infra/db.rs".to_string(), 12);

    // Cochange commits: `src/domain/calc.rs` co-changed twice with `src/domain/helper.rs`.
    let c1: BTreeSet<String> = ["src/domain/calc.rs", "src/domain/helper.rs"]
        .into_iter()
        .map(str::to_string)
        .collect();
    let c2: BTreeSet<String> = ["src/domain/calc.rs", "src/domain/helper.rs", "src/infra/db.rs"]
        .into_iter()
        .map(str::to_string)
        .collect();

    let report = vet_program_deep_pure(
        &prog,
        &hist,
        &repo_files,
        &scopes,
        &churn,
        None,
        &contents,
        &[c1, c2],
    );

    // Must detect transitive unscoped imports across both Rust and Python.
    let unscoped_paths: BTreeSet<&str> = report
        .unscoped_imports
        .iter()
        .map(|u| u.path.as_str())
        .collect();
    assert!(unscoped_paths.contains("src/domain/helper.rs"));
    assert!(unscoped_paths.contains("src/infra/db.rs"));
    assert!(unscoped_paths.contains("py/secret_util.py"));

    // Must detect `forbids` violation (`src/domain/helper.rs -> src/infra/db.rs` and `calc.rs -> db.rs`).
    assert!(
        report
            .forbid_violations
            .iter()
            .any(|v| v.rule_id == "f_domain_infra" && v.to_file == "src/infra/db.rs"),
        "expected f_domain_infra violation, got {:?}",
        report.forbid_violations
    );

    // Must rank `src/domain/helper.rs` first in cochange blindspots (cochange_count = 2).
    assert_eq!(report.cochange_blindspots[0].path, "src/domain/helper.rs");
    assert_eq!(report.cochange_blindspots[0].cochange_count, 2);
    assert!(report.has_blindspots());

    // Pattern matcher sanity checks.
    assert!(path_matches_rule_pattern("src/domain/a/b.rs", "src/domain/**"));
    assert!(!path_matches_rule_pattern("src/api/a.rs", "src/domain/**"));
    assert!(path_matches_rule_pattern("src/infra/db.rs", "src/infra/"));
}

#[test]
fn cli_vet_deep_import_closure_cochange_forbids_and_sarif() {
    let dir = fresh_temp_dir("cli_vet_deep");
    fs::create_dir_all(dir.join("pkg")).unwrap();
    fs::create_dir_all(dir.join("infra")).unwrap();

    fs::write(
        dir.join("pkg/service.py"),
        "from .hidden import secret_calc\nfrom infra.store import save\ndef run(x): return save(secret_calc(x))\n",
    )
    .unwrap();
    fs::write(
        dir.join("pkg/hidden.py"),
        "def secret_calc(x): return x + 1\n",
    )
    .unwrap();
    fs::write(
        dir.join("infra/store.py"),
        "def save(v): return v\n",
    )
    .unwrap();
    fs::write(
        dir.join("praxis.px"),
        "tobe g_s \"核心服务依赖边界受控\" by=owner\n\
         relation r_s \"服务计算结果准确\" { under=g_s, cancel=\"结果算错\", source=\"规则\" }\n\
         subject s_s { kind=cases, run=\"python3 -c 'assert True'\", scope=\"pkg/service.py\" }\n\
         claim c_s for r_s { modality=cases, subject=s_s, outcome=green, rev=\"v1\" }\n\
         forbids f_no_infra \"业务包禁止直接导入存储层\" { from=\"pkg/**\", to=\"infra/**\" }\n",
    )
    .unwrap();

    // Initialize a real git repo and make 2 cochange commits touching pkg/service.py + pkg/hidden.py.
    for args in [
        vec!["init", "-q"],
        vec!["config", "user.email", "test@praxis.local"],
        vec!["config", "user.name", "PraxisTest"],
        vec!["add", "pkg/service.py", "pkg/hidden.py", "infra/store.py", "praxis.px"],
        vec!["commit", "-q", "-m", "initial"],
    ] {
        assert!(Command::new("git")
            .current_dir(&dir)
            .args(&args)
            .status()
            .unwrap()
            .success());
    }
    fs::write(
        dir.join("pkg/service.py"),
        "from .hidden import secret_calc\nfrom infra.store import save\ndef run(x): return save(secret_calc(x + 0))\n",
    )
    .unwrap();
    fs::write(
        dir.join("pkg/hidden.py"),
        "def secret_calc(x): return x + 2\n",
    )
    .unwrap();
    for args in [
        vec!["add", "pkg/service.py", "pkg/hidden.py"],
        vec!["commit", "-q", "-m", "cochange service and hidden"],
    ] {
        assert!(Command::new("git")
            .current_dir(&dir)
            .args(&args)
            .status()
            .unwrap()
            .success());
    }

    // 1. JSON output includes unscoped_imports, cochange_blindspots, and forbid_violations.
    let vet_json = Command::new(praxis_bin())
        .current_dir(&dir)
        .args(["vet", "praxis.px", "--json", "--cochange-commits", "20"])
        .output()
        .unwrap();
    assert!(
        vet_json.status.success(),
        "vet --json failed: {}",
        String::from_utf8_lossy(&vet_json.stderr)
    );
    let j = String::from_utf8(vet_json.stdout).unwrap();
    assert!(j.contains("pkg/hidden.py"), "expected unscoped pkg/hidden.py in {j}");
    assert!(j.contains("\"forbid_violations\":[{"), "expected forbid_violations in {j}");
    assert!(j.contains("f_no_infra"), "expected f_no_infra in {j}");
    assert!(j.contains("\"cochange_blindspots\":[{"), "expected cochange_blindspots in {j}");

    // 2. SARIF output with `--fail-on-blindspots` exits 1 and contains all 3 new SARIF rule IDs.
    let vet_sarif = Command::new(praxis_bin())
        .current_dir(&dir)
        .args([
            "vet",
            "praxis.px",
            "--format",
            "sarif",
            "--fail-on-blindspots",
            "--cochange-commits",
            "20",
        ])
        .output()
        .unwrap();
    assert_eq!(vet_sarif.status.code(), Some(1));
    let s = String::from_utf8(vet_sarif.stdout).unwrap();
    assert!(s.contains("PRAXIS_VET_FORBID_VIOLATION"), "missing forbid SARIF rule: {s}");
    assert!(s.contains("PRAXIS_VET_UNSCOPED_IMPORT"), "missing unscoped import SARIF rule: {s}");
    assert!(s.contains("PRAXIS_VET_COCHANGE_BLINDSPOT"), "missing cochange SARIF rule: {s}");
}
