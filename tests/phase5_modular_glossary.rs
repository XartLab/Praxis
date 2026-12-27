//! Phase 5 Wave 4A integration tests:
//! - Multi-file `.praxis/` modular `import "<rel_path>"` linking (iterative zero-recursion DFS)
//! - Fail-Closed checks: `E_IMPORT_CYCLE`, `E_IMPORT_PATH_INVALID`, `E_IMPORT_MISSING`, `E_IMPORT_DUPLICATE_ID`
//! - Cross-module `.pins` & `--git-base` anti-tamper protection in both `praxis` and `praxis-core`
//! - Human-pinned `glossary allow=[...]` respected by `--strict-jargon` & `The Net`, cryptographically locked against agent tampering

use praxis::module::load_linked_pure;
use praxis::pin::{compute_spec_pins_pure, verify_pins};
use praxis::praxis::{verify_praxis_pure, VerifyOptions};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "praxis_{prefix}_{}_{}",
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn praxis_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_praxis"))
}

fn praxis_core_bin() -> PathBuf {
    let p = praxis_bin();
    let dir = p.parent().expect("bin dir");
    let core_name = if cfg!(windows) {
        "praxis-core.exe"
    } else {
        "praxis-core"
    };
    dir.join(core_name)
}

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn pure_module_linker_fail_closed_invariants() {
    // 1. Cycle detection (`a.px -> b.px -> a.px`)
    let mut cyc = BTreeMap::new();
    cyc.insert("a.px".to_string(), "import \"b.px\"\n".to_string());
    cyc.insert("b.px".to_string(), "import \"a.px\"\n".to_string());
    let err = load_linked_pure("a.px", &cyc).expect_err("must reject import cycle");
    assert!(
        err.contains("E_IMPORT_CYCLE"),
        "expected E_IMPORT_CYCLE, got: {err}"
    );

    // 2. Self-import cycle
    let mut self_cyc = BTreeMap::new();
    self_cyc.insert("self.px".to_string(), "import \"self.px\"\n".to_string());
    let err = load_linked_pure("self.px", &self_cyc).expect_err("must reject self-import cycle");
    assert!(
        err.contains("E_IMPORT_CYCLE"),
        "expected E_IMPORT_CYCLE, got: {err}"
    );

    // 3. Path traversal & non-.px & absolute paths
    for bad in ["../escape.px", "/etc/passwd.px", ".praxis/secret.txt"] {
        let mut trav = BTreeMap::new();
        trav.insert("root.px".to_string(), format!("import \"{bad}\"\n"));
        let err = load_linked_pure("root.px", &trav)
            .expect_err(&format!("must reject invalid import '{bad}'"));
        assert!(
            err.contains("E_IMPORT_PATH_INVALID"),
            "expected E_IMPORT_PATH_INVALID for '{bad}', got: {err}"
        );
    }

    // 4. Missing imported module
    let mut miss = BTreeMap::new();
    miss.insert(
        "root.px".to_string(),
        "import \".praxis/missing.px\"\n".to_string(),
    );
    let err = load_linked_pure("root.px", &miss).expect_err("must reject missing import");
    assert!(
        err.contains("E_IMPORT_MISSING"),
        "expected E_IMPORT_MISSING, got: {err}"
    );

    // 5. Cross-module duplicate ID
    let mut dup = BTreeMap::new();
    dup.insert(
        "root.px".to_string(),
        "import \".praxis/m1.px\"\nimport \".praxis/m2.px\"\n".to_string(),
    );
    dup.insert(
        ".praxis/m1.px".to_string(),
        "tobe g_dup \"目标一\" by=owner\n".to_string(),
    );
    dup.insert(
        ".praxis/m2.px".to_string(),
        "tobe g_dup \"目标二\" by=owner\n".to_string(),
    );
    let err = load_linked_pure("root.px", &dup).expect_err("must reject duplicate cross-module ID");
    assert!(
        err.contains("E_IMPORT_DUPLICATE_ID"),
        "expected E_IMPORT_DUPLICATE_ID, got: {err}"
    );
}

#[test]
fn modular_import_glossary_pins_and_git_base_anti_tamper_end_to_end() {
    let dir = temp_dir("modular_glossary");
    fs::create_dir_all(dir.join(".praxis")).unwrap();

    // Shared glossary module (human-pinned jargon terms `mutex` and `OAuth2`)
    fs::write(
        dir.join(".praxis/glossary.px"),
        r#"glossary allow=["mutex"] by=owner because="并发锁机制本身即本业务场景名称"
glossary g_auth { allow=["OAuth2"], by=owner, because="登录协议名称" }
"#,
    )
    .unwrap();

    // Base module imported transitively by `.praxis/auth.px`
    fs::write(
        dir.join(".praxis/base.px"),
        r#"tobe g_core "核心登录与互斥保护稳定可靠" by=owner
relation r_base "OAuth2 登录令牌签发正确" { under=g_core, cancel="签发错误令牌", source="owner-spec" }
"#,
    )
    .unwrap();

    // Domain module importing sibling `./base.px`
    fs::write(
        dir.join(".praxis/auth.px"),
        r#"import "./base.px"
relation r_lock "高并发下 mutex 临界区无重入错乱" { under=g_core, cancel="临界区出现并发交错", source="owner-spec", depends=[r_base] }
subject s_ok { kind=cases, run="sh -c 'exit 0'" }
claim c_base for r_base { modality=cases, subject=s_ok, outcome=green, rev="v1" }
claim c_lock for r_lock { modality=cases, subject=s_ok, outcome=green, rev="v1" }
"#,
    )
    .unwrap();

    // Entry root file importing both `.praxis/glossary.px` and `.praxis/auth.px`
    fs::write(
        dir.join("praxis.px"),
        r#"import ".praxis/glossary.px"
import ".praxis/auth.px"
"#,
    )
    .unwrap();

    // Initialize git repo and pin baseline
    run_git(&dir, &["init", "-q"]);
    run_git(&dir, &["config", "user.email", "test@praxis.local"]);
    run_git(&dir, &["config", "user.name", "Praxis Test"]);

    let pin_out = Command::new(praxis_bin())
        .args(["pin", "praxis.px"])
        .current_dir(&dir)
        .output()
        .expect("run praxis pin");
    assert!(
        pin_out.status.success(),
        "praxis pin failed: {}",
        String::from_utf8_lossy(&pin_out.stderr)
    );
    let pins_text = fs::read_to_string(dir.join("praxis.px.pins")).unwrap();
    assert!(pins_text.contains("glossary:terms "), "pins must lock glossary:terms");
    assert!(pins_text.contains("glossary:g_auth "), "pins must lock named glossary:g_auth");
    assert!(pins_text.contains("relation:r_base "), "pins must lock transitively imported r_base");
    assert!(pins_text.contains("relation:r_lock "), "pins must lock imported r_lock");
    assert!(pins_text.contains("import:.praxis/auth.px "), "pins must lock import edge");

    run_git(&dir, &["add", "."]);
    run_git(&dir, &["commit", "-q", "-m", "baseline modular spec"]);

    // 1. Strict jargon check + handback (`The Net`) + git-base + praxis-core `--cross-check` all pass!
    let check_ok = Command::new(praxis_bin())
        .args(["check", "praxis.px", "--strict-jargon", "--git-base", "HEAD"])
        .current_dir(&dir)
        .output()
        .expect("run praxis check");
    assert!(
        check_ok.status.success(),
        "modular check --strict-jargon failed: stdout={} stderr={}",
        String::from_utf8_lossy(&check_ok.stdout),
        String::from_utf8_lossy(&check_ok.stderr)
    );

    let hb_ok = Command::new(praxis_bin())
        .args(["handback", "praxis.px", "--strict-jargon", "--git-base", "HEAD"])
        .current_dir(&dir)
        .output()
        .expect("run praxis handback");
    assert!(
        hb_ok.status.success(),
        "modular handback --strict-jargon failed: stdout={} stderr={}",
        String::from_utf8_lossy(&hb_ok.stdout),
        String::from_utf8_lossy(&hb_ok.stderr)
    );

    let core_bin = praxis_core_bin();
    if core_bin.exists() {
        let core_ok = Command::new(&core_bin)
            .args(["praxis.px", "--git-base", "HEAD", "--cross-check"])
            .current_dir(&dir)
            .output()
            .expect("run praxis-core");
        assert!(
            core_ok.status.success(),
            "praxis-core modular check failed: stderr={}",
            String::from_utf8_lossy(&core_ok.stderr)
        );
    }

    // 2. Attack A: Tamper with transitively imported `.praxis/base.px` without touching `praxis.px`
    let orig_base = fs::read_to_string(dir.join(".praxis/base.px")).unwrap();
    fs::write(
        dir.join(".praxis/base.px"),
        orig_base.replace("签发错误令牌", "弱化后的条件"),
    )
    .unwrap();

    let tamper_pin = Command::new(praxis_bin())
        .args(["check", "praxis.px"])
        .current_dir(&dir)
        .output()
        .expect("run praxis check after imported file tamper");
    assert_eq!(
        tamper_pin.status.code(),
        Some(3),
        "tampering imported .praxis/base.px must trigger exit code 3 via .pins"
    );

    // Even if agent deletes `.pins`, `--git-base HEAD` still catches drift in `.praxis/base.px`!
    let orig_pins = fs::read_to_string(dir.join("praxis.px.pins")).unwrap();
    fs::remove_file(dir.join("praxis.px.pins")).unwrap();
    let tamper_git = Command::new(praxis_bin())
        .args(["check", "praxis.px", "--git-base", "HEAD"])
        .current_dir(&dir)
        .output()
        .expect("run praxis check --git-base HEAD after imported file tamper");
    assert_eq!(
        tamper_git.status.code(),
        Some(3),
        "deleting .pins cannot bypass --git-base HEAD on imported .praxis/base.px"
    );
    if core_bin.exists() {
        let core_tamper = Command::new(&core_bin)
            .args(["praxis.px", "--git-base", "HEAD"])
            .current_dir(&dir)
            .output()
            .expect("run praxis-core --git-base HEAD");
        assert_eq!(
            core_tamper.status.code(),
            Some(3),
            "praxis-core --git-base HEAD must catch imported file tamper with exit 3"
        );
    }

    // Restore base & pins
    fs::write(dir.join(".praxis/base.px"), &orig_base).unwrap();
    fs::write(dir.join("praxis.px.pins"), &orig_pins).unwrap();

    // 3. Attack B: Agent sneaks an unapproved jargon exemption into `.praxis/glossary.px`
    //    OR appends `allow "monad" because "agent"` to `praxis.px`.
    let orig_gloss = fs::read_to_string(dir.join(".praxis/glossary.px")).unwrap();
    fs::write(
        dir.join(".praxis/glossary.px"),
        format!("{orig_gloss}\nglossary allow=[\"monad\"] by=agent\n"),
    )
    .unwrap();
    let gloss_tamper = Command::new(praxis_bin())
        .args(["check", "praxis.px", "--git-base", "HEAD"])
        .current_dir(&dir)
        .output()
        .expect("run praxis check after glossary tamper");
    assert_eq!(
        gloss_tamper.status.code(),
        Some(3),
        "modifying human-pinned glossary must trigger exit code 3"
    );

    // Restore glossary, then try sneaking inline `allow` into `praxis.px`
    fs::write(dir.join(".praxis/glossary.px"), &orig_gloss).unwrap();
    let orig_root = fs::read_to_string(dir.join("praxis.px")).unwrap();
    fs::write(
        dir.join("praxis.px"),
        format!("{orig_root}\nallow \"monad\" because \"sneaky agent\"\n"),
    )
    .unwrap();
    let allow_sneak = Command::new(praxis_bin())
        .args(["check", "praxis.px", "--git-base", "HEAD"])
        .current_dir(&dir)
        .output()
        .expect("run praxis check after sneaky allow");
    assert_eq!(
        allow_sneak.status.code(),
        Some(3),
        "sneaking inline `allow` into glossary-pinned spec must trigger exit code 3"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn glossary_pure_firewall_and_pin_drift() {
    let base_src = r#"glossary allow=[] by=owner because="严格零黑话"
tobe g1 "系统正确处理并发请求" by=owner
relation r1 "高并发下 mutex 临界区无错乱" { under=g1, cancel="出现交错", source="owner" }
"#;
    let (prog_no_allow, hist1) = praxis::load(base_src).expect("parse empty glossary");
    let rep1 = verify_praxis_pure(&prog_no_allow, &hist1, &VerifyOptions::default());
    assert!(
        rep1.jargon_leaks
            .iter()
            .any(|j| j.term.eq_ignore_ascii_case("mutex")),
        "empty glossary must not exempt 'mutex'"
    );

    let with_gloss = r#"glossary allow=["mutex"] by=owner because="并发原语术语"
tobe g1 "系统正确处理并发请求" by=owner
relation r1 "高并发下 mutex 临界区无错乱" { under=g1, cancel="出现交错", source="owner" }
"#;
    let (prog_allow, hist2) = praxis::load(with_gloss).expect("parse glossary with mutex");
    let rep2 = verify_praxis_pure(&prog_allow, &hist2, &VerifyOptions::default());
    assert!(
        rep2.jargon_leaks.is_empty(),
        "human-pinned glossary must exempt 'mutex', got leaks: {:?}",
        rep2.jargon_leaks
    );
    assert!(
        rep2.axioms.iter().any(|a| a.category == "PINNED_GLOSSARY" && a.entity == "mutex"),
        "PINNED_GLOSSARY must be audited in axioms"
    );

    // Pin drift between empty glossary and modified glossary MUST be detected
    let pins1 = compute_spec_pins_pure(&prog_no_allow);
    let pins2 = compute_spec_pins_pure(&prog_allow);
    let drifts = verify_pins(&pins1, &pins2);
    assert!(
        drifts.iter().any(|d| match d {
            praxis::pin::PinDrift::Modified { key, .. } => key == "glossary:terms",
            _ => false,
        }),
        "changing glossary terms must trigger PinDrift::Modified on glossary:terms, got: {drifts:?}"
    );
}
