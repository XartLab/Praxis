//! Phase 5 Wave 1 + Wave 2 integration tests (`#13` + `#14`):
//! - Embedded role-separated agent skills (`praxis skill list|show|install|verify`)
//! - Managed SHA-256 user-edit protection and read-only zero-state `show`
//! - Turnkey scaffolding (`praxis init --lang rust|python|generic`)
//! - Self-diagnostic preflight (`praxis doctor`)
//! - Zero-dependency SARIF 2.1.0 output (`--format sarif`) across `check`, `vet`, and `observe --witness-mutate`

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn fresh_temp_dir(tag: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("praxis_p5w12_{tag}_{}_{}", std::process::id(), n));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn praxis_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_praxis"))
}

fn core_bin() -> PathBuf {
    let name = if cfg!(windows) {
        "praxis-core.exe"
    } else {
        "praxis-core"
    };
    let mut candidates = Vec::new();
    let praxis_exe = praxis_bin();
    if let Some(dir) = praxis_exe.parent() {
        candidates.push(dir.join(name));
    }
    if let Ok(target_dir) = std::env::var("CARGO_TARGET_DIR") {
        candidates.push(PathBuf::from(&target_dir).join("debug").join(name));
        candidates.push(PathBuf::from(&target_dir).join("release").join(name));
    }
    if let Ok(exe) = std::env::current_exe() {
        for anc in exe.ancestors().skip(1).take(6) {
            candidates.push(anc.join(name));
        }
    }
    for cand in &candidates {
        if cand.exists() {
            return cand.clone();
        }
    }
    panic!("praxis-core binary missing; checked {:?}", candidates);
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn skill_cli_show_is_byte_identical_and_readonly() {
    let empty_dir = fresh_temp_dir("skill_readonly");
    let expected_skills = ["praxis", "praxis-review", "praxis-kernel-dev", "praxis-init"];

    // `skill list --json` lists all 4 canonical skills without creating any files.
    let list_out = Command::new(praxis_bin())
        .current_dir(&empty_dir)
        .args(["skill", "list", "--json"])
        .output()
        .unwrap();
    assert!(
        list_out.status.success(),
        "skill list failed: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let list_json = String::from_utf8(list_out.stdout).unwrap();
    for name in &expected_skills {
        assert!(
            list_json.contains(&format!("\"name\":\"{name}\"")),
            "missing skill '{name}' in list json: {list_json}"
        );
    }

    // `skill show <name>` is byte-identical to `skills/<name>/SKILL.md` on disk.
    for name in &expected_skills {
        let show_out = Command::new(praxis_bin())
            .current_dir(&empty_dir)
            .args(["skill", "show", name])
            .output()
            .unwrap();
        assert!(
            show_out.status.success(),
            "skill show {name} failed: {}",
            String::from_utf8_lossy(&show_out.stderr)
        );
        let disk = fs::read(repo_root().join("skills").join(name).join("SKILL.md")).unwrap();
        assert_eq!(
            show_out.stdout, disk,
            "skill show {name} drifted from skills/{name}/SKILL.md"
        );
    }

    // Zero filesystem side effects in empty_dir.
    assert_eq!(
        fs::read_dir(&empty_dir).unwrap().count(),
        0,
        "read-only skill list/show created unexpected files"
    );
}

#[test]
fn skill_install_verify_and_user_edit_protection() {
    let dir = fresh_temp_dir("skill_install");

    // Dry-run must not write files.
    let dry = Command::new(praxis_bin())
        .args([
            "skill",
            "install",
            "--target",
            "agents",
            "--root",
            dir.to_str().unwrap(),
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(dry.status.success());
    assert!(!dir.join(".agents").exists(), "--dry-run must not create .agents");

    // Fresh install succeeds and verify passes.
    let inst = Command::new(praxis_bin())
        .args([
            "skill",
            "install",
            "--target",
            "agents",
            "--root",
            dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        inst.status.success(),
        "install failed: {}",
        String::from_utf8_lossy(&inst.stderr)
    );
    let verify_ok = Command::new(praxis_bin())
        .args([
            "skill",
            "verify",
            "--target",
            "agents",
            "--root",
            dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        verify_ok.status.success(),
        "verify failed after fresh install: {}",
        String::from_utf8_lossy(&verify_ok.stdout)
    );
    let vj = String::from_utf8(verify_ok.stdout).unwrap();
    assert!(vj.contains("\"ok\":true"), "expected ok:true in {vj}");

    // Second install is idempotent (`unchanged`).
    let inst2 = Command::new(praxis_bin())
        .args([
            "skill",
            "install",
            "--target",
            "agents",
            "--root",
            dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(inst2.status.success());
    let s2 = String::from_utf8(inst2.stdout).unwrap();
    assert!(s2.contains("[unchanged]"), "expected [unchanged]: {s2}");

    // Simulate user edit to installed skill: verify must fail (exit 1) and install without --force must refuse.
    let installed_main = dir.join(".agents/skills/praxis/SKILL.md");
    let mut edited = fs::read_to_string(&installed_main).unwrap();
    edited.push_str("\n<!-- local user customization -->\n");
    fs::write(&installed_main, &edited).unwrap();

    let verify_drift = Command::new(praxis_bin())
        .args([
            "skill",
            "verify",
            "--target",
            "agents",
            "--root",
            dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(verify_drift.status.code(), Some(1), "drifted skill must fail verify");

    let refuse = Command::new(praxis_bin())
        .args([
            "skill",
            "install",
            "--target",
            "agents",
            "--root",
            dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!refuse.status.success(), "install must refuse to clobber user-edited skill");
    let err_txt = String::from_utf8_lossy(&refuse.stderr);
    assert!(
        err_txt.contains("user-edited"),
        "expected user-edited protection message, got: {err_txt}"
    );

    // With `--force`, install repairs it and verify passes again.
    let forced = Command::new(praxis_bin())
        .args([
            "skill",
            "install",
            "--target",
            "agents",
            "--root",
            dir.to_str().unwrap(),
            "--force",
        ])
        .output()
        .unwrap();
    assert!(forced.status.success());
    let verify_repaired = Command::new(praxis_bin())
        .args([
            "skill",
            "verify",
            "--target",
            "agents",
            "--root",
            dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(verify_repaired.status.success());
}

#[test]
fn scaffold_init_all_languages_pass_check_and_core_cross_check() {
    for lang in ["rust", "python", "generic"] {
        let dir = fresh_temp_dir(&format!("init_{lang}"));
        let init_out = Command::new(praxis_bin())
            .args(["init", "--lang", lang, "--dir", dir.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            init_out.status.success(),
            "init --lang {lang} failed: {}",
            String::from_utf8_lossy(&init_out.stderr)
        );

        let px = dir.join("praxis.px");
        let wf = dir.join(".github/workflows/praxis-core.yml");
        let co = dir.join(".github/CODEOWNERS");
        let ag = dir.join("AGENTS.md");
        assert!(px.exists(), "missing praxis.px for {lang}");
        assert!(wf.exists(), "missing workflow for {lang}");
        assert!(co.exists(), "missing CODEOWNERS for {lang}");
        assert!(ag.exists(), "missing AGENTS.md for {lang}");
        assert!(
            fs::read_to_string(&ag).unwrap().lines().count() <= 20,
            "generated AGENTS.md exceeds 20 lines"
        );

        // Generated praxis.px must pass strict-jargon check and independent praxis-core cross-check.
        let chk = Command::new(praxis_bin())
            .args(["check", px.to_str().unwrap(), "--strict-jargon"])
            .output()
            .unwrap();
        assert!(
            chk.status.success(),
            "generated praxis.px ({lang}) failed check: {}",
            String::from_utf8_lossy(&chk.stderr)
        );
        let core = Command::new(core_bin())
            .args([px.to_str().unwrap(), "--cross-check"])
            .output()
            .unwrap();
        assert!(
            core.status.success(),
            "generated praxis.px ({lang}) failed praxis-core: {}",
            String::from_utf8_lossy(&core.stderr)
        );

        // Installed skills inside scaffolded repo must verify cleanly.
        let v = Command::new(praxis_bin())
            .args([
                "skill",
                "verify",
                "--target",
                "agents",
                "--root",
                dir.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(v.status.success(), "scaffolded skills failed verify for {lang}");

        // Re-running init without --force safely skips existing files without overwriting.
        let rerun = Command::new(praxis_bin())
            .args(["init", "--lang", lang, "--dir", dir.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(rerun.status.success(), "init rerun should safely skip existing files");
        let rerun_s = String::from_utf8(rerun.stdout).unwrap();
        assert!(
            rerun_s.contains("[SKIPPED]"),
            "expected [SKIPPED] on non-forced rerun, got: {rerun_s}"
        );
    }
}

#[test]
fn doctor_reports_missing_pins_and_passes_when_hardened() {
    let dir = fresh_temp_dir("doctor");
    fs::write(
        dir.join("calc.py"),
        "def add(a, b):\n    return a + b\n",
    )
    .unwrap();
    fs::write(
        dir.join("test_calc.py"),
        "from calc import add\nassert add(2, 3) == 5\n",
    )
    .unwrap();
    fs::write(
        dir.join("praxis.px"),
        "tobe g_a \"加法服务计算正确\" by=owner\n\
         relation r_a \"给定两个整数返回准确和\" { under=g_a, cancel=\"计算和出错\", source=\"需求\" }\n\
         subject s_a { kind=cases, run=\"python3 test_calc.py\", scope=\"calc.py\" }\n\
         claim c_a for r_a { modality=cases, subject=s_a, outcome=green, rev=\"v1\" }\n",
    )
    .unwrap();

    // Before pins/obs/skills: doctor reports warnings/issues in JSON cleanly.
    let doc1 = Command::new(praxis_bin())
        .current_dir(&dir)
        .args(["doctor", "praxis.px", "--json"])
        .output()
        .unwrap();
    let j1 = String::from_utf8(doc1.stdout).unwrap();
    assert!(j1.contains("\"kernel_version\":\"0.5.0\""), "unexpected doctor json: {j1}");
    assert!(j1.contains("\"id\":\"pins\""), "missing pins check: {j1}");
    assert!(j1.contains("\"id\":\"obs_log\""), "missing obs_log check: {j1}");

    // Now install skills, pin, and observe cleanly with mutation witness.
    assert!(Command::new(praxis_bin())
        .args(["skill", "install", "--target", "agents", "--root", dir.to_str().unwrap()])
        .status()
        .unwrap()
        .success());
    assert!(Command::new(praxis_bin())
        .current_dir(&dir)
        .args(["pin", "praxis.px"])
        .status()
        .unwrap()
        .success());
    assert!(Command::new(praxis_bin())
        .current_dir(&dir)
        .args([
            "observe",
            "praxis.px",
            "--subject",
            "s_a",
            "--rev",
            "v1",
            "--clean-env",
            "--witness-mutate",
            "--max-mutants",
            "4",
        ])
        .status()
        .unwrap()
        .success());

    let doc2 = Command::new(praxis_bin())
        .current_dir(&dir)
        .args(["doctor", "praxis.px", "--json"])
        .output()
        .unwrap();
    let j2 = String::from_utf8(doc2.stdout).unwrap();
    assert!(
        doc2.status.success(),
        "doctor should pass once pinned, observed, and skills installed; got: {j2}"
    );
    assert!(j2.contains("\"ok\":true"), "expected ok:true in {j2}");
}

fn assert_valid_sarif_envelope(json: &str, expected_tool_substring: &str) {
    assert!(
        json.contains("\"version\":\"2.1.0\""),
        "missing SARIF 2.1.0 version: {json}"
    );
    assert!(
        json.contains("sarif-2.1.0.json"),
        "missing SARIF schema URI: {json}"
    );
    assert!(
        json.contains(expected_tool_substring),
        "missing expected tool/rule '{expected_tool_substring}' in SARIF: {json}"
    );
}

#[test]
fn sarif_2_1_0_across_check_vet_and_observe_mutate() {
    let dir = fresh_temp_dir("sarif");
    fs::write(
        dir.join("app.py"),
        "def classify(x):\n    if x >= 10:\n        return x + 1\n    return x - 1\n",
    )
    .unwrap();
    // Unscoped orphan file to trigger vet blindspot.
    fs::write(
        dir.join("orphan.py"),
        "def helper(v):\n    return v * 2\n",
    )
    .unwrap();
    // Weak test: checks x=20 only, leaving `x >= 10` boundary (`>` vs `>=`) and `x - 1` branch alive as survivors.
    fs::write(
        dir.join("test_app.py"),
        "from app import classify\nassert classify(20) == 21\n",
    )
    .unwrap();
    let ok_px = dir.join("ok.px");
    fs::write(
        &ok_px,
        "tobe g_c \"分类结果符合业务分段要求\" by=owner\n\
         relation r_c \"不同阈值区间返回正确分类值\" { under=g_c, cancel=\"分类值算错\", source=\"规则\" }\n\
         subject s_c { kind=cases, run=\"python3 test_app.py\", scope=\"app.py\" }\n\
         claim c_c for r_c { modality=cases, subject=s_c, outcome=green, rev=\"v1\" }\n",
    )
    .unwrap();

    // 1. Clean `check --format sarif` -> exit 0, empty results array.
    let chk_ok = Command::new(praxis_bin())
        .current_dir(&dir)
        .args(["check", "ok.px", "--format", "sarif"])
        .output()
        .unwrap();
    assert!(chk_ok.status.success());
    let chk_ok_s = String::from_utf8(chk_ok.stdout).unwrap();
    assert_valid_sarif_envelope(&chk_ok_s, "\"name\":\"praxis\"");
    assert!(chk_ok_s.contains("\"results\":[]"), "expected empty results: {chk_ok_s}");

    // 2. Failing `check --format sarif` (broken claim) -> exit 1 with SARIF on stdout.
    let bad_px = dir.join("bad.px");
    fs::write(
        &bad_px,
        "tobe g_b \"分类结果符合业务分段要求\" by=owner\n\
         relation r_b \"不同阈值区间返回正确分类值\" { under=g_b, cancel=\"分类值算错\", source=\"规则\" }\n\
         subject s_b { kind=cases, run=\"python3 test_app.py\", scope=\"app.py\" }\n\
         claim c_b for r_b { modality=cases, subject=s_b, outcome=red, rev=\"v1\" }\n",
    )
    .unwrap();
    let chk_bad = Command::new(praxis_bin())
        .current_dir(&dir)
        .args(["check", "bad.px", "--format", "sarif"])
        .output()
        .unwrap();
    assert_eq!(chk_bad.status.code(), Some(1), "broken relation must exit 1");
    let chk_bad_s = String::from_utf8(chk_bad.stdout).unwrap();
    assert_valid_sarif_envelope(&chk_bad_s, "E_NO_SEEN_GREEN");
    assert!(chk_bad_s.contains("\"level\":\"error\""), "expected error level: {chk_bad_s}");

    // 3. `vet --format sarif --fail-on-blindspots` -> exit 1 with SARIF listing `orphan.py`.
    let vet_out = Command::new(praxis_bin())
        .current_dir(&dir)
        .args(["vet", "ok.px", "--root", dir.to_str().unwrap(), "--format", "sarif", "--fail-on-blindspots"])
        .output()
        .unwrap();
    assert_eq!(vet_out.status.code(), Some(1), "vet blindspot must exit 1 when --fail-on-blindspots");
    let vet_s = String::from_utf8(vet_out.stdout).unwrap();
    assert_valid_sarif_envelope(&vet_s, "PRAXIS_VET_UNCOVERED");
    assert!(vet_s.contains("orphan.py"), "expected orphan.py in vet SARIF: {vet_s}");

    // 4. `observe --witness-mutate --format sarif` -> emits surviving mutants with file/line/col locations.
    let obs_out = Command::new(praxis_bin())
        .current_dir(&dir)
        .args([
            "observe",
            "ok.px",
            "--subject",
            "s_c",
            "--rev",
            "v1",
            "--witness-mutate",
            "--max-mutants",
            "8",
            "--seed",
            "7",
            "--format",
            "sarif",
        ])
        .output()
        .unwrap();
    assert!(
        obs_out.status.success(),
        "observe --format sarif failed: {}",
        String::from_utf8_lossy(&obs_out.stderr)
    );
    let obs_s = String::from_utf8(obs_out.stdout).unwrap();
    assert_valid_sarif_envelope(&obs_s, "PRAXIS_MUTATION_SURVIVOR");
    assert!(obs_s.contains("app.py"), "expected app.py in mutation SARIF: {obs_s}");
    assert!(obs_s.contains("\"startLine\":"), "expected startLine in mutation SARIF: {obs_s}");
    assert!(
        Path::new(&dir.join("ok.px.obs.jsonl")).exists(),
        "observe must still write obs log when --format sarif is used"
    );
}
