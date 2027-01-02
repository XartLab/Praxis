//! Phase 9 Four-Layer Capability Repositioning & Five-Bug-Fix Integration Suite:
//! 1. Bug 1: `obs compact` preserves latest Green AND latest Red/mutation witness (no `E_MISSING_OBSERVATION`).
//! 2. Bug 2: `onboard` resolves Python `src/` imports (`fan_in > 0`), prefers production hotspots,
//!    and emits zero-jargon starter `.px` drafts passing `praxis check --strict-jargon`.
//! 3. Bug 3 & 4: `advise` skips test/fixture noise in A2/A7; `impact` ignores `.praxis/` & `.obs.jsonl` runtime artifacts.
//! 4. Bug 5 & Layer 1/2: `explain` HTML aligns headline held count with `handback` and hides unused GPU KPI;
//!    `handback --format html` surfaces mutation cracks, production blindspots, `eval`/`inquire` possibility space,
//!    and historicity timeline upward while keeping Layer 3B `verdict.axioms` / `forbids` in collapsed drawers.
//! 5. Layer 3A & Layer 2 CLI: `praxis survey` zero-ceremony projection (text/html/json) and
//!    append-only `record-broke`, `change-tobe`, `commit` commands that never auto-repin `.pins`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let n = TMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "praxis_phase9_{}_{}_{}",
        tag,
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn praxis_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_praxis"))
}

fn git_init_and_commit(dir: &Path, msg: &str) {
    let run_git = |args: &[&str]| {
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
    };
    if !dir.join(".git").exists() {
        run_git(&["init", "-q"]);
        run_git(&["config", "user.name", "Praxis Tester"]);
        run_git(&["config", "user.email", "tester@example.com"]);
    }
    run_git(&["add", "-A"]);
    run_git(&["commit", "-q", "-m", msg]);
}

#[test]
fn bug1_obs_compact_preserves_latest_green_and_red_mutation_witness() {
    let dir = unique_tmp_dir("bug1_compact");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("src/calc.py"),
        "def add(a, b):\n    return a + b\n",
    )
    .unwrap();
    fs::write(
        dir.join("test_calc.py"),
        "import sys\nsys.path.insert(0, 'src')\nfrom calc import add\nassert add(2, 3) == 5\nprint('1 passed')\n",
    )
    .unwrap();

    let px_path = dir.join("praxis.px");
    let px = r#"
tobe t_add "加法结果准确无误" by=owner
relation r_add "核心加法保持正确" { under=t_add, cancel="核心结果出现偏差", source="owner" }
subject s_add { kind=cases, run="python3 test_calc.py", scope="src/calc.py" }
claim c_add for r_add { modality=cases, subject=s_add, outcome=green, rev="v2" }
"#;
    fs::write(&px_path, px).unwrap();

    // 1. Observe Green twice (creating an older archiveable green + latest green)
    for rev in ["v1", "v2"] {
        let out = Command::new(praxis_bin())
            .args([
                "observe",
                px_path.to_str().unwrap(),
                "--subject",
                "s_add",
                "--sync-claims",
                "--rev",
                rev,
                "--cwd",
                dir.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "observe green failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. Observe Red via mutation witness
    let mut_out = Command::new(praxis_bin())
        .args([
            "observe",
            px_path.to_str().unwrap(),
            "--subject",
            "s_add",
            "--sync-claims",
            "--witness-mutate",
            "--max-mutants",
            "4",
            "--rev",
            "v2",
            "--cwd",
            dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        mut_out.status.success(),
        "observe --witness-mutate failed: {}",
        String::from_utf8_lossy(&mut_out.stderr)
    );

    // 3. Compact with --keep-tail 1: must archive ONLY the superseded Green (v1),
    // retaining latest Green (v2) AND latest Red mutation witness so check stays 100% green!
    let cmp_out = Command::new(praxis_bin())
        .args([
            "obs",
            "compact",
            px_path.to_str().unwrap(),
            "--keep-tail",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        cmp_out.status.success(),
        "obs compact failed: {}",
        String::from_utf8_lossy(&cmp_out.stderr)
    );
    let cmp_stdout = String::from_utf8_lossy(&cmp_out.stdout);
    assert!(
        cmp_stdout.contains("\"archived_records\":1") || cmp_stdout.contains("\"archived_records\": 1"),
        "expected exactly 1 superseded record archived, got: {cmp_stdout}"
    );
    assert!(
        cmp_stdout.contains("\"retained_records\":2") || cmp_stdout.contains("\"retained_records\": 2"),
        "expected latest Green + latest Red retained (2 records), got: {cmp_stdout}"
    );

    // 4. Compact again with --keep-tail 1: must archive 0 records (both remaining are active)
    let cmp_out2 = Command::new(praxis_bin())
        .args([
            "obs",
            "compact",
            px_path.to_str().unwrap(),
            "--keep-tail",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(cmp_out2.status.success());
    let cmp_stdout2 = String::from_utf8_lossy(&cmp_out2.stdout);
    assert!(
        cmp_stdout2.contains("\"archived_records\":0") || cmp_stdout2.contains("\"archived_records\": 0"),
        "second compact must not drop active Green or Red: {cmp_stdout2}"
    );

    // 5. Full check with strict observation & mutation flags must STILL pass!
    let chk = Command::new(praxis_bin())
        .args([
            "check",
            px_path.to_str().unwrap(),
            "--require-obs-log",
            "--require-seen-red",
            "--require-mutation-witness",
        ])
        .output()
        .unwrap();
    assert!(
        chk.status.success(),
        "check failed after obs compact: stdout={} stderr={}",
        String::from_utf8_lossy(&chk.stdout),
        String::from_utf8_lossy(&chk.stderr)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn bug2_onboard_src_python_fan_in_prod_hotspots_and_zero_jargon_draft() {
    let dir = unique_tmp_dir("bug2_onboard");
    fs::create_dir_all(dir.join("src/pkg/domain")).unwrap();
    fs::create_dir_all(dir.join("tests")).unwrap();

    fs::write(dir.join("src/pkg/__init__.py"), "").unwrap();
    fs::write(dir.join("src/pkg/domain/__init__.py"), "").unwrap();
    fs::write(
        dir.join("src/pkg/domain/argument.py"),
        "def build_argument(x):\n    return x + 1\n",
    )
    .unwrap();
    fs::write(
        dir.join("src/pkg/service_a.py"),
        "from pkg.domain.argument import build_argument\ndef run_a():\n    return build_argument(1)\n",
    )
    .unwrap();
    fs::write(
        dir.join("src/pkg/service_b.py"),
        "import pkg.domain.argument\ndef run_b():\n    return pkg.domain.argument.build_argument(2)\n",
    )
    .unwrap();
    // Create an oversized test file (>700 lines) that previously dominated naive hotspot selection
    let mut big_test = String::from("from pkg.domain.argument import build_argument\n");
    for idx in 0..720 {
        big_test.push_str(&format!(
            "def test_case_{idx}():\n    assert build_argument({idx}) == {}\n",
            idx + 1
        ));
    }
    fs::write(dir.join("tests/test_huge_suite.py"), big_test).unwrap();

    let draft_px = dir.join("starter.px");
    let out = Command::new(praxis_bin())
        .args([
            "onboard",
            "--dir",
            dir.to_str().unwrap(),
            "--top",
            "3",
            "--out",
            draft_px.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "onboard failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json = String::from_utf8_lossy(&out.stdout);
    // Verify real non-zero fan_in on src/pkg/domain/argument.py
    assert!(
        json.contains("src/pkg/domain/argument.py") && json.contains("\"fan_in\": 3"),
        "expected src/pkg/domain/argument.py with fan_in=3 in hotspots: {json}"
    );
    // Verify test file is NOT preferred over production modules in top-3 selected hotspots
    assert!(
        !json.contains("tests/test_huge_suite.py"),
        "production files should fill top-3 hotspots before test files: {json}"
    );

    // Verify generated starter .px passes `praxis check --strict-jargon` with ZERO leaks!
    let chk = Command::new(praxis_bin())
        .args([
            "check",
            draft_px.to_str().unwrap(),
            "--strict-jargon",
        ])
        .output()
        .unwrap();
    assert!(
        chk.status.success(),
        "generated onboard draft leaked jargon or failed check!\nstdout={}\nstderr={}\ndraft=\n{}",
        String::from_utf8_lossy(&chk.stdout),
        String::from_utf8_lossy(&chk.stderr),
        fs::read_to_string(&draft_px).unwrap_or_default()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn bug3_and_bug4_advise_skips_test_noise_and_impact_ignores_praxis_runtime_artifacts() {
    let dir = unique_tmp_dir("bug34_advise_impact");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::create_dir_all(dir.join("tests")).unwrap();
    fs::write(dir.join("src/engine.py"), "def compute(v):\n    return v * 2\n").unwrap();

    let mut huge_test = String::from("from src.engine import compute\n");
    for idx in 0..600 {
        huge_test.push_str(&format!(
            "def test_n_{idx}():\n    assert compute({idx}) == {}\n",
            idx * 2
        ));
    }
    fs::write(dir.join("tests/test_monolith.py"), &huge_test).unwrap();

    let px_path = dir.join("praxis.px");
    let px = r#"
tobe t_eng "核心计算保持稳定" by=owner
relation r_eng "核心计算行为保持一致" { under=t_eng, cancel="计算输出出现错误", source="owner" }
subject s_eng { kind=cases, run="python3 -c 'print(1)'", scope="src/engine.py" }
claim c_eng for r_eng { modality=cases, subject=s_eng, outcome=green, rev="v1" }
"#;
    fs::write(&px_path, px).unwrap();
    git_init_and_commit(&dir, "initial commit");

    // Create 4 co-change commits between src/engine.py and tests/test_monolith.py
    for step in 1..=4 {
        fs::write(
            dir.join("src/engine.py"),
            format!("def compute(v):\n    # rev {step}\n    return v * 2\n"),
        )
        .unwrap();
        let mut t2 = huge_test.clone();
        t2.push_str(&format!("# rev {step}\n"));
        fs::write(dir.join("tests/test_monolith.py"), t2).unwrap();
        git_init_and_commit(&dir, &format!("cochange {step}"));
    }

    // Bug 3: advise must NOT emit A2_SPLIT_GOD_MODULE or A7_CONSOLIDATE_HIGH_COCHANGE for tests/test_monolith.py
    let adv = Command::new(praxis_bin())
        .args([
            "advise",
            px_path.to_str().unwrap(),
            "--root",
            dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        adv.status.success(),
        "advise failed: {}",
        String::from_utf8_lossy(&adv.stderr)
    );
    let adv_json = String::from_utf8_lossy(&adv.stdout);
    assert!(
        !adv_json.contains("tests/test_monolith.py"),
        "advise A2/A7 should not flag test files as production god modules or co-change bloat: {adv_json}"
    );

    // Bug 4: create runtime .praxis/ artifacts & .obs.jsonl & .pins in working tree
    fs::create_dir_all(dir.join(".praxis/slots/without-holes")).unwrap();
    fs::write(
        dir.join(".praxis/slots/without-holes/praxis.px.obs.jsonl"),
        "{}\n",
    )
    .unwrap();
    fs::write(dir.join("praxis.px.pins"), "version = 1\n").unwrap();
    fs::write(dir.join("praxis.px.obs.jsonl"), "{}\n").unwrap();

    let imp = Command::new(praxis_bin())
        .args([
            "impact",
            px_path.to_str().unwrap(),
            "--base",
            "HEAD",
            "--root",
            dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        imp.status.success(),
        "impact failed: {}",
        String::from_utf8_lossy(&imp.stderr)
    );
    let imp_json = String::from_utf8_lossy(&imp.stdout);
    assert!(
        !imp_json.contains(".praxis/") && !imp_json.contains(".obs.jsonl") && !imp_json.contains(".pins"),
        "impact must exclude Praxis runtime artifacts from git changed files: {imp_json}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn bug5_and_layer1_unified_handback_and_explain_kpi_parity_and_upward_cracks() {
    let dir = unique_tmp_dir("bug5_layer1");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::create_dir_all(dir.join("tests")).unwrap();

    // Source file with multiple operators so mutation testing leaves at least 1 survivor
    // (the test only asserts return > 0, so boundary mutants survive!).
    fs::write(
        dir.join("src/pricing.py"),
        "def calc_fee(amount):\n    if amount > 100:\n        return amount + 5\n    return amount + 1\n",
    )
    .unwrap();
    fs::write(
        dir.join("src/untracked_prod.py"),
        "def helper():\n    return 42\n",
    )
    .unwrap();
    fs::write(
        dir.join("tests/test_pricing.py"),
        "import sys\nsys.path.insert(0, 'src')\nfrom pricing import calc_fee\nassert calc_fee(10) == 11\nprint('1 passed')\n",
    )
    .unwrap();
    fs::write(
        dir.join("tests/test_extra_uncovered.py"),
        "def test_noop():\n    assert True\n",
    )
    .unwrap();

    let px_path = dir.join("praxis.px");
    let px = r#"
have pricing_feed

world w_hi {
  mode=strict,
  tier=high
}

world w_lo {
  mode=relaxed,
  tier=low
}

observe obs_a mode=strict source="feed_A"
observe obs_b mode=relaxed source="feed_B"

use u_policy ask tier needs pricing_feed

tobe t_price "计费规则稳定准确" by=owner
relation r_price "常规交易费用计算不出错" { under=t_price, cancel="收费结果出现偏差", source="owner" }
subject s_price { kind=cases, run="python3 tests/test_pricing.py", scope="src/pricing.py" }
claim c_price for r_price { modality=cases, subject=s_price, outcome=green, rev="v1" }
"#;
    fs::write(&px_path, px).unwrap();

    // Observe Green + Mutation Witness
    let obs_g = Command::new(praxis_bin())
        .args([
            "observe",
            px_path.to_str().unwrap(),
            "--subject",
            "s_price",
            "--sync-claims",
            "--rev",
            "v1",
            "--cwd",
            dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        obs_g.status.success(),
        "observe green failed: {}",
        String::from_utf8_lossy(&obs_g.stderr)
    );

    let obs_m = Command::new(praxis_bin())
        .args([
            "observe",
            px_path.to_str().unwrap(),
            "--subject",
            "s_price",
            "--sync-claims",
            "--witness-mutate",
            "--max-mutants",
            "8",
            "--rev",
            "v1",
            "--cwd",
            dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        obs_m.status.success(),
        "observe mutate failed: {}",
        String::from_utf8_lossy(&obs_m.stderr)
    );

    // Generate explain HTML and handback HTML
    let explain_html_path = dir.join("explain.html");
    let exp_out = Command::new(praxis_bin())
        .args([
            "explain",
            px_path.to_str().unwrap(),
            "--root",
            dir.to_str().unwrap(),
            "--format",
            "html",
            "--out",
            explain_html_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        exp_out.status.success(),
        "explain html failed: {}",
        String::from_utf8_lossy(&exp_out.stderr)
    );
    let explain_html = fs::read_to_string(&explain_html_path).unwrap();

    // Bug 5 checks on explain HTML:
    // 1. Headline count matches handback (1/1 held, NOT 0/1)
    assert!(
        explain_html.contains("1/1"),
        "explain HTML must count bounded/test-held relations in headline 1/1"
    );
    // 2. Unused GPU/numerical KPI card is hidden when 0 GPU/numerical guards declared
    assert!(
        !explain_html.contains("GPU 设备红线"),
        "explain HTML must hide unused GPU 设备红线 KPI when zero hardware guards are declared"
    );
    // 3. Binding graph SVG is tucked inside collapsible <details>
    assert!(
        explain_html.contains("<details>") && explain_html.contains("契约绑定拓扑图"),
        "explain HTML must wrap SVG binding graph inside collapsible details"
    );

    let handback_html_path = dir.join("handback.html");
    let hb_out = Command::new(praxis_bin())
        .args([
            "handback",
            px_path.to_str().unwrap(),
            "--root",
            dir.to_str().unwrap(),
            "--format",
            "html",
            "--out",
            handback_html_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        hb_out.status.success(),
        "handback html failed: {}",
        String::from_utf8_lossy(&hb_out.stderr)
    );
    let hb_html = fs::read_to_string(&handback_html_path).unwrap();

    // Layer 1 & Layer 2 upward surfacing checks on handback HTML:
    assert!(
        hb_html.contains("变异杀伤") && hb_html.contains("逃逸"),
        "handback HTML must surface mutation witness kill ratio & surviving cracks upward"
    );
    assert!(
        hb_html.contains("src/untracked_prod.py"),
        "handback HTML must surface uncovered production blindspots upward"
    );
    assert!(
        hb_html.contains("可能性空间裁决与最小分辨探针"),
        "handback HTML must surface live eval/inquire possibility-space verdicts (MUS/MCS conflict)"
    );
    assert!(
        hb_html.contains("u_policy") && hb_html.contains("证据冲突 CONFLICT"),
        "handback HTML must surface u_policy conflict verdict"
    );
    assert!(
        !hb_html.contains("GPU 算力 / 数值红线"),
        "handback HTML must hide unused GPU KPI when zero hardware guards exist"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn layer3a_zero_ceremony_survey_and_layer2_historicity_cli_commands() {
    let dir = unique_tmp_dir("survey_historicity");
    fs::create_dir_all(dir.join("src/core")).unwrap();
    fs::create_dir_all(dir.join("src/api")).unwrap();
    fs::create_dir_all(dir.join("tests")).unwrap();

    fs::write(
        dir.join("src/core/model.py"),
        "def score(x):\n    return x * 10\n",
    )
    .unwrap();
    fs::write(
        dir.join("src/api/handler.py"),
        "from core.model import score\ndef handle(x):\n    return score(x)\n",
    )
    .unwrap();
    fs::write(
        dir.join("tests/test_handler.py"),
        "from api.handler import handle\ndef test_ok():\n    assert handle(2) == 20\n",
    )
    .unwrap();
    git_init_and_commit(&dir, "base");

    // Modify src/core/model.py so survey shows working-tree change & blast radius
    fs::write(
        dir.join("src/core/model.py"),
        "def score(x):\n    return x * 12\n",
    )
    .unwrap();

    // 1. Zero-ceremony `praxis survey` with NO .px file anywhere!
    let srv_text = Command::new(praxis_bin())
        .args(["survey", "--dir", dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        srv_text.status.success(),
        "praxis survey text failed: {}",
        String::from_utf8_lossy(&srv_text.stderr)
    );
    let srv_stdout = String::from_utf8_lossy(&srv_text.stdout);
    assert!(
        srv_stdout.contains("src/core") && srv_stdout.contains("src/core/model.py"),
        "survey text should show production subsystems and changed file: {srv_stdout}"
    );

    let srv_html_path = dir.join("survey.html");
    let srv_html_out = Command::new(praxis_bin())
        .args([
            "survey",
            "--dir",
            dir.to_str().unwrap(),
            "--format",
            "html",
            "--out",
            srv_html_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(srv_html_out.status.success());
    let srv_html = fs::read_to_string(&srv_html_path).unwrap();
    assert!(srv_html.contains("<!DOCTYPE html>") && srv_html.contains("src/core/model.py"));

    let srv_json = Command::new(praxis_bin())
        .args(["survey", "--dir", dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(srv_json.status.success());
    let srv_json_str = String::from_utf8_lossy(&srv_json.stdout);
    assert!(
        srv_json_str.contains("\"prod_files\":2") && srv_json_str.contains("\"test_files\":1"),
        "survey json should accurately split prod vs test files: {srv_json_str}"
    );

    // 2. Append-only historicity commands: record-broke, change-tobe, commit
    // Must NEVER auto-repin .pins!
    let px_path = dir.join("praxis.px");
    let px = r#"
tobe t_score "评分结果稳定可靠" by=owner
relation r_score "评分逻辑保持一致" { under=t_score, cancel="评分输出发生偏移", source="owner" }
subject s_score { kind=cases, run="python3 -c 'print(1)'", scope="src/core/model.py" }
claim c_score for r_score { modality=cases, subject=s_score, outcome=green, rev="v1" }
"#;
    fs::write(&px_path, px).unwrap();

    // Pin initial contract
    let pin_out = Command::new(praxis_bin())
        .args(["pin", px_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        pin_out.status.success(),
        "pin failed: {}",
        String::from_utf8_lossy(&pin_out.stderr)
    );
    let pins_path = dir.join("praxis.px.pins");
    let pins_before = fs::read_to_string(&pins_path).unwrap();

    // Record broke
    let brk = Command::new(praxis_bin())
        .args([
            "record-broke",
            px_path.to_str().unwrap(),
            "--relation",
            "r_score",
            "--by",
            "owner",
            "--what",
            "线上极端输入导致评分翻倍",
            "--at",
            "2026-06-01",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        brk.status.success(),
        "record-broke failed: {}",
        String::from_utf8_lossy(&brk.stderr)
    );
    assert!(String::from_utf8_lossy(&brk.stdout).contains("\"pins_modified\":false"));

    // Change tobe
    let chg = Command::new(praxis_bin())
        .args([
            "change-tobe",
            px_path.to_str().unwrap(),
            "--tobe",
            "t_score",
            "--by",
            "owner",
            "--text",
            "评分结果在极端输入下也保持有界",
            "--because",
            "线上出现极端值溢出反馈",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        chg.status.success(),
        "change-tobe failed: {}",
        String::from_utf8_lossy(&chg.stderr)
    );
    assert!(String::from_utf8_lossy(&chg.stdout).contains("\"pins_modified\":false"));

    // Commit
    let cmt = Command::new(praxis_bin())
        .args([
            "commit",
            px_path.to_str().unwrap(),
            "--on",
            "t_score",
            "--by",
            "owner",
            "--note",
            "人工核验新边界合用",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        cmt.status.success(),
        "commit failed: {}",
        String::from_utf8_lossy(&cmt.stderr)
    );
    assert!(String::from_utf8_lossy(&cmt.stdout).contains("\"pins_modified\":false"));

    // Assert .pins was NEVER modified!
    let pins_after = fs::read_to_string(&pins_path).unwrap();
    assert_eq!(
        pins_before, pins_after,
        "historicity commands must NEVER silently auto-repin .pins"
    );

    // Assert handback HTML surfaces all three historicity events!
    let hb_path = dir.join("handback_hist.html");
    let hb = Command::new(praxis_bin())
        .args([
            "handback",
            px_path.to_str().unwrap(),
            "--allow-spec-edit",
            "--root",
            dir.to_str().unwrap(),
            "--format",
            "html",
            "--out",
            hb_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        hb.status.success(),
        "handback after historicity events failed: {}",
        String::from_utf8_lossy(&hb.stderr)
    );
    let hb_html = fs::read_to_string(&hb_path).unwrap();
    assert!(
        hb_html.contains("线上极端输入导致评分翻倍")
            && hb_html.contains("线上出现极端值溢出反馈")
            && hb_html.contains("人工核验新边界合用"),
        "handback HTML must surface broke, tobe changed, and commit historicity trail"
    );

    let _ = fs::remove_dir_all(&dir);
}
