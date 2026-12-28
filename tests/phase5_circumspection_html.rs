//! Integration tests for layered multi-pillar circumspection handback, `The Net` pillar
//! conservation + spotlight invariants, offline interactive HTML audit rendering, and
//! workspace crate-root disambiguation in `praxis vet`.

use praxis::render::{render_handback_html, render_handback_verified, verify_handback_net};
use praxis::vet::vet_program_deep_pure;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn praxis_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_praxis"))
}

#[test]
fn multi_pillar_circumspection_folding_net_conservation_and_spotlight() {
    let doc = r#"
tobe g_a "核心核验引擎保持小而洁净" by=owner
tobe g_b "防作弊与防假绿防线持续有效" by=owner
tobe g_c "真实世界闭环与缺口诚实披露" by=owner

relation r_a1 "零外部依赖且离线秒级编译" { under=g_a, cancel="引入外部依赖破坏离线复核", source="owner" }
relation r_a2 "核心逻辑无不安全代码" { under=g_a, cancel="内存安全失守", source="owner" }
relation r_a3 "外围改动不污染核心" { under=g_a, cancel="外围依赖倒灌核心", source="owner" }
relation r_b1 "空跑脚本不能冒充保住" { under=g_b, cancel="空壳命令可骗过门禁", source="owner" }
relation r_b2 "坏环境报错不能冒充拦截" { under=g_b, cancel="坏环境报错当门禁", source="owner" }
relation r_b3 "局部样例不能越界冒充必然" { under=g_b, cancel="局部充普遍", source="owner" }
relation r_b4 "曾破损项恢复后仍保留历史提醒" { under=g_b, cancel="历史破损被悄悄抹平", source="owner" }
relation r_c1 "受控实验数据可复现" { under=g_c, cancel="防线无实证支撑", source="owner" }
relation r_c2 "真人盲评显著降低虚假把握率" { under=g_c, cancel="未能真正帮助委托人", source="owner" }

subject s_ok { kind=cases, run="test 1 -eq 1" }

claim c_a1 for r_a1 { modality=cases, subject=s_ok, outcome=green, rev="v1" }
claim c_a2 for r_a2 { modality=cases, subject=s_ok, outcome=green, rev="v1" }
claim c_a3 for r_a3 { modality=cases, subject=s_ok, outcome=green, rev="v1" }
claim c_b1 for r_b1 { modality=cases, subject=s_ok, outcome=green, rev="v1" }
claim c_b2 for r_b2 { modality=cases, subject=s_ok, outcome=green, rev="v1" }
claim c_b3 for r_b3 { modality=cases, subject=s_ok, outcome=green, rev="v1" }
claim c_b4_old for r_b4 { modality=cases, subject=s_ok, outcome=green, rev="v1" }
broke bk_b4 on r_b4 "灰度环境曾漏放异常输入" by=owner
claim c_b4_new for r_b4 { modality=cases, subject=s_ok, outcome=green, rev="v2" }
claim c_c1 for r_c1 { modality=cases, subject=s_ok, outcome=green, rev="v1" }
claim c_c2 for r_c2 { modality=sorry, verdict=sorry, detail="待真实盲评" }

ask a_next "下一步盲评优先选哪类真实任务？" {
    under=g_c,
    relation=r_c2,
    options="后端改动 | 科研分析",
    why="涉及业务方向，只能由人定"
}
"#;
    let (prog, hist, report) = praxis::load_and_verify(doc, None).unwrap();
    assert!(report.is_valid(), "hard violations: {:?}", report.hard_violations);

    // 1. Default multi-pillar folded mode: compact overview + spotlight ever_broke + attention + ask.
    let (folded, net_ok) = render_handback_verified(&prog, &hist, &report, false);
    assert!(net_ok.ok, "folded handback must pass The Net: {:?}", net_ok.mismatches);
    assert!(folded.contains("围绕3 项核心支柱") || folded.contains("围绕 3 项核心支柱") || folded.contains("3 项核心支柱"));
    assert!(folded.contains("各支柱保住概览（按支柱折叠，共 8/9 条已保住）"));
    assert!(folded.contains("[支柱已全保住 3/3] 核心核验引擎保持小而洁净"));
    assert!(folded.contains("[支柱已全保住 4/4] 防作弊与防假绿防线持续有效"));
    assert!(folded.contains("[支柱尚有缺口 1/2] 真实世界闭环与缺口诚实披露"));
    // Non-held gap is NEVER folded.
    assert!(folded.contains("[尚未核验/留白] 真人盲评显著降低虚假把握率"));
    // Historically broken held relation is NEVER silently folded.
    assert!(folded.contains("曾破损项恢复后仍保留历史提醒") && folded.contains("历史曾破损"));
    // Clean held relations are folded away from default one-screen view.
    assert!(!folded.contains("- [已保住] 零外部依赖且离线秒级编译"));

    // 2. Tampering a pillar count (3/3 -> 2/3) MUST be caught by The Net.
    let tampered_pillar = folded.replace("[支柱已全保住 3/3]", "[支柱已全保住 2/3]");
    let net_tamper = verify_handback_net(&prog, &report, &tampered_pillar);
    assert!(!net_tamper.ok, "The Net must reject forged pillar count");

    // 3. Silently hiding the `ever_broke` spotlight line MUST be caught by The Net.
    let dropped_spotlight: String = folded
        .lines()
        .filter(|l| !l.contains("曾破损项恢复后仍保留历史提醒"))
        .collect::<Vec<_>>()
        .join("\n");
    let net_spot = verify_handback_net(&prog, &report, &dropped_spotlight);
    assert!(!net_spot.ok, "The Net must reject silently folded ever_broke relation");

    // 4. `--full` expands every single held item under pillar headers and passes The Net.
    let (expanded, net_full) = render_handback_verified(&prog, &hist, &report, true);
    assert!(net_full.ok, "full handback must pass The Net: {:?}", net_full.mismatches);
    assert!(expanded.contains("- [已保住] 零外部依赖且离线秒级编译"));
    assert!(expanded.contains("【支柱：3/3 已保住】核心核验引擎保持小而洁净"));

    // 5. Offline HTML view renders cleanly with SVG diagram, zero external CDNs, and proper escaping.
    let html = render_handback_html(&prog, &hist, &report, None);
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("<svg "));
    assert!(html.contains("核心核验引擎保持小而洁净"));
    assert!(html.contains("真人盲评显著降低虚假把握率"));
    assert!(html.contains("下一步盲评优先选哪类真实任务？"));
    assert!(!html.contains("https://cdn") && !html.contains("http://cdn"));
}

#[test]
fn cli_handback_html_output_and_vet_crate_disambiguation() {
    let dir = std::env::temp_dir().join(format!(
        "praxis_html_vet_test_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("crates/praxis-kernel/src")).unwrap();
    fs::create_dir_all(dir.join("crates/praxis-core/src")).unwrap();
    fs::create_dir_all(dir.join("src")).unwrap();

    fs::write(dir.join("crates/praxis-kernel/src/lib.rs"), "pub mod praxis;\n").unwrap();
    fs::write(dir.join("crates/praxis-kernel/src/praxis.rs"), "pub fn verify() {}\n").unwrap();
    fs::write(
        dir.join("crates/praxis-core/src/main.rs"),
        "use praxis_kernel::praxis::verify;\nfn main() { verify(); }\n",
    )
    .unwrap();
    fs::write(dir.join("src/lib.rs"), "pub mod praxis;\n").unwrap();
    fs::write(dir.join("src/praxis.rs"), "pub fn cli_helper() {}\n").unwrap();

    let px = r#"
tobe g_iso "核心层与外围命令行严格单向隔离" by=owner
forbids f_core_no_cli "独立复核器禁止依赖外围命令行实现" {
    from="crates/praxis-core/**",
    to="src/**"
}
relation r_iso "核心与复核器均不反向引用命令行代码" {
    under=g_iso,
    cancel="外围改动会污染独立复核器",
    source="owner"
}
subject s_iso {
    kind=cases,
    scope=["crates/praxis-kernel/src/lib.rs", "crates/praxis-kernel/src/praxis.rs", "crates/praxis-core/src/main.rs", "src/lib.rs", "src/praxis.rs"],
    run="test 1 -eq 1"
}
claim c_iso for r_iso { modality=cases, subject=s_iso, outcome=green, rev="v1" }
"#;
    let px_path = dir.join("praxis.px");
    fs::write(&px_path, px).unwrap();

    // Pure vet check: `use praxis_kernel::praxis::verify;` in `crates/praxis-core/src/main.rs`
    // MUST resolve to `crates/praxis-kernel/src/praxis.rs`, NOT false-positive on `src/praxis.rs`.
    let (prog, hist) = praxis::load(px).unwrap();
    let repo_sources: BTreeSet<String> = [
        "crates/praxis-kernel/src/lib.rs",
        "crates/praxis-kernel/src/praxis.rs",
        "crates/praxis-core/src/main.rs",
        "src/lib.rs",
        "src/praxis.rs",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let mut scope_map = BTreeMap::new();
    scope_map.insert("s_iso".to_string(), repo_sources.clone());
    let mut contents = BTreeMap::new();
    for rel in &repo_sources {
        contents.insert(rel.clone(), fs::read_to_string(dir.join(rel)).unwrap());
    }
    let vrep = vet_program_deep_pure(
        &prog,
        &hist,
        &repo_sources,
        &scope_map,
        &BTreeMap::new(),
        None,
        &contents,
        &[],
    );
    assert!(
        vrep.forbid_violations.is_empty(),
        "must not false-positive cross-crate import onto root src/: {:?}",
        vrep.forbid_violations
    );
    assert_eq!(vrep.scope_coverage_pct, 100);

    // CLI `--format html --out` end-to-end check.
    let out_html = dir.join("audit_view.html");
    let out = Command::new(praxis_bin())
        .args([
            "handback",
            px_path.to_str().unwrap(),
            "--format",
            "html",
            "--out",
            out_html.to_str().unwrap(),
            "--root",
            dir.to_str().unwrap(),
        ])
        .output()
        .expect("run praxis handback --format html");
    assert!(
        out.status.success(),
        "handback --format html failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let html_body = fs::read_to_string(&out_html).expect("read generated html");
    assert!(html_body.contains("forbids 隔离规则"));
    assert!(html_body.contains("隔离正常 (0 违规)"));
    assert!(html_body.contains("100%"));

    let _ = fs::remove_dir_all(&dir);
}
