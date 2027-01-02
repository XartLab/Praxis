//! Pure zero-I/O, zero-recursion post-hoc repository projection (`praxis survey`).
//!
//! Layer 3A Front Door (THEORY.md §5 / 4-Layer Repositioning):
//! Projects a codebase's living reality *before* any `.px` contract is authored:
//! - Production vs. test structure and subsystem map (module skeleton & dependency flow)
//! - Top production hotspots (real fan-in, git churn, size) excluding test noise
//! - Immediate blast radius for current working-tree / git-base changes
//! - High-signal production architectural hazards (oversized hubs, cross-subsystem co-change)
//! - Optional 3-5 item zero-jargon Domain Core starter contract tucked for when the owner chooses to pin guards.

use crate::onboard::{
    compute_onboard_from_inputs, is_test_or_fixture_path, FileRiskScore, OnboardFileInput,
};
use crate::vet::ImportEdge;
use praxis_kernel::ir::escape_str;
use std::collections::{BTreeMap, BTreeSet};

/// High-level summary of one production subsystem (directory cluster).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubsystemSummary {
    pub name: String,
    pub file_count: usize,
    pub total_loc: usize,
    pub total_churn: usize,
    pub inbound_edges: usize,
    pub outbound_edges: usize,
    pub key_module: String,
    pub key_module_fan_in: usize,
}

/// High-signal production architectural hazard surfaced without needing a `.px` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurveyHazard {
    pub kind: &'static str,
    pub severity: &'static str,
    pub target: String,
    pub summary: String,
    pub detail: String,
}

/// Complete deterministic zero-ceremony repository circumspection report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurveyReport {
    pub project_name: String,
    pub total_files: usize,
    pub prod_files: usize,
    pub test_files: usize,
    pub total_prod_loc: usize,
    pub total_test_loc: usize,
    pub total_import_edges: usize,
    pub subsystems: Vec<SubsystemSummary>,
    pub top_prod_hotspots: Vec<FileRiskScore>,
    pub changed_files: Vec<String>,
    pub impacted_callers: Vec<String>,
    pub arch_hazards: Vec<SurveyHazard>,
    pub starter_px: String,
}

fn subsystem_key(path: &str) -> String {
    let norm = path.replace('\\', "/");
    let trimmed = norm.trim_start_matches("./");
    let segs: Vec<&str> = trimmed.split('/').collect();
    if segs.len() <= 1 {
        return "(root)".to_string();
    }
    if segs[0] == "src" && segs.len() >= 4 {
        return format!("{}/{}/{}", segs[0], segs[1], segs[2]);
    }
    if segs[0] == "crates" && segs.len() >= 3 {
        return format!("{}/{}", segs[0], segs[1]);
    }
    if segs.len() >= 3 {
        format!("{}/{}", segs[0], segs[1])
    } else {
        segs[0].to_string()
    }
}

/// Pure zero-I/O repository circumspection projection requiring zero `.px` upfront.
pub fn build_survey_pure(
    project_name: &str,
    inputs: &[OnboardFileInput],
    import_graph: &BTreeMap<String, Vec<ImportEdge>>,
    git_churn: &BTreeMap<String, usize>,
    cochange_history: &[Vec<String>],
    changed_files: &[String],
    top_n: usize,
) -> SurveyReport {
    let starter_top = top_n.clamp(1, 5);
    let onboard_rep = compute_onboard_from_inputs(inputs, git_churn, starter_top, project_name);

    let known_prod: BTreeSet<&str> = inputs
        .iter()
        .map(|f| f.path.as_str())
        .filter(|p| !is_test_or_fixture_path(p))
        .collect();
    let mut loc_map: BTreeMap<&str, usize> = BTreeMap::new();
    let mut prod_files = 0usize;
    let mut test_files = 0usize;
    let mut total_prod_loc = 0usize;
    let mut total_test_loc = 0usize;

    for inp in inputs {
        loc_map.insert(inp.path.as_str(), inp.line_count);
        if is_test_or_fixture_path(&inp.path) {
            test_files += 1;
            total_test_loc = total_test_loc.saturating_add(inp.line_count);
        } else {
            prod_files += 1;
            total_prod_loc = total_prod_loc.saturating_add(inp.line_count);
        }
    }

    // Build unified production adjacency from both import_graph and OnboardFileInput hints.
    let mut out_adj: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut in_adj: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for inp in inputs {
        if !known_prod.contains(inp.path.as_str()) {
            continue;
        }
        let src = inp.path.as_str();
        for dst in &inp.local_imports {
            if known_prod.contains(dst.as_str()) && dst != src {
                out_adj.entry(src).or_default().insert(dst.as_str());
                in_adj.entry(dst.as_str()).or_default().insert(src);
            }
        }
        if let Some(edges) = import_graph.get(&inp.path) {
            for e in edges {
                if known_prod.contains(e.target.as_str()) && e.target != src {
                    out_adj.entry(src).or_default().insert(e.target.as_str());
                    in_adj.entry(e.target.as_str()).or_default().insert(src);
                }
            }
        }
    }

    let total_import_edges: usize = out_adj.values().map(|s| s.len()).sum();

    // Aggregate production subsystems.
    let mut sub_files: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for &p in &known_prod {
        sub_files.entry(subsystem_key(p)).or_default().push(p);
    }

    let mut subsystems: Vec<SubsystemSummary> = Vec::new();
    for (sub_name, files) in &sub_files {
        let sub_set: BTreeSet<&str> = files.iter().copied().collect();
        let mut sub_loc = 0usize;
        let mut sub_churn = 0usize;
        let mut inbound = 0usize;
        let mut outbound = 0usize;
        let mut best_mod = files.first().copied().unwrap_or("").to_string();
        let mut best_fin = 0usize;
        let mut best_loc = 0usize;

        for &f in files {
            let l = loc_map.get(f).copied().unwrap_or(0);
            sub_loc = sub_loc.saturating_add(l);
            sub_churn = sub_churn.saturating_add(git_churn.get(f).copied().unwrap_or(0));
            let fin_all = in_adj.get(f).map(|s| s.len()).unwrap_or(0);
            if let Some(callers) = in_adj.get(f) {
                for &c in callers {
                    if !sub_set.contains(c) {
                        inbound += 1;
                    }
                }
            }
            if let Some(callees) = out_adj.get(f) {
                for &t in callees {
                    if !sub_set.contains(t) {
                        outbound += 1;
                    }
                }
            }
            if fin_all > best_fin || (fin_all == best_fin && l > best_loc) {
                best_fin = fin_all;
                best_loc = l;
                best_mod = f.to_string();
            }
        }
        subsystems.push(SubsystemSummary {
            name: sub_name.clone(),
            file_count: files.len(),
            total_loc: sub_loc,
            total_churn: sub_churn,
            inbound_edges: inbound,
            outbound_edges: outbound,
            key_module: best_mod,
            key_module_fan_in: best_fin,
        });
    }
    subsystems.sort_by(|a, b| {
        b.inbound_edges
            .cmp(&a.inbound_edges)
            .then_with(|| b.total_loc.cmp(&a.total_loc))
            .then_with(|| a.name.cmp(&b.name))
    });

    // Top production hotspots (top_n).
    let top_prod_hotspots: Vec<FileRiskScore> = onboard_rep
        .scored_files
        .iter()
        .filter(|f| !is_test_or_fixture_path(&f.path))
        .take(top_n.max(1))
        .cloned()
        .collect();

    // Immediate blast radius for changed files (direct & 2-hop production callers).
    let changed_set: BTreeSet<&str> = changed_files.iter().map(|s| s.as_str()).collect();
    let mut impacted: BTreeSet<String> = BTreeSet::new();
    let mut frontier: Vec<&str> = changed_files
        .iter()
        .map(|s| s.as_str())
        .filter(|p| known_prod.contains(p))
        .collect();
    for _hop in 0..2 {
        let mut next_frontier = Vec::new();
        for f in frontier {
            if let Some(callers) = in_adj.get(f) {
                for &c in callers {
                    if !changed_set.contains(c) && impacted.insert(c.to_string()) {
                        next_frontier.push(c);
                    }
                }
            }
        }
        frontier = next_frontier;
    }

    // Production architectural hazards (no test noise).
    let mut arch_hazards: Vec<SurveyHazard> = Vec::new();
    for &p in &known_prod {
        let loc = loc_map.get(p).copied().unwrap_or(0);
        let fin = in_adj.get(p).map(|s| s.len()).unwrap_or(0);
        let fout = out_adj.get(p).map(|s| s.len()).unwrap_or(0);
        let deg = fin + fout;
        if loc >= 1200 || (loc >= 500 && deg >= 8) {
            arch_hazards.push(SurveyHazard {
                kind: "OVERSIZED_PROD_HUB",
                severity: if loc >= 1500 || deg >= 12 {
                    "HIGH"
                } else {
                    "MEDIUM"
                },
                target: p.to_string(),
                summary: format!("高耦合生产模块（{loc} 行，被 {fin} 处引用、依赖 {fout} 处）"),
                detail: "改动该文件容易沿依赖链大范围扩散，适合优先纳入核心守卫或按职责拆清边界。".to_string(),
            });
        }
    }

    // Cross-subsystem production co-change coupling.
    let mut file_commits: BTreeMap<&str, usize> = BTreeMap::new();
    let mut pair_counts: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for commit in cochange_history {
        if commit.len() < 2 || commit.len() > 25 {
            continue;
        }
        let prod_in_commit: Vec<&str> = commit
            .iter()
            .map(|s| s.as_str())
            .filter(|p| known_prod.contains(p))
            .collect();
        for &f in &prod_in_commit {
            *file_commits.entry(f).or_insert(0) += 1;
        }
        for i in 0..prod_in_commit.len() {
            for j in (i + 1)..prod_in_commit.len() {
                let (a, b) = if prod_in_commit[i] < prod_in_commit[j] {
                    (prod_in_commit[i], prod_in_commit[j])
                } else {
                    (prod_in_commit[j], prod_in_commit[i])
                };
                *pair_counts.entry((a, b)).or_insert(0) += 1;
            }
        }
    }
    let mut cochange_hits: Vec<(usize, usize, String, String)> = Vec::new();
    for ((a, b), cnt) in pair_counts {
        if cnt < 3 || subsystem_key(a) == subsystem_key(b) {
            continue;
        }
        let ca = file_commits.get(a).copied().unwrap_or(cnt);
        let cb = file_commits.get(b).copied().unwrap_or(cnt);
        let union = ca.saturating_add(cb).saturating_sub(cnt).max(1);
        let jaccard = (cnt * 100) / union;
        if jaccard >= 40 || cnt >= 5 {
            cochange_hits.push((cnt, jaccard, a.to_string(), b.to_string()));
        }
    }
    cochange_hits.sort_by(|x, y| y.0.cmp(&x.0).then_with(|| y.1.cmp(&x.1)));
    for (cnt, jaccard, a, b) in cochange_hits.into_iter().take(4) {
        arch_hazards.push(SurveyHazard {
            kind: "CROSS_SUBSYSTEM_COCHANGE",
            severity: if cnt >= 5 && jaccard >= 50 {
                "HIGH"
            } else {
                "MEDIUM"
            },
            target: format!("{a} ↔ {b}"),
            summary: format!("跨子系统高频联动修改（共改 {cnt} 次，Jaccard {jaccard}%）"),
            detail: "两处分属不同目录却反复同步改动，通常暗示隐式协议耦合，改动一侧时需联查另一侧。".to_string(),
        });
    }

    arch_hazards.sort_by(|a, b| {
        let ra = if a.severity == "HIGH" { 0 } else { 1 };
        let rb = if b.severity == "HIGH" { 0 } else { 1 };
        ra.cmp(&rb)
            .then_with(|| a.kind.cmp(b.kind))
            .then_with(|| a.target.cmp(&b.target))
    });

    SurveyReport {
        project_name: project_name.to_string(),
        total_files: inputs.len(),
        prod_files,
        test_files,
        total_prod_loc,
        total_test_loc,
        total_import_edges,
        subsystems,
        top_prod_hotspots,
        changed_files: changed_files.to_vec(),
        impacted_callers: impacted.into_iter().collect(),
        arch_hazards,
        starter_px: onboard_rep.generated_px,
    }
}

/// Concise human-first CLI circumspection projection (zero `.px` required).
pub fn render_survey_text(rep: &SurveyReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "=== PRAXIS 零门槛全景投影（{} · 无需预先编写 .px） ===\n",
        rep.project_name
    ));
    out.push_str(&format!(
        "代码概览：生产文件 {} 个（{} 行） · 测试/夹具 {} 个（{} 行） · 生产内部依赖 {} 条 · 子系统 {} 个\n\n",
        rep.prod_files,
        rep.total_prod_loc,
        rep.test_files,
        rep.total_test_loc,
        rep.total_import_edges,
        rep.subsystems.len()
    ));

    out.push_str("【一、生产子系统骨架（按被依赖重要度排序）】\n");
    for s in rep.subsystems.iter().take(12) {
        out.push_str(&format!(
            "  - {:<28} {:>2} 文件 | {:>5} 行 | 入度 {:>2} / 出度 {:>2} | 关键模块: {} (fan_in={})\n",
            s.name,
            s.file_count,
            s.total_loc,
            s.inbound_edges,
            s.outbound_edges,
            s.key_module,
            s.key_module_fan_in
        ));
    }

    out.push_str("\n【二、最值得人优先盯住的生产热点（已自动剔除测试文件噪音）】\n");
    for (idx, h) in rep.top_prod_hotspots.iter().enumerate() {
        out.push_str(&format!(
            "  {:>2}. [{}] {} (score={}, fan_in={}, churn={}, lines={})\n",
            idx + 1,
            h.tier.as_str(),
            h.path,
            h.risk_score,
            h.fan_in,
            h.churn,
            h.line_count
        ));
    }

    if !rep.changed_files.is_empty() {
        out.push_str(&format!(
            "\n【三、当前未提交/相对基线的改动波及面】（变动 {} 个文件，波及 {} 个上游生产调用方）\n",
            rep.changed_files.len(),
            rep.impacted_callers.len()
        ));
        for f in rep.changed_files.iter().take(10) {
            out.push_str(&format!("  * 改动: {f}\n"));
        }
        for c in rep.impacted_callers.iter().take(10) {
            out.push_str(&format!("  -> 波及生产调用方: {c}\n"));
        }
    }

    if !rep.arch_hazards.is_empty() {
        out.push_str(&format!(
            "\n【四、生产架构风险提示】（{} 项，已过滤测试套件）\n",
            rep.arch_hazards.len()
        ));
        for hz in rep.arch_hazards.iter().take(8) {
            out.push_str(&format!(
                "  [{}] {} — {}\n      {}\n",
                hz.severity, hz.target, hz.summary, hz.detail
            ));
        }
    }

    out.push_str(
        "\n下一步（完全按需）：若想只对其中 3-5 个核心热点建立长期不可回退守卫，\n\
         可运行 `praxis onboard --dir <repo> --top 5 --out praxis.px` 生成零术语起点草案。\n",
    );
    out
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Offline self-contained HTML circumspection map requiring zero `.px` upfront.
pub fn render_survey_html(rep: &SurveyReport) -> String {
    let mut html = String::with_capacity(16_384);
    html.push_str(
        r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Praxis 零门槛全景投影</title>
<style>
:root {
  --bg: #f8fafc; --surface: #ffffff; --surface-2: #f1f5f9;
  --text: #0f172a; --muted: #475569; --border: #cbd5e1;
  --accent: #4f46e5; --accent-soft: #eef2ff;
  --amber-bg: #fffbeb; --amber-bd: #f59e0b; --amber-fg: #92400e;
  --red-bg: #fef2f2; --red-bd: #ef4444; --red-fg: #991b1b;
  --green-bg: #ecfdf5; --green-bd: #10b981; --green-fg: #065f46;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0f172a; --surface: #1e293b; --surface-2: #0b1220;
    --text: #f1f5f9; --muted: #94a3b8; --border: #334155;
    --accent: #818cf8; --accent-soft: #1e1b4b;
    --amber-bg: #451a03; --amber-bd: #f59e0b; --amber-fg: #fcd34d;
    --red-bg: #450a0a; --red-bd: #ef4444; --red-fg: #fca5a5;
    --green-bg: #052e16; --green-bd: #10b981; --green-fg: #6ee7b7;
  }
}
* { box-sizing: border-box; }
body { margin: 0; padding: 24px; background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", sans-serif; line-height: 1.6; }
.wrap { max-width: 1080px; margin: 0 auto; display: flex; flex-direction: column; gap: 16px; }
.banner { padding: 18px 22px; border-radius: 12px; border: 1.5px solid var(--border); border-left: 6px solid var(--accent); background: var(--surface); }
.banner h1 { margin: 0 0 6px; font-size: 20px; }
.banner p { margin: 0; color: var(--muted); font-size: 14px; }
.kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; }
.kpi { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }
.kpi .label { font-size: 12px; color: var(--muted); }
.kpi .val { font-size: 24px; font-weight: 700; margin-top: 4px; }
.kpi .sub { font-size: 12px; color: var(--muted); margin-top: 2px; }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 18px 20px; }
.card h2 { margin: 0 0 12px; font-size: 16px; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; font-weight: 600; }
.badge-high { background: var(--red-bg); color: var(--red-fg); border: 1px solid var(--red-bd); }
.badge-med { background: var(--amber-bg); color: var(--amber-fg); border: 1px solid var(--amber-bd); }
.badge-ok { background: var(--green-bg); color: var(--green-fg); border: 1px solid var(--green-bd); }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 8px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { color: var(--muted); font-weight: 600; background: var(--surface-2); }
code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
pre { background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px; padding: 12px; overflow-x: auto; }
</style>
</head>
<body>
<div class="wrap">
"#,
    );

    html.push_str(&format!(
        "<section class=\"banner\"><h1>{} — 零门槛代码全景投影</h1><p>无需先写任何 <code>.px</code> 契约：直接从真实生产源码、依赖流向与变更历史中浮现系统骨架、核心热点与架构风险。</p></section>\n",
        escape_html(&rep.project_name)
    ));

    html.push_str(&format!(
        "<section class=\"kpis\">\
         <div class=\"kpi\"><div class=\"label\">生产代码规模</div><div class=\"val\">{} 文件</div><div class=\"sub\">{} 行生产代码（已隔离 {} 个测试文件）</div></div>\
         <div class=\"kpi\"><div class=\"label\">生产子系统 / 依赖</div><div class=\"val\">{} 个</div><div class=\"sub\">内部生产依赖边 {} 条</div></div>\
         <div class=\"kpi\"><div class=\"label\">架构风险提示</div><div class=\"val\">{}</div><div class=\"sub\">高耦合生产枢纽与跨子系统联动</div></div>\
         <div class=\"kpi\"><div class=\"label\">当前改动波及面</div><div class=\"val\">{}</div><div class=\"sub\">变动 {} 文件 → 波及 {} 上游生产模块</div></div>\
         </section>\n",
        rep.prod_files,
        rep.total_prod_loc,
        rep.test_files,
        rep.subsystems.len(),
        rep.total_import_edges,
        rep.arch_hazards.len(),
        rep.impacted_callers.len(),
        rep.changed_files.len(),
        rep.impacted_callers.len(),
    ));

    html.push_str("<section class=\"card\"><h2>一、生产子系统骨架（一眼看清系统由哪些块组成、谁被依赖最多）</h2><table><thead><tr><th>子系统</th><th>文件数</th><th>代码行数</th><th>外部入度 / 出度</th><th>最核心模块（被引用次数）</th></tr></thead><tbody>");
    for s in &rep.subsystems {
        html.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{} / {}</td><td><code>{}</code> (fan_in={})</td></tr>",
            escape_html(&s.name),
            s.file_count,
            s.total_loc,
            s.inbound_edges,
            s.outbound_edges,
            escape_html(&s.key_module),
            s.key_module_fan_in
        ));
    }
    html.push_str("</tbody></table></section>\n");

    html.push_str("<section class=\"card\"><h2>二、生产热点排序（按依赖入度、改动频次与体量；已剔除测试噪音）</h2><table><thead><tr><th>排名</th><th>等级</th><th>生产模块</th><th>被引用 (fan_in)</th><th>历史改动</th><th>代码行数</th></tr></thead><tbody>");
    for (idx, h) in rep.top_prod_hotspots.iter().enumerate() {
        let cls = if matches!(h.tier, crate::onboard::RiskTier::R4 | crate::onboard::RiskTier::R3) {
            "badge-high"
        } else {
            "badge-med"
        };
        html.push_str(&format!(
            "<tr><td>#{}</td><td><span class=\"badge {cls}\">{}</span></td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
            idx + 1,
            h.tier.as_str(),
            escape_html(&h.path),
            h.fan_in,
            h.churn,
            h.line_count
        ));
    }
    html.push_str("</tbody></table></section>\n");

    if !rep.changed_files.is_empty() || !rep.arch_hazards.is_empty() {
        html.push_str("<section class=\"card\"><h2>三、当前真实风险与改动波及面</h2>");
        if !rep.changed_files.is_empty() {
            html.push_str("<p><strong>当前变动文件：</strong>");
            for f in rep.changed_files.iter().take(12) {
                html.push_str(&format!("<code>{}</code> ", escape_html(f)));
            }
            html.push_str("</p>");
            if !rep.impacted_callers.is_empty() {
                html.push_str("<p><strong>直接/二级波及的生产调用方：</strong>");
                for c in rep.impacted_callers.iter().take(12) {
                    html.push_str(&format!("<code>{}</code> ", escape_html(c)));
                }
                html.push_str("</p>");
            }
        }
        if !rep.arch_hazards.is_empty() {
            html.push_str("<table><thead><tr><th>级别</th><th>目标</th><th>风险摘要</th><th>说明</th></tr></thead><tbody>");
            for hz in &rep.arch_hazards {
                let cls = if hz.severity == "HIGH" {
                    "badge-high"
                } else {
                    "badge-med"
                };
                html.push_str(&format!(
                    "<tr><td><span class=\"badge {cls}\">{}</span></td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
                    hz.severity,
                    escape_html(&hz.target),
                    escape_html(&hz.summary),
                    escape_html(&hz.detail)
                ));
            }
            html.push_str("</tbody></table>");
        }
        html.push_str("</section>\n");
    }

    html.push_str("<section class=\"card\"><details><summary style=\"cursor:pointer;font-weight:700;\">按需结晶：只把前几条核心热点固化为长期守卫（零术语 .px 起点草案，默认折叠）</summary><div style=\"margin-top:12px;\"><p style=\"font-size:13px;color:var(--muted);\">只有当你确认需要给核心逻辑加长期防倒退守卫时，才需要保存并审阅这份草案。</p><pre>");
    html.push_str(&escape_html(&rep.starter_px));
    html.push_str("</pre></div></details></section>\n</div></body></html>\n");
    html
}

/// Deterministic JSON rendering for `praxis survey --json`.
pub fn render_survey_json(rep: &SurveyReport) -> String {
    let subs: Vec<String> = rep
        .subsystems
        .iter()
        .map(|s| {
            format!(
                "{{\"name\":\"{}\",\"file_count\":{},\"total_loc\":{},\"total_churn\":{},\"inbound_edges\":{},\"outbound_edges\":{},\"key_module\":\"{}\",\"key_module_fan_in\":{}}}",
                escape_str(&s.name),
                s.file_count,
                s.total_loc,
                s.total_churn,
                s.inbound_edges,
                s.outbound_edges,
                escape_str(&s.key_module),
                s.key_module_fan_in
            )
        })
        .collect();
    let hotspots: Vec<String> = rep
        .top_prod_hotspots
        .iter()
        .map(|h| {
            format!(
                "{{\"path\":\"{}\",\"tier\":\"{}\",\"risk_score\":{},\"fan_in\":{},\"fan_out\":{},\"churn\":{},\"line_count\":{}}}",
                escape_str(&h.path),
                h.tier.as_str(),
                h.risk_score,
                h.fan_in,
                h.fan_out,
                h.churn,
                h.line_count
            )
        })
        .collect();
    let changed: Vec<String> = rep
        .changed_files
        .iter()
        .map(|f| format!("\"{}\"", escape_str(f)))
        .collect();
    let impacted: Vec<String> = rep
        .impacted_callers
        .iter()
        .map(|f| format!("\"{}\"", escape_str(f)))
        .collect();
    let hazards: Vec<String> = rep
        .arch_hazards
        .iter()
        .map(|hz| {
            format!(
                "{{\"kind\":\"{}\",\"severity\":\"{}\",\"target\":\"{}\",\"summary\":\"{}\",\"detail\":\"{}\"}}",
                hz.kind,
                hz.severity,
                escape_str(&hz.target),
                escape_str(&hz.summary),
                escape_str(&hz.detail)
            )
        })
        .collect();
    format!(
        "{{\"project_name\":\"{}\",\"total_files\":{},\"prod_files\":{},\"test_files\":{},\"total_prod_loc\":{},\"total_test_loc\":{},\"total_import_edges\":{},\"subsystems\":[{}],\"top_prod_hotspots\":[{}],\"changed_files\":[{}],\"impacted_callers\":[{}],\"arch_hazards\":[{}]}}",
        escape_str(&rep.project_name),
        rep.total_files,
        rep.prod_files,
        rep.test_files,
        rep.total_prod_loc,
        rep.total_test_loc,
        rep.total_import_edges,
        subs.join(","),
        hotspots.join(","),
        changed.join(","),
        impacted.join(","),
        hazards.join(",")
    )
}
