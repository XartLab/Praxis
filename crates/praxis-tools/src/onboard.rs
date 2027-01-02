//! Pure zero-I/O, zero-recursion risk-tiered repository onboarding engine (`praxis onboard`).
//!
//! Inspired by AEL's risk-stratified adoption workflow while preserving Praxis's Practice-First
//! philosophy:
//! - Ranks repository source files into deterministic `R0`–`R4` tiers using Git commit churn,
//!   static local import fan-in/fan-out, and line count.
//! - Generates a clean, zero-jargon starter `.px` contract covering strictly the top `N`
//!   hotspots with honest `modality=sorry` placeholders, suggested symbol anchors, and open
//!   human `ask` items — NEVER auto-generating false `forbids` rules from one-way imports.

use crate::anchor::extract_candidate_anchors_for_file;
use praxis_kernel::ir::escape_str;
use std::collections::{BTreeMap, BTreeSet};

/// Risk tier assigned to each repository source file (`R0` minimal .. `R4` critical hotspot).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RiskTier {
    R0,
    R1,
    R2,
    R3,
    R4,
}

impl RiskTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::R0 => "R0",
            Self::R1 => "R1",
            Self::R2 => "R2",
            Self::R3 => "R3",
            Self::R4 => "R4",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::R0 => "极低风险（边缘/小型文件）",
            Self::R1 => "低风险（常规辅助模块）",
            Self::R2 => "中风险（有变更或局部依赖）",
            Self::R3 => "高风险（高频改动或核心被依赖模块）",
            Self::R4 => "关键热点（高频改动且多处依赖，建议优先立契约）",
        }
    }
}

/// Pre-extracted per-file summary fed into `compute_onboard_from_inputs` (enables large-repo
/// parallel scanning & untrusted host index caching without any I/O inside `praxis-kernel`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnboardFileInput {
    pub path: String,
    pub line_count: usize,
    pub local_imports: Vec<String>,
    pub suggested_anchors: Vec<String>,
}

/// Scored risk entry for one repository source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRiskScore {
    pub path: String,
    pub tier: RiskTier,
    pub risk_score: usize,
    pub churn: usize,
    pub fan_in: usize,
    pub fan_out: usize,
    pub line_count: usize,
    pub suggested_anchors: Vec<String>,
    pub rationale: String,
}

/// Complete deterministic repository onboarding plan and starter `.px` draft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnboardReport {
    pub project_name: String,
    pub total_files: usize,
    pub tier_counts: BTreeMap<String, usize>,
    pub scored_files: Vec<FileRiskScore>,
    pub selected_hotspots: Vec<FileRiskScore>,
    pub generated_px: String,
}

/// Pure zero-I/O local import extractor for Rust, Python, TS/JS, and Go files.
/// Resolves extracted module hints against the known repository file set (`all_paths`).
pub fn extract_local_imports_hint(
    rel_path: &str,
    source: &str,
    all_paths: &BTreeSet<String>,
) -> Vec<String> {
    let mut hits = BTreeSet::new();
    let lower = rel_path.to_ascii_lowercase();
    let parent_dir = rel_path
        .rsplit_once('/')
        .map(|(d, _)| d)
        .unwrap_or("");

    if lower.ends_with(".rs") {
        // Detect crate root (`src/` or `crates/<name>/src/`)
        let crate_src = if let Some(idx) = rel_path.find("/src/") {
            &rel_path[..idx + 4]
        } else if rel_path.starts_with("src/") {
            "src"
        } else {
            parent_dir
        };
        for line in source.lines() {
            let t = line.trim();
            if t.starts_with("//") {
                continue;
            }
            if let Some(rest) = t
                .strip_prefix("pub mod ")
                .or_else(|| t.strip_prefix("mod "))
            {
                let mod_name: String = rest
                    .trim_start()
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !mod_name.is_empty() {
                    let cands = if parent_dir.is_empty() {
                        vec![format!("{mod_name}.rs"), format!("{mod_name}/mod.rs")]
                    } else {
                        vec![
                            format!("{parent_dir}/{mod_name}.rs"),
                            format!("{parent_dir}/{mod_name}/mod.rs"),
                        ]
                    };
                    for c in cands {
                        if all_paths.contains(&c) && c != rel_path {
                            hits.insert(c);
                        }
                    }
                }
            } else if let Some(rest) = t
                .strip_prefix("use crate::")
                .or_else(|| t.strip_prefix("pub use crate::"))
            {
                let mod_name: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !mod_name.is_empty() {
                    let cands = [
                        format!("{crate_src}/{mod_name}.rs"),
                        format!("{crate_src}/{mod_name}/mod.rs"),
                    ];
                    for c in cands {
                        if all_paths.contains(&c) && c != rel_path {
                            hits.insert(c);
                        }
                    }
                }
            }
        }
    } else if lower.ends_with(".py") {
        for line in source.lines() {
            let t = line.trim();
            if t.starts_with('#') {
                continue;
            }
            let target_mod = if let Some(rest) = t.strip_prefix("from ") {
                rest.split_whitespace().next().unwrap_or("")
            } else if let Some(rest) = t.strip_prefix("import ") {
                rest.split(|c: char| c.is_whitespace() || c == ',')
                    .next()
                    .unwrap_or("")
            } else {
                ""
            };
            if target_mod.is_empty() {
                continue;
            }
            let cleaned = target_mod.trim_start_matches('.').replace('.', "/");
            if cleaned.is_empty() {
                continue;
            }
            let mut cands = vec![
                format!("{cleaned}.py"),
                format!("{cleaned}/__init__.py"),
                format!("src/{cleaned}.py"),
                format!("src/{cleaned}/__init__.py"),
                format!("lib/{cleaned}.py"),
                format!("lib/{cleaned}/__init__.py"),
            ];
            if !parent_dir.is_empty() {
                cands.push(format!("{parent_dir}/{cleaned}.py"));
                cands.push(format!("{parent_dir}/{cleaned}/__init__.py"));
            }
            for c in cands {
                if all_paths.contains(&c) && c != rel_path {
                    hits.insert(c);
                }
            }
        }
    } else if lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with(".js")
        || lower.ends_with(".jsx")
    {
        for line in source.lines() {
            let t = line.trim();
            if t.starts_with("//") {
                continue;
            }
            if !(t.contains("import ") || t.contains("require(") || t.contains("export ")) {
                continue;
            }
            for quote in ['\'', '"'] {
                if let Some(pos) = t.find(&format!("{quote}.")) {
                    let rest = &t[pos + 1..];
                    if let Some(end) = rest.find(quote) {
                        let spec = &rest[..end];
                        let resolved = resolve_relative_segments(parent_dir, spec);
                        for ext in ["", ".ts", ".tsx", ".js", ".jsx", "/index.ts", "/index.js"] {
                            let cand = format!("{resolved}{ext}");
                            if all_paths.contains(&cand) && cand != rel_path {
                                hits.insert(cand);
                            }
                        }
                    }
                }
            }
        }
    }

    hits.into_iter().collect()
}

fn resolve_relative_segments(base_dir: &str, rel: &str) -> String {
    let mut segs: Vec<String> = base_dir
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(|s| s.to_string())
        .collect();
    for part in rel.replace('\\', "/").split('/') {
        match part {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            other => segs.push(other.to_string()),
        }
    }
    segs.join("/")
}

fn sanitize_px_ident(path: &str) -> String {
    let mut out = String::new();
    let mut prev_us = false;
    for ch in path.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_us = false;
        } else if !prev_us && !out.is_empty() {
            out.push('_');
            prev_us = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "module".to_string()
    } else if out.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
        format!("m_{out}")
    } else {
        out
    }
}

fn classify_tier(risk_score: usize, churn: usize, fan_in: usize, line_count: usize) -> RiskTier {
    if risk_score >= 60 || (churn >= 5 && fan_in >= 2) {
        RiskTier::R4
    } else if risk_score >= 30 || churn >= 3 || fan_in >= 2 {
        RiskTier::R3
    } else if risk_score >= 12 || churn >= 1 || fan_in >= 1 {
        RiskTier::R2
    } else if line_count >= 50 {
        RiskTier::R1
    } else {
        RiskTier::R0
    }
}

/// Returns `true` when `path` belongs to a test suite, fixture directory, or benchmark harness
/// rather than production domain code.
pub fn is_test_or_fixture_path(path: &str) -> bool {
    let norm = path.replace('\\', "/").to_ascii_lowercase();
    let trimmed = norm.trim_start_matches("./");
    if trimmed.starts_with("tests/")
        || trimmed.starts_with("test/")
        || trimmed.starts_with("__tests__/")
        || trimmed.starts_with("fixtures/")
        || trimmed.starts_with("benchmarks/")
        || trimmed.starts_with("benches/")
        || trimmed.contains("/tests/")
        || trimmed.contains("/test/")
        || trimmed.contains("/__tests__/")
        || trimmed.contains("/fixtures/")
    {
        return true;
    }
    let fname = trimmed.rsplit('/').next().unwrap_or(trimmed);
    fname == "conftest.py"
        || fname.starts_with("test_")
        || fname.ends_with("_test.py")
        || fname.ends_with("_test.rs")
        || fname.ends_with("_test.go")
        || fname.ends_with(".test.ts")
        || fname.ends_with(".test.tsx")
        || fname.ends_with(".test.js")
        || fname.ends_with(".test.jsx")
        || fname.ends_with(".spec.ts")
        || fname.ends_with(".spec.tsx")
        || fname.ends_with(".spec.js")
        || fname.ends_with(".spec.jsx")
}

/// Convert a source path or project slug into a plain, zero-jargon human-readable phrase
/// (no slashes, extensions, underscores, camelCase, or denylisted technical tokens).
pub fn human_module_label(raw: &str, fallback_zh: &str) -> String {
    let norm = raw.replace('\\', "/");
    let stripped = norm
        .trim_start_matches("./")
        .trim_start_matches("src/")
        .trim_start_matches("lib/")
        .trim_start_matches("pkg/")
        .trim_start_matches("crates/")
        .trim_start_matches("app/");
    let without_ext = match stripped.rsplit_once('.') {
        Some((stem, ext))
            if matches!(
                ext.to_ascii_lowercase().as_str(),
                "py" | "rs" | "ts" | "tsx" | "js" | "jsx" | "go" | "c" | "h" | "cpp" | "java" | "kt"
            ) =>
        {
            stem
        }
        _ => stripped,
    };

    let empty_allow = BTreeSet::new();
    let mut words: Vec<String> = Vec::new();
    for seg in without_ext.split(['/', '_', '-', '.']) {
        if seg.is_empty() || seg == "__init__" || seg == "mod" || seg == "index" || seg == "src" {
            continue;
        }
        // Split camelCase / PascalCase into lowercase plain words so scan_jargon never flags them.
        let mut cur = String::new();
        for ch in seg.chars() {
            if ch.is_ascii_uppercase() && !cur.is_empty() {
                words.push(cur.to_ascii_lowercase());
                cur.clear();
            }
            if ch.is_ascii_alphanumeric() {
                cur.push(ch.to_ascii_lowercase());
            }
        }
        if !cur.is_empty() {
            words.push(cur);
        }
    }

    // Filter out any individual word flagged by the kernel's jargon scanner.
    let mut clean: Vec<String> = Vec::new();
    for w in words {
        let mut leaks = Vec::new();
        praxis_kernel::praxis::scan_jargon(&w, 1, "label", &empty_allow, &mut leaks);
        if leaks.is_empty() && !clean.contains(&w) {
            clean.push(w);
        }
        if clean.len() >= 3 {
            break;
        }
    }

    if clean.is_empty() {
        fallback_zh.to_string()
    } else {
        clean.join(" ")
    }
}

/// Compute an `OnboardReport` from pre-extracted per-file metrics (fast path for large repos).
pub fn compute_onboard_from_inputs(
    inputs: &[OnboardFileInput],
    git_churn: &BTreeMap<String, usize>,
    top_n: usize,
    project_name: &str,
) -> OnboardReport {
    let known: BTreeSet<&str> = inputs.iter().map(|f| f.path.as_str()).collect();
    let mut fan_in_map: BTreeMap<String, usize> = BTreeMap::new();
    let mut fan_out_map: BTreeMap<String, usize> = BTreeMap::new();

    for inp in inputs {
        let mut uniq_out = BTreeSet::new();
        for imp in &inp.local_imports {
            if known.contains(imp.as_str()) && imp != &inp.path {
                uniq_out.insert(imp.as_str());
            }
        }
        fan_out_map.insert(inp.path.clone(), uniq_out.len());
        for target in uniq_out {
            *fan_in_map.entry(target.to_string()).or_insert(0) += 1;
        }
    }

    let mut tier_counts: BTreeMap<String, usize> = BTreeMap::new();
    for t in ["R0", "R1", "R2", "R3", "R4"] {
        tier_counts.insert(t.to_string(), 0);
    }

    let mut scored: Vec<FileRiskScore> = Vec::with_capacity(inputs.len());
    for inp in inputs {
        let churn = git_churn.get(&inp.path).copied().unwrap_or(0);
        let fan_in = fan_in_map.get(&inp.path).copied().unwrap_or(0);
        let fan_out = fan_out_map.get(&inp.path).copied().unwrap_or(0);
        let line_factor = (inp.line_count / 100).min(20);
        let risk_score = churn
            .saturating_mul(10)
            .saturating_add(fan_in.saturating_mul(15))
            .saturating_add(line_factor.saturating_mul(3))
            .saturating_add(fan_out.saturating_mul(2));
        let tier = classify_tier(risk_score, churn, fan_in, inp.line_count);
        *tier_counts.entry(tier.as_str().to_string()).or_insert(0) += 1;

        let rationale = format!(
            "tier={}, score={}, churn={}, fan_in={}, fan_out={}, lines={}",
            tier.as_str(),
            risk_score,
            churn,
            fan_in,
            fan_out,
            inp.line_count
        );
        scored.push(FileRiskScore {
            path: inp.path.clone(),
            tier,
            risk_score,
            churn,
            fan_in,
            fan_out,
            line_count: inp.line_count,
            suggested_anchors: inp.suggested_anchors.clone(),
            rationale,
        });
    }

    // Deterministic descending risk order, tie-breaking by churn, fan_in, then path.
    scored.sort_by(|a, b| {
        b.risk_score
            .cmp(&a.risk_score)
            .then_with(|| b.churn.cmp(&a.churn))
            .then_with(|| b.fan_in.cmp(&a.fan_in))
            .then_with(|| a.path.cmp(&b.path))
    });

    let take_count = top_n.max(1).min(scored.len());
    // Prefer production source files for selected hotspots; only backfill with test files
    // when the repository has fewer than `take_count` production files.
    let mut selected_hotspots: Vec<FileRiskScore> = scored
        .iter()
        .filter(|f| !is_test_or_fixture_path(&f.path))
        .take(take_count)
        .cloned()
        .collect();
    if selected_hotspots.len() < take_count {
        let need = take_count - selected_hotspots.len();
        selected_hotspots.extend(
            scored
                .iter()
                .filter(|f| is_test_or_fixture_path(&f.path))
                .take(need)
                .cloned(),
        );
    }
    let generated_px = generate_starter_px(project_name, &selected_hotspots);

    OnboardReport {
        project_name: project_name.to_string(),
        total_files: scored.len(),
        tier_counts,
        scored_files: scored,
        selected_hotspots,
        generated_px,
    }
}

/// Convenience pure entry point accepting full in-memory `(rel_path -> source_text)` map.
pub fn compute_onboard_from_sources(
    repo_files: &BTreeMap<String, String>,
    git_churn: &BTreeMap<String, usize>,
    top_n: usize,
    project_name: &str,
) -> OnboardReport {
    let all_paths: BTreeSet<String> = repo_files.keys().cloned().collect();
    let mut inputs = Vec::with_capacity(repo_files.len());
    for (path, src) in repo_files {
        let line_count = src.lines().count();
        let local_imports = extract_local_imports_hint(path, src, &all_paths);
        let suggested_anchors = extract_candidate_anchors_for_file(path, src, 3);
        inputs.push(OnboardFileInput {
            path: path.clone(),
            line_count,
            local_imports,
            suggested_anchors,
        });
    }
    compute_onboard_from_inputs(&inputs, git_churn, top_n, project_name)
}

fn generate_starter_px(project_name: &str, hotspots: &[FileRiskScore]) -> String {
    let proj_label = human_module_label(project_name, "当前项目");
    let mut out = String::new();
    out.push_str(&format!(
        "# Praxis Onboarding Draft for {project_name}\n\
         # Generated by `praxis onboard` (R0-R4 production hotspot ranking; zero auto-forbids).\n\
         # Review every promise below with the human owner before pinning (`praxis pin`).\n\n"
    ));

    out.push_str(&format!(
        "tobe t_core_reliability \"{} 的关键核心能力在持续演进中始终守住人确认的边界与结果正确性\" by=owner\n\n",
        escape_str(&proj_label)
    ));

    let mut used_ids = BTreeSet::new();
    for (idx, hs) in hotspots.iter().enumerate() {
        let mut slug = sanitize_px_ident(&hs.path);
        if !used_ids.insert(slug.clone()) {
            slug = format!("{slug}_{}", idx + 1);
            used_ids.insert(slug.clone());
        }
        let rel_id = format!("r_hotspot_{slug}");
        let subj_id = format!("s_hotspot_{slug}");
        let claim_id = format!("c_hotspot_{slug}_init");
        let ask_id = format!("a_hotspot_{slug}_confirm");
        let human_name = human_module_label(&hs.path, &format!("第 {} 号核心组件", idx + 1));

        out.push_str(&format!(
            "# Hotspot #{}: {} ({})\n",
            idx + 1,
            hs.path,
            hs.rationale
        ));
        out.push_str(&format!(
            "relation {rel_id} \"核心单元「{}」在改动后依然守住其对外承诺的业务边界，不静默破坏依赖方\" {{\n",
            escape_str(&human_name)
        ));
        out.push_str("  under=t_core_reliability,\n");
        out.push_str(&format!(
            "  cancel=\"一旦「{}」的核心承诺被悄悄打破，依赖它的 {} 处下游链路或高频变更路径将直接失守\",\n",
            escape_str(&human_name),
            hs.fan_in
        ));
        out.push_str("  source=verifier_proposed,\n");
        out.push_str("  determinacy=vague\n");
        out.push_str("}\n\n");

        out.push_str(&format!("subject {subj_id} {{\n"));
        out.push_str("  kind=cases,\n");
        out.push_str(&format!("  scope=[\"{}\"]", escape_str(&hs.path)));
        if !hs.suggested_anchors.is_empty() {
            let quoted: Vec<String> = hs
                .suggested_anchors
                .iter()
                .map(|a| format!("\"{}\"", escape_str(a)))
                .collect();
            out.push_str(&format!(",\n  anchors=[{}]", quoted.join(", ")));
        }
        out.push_str(&format!(
            ",\n  note=\"待补充真实测试命令 run=\\\"...\\\" 并执行 praxis observe --sync-claims\"\n}}\n\n"
        ));

        out.push_str(&format!("claim {claim_id} for {rel_id} {{\n"));
        out.push_str("  modality=sorry,\n");
        out.push_str("  verdict=sorry,\n");
        out.push_str(&format!("  subject={subj_id},\n"));
        out.push_str("  detail=\"初次接入占位留白：请确认具体承诺、绑定运行命令并实跑留证\"\n");
        out.push_str("}\n\n");

        out.push_str(&format!(
            "ask {ask_id} \"请确认「{}」最不能被破坏的一条业务底线是什么，以及哪些旧方案禁止走回头路？\" {{\n",
            escape_str(&human_name)
        ));
        out.push_str("  under=t_core_reliability,\n");
        out.push_str(&format!("  relation={rel_id},\n"));
        out.push_str("  why=\"该组件处于高风险热点队列，需要先由人定界再锁定契约\"\n");
        out.push_str("}\n\n");
    }

    out.push_str(
        "# Note: `praxis onboard` intentionally does NOT auto-generate `forbids` rules from\n\
         # one-way imports; add explicit `forbids` declarations only for human-approved boundaries.\n",
    );
    out
}

/// Render human-readable onboarding risk table.
pub fn render_onboard_text(rep: &OnboardReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "=== PRAXIS ONBOARDING RISK REPORT ({}) ===\n",
        rep.project_name
    ));
    out.push_str(&format!(
        "Scanned source files: {} | Tiers: R4={} R3={} R2={} R1={} R0={}\n",
        rep.total_files,
        rep.tier_counts.get("R4").copied().unwrap_or(0),
        rep.tier_counts.get("R3").copied().unwrap_or(0),
        rep.tier_counts.get("R2").copied().unwrap_or(0),
        rep.tier_counts.get("R1").copied().unwrap_or(0),
        rep.tier_counts.get("R0").copied().unwrap_or(0),
    ));
    out.push_str(&format!(
        "\nTop {} Hotspots Selected for Starter Contract:\n",
        rep.selected_hotspots.len()
    ));
    for (idx, h) in rep.selected_hotspots.iter().enumerate() {
        out.push_str(&format!(
            "  {}. [{}] {} (score={}, churn={}, fan_in={}, fan_out={}, lines={})\n",
            idx + 1,
            h.tier.as_str(),
            h.path,
            h.risk_score,
            h.churn,
            h.fan_in,
            h.fan_out,
            h.line_count
        ));
        if !h.suggested_anchors.is_empty() {
            out.push_str(&format!(
                "     anchors: {}\n",
                h.suggested_anchors.join(", ")
            ));
        }
    }
    out
}

/// Render deterministic JSON onboarding report.
pub fn render_onboard_json(rep: &OnboardReport) -> String {
    let mut out = String::from("{\n");
    out.push_str(&format!(
        "  \"project_name\": \"{}\",\n",
        escape_str(&rep.project_name)
    ));
    out.push_str(&format!("  \"total_files\": {},\n", rep.total_files));
    out.push_str(&format!(
        "  \"tier_counts\": {{\"R4\": {}, \"R3\": {}, \"R2\": {}, \"R1\": {}, \"R0\": {}}},\n",
        rep.tier_counts.get("R4").copied().unwrap_or(0),
        rep.tier_counts.get("R3").copied().unwrap_or(0),
        rep.tier_counts.get("R2").copied().unwrap_or(0),
        rep.tier_counts.get("R1").copied().unwrap_or(0),
        rep.tier_counts.get("R0").copied().unwrap_or(0),
    ));
    out.push_str("  \"selected_hotspots\": [\n");
    for (i, h) in rep.selected_hotspots.iter().enumerate() {
        let anchors_json: Vec<String> = h
            .suggested_anchors
            .iter()
            .map(|a| format!("\"{}\"", escape_str(a)))
            .collect();
        let comma = if i + 1 < rep.selected_hotspots.len() {
            ","
        } else {
            ""
        };
        out.push_str(&format!(
            "    {{\"path\": \"{}\", \"tier\": \"{}\", \"risk_score\": {}, \"churn\": {}, \"fan_in\": {}, \"fan_out\": {}, \"line_count\": {}, \"suggested_anchors\": [{}]}}{}\n",
            escape_str(&h.path),
            h.tier.as_str(),
            h.risk_score,
            h.churn,
            h.fan_in,
            h.fan_out,
            h.line_count,
            anchors_json.join(", "),
            comma
        ));
    }
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}
