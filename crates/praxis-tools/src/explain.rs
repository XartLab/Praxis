//! Zero-I/O, zero-recursion Contract Legibility projector (`praxis explain` & `praxis draft`).
//!
//! Translates any linked PX 0.5 program (+ verification report + optional vet report + expanded
//! subject scopes) into a zero-jargon Human Contract Book (`人话《契约书》`) in both plain text
//! and standalone offline HTML with an interactive SVG binding graph and interactive decision
//! builder (`praxis apply-decision` command generator).

use praxis_kernel::history::ResolvedHistory;
use praxis_kernel::ir::{
    escape_str, ChangeWindow, Determinacy, DeviceTarget, Modality, Program, SubjectKind,
};
use praxis_kernel::praxis::{AskState, HonestTier, PraxisReport, RelationEval, RelationStatus};
use crate::vet::{audit_program_deception_pure, ContractDeceptionFinding, VetReport};
use std::collections::{BTreeMap, BTreeSet};

/// Plain-language projection of a single executable/formal `subject` bound to a promise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectPlainView {
    pub subject_id: String,
    pub kind_code: String,
    pub kind_plain_zh: String,
    pub instrument_label: String,
    pub run_preview: Option<String>,
    pub artifact: Option<String>,
    pub device_code: String,
    pub device_plain_zh: String,
    pub numerical_bounds: Vec<String>,
    pub scope_patterns: Vec<String>,
    pub anchors: Vec<String>,
    pub resolved_files: Vec<String>,
}

/// Plain-language projection of one `relation` (promise) inside an intent pillar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromiseCard {
    pub relation_id: String,
    pub statement: String,
    pub cancel: String,
    pub source_label: String,
    pub verifier_proposed: bool,
    pub determinacy_label: String,
    pub honest_tier: HonestTier,
    pub status_label_zh: String,
    pub modality_summary_zh: String,
    pub log_verified: bool,
    pub dependencies: Vec<String>,
    pub rejected_alternatives: Vec<String>,
    pub subjects: Vec<SubjectPlainView>,
    pub warning_notes: Vec<String>,
}

/// One top-level `tobe` intent pillar grouping all promises anchored to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentSection {
    pub tobe_id: String,
    pub intent_text: String,
    pub change_count: usize,
    pub promises: Vec<PromiseCard>,
}

/// Architectural `forbids` rule projected for human review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForbidPlainRule {
    pub id: String,
    pub from: Vec<String>,
    pub to: Vec<String>,
    pub reason: String,
}

/// Complete zero-I/O Human Contract Book.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractBook {
    pub spec_path: String,
    pub kernel_build_id: String,
    pub kernel_checked: bool,
    pub clean: bool,
    pub total_tobes: usize,
    pub total_relations: usize,
    pub verified_held: usize,
    pub bounded_or_attention: usize,
    pub confirmed_violation: usize,
    pub unverified_or_blocked: usize,
    pub open_asks_count: usize,
    pub deception_blocking_count: usize,
    pub deception_warning_count: usize,
    pub total_scoped_files: usize,
    pub scope_coverage_pct: Option<usize>,
    pub gpu_guarded_subjects: usize,
    pub numerical_guarded_subjects: usize,
    pub sections: Vec<IntentSection>,
    pub unbound_subjects: Vec<SubjectPlainView>,
    pub forbids: Vec<ForbidPlainRule>,
    pub active_changes: Vec<ChangeWindow>,
    pub deception_findings: Vec<ContractDeceptionFinding>,
    pub open_asks: Vec<AskState>,
}

fn kind_plain_zh(kind: SubjectKind) -> &'static str {
    match kind {
        SubjectKind::Proof => "形式数学证明（机器穷举/公理级证明）",
        SubjectKind::Model => "有限模型检验（覆盖声明的模型状态空间）",
        SubjectKind::Property => "批量性质/随机测试（在输入族上验证普遍规律）",
        SubjectKind::Static => "静态全量源码检查（不运行程序直接扫描结构）",
        SubjectKind::Cases => "抽样用例测试（仅代表已测样例，不代表穷举一切）",
        SubjectKind::Replay => "历史故障回放测试（确认旧事故不再复发）",
        SubjectKind::Measured => "定量实测指标（记录误差、数值稳定性或吞吐）",
    }
}

fn device_plain_zh(dev: Option<DeviceTarget>) -> (&'static str, &'static str) {
    match dev.unwrap_or(DeviceTarget::Any) {
        DeviceTarget::Any => ("any", "不限计算设备（CPU 或 GPU 均可）"),
        DeviceTarget::Cpu => ("cpu", "仅限 CPU 实跑验证"),
        DeviceTarget::Gpu => ("gpu", "强制真实 GPU（CUDA/ROCm/MPS，禁止 CPU 冒充）"),
        DeviceTarget::Cuda => ("cuda", "强制 NVIDIA CUDA GPU（禁止 CPU 降级通过）"),
        DeviceTarget::Rocm => ("rocm", "强制 AMD ROCm GPU（禁止 CPU 降级通过）"),
        DeviceTarget::Mps => ("mps", "强制 Apple Metal/MPS GPU（禁止 CPU 降级通过）"),
    }
}

fn status_plain_zh(status: &RelationStatus) -> String {
    match status {
        RelationStatus::Held {
            strongest_modality,
            ever_broke,
            ..
        } => {
            if *ever_broke {
                format!(
                    "已重新保住（曾破损，{}）",
                    strongest_modality.human_label_zh()
                )
            } else {
                format!("已在范围内保住（{}）", strongest_modality.human_label_zh())
            }
        }
        RelationStatus::Broken { latest_broke } => {
            format!("实践已破损：{}", latest_broke.description)
        }
        RelationStatus::Violated { .. } => "已被反例推翻（未保住）".to_string(),
        RelationStatus::Conflict { use_name } => {
            format!("证据彼此冲突（场景 {}，待人裁决）", use_name)
        }
        RelationStatus::Blocked { root_cause_chain } => {
            format!("受上游失守牵连阻断（{}）", root_cause_chain.join(" → "))
        }
        RelationStatus::NeedsReread { change_because, .. } => {
            format!("目标已变更须重验（{}）", change_because)
        }
        RelationStatus::VagueUndecided { .. } => "边界模糊，等待人拍板定界".to_string(),
        RelationStatus::SorryOrHole { .. } => "明确留白未核验（诚实标出，不冒充通过）".to_string(),
        RelationStatus::Retired => "阶段性任务契约已归档退役（保留历史溯源，不阻断当前交付）".to_string(),
        RelationStatus::Unheld => "暂无有效核验证据（未保住）".to_string(),
    }
}

fn modality_summary_zh(status: &RelationStatus) -> String {
    match status {
        RelationStatus::Held {
            strongest_modality,
            weakest_active_modality,
            ..
        } => {
            if strongest_modality == weakest_active_modality {
                strongest_modality.human_label_zh().to_string()
            } else {
                format!(
                    "最强：{}；最弱：{}",
                    strongest_modality.human_label_zh(),
                    weakest_active_modality.human_label_zh()
                )
            }
        }
        RelationStatus::SorryOrHole { .. } => Modality::Sorry.human_label_zh().to_string(),
        _ => "未进入有效保住态".to_string(),
    }
}

/// Pure zero-I/O projection of a verified program into a `ContractBook`.
pub fn build_contract_book(
    spec_path: &str,
    prog: &Program,
    hist: &ResolvedHistory,
    report: &PraxisReport,
    vet: Option<&VetReport>,
    scope_files_by_subject: &BTreeMap<String, BTreeSet<String>>,
    raw_px_sources: &BTreeMap<String, String>,
) -> ContractBook {
    let deception_findings = match vet {
        Some(v) if !v.deception_findings.is_empty() => v.deception_findings.clone(),
        _ => audit_program_deception_pure(prog, hist, raw_px_sources),
    };
    let deception_blocking_count = deception_findings.iter().filter(|d| d.blocking).count();
    let deception_warning_count = deception_findings.iter().filter(|d| !d.blocking).count();

    let mut verified_held = 0usize;
    let mut bounded_or_attention = 0usize;
    let mut confirmed_violation = 0usize;
    let mut unverified_or_blocked = 0usize;
    for r in &report.relations {
        match r.honest_tier {
            HonestTier::VerifiedHeld => verified_held += 1,
            HonestTier::BoundedOrAttention => bounded_or_attention += 1,
            HonestTier::ConfirmedViolation => confirmed_violation += 1,
            HonestTier::UnverifiedOrBlocked => unverified_or_blocked += 1,
        }
    }

    let mut unique_files: BTreeSet<String> = BTreeSet::new();
    for set in scope_files_by_subject.values() {
        for f in set {
            unique_files.insert(f.clone());
        }
    }

    let mut gpu_guarded_subjects = 0usize;
    let mut numerical_guarded_subjects = 0usize;
    for s in &prog.subjects {
        if matches!(
            s.device,
            Some(
                DeviceTarget::Gpu
                    | DeviceTarget::Cuda
                    | DeviceTarget::Rocm
                    | DeviceTarget::Mps
            )
        ) {
            gpu_guarded_subjects += 1;
        }
        if s.max_abs_err.is_some()
            || s.max_rel_err.is_some()
            || s.forbid_nan
            || s.forbid_oom
            || s.deterministic_runs.unwrap_or(0) > 1
        {
            numerical_guarded_subjects += 1;
        }
    }

    let mut eval_by_rel: BTreeMap<&str, &RelationEval> = BTreeMap::new();
    for re in &report.relations {
        eval_by_rel.insert(re.relation.id.as_str(), re);
    }

    let mut sections = Vec::with_capacity(report.tobes.len());
    for tb in &report.tobes {
        let mut promises = Vec::new();
        for rel in prog.relations.iter().filter(|r| r.under == tb.id) {
            let re = eval_by_rel.get(rel.id.as_str()).copied();
            let mut subj_ids: BTreeSet<String> = BTreeSet::new();
            let mut warning_notes: Vec<String> = Vec::new();

            if let Some(eval) = re {
                for c in &eval.active_claims {
                    if let Some(sid) = &c.subject {
                        subj_ids.insert(sid.clone());
                    }
                    if c.outcome == Some(praxis_kernel::ir::Outcome::Green) && c.seen_red.is_none() {
                        if let Some(sid) = &c.subject {
                            if prog.subject(sid).and_then(|s| s.run.as_ref()).is_some() {
                                warning_notes.push(format!(
                                    "声明 {} 尚未绑定见过红灯/变异杀伤见证（seen_red）",
                                    c.id
                                ));
                            }
                        }
                    }
                }
            }
            for df in &deception_findings {
                if df.entity == format!("relation:{}", rel.id)
                    || df.entity == format!("relation:{}:cancel", rel.id)
                    || subj_ids
                        .iter()
                        .any(|sid| df.entity == format!("subject:{}", sid))
                {
                    warning_notes.push(format!("[{}] {}", df.code, df.message));
                }
            }

            let mut subjects = Vec::new();
            for sid in subj_ids {
                if let Some(s) = prog.subject(&sid) {
                    let (dev_code, dev_zh) = device_plain_zh(s.device);
                    let mut bounds = Vec::new();
                    if let Some(ref ae) = s.max_abs_err {
                        bounds.push(format!("最大绝对误差 ≤ {}", ae));
                    }
                    if let Some(ref re_lim) = s.max_rel_err {
                        bounds.push(format!("最大相对误差 ≤ {}", re_lim));
                    }
                    if s.forbid_nan {
                        bounds.push("严禁出现 NaN 或 Inf".to_string());
                    }
                    if s.forbid_oom {
                        bounds.push("严禁显存/内存溢出（OOM）或栈溢出".to_string());
                    }
                    if let Some(n) = s.deterministic_runs {
                        if n > 1 {
                            bounds.push(format!("连续重跑 {} 次结果必须完全一致", n));
                        }
                    }
                    let resolved_files = scope_files_by_subject
                        .get(&s.id)
                        .map(|set| set.iter().cloned().collect())
                        .unwrap_or_default();
                    subjects.push(SubjectPlainView {
                        subject_id: s.id.clone(),
                        kind_code: s.kind.as_str().to_string(),
                        kind_plain_zh: kind_plain_zh(s.kind).to_string(),
                        instrument_label: s
                            .instrument
                            .clone()
                            .unwrap_or_else(|| "命令/脚本检查".to_string()),
                        run_preview: s.run.clone(),
                        artifact: s.artifact.clone(),
                        device_code: dev_code.to_string(),
                        device_plain_zh: dev_zh.to_string(),
                        numerical_bounds: bounds,
                        scope_patterns: s.scope.clone(),
                        anchors: s.anchors.clone(),
                        resolved_files,
                    });
                }
            }

            let determinacy_label = match rel.determinacy {
                Determinacy::Determined => "明确边界（唯一确定，可直接核验）".to_string(),
                Determinacy::ImplDefined => "实现自由度边界（在红线内允许具体实现自选）".to_string(),
                Determinacy::Nondeterministic => "运行时非确定边界（合法执行可存在波动）".to_string(),
                Determinacy::Vague => "模糊边界（须由人先拍板再算通过）".to_string(),
            };

            let (honest_tier, status_label_zh, modality_zh, log_verified, verifier_proposed) =
                match re {
                    Some(eval) => (
                        eval.honest_tier,
                        status_plain_zh(&eval.status),
                        modality_summary_zh(&eval.status),
                        eval.log_verified,
                        eval.verifier_proposed,
                    ),
                    None => (
                        HonestTier::UnverifiedOrBlocked,
                        "未评估".to_string(),
                        "无".to_string(),
                        false,
                        rel.source.is_none(),
                    ),
                };

            let source_label = match &rel.source {
                Some(src) => format!("委托人确认来源：{}", src),
                None => "AI/核验方代拟（等待你确认或修改）".to_string(),
            };

            let mut rejected_alternatives = rel.rejected_alternatives.clone();
            for a in prog
                .asks
                .iter()
                .filter(|a| a.relation.as_deref() == Some(rel.id.as_str()))
            {
                for d in prog.decisions.iter().filter(|d| d.ask_id == a.id) {
                    for alt in &d.rejected_alternatives {
                        if !rejected_alternatives.contains(alt) {
                            rejected_alternatives.push(alt.clone());
                        }
                    }
                }
            }

            promises.push(PromiseCard {
                relation_id: rel.id.clone(),
                statement: rel.statement.clone(),
                cancel: rel.cancel.clone(),
                source_label,
                verifier_proposed,
                determinacy_label,
                honest_tier,
                status_label_zh,
                modality_summary_zh: modality_zh,
                log_verified,
                dependencies: rel.depends.clone(),
                rejected_alternatives,
                subjects,
                warning_notes,
            });
        }
        sections.push(IntentSection {
            tobe_id: tb.id.clone(),
            intent_text: tb.current_text.clone(),
            change_count: tb.change_count,
            promises,
        });
    }

    let forbids: Vec<ForbidPlainRule> = prog
        .forbids
        .iter()
        .map(|f| ForbidPlainRule {
            id: f.id.clone(),
            from: f.from.clone(),
            to: f.to.clone(),
            reason: f.reason.clone(),
        })
        .collect();

    let mut bound_subject_ids: BTreeSet<String> = BTreeSet::new();
    for sec in &sections {
        for p in &sec.promises {
            for s in &p.subjects {
                bound_subject_ids.insert(s.subject_id.clone());
            }
        }
    }
    let mut unbound_subjects = Vec::new();
    for s in &prog.subjects {
        if bound_subject_ids.contains(&s.id) {
            continue;
        }
        let (dev_code, dev_zh) = device_plain_zh(s.device);
        let mut bounds = Vec::new();
        if let Some(ref ae) = s.max_abs_err {
            bounds.push(format!("最大绝对误差 ≤ {}", ae));
        }
        if let Some(ref re_lim) = s.max_rel_err {
            bounds.push(format!("最大相对误差 ≤ {}", re_lim));
        }
        if s.forbid_nan {
            bounds.push("严禁出现 NaN 或 Inf".to_string());
        }
        if s.forbid_oom {
            bounds.push("严禁显存/内存溢出（OOM）或栈溢出".to_string());
        }
        if let Some(n) = s.deterministic_runs {
            if n > 1 {
                bounds.push(format!("连续重跑 {} 次结果必须完全一致", n));
            }
        }
        let resolved_files = scope_files_by_subject
            .get(&s.id)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default();
        unbound_subjects.push(SubjectPlainView {
            subject_id: s.id.clone(),
            kind_code: s.kind.as_str().to_string(),
            kind_plain_zh: kind_plain_zh(s.kind).to_string(),
            instrument_label: s
                .instrument
                .clone()
                .unwrap_or_else(|| "命令/脚本检查".to_string()),
            run_preview: s.run.clone(),
            artifact: s.artifact.clone(),
            device_code: dev_code.to_string(),
            device_plain_zh: dev_zh.to_string(),
            numerical_bounds: bounds,
            scope_patterns: s.scope.clone(),
            anchors: s.anchors.clone(),
            resolved_files,
        });
    }

    let open_asks: Vec<AskState> = report.open_asks().into_iter().cloned().collect();

    ContractBook {
        spec_path: spec_path.to_string(),
        kernel_build_id: praxis_kernel::PRAXIS_KERNEL_BUILD_ID.to_string(),
        kernel_checked: report.kernel_checked,
        clean: report.clean,
        total_tobes: sections.len(),
        total_relations: report.relations.len(),
        verified_held,
        bounded_or_attention,
        confirmed_violation,
        unverified_or_blocked,
        open_asks_count: open_asks.len(),
        deception_blocking_count,
        deception_warning_count,
        total_scoped_files: unique_files.len(),
        scope_coverage_pct: vet.map(|v| v.scope_coverage_pct),
        gpu_guarded_subjects,
        numerical_guarded_subjects,
        sections,
        unbound_subjects,
        forbids,
        active_changes: prog.changes.clone(),
        deception_findings,
        open_asks,
    }
}

/// Zero-jargon plain-text rendering of the Human Contract Book (`praxis explain`).
pub fn render_contract_book_text(book: &ContractBook) -> String {
    let mut out = String::new();
    out.push_str("========================================================================\n");
    out.push_str(&format!("PRAXIS 人话《契约书》 (Contract Book) — {}\n", book.spec_path));
    out.push_str("========================================================================\n");
    out.push_str(&format!(
        "总览：{} 项核心意图 | {} 条承诺（实证已保住 {} · 有限/留意 {} · 破损/推翻 {} · 未验/阻断 {}）\n",
        book.total_tobes,
        book.total_relations,
        book.verified_held,
        book.bounded_or_attention,
        book.confirmed_violation,
        book.unverified_or_blocked
    ));
    let cov_str = match book.scope_coverage_pct {
        Some(pct) => format!("{}%（已锁 {} 个源码文件）", pct, book.total_scoped_files),
        None => format!("已锁 {} 个源码文件", book.total_scoped_files),
    };
    out.push_str(&format!(
        "防线：源码范围 {} | 待你拍板 {} 项 | 反欺骗阻断 {} / 提醒 {} | GPU红线 {} 项 | 数值红线 {} 项\n",
        cov_str,
        book.open_asks_count,
        book.deception_blocking_count,
        book.deception_warning_count,
        book.gpu_guarded_subjects,
        book.numerical_guarded_subjects
    ));
    out.push_str(&format!(
        "内核态：kernel_checked={} | clean={} | build={}..\n\n",
        book.kernel_checked,
        book.clean,
        &book.kernel_build_id[..book.kernel_build_id.len().min(12)]
    ));

    if !book.deception_findings.is_empty() {
        out.push_str("【反欺骗与契约诚实度警报】\n");
        for df in &book.deception_findings {
            let sev = if df.blocking { "阻断 BLOCK" } else { "提醒 WARN" };
            out.push_str(&format!(
                "  ! [{} | {}] {} (第 {} 行)：{}\n",
                sev, df.code, df.entity, df.line, df.message
            ));
        }
        out.push('\n');
    }

    if !book.open_asks.is_empty() {
        out.push_str("【等待你拍板的事项（需人定界，AI 不得替你决定）】\n");
        for a in &book.open_asks {
            out.push_str(&format!("  ? [{}] {}\n", a.id, a.question));
            if let Some(opts) = &a.options {
                out.push_str(&format!("      可选方案：{}\n", opts));
            }
            if let Some(why) = &a.why {
                out.push_str(&format!("      为何由人定：{}\n", why));
            }
            out.push_str(&format!(
                "      落盘命令：praxis apply-decision {} --ask {} --by owner --decision \"<你的选择>\"\n",
                book.spec_path, a.id
            ));
        }
        out.push('\n');
    }

    for (idx, sec) in book.sections.iter().enumerate() {
        out.push_str(&format!(
            "------------------------------------------------------------------------\n核心意图 {} [{}]：{}\n------------------------------------------------------------------------\n",
            idx + 1,
            sec.tobe_id,
            sec.intent_text
        ));
        for p in &sec.promises {
            out.push_str(&format!(
                "\n  承诺 [{}]：{}\n",
                p.relation_id, p.statement
            ));
            out.push_str(&format!("    · 怎么算毁约（Cancel）：{}\n", p.cancel));
            out.push_str(&format!(
                "    · 当前状态：{} | 分层：{} | 日志核验：{}\n",
                p.status_label_zh,
                p.honest_tier.human_label_zh(),
                if p.log_verified { "是（加密日志已对齐）" } else { "否" }
            ));
            out.push_str(&format!(
                "    · 权属与边界：{} | {}\n",
                p.source_label, p.determinacy_label
            ));
            if !p.dependencies.is_empty() {
                out.push_str(&format!(
                    "    · 上游依赖（任一失守则自动阻断）：{}\n",
                    p.dependencies.join(", ")
                ));
            }
            if !p.rejected_alternatives.is_empty() {
                out.push_str(&format!(
                    "    · 历史已否决方案（严禁走回头路）：{}\n",
                    p.rejected_alternatives.join("；")
                ));
            }
            if p.subjects.is_empty() {
                out.push_str("    · 验收手段：尚未绑定实际执行命令或形式证明\n");
            } else {
                for s in &p.subjects {
                    out.push_str(&format!(
                        "    · 验收手艺 [{}]：{}（工具：{}）\n",
                        s.subject_id, s.kind_plain_zh, s.instrument_label
                    ));
                    if let Some(cmd) = &s.run_preview {
                        out.push_str(&format!("      执行命令：{}\n", cmd));
                    }
                    if let Some(art) = &s.artifact {
                        out.push_str(&format!("      绑定工件：{}\n", art));
                    }
                    out.push_str(&format!("      硬件边界：{}\n", s.device_plain_zh));
                    if !s.numerical_bounds.is_empty() {
                        out.push_str(&format!(
                            "      数值/资源红线：{}\n",
                            s.numerical_bounds.join("；")
                        ));
                    }
                    if !s.anchors.is_empty() {
                        out.push_str(&format!(
                            "      精细代码锚点：{}\n",
                            s.anchors.join(", ")
                        ));
                    }
                    if !s.resolved_files.is_empty() {
                        let shown: Vec<&str> =
                            s.resolved_files.iter().take(6).map(|x| x.as_str()).collect();
                        let more = if s.resolved_files.len() > 6 {
                            format!(" 等共 {} 个文件", s.resolved_files.len())
                        } else {
                            String::new()
                        };
                        out.push_str(&format!(
                            "      锁定源码：{}{}（改动即自动失效）\n",
                            shown.join(", "),
                            more
                        ));
                    } else if !s.scope_patterns.is_empty() {
                        out.push_str(&format!(
                            "      声明范围：{}\n",
                            s.scope_patterns.join(", ")
                        ));
                    }
                }
            }
            for w in &p.warning_notes {
                out.push_str(&format!("    ! 提示：{}\n", w));
            }
        }
        out.push('\n');
    }

    if !book.unbound_subjects.is_empty() {
        out.push_str("【已声明待挂接实测的验收手艺（尚未绑定绿灯声明）】\n");
        for s in &book.unbound_subjects {
            out.push_str(&format!(
                "  · [{}] {}（工具：{}）\n",
                s.subject_id, s.kind_plain_zh, s.instrument_label
            ));
            if let Some(cmd) = &s.run_preview {
                out.push_str(&format!("      执行命令：{}\n", cmd));
            }
            out.push_str(&format!("      硬件边界：{}\n", s.device_plain_zh));
            if !s.numerical_bounds.is_empty() {
                out.push_str(&format!(
                    "      数值/资源红线：{}\n",
                    s.numerical_bounds.join("；")
                ));
            }
        }
        out.push('\n');
    }

    if !book.forbids.is_empty() {
        out.push_str("【架构禁越红线（forbids）】\n");
        for fr in &book.forbids {
            out.push_str(&format!(
                "  × [{}] 严禁 {} 引用 {} —— 原因：{}\n",
                fr.id,
                fr.from.join(", "),
                fr.to.join(", "),
                fr.reason
            ));
        }
    }
    if !book.active_changes.is_empty() {
        out.push_str("\n【受审计重构窗口（change）】\n");
        for ch in &book.active_changes {
            out.push_str(&format!(
                "  ~ [{}] 允许变更 [{}]（有效期：{}，签批：{}）—— {}\n",
                ch.id,
                ch.allows.join(", "),
                ch.expires,
                ch.by.as_deref().unwrap_or("未具名"),
                ch.reason
            ));
        }
    }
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

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut count = 0usize;
    for ch in s.chars() {
        if count >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
        count += 1;
    }
    out
}

fn tier_color(tier: HonestTier) -> (&'static str, &'static str) {
    match tier {
        HonestTier::VerifiedHeld => ("#16a34a", "badge-green"),
        HonestTier::BoundedOrAttention => ("#d97706", "badge-amber"),
        HonestTier::ConfirmedViolation => ("#dc2626", "badge-red"),
        HonestTier::UnverifiedOrBlocked => ("#64748b", "badge-muted"),
    }
}

/// Deterministic zero-dependency interactive offline SVG binding graph connecting:
/// Column 1 (Intent `tobe`) -> Column 2 (Promise `relation`) -> Column 3 (Check/HW `subject`) -> Column 4 (Code Scope).
fn render_binding_graph_svg(book: &ContractBook) -> String {
    // Collect bounded visible rows (up to 28 promises so SVG remains crisp and scannable).
    struct Row<'a> {
        tobe_id: &'a str,
        tobe_label: String,
        rel_id: &'a str,
        rel_label: String,
        tier: HonestTier,
        subj_id: String,
        subj_label: String,
        scope_label: String,
    }
    let mut rows: Vec<Row<'_>> = Vec::new();
    for sec in &book.sections {
        for p in &sec.promises {
            if rows.len() >= 28 {
                break;
            }
            let (subj_id, subj_label, scope_label) = if let Some(s) = p.subjects.first() {
                let extra = if p.subjects.len() > 1 {
                    format!(" (+{})", p.subjects.len() - 1)
                } else {
                    String::new()
                };
                let dev_tag = if s.device_code != "any" {
                    format!(" [{}]", s.device_code.to_uppercase())
                } else {
                    String::new()
                };
                let scope_lbl = if !s.resolved_files.is_empty() {
                    format!("{} 个源码文件", s.resolved_files.len())
                } else if !s.scope_patterns.is_empty() {
                    truncate_chars(&s.scope_patterns.join(", "), 20)
                } else {
                    "未锁源码范围".to_string()
                };
                (
                    s.subject_id.clone(),
                    format!("{}{}{}", truncate_chars(&s.subject_id, 18), dev_tag, extra),
                    scope_lbl,
                )
            } else {
                (
                    "unbound".to_string(),
                    "未绑定检验器（留白）".to_string(),
                    "无源码锁".to_string(),
                )
            };
            rows.push(Row {
                tobe_id: &sec.tobe_id,
                tobe_label: truncate_chars(&sec.intent_text, 16),
                rel_id: &p.relation_id,
                rel_label: truncate_chars(&p.statement, 20),
                tier: p.honest_tier,
                subj_id,
                subj_label,
                scope_label,
            });
        }
    }

    let row_h = 46usize;
    let header_h = 42usize;
    let total_h = header_h + rows.len().max(1) * row_h + 24;
    let width = 1040usize;

    let mut svg = String::new();
    svg.push_str(&format!(
        "<svg viewBox=\"0 0 {width} {total_h}\" width=\"100%\" role=\"img\" aria-label=\"Praxis 契约绑定拓扑图\" style=\"max-width:1040px;height:auto;display:block;margin:0 auto;\">\n"
    ));
    svg.push_str("<defs><marker id=\"arrow\" viewBox=\"0 0 10 10\" refX=\"8\" refY=\"5\" markerWidth=\"6\" markerHeight=\"6\" orient=\"auto-start-reverse\"><path d=\"M 0 1 L 10 5 L 0 9 z\" fill=\"#94a3b8\"/></marker></defs>\n");

    // Column headers
    let cols = [
        (20usize, 200usize, "1. 核心意图 (Intent)"),
        (260usize, 260usize, "2. 承诺与毁约条件 (Promise)"),
        (560usize, 240usize, "3. 验收手艺与硬件边界 (Check)"),
        (840usize, 180usize, "4. 锁定源码范围 (Scope)"),
    ];
    for (x, w, title) in cols {
        svg.push_str(&format!(
            "<rect x=\"{x}\" y=\"8\" width=\"{w}\" height=\"26\" rx=\"6\" fill=\"var(--surface-2)\" stroke=\"var(--border)\"/>\n<text x=\"{}\" y=\"25\" text-anchor=\"middle\" font-size=\"12\" font-weight=\"700\" fill=\"var(--muted)\">{}</text>\n",
            x + w / 2,
            escape_html(title)
        ));
    }

    // Track tobe group spans to draw merged Intent boxes cleanly.
    let mut tobe_spans: Vec<(&str, String, usize, usize)> = Vec::new();
    for (idx, r) in rows.iter().enumerate() {
        if let Some(last) = tobe_spans.last_mut() {
            if last.0 == r.tobe_id {
                last.3 = idx;
                continue;
            }
        }
        tobe_spans.push((r.tobe_id, r.tobe_label.clone(), idx, idx));
    }

    for (tid, tlabel, start_i, end_i) in &tobe_spans {
        let y0 = header_h + start_i * row_h + 4;
        let h = (end_i - start_i + 1) * row_h - 10;
        let cy = y0 + h / 2;
        svg.push_str(&format!(
            "<g class=\"svg-node\" onclick=\"jumpTo('sec-{}')\" style=\"cursor:pointer\"><rect x=\"20\" y=\"{y0}\" width=\"200\" height=\"{h}\" rx=\"8\" fill=\"var(--accent-soft)\" stroke=\"var(--accent)\" stroke-width=\"1.2\"/><text x=\"120\" y=\"{}\" text-anchor=\"middle\" font-size=\"12\" font-weight=\"700\" fill=\"var(--fg)\">{}</text><text x=\"120\" y=\"{}\" text-anchor=\"middle\" font-size=\"10\" fill=\"var(--muted)\">{}</text></g>\n",
            escape_html(tid),
            cy.saturating_sub(2),
            escape_html(tlabel),
            cy + 13,
            escape_html(tid)
        ));
    }

    for (idx, r) in rows.iter().enumerate() {
        let y = header_h + idx * row_h + 4;
        let cy = y + 18;
        let (stroke_c, _) = tier_color(r.tier);

        // Edge 1 -> 2
        svg.push_str(&format!(
            "<line x1=\"220\" y1=\"{cy}\" x2=\"256\" y2=\"{cy}\" stroke=\"#94a3b8\" stroke-width=\"1.2\" marker-end=\"url(#arrow)\"/>\n"
        ));
        // Node 2 (Promise)
        svg.push_str(&format!(
            "<g class=\"svg-node\" onclick=\"jumpTo('rel-{}')\" style=\"cursor:pointer\"><rect x=\"260\" y=\"{y}\" width=\"260\" height=\"36\" rx=\"8\" fill=\"var(--card)\" stroke=\"{stroke_c}\" stroke-width=\"1.6\"/><circle cx=\"274\" cy=\"{cy}\" r=\"4.5\" fill=\"{stroke_c}\"/><text x=\"286\" y=\"{}\" font-size=\"11.5\" font-weight=\"600\" fill=\"var(--fg)\">{}</text><text x=\"286\" y=\"{}\" font-size=\"9.5\" fill=\"var(--muted)\">{}</text></g>\n",
            escape_html(r.rel_id),
            y + 16,
            escape_html(&r.rel_label),
            y + 30,
            escape_html(r.rel_id)
        ));
        // Edge 2 -> 3
        svg.push_str(&format!(
            "<line x1=\"520\" y1=\"{cy}\" x2=\"556\" y2=\"{cy}\" stroke=\"#94a3b8\" stroke-width=\"1.2\" marker-end=\"url(#arrow)\"/>\n"
        ));
        // Node 3 (Check / Subject)
        let subj_stroke = if r.subj_id == "unbound" {
            "#d97706"
        } else {
            "var(--border)"
        };
        svg.push_str(&format!(
            "<g class=\"svg-node\" onclick=\"jumpTo('rel-{}')\" style=\"cursor:pointer\"><rect x=\"560\" y=\"{y}\" width=\"240\" height=\"36\" rx=\"8\" fill=\"var(--surface-2)\" stroke=\"{subj_stroke}\" stroke-width=\"1.2\"/><text x=\"680\" y=\"{}\" text-anchor=\"middle\" font-size=\"11\" font-weight=\"600\" fill=\"var(--fg)\">{}</text></g>\n",
            escape_html(r.rel_id),
            y + 22,
            escape_html(&r.subj_label)
        ));
        // Edge 3 -> 4
        svg.push_str(&format!(
            "<line x1=\"800\" y1=\"{cy}\" x2=\"836\" y2=\"{cy}\" stroke=\"#94a3b8\" stroke-width=\"1.2\" marker-end=\"url(#arrow)\"/>\n"
        ));
        // Node 4 (Scope)
        svg.push_str(&format!(
            "<rect x=\"840\" y=\"{y}\" width=\"180\" height=\"36\" rx=\"8\" fill=\"var(--card)\" stroke=\"var(--border)\" stroke-width=\"1.1\"/><text x=\"930\" y=\"{}\" text-anchor=\"middle\" font-size=\"11\" fill=\"var(--muted)\">{}</text>\n",
            y + 22,
            escape_html(&r.scope_label)
        ));
    }

    if book.total_relations > rows.len() {
        svg.push_str(&format!(
            "<text x=\"{}\" y=\"{}\" text-anchor=\"middle\" font-size=\"11\" fill=\"var(--muted)\">（拓扑图展示前 {} 条承诺；其余 {} 条详见下方完整契约卡片）</text>\n",
            width / 2,
            total_h - 6,
            rows.len(),
            book.total_relations - rows.len()
        ));
    }
    svg.push_str("</svg>\n");
    svg
}

/// Standalone zero-network offline HTML rendering of the Human Contract Book (`praxis explain --format html`).
pub fn render_contract_book_html(book: &ContractBook) -> String {
    let mut html = String::with_capacity(24_576);
    html.push_str(
        r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Praxis 人话《契约书》 — Contract Book</title>
<style>
:root {
  --bg: #f8fafc; --fg: #0f172a; --muted: #475569; --card: #ffffff;
  --surface-2: #f1f5f9; --border: #e2e8f0; --accent: #6750a4; --accent-soft: #f3efff;
  --green: #15803d; --green-bg: #dcfce7;
  --amber: #b45309; --amber-bg: #fef3c7;
  --red: #b91c1c; --red-bg: #fee2e2;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0f172a; --fg: #f1f5f9; --muted: #94a3b8; --card: #1e293b;
    --surface-2: #0b1220; --border: #334155; --accent: #a78bfa; --accent-soft: #2e1f4d;
    --green: #4ade80; --green-bg: #14532d;
    --amber: #fbbf24; --amber-bg: #451a03;
    --red: #f87171; --red-bg: #450a0a;
  }
}
* { box-sizing: border-box; }
body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif; background: var(--bg); color: var(--fg); line-height: 1.6; }
.wrap { max-width: 1120px; margin: 0 auto; padding: 24px 20px 64px; }
header { margin-bottom: 20px; border-bottom: 1px solid var(--border); padding-bottom: 16px; }
h1 { margin: 0 0 6px; font-size: 24px; letter-spacing: -0.01em; }
.subtitle { margin: 0; color: var(--muted); font-size: 14px; }
.kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 12px; margin: 18px 0; }
.kpi { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; }
.kpi-num { font-size: 26px; font-weight: 800; line-height: 1.1; }
.kpi-label { font-size: 12px; color: var(--muted); margin-top: 4px; }
.card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px 20px; margin: 16px 0; }
.card h2 { margin: 0 0 12px; font-size: 17px; }
.badge { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 12px; font-weight: 700; }
.badge-green { background: var(--green-bg); color: var(--green); }
.badge-amber { background: var(--amber-bg); color: var(--amber); }
.badge-red { background: var(--red-bg); color: var(--red); }
.badge-muted { background: var(--surface-2); color: var(--muted); }
.alert-box { border-left: 4px solid var(--red); background: var(--red-bg); color: var(--fg); border-radius: 8px; padding: 12px 16px; margin: 14px 0; }
.warn-box { border-left: 4px solid var(--amber); background: var(--amber-bg); color: var(--fg); border-radius: 8px; padding: 12px 16px; margin: 14px 0; }
.promise { border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; margin: 12px 0; background: var(--card); }
.promise-head { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 8px; }
.promise-title { font-weight: 700; font-size: 15px; }
.grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 10px; margin-top: 8px; }
.kv { background: var(--surface-2); border-radius: 8px; padding: 10px 12px; font-size: 13px; }
.kv b { display: block; font-size: 11px; color: var(--muted); text-transform: uppercase; margin-bottom: 3px; }
code { font-family: var(--mono); font-size: 12px; background: var(--surface-2); padding: 1px 5px; border-radius: 4px; word-break: break-all; }
.cmd-box { font-family: var(--mono); font-size: 12px; background: var(--surface-2); border: 1px solid var(--border); padding: 10px 12px; border-radius: 8px; margin-top: 8px; display: flex; justify-content: space-between; align-items: center; gap: 10px; }
.btn { border: 1px solid var(--border); background: var(--card); color: var(--fg); padding: 6px 12px; border-radius: 8px; cursor: pointer; font-size: 12px; font-weight: 600; }
.btn-primary { background: var(--accent); color: #fff; border-color: var(--accent); }
.filter-bar { display: flex; flex-wrap: wrap; gap: 8px; margin: 12px 0; }
.filter-btn.active { background: var(--accent); color: #fff; border-color: var(--accent); }
.ask-card { border: 1px solid var(--accent); border-radius: 10px; padding: 14px 16px; margin: 10px 0; background: var(--accent-soft); }
.ask-opts { display: flex; flex-wrap: wrap; gap: 8px; margin: 8px 0; }
.ask-opts label { background: var(--card); border: 1px solid var(--border); padding: 6px 10px; border-radius: 8px; cursor: pointer; font-size: 13px; }
input.reason-in { width: 100%; padding: 7px 10px; border: 1px solid var(--border); border-radius: 8px; background: var(--card); color: var(--fg); font-size: 13px; margin-top: 6px; }
.hidden { display: none !important; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 8px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { color: var(--muted); font-weight: 700; }
.svg-wrap { overflow-x: auto; padding: 6px 0; }
</style>
</head>
<body>
<div class="wrap">
"#,
    );

    let overall_badge = if !book.kernel_checked || book.confirmed_violation > 0 || book.deception_blocking_count > 0 {
        "<span class=\"badge badge-red\">存在阻断/破损/欺骗风险</span>"
    } else if book.unverified_or_blocked > 0 || book.open_asks_count > 0 || !book.clean {
        "<span class=\"badge badge-amber\">部分保住 / 仍有诚实留白或待拍板项</span>"
    } else {
        "<span class=\"badge badge-green\">全部承诺已在核验范围内保住</span>"
    };

    html.push_str(&format!(
        "<header><h1>Praxis 人话《契约书》 {overall_badge}</h1><p class=\"subtitle\">契约入口：<code>{}</code> · 内核指纹：<code>{}..</code> · 零外网离线生成（无需阅读任何 DSL 语法即可审查全部承诺、检验方式、硬件红线与源码范围）</p></header>\n",
        escape_html(&book.spec_path),
        escape_html(&book.kernel_build_id[..book.kernel_build_id.len().min(12)])
    ));

    // KPI Grid — consistent with handback: total held = verified_held + bounded_or_attention
    let total_held = book.verified_held.saturating_add(book.bounded_or_attention);
    let total_not_held = book
        .confirmed_violation
        .saturating_add(book.unverified_or_blocked);
    let cov_disp = match book.scope_coverage_pct {
        Some(pct) => format!("{pct}%"),
        None => format!("{} 文件", book.total_scoped_files),
    };
    let held_sub = if book.verified_held > 0 && book.bounded_or_attention > 0 {
        format!(
            "已保住 / 总承诺数（强核验 {} · 有限测试/范围 {}）",
            book.verified_held, book.bounded_or_attention
        )
    } else if book.bounded_or_attention > 0 {
        format!(
            "已保住 / 总承诺数（{} 项经有限测试/边界核验）",
            book.bounded_or_attention
        )
    } else {
        "已保住 / 总承诺数".to_string()
    };
    html.push_str("<div class=\"kpi-grid\">");
    html.push_str(&format!(
        "<div class=\"kpi\"><div class=\"kpi-num\" style=\"color:var(--green)\">{total_held}/{}</div><div class=\"kpi-label\">{held_sub}</div></div>",
        book.total_relations
    ));
    html.push_str(&format!(
        "<div class=\"kpi\"><div class=\"kpi-num\" style=\"color:var(--amber)\">{total_not_held}</div><div class=\"kpi-label\">尚未保住 / 留白 / 待定 / 阻断</div></div>"
    ));
    html.push_str(&format!(
        "<div class=\"kpi\"><div class=\"kpi-num\" style=\"color:var(--accent)\">{}</div><div class=\"kpi-label\">待委托人拍板决策</div></div>",
        book.open_asks_count
    ));
    html.push_str(&format!(
        "<div class=\"kpi\"><div class=\"kpi-num\">{}</div><div class=\"kpi-label\">源码防线覆盖（锁 {} 文件）</div></div>",
        cov_disp, book.total_scoped_files
    ));
    if book.deception_blocking_count > 0 || book.deception_warning_count > 0 {
        html.push_str(&format!(
            "<div class=\"kpi\"><div class=\"kpi-num\" style=\"color:var(--red)\">{}</div><div class=\"kpi-label\">反欺骗阻断（提醒 {}）</div></div>",
            book.deception_blocking_count, book.deception_warning_count
        ));
    }
    if book.gpu_guarded_subjects > 0 || book.numerical_guarded_subjects > 0 {
        html.push_str(&format!(
            "<div class=\"kpi\"><div class=\"kpi-num\">{} / {}</div><div class=\"kpi-label\">GPU 设备红线 / 数值误差红线</div></div>",
            book.gpu_guarded_subjects, book.numerical_guarded_subjects
        ));
    }
    html.push_str("</div>\n");

    // Deception findings box
    if !book.deception_findings.is_empty() {
        let box_cls = if book.deception_blocking_count > 0 {
            "alert-box"
        } else {
            "warn-box"
        };
        html.push_str(&format!("<div class=\"{box_cls}\"><strong>反欺骗与契约诚实度审查发现（{} 项）</strong><ul>", book.deception_findings.len()));
        for df in &book.deception_findings {
            let sev = if df.blocking { "阻断 BLOCK" } else { "提醒 WARN" };
            html.push_str(&format!(
                "<li><code>[{} | {}]</code> {}（第 {} 行）：{}</li>",
                sev,
                escape_html(df.code),
                escape_html(&df.entity),
                df.line,
                escape_html(&df.message)
            ));
        }
        html.push_str("</ul></div>\n");
    }

    // Interactive Decision Builder for Open Asks
    if !book.open_asks.is_empty() {
        html.push_str("<section class=\"card\"><h2>等待你拍板的决策（交互式命令生成器）</h2><p class=\"subtitle\">选择你的决定后，复制下方命令在终端运行；Praxis 会展示语义差异并写入决策，但<strong>绝不静默篡改或自动重锁 <code>.pins</code></strong>，一切变更由你最终确认。</p>");
        for a in &book.open_asks {
            let aid = escape_html(&a.id);
            html.push_str(&format!(
                "<div class=\"ask-card\" data-ask=\"{aid}\"><div><strong>问题 [<code>{aid}</code>]：{}</strong></div>",
                escape_html(&a.question)
            ));
            if let Some(why) = &a.why {
                html.push_str(&format!("<div style=\"font-size:13px;color:var(--muted);margin-top:4px;\">为何必须由人定：{}</div>", escape_html(why)));
            }
            let opts_vec: Vec<String> = a
                .options
                .as_deref()
                .map(|o| {
                    o.split(['|', '/', '；', ';'])
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .filter(|v: &Vec<String>| !v.is_empty())
                .unwrap_or_else(|| {
                    vec![
                        "同意当前边界并继续推进".to_string(),
                        "收紧约束并补齐实证后再交付".to_string(),
                    ]
                });
            html.push_str("<div class=\"ask-opts\">");
            for (oi, opt) in opts_vec.iter().enumerate() {
                let checked = if oi == 0 { " checked" } else { "" };
                html.push_str(&format!(
                    "<label><input type=\"radio\" name=\"opt-{aid}\" value=\"{}\"{checked} onchange=\"updateCmd('{aid}')\"> {}</label>",
                    escape_html(opt),
                    escape_html(opt)
                ));
            }
            html.push_str("</div>");
            html.push_str(&format!(
                "<input class=\"reason-in\" id=\"why-{aid}\" placeholder=\"补充理由（可选，例如：面向生产客户必须严守精度上限）\" oninput=\"updateCmd('{aid}')\">"
            ));
            let init_cmd = format!(
                "praxis apply-decision {} --ask {} --by owner --decision \"{}\"",
                book.spec_path,
                a.id,
                escape_str(&opts_vec[0])
            );
            html.push_str(&format!(
                "<div class=\"cmd-box\"><code id=\"cmd-{aid}\">{}</code><button class=\"btn btn-primary\" onclick=\"copyCmd('{aid}', this)\">复制拍板命令</button></div></div>",
                escape_html(&init_cmd)
            ));
        }
        html.push_str("</section>\n");
    }

    // Filter Bar
    let hw_btn = if book.gpu_guarded_subjects > 0 || book.numerical_guarded_subjects > 0 {
        "<button class=\"btn filter-btn\" onclick=\"filterCards('hw', this)\">只看 GPU / 数值红线</button>"
    } else {
        ""
    };
    html.push_str(&format!(
        "<div class=\"filter-bar\"><button class=\"btn filter-btn active\" onclick=\"filterCards('all', this)\">显示全部承诺</button><button class=\"btn filter-btn\" onclick=\"filterCards('attention', this)\">只看缺口/留白/警报</button>{hw_btn}</div>\n"
    ));

    // Collapsible Offline SVG Binding Graph (tucked cleanly so human promises stay primary)
    html.push_str("<section class=\"card\"><details><summary style=\"cursor:pointer;font-weight:700;\">契约绑定拓扑图（按需展开：意图 → 承诺 → 验收手艺 → 锁定源码）</summary><div class=\"svg-wrap\" style=\"margin-top:12px;\">");
    html.push_str(&render_binding_graph_svg(book));
    html.push_str("</div></details></section>\n");

    // Intent Sections & Promise Cards
    for (idx, sec) in book.sections.iter().enumerate() {
        html.push_str(&format!(
            "<section class=\"card\" id=\"sec-{}\"><h2>核心意图 {}：{}</h2>",
            escape_html(&sec.tobe_id),
            idx + 1,
            escape_html(&sec.intent_text)
        ));
        for p in &sec.promises {
            let (_, badge_cls) = tier_color(p.honest_tier);
            let is_attention = p.honest_tier != HonestTier::VerifiedHeld || !p.warning_notes.is_empty();
            let has_hw = p.subjects.iter().any(|s| s.device_code != "any" || !s.numerical_bounds.is_empty());
            html.push_str(&format!(
                "<div class=\"promise\" id=\"rel-{}\" data-attention=\"{}\" data-hw=\"{}\">",
                escape_html(&p.relation_id),
                if is_attention { "1" } else { "0" },
                if has_hw { "1" } else { "0" }
            ));
            html.push_str(&format!(
                "<div class=\"promise-head\"><span class=\"badge {badge_cls}\">{}</span><span class=\"promise-title\">{}</span><code>{}</code></div>",
                escape_html(p.honest_tier.human_label_zh()),
                escape_html(&p.statement),
                escape_html(&p.relation_id)
            ));
            html.push_str("<div class=\"grid2\">");
            html.push_str(&format!(
                "<div class=\"kv\"><b>怎么算毁约（Cancel 检验）</b>{}</div>",
                escape_html(&p.cancel)
            ));
            html.push_str(&format!(
                "<div class=\"kv\"><b>当前核验态与强度</b>{}<br><span style=\"color:var(--muted)\">{} · {}</span></div>",
                escape_html(&p.status_label_zh),
                escape_html(&p.source_label),
                escape_html(&p.determinacy_label)
            ));
            html.push_str("</div>");

            for s in &p.subjects {
                html.push_str("<div class=\"grid2\">");
                let mut check_desc = format!("{}（{}）", escape_html(&s.kind_plain_zh), escape_html(&s.instrument_label));
                if let Some(cmd) = &s.run_preview {
                    check_desc.push_str(&format!("<br><code>{}</code>", escape_html(cmd)));
                }
                if let Some(art) = &s.artifact {
                    check_desc.push_str(&format!("<br>工件：<code>{}</code>", escape_html(art)));
                }
                html.push_str(&format!(
                    "<div class=\"kv\"><b>实际验收手艺 [{}]</b>{check_desc}</div>",
                    escape_html(&s.subject_id)
                ));
                let mut hw_desc = escape_html(&s.device_plain_zh);
                if !s.numerical_bounds.is_empty() {
                    hw_desc.push_str(&format!(
                        "<br><strong>红线：</strong>{}",
                        escape_html(&s.numerical_bounds.join("；"))
                    ));
                }
                if !s.anchors.is_empty() {
                    let anc: Vec<String> = s
                        .anchors
                        .iter()
                        .map(|a| format!("<code>{}</code>", escape_html(a)))
                        .collect();
                    hw_desc.push_str(&format!("<br><strong>语义锚点：</strong>{}", anc.join(" ")));
                }
                if !s.resolved_files.is_empty() {
                    let preview: Vec<String> = s
                        .resolved_files
                        .iter()
                        .take(5)
                        .map(|f| format!("<code>{}</code>", escape_html(f)))
                        .collect();
                    let extra = if s.resolved_files.len() > 5 {
                        format!(" 等共 {} 个文件", s.resolved_files.len())
                    } else {
                        String::new()
                    };
                    hw_desc.push_str(&format!("<br>锁定源码：{}{}", preview.join(" "), extra));
                }
                html.push_str(&format!("<div class=\"kv\"><b>硬件/数值红线与锁定代码</b>{hw_desc}</div>"));
                html.push_str("</div>");
            }
            if !p.rejected_alternatives.is_empty() {
                html.push_str("<div class=\"kv\" style=\"margin-top:8px;\"><b>已否决替代方案（切勿回退）</b>");
                for rej in &p.rejected_alternatives {
                    html.push_str(&format!("<div>✗ {}</div>", escape_html(rej)));
                }
                html.push_str("</div>");
            }
            if !p.warning_notes.is_empty() {
                html.push_str("<div class=\"warn-box\" style=\"margin-top:10px;\">");
                for w in &p.warning_notes {
                    html.push_str(&format!("<div>• {}</div>", escape_html(w)));
                }
                html.push_str("</div>");
            }
            html.push_str("</div>\n");
        }
        html.push_str("</section>\n");
    }

    if !book.unbound_subjects.is_empty() {
        html.push_str("<section class=\"card\"><h2>已声明待挂接实测的验收手艺（尚未绑定绿灯声明）</h2>");
        for s in &book.unbound_subjects {
            html.push_str("<div class=\"promise\" data-attention=\"1\" data-hw=\"1\"><div class=\"grid2\">");
            let mut check_desc = format!(
                "{}（{}）",
                escape_html(&s.kind_plain_zh),
                escape_html(&s.instrument_label)
            );
            if let Some(cmd) = &s.run_preview {
                check_desc.push_str(&format!("<br><code>{}</code>", escape_html(cmd)));
            }
            html.push_str(&format!(
                "<div class=\"kv\"><b>待绑验收手艺 [{}]</b>{check_desc}</div>",
                escape_html(&s.subject_id)
            ));
            let mut hw_desc = escape_html(&s.device_plain_zh);
            if !s.numerical_bounds.is_empty() {
                hw_desc.push_str(&format!(
                    "<br><strong>红线：</strong>{}",
                    escape_html(&s.numerical_bounds.join("；"))
                ));
            }
            if !s.anchors.is_empty() {
                let anc: Vec<String> = s
                    .anchors
                    .iter()
                    .map(|a| format!("<code>{}</code>", escape_html(a)))
                    .collect();
                hw_desc.push_str(&format!("<br><strong>语义锚点：</strong>{}", anc.join(" ")));
            }
            if !s.scope_patterns.is_empty() {
                hw_desc.push_str(&format!(
                    "<br><strong>声明源码范围：</strong>{}",
                    escape_html(&s.scope_patterns.join(", "))
                ));
            }
            html.push_str(&format!("<div class=\"kv\"><b>硬件与数值边界</b>{hw_desc}</div>"));
            html.push_str("</div></div>\n");
        }
        html.push_str("</section>\n");
    }

    if !book.forbids.is_empty() {
        html.push_str("<section class=\"card\"><h2>架构禁越红线（forbids）</h2><table><thead><tr><th>规则</th><th>禁止方向</th><th>业务/架构原因</th></tr></thead><tbody>");
        for fr in &book.forbids {
            html.push_str(&format!(
                "<tr><td><code>{}</code></td><td><code>{}</code> ↛ <code>{}</code></td><td>{}</td></tr>",
                escape_html(&fr.id),
                escape_html(&fr.from.join(", ")),
                escape_html(&fr.to.join(", ")),
                escape_html(&fr.reason)
            ));
        }
        html.push_str("</tbody></table></section>\n");
    }

    if !book.active_changes.is_empty() {
        html.push_str("<section class=\"card\"><h2>已授权变更窗口（change）</h2><table><thead><tr><th>变更单</th><th>允许影响范围</th><th>授权人 / 截止</th><th>原因</th></tr></thead><tbody>");
        for ch in &book.active_changes {
            let allows = if ch.allows.is_empty() {
                "（未限定）".to_string()
            } else {
                ch.allows.join(", ")
            };
            let meta = format!(
                "{} / {}",
                ch.by.as_deref().unwrap_or("未标注"),
                if ch.expires.is_empty() {
                    "未设截止"
                } else {
                    ch.expires.as_str()
                }
            );
            html.push_str(&format!(
                "<tr><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
                escape_html(&ch.id),
                escape_html(&allows),
                escape_html(&meta),
                escape_html(&ch.reason)
            ));
        }
        html.push_str("</tbody></table></section>\n");
    }

    html.push_str(&format!(
        r#"</div>
<script>
var SPEC_PATH = "{}";
function jumpTo(id) {{
  var el = document.getElementById(id);
  if (el) el.scrollIntoView({{ behavior: 'smooth', block: 'center' }});
}}
function filterCards(mode, btn) {{
  var btns = document.querySelectorAll('.filter-btn');
  for (var i = 0; i < btns.length; i++) btns[i].classList.remove('active');
  if (btn) btn.classList.add('active');
  var cards = document.querySelectorAll('.promise');
  for (var j = 0; j < cards.length; j++) {{
    var c = cards[j];
    if (mode === 'all') c.classList.remove('hidden');
    else if (mode === 'attention') c.classList.toggle('hidden', c.getAttribute('data-attention') !== '1');
    else if (mode === 'hw') c.classList.toggle('hidden', c.getAttribute('data-hw') !== '1');
  }}
}}
function updateCmd(aid) {{
  var sel = document.querySelector('input[name="opt-' + aid + '"]:checked');
  var dec = sel ? sel.value : '';
  var whyEl = document.getElementById('why-' + aid);
  var why = whyEl ? whyEl.value.trim() : '';
  var esc = function(s) {{ return s.replace(/\\/g, '\\\\').replace(/"/g, '\\"'); }};
  var cmd = 'praxis apply-decision ' + SPEC_PATH + ' --ask ' + aid + ' --by owner --decision "' + esc(dec) + '"';
  if (why) cmd += ' --why "' + esc(why) + '"';
  var out = document.getElementById('cmd-' + aid);
  if (out) out.textContent = cmd;
}}
function copyCmd(aid, btn) {{
  var out = document.getElementById('cmd-' + aid);
  if (!out) return;
  var txt = out.textContent;
  if (navigator.clipboard && navigator.clipboard.writeText) {{
    navigator.clipboard.writeText(txt).then(function() {{ btn.textContent = '已复制'; setTimeout(function(){{ btn.textContent = '复制拍板命令'; }}, 1500); }});
  }}
}}
</script>
</body>
</html>
"#,
        escape_str(&book.spec_path)
    ));
    html
}

/// Parameters for zero-syntax contract drafting (`praxis draft`).
#[derive(Debug, Clone)]
pub struct DraftSpecInput {
    pub tobe_id: String,
    pub tobe_text: String,
    pub relation_id: String,
    pub promise_statement: String,
    pub cancel_condition: String,
    pub subject_id: String,
    pub kind: SubjectKind,
    pub run_cmd: String,
    pub scope: Vec<String>,
    pub device: Option<DeviceTarget>,
    pub max_abs_err: Option<String>,
    pub max_rel_err: Option<String>,
    pub forbid_nan: bool,
    pub forbid_oom: bool,
    pub deterministic_runs: Option<usize>,
    pub source: String,
}

/// Pure zero-I/O generator for `praxis draft`, guaranteeing valid parseable PX 0.5 syntax.
pub fn render_draft_px(d: &DraftSpecInput) -> String {
    let mut out = String::new();
    out.push_str("# Drafted by `praxis draft` — review the Human Contract Book before running `praxis pin`\n\n");
    out.push_str(&format!(
        "tobe {} \"{}\" by=owner\n\n",
        d.tobe_id,
        escape_str(&d.tobe_text)
    ));
    out.push_str(&format!(
        "relation {} \"{}\" {{\n    under={},\n    cancel=\"{}\",\n    source=\"{}\"\n}}\n\n",
        d.relation_id,
        escape_str(&d.promise_statement),
        d.tobe_id,
        escape_str(&d.cancel_condition),
        escape_str(&d.source)
    ));
    let mut subj_fields = vec![
        format!("kind={}", d.kind.as_str()),
        format!("run=\"{}\"", escape_str(&d.run_cmd)),
    ];
    if !d.scope.is_empty() {
        let joined: Vec<String> = d
            .scope
            .iter()
            .map(|s| format!("\"{}\"", escape_str(s)))
            .collect();
        subj_fields.push(format!("scope=[{}]", joined.join(", ")));
    }
    if let Some(dev) = d.device {
        if dev != DeviceTarget::Any {
            subj_fields.push(format!("device=\"{}\"", dev.as_str()));
        }
    }
    if let Some(ref ae) = d.max_abs_err {
        subj_fields.push(format!("max_abs_err=\"{}\"", escape_str(ae)));
    }
    if let Some(ref re) = d.max_rel_err {
        subj_fields.push(format!("max_rel_err=\"{}\"", escape_str(re)));
    }
    if d.forbid_nan {
        subj_fields.push("forbid_nan=true".to_string());
    }
    if d.forbid_oom {
        subj_fields.push("forbid_oom=true".to_string());
    }
    if let Some(runs) = d.deterministic_runs {
        if runs > 1 {
            subj_fields.push(format!("deterministic_runs={runs}"));
        }
    }
    out.push_str(&format!(
        "subject {} {{\n    {}\n}}\n\n",
        d.subject_id,
        subj_fields.join(",\n    ")
    ));
    out.push_str(&format!(
        "claim c_{} for {} {{\n    modality=sorry,\n    verdict=sorry,\n    detail=\"起草契约，待首次实测观测后绑定证据\"\n}}\n",
        d.relation_id, d.relation_id
    ));
    out
}
