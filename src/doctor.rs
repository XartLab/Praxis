//! Offline workspace & contract health diagnostics (`praxis doctor`).
//!
//! Modeled on `0xff-ai/ael`'s `doctor` command with zero external dependencies:
//! checks toolchain/kernel build-ID alignment, Git base availability, `.px` parse &
//! verification status, `.pins` integrity, `.obs.jsonl` hash-chain & slot hygiene,
//! installed `skills/` drift vs embedded skills, and `praxis vet` blind-spot summary.

use crate::pin::{compute_pins, read_pins_file, verify_pins};
use crate::praxis::populate_artifacts_from_dir;
use crate::runner::read_and_verify_log;
use crate::skill::verify_installed_skills;
use praxis_kernel::ir::escape_str;
use praxis_kernel::praxis::{verify_praxis_pure, VerifyOptions};
use praxis_kernel::vet::{is_vettable_source_path, vet_program_pure};
use praxis_kernel::PRAXIS_KERNEL_BUILD_ID;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
}

impl CheckStatus {
    pub fn badge(self) -> &'static str {
        match self {
            Self::Ok => "[OK]",
            Self::Warn => "[WARN]",
            Self::Fail => "[FAIL]",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorCheck {
    pub id: &'static str,
    pub label: &'static str,
    pub status: CheckStatus,
    pub detail: String,
    pub fix: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DoctorReport {
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    pub fn has_failures(&self) -> bool {
        self.checks.iter().any(|c| c.status == CheckStatus::Fail)
    }

    pub fn to_text(&self) -> String {
        let ok = self
            .checks
            .iter()
            .filter(|c| c.status == CheckStatus::Ok)
            .count();
        let warn = self
            .checks
            .iter()
            .filter(|c| c.status == CheckStatus::Warn)
            .count();
        let fail = self
            .checks
            .iter()
            .filter(|c| c.status == CheckStatus::Fail)
            .count();
        let mut lines = vec![format!(
            "PRAXIS DOCTOR — {} ok, {} warn, {} fail (kernel_build_id={}..)",
            ok,
            warn,
            fail,
            &PRAXIS_KERNEL_BUILD_ID[..12]
        )];
        for c in &self.checks {
            lines.push(format!(
                "  {:<6} {:<16} {}",
                c.status.badge(),
                c.label,
                c.detail
            ));
            if let Some(fix) = &c.fix {
                lines.push(format!("         fix: {fix}"));
            }
        }
        lines.join("\n")
    }

    pub fn to_json(&self) -> String {
        let items: Vec<String> = self
            .checks
            .iter()
            .map(|c| {
                let fix_json = match &c.fix {
                    Some(f) => format!("\"{}\"", escape_str(f)),
                    None => "null".to_string(),
                };
                format!(
                    "{{\"id\":\"{}\",\"label\":\"{}\",\"status\":\"{}\",\"detail\":\"{}\",\"fix\":{}}}",
                    escape_str(c.id),
                    escape_str(c.label),
                    c.status.as_str(),
                    escape_str(&c.detail),
                    fix_json
                )
            })
            .collect();
        format!(
            "{{\"kernel_version\":\"0.5.0\",\"kernel_build_id\":\"{}\",\"ok\":{},\"checks\":[{}]}}",
            PRAXIS_KERNEL_BUILD_ID,
            !self.has_failures(),
            items.join(",")
        )
    }
}

fn collect_sources_iterative(root_dir: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut stack = vec![root_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let s = fname.to_string_lossy();
            if matches!(
                s.as_ref(),
                ".git"
                    | "target"
                    | "node_modules"
                    | ".praxis"
                    | ".scratch"
                    | "__pycache__"
                    | ".venv"
                    | "venv"
            ) {
                continue;
            }
            let path = entry.path();
            if let Ok(ft) = entry.file_type() {
                if ft.is_dir() {
                    stack.push(path);
                } else if ft.is_file() {
                    if let Ok(rel) = path.strip_prefix(root_dir) {
                        let norm = rel.to_string_lossy().replace('\\', "/");
                        if is_vettable_source_path(&norm) {
                            out.insert(norm);
                        }
                    }
                }
            }
        }
    }
    out
}

fn check_praxis_core_sibling() -> DoctorCheck {
    let name = if cfg!(windows) {
        "praxis-core.exe"
    } else {
        "praxis-core"
    };
    let sibling = env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(|d| d.join(name)));
    let candidate = sibling.filter(|p| p.exists()).unwrap_or_else(|| PathBuf::from(name));
    match Command::new(&candidate).arg("--version").output() {
        Ok(out) if out.status.success() => {
            let txt = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if txt.contains(PRAXIS_KERNEL_BUILD_ID) {
                DoctorCheck {
                    id: "toolchain",
                    label: "Toolchain",
                    status: CheckStatus::Ok,
                    detail: format!(
                        "praxis & praxis-core build_id matched ({}..)",
                        &PRAXIS_KERNEL_BUILD_ID[..12]
                    ),
                    fix: None,
                }
            } else {
                DoctorCheck {
                    id: "toolchain",
                    label: "Toolchain",
                    status: CheckStatus::Warn,
                    detail: format!(
                        "praxis-core build_id differs from praxis ('{txt}' vs {}..)",
                        &PRAXIS_KERNEL_BUILD_ID[..12]
                    ),
                    fix: Some("rebuild workspace bins together (`cargo build --workspace --offline --bins`)".to_string()),
                }
            }
        }
        _ => DoctorCheck {
            id: "toolchain",
            label: "Toolchain",
            status: CheckStatus::Warn,
            detail: format!(
                "praxis 0.5.0 ready ({}..), sibling praxis-core not found on PATH",
                &PRAXIS_KERNEL_BUILD_ID[..12]
            ),
            fix: Some("build both binaries (`cargo build --workspace --offline --bins`)".to_string()),
        },
    }
}

fn check_git(root_dir: &Path, git_base: Option<&str>) -> DoctorCheck {
    let rev = git_base.unwrap_or("HEAD");
    match Command::new("git")
        .args(["rev-parse", "--verify", rev])
        .current_dir(root_dir)
        .output()
    {
        Ok(out) if out.status.success() => {
            let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let short = if sha.len() >= 12 { &sha[..12] } else { &sha };
            DoctorCheck {
                id: "git",
                label: "Git anchor",
                status: CheckStatus::Ok,
                detail: format!("ref '{rev}' resolved to {short}.."),
                fix: None,
            }
        }
        Ok(_) => DoctorCheck {
            id: "git",
            label: "Git anchor",
            status: CheckStatus::Warn,
            detail: format!("Git ref '{rev}' not available in '{}'", root_dir.display()),
            fix: Some(format!("initialize Git or pass an existing `--git-base <rev>`")),
        },
        Err(_) => DoctorCheck {
            id: "git",
            label: "Git anchor",
            status: CheckStatus::Warn,
            detail: "git executable not found on PATH".to_string(),
            fix: Some("install git to enable --git-base tamper anchors and --diff-base".to_string()),
        },
    }
}

pub fn run_doctor(
    px_path: &Path,
    root_opt: Option<&Path>,
    git_base: Option<&str>,
    slot_opt: Option<&str>,
) -> DoctorReport {
    let base_dir = px_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let root_dir = root_opt.unwrap_or(base_dir);

    let mut checks = Vec::new();
    checks.push(check_praxis_core_sibling());
    checks.push(check_git(root_dir, git_base));

    // Check installed skills if `<root>/skills` exists
    if root_dir.join("skills").exists() {
        match verify_installed_skills(root_dir, "skills") {
            Ok(items) => {
                let drifted: Vec<&str> = items
                    .iter()
                    .filter(|i| i.status != "ok")
                    .map(|i| i.name.as_str())
                    .collect();
                if drifted.is_empty() {
                    checks.push(DoctorCheck {
                        id: "skills",
                        label: "Agent skills",
                        status: CheckStatus::Ok,
                        detail: format!("{}/{} canonical skills verified", items.len(), items.len()),
                        fix: None,
                    });
                } else {
                    checks.push(DoctorCheck {
                        id: "skills",
                        label: "Agent skills",
                        status: CheckStatus::Warn,
                        detail: format!("drifted or missing skills: {}", drifted.join(", ")),
                        fix: Some("run `praxis skill install` to refresh managed skills".to_string()),
                    });
                }
            }
            Err(e) => checks.push(DoctorCheck {
                id: "skills",
                label: "Agent skills",
                status: CheckStatus::Warn,
                detail: e,
                fix: Some("run `praxis skill verify`".to_string()),
            }),
        }
    }

    // Parse .px file (including transitive `import` modules)
    let (prog, hist) = match crate::load_from_path(px_path) {
        Ok((prog, hist, mods)) => {
            let mod_note = if mods.len() > 1 {
                format!(", {} modules", mods.len())
            } else {
                String::new()
            };
            checks.push(DoctorCheck {
                id: "spec",
                label: "PX contract",
                status: CheckStatus::Ok,
                detail: format!(
                    "{} parsed ({} relations, {} subjects, {} claims{})",
                    px_path.display(),
                    prog.relations.len(),
                    prog.subjects.len(),
                    prog.claims.len(),
                    mod_note
                ),
                fix: None,
            });
            (prog, hist)
        }
        Err(e) => {
            checks.push(DoctorCheck {
                id: "spec",
                label: "PX contract",
                status: CheckStatus::Fail,
                detail: format!("load/parse error: {e}"),
                fix: Some(format!(
                    "fix missing files or syntax/import errors in '{}'",
                    px_path.display()
                )),
            });
            return DoctorReport { checks };
        }
    };

    // Pins check
    let mut pins_os = px_path.as_os_str().to_os_string();
    pins_os.push(".pins");
    let pins_path = PathBuf::from(pins_os);
    if pins_path.exists() {
        match read_pins_file(&pins_path) {
            Ok(saved) => {
                let cur = compute_pins(&prog, Some(base_dir));
                let drifts = verify_pins(&saved, &cur);
                if drifts.is_empty() {
                    checks.push(DoctorCheck {
                        id: "pins",
                        label: "Pin lock",
                        status: CheckStatus::Ok,
                        detail: format!("verified ({} pinned entries)", saved.len()),
                        fix: None,
                    });
                } else {
                    checks.push(DoctorCheck {
                        id: "pins",
                        label: "Pin lock",
                        status: CheckStatus::Fail,
                        detail: format!("{} pin drift(s) detected in '{}'", drifts.len(), pins_path.display()),
                        fix: Some("STOP and report drift to human owner; do not overwrite .pins unilaterally".to_string()),
                    });
                }
            }
            Err(e) => checks.push(DoctorCheck {
                id: "pins",
                label: "Pin lock",
                status: CheckStatus::Fail,
                detail: format!("pin check error: {e}"),
                fix: Some("inspect .pins formatting and referenced artifact paths".to_string()),
            }),
        }
    } else {
        checks.push(DoctorCheck {
            id: "pins",
            label: "Pin lock",
            status: CheckStatus::Warn,
            detail: format!("no pin file at '{}'", pins_path.display()),
            fix: Some(format!("have human owner run `praxis pin {}`", px_path.display())),
        });
    }

    // Observation log check
    let log_path = if let Some(slot) = slot_opt {
        let fname = px_path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "praxis.px".to_string());
        base_dir
            .join(".praxis")
            .join("slots")
            .join(slot)
            .join(format!("{fname}.obs.jsonl"))
    } else {
        let mut s = px_path.as_os_str().to_os_string();
        s.push(".obs.jsonl");
        PathBuf::from(s)
    };

    let mut obs_records = None;
    if log_path.exists() {
        match read_and_verify_log(&log_path) {
            Ok(recs) => {
                checks.push(DoctorCheck {
                    id: "obs_log",
                    label: "Obs log chain",
                    status: CheckStatus::Ok,
                    detail: format!("verified ({} records in '{}')", recs.len(), log_path.display()),
                    fix: None,
                });
                obs_records = Some(recs);
            }
            Err(e) => checks.push(DoctorCheck {
                id: "obs_log",
                label: "Obs log chain",
                status: CheckStatus::Fail,
                detail: format!("hash-chain error: {e:?}"),
                fix: Some("STOP and investigate tampered observation log".to_string()),
            }),
        }
    } else {
        checks.push(DoctorCheck {
            id: "obs_log",
            label: "Obs log chain",
            status: CheckStatus::Warn,
            detail: format!("no observation log found at '{}'", log_path.display()),
            fix: Some(format!(
                "run `praxis observe {} --all --slot without-holes --clean-env --rev v1`",
                px_path.display()
            )),
        });
    }

    // Kernel verification health check
    let mut opts = VerifyOptions::default();
    populate_artifacts_from_dir(&prog, base_dir, &mut opts);
    opts.obs_log = obs_records.clone();
    opts.require_slot = slot_opt.map(str::to_string);
    let report = verify_praxis_pure(&prog, &hist, &opts);
    if report.hard_violations.is_empty() && report.jargon_leaks.is_empty() {
        checks.push(DoctorCheck {
            id: "verify",
            label: "Kernel check",
            status: CheckStatus::Ok,
            detail: format!(
                "{}/{} relations held, 0 violations, 0 jargon leaks, clean={}",
                report
                    .relations
                    .iter()
                    .filter(|r| matches!(r.status, praxis_kernel::praxis::RelationStatus::Held { .. }))
                    .count(),
                report.relations.len(),
                report.clean
            ),
            fix: None,
        });
    } else {
        checks.push(DoctorCheck {
            id: "verify",
            label: "Kernel check",
            status: CheckStatus::Fail,
            detail: format!(
                "{} hard violation(s), {} jargon leak(s)",
                report.hard_violations.len(),
                report.jargon_leaks.len()
            ),
            fix: Some(format!("run `praxis check {} --strict-jargon` for diagnostics", px_path.display())),
        });
    }

    // Vet blind-spot summary
    let repo_sources = crate::repo_cache::collect_repo_vettable_files_pruned(root_dir)
        .unwrap_or_else(|_| collect_sources_iterative(root_dir));
    let mut scope_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (sid, snap) in &opts.scope_snapshots {
        scope_map.insert(sid.clone(), snap.keys().cloned().collect());
    }
    let vet = vet_program_pure(
        &prog,
        &hist,
        &repo_sources,
        &scope_map,
        &BTreeMap::new(),
        obs_records.as_deref(),
    );
    let vet_status = if vet.has_blindspots() {
        CheckStatus::Warn
    } else {
        CheckStatus::Ok
    };
    checks.push(DoctorCheck {
        id: "vet",
        label: "Scope coverage",
        status: vet_status,
        detail: format!(
            "{}/{} ({}%) covered | uncovered={} empty_scopes={} orphans={}",
            vet.covered_source_files,
            vet.total_source_files,
            vet.scope_coverage_pct,
            vet.uncovered_files.len(),
            vet.empty_scope_subjects.len(),
            vet.orphan_subjects.len()
        ),
        fix: if vet.has_blindspots() {
            Some(format!("run `praxis vet {}` to inspect uncovered files", px_path.display()))
        } else {
            None
        },
    });

    // Advisory hook health check (Git pre-commit & Claude Code settings)
    let spec_name = px_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "praxis.px".to_string());
    let hook_rep = crate::hook::verify_hooks(root_dir, &spec_name, crate::hook::HookTarget::All);
    let installed_ok = hook_rep.outcomes.iter().filter(|o| o.ok).count();
    let total_hooks = hook_rep.outcomes.len();
    let hook_summary: Vec<String> = hook_rep
        .outcomes
        .iter()
        .map(|o| format!("{}={}", o.target, o.status))
        .collect();
    checks.push(DoctorCheck {
        id: "hooks",
        label: "Guardrail hooks",
        status: if installed_ok == total_hooks {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        detail: format!(
            "{installed_ok}/{total_hooks} active ({})",
            hook_summary.join(", ")
        ),
        fix: if installed_ok < total_hooks {
            Some(format!(
                "run `praxis hook install --target all --spec {spec_name}` to enable pre-edit/pre-commit guardrails"
            ))
        } else {
            None
        },
    });

    DoctorReport { checks }
}
