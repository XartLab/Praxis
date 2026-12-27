//! Embedded canonical agent skill manager (`praxis skill list|show|install|verify`).
//!
//! Inspired by `0xff-ai/ael` (`ael skill`) and `0xff-ai/arena0` (`arena0 skill`):
//! - Embeds every canonical `skills/<name>/SKILL.md` into the binary via `include_str!`
//! - `list` and `show` are strictly read-only and create zero filesystem state
//! - `install` appends a managed SHA-256 digest comment so refreshes never clobber user edits
//! - `verify` detects missing or drifted installed skill copies deterministically

use praxis_kernel::history::sha256_hex;
use praxis_kernel::ir::escape_str;
use std::fs;
use std::path::{Path, PathBuf};

const MANAGED_PREFIX: &str = "<!-- praxis-managed-sha256: ";
const MANAGED_SUFFIX: &str = " -->";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmbeddedSkill {
    pub name: &'static str,
    pub alias: &'static str,
    pub content: &'static str,
}

pub const EMBEDDED_SKILLS: &[EmbeddedSkill] = &[
    EmbeddedSkill {
        name: "praxis",
        alias: "main",
        content: include_str!("../skills/praxis/SKILL.md"),
    },
    EmbeddedSkill {
        name: "praxis-review",
        alias: "review",
        content: include_str!("../skills/praxis-review/SKILL.md"),
    },
    EmbeddedSkill {
        name: "praxis-kernel-dev",
        alias: "kernel-dev",
        content: include_str!("../skills/praxis-kernel-dev/SKILL.md"),
    },
    EmbeddedSkill {
        name: "praxis-init",
        alias: "init",
        content: include_str!("../skills/praxis-init/SKILL.md"),
    },
];

pub fn find_skill(name_or_alias: &str) -> Option<EmbeddedSkill> {
    let q = name_or_alias.trim();
    EMBEDDED_SKILLS
        .iter()
        .copied()
        .find(|s| s.name == q || s.alias == q)
}

pub fn skill_description(content: &str) -> &str {
    content
        .lines()
        .find_map(|l| l.strip_prefix("description:"))
        .map(str::trim)
        .unwrap_or("")
}

pub fn skill_sha256(content: &str) -> String {
    sha256_hex(content.as_bytes())
}

/// Strip an optional trailing `<!-- praxis-managed-sha256: <hex> -->` marker.
/// Returns `(body_without_marker, Option<recorded_digest>)`.
pub fn strip_managed_marker(raw: &str) -> (String, Option<String>) {
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if let Some(last_nl) = trimmed.rfind('\n') {
        let tail = trimmed[last_nl + 1..].trim();
        if let Some(rest) = tail.strip_prefix(MANAGED_PREFIX) {
            if let Some(hex) = rest.strip_suffix(MANAGED_SUFFIX) {
                let mut body = trimmed[..last_nl].to_string();
                if !body.ends_with('\n') {
                    body.push('\n');
                }
                return (body, Some(hex.trim().to_string()));
            }
        }
    }
    (raw.to_string(), None)
}

pub fn format_managed_skill(content: &str) -> String {
    let digest = skill_sha256(content);
    let mut out = content.to_string();
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(MANAGED_PREFIX);
    out.push_str(&digest);
    out.push_str(MANAGED_SUFFIX);
    out.push('\n');
    out
}

pub fn skill_target_subdir(target: &str) -> Result<&'static str, String> {
    match target {
        "skills" => Ok("skills"),
        "agents" => Ok(".agents/skills"),
        "claude" => Ok(".claude/skills"),
        other => Err(format!(
            "unknown --target '{other}' (expected skills|agents|claude)"
        )),
    }
}

pub fn list_skills_output(as_json: bool) -> String {
    if as_json {
        let items: Vec<String> = EMBEDDED_SKILLS
            .iter()
            .map(|s| {
                format!(
                    "{{\"name\":\"{}\",\"alias\":\"{}\",\"lines\":{},\"sha256\":\"{}\",\"description\":\"{}\"}}",
                    escape_str(s.name),
                    escape_str(s.alias),
                    s.content.lines().count(),
                    skill_sha256(s.content),
                    escape_str(skill_description(s.content))
                )
            })
            .collect();
        format!("{{\"skills\":[{}]}}", items.join(","))
    } else {
        let mut lines = Vec::new();
        for s in EMBEDDED_SKILLS {
            let h = skill_sha256(s.content);
            lines.push(format!(
                "{:<18} ({:>3}L, {}..)  {}",
                s.name,
                s.content.lines().count(),
                &h[..12],
                skill_description(s.content)
            ));
        }
        lines.join("\n")
    }
}

pub fn show_skill_output(name_or_alias: &str, as_json: bool) -> Result<String, String> {
    let skill = find_skill(name_or_alias).ok_or_else(|| {
        let names: Vec<&str> = EMBEDDED_SKILLS.iter().map(|s| s.name).collect();
        format!(
            "unknown skill '{}' (available: {})",
            name_or_alias,
            names.join(", ")
        )
    })?;
    if as_json {
        Ok(format!(
            "{{\"name\":\"{}\",\"alias\":\"{}\",\"lines\":{},\"sha256\":\"{}\",\"markdown\":\"{}\"}}",
            escape_str(skill.name),
            escape_str(skill.alias),
            skill.content.lines().count(),
            skill_sha256(skill.content),
            escape_str(skill.content),
        ))
    } else {
        Ok(skill.content.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillInstallItem {
    pub name: String,
    pub path: PathBuf,
    pub action: &'static str,
}

pub fn install_skills(
    root: &Path,
    target: &str,
    dry_run: bool,
    force: bool,
) -> Result<Vec<SkillInstallItem>, String> {
    let subdir = skill_target_subdir(target)?;
    let mut results = Vec::new();
    for s in EMBEDDED_SKILLS {
        let dst = root.join(subdir).join(s.name).join("SKILL.md");
        let managed = format_managed_skill(s.content);
        let canonical_sha = skill_sha256(s.content);
        let action = if dst.exists() {
            let existing = fs::read_to_string(&dst)
                .map_err(|e| format!("cannot read '{}': {e}", dst.display()))?;
            let (body, marker) = strip_managed_marker(&existing);
            let existing_body_sha = skill_sha256(&body);
            if existing_body_sha == canonical_sha {
                "unchanged"
            } else {
                let is_unmodified_managed = marker
                    .as_deref()
                    .map(|m| m == existing_body_sha)
                    .unwrap_or(false);
                if is_unmodified_managed || force {
                    if !dry_run {
                        if let Some(p) = dst.parent() {
                            fs::create_dir_all(p).map_err(|e| {
                                format!("cannot create dir '{}': {e}", p.display())
                            })?;
                        }
                        fs::write(&dst, &managed)
                            .map_err(|e| format!("cannot write '{}': {e}", dst.display()))?;
                    }
                    "updated"
                } else {
                    return Err(format!(
                        "refusing to overwrite user-edited skill '{}' (pass --force to overwrite)",
                        dst.display()
                    ));
                }
            }
        } else {
            if !dry_run {
                if let Some(p) = dst.parent() {
                    fs::create_dir_all(p)
                        .map_err(|e| format!("cannot create dir '{}': {e}", p.display()))?;
                }
                fs::write(&dst, &managed)
                    .map_err(|e| format!("cannot write '{}': {e}", dst.display()))?;
            }
            "installed"
        };
        results.push(SkillInstallItem {
            name: s.name.to_string(),
            path: dst,
            action,
        });
    }
    Ok(results)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillVerifyItem {
    pub name: String,
    pub path: PathBuf,
    pub status: &'static str,
    pub expected_sha256: String,
    pub actual_sha256: Option<String>,
}

pub fn verify_installed_skills(root: &Path, target: &str) -> Result<Vec<SkillVerifyItem>, String> {
    let subdir = skill_target_subdir(target)?;
    let mut items = Vec::new();
    for s in EMBEDDED_SKILLS {
        let dst = root.join(subdir).join(s.name).join("SKILL.md");
        let expected = skill_sha256(s.content);
        if !dst.exists() {
            items.push(SkillVerifyItem {
                name: s.name.to_string(),
                path: dst,
                status: "missing",
                expected_sha256: expected,
                actual_sha256: None,
            });
            continue;
        }
        let existing = fs::read_to_string(&dst)
            .map_err(|e| format!("cannot read '{}': {e}", dst.display()))?;
        let (body, _) = strip_managed_marker(&existing);
        let actual = skill_sha256(&body);
        let status = if actual == expected { "ok" } else { "drifted" };
        items.push(SkillVerifyItem {
            name: s.name.to_string(),
            path: dst,
            status,
            expected_sha256: expected,
            actual_sha256: Some(actual),
        });
    }
    Ok(items)
}
