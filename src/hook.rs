//! Host-side Git & Claude Code hook manager (`praxis hook install|verify|uninstall`).
//!
//! Pure Rust, zero external crates, `#![forbid(unsafe_code)]`.
//! Installs SHA-256-fingerprinted pre-commit and Claude Code PreToolUse/PostToolUse
//! hooks while refusing to overwrite unmanaged user hooks unless `--force` is passed.

use praxis_kernel::history::sha256_hex;
use praxis_kernel::ir::escape_str;
use std::fs;
use std::path::{Path, PathBuf};

pub const GIT_HOOK_MARKER: &str = "# PRAXIS-MANAGED-HOOK v1 sha256=";
pub const CLAUDE_HASH_KEY: &str = "\"_praxis_managed_sha256\"";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookTarget {
    Git,
    Claude,
    All,
}

impl HookTarget {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "git" => Ok(Self::Git),
            "claude" => Ok(Self::Claude),
            "all" => Ok(Self::All),
            other => Err(format!(
                "unknown --target '{other}' (expected 'git', 'claude', or 'all')"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Git => "git",
            Self::Claude => "claude",
            Self::All => "all",
        }
    }

    pub fn includes_git(self) -> bool {
        matches!(self, Self::Git | Self::All)
    }

    pub fn includes_claude(self) -> bool {
        matches!(self, Self::Claude | Self::All)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookActionOutcome {
    pub target: &'static str,
    pub path: PathBuf,
    pub status: &'static str,
    pub detail: String,
    pub ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookReport {
    pub action: &'static str,
    pub target: HookTarget,
    pub dry_run: bool,
    pub outcomes: Vec<HookActionOutcome>,
}

impl HookReport {
    pub fn all_ok(&self) -> bool {
        self.outcomes.iter().all(|o| o.ok)
    }

    pub fn to_text(&self) -> String {
        let mut lines = vec![format!(
            "PRAXIS HOOK {} (target={}, dry_run={}):",
            self.action.to_ascii_uppercase(),
            self.target.as_str(),
            self.dry_run
        )];
        for o in &self.outcomes {
            lines.push(format!(
                "  [{}] {} -> {} ({})",
                o.status,
                o.target,
                o.path.display(),
                o.detail
            ));
        }
        lines.join("\n")
    }

    pub fn to_json(&self) -> String {
        let items: Vec<String> = self
            .outcomes
            .iter()
            .map(|o| {
                format!(
                    "{{\"target\":\"{}\",\"path\":\"{}\",\"status\":\"{}\",\"ok\":{},\"detail\":\"{}\"}}",
                    escape_str(o.target),
                    escape_str(&o.path.to_string_lossy()),
                    escape_str(o.status),
                    o.ok,
                    escape_str(&o.detail)
                )
            })
            .collect();
        format!(
            "{{\"action\":\"{}\",\"target\":\"{}\",\"dry_run\":{},\"ok\":{},\"outcomes\":[{}]}}",
            escape_str(self.action),
            escape_str(self.target.as_str()),
            self.dry_run,
            self.all_ok(),
            items.join(",")
        )
    }
}

fn sanitize_spec_arg(spec: &str) -> String {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        "praxis.px".to_string()
    } else {
        trimmed.replace(['\'', '"', '`', '$', '\n', '\r'], "")
    }
}

/// Render the canonical managed `.git/hooks/pre-commit` script with embedded payload SHA-256.
pub fn render_git_pre_commit_hook(spec_rel: &str) -> String {
    let spec = sanitize_spec_arg(spec_rel);
    let body = format!(
        "set -eu\n\
         SPEC=\"{spec}\"\n\
         if [ ! -f \"$SPEC\" ]; then\n\
           exit 0\n\
         fi\n\
         PRAXIS_BIN=\"\"\n\
         if command -v praxis >/dev/null 2>&1; then\n\
           PRAXIS_BIN=\"$(command -v praxis)\"\n\
         elif [ -x \"./target/release/praxis\" ]; then\n\
           PRAXIS_BIN=\"./target/release/praxis\"\n\
         elif [ -x \"./target/debug/praxis\" ]; then\n\
           PRAXIS_BIN=\"./target/debug/praxis\"\n\
         else\n\
           echo \"praxis pre-commit: praxis binary not found on PATH; skipping\" >&2\n\
           exit 0\n\
         fi\n\
         \"$PRAXIS_BIN\" check \"$SPEC\" --require-obs-log\n"
    );
    let digest = sha256_hex(body.as_bytes());
    format!("#!/usr/bin/env sh\n{GIT_HOOK_MARKER}{digest}\n# Installed by `praxis hook install --target git`. Do not hand-edit without `--force`.\n{body}")
}

/// Render the canonical managed `.claude/settings.json` with embedded payload SHA-256.
pub fn render_claude_settings_json(spec_rel: &str) -> String {
    let spec = sanitize_spec_arg(spec_rel);
    let pre_cmd = format!(
        "sh -c 'if [ -n \"${{CLAUDE_FILE_PATH:-}}\" ] && [ -f \"{spec}\" ] && command -v praxis >/dev/null 2>&1; then praxis contract \"{spec}\" --file \"$CLAUDE_FILE_PATH\"; fi'"
    );
    let post_cmd = format!(
        "sh -c 'if [ -f \"{spec}\" ] && command -v praxis >/dev/null 2>&1; then praxis check \"{spec}\" --require-obs-log; fi'"
    );
    let payload_for_hash = format!("spec={spec}\npre={pre_cmd}\npost={post_cmd}\n");
    let digest = sha256_hex(payload_for_hash.as_bytes());
    format!(
        "{{\n  \"_praxis_managed_sha256\": \"{digest}\",\n  \"_praxis_spec\": \"{}\",\n  \"hooks\": {{\n    \"PreToolUse\": [\n      {{\n        \"matcher\": \"Edit|Write|MultiEdit\",\n        \"hooks\": [\n          {{\n            \"type\": \"command\",\n            \"command\": \"{}\"\n          }}\n        ]\n      }}\n    ],\n    \"PostToolUse\": [\n      {{\n        \"matcher\": \"Edit|Write|MultiEdit\",\n        \"hooks\": [\n          {{\n            \"type\": \"command\",\n            \"command\": \"{}\"\n          }}\n        ]\n      }}\n    ]\n  }}\n}}\n",
        escape_str(&spec),
        escape_str(&pre_cmd),
        escape_str(&post_cmd)
    )
}

fn resolve_git_hooks_dir(root_dir: &Path) -> Option<PathBuf> {
    let dot_git = root_dir.join(".git");
    if dot_git.is_dir() {
        return Some(dot_git.join("hooks"));
    }
    if dot_git.is_file() {
        if let Ok(raw) = fs::read_to_string(&dot_git) {
            if let Some(rest) = raw.trim().strip_prefix("gitdir:") {
                let gd = PathBuf::from(rest.trim());
                let full = if gd.is_absolute() {
                    gd
                } else {
                    root_dir.join(gd)
                };
                return Some(full.join("hooks"));
            }
        }
    }
    None
}

fn verify_git_hook_content(content: &str) -> Result<String, String> {
    let mut lines = content.lines();
    let _shebang = lines.next();
    let Some(marker_line) = lines.next() else {
        return Err("missing marker line".to_string());
    };
    let Some(expected_hash) = marker_line.strip_prefix(GIT_HOOK_MARKER) else {
        return Err("unmanaged user hook".to_string());
    };
    let expected_hash = expected_hash.trim();
    // Skip comment line, hash remaining body identically to render_git_pre_commit_hook
    let mut rest_idx = 0usize;
    let mut nl_seen = 0usize;
    for (i, b) in content.bytes().enumerate() {
        if b == b'\n' {
            nl_seen += 1;
            if nl_seen == 3 {
                rest_idx = i + 1;
                break;
            }
        }
    }
    if nl_seen < 3 {
        return Err("truncated managed hook".to_string());
    }
    let body = &content[rest_idx..];
    let actual_hash = sha256_hex(body.as_bytes());
    if actual_hash == expected_hash {
        Ok(actual_hash)
    } else {
        Err(format!(
            "managed hook modified (expected {}.., got {}..)",
            &expected_hash[..expected_hash.len().min(12)],
            &actual_hash[..12]
        ))
    }
}

fn extract_json_string_field(content: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = content.find(&needle)?;
    let rest = &content[pos + needle.len()..];
    let colon = rest.find(':')?;
    let after_colon = rest[colon + 1..].trim_start();
    if !after_colon.starts_with('"') {
        return None;
    }
    let bytes = after_colon.as_bytes();
    let mut i = 1usize;
    let mut out = String::new();
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            out.push(bytes[i + 1] as char);
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            return Some(out);
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    None
}

fn set_executable_if_unix(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(path)
            .map_err(|e| format!("cannot stat '{}': {e}", path.display()))?
            .permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms)
            .map_err(|e| format!("cannot chmod +x '{}': {e}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

pub fn install_hooks(
    root_dir: &Path,
    spec_rel: &str,
    target: HookTarget,
    dry_run: bool,
    force: bool,
) -> HookReport {
    let mut outcomes = Vec::new();

    if target.includes_git() {
        match resolve_git_hooks_dir(root_dir) {
            None => {
                outcomes.push(HookActionOutcome {
                    target: "git",
                    path: root_dir.join(".git").join("hooks").join("pre-commit"),
                    status: "skipped",
                    detail: "no .git directory found (run `git init` first)".to_string(),
                    ok: false,
                });
            }
            Some(hooks_dir) => {
                let hook_path = hooks_dir.join("pre-commit");
                let desired = render_git_pre_commit_hook(spec_rel);
                if hook_path.exists() {
                    match fs::read_to_string(&hook_path) {
                        Ok(existing) if existing == desired => {
                            outcomes.push(HookActionOutcome {
                                target: "git",
                                path: hook_path,
                                status: "up-to-date",
                                detail: "managed pre-commit hook already matches".to_string(),
                                ok: true,
                            });
                        }
                        Ok(existing) => {
                            let is_managed = existing.contains(GIT_HOOK_MARKER);
                            if !is_managed && !force {
                                outcomes.push(HookActionOutcome {
                                    target: "git",
                                    path: hook_path,
                                    status: "preserved-user-hook",
                                    detail: "existing non-Praxis pre-commit hook preserved (pass --force to overwrite)".to_string(),
                                    ok: false,
                                });
                            } else if dry_run {
                                outcomes.push(HookActionOutcome {
                                    target: "git",
                                    path: hook_path,
                                    status: "would-update",
                                    detail: if is_managed {
                                        "would update managed pre-commit hook".to_string()
                                    } else {
                                        "would overwrite existing pre-commit hook (--force)".to_string()
                                    },
                                    ok: true,
                                });
                            } else {
                                match fs::create_dir_all(&hooks_dir)
                                    .and_then(|_| fs::write(&hook_path, &desired))
                                    .map_err(|e| format!("write failed: {e}"))
                                    .and_then(|_| set_executable_if_unix(&hook_path))
                                {
                                    Ok(()) => outcomes.push(HookActionOutcome {
                                        target: "git",
                                        path: hook_path,
                                        status: "updated",
                                        detail: "managed pre-commit hook updated".to_string(),
                                        ok: true,
                                    }),
                                    Err(e) => outcomes.push(HookActionOutcome {
                                        target: "git",
                                        path: hook_path,
                                        status: "error",
                                        detail: e,
                                        ok: false,
                                    }),
                                }
                            }
                        }
                        Err(e) => outcomes.push(HookActionOutcome {
                            target: "git",
                            path: hook_path,
                            status: "error",
                            detail: format!("cannot read existing hook: {e}"),
                            ok: false,
                        }),
                    }
                } else if dry_run {
                    outcomes.push(HookActionOutcome {
                        target: "git",
                        path: hook_path,
                        status: "would-install",
                        detail: "would write managed pre-commit hook".to_string(),
                        ok: true,
                    });
                } else {
                    match fs::create_dir_all(&hooks_dir)
                        .and_then(|_| fs::write(&hook_path, &desired))
                        .map_err(|e| format!("write failed: {e}"))
                        .and_then(|_| set_executable_if_unix(&hook_path))
                    {
                        Ok(()) => outcomes.push(HookActionOutcome {
                            target: "git",
                            path: hook_path,
                            status: "installed",
                            detail: "managed pre-commit hook installed (chmod 0755)".to_string(),
                            ok: true,
                        }),
                        Err(e) => outcomes.push(HookActionOutcome {
                            target: "git",
                            path: hook_path,
                            status: "error",
                            detail: e,
                            ok: false,
                        }),
                    }
                }
            }
        }
    }

    if target.includes_claude() {
        let claude_dir = root_dir.join(".claude");
        let settings_path = claude_dir.join("settings.json");
        let desired = render_claude_settings_json(spec_rel);
        if settings_path.exists() {
            match fs::read_to_string(&settings_path) {
                Ok(existing) if existing == desired => {
                    outcomes.push(HookActionOutcome {
                        target: "claude",
                        path: settings_path,
                        status: "up-to-date",
                        detail: "managed Claude Code hooks already match".to_string(),
                        ok: true,
                    });
                }
                Ok(existing) => {
                    let is_managed = existing.contains(CLAUDE_HASH_KEY);
                    if !is_managed && !force {
                        outcomes.push(HookActionOutcome {
                            target: "claude",
                            path: settings_path,
                            status: "preserved-user-file",
                            detail: "existing non-Praxis .claude/settings.json preserved (pass --force to overwrite)".to_string(),
                            ok: false,
                        });
                    } else if dry_run {
                        outcomes.push(HookActionOutcome {
                            target: "claude",
                            path: settings_path,
                            status: "would-update",
                            detail: "would update .claude/settings.json".to_string(),
                            ok: true,
                        });
                    } else {
                        match fs::create_dir_all(&claude_dir)
                            .and_then(|_| fs::write(&settings_path, &desired))
                        {
                            Ok(()) => outcomes.push(HookActionOutcome {
                                target: "claude",
                                path: settings_path,
                                status: "updated",
                                detail: "managed Claude Code hooks updated".to_string(),
                                ok: true,
                            }),
                            Err(e) => outcomes.push(HookActionOutcome {
                                target: "claude",
                                path: settings_path,
                                status: "error",
                                detail: format!("write failed: {e}"),
                                ok: false,
                            }),
                        }
                    }
                }
                Err(e) => outcomes.push(HookActionOutcome {
                    target: "claude",
                    path: settings_path,
                    status: "error",
                    detail: format!("cannot read .claude/settings.json: {e}"),
                    ok: false,
                }),
            }
        } else if dry_run {
            outcomes.push(HookActionOutcome {
                target: "claude",
                path: settings_path,
                status: "would-install",
                detail: "would write .claude/settings.json with PreToolUse + PostToolUse hooks"
                    .to_string(),
                ok: true,
            });
        } else {
            match fs::create_dir_all(&claude_dir).and_then(|_| fs::write(&settings_path, &desired))
            {
                Ok(()) => outcomes.push(HookActionOutcome {
                    target: "claude",
                    path: settings_path,
                    status: "installed",
                    detail: "managed Claude Code PreToolUse + PostToolUse hooks installed"
                        .to_string(),
                    ok: true,
                }),
                Err(e) => outcomes.push(HookActionOutcome {
                    target: "claude",
                    path: settings_path,
                    status: "error",
                    detail: format!("write failed: {e}"),
                    ok: false,
                }),
            }
        }
    }

    HookReport {
        action: "install",
        target,
        dry_run,
        outcomes,
    }
}

pub fn verify_hooks(root_dir: &Path, spec_rel: &str, target: HookTarget) -> HookReport {
    let mut outcomes = Vec::new();

    if target.includes_git() {
        let hook_path = resolve_git_hooks_dir(root_dir)
            .unwrap_or_else(|| root_dir.join(".git").join("hooks"))
            .join("pre-commit");
        if !hook_path.exists() {
            outcomes.push(HookActionOutcome {
                target: "git",
                path: hook_path,
                status: "missing",
                detail: "pre-commit hook not installed".to_string(),
                ok: false,
            });
        } else {
            match fs::read_to_string(&hook_path) {
                Ok(content) => match verify_git_hook_content(&content) {
                    Ok(digest) => outcomes.push(HookActionOutcome {
                        target: "git",
                        path: hook_path,
                        status: "verified",
                        detail: format!("managed pre-commit hook intact (sha256={}..)", &digest[..12]),
                        ok: true,
                    }),
                    Err(reason) => outcomes.push(HookActionOutcome {
                        target: "git",
                        path: hook_path,
                        status: "drifted",
                        detail: reason,
                        ok: false,
                    }),
                },
                Err(e) => outcomes.push(HookActionOutcome {
                    target: "git",
                    path: hook_path,
                    status: "error",
                    detail: format!("cannot read hook: {e}"),
                    ok: false,
                }),
            }
        }
    }

    if target.includes_claude() {
        let settings_path = root_dir.join(".claude").join("settings.json");
        if !settings_path.exists() {
            outcomes.push(HookActionOutcome {
                target: "claude",
                path: settings_path,
                status: "missing",
                detail: ".claude/settings.json not installed".to_string(),
                ok: false,
            });
        } else {
            match fs::read_to_string(&settings_path) {
                Ok(content) => {
                    let recorded_spec = extract_json_string_field(&content, "_praxis_spec")
                        .unwrap_or_else(|| sanitize_spec_arg(spec_rel));
                    let expected = render_claude_settings_json(&recorded_spec);
                    if !content.contains(CLAUDE_HASH_KEY) {
                        outcomes.push(HookActionOutcome {
                            target: "claude",
                            path: settings_path,
                            status: "unmanaged",
                            detail: ".claude/settings.json exists but is not Praxis-managed"
                                .to_string(),
                            ok: false,
                        });
                    } else if content == expected {
                        let h = extract_json_string_field(&content, "_praxis_managed_sha256")
                            .unwrap_or_default();
                        let short = &h[..h.len().min(12)];
                        outcomes.push(HookActionOutcome {
                            target: "claude",
                            path: settings_path,
                            status: "verified",
                            detail: format!(
                                "managed Claude Code hooks intact (spec={recorded_spec}, sha256={short}..)"
                            ),
                            ok: true,
                        });
                    } else {
                        outcomes.push(HookActionOutcome {
                            target: "claude",
                            path: settings_path,
                            status: "drifted",
                            detail: "managed .claude/settings.json differs from canonical template"
                                .to_string(),
                            ok: false,
                        });
                    }
                }
                Err(e) => outcomes.push(HookActionOutcome {
                    target: "claude",
                    path: settings_path,
                    status: "error",
                    detail: format!("cannot read .claude/settings.json: {e}"),
                    ok: false,
                }),
            }
        }
    }

    HookReport {
        action: "verify",
        target,
        dry_run: false,
        outcomes,
    }
}

pub fn uninstall_hooks(
    root_dir: &Path,
    target: HookTarget,
    dry_run: bool,
    force: bool,
) -> HookReport {
    let mut outcomes = Vec::new();

    if target.includes_git() {
        let hook_path = resolve_git_hooks_dir(root_dir)
            .unwrap_or_else(|| root_dir.join(".git").join("hooks"))
            .join("pre-commit");
        if !hook_path.exists() {
            outcomes.push(HookActionOutcome {
                target: "git",
                path: hook_path,
                status: "absent",
                detail: "no pre-commit hook present".to_string(),
                ok: true,
            });
        } else {
            match fs::read_to_string(&hook_path) {
                Ok(existing) => {
                    let is_managed = existing.contains(GIT_HOOK_MARKER);
                    if !is_managed && !force {
                        outcomes.push(HookActionOutcome {
                            target: "git",
                            path: hook_path,
                            status: "preserved-user-hook",
                            detail: "non-Praxis pre-commit hook preserved (pass --force to remove)"
                                .to_string(),
                            ok: false,
                        });
                    } else if dry_run {
                        outcomes.push(HookActionOutcome {
                            target: "git",
                            path: hook_path,
                            status: "would-remove",
                            detail: "would remove pre-commit hook".to_string(),
                            ok: true,
                        });
                    } else {
                        match fs::remove_file(&hook_path) {
                            Ok(()) => outcomes.push(HookActionOutcome {
                                target: "git",
                                path: hook_path,
                                status: "removed",
                                detail: "managed pre-commit hook removed".to_string(),
                                ok: true,
                            }),
                            Err(e) => outcomes.push(HookActionOutcome {
                                target: "git",
                                path: hook_path,
                                status: "error",
                                detail: format!("remove failed: {e}"),
                                ok: false,
                            }),
                        }
                    }
                }
                Err(e) => outcomes.push(HookActionOutcome {
                    target: "git",
                    path: hook_path,
                    status: "error",
                    detail: format!("cannot read hook: {e}"),
                    ok: false,
                }),
            }
        }
    }

    if target.includes_claude() {
        let settings_path = root_dir.join(".claude").join("settings.json");
        if !settings_path.exists() {
            outcomes.push(HookActionOutcome {
                target: "claude",
                path: settings_path,
                status: "absent",
                detail: "no .claude/settings.json present".to_string(),
                ok: true,
            });
        } else {
            match fs::read_to_string(&settings_path) {
                Ok(existing) => {
                    let is_managed = existing.contains(CLAUDE_HASH_KEY);
                    if !is_managed && !force {
                        outcomes.push(HookActionOutcome {
                            target: "claude",
                            path: settings_path,
                            status: "preserved-user-file",
                            detail: "non-Praxis .claude/settings.json preserved (pass --force to remove)".to_string(),
                            ok: false,
                        });
                    } else if dry_run {
                        outcomes.push(HookActionOutcome {
                            target: "claude",
                            path: settings_path,
                            status: "would-remove",
                            detail: "would remove .claude/settings.json".to_string(),
                            ok: true,
                        });
                    } else {
                        match fs::remove_file(&settings_path) {
                            Ok(()) => outcomes.push(HookActionOutcome {
                                target: "claude",
                                path: settings_path,
                                status: "removed",
                                detail: "managed .claude/settings.json removed".to_string(),
                                ok: true,
                            }),
                            Err(e) => outcomes.push(HookActionOutcome {
                                target: "claude",
                                path: settings_path,
                                status: "error",
                                detail: format!("remove failed: {e}"),
                                ok: false,
                            }),
                        }
                    }
                }
                Err(e) => outcomes.push(HookActionOutcome {
                    target: "claude",
                    path: settings_path,
                    status: "error",
                    detail: format!("cannot read .claude/settings.json: {e}"),
                    ok: false,
                }),
            }
        }
    }

    HookReport {
        action: "uninstall",
        target,
        dry_run: false,
        outcomes,
    }
}
