//! Phase P1-A TCB Isolation & Minimal Kernel Boundary Test Suite.
//!
//! Empirically proves four hard architectural invariants of the P1-A crate split:
//! 1. `crates/praxis-kernel/src` LOC drops by >= 45% (<= 12,000 LOC vs. 21,933 pre-split baseline),
//!    and all 10 non-TCB analysis/rendering/HTML/mutation/onboarding/reporting modules live in
//!    `crates/praxis-tools/src`.
//! 2. Exact 4-crate offline dependency closure (`praxis-kernel`, `praxis-core`, `praxis-tools`,
//!    `praxis`), with `praxis-core` depending strictly on `praxis-kernel` alone (zero dependency on
//!    `praxis-tools` or `praxis`), `#![forbid(unsafe_code)]`, and zero runtime I/O in both pure crates.
//! 3. `PRAXIS_KERNEL_BUILD_ID` is byte-for-byte invariant when editing `crates/praxis-tools/src/*`
//!    (`explain.rs`, `vet.rs`) and cryptographically changes on any 1-byte edit inside
//!    `crates/praxis-kernel/src/praxis.rs`.
//! 4. Core TCB security guards (`guards`, `anchor_core`) remain enforced fail-closed inside
//!    `praxis-kernel`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn count_rs_lines(dir: &Path) -> usize {
    let mut total = 0usize;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                let txt = fs::read_to_string(&p)
                    .unwrap_or_else(|e| panic!("failed to read {}: {e}", p.display()));
                total += txt.lines().count();
            }
        }
    }
    total
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap_or_else(|e| panic!("mkdir {} failed: {e}", dst.display()));
    for entry in fs::read_dir(src).unwrap_or_else(|e| panic!("read_dir {} failed: {e}", src.display())) {
        let entry = entry.expect("dir entry");
        let name = entry.file_name();
        if name == "target" || name == ".git" {
            continue;
        }
        let s = entry.path();
        let d = dst.join(&name);
        if s.is_dir() {
            copy_dir_recursive(&s, &d);
        } else if s.is_file() {
            fs::copy(&s, &d).unwrap_or_else(|e| panic!("copy {} -> {} failed: {e}", s.display(), d.display()));
        }
    }
}

fn extract_build_id(version_stdout: &str) -> String {
    for line in version_stdout.lines() {
        if let Some(idx) = line.find("kernel_build_id: ") {
            let rest = &line[idx + "kernel_build_id: ".len()..];
            let hex: String = rest.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
            if hex.len() == 64 {
                return hex;
            }
        }
    }
    panic!("could not extract 64-char hex kernel_build_id from:\n{version_stdout}");
}

#[test]
fn p1a_tcb_loc_reduction_and_module_boundary() {
    let root = workspace_root();
    let kernel_src = root.join("crates/praxis-kernel/src");
    let tools_src = root.join("crates/praxis-tools/src");

    let kernel_loc = count_rs_lines(&kernel_src);
    let tools_loc = count_rs_lines(&tools_src);

    assert!(
        kernel_loc <= 12_000,
        "P1-A TCB budget regression: crates/praxis-kernel/src has {kernel_loc} LOC (must be <= 12,000; >=45% drop from 21,933 baseline)"
    );
    assert!(
        tools_loc >= 9_000,
        "expected extracted non-TCB modules in crates/praxis-tools/src (found {tools_loc} LOC)"
    );

    let extracted_modules = [
        "anchor.rs",
        "diff.rs",
        "explain.rs",
        "mutate.rs",
        "onboard.rs",
        "render.rs",
        "review.rs",
        "sarif.rs",
        "sync.rs",
        "vet.rs",
    ];
    for m in extracted_modules {
        assert!(
            tools_src.join(m).is_file(),
            "missing extracted module crates/praxis-tools/src/{m}"
        );
        assert!(
            !kernel_src.join(m).exists(),
            "non-TCB module {m} must not remain in crates/praxis-kernel/src"
        );
    }

    // Both pure crates must enforce #![forbid(unsafe_code)] and contain zero runtime I/O.
    for pure_lib in [kernel_src.join("lib.rs"), tools_src.join("lib.rs")] {
        let txt = fs::read_to_string(&pure_lib).expect("read pure crate lib.rs");
        assert!(
            txt.contains("#![forbid(unsafe_code)]"),
            "{} must enforce #![forbid(unsafe_code)]",
            pure_lib.display()
        );
    }

    let forbidden_tokens = ["std::fs", "std::process", "std::net", "File::open", "Command::new"];
    for pure_dir in [&kernel_src, &tools_src] {
        for entry in fs::read_dir(pure_dir).expect("read pure dir") {
            let p = entry.expect("entry").path();
            if p.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let txt = fs::read_to_string(&p).expect("read rs");
            for (lineno, line) in txt.lines().enumerate() {
                let code = line.split("//").next().unwrap_or("");
                for tok in forbidden_tokens {
                    assert!(
                        !code.contains(tok),
                        "forbidden I/O token '{tok}' in pure crate at {}:{}: {}",
                        p.display(),
                        lineno + 1,
                        line.trim()
                    );
                }
            }
        }
    }
}

#[test]
fn p1a_exact_four_crate_closure_and_core_isolation() {
    let root = workspace_root();
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let out = Command::new(&cargo)
        .args(["metadata", "--offline", "--format-version", "1"])
        .current_dir(&root)
        .output()
        .expect("run cargo metadata --offline");
    assert!(
        out.status.success(),
        "cargo metadata --offline failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json_txt = String::from_utf8(out.stdout).expect("utf8 metadata");

    // Parse exact package -> dependency sets from Cargo.lock (0 external crates) and cross-check
    // that cargo metadata lists the exact same 4 workspace crates.
    let lock_txt = fs::read_to_string(root.join("Cargo.lock")).expect("read Cargo.lock");
    let mut lock_deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut cur_pkg: Option<String> = None;
    let mut in_deps = false;
    for raw_line in lock_txt.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            cur_pkg = None;
            in_deps = false;
            continue;
        }
        if let Some(rest) = line.strip_prefix("name = \"") {
            if let Some(name) = rest.strip_suffix('"') {
                cur_pkg = Some(name.to_string());
                lock_deps.entry(name.to_string()).or_default();
            }
            continue;
        }
        if line == "dependencies = [" {
            in_deps = true;
            continue;
        }
        if in_deps {
            if line == "]" {
                in_deps = false;
                continue;
            }
            let dep = line.trim_end_matches(',').trim().trim_matches('"');
            if !dep.is_empty() {
                if let Some(pkg) = &cur_pkg {
                    lock_deps.entry(pkg.clone()).or_default().insert(dep.to_string());
                }
            }
        }
    }

    let expected: BTreeMap<String, BTreeSet<String>> = BTreeMap::from([
        ("praxis-kernel".to_string(), BTreeSet::new()),
        (
            "praxis-core".to_string(),
            BTreeSet::from(["praxis-kernel".to_string()]),
        ),
        (
            "praxis-tools".to_string(),
            BTreeSet::from(["praxis-kernel".to_string()]),
        ),
        (
            "praxis".to_string(),
            BTreeSet::from(["praxis-kernel".to_string(), "praxis-tools".to_string()]),
        ),
    ]);

    assert_eq!(
        lock_deps, expected,
        "Cargo.lock must contain exact 4-crate local closure with praxis-core isolated from praxis-tools"
    );

    for pkg in expected.keys() {
        let needle = format!("\"name\":\"{pkg}\"");
        assert!(
            json_txt.contains(&needle),
            "cargo metadata missing expected workspace crate '{pkg}'"
        );
    }

    // Verify praxis-core Cargo.toml does not reference praxis-tools or praxis.
    let core_toml = fs::read_to_string(root.join("crates/praxis-core/Cargo.toml")).expect("read praxis-core Cargo.toml");
    assert!(
        !core_toml.contains("praxis-tools"),
        "praxis-core must NEVER depend on praxis-tools"
    );
}

#[test]
fn p1a_kernel_build_id_invariant_under_tools_edits_and_sensitive_to_kernel_edit() {
    let root = workspace_root();
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());

    let stamp = format!(
        "praxis_p1a_bid_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let stage = std::env::temp_dir().join(stamp);
    let _guard = TempDirGuard(stage.clone());
    fs::create_dir_all(&stage).expect("create stage dir");

    for item in ["Cargo.toml", "Cargo.lock", "crates", "src", "skills", "examples"] {
        let s = root.join(item);
        let d = stage.join(item);
        if s.is_dir() {
            copy_dir_recursive(&s, &d);
        } else if s.is_file() {
            fs::copy(&s, &d).expect("copy root file");
        }
    }

    let target_dir = stage.join("target_iso");
    let build_and_read_bid = |extra_check_tools: bool| -> String {
        if extra_check_tools {
            let chk = Command::new(&cargo)
                .args(["check", "--offline", "-p", "praxis-tools"])
                .current_dir(&stage)
                .env("CARGO_TARGET_DIR", &target_dir)
                .env_remove("RUSTFLAGS")
                .env_remove("CARGO_ENCODED_RUSTFLAGS")
                .output()
                .expect("cargo check praxis-tools");
            assert!(
                chk.status.success(),
                "praxis-tools failed to compile after edit:\n{}",
                String::from_utf8_lossy(&chk.stderr)
            );
        }
        let bld = Command::new(&cargo)
            .args(["build", "--offline", "-p", "praxis-core", "--bin", "praxis-core"])
            .current_dir(&stage)
            .env("CARGO_TARGET_DIR", &target_dir)
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .output()
            .expect("cargo build praxis-core");
        assert!(
            bld.status.success(),
            "praxis-core build failed:\n{}",
            String::from_utf8_lossy(&bld.stderr)
        );
        let core_bin = target_dir.join("debug").join(if cfg!(windows) {
            "praxis-core.exe"
        } else {
            "praxis-core"
        });
        let ver = Command::new(&core_bin)
            .arg("--version")
            .output()
            .expect("run praxis-core --version");
        assert!(
            ver.status.success(),
            "praxis-core --version failed:\n{}",
            String::from_utf8_lossy(&ver.stderr)
        );
        extract_build_id(&String::from_utf8_lossy(&ver.stdout))
    };

    // 1. Baseline build ID.
    let bid_base = build_and_read_bid(false);

    // 2. Edit non-TCB `praxis-tools` modules (`explain.rs` and `vet.rs`) and rebuild.
    let explain_rs = stage.join("crates/praxis-tools/src/explain.rs");
    let mut explain_txt = fs::read_to_string(&explain_rs).expect("read explain.rs");
    explain_txt.push_str("\npub const _P1A_EXPLAIN_EDIT_PROBE: &str = \"non-tcb-explain-edit\";\n");
    fs::write(&explain_rs, explain_txt).expect("write explain.rs");

    let vet_rs = stage.join("crates/praxis-tools/src/vet.rs");
    let mut vet_txt = fs::read_to_string(&vet_rs).expect("read vet.rs");
    vet_txt.push_str("\npub const _P1A_VET_EDIT_PROBE: &str = \"non-tcb-vet-edit\";\n");
    fs::write(&vet_rs, vet_txt).expect("write vet.rs");

    let bid_after_tools = build_and_read_bid(true);
    assert_eq!(
        bid_after_tools, bid_base,
        "PRAXIS_KERNEL_BUILD_ID MUST remain byte-for-byte invariant when editing crates/praxis-tools/src/*"
    );

    // 3. Edit 1 byte inside TCB `crates/praxis-kernel/src/praxis.rs` -> build ID MUST change.
    let kernel_praxis = stage.join("crates/praxis-kernel/src/praxis.rs");
    let mut kp_txt = fs::read_to_string(&kernel_praxis).expect("read kernel praxis.rs");
    kp_txt.push_str("\n// p1a-tcb-sensitivity-probe\n");
    fs::write(&kernel_praxis, kp_txt).expect("write kernel praxis.rs");

    let bid_after_kernel = build_and_read_bid(false);
    assert_ne!(
        bid_after_kernel, bid_base,
        "PRAXIS_KERNEL_BUILD_ID MUST change on any byte edit inside crates/praxis-kernel/src/*"
    );
}

#[test]
fn p1a_anchor_core_and_guards_remain_fail_closed_in_kernel() {
    let err = praxis_kernel::anchor_core::parse_anchor_spec("../secret.rs::fn leak")
        .expect_err("path traversal in anchor spec must fail closed");
    assert_eq!(err.code, "E_ANCHOR_MALFORMED");

    let mut findings = Vec::new();
    praxis_kernel::guards::scan_unicode_deception("rel_probe", 1, "safe\u{202E}evil", &mut findings);
    assert!(
        findings.iter().any(|f| f.code == "E_CONTRACT_DECEPTION_UNICODE"),
        "BiDi override must be flagged by praxis_kernel::guards"
    );
    assert!(
        praxis_kernel::guards::detect_vacuous_run_command("pytest || true").is_some(),
        "vacuous trailing `|| true` must be caught by praxis_kernel::guards"
    );
}
