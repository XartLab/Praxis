use std::process::Command;

#[test]
fn revisit_design() {
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_praxis"))
            .current_dir("examples/evolution")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let old = run(&["inspect", "base.px", "first.px", "original:Design"]);
    assert!(!old.contains("conflict"));
    let new = run(&[
        "extend",
        "base.px",
        "first.px",
        "original:Design",
        "extension.px",
        "next.px",
        "candidate:Proposal",
    ]);
    assert!(new.contains(old.split_once('\n').unwrap().1));
    assert!(new.contains("let conflict") && new.contains("let candidate"));
}

#[test]
fn require_design_and_isolate_its_history() {
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_praxis"))
            .current_dir("examples/evolution")
            .args(args)
            .output()
            .unwrap()
    };
    let wrong = run(&["inspect", "base.px", "first.px", "trial:Design"]);
    assert!(!wrong.status.success());
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("Evidence"));
    let out = run(&[
        "extend",
        "base.px",
        "first.px",
        "horn:Design",
        "extension.px",
        "next.px",
        "typed:Revision",
    ]);
    assert!(out.status.success());
    let trace = String::from_utf8(out.stdout).unwrap();
    assert!(trace.contains("let mismatch") && !trace.contains("let conflict"));
}

#[test]
fn trace_c5_back_to_original_design() {
    let out = Command::new(env!("CARGO_BIN_EXE_praxis"))
        .current_dir("examples/evolution")
        .args([
            "extend",
            "base.px",
            "first.px",
            "original:Design",
            "extension.px",
            "next.px",
            "c5result:TrialResult",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let trace = String::from_utf8(out.stdout).unwrap();
    for item in ["original", "conflict", "candidate", "replay", "c5result"] {
        assert!(trace.contains(&format!("let {item} =")));
    }
    assert!(!trace.contains("let typed"));
}
