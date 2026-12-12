// A regression case for the specification. No human judgment is inferred here.
use std::process::{Command, Output};
fn check(spec: &str, term: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_praxis"))
        .arg("check")
        .arg(format!("examples/grasp/{spec}.px"))
        .arg(format!("examples/grasp/{term}.proof.px"))
        .output()
        .unwrap()
}
#[test]
fn locating_a_break_does_not_establish_recovery() {
    let located = check("locate", "locate");
    assert!(located.status.success());
    let report = String::from_utf8(located.stdout).unwrap();
    assert!(report.contains("CorrectLocationObserved"));
    assert!(!report.contains("MapShown"));
    let shortcut = check("resume", "shortcut");
    assert!(!shortcut.status.success());
    assert!(String::from_utf8(shortcut.stderr)
        .unwrap()
        .contains("规格中没有规则"));
    let conditional = check("resume", "resume");
    assert!(conditional.status.success());
    let report = String::from_utf8(conditional.stdout).unwrap();
    assert!(report.contains("尚需假定 IndependentRecoveryObserved, ResultMatched"));
}
