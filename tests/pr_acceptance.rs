//! Acceptance cases shared with docs/experiments/pr-01.
use std::process::Command;

fn run(args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_praxis"))
        .current_dir("docs/experiments/pr-01")
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn both_active_groups_matter() {
    let out = run(&["intervene", "groups.px"]);
    assert!(
        out.contains("X\t依据冲突") && out.contains("Y\t依据冲突") && out.contains("Z\t可继续"),
        "{out}"
    );
    let after = run(&["intervene", "groups.px", "-A"]);
    assert!(
        after.contains("Y\t依据冲突") && after.contains("Z\t可继续"),
        "{after}"
    );
}

#[test]
fn dropping_one_keeps_the_other() {
    let out = run(&["challenge", "schema.px", "query.px", "records.px"]);
    assert!(out.contains("仅有参照") && !out.contains("仅撤去"), "{out}");
}

#[test]
fn independent_route_survives_large_alternatives() {
    let mut s = String::from("declare A B D G\nhave A\nhave D\noffer B\nforbid A B\nuse G via D\n");
    for i in 1..=10 {
        s.push_str(&format!("declare X{i} Y{i} Z{i}\noffer Y{i}\noffer Z{i}\nX{i} <- A\nX{i} <- Y{i}\nX{i} <- Z{i}\n"));
    }
    s.push_str("use G via X1 X2 X3 X4 X5 X6 X7 X8 X9 X10");
    let path = std::env::temp_dir().join(format!("px-alt-{}.px", std::process::id()));
    std::fs::write(&path, s).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_praxis"))
        .arg("intervene")
        .arg(&path)
        .args(["-D", "then", "+D", "then", "+B"])
        .output()
        .unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8(out.stdout)
            .unwrap()
            .matches("G\t可继续")
            .count(),
        3
    );
}

#[test]
fn distinguish_witnesses() {
    let report = |file: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_praxis"))
            .current_dir("docs/experiments/pr-01")
            .args(["challenge", "schema.px", "query.px", file])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        String::from_utf8(out.stdout).unwrap()
    };
    let ab = report("ab.px");
    let ac = report("ac.px");
    assert_ne!(ab, ac);
    assert!(ab.contains("B=\"2，C=3\"") && ac.contains("A=\"1，B=2\""));
}
