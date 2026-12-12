use std::process::{Command, Output};

fn run(binding: &str, input: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_praxis"))
        .args([
            "run",
            "examples/handoff.px",
            "examples/rebuild.proof.px",
            &format!("examples/units/{binding}.px"),
            input,
            "--against",
            "proof/rust.jsonl",
        ])
        .output()
        .unwrap()
}

#[test]
fn seconds_and_milliseconds_rebuild_the_same_outputs() {
    for (binding, path) in [
        ("ms", "examples/timing.ms"),
        ("s", "examples/units/timing.s"),
    ] {
        let r = run(binding, path);
        assert_eq!(r.status.code(), Some(0));
        assert_eq!(r.stdout, include_bytes!("../proof/rust.jsonl"));
        assert_eq!(
            String::from_utf8(r.stderr)
                .unwrap()
                .matches("与对照相同")
                .count(),
            2
        );
    }
}

#[test]
fn wrong_signature_and_wrong_behavior_are_distinct() {
    for (binding, reason) in [("mismatch", "单位不匹配"), ("fault", "校准失败")] {
        let r = run(binding, "examples/timing.ms");
        assert_eq!(r.status.code(), Some(1));
        assert!(r.stdout.is_empty());
        assert!(String::from_utf8(r.stderr).unwrap().contains(reason));
    }
}

#[test]
fn changed_observation_does_not_change_the_questions() {
    let r = run("ms", "examples/units/changed.ms");
    assert_eq!(r.status.code(), Some(2));
    let out = String::from_utf8(r.stdout).unwrap();
    let mut lines = out.lines();
    let mut baseline = include_str!("../proof/rust.jsonl").lines();
    assert_ne!(lines.next(), baseline.next());
    assert_eq!(lines.next(), baseline.next());
    assert_eq!(
        String::from_utf8(r.stderr).unwrap(),
        "预测表：与对照不同\n问题树：与对照相同\n"
    );
}
