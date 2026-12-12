use std::{
    fs,
    process::{Command, Output},
};

#[test]
fn clean_room() {
    let dir = std::env::temp_dir().join(format!("praxis-rebuild-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let spec = dir.join("case.px");
    let time = dir.join("timing.ms");
    fs::copy("examples/handoff.px", &spec).unwrap();
    fs::copy("examples/timing.ms", &time).unwrap();
    let run = || -> Output {
        Command::new(env!("CARGO_BIN_EXE_praxis"))
            .current_dir(&dir)
            .args(["rebuild", "case.px", "timing.ms"])
            .output()
            .unwrap()
    };
    let first = run();
    assert!(first.status.success());
    let text = String::from_utf8(first.stdout).unwrap();
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    // Read references only after the subprocess exits. The archived value is the last field.
    for (line, file) in lines
        .iter()
        .zip(["proof/Predictions.v1.json", "proof/rebuilt.json"])
    {
        let original = fs::read_to_string(file).unwrap();
        assert!(
            original
                .trim_end()
                .ends_with(&format!("\"value\":{line}}}")),
            "{file}"
        );
    }
    assert_eq!(text, fs::read_to_string("proof/rust.jsonl").unwrap());
    fs::write(&time, "20000 24000").unwrap();
    let changed = run();
    assert!(changed.status.success());
    let other = String::from_utf8(changed.stdout).unwrap();
    assert!(other.contains("20000->21000"));
    assert!(!other.contains("22567->"));
    fs::write(&time, "22567 seconds").unwrap();
    assert!(!run().status.success());
    fs::remove_file(&time).unwrap();
    let missing = run();
    assert!(!missing.status.success() && missing.stdout.is_empty());
    assert!(String::from_utf8(missing.stderr)
        .unwrap()
        .contains("Timing"));
    fs::write(&time, "22567 21689").unwrap();
    let original = fs::read_to_string(&spec).unwrap();
    for token in [
        "have Ask",
        "offer Generator",
        "Predictions <- Timing Generator",
        "Questions <- Predictions Ask",
    ] {
        fs::write(&spec, original.replace(token, "")).unwrap();
        let result = run();
        assert!(
            !result.status.success() && result.stdout.is_empty(),
            "{token}"
        );
    }
    fs::remove_dir_all(dir).unwrap();
}
