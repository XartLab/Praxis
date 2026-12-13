use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn px(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_praxis"))
        .current_dir(root)
        .arg("project")
        .args(args)
        .output()
        .unwrap()
}
fn success(r: Output) -> String {
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    String::from_utf8(r.stdout).unwrap()
}
#[test]
fn query_both_directions() {
    let root = Path::new(".");
    let c = success(px(root, &["contract", "src/proof.rs"]));
    for item in [
        "禁止 timing",
        "proof_before_execution",
        "independent_check",
        "missing_or_forged",
        "playground.dispatch",
    ] {
        assert!(c.contains(item), "{item}")
    }
    let test = success(px(root, &["contract", r".\tests\grasp.rs"]));
    assert_eq!(c, test);
    assert!(success(px(root, &["inspect", "proof.check"])).contains("src/proof.rs#check"));
    assert!(success(px(root, &["graph"])).contains("c_proof -.禁止.-> c_timing"));
    assert!(!px(root, &["inspect", "nonexistent"]).status.success());
}
#[test]
fn project_without_ael() {
    let root = std::env::temp_dir().join(format!(
        "px-native-{}-{:?}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&root).unwrap();
    let spec="component A | A | example\nowns A a.rs\noperation A.run a.rs run | run | run\nverify A.run test.rs\n";
    let write = |name: &str, v: &str| fs::write(root.join(name), v).unwrap();
    write("project.px", spec);
    write("a.rs", "fn run() {}");
    write("test.rs", "test");
    let baseline = success(px(&root, &["snapshot"]));
    write("project.lock", &baseline);
    success(px(&root, &["audit"]));
    for file in ["test.rs", "a.rs"] {
        write(file, "changed");
        let r = px(&root, &["audit"]);
        assert_eq!(r.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&r.stdout).contains("A.run"));
    }
    assert_eq!(
        fs::read_to_string(root.join("project.lock")).unwrap(),
        baseline
    );
    fs::remove_file(root.join("a.rs")).unwrap();
    assert_eq!(px(&root, &["audit"]).status.code(), Some(1));
    for extra in ["uses A Typo","owns A ../outside","calls A.run B.missing","component A | dup | dup","component B | b | b\nowns B a.rs","component B | b | b\nowns B b.rs\noperation B.x b.rs x | x | x\nverify B.x test.rs\ncalls A.run B.x"]{
        write("project.px",&format!("{spec}{extra}"));
        assert_eq!(px(&root,&["map"]).status.code(),Some(1),"{extra}");
    }
    fs::remove_dir_all(root).unwrap();
}
