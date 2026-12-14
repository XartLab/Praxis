use std::process::Command;
fn run(args: &[&str], code: i32) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_praxis"))
        .current_dir("examples/collect")
        .args(args)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(code), "{:?}", out);
    String::from_utf8(out.stdout).unwrap()
}
#[test]
fn changing_the_use_changes_the_collection() {
    let mut args = vec![
        "collect",
        "../challenge/schema.px",
        "research.px",
        "../challenge/baseline.px",
        "../challenge/bounded.px",
        "../challenge/wider.px",
    ];
    assert!(run(&args, 0).contains("# 可采集 amount\n"));
    args.push("fraction.px");
    assert_eq!(
        run(&args, 0),
        include_str!("../examples/collect/research.table.px")
    );
    args[2] = "high.px";
    assert!(run(&args, 0).contains("# 可采集 amount\n"));
    assert_eq!(10300 + 4 * 1175, 15000);
}
#[test]
fn standalone_table_retains_partial_results() {
    let mut args = vec![
        "lookup",
        "research.table.px",
        "pages=P",
        "volume=14",
        "amount=150",
    ];
    assert!(run(&args, 2).contains("count 尚不能确定\nhigh=12\n# 可采集 receipt"));
    args.push("receipt=resend");
    assert!(run(&args, 0).contains("count=5"));
    args[5] = "receipt=genuine";
    assert!(run(&args, 0).contains("count=6"));
    args[4] = "amount=160";
    assert!(run(&args, 2).contains("没有匹配"));
    for bad in ["high=12", "pages=P", "x=1"] {
        args[4] = bad;
        run(&args, 1);
    }
    run(&["lookup", "research.table.px", "volume=14"], 1);
}
#[test]
fn choose_an_action_without_identifying_the_policy() {
    let mut args = ["collect", "options.px", "identify.px", "policies.px"];
    assert!(run(&args, 0).contains("beyond + longRise + shortRise"));
    args[2] = "interview.px";
    assert_eq!(
        run(&args, 0),
        include_str!("../examples/collect/interview.table.px")
    );
    assert!(run(
        &[
            "lookup",
            "interview.table.px",
            "context=timing",
            "shortRise=yes",
            "longRise=no"
        ],
        0
    )
    .contains("Both Minute\nnext=no"));
    assert!(run(
        &[
            "lookup",
            "interview.table.px",
            "context=timing",
            "shortRise=no"
        ],
        0
    )
    .contains("next=yes"));
}
