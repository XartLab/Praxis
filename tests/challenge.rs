use std::process::Command;
fn query(files: &[&str], code: i32) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_praxis"))
        .current_dir("examples/challenge")
        .args(["challenge", "schema.px", "query.px", "baseline.px"])
        .args(files)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(code),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}
#[test]
fn evidence_changes_only_the_affected_claim() {
    let original = query(&[], 0);
    assert!(original.contains("仅撤去 volume 后 count") && original.contains("仅有参照"));
    let bounded = query(&["bounded.px"], 2);
    assert!(bounded.contains("count\t反例\tG=6，Missing9=5"));
    assert!(bounded.contains("可尝试核实 receipt"));
    assert!(bounded.contains("high\t样本内一致\t12"));
    assert!(bounded.contains("amount\t反例") && bounded.contains("单项观测均不足"));
    let wider = query(&["bounded.px", "wider.px"], 2);
    assert!(wider.contains("high\t反例\tG=12，Missing13=13"));
    assert_eq!(query(&[], 0), original);
}

// Independent arithmetic for the finite fixture. PX does not infer trades from text.
#[test]
fn reproduce_each_candidate_from_the_two_pages() {
    let first = [(10, 2), (12, 3), (11, 1)];
    let second = [(12, 3), (11, 1), (9, 4)];
    let row = |id: &str, resend: bool, missing: Option<u32>| {
        let skip = if resend { 2 } else { 0 };
        let mut trades = [&first[..], &second[skip..]].concat();
        if let Some(price) = missing {
            trades.push((price, 4))
        }
        let count = trades.len();
        let volume = trades.iter().map(|(_, q)| q).sum::<u32>();
        let high = trades.iter().map(|(p, _)| p).max().unwrap();
        let amount = trades.iter().map(|(p, q)| p * q).sum::<u32>();
        let receipt = if resend { "resend" } else { "genuine" };
        format!("let {id} = History pages=P volume={volume} count={count} high={high} amount={amount} receipt={receipt} direction=ok\n")
    };
    assert_eq!(
        include_str!("../examples/challenge/baseline.px"),
        row("R", true, None) + &row("G", false, None)
    );
    let extra = |p| row(&format!("Missing{p}"), true, Some(p));
    assert_eq!(
        include_str!("../examples/challenge/bounded.px"),
        (9..=12).map(extra).collect::<String>()
    );
    assert_eq!(include_str!("../examples/challenge/wider.px"), extra(13));
}
