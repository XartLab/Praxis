use std::process::{Command, Output};
fn run(changes: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_praxis"))
        .args(["intervene", "examples/tdx.px"])
        .args(changes)
        .output()
        .unwrap()
}
fn states(changes: &[&str]) -> Vec<String> {
    let r = run(changes);
    assert!(r.status.success(), "{:?}", r.stderr);
    String::from_utf8(r.stdout)
        .unwrap()
        .lines()
        .filter_map(|l| {
            let mut columns = l.split('\t');
            let id = columns.next().unwrap();
            (columns.next().unwrap() == "可继续").then(|| id.to_string())
        })
        .collect()
}
#[test]
fn same_pages_two_histories() {
    // All synthetic events are buys. Sequence identity is hidden in both windows.
    let seam: Vec<_> = [100, 90, 110, 95, 105, 92, 98, 104]
        .into_iter()
        .enumerate()
        .map(|(i, q)| (1001 + i, q))
        .collect();
    let values = |repeat: bool| {
        let mut ticks = vec![(1000, 100)];
        ticks.extend_from_slice(&seam);
        if repeat {
            ticks.extend_from_slice(&seam)
        }
        ticks.push((1009, 200));
        let sum = ticks.iter().map(|x| x.1).sum::<usize>();
        [
            ticks.iter().map(|x| x.0).max().unwrap(),
            ticks.len(),
            sum,
            sum,
        ]
    };
    let (a, b) = (values(false), values(true));
    assert_eq!(a, [1009, 10, 1094, 1094]);
    assert_eq!(b, [1009, 18, 1888, 1888]);
    let stable: Vec<_> = ["High", "Count", "Volume", "SignedVolume"]
        .into_iter()
        .enumerate()
        .filter_map(|(i, k)| (a[i] == b[i]).then_some(k))
        .collect();
    assert_eq!(states(&["-Seam"]), stable);
}
#[test]
fn repair_only_what_the_new_input_supports() {
    assert_eq!(states(&[]), ["High", "Count", "Volume", "SignedVolume"]);
    assert_eq!(states(&["-Seam", "+MinuteScope"]), ["High", "Volume"]);
    assert_eq!(states(&["-Direction"]), ["High", "Count", "Volume"]);
    assert!(states(&["-Coverage"]).is_empty());
    assert_eq!(states(&["-Ticks", "+MinuteScope"]), ["Volume"]);
    for edits in [
        &["-Unknown"][..],
        &["+Seam"],
        &["-Seam", "+Seam"],
        &["-Seam", "-Seam"],
    ] {
        assert_eq!(run(edits).status.code(), Some(1))
    }
}
