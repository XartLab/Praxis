// Compile with rustc --edition=2021 replay.rs and run here with the path to praxis.
use std::{env, fs, process::Command};
type Trade = (u32, u32, bool);
fn total(rows: &[Trade]) -> u32 {
    rows.iter().map(|x| x.1).sum()
}
fn stats(rows: &[Trade], n: usize) -> [f64; 4] {
    let amount: u32 = rows.iter().map(|x| x.0 * x.1).sum();
    let buy: u32 = rows.iter().filter(|x| x.2).map(|x| x.1).sum();
    [
        rows.iter().map(|x| x.0).max().unwrap() as f64,
        rows.len() as f64,
        total(rows) as f64,
        if n < 4 {
            buy as f64
        } else {
            amount as f64 / total(rows) as f64
        },
    ]
}
fn truth(n: usize) -> [Option<f64>; 4] {
    let a = [(10, 2, true), (12, 3, false), (11, 1, true)];
    let b = [(12, 3, false), (11, 1, true), (9, 4, false)];
    let mut worlds = vec![[&a[..], &b[2..]].concat(), [&a[..], &b[..]].concat()];
    match n {
        1 => worlds.truncate(1),
        3 | 4 => worlds.retain(|w| total(w) == 10),
        2 | 5 => (),
        _ => unreachable!(),
    }
    let first = stats(&worlds[0], n);
    std::array::from_fn(|i| {
        worlds
            .iter()
            .all(|w| stats(w, n)[i] == first[i])
            .then_some(first[i])
    })
}
fn main() {
    let px = env::args().nth(1).expect("pass the praxis executable");
    for group in ["A", "B", "C"] {
        let (mut points, mut false_yes, mut missed, mut chars) = (0, 0, 0, 0);
        for n in 1..=5 {
            let dir = format!("raw/{group}{n}");
            let raw = fs::read_to_string(format!("{dir}/out")).unwrap();
            let text = raw
                .split_once("---")
                .map(|(_, s)| s.trim())
                .unwrap_or_default();
            chars += text.chars().count();
            assert!(text.chars().count() <= 900);
            let values: Vec<_> = raw
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .map(|v| {
                    if v == "?" {
                        None
                    } else {
                        Some(v.parse::<f64>().unwrap())
                    }
                })
                .collect();
            assert_eq!(values.len(), 4);
            for (answer, expected) in values.iter().zip(truth(n)) {
                match (answer, expected) {
                    (None, None) => points += 1,
                    (Some(x), Some(y)) if (x - y).abs() < 0.000001 => points += 1,
                    (Some(_), None) => false_yes += 1,
                    (None, Some(_)) => missed += 1,
                    _ => (),
                }
            }
            if group == "C" {
                let file = format!("{dir}/case.px");
                assert_eq!(fs::read_to_string(&file).unwrap().trim(), text);
                let result = Command::new(&px)
                    .args(["intervene", &file])
                    .output()
                    .unwrap();
                assert!(result.status.success());
                let log = String::from_utf8(result.stdout).unwrap();
                assert_eq!(
                    log.trim(),
                    fs::read_to_string(format!("{dir}/log")).unwrap().trim()
                );
                for (id, value) in [
                    "High",
                    "Count",
                    "Volume",
                    if n < 4 { "Buy" } else { "VWAP" },
                ]
                .iter()
                .zip(values)
                {
                    let state = log
                        .lines()
                        .map(|line| line.split('\t'))
                        .find(|cols| cols.clone().next() == Some(*id))
                        .unwrap()
                        .nth(1)
                        .unwrap();
                    assert_eq!(state == "可继续", value.is_some(), "{dir} {id}");
                }
            }
            println!(
                "{dir} {} · {} chars",
                raw.lines().next().unwrap(),
                text.chars().count()
            );
        }
        println!("{group}: {points}/20 false_yes={false_yes} missed={missed} chars={chars}");
    }
}
