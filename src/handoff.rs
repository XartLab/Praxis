//! A deliberately narrow binding for the Grasp323 experiment.
use super::{Case, Set};
use std::{collections::BTreeMap, ffi::OsStr, fs};

pub(crate) const MODELS: [&str; 4] = ["both", "minute", "relative", "strict"];
type Table = BTreeMap<String, [bool; 4]>;

pub(crate) fn vote(before: u64, after: u64) -> [bool; 4] {
    let relative = after * 10 <= before * 11;
    let minute = after <= 60000;
    [relative && minute, minute, relative, after <= before]
}

pub(crate) fn generate(method: crate::judgment::Questions) -> Table {
    let before = method.before;
    let mut table = Table::new();
    for b in [before, 59000, 61000] {
        let mut edges = [b, b * 11 / 10, 60000];
        edges.sort();
        for pair in edges.windows(2) {
            let lo = pair[0] + 1;
            if lo > pair[1] {
                continue;
            }
            let round = lo.div_ceil(1000) * 1000;
            let a = if round <= pair[1] { round } else { lo };
            table.insert(format!("{b}->{a}"), vote(b, a));
        }
    }
    table
}

// Keys come only from fixed model names and numeric scenarios.
fn object(items: impl Iterator<Item = (String, String)>) -> String {
    let body = items
        .map(|(k, v)| format!(r#""{k}":{v}"#))
        .collect::<Vec<_>>()
        .join(",");
    format!("{{{body}}}")
}

pub(crate) fn predictions(b: u64, a: u64, t: &Table) -> String {
    let votes = object(
        MODELS
            .iter()
            .enumerate()
            .map(|(i, k)| (k.to_string(), vote(b, a)[i].to_string())),
    );
    let models = object(MODELS.iter().enumerate().map(|(i, k)| {
        (
            k.to_string(),
            object(
                t.iter()
                    .map(|(probe, row)| (probe.clone(), row[i].to_string())),
            ),
        )
    }));
    format!(
        r#"{{"historical":{{"after":{a},"before":{b},"votes":{votes}}},"models":{models},"synthetic":true,"unit":"ms"}}"#
    )
}

// Search all separating probes; minimize the longest answer path.
pub(crate) fn ask(table: &Table, ids: &[usize]) -> Option<(usize, String)> {
    if let &[id] = ids {
        return Some((
            0,
            format!(
                r#"{{"depth":0,"possible":["{}"],"state":"one_remaining"}}"#,
                MODELS[id]
            ),
        ));
    }
    let mut best = None;
    for (key, row) in table {
        let (yes, no): (Vec<_>, Vec<_>) = ids.iter().copied().partition(|&i| row[i]);
        if yes.is_empty() || no.is_empty() {
            continue;
        }
        let (Some((y, left)), Some((n, right))) = (ask(table, &yes), ask(table, &no)) else {
            continue;
        };
        let depth = 1 + y.max(n);
        if best.as_ref().is_some_and(|(d, _)| *d <= depth) {
            continue;
        }
        let json = format!(r#"{{"depth":{depth},"no":{right},"question":"{key}","yes":{left}}}"#);
        best = Some((depth, json));
    }
    best
}

pub(super) fn rebuild(c: &Case, path: &OsStr) -> Result<bool, String> {
    let required = Set::from(["Generator".into(), "Timing".into()]);
    if c.goal != "Questions"
        || c.have != Set::from(["Ask".into()])
        || !c.alternatives()?.contains(&required)
    {
        return Err("没有声明可用的 Ask + Generator + Timing 路径".into());
    }
    // Reject mismatched signatures even when the goal is structurally reachable.
    let expected = [
        ("Predictions".into(), required),
        (
            "Questions".into(),
            Set::from(["Predictions".into(), "Ask".into()]),
        ),
    ];
    if c.rules.len() != expected.len() || !expected.iter().all(|r| c.rules.contains(r)) {
        return Err("此实验只绑定交接样例的两条规则".into());
    }
    let text = fs::read_to_string(path).map_err(|e| format!("无法读取 Timing: {e}"))?;
    let bad = "Timing 需要两个正整数毫秒值（改前 改后），各不超过 10^12";
    let mut fields = text.split_whitespace();
    let mut next = || {
        fields
            .next()
            .and_then(|x| x.parse::<u64>().ok())
            .filter(|n| (1..=1_000_000_000_000).contains(n))
            .ok_or(bad)
    };
    let (b, a) = (next()?, next()?);
    if fields.next().is_some() {
        return Err(bad.into());
    }
    let table = generate(crate::judgment::Questions { before: b });
    let (_, tree) = ask(&table, &[0, 1, 2, 3]).ok_or("候选无法完全区分")?;
    println!("{}", predictions(b, a, &table));
    println!(r#"{{"synthetic":true,"tree":{tree},"unit":"ms"}}"#);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn boundaries() {
        assert_eq!(vote(60000, 60000), [true; 4]);
        assert_eq!(vote(59000, 61000), [false, false, true, false]);
        assert_eq!(vote(20000, 22000), [true, true, true, false]);
        assert_eq!(vote(20000, 22001), [false, true, false, false]);
    }
    #[test]
    fn indistinguishable() {
        let mut t = generate(crate::judgment::Questions { before: 22567 });
        t.retain(|k, _| k.starts_with("22567->"));
        assert!(ask(&t, &[0, 1, 2, 3]).is_none());
    }
}
