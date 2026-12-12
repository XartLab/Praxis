//! Structural reachability only. No files named in a .px program are executed.
mod binding;
mod handoff;
mod proof;
#[cfg(target_arch = "wasm32")]
mod web;
use std::{collections::BTreeSet, env, fs, process::ExitCode};

type Set = BTreeSet<String>;

#[derive(Default)]
struct Case {
    have: Set,
    offers: Set,
    goal: String,
    rules: Vec<(String, Set)>,
}

fn parse(text: &str) -> Result<Case, String> {
    let mut c = Case::default();
    for (i, line) in text.lines().enumerate() {
        let words: Vec<_> = line.split('#').next().unwrap().split_whitespace().collect();
        let bad = || format!("第 {} 行无法解析或声明重复", i + 1);
        let name = |s: &str| {
            s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                && s.bytes()
                    .all(|x| x.is_ascii_alphanumeric() || x == b'_' || x == b'.')
                && !matches!(s, "offer" | "have" | "want" | "by")
        };
        match words.as_slice() {
            [] => (),
            ["want", x] if name(x) && c.goal.is_empty() => c.goal = x.to_string(),
            ["have", x] if name(x) && c.have.insert(x.to_string()) => (),
            ["offer", x] if name(x) && c.offers.insert(x.to_string()) => (),
            [out, "<-", args @ ..]
                if name(out) && !args.is_empty() && args.iter().all(|x| name(x)) =>
            {
                c.rules.push((
                    out.to_string(),
                    args.iter().map(|x| x.to_string()).collect(),
                ));
            }
            _ => return Err(bad()),
        }
    }
    if c.goal.is_empty() || c.offers.contains(&c.goal) || !c.offers.is_disjoint(&c.have) {
        return Err("需要一个 want，不能直接交接目标或重复提供已有条件".into());
    }
    Ok(c)
}

impl Case {
    fn reachable(&self, extra: &Set) -> bool {
        let mut known: Set = self.have.union(extra).cloned().collect();
        loop {
            let n = known.len();
            for (out, inputs) in &self.rules {
                if inputs.is_subset(&known) {
                    known.insert(out.clone());
                }
            }
            if known.contains(&self.goal) {
                return true;
            }
            if known.len() == n {
                return false;
            }
        }
    }

    // Every proper subset has a smaller mask. Keep every inclusion-minimal option.
    fn alternatives(&self) -> Result<Vec<Set>, String> {
        if self.offers.len() > 12 {
            return Err("枚举最多支持 12 个 offer，可改用 check 核对指定推导".into());
        }
        let mut found: Vec<Set> = vec![];
        for mask in 0..(1usize << self.offers.len()) {
            let set: Set = self
                .offers
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1usize << i) != 0)
                .map(|(_, x)| x.clone())
                .collect();
            if !found.iter().any(|s| s.is_subset(&set)) && self.reachable(&set) {
                found.push(set);
            }
        }
        found.sort_by_key(|s| s.len());
        Ok(found)
    }
}

fn run() -> Result<bool, String> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.first().is_some_and(|cmd| cmd == "run") {
        return binding::run(&args[1..]);
    }
    if let [cmd, spec, input] = args.as_slice() {
        if cmd == "check" {
            let c = parse(&fs::read_to_string(spec).map_err(|e| e.to_string())?)?;
            let support = proof::check(&c, &fs::read_to_string(input).map_err(|e| e.to_string())?)?;
            println!("{} 在声明条件下可推出（未执行）\n{support}", c.goal);
            return Ok(true);
        }
        if cmd == "rebuild" {
            let c = parse(&fs::read_to_string(spec).map_err(|e| e.to_string())?)?;
            return handoff::rebuild(&c, input);
        }
    }
    if args.len() != 1 {
        return Err("用法 praxis <file.px> 或 praxis check <file.px> <proof.px> 或 praxis rebuild <file.px> <timing.ms>".into());
    }
    let c = parse(&fs::read_to_string(&args[0]).map_err(|e| e.to_string())?)?;
    println!("目标 {}（只检查声明的依赖）", c.goal);
    let options = c.alternatives()?;
    if options.is_empty() {
        println!("现有候选不足");
        return Ok(false);
    }
    for s in options {
        if s.is_empty() {
            println!("已有条件足够");
        } else {
            println!("可补充 {}", s.into_iter().collect::<Vec<_>>().join(" + "));
        }
    }
    Ok(true)
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(2),
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const EX: &str = include_str!("../examples/handoff.px");
    fn options(text: &str) -> Vec<Set> {
        parse(text).unwrap().alternatives().unwrap()
    }
    #[test]
    fn two_routes() {
        assert_eq!(
            options(EX),
            vec![
                Set::from(["Predictions".into()]),
                Set::from(["Timing".into(), "Generator".into()])
            ]
        );
    }
    #[test]
    fn missing_tool() {
        assert!(options(&EX.replace("have Ask", "")).is_empty());
    }
    #[test]
    fn already_ready() {
        assert_eq!(
            options(&EX.replace("offer Predictions", "have Predictions")),
            vec![Set::new()]
        );
    }
    #[test]
    fn cycle_needs_seed() {
        assert!(options("want A\nA <- B\nB <- A").is_empty());
    }
    #[test]
    fn malformed() {
        for s in [
            "",
            "want A\noffer A",
            "want A\nA <-",
            "want A\nA <- B by run.py",
            "want A\nwant B",
            "want A\nhave B\noffer B",
        ] {
            assert!(parse(s).is_err());
        }
    }
    #[test]
    fn no_redundant_offers() {
        assert_eq!(
            options("want A\noffer B\noffer C\nA <- B\nA <- B C"),
            vec![Set::from(["B".into()])]
        );
    }
}
