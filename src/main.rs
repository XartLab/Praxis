//! Structural reachability only. No files named in a .px program are executed.
mod binding;
mod challenge;
mod collect;
mod construct;
mod evolution;
mod handoff;
mod judgment;
mod labels;
#[cfg(not(target_arch = "wasm32"))]
mod project;
mod proof;
mod schema;
mod usage;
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
    let mut declared = Set::new();
    let mut refs = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let words: Vec<_> = line.split('#').next().unwrap().split_whitespace().collect();
        let bad = || format!("第 {} 行无法解析或声明重复", i + 1);
        let name = |s: &str| {
            s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                && s.bytes()
                    .all(|x| x.is_ascii_alphanumeric() || x == b'_' || x == b'.')
                && !matches!(s, "offer" | "have" | "want" | "by" | "declare")
        };
        match words.as_slice() {
            ["declare", names @ ..] if !names.is_empty() && names.iter().all(|x| name(x)) => {
                for x in names {
                    if !declared.insert(x.to_string()) {
                        return Err(format!("第 {} 行重复声明 {x}", i + 1));
                    }
                }
                continue;
            }
            ["want", _] if !c.goal.is_empty() => {
                return Err(format!("第 {} 行重复 want，已指定 {}", i + 1, c.goal))
            }
            [] => continue,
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
        for x in words {
            if name(x) {
                refs.push((i + 1, x));
            }
        }
    }
    if c.goal.is_empty() || c.offers.contains(&c.goal) || !c.offers.is_disjoint(&c.have) {
        return Err("需要一个 want，不能直接交接目标或重复提供已有条件".into());
    }
    if declared.is_empty() {
        declared.extend(c.have.union(&c.offers).cloned());
        declared.extend(c.rules.iter().map(|r| r.0.clone()));
    }
    for (line, x) in refs {
        if !declared.contains(x) {
            return Err(format!("第 {line} 行未定义名称 {x}"));
        }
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
}

fn run() -> Result<bool, String> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let read = |path: &std::ffi::OsString| {
        fs::read_to_string(path).map_err(|e| format!("{} {e}", path.to_string_lossy()))
    };
    let name = |s: &std::ffi::OsString| s.clone().into_string().map_err(|_| "名称不是 UTF-8");
    if let [cmd, spec, query, files @ ..] = args.as_slice() {
        if cmd == "challenge" || cmd == "collect" {
            if files.is_empty() {
                return Err("需要至少一份候选记录".into());
            }
            let records = files
                .iter()
                .map(read)
                .collect::<Result<Vec<_>, _>>()?
                .join("\n");
            if cmd == "collect" {
                println!("{}", collect::plan(&read(spec)?, &read(query)?, &records)?);
                return Ok(true);
            }
            let (clear, report) = challenge::run(&read(spec)?, &read(query)?, &records)?;
            println!("{report}");
            return Ok(clear);
        }
    }
    if let [cmd, spec, terms, target] = args.as_slice() {
        if cmd == "inspect" {
            let schema = schema::parse(&read(spec)?)?;
            let trace = construct::check(&schema, &read(terms)?, &name(target)?)?;
            println!("构造与引用检查通过（未验证内容真实性）\n{}", trace.trace);
            return Ok(true);
        }
    }
    if let [cmd, spec, terms, target, extension, additions, next] = args.as_slice() {
        if cmd == "extend" {
            let result = evolution::extend(
                &read(spec)?,
                &read(terms)?,
                &name(target)?,
                &read(extension)?,
                &read(additions)?,
                &name(next)?,
            )?;
            println!("仅核对所给文件的结构，未验证历史来源与内容真实性。\n{result}");
            return Ok(true);
        }
    }
    if let [cmd, file, changes @ ..] = args.as_slice() {
        if cmd == "lookup" {
            let values = changes.iter().map(name).collect::<Result<Vec<_>, _>>()?;
            let (full, result) = collect::lookup(&read(file)?, &values)?;
            println!("{result}");
            return Ok(full);
        }
        if cmd == "intervene" {
            let source = fs::read_to_string(file).map_err(|e| e.to_string())?;
            let changes = changes
                .iter()
                .map(|c| c.to_string_lossy())
                .collect::<Vec<_>>()
                .join(" ");
            println!("{}", usage::run(&source, &changes)?);
            return Ok(true);
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    if args.first().is_some_and(|c| c == "project") {
        return project::run(&args[1..]);
    }
    if let [cmd, file] = args.as_slice() {
        if cmd == "judge" {
            println!(
                "{}",
                judgment::run(&fs::read_to_string(file).map_err(|e| e.to_string())?)?
            );
            return Ok(true);
        }
    }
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
        return Err("用法 praxis lookup <table> <字段=值>... 或 praxis collect <schema> <query> <records>... 或 praxis challenge <schema> <query> <records>... 或 praxis inspect <schema> <terms> <id:Type> 或 praxis extend <schema> <terms> <id:Type> <extra-schema> <extra-terms> <next:Type> 或 praxis judge <case.px> 或 praxis <file.px> 或 praxis check <file.px> <proof.px> 或 praxis rebuild <file.px> <timing.ms>".into());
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
