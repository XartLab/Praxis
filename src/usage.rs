//! A use is a named goal with one or more ways to support it.
//! Lower to PX rules, then compare the baseline with a fresh assumption set.
use crate::{parse, Case, Set};

fn lower(source: &str) -> Result<(Case, Vec<String>), String> {
    let mut body = String::new();
    let mut goals = Vec::new();
    let mut outputs = Set::new();
    let mut declared = false;
    for (i, line) in source.lines().enumerate() {
        let line = line.split('#').next().unwrap().trim();
        let tokens: Vec<_> = line.split_whitespace().collect();
        match tokens.as_slice() {
            ["use", id, "via", args @ ..] if !args.is_empty() => {
                if !goals.iter().any(|g| g == id) {
                    goals.push(id.to_string())
                }
                body.push_str(&format!("{id} <- {}", args.join(" ")));
            }
            ["want", ..] | ["use", ..] => {
                return Err(format!("第 {} 行需要 use 用途 via 输入 [前提…]", i + 1))
            }
            _ => {
                match tokens.as_slice() {
                    ["declare", ..] => declared = true,
                    [out, "<-", ..] => {
                        outputs.insert(out.to_string());
                    }
                    _ => (),
                }
                body.push_str(line)
            }
        }
        body.push('\n');
    }
    if !declared {
        return Err("干预实验需 declare 列出全部名称".into());
    }
    body.push_str(&format!("want {}", goals.first().ok_or("缺少 use")?));
    let case = parse(&body)?;
    for g in &goals {
        if case.have.contains(g) || case.offers.contains(g) || outputs.contains(g) {
            return Err(format!("{g} 是用途，仅能通过 use 给出路径"));
        }
    }
    Ok((case, goals))
}

fn supports(c: &Case) -> Result<(bool, String), String> {
    let options = c.alternatives()?;
    if options.is_empty() {
        return Ok((false, "无已声明的补充方案".into()));
    }
    if options[0].is_empty() {
        return Ok((true, "已有条件足够".into()));
    }
    let missing = options
        .into_iter()
        .map(|s| s.into_iter().collect::<Vec<_>>().join(" + "))
        .collect::<Vec<_>>()
        .join(" 或 ");
    Ok((false, format!("需要 {missing}")))
}

pub(super) fn run(source: &str, changes: &str) -> Result<String, String> {
    let (mut c, goals) = lower(source)?;
    let mut before = vec![];
    for g in &goals {
        c.goal.clone_from(g);
        before.push(supports(&c)?.0);
    }
    let mut changed = Set::new();
    for change in changes.split_whitespace() {
        let name = change
            .strip_prefix(['+', '-'])
            .ok_or("需要 -已有条件 或 +候选条件")?;
        if !changed.insert(name.to_owned()) {
            return Err(format!("重复干预 {name}"));
        }
        if change.starts_with('-') {
            if !c.have.remove(name) {
                return Err(format!("未持有 {name}"));
            }
            // Restoration is a possible repair, never evidence that it occurred.
            c.offers.insert(name.into());
        } else {
            if !c.offers.remove(name) {
                return Err(format!("未列为候选 {name}"));
            }
            c.have.insert(name.into());
        }
    }
    let mut rows = vec![];
    for (g, was) in goals.into_iter().zip(before) {
        c.goal = g;
        let (now, detail) = supports(&c)?;
        let state = match (was, now) {
            (true, true) => "可继续",
            (true, false) => "需复核",
            (false, true) => "新增可用",
            (false, false) => "仍缺条件",
        };
        rows.push(format!("{}\t{state}\t{detail}", c.goal))
    }
    Ok(rows.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn prevent_shortcuts() {
        let case = "declare A X Y\nhave X\nuse A via X";
        for suffix in ["have A", "offer A", "A <- X", "use A via Typo", "want Y"] {
            assert!(run(&format!("{case}\n{suffix}"), "").is_err(), "{suffix}");
        }
        let chain = "declare A B X Y\nhave X\noffer Y\nuse A via X\nuse B via A Y";
        assert!(run(chain, "+Y").unwrap().contains("B\t新增可用"));
        assert!(run(chain, "-X")
            .unwrap()
            .contains("B\t仍缺条件\t需要 X + Y"));
    }
}
