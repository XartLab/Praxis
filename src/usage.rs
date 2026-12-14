//! A use is a named goal with one or more ways to support it.
//! Lower to PX rules, then compare the baseline with a fresh assumption set.
use crate::{parse, Case, Set};

struct Experiment {
    case: Case,
    goals: Vec<String>,
    forbidden: Vec<Set>,
}

fn lower(source: &str) -> Result<Experiment, String> {
    let mut constraints = Vec::new();
    let mut body = String::new();
    let mut goals = Vec::new();
    let mut outputs = Set::new();
    let mut declared = false;
    for (i, line) in source.lines().enumerate() {
        let line = line.split('#').next().unwrap().trim();
        let tokens: Vec<_> = line.split_whitespace().collect();
        match tokens.as_slice() {
            ["forbid", names @ ..] if names.first() != Some(&"<-") => {
                let group: Set = names.iter().map(|x| x.to_string()).collect();
                if group.len() < 2 || group.len() != names.len() {
                    return Err(format!("第 {} 行 forbid 至少需要两个不同输入", i + 1));
                }
                constraints.push((i + 1, group));
            }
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
    let mut forbidden = vec![];
    for (line, group) in constraints {
        for name in &group {
            if outputs.contains(name) || !(case.have.contains(name) || case.offers.contains(name)) {
                return Err(format!(
                    "第 {line} 行 forbid 只能引用不可推导的 have 或 offer 输入，得到 {name}"
                ));
            }
        }
        forbidden.push(group);
    }
    Ok(Experiment {
        case,
        goals,
        forbidden,
    })
}

fn apply(c: &mut Case, changes: &[&str]) -> Result<(), String> {
    let mut changed = Set::new();
    for change in changes {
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
    Ok(())
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Status {
    Ready,
    Missing,
    Conflict,
}

fn explain(options: Vec<Set>) -> String {
    if options.is_empty() {
        return "无符合约束的补充方案".into();
    }
    let missing = options
        .into_iter()
        .map(|s| s.into_iter().collect::<Vec<_>>().join(" + "))
        .collect::<Vec<_>>()
        .join(" 或 ");
    format!("需要 {missing}")
}

impl Experiment {
    fn evaluate(&mut self) -> Result<Vec<(Status, String)>, String> {
        let c = &mut self.case;
        let active: Vec<_> = self
            .forbidden
            .iter()
            .filter(|group| group.is_subset(&c.have))
            .collect();
        let disputed: Set = active.iter().flat_map(|g| g.iter().cloned()).collect();
        let reason = active
            .iter()
            .map(|g| g.iter().cloned().collect::<Vec<_>>().join(" + "))
            .collect::<Vec<_>>()
            .join("；");
        // Recompute from uncontested roots. A second route can still support the same use.
        let mut clean = Case {
            have: c.have.difference(&disputed).cloned().collect(),
            offers: c.offers.clone(),
            goal: String::new(),
            rules: c.rules.clone(),
        };
        let mut rows = vec![];
        for g in &self.goals {
            clean.goal.clone_from(g);
            // Check current support before spending the repair enumeration budget.
            if clean.reachable(&Set::new()) {
                rows.push((Status::Ready, "已有条件足够".into()));
                continue;
            }
            let mut options = clean
                .alternatives()
                .map_err(|_| "补充方案搜索超出预算，未能完成本轮干预，请缩小候选范围")?;
            // Adding an offer must not complete another forbidden set, even if it
            // overlaps an already disputed group. Keep the original held input here.
            options.retain(|extra| {
                !self.forbidden.iter().any(|group| {
                    !group.is_subset(&c.have)
                        && group.difference(&c.have).all(|x| extra.contains(x))
                })
            });
            c.goal.clone_from(g);
            if !active.is_empty() && c.reachable(&Set::new()) {
                let mut why = format!("本轮暂搁 {reason}");
                if !options.is_empty() {
                    why.push_str(&format!("；另一路径{}", explain(options)))
                }
                rows.push((Status::Conflict, why));
            } else {
                rows.push((Status::Missing, explain(options)));
            }
        }
        Ok(rows)
    }
}

pub(super) fn run(source: &str, changes: &str) -> Result<String, String> {
    use Status::*;
    let mut exp = lower(source)?;
    let mut before = exp.evaluate()?;
    let words: Vec<_> = changes.split_whitespace().collect();
    let sequence = words.contains(&"then");
    let mut rows = vec![];
    for (i, step) in words.split(|w| *w == "then").enumerate() {
        if sequence && step.is_empty() {
            return Err("then 两侧都需要干预".into());
        }
        apply(&mut exp.case, step)?;
        let after = exp.evaluate()?;
        if sequence {
            rows.push(format!("第 {} 轮 {}", i + 1, step.join(" ")))
        }
        for ((g, (was, _)), (now, detail)) in exp.goals.iter().zip(&before).zip(&after) {
            let state = match (was, now) {
                (_, Conflict) => "依据冲突",
                (Conflict, Ready) => "重新可用",
                (Ready, Ready) => "可继续",
                (Ready, Missing) => "需复核",
                (Missing, Ready) => "新增可用",
                (_, Missing) => "仍缺条件",
            };
            rows.push(format!("{g}\t{state}\t{detail}"));
        }
        before = after;
    }
    Ok(rows.join("\n"))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_route_and_overlapping_forbidden_groups() {
        let s="declare A B C D X Y Z W\nhave A\nhave B\noffer C\nhave D\nforbid A B\nforbid B C\nuse X via A\nuse X via D\nuse Y via X\nuse Z via C\nuse W via B";
        let out = run(s, "").unwrap();
        assert!(out.contains("X\t可继续") && out.contains("Y\t可继续"));
        assert!(out.contains("W\t依据冲突") && out.contains("Z\t仍缺条件\t无"));
        assert!(run(s, "-D").unwrap().contains("Y\t依据冲突"));
        assert!(run(s, "-B then +C").unwrap().contains("Z\t新增可用"));
    }
    #[test]
    fn forbid_whole_combination_and_validate_inputs() {
        let s = "declare A B C G\nhave A\noffer B\noffer C\nuse G via A B C";
        let triple = format!("{s}\nforbid A B C");
        assert!(run(&triple, "+B").unwrap().contains("仍缺条件\t无"));
        assert!(run(&triple, "+B +C").unwrap().contains("依据冲突"));
        let pair = triple.replace("via A B C", "via A B");
        assert!(run(&pair, "+B").unwrap().contains("新增可用"));
        for bad in ["A", "A A", "A G", "A Unknown", "A C\nC <- B"] {
            assert!(run(&format!("{s}\nforbid {bad}"), "").is_err());
        }
        for steps in ["then +B", "+B then", "+B then then -B"] {
            assert!(run(s, steps).is_err());
        }
    }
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
