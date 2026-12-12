//! Check one submitted derivation. The case alone supplies the rules and goal.
use super::{Case, Set};
use std::collections::BTreeMap;

pub(super) struct Support {
    pub given: Set,
    pub assumed: Set,
    pub steps: Vec<(String, Set)>,
}

fn names(set: &Set) -> String {
    if set.is_empty() {
        return "无".into();
    }
    set.iter().cloned().collect::<Vec<_>>().join(", ")
}

impl std::fmt::Display for Support {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "依赖的已有条件 {}\n尚需假定 {}",
            names(&self.given),
            names(&self.assumed)
        )
    }
}

pub(super) fn check(c: &Case, text: &str) -> Result<Support, String> {
    let mut known = c.have.clone();
    let mut parents = BTreeMap::new();
    let mut steps = Vec::new();
    let rules: std::collections::BTreeSet<_> = c.rules.iter().cloned().collect();
    for (i, line) in text.lines().enumerate() {
        let words: Vec<_> = line.split('#').next().unwrap().split_whitespace().collect();
        let err = |msg: String| format!("推导第 {} 行：{msg}", i + 1);
        let (out, inputs) = match words.as_slice() {
            [] => continue,
            ["assume", x] => {
                if !c.offers.contains(*x) {
                    return Err(err(format!("{x} 未列为 offer")));
                }
                (*x, Set::new())
            }
            ["derive", x, "from", xs @ ..] if !xs.is_empty() => {
                let deps: Set = xs.iter().map(|s| s.to_string()).collect();
                if deps.len() != xs.len() {
                    return Err(err("前提重复".into()));
                }
                if !rules.contains(&(x.to_string(), deps.clone())) {
                    return Err(err(format!("规格中没有规则 {x} <- {}", names(&deps))));
                }
                let missing: Set = deps.difference(&known).cloned().collect();
                if !missing.is_empty() {
                    return Err(err(format!("无法推出 {x}，缺少 {}", names(&missing))));
                }
                (*x, deps)
            }
            _ => return Err(err("只接受 assume X 或 derive X from A B …".into())),
        };
        if !known.insert(out.to_string()) {
            return Err(err(format!("{out} 已经成立，不能重复引入")));
        }
        if !inputs.is_empty() {
            steps.push((out.to_string(), inputs.clone()));
        }
        parents.insert(out.to_string(), inputs);
    }
    if !known.contains(&c.goal) {
        return Err(format!("未推出目标 {}", c.goal));
    }
    // Walk back from the goal so unused assumptions cannot pollute the report.
    let mut pending = vec![c.goal.clone()];
    let mut used = Set::new();
    let mut assumed = Set::new();
    while let Some(x) = pending.pop() {
        if !used.insert(x.clone()) {
            continue;
        }
        if let Some(inputs) = parents.get(&x) {
            if inputs.is_empty() {
                assumed.insert(x);
            } else {
                pending.extend(inputs.iter().cloned());
            }
        }
    }
    let unused: Set = parents
        .keys()
        .filter(|x| !used.contains(*x))
        .cloned()
        .collect();
    if !unused.is_empty() {
        return Err(format!("存在与目标无关的步骤 {}", names(&unused)));
    }
    Ok(Support {
        given: used.intersection(&c.have).cloned().collect(),
        assumed,
        steps,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const SPEC: &str = include_str!("../examples/handoff.px");
    const BUILD: &str = include_str!("../examples/rebuild.proof.px");
    #[test]
    fn same_goal_different_support() {
        let c = parse_case();
        let direct = check(&c, include_str!("../examples/direct.proof.px")).unwrap();
        let build = check(&c, BUILD).unwrap();
        assert_eq!(direct.given, Set::from(["Ask".into()]));
        assert_eq!(direct.given, build.given);
        assert_eq!(direct.assumed, Set::from(["Predictions".into()]));
        assert_eq!(
            build.assumed,
            Set::from(["Generator".into(), "Timing".into()])
        );
    }
    fn parse_case() -> Case {
        crate::parse(SPEC).unwrap()
    }
    #[test]
    fn missing_or_forged() {
        let c = parse_case();
        let err = check(&c, &BUILD.replace("assume Timing", ""))
            .err()
            .unwrap();
        assert!(err.contains("第 3 行") && err.contains("缺少 Timing"));
        for s in [
            "assume Questions",
            "have Questions",
            "want Timing",
            "derive Questions from Ask",
            "assume Timing",
            "assume Predictions\nassume Predictions\nderive Questions from Predictions Ask",
            "assume Predictions\nderive Questions from Predictions Ask Ask",
            "assume Timing\nassume Predictions\nderive Questions from Predictions Ask",
        ] {
            assert!(check(&c, s).is_err(), "{s}");
        }
    }
    #[test]
    fn order_and_cycles() {
        let c = crate::parse("want A\nA <- B\nB <- A").unwrap();
        assert!(check(&c, "derive A from B\nderive B from A").is_err());
        assert!(check(
            &parse_case(),
            &BUILD.replace("Timing Generator", "Generator Timing")
        )
        .is_ok());
    }
    #[test]
    fn check_without_enumeration() {
        let mut s = String::from("have A\nwant B\nB <- A");
        for i in 0..1000 {
            s.push_str(&format!("\noffer X{i}"));
        }
        assert!(check(&crate::parse(&s).unwrap(), "derive B from A").is_ok());
    }
}
