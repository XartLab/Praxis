//! Closed timing fragment. Method specialization reads only the baseline.
//! A vote reads the selected criterion and both measurements.
use crate::{
    binding::normalize,
    handoff::{vote, MODELS},
};
use std::collections::BTreeMap;

#[derive(Clone, Copy, PartialEq)]
pub(crate) struct Questions {
    pub(crate) before: u64,
}
#[derive(Clone, Copy)]
struct Judgment {
    method: Questions,
    after: u64,
    tau: usize,
}
impl Judgment {
    fn verdict(&self) -> &'static str {
        if vote(self.method.before, self.after)[self.tau] {
            "通过"
        } else {
            "拒绝"
        }
    }
    fn compare(&self, b: &Self) -> String {
        let method = if self.method == b.method {
            "问题树可沿用"
        } else {
            "问题树需重算"
        };
        let observation = if self.method == b.method && self.after == b.after {
            "观测相同"
        } else {
            "观测变化"
        };
        let criterion = if self.tau == b.tau {
            "τ 相同"
        } else {
            "τ 变化"
        };
        format!("{observation}，{criterion}，{method}")
    }
}

#[derive(Clone, Copy)]
enum Term {
    Method,
    Tau(usize),
    Observation(u64, u64),
    Assessment(Judgment),
}
use Term::*;
pub(super) fn run(text: &str) -> Result<String, String> {
    let mut env = BTreeMap::new();
    let mut log = vec![];
    for (i, line) in text.lines().enumerate() {
        let words: Vec<_> = line.split('#').next().unwrap().split_whitespace().collect();
        let err = |why: &str| format!("第 {} 行 {why}", i + 1);
        let get = |x: &str| {
            env.get(x)
                .copied()
                .ok_or_else(|| err(&format!("未定义名称 {x}")))
        };
        let (id, term) = match words.as_slice() {
            [] => continue,
            ["method", id, "questions"] => (*id, Method),
            ["tau", id, key] => (
                *id,
                Tau(MODELS
                    .iter()
                    .position(|m| m == key)
                    .ok_or_else(|| err("未知判据"))?),
            ),
            ["observe", id, unit, b, a] => {
                let read = |v| normalize(unit, v).map_err(|e| err(&e));
                (*id, Observation(read(b)?, read(a)?))
            }
            ["judge", id, m, t, o] => {
                let (Method, Tau(tau), Observation(before, after)) = (get(m)?, get(t)?, get(o)?)
                else {
                    return Err(err("judge 需要 method、tau、observe"));
                };
                let j = Judgment {
                    method: Questions { before },
                    after,
                    tau,
                };
                log.push(format!(
                    "{id} [{m} / {t}={} / {o} {before}→{after} ms] {}",
                    MODELS[tau],
                    j.verdict()
                ));
                (*id, Assessment(j))
            }
            ["compare", x, y] => {
                let (Assessment(a), Assessment(b)) = (get(x)?, get(y)?) else {
                    return Err(err("compare 需要两份判定"));
                };
                log.push(format!("{x} → {y}  {}", a.compare(&b)));
                continue;
            }
            _ => return Err(err("无法解析计时判定")),
        };
        if env.insert(id, term).is_some() {
            return Err(err(&format!("重复名称 {id}")));
        }
    }
    if log.is_empty() {
        return Err("缺少 judge".into());
    }
    Ok(log.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    const SAMPLE: &str = include_str!("../examples/judge.px");
    #[test]
    fn separate_dependencies() {
        let out = run(SAMPLE).unwrap();
        assert_eq!(out.matches("通过").count(), 2);
        assert!(out.contains("B [Q / Strict=strict / Slow 22567→25000 ms] 拒绝"));
        assert!(out.contains("观测变化，τ 相同，问题树可沿用"));
        assert!(out.contains("观测相同，τ 变化，问题树可沿用"));
        assert!(run(&SAMPLE.replace("22567 25000", "22000 25000"))
            .unwrap()
            .contains("问题树需重算"));
        assert_eq!(
            out,
            run(&SAMPLE.replace("ms 22567 25000", "s 22.567 25")).unwrap()
        );
    }
    #[test]
    fn reuse_depends_on_baseline_not_method_name() {
        let out = run("method Q questions
method P questions
tau Strict strict
observe First ms 22567 25000
observe Alias s 22.567 25
observe Changed ms 22000 25000
judge A Q Strict First
judge B P Strict Alias
judge C Q Strict Changed
compare A B
compare A C
")
        .unwrap();
        assert!(out.contains("A → B  观测相同，τ 相同，问题树可沿用"));
        assert!(out.contains("A → C  观测变化，τ 相同，问题树需重算"));
        assert_eq!(out.matches("拒绝").count(), 3);
    }

    #[test]
    fn reject_invalid_terms() {
        for bad in ["Strict Q Slow", "Q Unknown Slow", "Q Strict A"] {
            assert!(run(&SAMPLE.replace("Q Strict Slow", bad)).is_err())
        }
    }
}
