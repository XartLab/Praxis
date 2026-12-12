//! Each label holds incomparable sets of offers sufficient for one fact.
use super::{Case, Set};
use std::collections::{BTreeMap, BTreeSet};

type Label = Vec<Set>;
const LIMIT: &str = "最小集合搜索超出预算，请用 check 核对指定推导";

fn insert(label: &mut Label, candidate: Set, budget: &mut usize) -> Result<bool, String> {
    *budget = budget
        .checked_sub((1 + label.len()).saturating_mul(1 + candidate.len()))
        .ok_or(LIMIT)?;
    if label.iter().any(|x| x.is_subset(&candidate)) {
        return Ok(false);
    }
    label.retain(|x| !candidate.is_subset(x));
    label.push(candidate);
    Ok(true)
}

impl Case {
    pub(super) fn alternatives(&self) -> Result<Label, String> {
        self.solve(5_000_000)
    }
    fn solve(&self, mut budget: usize) -> Result<Label, String> {
        let mut labels: BTreeMap<&str, Label> = BTreeMap::new();
        for x in &self.have {
            labels.insert(x, vec![Set::new()]);
        }
        for x in &self.offers {
            labels.insert(x, vec![Set::from([x.clone()])]);
        }
        let mut users: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        let mut pending = BTreeSet::new();
        for (i, (_, args)) in self.rules.iter().enumerate() {
            for x in args {
                users.entry(x).or_default().push(i);
            }
            pending.insert(i);
        }
        while let Some(i) = pending.pop_first() {
            let (out, args) = &self.rules[i];
            if self.have.contains(out) || args.iter().any(|x| !labels.contains_key(x.as_str())) {
                continue;
            }
            let mut partial = vec![Set::new()];
            for x in args {
                let mut next = vec![];
                for a in &partial {
                    for b in &labels[x.as_str()] {
                        insert(&mut next, a.union(b).cloned().collect(), &mut budget)?;
                    }
                }
                partial = next;
            }
            let label = labels.entry(out).or_default();
            for support in partial {
                if insert(label, support, &mut budget)? {
                    if let Some(ids) = users.get(out.as_str()) {
                        pending.extend(ids);
                    }
                }
            }
        }
        let mut result = labels.remove(self.goal.as_str()).unwrap_or_default();
        result.sort_by(|a, b| a.len().cmp(&b.len()).then(a.cmp(b)));
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse;
    #[test]
    fn wide_and_budget() {
        let mut s = "want G".to_owned();
        for i in 0..100 {
            s.push_str(&format!("\noffer X{i}\nG <- X{i}"))
        }
        let c = parse(&s).unwrap();
        assert_eq!(c.alternatives().unwrap().len(), 100);
        assert_eq!(c.solve(1).unwrap_err(), LIMIT);
    }
    #[test]
    fn compare_to_exhaustive() {
        for flags in 0..512 {
            let mut s = "offer X\noffer Y\nwant G\nG <- A B\nA <- B\nB <- A".to_owned();
            for (i, r) in [
                "A <- X", "B <- Y", "A <- Y", "B <- X", "G <- X Y", "G <- A", "have B", "X <- G",
                "Y <- X",
            ]
            .iter()
            .enumerate()
            {
                if flags & (1 << i) != 0 {
                    s.push('\n');
                    s.push_str(r)
                }
            }
            let c = parse(&s).unwrap();
            let mut expected: Label = vec![];
            for a in [
                Set::new(),
                Set::from(["X".into()]),
                Set::from(["Y".into()]),
                c.offers.clone(),
            ] {
                if c.reachable(&a) && !expected.iter().any(|x| x.is_subset(&a)) {
                    expected.push(a)
                }
            }
            assert_eq!(c.alternatives().unwrap(), expected, "{s}")
        }
    }
    #[test]
    fn diagnostics() {
        let s = include_str!("../examples/handoff.px");
        for (a, b, x) in [
            ("offer Predictions", "offer Predicitons", "Predicitons"),
            ("Predictions Ask", "Predictions Aks", "Aks"),
            ("want Questions", "want Questions\nwant Ask", "重复 want"),
        ] {
            assert!(parse(&s.replace(a, b)).err().unwrap().contains(x))
        }
        assert!(parse("want G\nG <- Aks").err().unwrap().contains("第 2 行"));
    }
}
