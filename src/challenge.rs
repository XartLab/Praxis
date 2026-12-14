//! Finite counterexamples to determination, relative to a named reference record.
use crate::{construct, schema};
use std::collections::{BTreeMap, BTreeSet};

// Keep simple values compact. Delimiters and controls cannot impersonate a witness.
pub(crate) fn show(value: &str) -> String {
    if value
        .chars()
        .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '/'))
    {
        value.to_owned()
    } else {
        format!("{value:?}")
    }
}

pub(crate) struct Scope<'a> {
    pub(crate) schema: schema::Schema,
    pub(crate) records: Vec<construct::Record<'a>>,
    pub(crate) anchor: usize,
    pub(crate) kind: &'a str,
    pub(crate) given: Vec<String>,
    pub(crate) ask: Vec<String>,
    pub(crate) probes: Vec<String>,
}
impl Scope<'_> {
    pub(crate) fn peers(&self) -> Vec<&construct::Record<'_>> {
        let base = &self.records[self.anchor];
        self.records
            .iter()
            .filter(|r| {
                self.schema.fits(r.kind, self.kind)
                    && self
                        .given
                        .iter()
                        .all(|k| r.values[k.as_str()] == base.values[k.as_str()])
            })
            .collect()
    }
}
pub(crate) fn scope<'a>(spec: &str, query: &'a str, text: &'a str) -> Result<Scope<'a>, String> {
    let schema = schema::parse(spec)?;
    let records = construct::records(&schema, text)?;
    let lines: Vec<_> = query
        .lines()
        .map(|l| l.split('#').next().unwrap().trim())
        .filter(|l| !l.is_empty())
        .collect();
    let [anchor, given, ask, probe] = lines.as_slice() else {
        return Err("依次需要 anchor、given、ask、probe 四行".into());
    };
    let Some(("anchor", target)) = anchor.split_once(' ') else {
        return Err("需要 anchor 名字:类型".into());
    };
    let (id, kind) = target.trim().split_once(':').ok_or("缺少参照类型")?;
    let anchor = records
        .iter()
        .position(|r| r.id == id && schema.fits(r.kind, kind))
        .ok_or("参照记录缺失或类型不符")?;
    let fields = schema.fields(kind).ok_or("未知类型")?;
    let mut used = BTreeSet::new();
    let mut parse = |key: &str, line: &&str| -> Result<Vec<String>, String> {
        let mut words = line.split_whitespace();
        if words.next() != Some(key) {
            return Err(format!("需要 {key}"));
        }
        let mut names = Vec::new();
        for x in words {
            if !fields.iter().any(|(f, t)| f == x && t == "Text") {
                return Err(format!("需要 {kind} 已定义的 Text 字段 {x}"));
            }
            if !used.insert(x.to_owned()) {
                return Err(format!("重复字段 {x}"));
            }
            names.push(x.to_owned());
        }
        if names.is_empty() && key != "probe" {
            return Err(format!("{key} 不能为空"));
        }
        Ok(names)
    };
    let given = parse("given", given)?;
    let ask = parse("ask", ask)?;
    let probes = parse("probe", probe)?;
    Ok(Scope {
        schema,
        records,
        anchor,
        kind,
        given,
        ask,
        probes,
    })
}

pub(crate) fn run(spec: &str, query: &str, text: &str) -> Result<(bool, String), String> {
    let scope = scope(spec, query, text)?;
    let peers = scope.peers();
    let Scope {
        schema,
        records,
        given,
        ask,
        probes,
        ..
    } = &scope;
    let kind = scope.kind;
    let base = &records[scope.anchor];
    let id = base.id;
    let common = given
        .iter()
        .map(|k| format!("{k}={}", show(base.values[k.as_str()])))
        .collect::<Vec<_>>()
        .join(" ");
    let mut report = vec![format!(
        "固定 {common}，匹配 {} 项（含参照 {id}）。只检查给定记录。",
        peers.len()
    )];
    let mut clear = true;
    for field in ask {
        let key = field.as_str();
        let value = base.values[key];
        if let Some(other) = peers.iter().find(|r| r.values[key] != value) {
            clear = false;
            report.push(format!(
                "{key}\t反例\t{id}={}，{}={}",
                show(value),
                other.id,
                show(other.values[key])
            ));
            // A probe must distinguish every pair that disagrees, not just the printed witness.
            let mut useful = vec![];
            for p in probes {
                let mut seen = BTreeMap::new();
                if peers.iter().all(|r| {
                    *seen.entry(r.values[p.as_str()]).or_insert(r.values[key]) == r.values[key]
                }) {
                    useful.push(p.as_str());
                }
            }
            if useful.is_empty() {
                report.push("  所列单项观测均不足".into())
            } else {
                report.push(format!(
                    "  可尝试核实 {}（未列入固定前提）",
                    useful.join(" 或 ")
                ))
            }
        } else if peers.len() == 1 {
            report.push(format!("{key}\t仅有参照\t{id}={}，缺少对照", show(value)));
        } else {
            report.push(format!("{key}\t样本内一致\t{}", show(value)));
        }
    }
    // A changed premise is a sensitivity test, never a counterexample under the original givens.
    for removed in given {
        let alternatives = records.iter().filter(|r| {
            schema.fits(r.kind, kind)
                && r.values[removed.as_str()] != base.values[removed.as_str()]
                && given
                    .iter()
                    .all(|k| k == removed || r.values[k.as_str()] == base.values[k.as_str()])
        });
        for key in ask {
            let k = key.as_str();
            if peers.iter().any(|p| p.values[k] != base.values[k]) {
                continue;
            }
            if let Some(r) = alternatives.clone().find(|r| r.values[k] != base.values[k]) {
                report.push(format!(
                    "仅撤去 {removed} 后 {k} 有分歧（{id}={}，{}={}），不改变本轮判断",
                    show(base.values[k]),
                    r.id,
                    show(r.values[k])
                ));
            }
        }
    }
    Ok((clear, report.join("\n")))
}

#[cfg(test)]
mod tests {
    use super::*;
    const SPEC: &str = "type Case x:Text y:Text p:Text";
    const QUERY: &str = "anchor A:Case\ngiven x\nask y\nprobe p";
    const BASE: &str = "let A = Case x=1 y=2 p=a";
    #[test]
    fn words_or_changed_premises_do_not_refute() {
        let text = format!("{BASE}\n# maybe something is missing\nlet B = Case x=0 y=3 p=b");
        let (clear, out) = run(SPEC, QUERY, &text).unwrap();
        assert!(
            clear && out.contains("仅有参照") && out.contains("仅撤去 x") && !out.contains("反例")
        );
        assert!(run(SPEC, QUERY, &format!("{BASE}\nmaybe")).is_err());
    }
    #[test]
    fn probe_must_cover_every_pair() {
        let text = format!("{BASE}\nlet B = Case x=1 y=3 p=b\nlet C = Case x=1 y=4 p=b");
        let (clear, out) = run(SPEC, QUERY, &text).unwrap();
        assert!(!clear && out.contains("单项观测均不足"));
    }
    #[test]
    fn no_goal_leak_or_missing_reference() {
        for q in ["given y", "given x y", "given x x", "given typo", "given"] {
            assert!(run(SPEC, &QUERY.replace("given x", q), BASE).is_err());
        }
        assert!(run(SPEC, QUERY, "").is_err());
        assert!(run(SPEC, &QUERY.replace("probe p", "probe y"), BASE).is_err());
    }
}
