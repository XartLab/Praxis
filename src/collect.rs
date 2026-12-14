//! Compile finite comparisons to a read-only table. No observation is acquired.
use crate::{
    challenge::{scope, show},
    construct, schema, Case, Set,
};
use std::collections::{BTreeMap, BTreeSet};

fn suggest(
    rows: &[&construct::Record<'_>],
    ask: &[&str],
    probes: &[&str],
) -> Result<Vec<String>, String> {
    // A changed answer requires distinguishing this pair on at least one probe.
    // Each distinct difference set is a subgoal for the existing PX solver.
    let n = rows.len();
    if n.saturating_mul(n - 1) / 2 > 100_000 {
        return Err("候选超过十万对，请缩小给定范围".into());
    }
    let mut needs = BTreeSet::new();
    let mut unresolved = vec![];
    for (i, a) in rows.iter().enumerate() {
        for b in &rows[..i] {
            let differs = |k: &str| a.values[k] != b.values[k];
            if !ask.iter().any(|k| differs(k)) {
                continue;
            }
            let choices: Set = probes
                .iter()
                .filter(|k| differs(k))
                .map(|k| format!("Probe.{k}"))
                .collect();
            if choices.is_empty() {
                unresolved.push(format!("# 无法区分 {} 与 {}", b.id, a.id));
                break;
            }
            needs.insert(choices);
        }
        if !unresolved.is_empty() {
            break;
        }
    }
    let mut out = vec![];
    if unresolved.is_empty() {
        let mut c = Case {
            goal: "Together".into(),
            ..Default::default()
        };
        let mut goals = Set::new();
        for (i, choices) in needs.into_iter().enumerate() {
            let g = format!("Pair.{i}");
            goals.insert(g.clone());
            for p in choices {
                c.offers.insert(p.clone());
                c.rules.push((g.clone(), Set::from([p])));
            }
        }
        c.rules.push((c.goal.clone(), goals));
        for option in c
            .alternatives()
            .map_err(|_| "采集方案搜索超出预算，请缩小候选范围")?
        {
            let list = option
                .iter()
                .map(|k| &k["Probe.".len()..])
                .collect::<Vec<_>>()
                .join(" + ");
            out.push(if option.is_empty() {
                "# 样本内无需补充".into()
            } else {
                format!("# 可采集 {list}")
            });
        }
    } else {
        out.extend(unresolved);
        out.push("# 没有覆盖全部目标的组合，仍可逐项查询".into());
    }
    Ok(out)
}

pub(crate) fn plan(spec: &str, query: &str, text: &str) -> Result<String, String> {
    let q = scope(spec, query, text)?;
    let rows = q.peers();
    if rows.len() < 2 {
        return Err("仅有参照，缺少可比较的候选记录".into());
    }
    let mut out = vec![format!(
        "# 仅限给定的 {} 条候选。未取得新观测。",
        rows.len()
    )];
    let ask = q.ask.iter().map(String::as_str).collect::<Vec<_>>();
    let probes = q.probes.iter().map(String::as_str).collect::<Vec<_>>();
    out.extend(suggest(&rows, &ask, &probes)?);
    out.push(format!("given {}", q.given.join(" ")));
    out.push(format!("ask {}", q.ask.join(" ")));
    out.push(format!("probe {}", q.probes.join(" ")).trim_end().into());
    for r in rows {
        let values = q
            .given
            .iter()
            .chain(&q.ask)
            .chain(&q.probes)
            .map(|k| format!("{k}={}", r.values[k.as_str()]))
            .collect::<Vec<_>>()
            .join(" ");
        out.push(format!("let {} = Row {values}", r.id));
    }
    Ok(out.join("\n"))
}

pub(crate) fn lookup(table: &str, args: &[String]) -> Result<(bool, String), String> {
    let mut lines = table
        .lines()
        .map(|l| l.split('#').next().unwrap().trim())
        .filter(|l| !l.is_empty());
    let mut header = |name: &str, empty: bool| -> Result<Vec<&str>, String> {
        let mut words = lines.next().ok_or("缺少表头")?.split_whitespace();
        let fields = words.next();
        let keys: Vec<_> = words.collect();
        if fields != Some(name)
            || (!empty && keys.is_empty())
            || keys.iter().any(|k| !schema::name(k))
        {
            return Err(format!("无效表头 {name}"));
        }
        Ok(keys)
    };
    let given = header("given", false)?;
    let ask = header("ask", false)?;
    let probes = header("probe", true)?;
    let spec = given
        .iter()
        .chain(&ask)
        .chain(&probes)
        .map(|k| format!("{k}:Text"))
        .collect::<Vec<_>>()
        .join(" ");
    let s = schema::parse(&format!("type Row {spec}"))?;
    let body = lines.collect::<Vec<_>>().join("\n");
    let rows = construct::records(&s, &body)?;
    if rows.is_empty() {
        return Err("空表".into());
    }
    let mut known = BTreeMap::new();
    for arg in args {
        let (k, v) = arg
            .split_once('=')
            .filter(|(_, v)| !v.is_empty())
            .ok_or("需要 字段=值")?;
        if !(given.contains(&k) || probes.contains(&k)) || known.insert(k, v).is_some() {
            return Err(format!("重复或非法观测 {k}"));
        }
    }
    for k in given {
        if !known.contains_key(k) {
            return Err(format!("必须提供范围条件 {k}"));
        }
    }
    let hits: Vec<_> = rows
        .iter()
        .filter(|r| known.iter().all(|(k, v)| r.values[k] == *v))
        .collect();
    if hits.is_empty() {
        return Ok((false, "没有匹配的候选，请保留新观测并重新建模".into()));
    }
    let mut out = vec![format!(
        "样本内匹配 {}",
        hits.iter().map(|r| r.id).collect::<Vec<_>>().join(" ")
    )];
    let mut full = true;
    for &k in &ask {
        let v = hits[0].values[k];
        if hits.iter().all(|r| r.values[k] == v) {
            out.push(format!("{k}={}", show(v)))
        } else {
            full = false;
            out.push(format!("{k} 尚不能确定"))
        }
    }
    if !full {
        match suggest(&hits, &ask, &probes) {
            Ok(notes) => out.extend(notes),
            Err(e) => out.push(e),
        }
    }
    Ok((full, out.join("\n")))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn alternatives_and_no_solution() {
        let spec = "type T group:Text answer:Text a:Text b:Text c:Text";
        let query = "anchor A:T\ngiven group\nask answer\nprobe a b c";
        let rows="let A = T group=X answer=1 a=0 b=0 c=0\nlet B = T group=X answer=2 a=1 b=1 c=0\nlet C = T group=X answer=2 a=1 b=0 c=1";
        let table = plan(spec, query, rows).unwrap();
        assert!(table.contains("# 可采集 a\n# 可采集 b + c"));
        assert!(plan(spec, &query.replace("probe a b c", "probe b"), rows)
            .unwrap()
            .contains("无法区分"));
        assert!(plan(spec, query, &rows.replace("answer=2", "answer=1"))
            .unwrap()
            .contains("无需补充"));
        assert!(plan(spec, query, rows.lines().next().unwrap()).is_err());
    }
    #[test]
    fn timing_rows_match_existing_policy_code() {
        let schema = schema::parse(include_str!("../examples/collect/options.px")).unwrap();
        let rows =
            construct::records(&schema, include_str!("../examples/collect/policies.px")).unwrap();
        for (key, b, a) in [
            ("next", 61000, 61000),
            ("shortRise", 22567, 23000),
            ("longRise", 59000, 61000),
            ("beyond", 22567, 25000),
        ] {
            let votes = crate::handoff::vote(b, a);
            for (i, row) in rows.iter().enumerate() {
                assert_eq!(row.values["name"], crate::handoff::MODELS[i]);
                assert_eq!(row.values[key], if votes[i] { "yes" } else { "no" });
            }
        }
    }
}
