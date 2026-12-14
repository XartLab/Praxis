//! Check submitted records against a separately supplied schema.
//! Text is opaque. Only typed references contribute to the dependency trace.
use crate::schema::{name, Schema};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) struct Checked {
    pub(crate) id: String,
    pub(crate) all: BTreeSet<String>,
    pub(crate) dependencies: BTreeSet<String>,
    pub(crate) trace: String,
}

pub(crate) struct Record<'a> {
    pub(crate) id: &'a str,
    pub(crate) kind: &'a str,
    pub(crate) values: BTreeMap<&'a str, &'a str>,
    line: &'a str,
    refs: Vec<&'a str>,
}

pub(crate) fn records<'a>(schema: &Schema, text: &'a str) -> Result<Vec<Record<'a>>, String> {
    let mut known = BTreeMap::<&str, &str>::new();
    let mut terms = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap().trim();
        if line.is_empty() {
            continue;
        }
        let err = |msg: String| format!("构造第 {} 行：{msg}", i + 1);
        let words: Vec<_> = line.split_whitespace().collect();
        let ["let", id, "=", kind, args @ ..] = words.as_slice() else {
            return Err(err("应写 let 名字 = 类型 字段=值 …".into()));
        };
        if !name(id) || *kind == "Text" {
            return Err(err(format!("无效构造 {id} = {kind}")));
        }
        if known.contains_key(id) {
            return Err(err(format!("重复构造 {id}")));
        }
        let fields = schema
            .fields(kind)
            .ok_or_else(|| err(format!("未定义类型 {kind}")))?;
        let mut missing: BTreeMap<_, _> = fields
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let mut values = BTreeMap::new();
        let mut refs = Vec::new();
        for arg in args {
            let (field, value) = arg
                .split_once('=')
                .filter(|(_, v)| !v.is_empty())
                .ok_or_else(|| err(format!("需要字段=值，得到 {arg}")))?;
            let expected = missing
                .remove(field)
                .ok_or_else(|| err(format!("{kind} 未定义或重复填写字段 {field}")))?;
            values.insert(field, value);
            if expected == "Text" {
                continue;
            }
            let actual = known
                .get(value)
                .ok_or_else(|| err(format!("{id}.{field} 引用了尚未构造的 {value}")))?;
            if !schema.fits(actual, expected) {
                return Err(err(format!(
                    "{id}.{field} 需要 {expected}，{value} 的类型为 {actual}"
                )));
            }
            refs.push(value);
        }
        if let Some(field) = missing.keys().next() {
            return Err(err(format!("{id} 缺少字段 {field}")));
        }
        known.insert(id, kind);
        terms.push(Record {
            id,
            kind,
            values,
            line,
            refs,
        });
    }
    Ok(terms)
}

pub(crate) fn check(schema: &Schema, text: &str, target: &str) -> Result<Checked, String> {
    let (target, expected) = target
        .split_once(':')
        .filter(|(id, ty)| name(id) && name(ty))
        .ok_or("目标应写成 名字:类型")?;
    let terms = records(schema, text)?;
    let actual = terms
        .iter()
        .find(|r| r.id == target)
        .ok_or_else(|| format!("未构造目标 {target}"))?
        .kind;
    if !schema.fits(actual, expected) {
        return Err(format!("{target} 需要 {expected}，实际为 {actual}"));
    }
    let all = terms.iter().map(|r| r.id.to_owned()).collect();
    let mut dependencies = BTreeSet::new();
    // Every edge goes backwards. One reverse pass suffices even for shared dependencies.
    let mut needed = BTreeSet::from([target]);
    let mut trace = Vec::new();
    for Record { id, line, refs, .. } in terms.into_iter().rev() {
        if needed.remove(id) {
            dependencies.insert(id.to_owned());
            needed.extend(refs);
            trace.push(line);
        }
    }
    trace.reverse();
    Ok(Checked {
        id: target.to_owned(),
        all,
        dependencies,
        trace: trace.join("\n"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: &str = "type A label:Text\ntype B extends A prior:A\ntype Pair left:A right:B";

    #[test]
    fn traces_only_typed_dependencies() {
        let schema = crate::schema::parse(SPEC).unwrap();
        let a = "let a = A label=初稿";
        let b = "let b = B prior=a label=other";
        let pair = "let p = Pair right=b left=b";
        let text = format!("{a} # comment\nlet other = A label=x\n{b}\n{pair}");
        let selected = check(&schema, &text, "p:Pair").unwrap().trace;
        assert_eq!(selected, format!("{a}\n{b}\n{pair}"));
        assert_eq!(check(&schema, &selected, "p:Pair").unwrap().trace, selected);
        assert_eq!(check(&schema, &text, "a:A").unwrap().trace, a);
        assert!(check(&schema, &text, "absent:A").is_err());
        assert!(check(&schema, &text, "a:B").is_err());
        assert!(check(&schema, &text, "b:A").is_ok());
    }

    #[test]
    fn checks_the_whole_file_even_after_the_target() {
        let schema = crate::schema::parse(SPEC).unwrap();
        for bad in [
            "let a = A label=new",
            "let 4x = A label=x",
            "let b = Unknown",
            "let b = Text",
            "let b = B label=x prior=b",
            "let b = B label=x prior=c\nlet c = A label=x",
            "let b = Pair left=a right=a",
            "let b = B prior=a",
            "let b = A label=",
            "let b = A label=x label=y",
            "let b = A label=x extra=x",
            "by echo",
        ] {
            let text = format!("let a = A label=x\n{bad}");
            assert!(
                check(&schema, &text, "a:A")
                    .err()
                    .unwrap()
                    .contains("第 2 行"),
                "{bad}"
            );
        }
    }
}
