//! Nominal record types. Only inheritance must be acyclic. A field may
//! refer to the declaring type or to one introduced later in the file.
use std::collections::{BTreeMap, BTreeSet};

type Fields = Vec<(String, String)>;

struct Record {
    line: usize,
    parent: Option<String>,
    fields: Fields,
}

pub(crate) struct Schema(BTreeMap<String, Record>);

impl Schema {
    pub(crate) fn fits(&self, actual: &str, expected: &str) -> bool {
        if actual == "Text" {
            return expected == "Text";
        }
        let mut current = Some(actual);
        while let Some(name) = current {
            let Some(record) = self.0.get(name) else {
                return false;
            };
            if name == expected {
                return true;
            }
            current = record.parent.as_deref();
        }
        false
    }

    // Text is a literal, not a nullary record constructor.
    pub(crate) fn fields(&self, kind: &str) -> Option<&[(String, String)]> {
        self.0.get(kind).map(|record| record.fields.as_slice())
    }
}

pub(crate) fn name(s: &str) -> bool {
    s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub(crate) fn parse(text: &str) -> Result<Schema, String> {
    let mut pending = BTreeMap::new();
    for (index, raw) in text.lines().enumerate() {
        let line = index + 1;
        let words: Vec<_> = raw.split('#').next().unwrap().split_whitespace().collect();
        let (name, tail) = match words.as_slice() {
            [] => continue,
            ["type", name, tail @ ..] if self::name(name) => (*name, tail),
            _ => {
                return Err(format!(
                    "第 {line} 行需要 type 名称 [extends 父类型] [字段:类型 ...]"
                ))
            }
        };
        if name == "Text" || pending.contains_key(name) {
            return Err(format!("第 {line} 行重复声明类型 {name}"));
        }
        let (parent, tail) = match tail {
            ["extends", base, rest @ ..] if self::name(base) => (Some(base.to_string()), rest),
            _ => (None, tail),
        };
        let mut fields = Vec::new();
        for token in tail {
            let (field, kind) = token
                .split_once(':')
                .filter(|(f, k)| self::name(f) && self::name(k))
                .ok_or_else(|| format!("第 {line} 行字段格式错误 {token}，需要 字段:类型"))?;
            fields.push((field.to_owned(), kind.to_owned()));
        }
        pending.insert(
            name.to_owned(),
            Record {
                line,
                parent,
                fields,
            },
        );
    }
    for record in pending.values() {
        for (_, kind) in &record.fields {
            if kind != "Text" && !pending.contains_key(kind) {
                return Err(format!("第 {} 行未定义字段类型 {kind}", record.line));
            }
        }
    }

    // Resolve each chain from its root without recursing on user input.
    let mut schema = Schema(BTreeMap::new());
    while let Some(first) = pending.keys().next() {
        let mut path = Vec::new();
        let mut seen = BTreeSet::new();
        let mut current = first;
        loop {
            let record = &pending[current];
            if !seen.insert(current) {
                return Err(format!("第 {} 行存在继承环 {current}", record.line));
            }
            path.push(current.clone());
            let Some(parent) = &record.parent else { break };
            if schema.0.contains_key(parent) {
                break;
            }
            if !pending.contains_key(parent) {
                return Err(format!(
                    "第 {} 行父类型 {parent} 未定义或不可继承",
                    record.line
                ));
            }
            current = parent;
        }
        for name in path.into_iter().rev() {
            let mut record = pending.remove(&name).unwrap();
            let mut fields = record
                .parent
                .as_ref()
                .map(|base| schema.0[base].fields.clone())
                .unwrap_or_default();
            fields.append(&mut record.fields);
            let mut names = BTreeSet::new();
            for (field, _) in &fields {
                if !names.insert(field) {
                    return Err(format!(
                        "第 {} 行字段 {name}.{field} 重复或覆盖继承字段",
                        record.line
                    ));
                }
            }
            record.fields = fields;
            schema.0.insert(name, record);
        }
    }
    Ok(schema)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inherited_fields_and_references() {
        let schema = parse(
            "type A extends B child:A\ntype B extends C link:D\ntype C id:Text # base\ntype D",
        )
        .unwrap();
        assert!(schema.fits("A", "C"));
        assert!(!schema.fits("C", "A"));
        assert!(!schema.fits("A", "D"));
        assert!(!schema.fits("Unknown", "Unknown"));
        assert!(schema.fits("Text", "Text"));
        assert!(schema.fields("Text").is_none());
        assert_eq!(schema.fields("D").unwrap().len(), 0);
        assert_eq!(
            schema.fields("A").unwrap(),
            &[
                ("id".into(), "Text".into()),
                ("link".into(), "D".into()),
                ("child".into(), "A".into())
            ]
        );
    }

    #[test]
    fn invalid_declarations() {
        for bad in [
            "type A extends B\ntype B extends A",
            "type A extends A",
            "type A extends Missing",
            "type A extends Text",
            "type A x:Missing",
            "type A x:Text x:Text",
            "type A x:Text\ntype B extends A x:Text",
            "type A\ntype A",
            "type Text",
            "type 1",
            "type A name:Text:Text",
            "type A extends",
            "type A bad-name:Text",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
