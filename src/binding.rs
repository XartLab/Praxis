//! Closed set of tools for the timing experiment. No external commands.
use super::{handoff, parse, proof, Set};
use std::{collections::BTreeMap, ffi::OsString, fs, path::Path};

fn read(path: &OsString) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("{}: {e}", Path::new(path).display()))
}

fn bindings(text: &str) -> Result<BTreeMap<&str, &str>, String> {
    let mut map = BTreeMap::new();
    for (i, line) in text.lines().enumerate() {
        let words: Vec<_> = line.split('#').next().unwrap().split_whitespace().collect();
        match words.as_slice() {
            [] => (),
            ["bind", name, value] if !map.contains_key(name) => {
                map.insert(*name, *value);
            }
            _ => return Err(format!("绑定第 {} 行格式错误或名称重复", i + 1)),
        }
    }
    Ok(map)
}

// Decimal seconds are represented exactly. Sub-millisecond input is rejected.
fn seconds(s: &str) -> Option<u64> {
    let (whole, frac) = match s.split_once('.') {
        Some((_, "")) => return None,
        Some(parts) => parts,
        None => (s, ""),
    };
    if whole.is_empty()
        || frac.len() > 3
        || !whole
            .bytes()
            .chain(frac.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    whole
        .parse::<u64>()
        .ok()?
        .checked_mul(1000)?
        .checked_add(format!("{frac:0<3}").parse().ok()?)
}

pub(crate) fn normalize(unit: &str, x: &str) -> Result<u64, String> {
    let n = match unit {
        "ms" if x.bytes().all(|b| b.is_ascii_digit()) => x.parse().ok(),
        "s" => seconds(x),
        _ => None,
    };
    n.filter(|v| (1..=1_000_000_000_000).contains(v))
        .ok_or_else(|| format!("Timing 输入无效，单位 {unit}，精度限于整毫秒"))
}

fn measure(unit: &str, tool: &str, text: &str) -> Result<[u64; 2], String> {
    let expected = match tool {
        "milliseconds" | "faulty_demo" => "ms",
        "seconds" => "s",
        _ => return Err(format!("未注册的 Generator {tool}")),
    };
    if unit != expected {
        return Err(format!(
            "单位不匹配：Timing 声明 {unit}，Generator 要求 {expected}"
        ));
    }
    // An independent calibration pair, not the user's observations.
    let (probe, expected_ms) = match unit {
        "ms" => ("1000 60000", [1000, 60000]),
        "s" => ("1 60", [1000, 60000]),
        _ => return Err("未知单位".into()),
    };
    let observed = convert(unit, tool, probe)?;
    if observed != expected_ms {
        return Err(format!("Generator 校准失败：输入 {probe} {unit}，应得到 {expected_ms:?} ms，实际得到 {observed:?} ms"));
    }
    convert(unit, tool, text)
}

fn convert(unit: &str, tool: &str, text: &str) -> Result<[u64; 2], String> {
    let fields: Vec<_> = text.split_whitespace().collect();
    let [x, y] = fields.as_slice() else {
        return Err("Timing 需要改前、改后两个数值".into());
    };
    let original = [normalize(unit, x)?, normalize(unit, y)?];
    // Demonstrate a tool whose declaration is correct but whose behavior is not.
    let actual = if tool == "faulty_demo" {
        original.map(|n| n * 1000)
    } else {
        original
    };
    Ok(actual)
}

pub(super) fn follow(
    support: &proof::Support,
    config: &str,
    data: &str,
) -> Result<[String; 2], String> {
    let map = bindings(config)?;
    let required: Set = support.given.union(&support.assumed).cloned().collect();
    let supplied: Set = map.keys().map(|x| x.to_string()).collect();
    if required != supplied {
        return Err(format!(
            "绑定与推导不符，需要 {required:?}，收到 {supplied:?}"
        ));
    }
    let mut rows = None;
    let mut answers = None;
    for (out, inputs) in &support.steps {
        match out.as_str() {
            "Predictions" if inputs == &Set::from(["Timing".into(), "Generator".into()]) => {
                let [before, after] = measure(map["Timing"], map["Generator"], data)?;
                if before > 1_000_000_000_000 || after > 1_000_000_000_000 {
                    return Err("生成工具的结果超出范围".into());
                }
                rows = Some((
                    before,
                    after,
                    handoff::generate(crate::judgment::Questions { before }),
                ));
            }
            "Questions" if inputs == &Set::from(["Predictions".into(), "Ask".into()]) => {
                if map.get("Ask") != Some(&"minimax") {
                    return Err("未注册的 Ask".into());
                }
                let (_, _, t) = rows.as_ref().ok_or("当前运行器需要现场生成 Predictions")?;
                let (_, tree) = handoff::ask(t, &[0, 1, 2, 3]).ok_or("无法区分全部规则")?;
                answers = Some(format!(r#"{{"synthetic":true,"tree":{tree},"unit":"ms"}}"#));
            }
            _ => return Err(format!("没有实现规则 {out} <- {inputs:?}")),
        }
    }
    let (b, a, t) = rows.ok_or("缺少生成步骤")?;
    Ok([
        handoff::predictions(b, a, &t),
        answers.ok_or("缺少提问步骤")?,
    ])
}

pub(super) fn run(args: &[OsString]) -> Result<bool, String> {
    let [spec, term, config, input, rest @ ..] = args else {
        return Err("用法 praxis run 规格 推导 绑定 计时 [--against 旧结果]".into());
    };
    let baseline = match rest {
        [] => None,
        [flag, path] if flag == "--against" => Some(path),
        _ => return Err("可选参数为 --against 旧结果".into()),
    };
    let c = parse(&read(spec)?)?;
    let checked = proof::check(&c, &read(term)?)?;
    if c.goal != "Questions" {
        return Err("当前只绑定 Questions 实验".into());
    }
    let result = follow(&checked, &read(config)?, &read(input)?)?;
    let mut same = true;
    if let Some(path) = baseline {
        let prior = read(path)?;
        let lines: Vec<_> = prior.lines().collect();
        if lines.len() != 2 || lines.iter().any(|x| x.trim().is_empty()) {
            return Err("历史对照应有两行非空记录".into());
        }
        for (i, name) in ["预测表", "问题树"].iter().enumerate() {
            let equal = lines[i] == result[i];
            same &= equal;
            eprintln!(
                "{name}：{}",
                if equal {
                    "与对照相同"
                } else {
                    "与对照不同"
                }
            );
        }
    }
    println!("{}\n{}", result[0], result[1]);
    Ok(same)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_seconds() {
        for (x, n) in [("1", 1000), ("0.001", 1), ("0.01", 10), ("1.2", 1200)] {
            assert_eq!(seconds(x), Some(n));
        }
        for x in [
            "1.0001",
            "1.",
            "NaN",
            "-1",
            ".1",
            "1e2",
            "18446744073709551615",
        ] {
            assert_eq!(seconds(x), None);
        }
    }
}
