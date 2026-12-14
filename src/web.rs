//! Offline playground. The host fills an owned input buffer, calls evaluate,
//! and copies the output before the next call. No file or process imports.
use super::{binding, parse, proof, Case, Set};
use std::cell::RefCell;
thread_local! {
    static INPUT:RefCell<Vec<u8>>=const { RefCell::new(Vec::new()) };
    static OUTPUT:RefCell<Vec<u8>>=const { RefCell::new(Vec::new()) };
}

#[no_mangle]
pub extern "C" fn reserve_input(len: usize) -> *mut u8 {
    INPUT.with_borrow_mut(|b| {
        b.resize(len, 0);
        b.as_mut_ptr()
    })
}

#[no_mangle]
pub extern "C" fn result_len() -> usize {
    OUTPUT.with_borrow(|b| b.len())
}

fn proof_for(c: &Case, choice: &Set) -> Result<String, String> {
    let mut known: Set = c.have.union(choice).cloned().collect();
    let mut steps = Vec::new();
    while !known.contains(&c.goal) {
        let n = known.len();
        for (out, inputs) in &c.rules {
            if inputs.is_subset(&known) && known.insert(out.clone()) {
                steps.push((out, inputs));
            }
        }
        if n == known.len() {
            return Err("没有可用路径".into());
        }
    }
    let mut needed = Set::from([c.goal.clone()]);
    let mut lines = Vec::new();
    for (out, inputs) in steps.into_iter().rev() {
        if needed.contains(out) {
            needed.extend(inputs.iter().cloned());
            lines.push(format!(
                "derive {out} from {}",
                inputs.iter().cloned().collect::<Vec<_>>().join(" ")
            ));
        }
    }
    lines.reverse();
    let term = choice
        .iter()
        .map(|x| format!("assume {x}"))
        .chain(lines)
        .collect::<Vec<_>>()
        .join("\n");
    proof::check(c, &term)?;
    Ok(term)
}

fn dispatch(op: u32, txt: &str) -> Result<String, String> {
    if op == 5 {
        let mut input = txt.splitn(3, '\0');
        return crate::collect::plan(
            input.next().unwrap(),
            input.next().ok_or("缺少问题")?,
            input.next().ok_or("缺少候选")?,
        );
    }
    if op == 6 {
        let mut parts = txt.split('\0');
        let table = parts.next().unwrap();
        return crate::collect::lookup(table, &parts.map(str::to_owned).collect::<Vec<_>>())
            .map(|(_, r)| r);
    }
    if op == 4 {
        let (spec, changes) = txt.split_once('\0').ok_or("缺少干预参数")?;
        return crate::usage::run(spec, changes);
    }
    if op == 3 {
        return crate::judgment::run(txt);
    }
    let mut parts = txt.split('\0');
    let c = parse(parts.next().unwrap())?;
    match op {
        0 => {
            let all = c.alternatives()?;
            let mut out = vec![c.goal.clone(), all.len().to_string()];
            for choice in all.iter().take(24) {
                out.push(choice.iter().cloned().collect::<Vec<_>>().join(" + "));
                out.push(proof_for(&c, choice)?);
            }
            Ok(out.join("\0"))
        }
        1 | 2 => {
            let term = parts.next().ok_or("缺少推导")?;
            let support = proof::check(&c, term)?;
            if op == 1 {
                return Ok(support.to_string());
            }
            if c.goal != "Questions" {
                return Err("运行器只支持 Questions 实验".into());
            }
            let result = binding::follow(
                &support,
                parts.next().ok_or("缺少绑定")?,
                parts.next().ok_or("缺少计时")?,
            )?;
            Ok(result.join("\n"))
        }
        _ => Err("未知请求".into()),
    }
}

#[no_mangle]
pub extern "C" fn evaluate(op: u32) -> *const u8 {
    let r = INPUT.with_borrow(|b| {
        std::str::from_utf8(b)
            .map_err(|_| "非 UTF-8 输入".to_owned())
            .and_then(|s| dispatch(op, s))
    });
    OUTPUT.with_borrow_mut(|b| {
        *b = match r {
            Ok(s) => format!("+{s}"),
            Err(e) => format!("-{e}"),
        }
        .into_bytes();
        b.as_ptr()
    })
}
