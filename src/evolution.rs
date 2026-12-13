//! Compare explicit snapshots. The caller supplies the historical baseline.
use crate::{construct, schema};

pub(crate) fn extend(
    base: &str,
    old: &str,
    target: &str,
    extension: &str,
    additions: &str,
    next: &str,
) -> Result<String, String> {
    let before = construct::check(&schema::parse(base)?, old, target)?;
    let schema = schema::parse(&format!("{base}\n{extension}"))?;
    let terms = format!("{old}\n{additions}");
    let after = construct::check(&schema, &terms, target)?;
    if before.trace != after.trace {
        return Err(format!("旧项 {target} 的依赖已变化"));
    }
    let trace = construct::check(&schema, &terms, next)?;
    if before.all.contains(&trace.id) {
        return Err(format!("{next} 必须是新增项"));
    }
    if !trace.dependencies.contains(&before.id) {
        return Err(format!("新项 {next} 没有引用旧项 {target}"));
    }
    let trace = trace.trace;
    Ok(format!(
        "旧项 {target} 及引用链复查一致。新项 {next} 引用了它。\n{trace}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cannot_replace_or_simply_mention() {
        let attempt = |ext: &str, delta: &str, id: &str| {
            extend(
                "type A note:Text",
                "let a = A note=old",
                "a:A",
                ext,
                delta,
                id,
            )
        };
        assert!(attempt("type A", "", "a:A").is_err());
        assert!(attempt("", "let a = A note=new", "a:A").is_err());
        assert!(attempt("", "let b = A note=a", "b:A").is_err());
        assert!(attempt("", "", "a:A").is_err());
        assert!(attempt("type B prior:A", "let b = B prior=a", "b:B").is_ok());
    }
}
