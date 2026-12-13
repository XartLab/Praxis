//! Project declarations are data. No tools or tests named by a spec are run.
mod export;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    path::Path,
};

type Result<T> = std::result::Result<T, String>;
type Set<'a> = BTreeSet<&'a str>;
#[derive(Default)]
struct Component<'a> {
    title: &'a str,
    description: &'a str,
    files: Set<'a>,
    uses: Set<'a>,
    forbids: BTreeMap<&'a str, (&'a str, &'a str)>,
}
struct Decision<'a> {
    title: &'a str,
    statement: &'a str,
    reason: &'a str,
    goal: &'a str,
    governs: Set<'a>,
}
#[derive(Default)]
struct Operation<'a> {
    owner: &'a str,
    file: &'a str,
    symbol: &'a str,
    title: &'a str,
    description: &'a str,
    tests: Set<'a>,
    calls: Set<'a>,
    goals: Set<'a>,
    post: Option<&'a str>,
}
#[derive(Default)]
struct Project<'a> {
    components: BTreeMap<&'a str, Component<'a>>,
    goals: BTreeMap<&'a str, (&'a str, &'a str)>,
    decisions: BTreeMap<&'a str, Decision<'a>>,
    ops: BTreeMap<&'a str, Operation<'a>>,
}
fn names(s: &Set<'_>) -> String {
    if s.is_empty() {
        return "无".into();
    }
    s.iter().copied().collect::<Vec<_>>().join(", ")
}
fn ident(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_alphabetic())
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}
fn file(s: &str) -> bool {
    s.split('/').all(|v| {
        !matches!(v, "" | "." | "..")
            && v.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    })
}
fn anchor(s: &str) -> (&str, Option<&str>) {
    s.split_once('#').map_or((s, None), |(f, n)| (f, Some(n)))
}
impl<'a> Project<'a> {
    fn parse(input: &'a str) -> Result<Self> {
        let mut p = Self::default();
        let mut ids = Set::new();
        for (i, line) in input.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let err = || {
                format!(
                    "project.px 第 {} 行声明无效、重复或所属实体尚未声明：{line}",
                    i + 1
                )
            };
            let mut fields = line.split('|').map(str::trim);
            let words: Vec<_> = fields.next().unwrap().split_whitespace().collect();
            let text: Vec<_> = fields.collect();
            if text
                .iter()
                .any(|t| t.is_empty() || t.contains("${") || t.chars().any(char::is_control))
            {
                return Err(err());
            }
            match (words.as_slice(), text.as_slice()) {
                (["component", id], [title, description]) if ident(id) && ids.insert(id) => {
                    p.components.insert(
                        id,
                        Component {
                            title,
                            description,
                            ..Default::default()
                        },
                    );
                }
                (["requirement", id], [title, statement]) if ident(id) && ids.insert(id) => {
                    p.goals.insert(id, (title, statement));
                }
                (["decision", id, goal, owners @ ..], [title, statement, reason])
                    if ident(id) && ids.insert(id) && !owners.is_empty() =>
                {
                    p.decisions.insert(
                        id,
                        Decision {
                            title,
                            statement,
                            reason,
                            goal,
                            governs: owners.iter().copied().collect(),
                        },
                    );
                }
                (["operation", id, path, symbol], [title, description])
                    if ids.insert(id) && symbol.split("::").all(ident) =>
                {
                    let (owner, name) = id.split_once('.').ok_or_else(err)?;
                    if !ident(name) {
                        return Err(err());
                    }
                    p.ops.insert(
                        id,
                        Operation {
                            owner,
                            file: path,
                            symbol,
                            title,
                            description,
                            ..Default::default()
                        },
                    );
                }
                (["forbid", id, target, decision], [reason]) => {
                    if p.components
                        .get_mut(id)
                        .ok_or_else(err)?
                        .forbids
                        .insert(target, (decision, reason))
                        .is_some()
                    {
                        return Err(err());
                    }
                }
                (["post", id], [post]) => {
                    if p.ops
                        .get_mut(id)
                        .ok_or_else(err)?
                        .post
                        .replace(post)
                        .is_some()
                    {
                        return Err(err());
                    }
                }
                ([kind, id, items @ ..], []) if !items.is_empty() => {
                    let set = match *kind {
                        "owns" => &mut p.components.get_mut(id).ok_or_else(err)?.files,
                        "uses" => &mut p.components.get_mut(id).ok_or_else(err)?.uses,
                        "verify" => &mut p.ops.get_mut(id).ok_or_else(err)?.tests,
                        "calls" => &mut p.ops.get_mut(id).ok_or_else(err)?.calls,
                        "satisfies" => &mut p.ops.get_mut(id).ok_or_else(err)?.goals,
                        _ => return Err(err()),
                    };
                    for x in items {
                        if !set.insert(x) {
                            return Err(err());
                        }
                    }
                }
                _ => return Err(err()),
            }
        }
        p.validate()?;
        Ok(p)
    }
    fn validate(&self) -> Result<()> {
        let mut files = Set::new();
        if self.components.is_empty() {
            return Err("没有组件".into());
        }
        for (id, c) in &self.components {
            if c.files.is_empty() {
                return Err(format!("{id} 没有文件"));
            }
            for f in &c.files {
                if !file(f) || !files.insert(f) {
                    return Err(format!("路径无效或重复归属 {f}"));
                }
            }
            for dep in c.uses.iter().chain(c.forbids.keys()) {
                if !self.components.contains_key(dep) || dep == id {
                    return Err(format!("{id} 的依赖无效 {dep}"));
                }
            }
            for (dep, (d, _)) in &c.forbids {
                if c.uses.contains(dep)
                    || !self
                        .decisions
                        .get(d)
                        .is_some_and(|v| v.governs.contains(id))
                {
                    return Err(format!("{id} 禁止依赖 {dep} 与声明冲突或决策无效 {d}"));
                }
            }
        }
        for (id, d) in &self.decisions {
            if !self.goals.contains_key(d.goal)
                || d.governs.iter().any(|g| !self.components.contains_key(g))
            {
                return Err(format!("决策 {id} 引用未知需求或组件"));
            }
        }
        for (id, o) in &self.ops {
            let c = self
                .components
                .get(o.owner)
                .ok_or_else(|| format!("{id} 未知组件"))?;
            if !c.files.contains(o.file) || o.tests.is_empty() {
                return Err(format!("{id} 缺少文件归属或验证依据"));
            }
            for x in &o.tests {
                let (path, sym) = anchor(x);
                if !file(path) || sym.is_some_and(|s| !ident(s)) {
                    return Err(format!("{id} 无效验证位置 {x}"));
                }
            }
            for g in &o.goals {
                if !self.goals.contains_key(g) {
                    return Err(format!("{id} 未知需求 {g}"));
                }
            }
            for x in &o.calls {
                let target = self
                    .ops
                    .get(x)
                    .ok_or_else(|| format!("{id} 未知操作 {x}"))?;
                if target.owner != o.owner && !c.uses.contains(target.owner) {
                    return Err(format!("{id} 未获声明的跨组件调用 {x}"));
                }
            }
        }
        Ok(())
    }
    fn inspect(&self, id: &str) -> Result<()> {
        if let Some(o) = self.ops.get(id) {
            println!(
                "{id}  {} · {}#{}\n{}\n验证 {}  调用 {}",
                o.title,
                o.file,
                o.symbol,
                o.description,
                names(&o.tests),
                names(&o.calls)
            );
            if let Some(post) = o.post {
                println!("保证 {post}")
            }
            for g in &o.goals {
                self.inspect(g)?
            }
            for (k, v) in &self.ops {
                if v.calls.contains(id) {
                    println!("被 {k} 调用")
                }
            }
        } else if let Some(c) = self.components.get(id) {
            println!(
                "{id}  {}\n{}\n文件 {}\n依赖 {}",
                c.title,
                c.description,
                names(&c.files),
                names(&c.uses)
            );
            for (target, (d, reason)) in &c.forbids {
                println!("禁止 {target} · {reason} [{d}]")
            }
            for (name, d) in &self.decisions {
                if d.governs.contains(id) {
                    self.inspect(name)?
                }
            }
            for (name, o) in &self.ops {
                if o.owner == id {
                    self.inspect(name)?
                }
            }
        } else if let Some(d) = self.decisions.get(id) {
            println!(
                "{id}  {} · {}\n理由 {} [{}]",
                d.title, d.statement, d.reason, d.goal
            )
        } else if let Some((t, s)) = self.goals.get(id) {
            println!("{id}  {t} · {s}")
        } else {
            return Err(format!("未知实体 {id}"));
        }
        Ok(())
    }
    fn snapshot(&self) -> Result<BTreeMap<String, String>> {
        let mut out = BTreeMap::new();
        let files = self
            .components
            .values()
            .flat_map(|c| c.files.iter().copied())
            .chain(
                self.ops
                    .values()
                    .flat_map(|o| o.tests.iter().map(|t| anchor(t).0)),
            )
            .chain(["project.px"])
            .collect::<Set>();
        for path in files {
            let bytes = fs::read(local(path)?).map_err(|e| format!("{path} {e}"))?;
            // FNV-1a is a change detector, not a signature or authentication scheme.
            let hash = bytes.iter().fold(0xcbf29ce484222325u64, |h, b| {
                (h ^ u64::from(*b)).wrapping_mul(0x100000001b3)
            });
            out.insert(path.to_owned(), format!("{hash:016x}"));
        }
        Ok(out)
    }
    fn audit(&self) -> Result<bool> {
        let mut old = BTreeMap::new();
        for line in read("project.lock")?.lines() {
            let (hash, path) = line.split_once(' ').ok_or("无效 project.lock")?;
            if old.insert(path.to_owned(), hash.to_owned()).is_some() {
                return Err(format!("重复基线 {path}"));
            }
        }
        let now = self.snapshot()?;
        let mut ok = true;
        for path in now.keys().chain(old.keys()).collect::<BTreeSet<_>>() {
            if now.get(path) != old.get(path) {
                ok = false;
                println!("待复核 {path}");
                for (id, o) in &self.ops {
                    if o.file == path || o.tests.iter().any(|x| anchor(x).0 == path) {
                        println!("  {id} · 验证 {:?}", o.tests)
                    }
                }
            }
        }
        if ok {
            println!("{} 个登记文件与基线一致，未执行测试", now.len())
        }
        Ok(ok)
    }
}
fn local(path: &str) -> Result<std::path::PathBuf> {
    let p = Path::new(path)
        .canonicalize()
        .map_err(|e| format!("{path} {e}"))?;
    if !p.starts_with(Path::new(".").canonicalize().map_err(|e| e.to_string())?) || !p.is_file() {
        return Err(format!("非项目内文件 {path}"));
    }
    Ok(p)
}
fn read(path: &str) -> Result<String> {
    fs::read_to_string(local(path)?).map_err(|e| e.to_string())
}
const USAGE:&str="用法 praxis project map | graph | contract <文件> | inspect <实体> | audit | snapshot | export-ael";
pub(super) fn run(args: &[OsString]) -> Result<bool> {
    let src = read("project.px")?;
    let p = Project::parse(&src)?;
    let a: Vec<_> = args.iter().map(|s| s.to_str().unwrap_or("")).collect();
    match a.as_slice() {
        ["map"] => {
            for (id, c) in &p.components {
                println!("{id} · {} → {}", c.title, names(&c.uses))
            }
        }
        ["graph"] => {
            println!("flowchart TD");
            for (id, c) in &p.components {
                println!(
                    "  c_{id}[\"{}\"]",
                    c.title.replace(['"', '<', '>', '&'], " ")
                );
                for dep in &c.uses {
                    println!("  c_{id} --> c_{dep}")
                }
                for dep in c.forbids.keys() {
                    println!("  c_{id} -.禁止.-> c_{dep}")
                }
            }
        }
        ["inspect", id] => p.inspect(id)?,
        ["contract", path] => {
            let normalized = path.replace('\\', "/");
            let path = normalized.trim_start_matches("./");
            let mut owners = Set::new();
            for (&id, c) in &p.components {
                if c.files.contains(path) {
                    owners.insert(id);
                }
            }
            for o in p.ops.values() {
                if o.tests.iter().any(|t| anchor(t).0 == path) {
                    owners.insert(o.owner);
                }
            }
            if owners.is_empty() {
                return Err(format!("未登记文件 {path}"));
            }
            for id in owners {
                p.inspect(id)?
            }
        }
        ["snapshot"] => {
            for (path, hash) in p.snapshot()? {
                println!("{hash} {path}")
            }
        }
        ["audit"] => return p.audit(),
        ["export-ael"] => print!("{}", p.export()),
        _ => return Err(USAGE.into()),
    }
    Ok(true)
}
