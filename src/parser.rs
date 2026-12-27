//! Single unified parser for PX 0.4 syntax.
//!
//! Grammar (line-oriented, `;` optional, `{ ... }` may span multiple lines):
//!   have <cap>...
//!   probe <attr> [cost=<num>]
//!   world <id> [weight=<num>] { <attr>=<val> [, ...] }
//!   use <name> ask <a1>... [probes <p1>...] [needs <c1>...]
//!   observe <id> <attr>=<val> [source=<val>]
//!   derive <id> from <p1>... [assuming <w1>...] -> <attr>=<val> [note=<val>]
//!   retract <target_id> [as <id>] [reason=<val>]
//!   commit <id> by <actor> on <use_name> [note=<val>]

use crate::ir::{AttrMap, Event, EventKind, Program, Rational, UseSpec, Value, World};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokKind {
    Word(String),
    Str(String),
    LBrace,
    RBrace,
    Eq,
    Comma,
    Arrow,
    Semi,
    Newline,
}

#[derive(Debug, Clone)]
struct Tok {
    kind: TokKind,
    line: usize,
}

fn tokenize(input: &str) -> Result<Vec<Tok>, String> {
    let mut out = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut line = 1;

    while i < chars.len() {
        let c = chars[i];
        match c {
            ' ' | '\t' | '\r' => i += 1,
            '\n' => {
                out.push(Tok { kind: TokKind::Newline, line });
                line += 1;
                i += 1;
            }
            '#' => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '{' => {
                out.push(Tok { kind: TokKind::LBrace, line });
                i += 1;
            }
            '}' => {
                out.push(Tok { kind: TokKind::RBrace, line });
                i += 1;
            }
            '=' => {
                out.push(Tok { kind: TokKind::Eq, line });
                i += 1;
            }
            ',' => {
                out.push(Tok { kind: TokKind::Comma, line });
                i += 1;
            }
            ';' => {
                out.push(Tok { kind: TokKind::Semi, line });
                i += 1;
            }
            '"' => {
                let start_line = line;
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < chars.len() {
                    let ch = chars[i];
                    if ch == '"' {
                        closed = true;
                        i += 1;
                        break;
                    }
                    if ch == '\\' {
                        i += 1;
                        if i >= chars.len() {
                            return Err(format!("line {start_line}: unterminated string escape"));
                        }
                        match chars[i] {
                            '"' => s.push('"'),
                            '\\' => s.push('\\'),
                            'n' => s.push('\n'),
                            'r' => s.push('\r'),
                            't' => s.push('\t'),
                            other => s.push(other),
                        }
                        i += 1;
                    } else {
                        if ch == '\n' {
                            line += 1;
                        }
                        s.push(ch);
                        i += 1;
                    }
                }
                if !closed {
                    return Err(format!("line {start_line}: unterminated string literal"));
                }
                out.push(Tok { kind: TokKind::Str(s), line: start_line });
            }
            _ => {
                let start = i;
                while i < chars.len() {
                    let ch = chars[i];
                    if ch.is_whitespace() || matches!(ch, '{' | '}' | '=' | ',' | ';' | '#' | '"') {
                        break;
                    }
                    i += 1;
                }
                let word: String = chars[start..i].iter().collect();
                if word == "->" {
                    out.push(Tok { kind: TokKind::Arrow, line });
                } else {
                    out.push(Tok { kind: TokKind::Word(word), line });
                }
            }
        }
    }
    Ok(out)
}

fn parse_value(tok: &Tok) -> Result<Value, String> {
    match &tok.kind {
        TokKind::Str(s) => Ok(Value::Str(s.clone())),
        TokKind::Word(w) => {
            if w == "true" {
                return Ok(Value::Bool(true));
            }
            if w == "false" {
                return Ok(Value::Bool(false));
            }
            if let Ok(r) = parse_rational(w) {
                return Ok(Value::Num(r));
            }
            Ok(Value::Sym(w.clone()))
        }
        other => Err(format!("line {}: expected value, found {other:?}", tok.line)),
    }
}

fn parse_rational(w: &str) -> Result<Rational, String> {
    if let Some((a, b)) = w.split_once('/') {
        let num: i128 = a.parse().map_err(|_| format!("invalid numerator in {w}"))?;
        let den: i128 = b.parse().map_err(|_| format!("invalid denominator in {w}"))?;
        return Rational::new(num, den);
    }
    if w.contains('.') {
        return Rational::parse_decimal(w);
    }
    let n: i128 = w.parse().map_err(|_| format!("not a number: {w}"))?;
    Ok(Rational::from_int(n))
}

struct Cursor {
    toks: Vec<Tok>,
    pos: usize,
}

impl Cursor {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn bump(&mut self) -> Option<Tok> {
        if self.pos < self.toks.len() {
            let t = self.toks[self.pos].clone();
            self.pos += 1;
            Some(t)
        } else {
            None
        }
    }

    fn skip_seps(&mut self) {
        while matches!(
            self.peek().map(|t| &t.kind),
            Some(TokKind::Newline | TokKind::Semi)
        ) {
            self.pos += 1;
        }
    }

    fn at_stmt_end(&self) -> bool {
        matches!(
            self.peek().map(|t| &t.kind),
            None | Some(TokKind::Newline | TokKind::Semi)
        )
    }

    fn expect_ident(&mut self, what: &str, line: usize) -> Result<String, String> {
        match self.bump() {
            Some(Tok { kind: TokKind::Word(w), .. }) => Ok(w),
            Some(Tok { kind: TokKind::Str(s), .. }) => Ok(s),
            Some(t) => Err(format!("line {}: expected {what}, found {:?}", t.line, t.kind)),
            None => Err(format!("line {line}: expected {what}, found end of input")),
        }
    }

    fn expect_eq(&mut self, line: usize) -> Result<(), String> {
        match self.bump() {
            Some(Tok { kind: TokKind::Eq, .. }) => Ok(()),
            Some(t) => Err(format!("line {}: expected '=', found {:?}", t.line, t.kind)),
            None => Err(format!("line {line}: expected '=', found end of input")),
        }
    }

    fn parse_kv(&mut self, line: usize) -> Result<(String, Value), String> {
        let key = self.expect_ident("attribute name", line)?;
        self.expect_eq(line)?;
        let val_tok = self
            .bump()
            .ok_or_else(|| format!("line {line}: expected value after '{key}='"))?;
        let val = parse_value(&val_tok)?;
        Ok((key, val))
    }

    fn expect_stmt_end(&mut self, _line: usize) -> Result<(), String> {
        if self.at_stmt_end() {
            self.skip_seps();
            Ok(())
        } else {
            let t = self.peek().unwrap();
            Err(format!("line {}: unexpected trailing token {:?}", t.line, t.kind))
        }
    }
}

fn value_as_string(v: Value) -> String {
    match v {
        Value::Str(s) | Value::Sym(s) => s,
        other => other.to_string(),
    }
}

pub fn parse_program(input: &str) -> Result<Program, String> {
    let toks = tokenize(input)?;
    let mut cur = Cursor { toks, pos: 0 };
    let mut prog = Program::default();
    let mut world_ids = BTreeSet::new();
    let mut use_names = BTreeSet::new();
    let mut event_ids = BTreeSet::new();

    cur.skip_seps();
    while let Some(tok) = cur.bump() {
        let line = tok.line;
        let TokKind::Word(kw) = tok.kind else {
            return Err(format!("line {line}: expected statement keyword, found {:?}", tok.kind));
        };

        match kw.as_str() {
            "have" => {
                let mut count = 0;
                while !cur.at_stmt_end() {
                    let cap = cur.expect_ident("capability name", line)?;
                    prog.have.insert(cap);
                    count += 1;
                }
                if count == 0 {
                    return Err(format!("line {line}: 'have' requires at least one capability"));
                }
                cur.expect_stmt_end(line)?;
            }
            "probe" => {
                let attr = cur.expect_ident("probe attribute", line)?;
                let mut cost = Rational::from_int(1);
                if !cur.at_stmt_end() {
                    let (k, v) = cur.parse_kv(line)?;
                    if k != "cost" {
                        return Err(format!("line {line}: unknown probe option '{k}' (expected 'cost')"));
                    }
                    match v {
                        Value::Num(r) if r.is_positive() => cost = r,
                        _ => return Err(format!("line {line}: probe cost must be a positive number")),
                    }
                }
                prog.probe_costs.insert(attr, cost);
                cur.expect_stmt_end(line)?;
            }
            "world" => {
                let id = cur.expect_ident("world id", line)?;
                if !world_ids.insert(id.clone()) {
                    return Err(format!("line {line}: duplicate world id '{id}'"));
                }
                let mut weight = Rational::from_int(1);
                if matches!(cur.peek().map(|t| &t.kind), Some(TokKind::Word(w)) if w == "weight") {
                    let (_, v) = cur.parse_kv(line)?;
                    match v {
                        Value::Num(r) if r.is_positive() => weight = r,
                        _ => return Err(format!("line {line}: world weight must be positive")),
                    }
                }
                match cur.bump() {
                    Some(Tok { kind: TokKind::LBrace, .. }) => {}
                    Some(t) => return Err(format!("line {}: expected '{{' in world '{id}', found {:?}", t.line, t.kind)),
                    None => return Err(format!("line {line}: expected '{{' in world '{id}'")),
                }
                let mut attrs = AttrMap::new();
                loop {
                    while matches!(
                        cur.peek().map(|t| &t.kind),
                        Some(TokKind::Newline | TokKind::Comma | TokKind::Semi)
                    ) {
                        cur.pos += 1;
                    }
                    match cur.peek().map(|t| &t.kind) {
                        Some(TokKind::RBrace) => {
                            cur.pos += 1;
                            break;
                        }
                        None => return Err(format!("line {line}: unclosed '{{' in world '{id}'")),
                        _ => {
                            let kv_line = cur.peek().map(|t| t.line).unwrap_or(line);
                            let (k, v) = cur.parse_kv(kv_line)?;
                            if k == "_world" {
                                return Err(format!("line {kv_line}: '_world' is reserved"));
                            }
                            if attrs.insert(k.clone(), v).is_some() {
                                return Err(format!("line {kv_line}: duplicate attribute '{k}' in world '{id}'"));
                            }
                        }
                    }
                }
                prog.worlds.push(World { id, weight, attrs });
                cur.expect_stmt_end(line)?;
            }
            "use" => {
                let name = cur.expect_ident("use name", line)?;
                if !use_names.insert(name.clone()) {
                    return Err(format!("line {line}: duplicate use '{name}'"));
                }
                let kw_ask = cur.expect_ident("'ask'", line)?;
                if kw_ask != "ask" {
                    return Err(format!("line {line}: expected 'ask' after use '{name}', found '{kw_ask}'"));
                }
                let mut ask = Vec::new();
                let mut probes: Option<Vec<String>> = None;
                let mut needs = Vec::new();
                let mut section = "ask";
                while !cur.at_stmt_end() {
                    let word = cur.expect_ident("identifier", line)?;
                    match word.as_str() {
                        "probes" => {
                            if probes.is_some() {
                                return Err(format!("line {line}: duplicate 'probes' clause in use '{name}'"));
                            }
                            probes = Some(Vec::new());
                            section = "probes";
                        }
                        "needs" => {
                            section = "needs";
                        }
                        _ => match section {
                            "ask" => ask.push(word),
                            "probes" => probes.as_mut().unwrap().push(word),
                            "needs" => needs.push(word),
                            _ => unreachable!(),
                        },
                    }
                }
                if ask.is_empty() {
                    return Err(format!("line {line}: use '{name}' must specify at least one 'ask' attribute"));
                }
                prog.uses.push(UseSpec { name, ask, probes, needs });
                cur.expect_stmt_end(line)?;
            }
            "observe" => {
                let id = cur.expect_ident("event id", line)?;
                if !event_ids.insert(id.clone()) {
                    return Err(format!("line {line}: duplicate event id '{id}'"));
                }
                let (attr, value) = cur.parse_kv(line)?;
                let mut source = None;
                if !cur.at_stmt_end() {
                    let (k, v) = cur.parse_kv(line)?;
                    if k != "source" {
                        return Err(format!("line {line}: unknown observe option '{k}' (expected 'source')"));
                    }
                    source = Some(value_as_string(v));
                }
                let seq = prog.events.len();
                prog.events.push(Event {
                    id,
                    seq,
                    line,
                    kind: EventKind::Observe { attr, value, source },
                });
                cur.expect_stmt_end(line)?;
            }
            "derive" => {
                let id = cur.expect_ident("event id", line)?;
                if !event_ids.insert(id.clone()) {
                    return Err(format!("line {line}: duplicate event id '{id}'"));
                }
                let kw_from = cur.expect_ident("'from'", line)?;
                if kw_from != "from" {
                    return Err(format!("line {line}: expected 'from' in derive '{id}', found '{kw_from}'"));
                }
                let mut parents = Vec::new();
                let mut assuming = Vec::new();
                let mut in_assuming = false;
                loop {
                    match cur.peek().map(|t| &t.kind) {
                        Some(TokKind::Arrow) => {
                            cur.pos += 1;
                            break;
                        }
                        None | Some(TokKind::Newline | TokKind::Semi) => {
                            return Err(format!("line {line}: expected '->' in derive '{id}'"));
                        }
                        _ => {
                            let w = cur.expect_ident("parent or world id", line)?;
                            if w == "assuming" {
                                if in_assuming {
                                    return Err(format!("line {line}: duplicate 'assuming' in derive '{id}'"));
                                }
                                in_assuming = true;
                            } else if in_assuming {
                                assuming.push(w);
                            } else {
                                parents.push(w);
                            }
                        }
                    }
                }
                if parents.is_empty() {
                    return Err(format!("line {line}: derive '{id}' requires at least one parent after 'from'"));
                }
                if in_assuming && assuming.is_empty() {
                    return Err(format!("line {line}: 'assuming' in derive '{id}' requires at least one world id"));
                }
                let (attr, value) = cur.parse_kv(line)?;
                let mut note = None;
                if !cur.at_stmt_end() {
                    let (k, v) = cur.parse_kv(line)?;
                    if k != "note" {
                        return Err(format!("line {line}: unknown derive option '{k}' (expected 'note')"));
                    }
                    note = Some(value_as_string(v));
                }
                let seq = prog.events.len();
                prog.events.push(Event {
                    id,
                    seq,
                    line,
                    kind: EventKind::Derive {
                        parents,
                        assuming,
                        attr,
                        value,
                        note,
                    },
                });
                cur.expect_stmt_end(line)?;
            }
            "retract" => {
                let target = cur.expect_ident("target event id", line)?;
                let seq = prog.events.len();
                let mut id = format!("retract_{seq}_{target}");
                let mut reason = None;
                while !cur.at_stmt_end() {
                    if matches!(cur.peek().map(|t| &t.kind), Some(TokKind::Word(w)) if w == "as") {
                        cur.pos += 1;
                        id = cur.expect_ident("retract event id", line)?;
                    } else {
                        let (k, v) = cur.parse_kv(line)?;
                        if k != "reason" {
                            return Err(format!("line {line}: unknown retract option '{k}' (expected 'reason')"));
                        }
                        reason = Some(value_as_string(v));
                    }
                }
                if !event_ids.insert(id.clone()) {
                    return Err(format!("line {line}: duplicate event id '{id}'"));
                }
                prog.events.push(Event {
                    id,
                    seq,
                    line,
                    kind: EventKind::Retract { target, reason },
                });
                cur.expect_stmt_end(line)?;
            }
            "commit" => {
                let id = cur.expect_ident("commit id", line)?;
                if !event_ids.insert(id.clone()) {
                    return Err(format!("line {line}: duplicate event id '{id}'"));
                }
                let kw_by = cur.expect_ident("'by'", line)?;
                if kw_by != "by" {
                    return Err(format!("line {line}: expected 'by' in commit '{id}', found '{kw_by}'"));
                }
                let actor = cur.expect_ident("actor", line)?;
                let kw_on = cur.expect_ident("'on'", line)?;
                if kw_on != "on" {
                    return Err(format!("line {line}: expected 'on' in commit '{id}', found '{kw_on}'"));
                }
                let use_name = cur.expect_ident("use name", line)?;
                let mut note = None;
                if !cur.at_stmt_end() {
                    let (k, v) = cur.parse_kv(line)?;
                    if k != "note" {
                        return Err(format!("line {line}: unknown commit option '{k}' (expected 'note')"));
                    }
                    note = Some(value_as_string(v));
                }
                let seq = prog.events.len();
                prog.events.push(Event {
                    id,
                    seq,
                    line,
                    kind: EventKind::Commit {
                        actor,
                        use_name,
                        note,
                    },
                });
                cur.expect_stmt_end(line)?;
            }
            other => {
                return Err(format!("line {line}: unknown statement keyword '{other}'"));
            }
        }
    }

    Ok(prog)
}
