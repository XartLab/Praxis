//! Single unified parser for PX 0.5 syntax (strict superset of PX 0.4).
//!
//! Optional hardening fields on PX 0.5 blocks (100% backwards-compatible):
//!   relation <id> "<statement>" { ..., [depends=[r1, r2]], [determinacy=determined|impl_defined|nondeterministic|vague] }
//!   claim <id> for <relation_id> { ..., [obs_hash="<hex_prefix>"] }

use crate::ir::{
    AllowTerm, AskItem, AttrMap, BrokeEvent, ChangeWindow, Claim, ClaimVerdict, DecisionEvent,
    Determinacy, DeviceTarget, Event, EventKind, ForbidRule, GlossaryDecl, ImportDecl, Modality,
    Outcome, Program, Rational, Relation, Situation, Subject, SubjectKind, Tobe, TobeChange,
    UseSpec, Value, World,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokKind {
    Word(String),
    Str(String),
    LBrace,
    RBrace,
    LBracket,
    RBracket,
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

#[derive(Debug, Clone)]
enum FieldVal {
    Scalar(Value),
    List(Vec<String>),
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
                out.push(Tok {
                    kind: TokKind::Newline,
                    line,
                });
                line += 1;
                i += 1;
            }
            '#' => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '{' => {
                out.push(Tok {
                    kind: TokKind::LBrace,
                    line,
                });
                i += 1;
            }
            '}' => {
                out.push(Tok {
                    kind: TokKind::RBrace,
                    line,
                });
                i += 1;
            }
            '[' => {
                out.push(Tok {
                    kind: TokKind::LBracket,
                    line,
                });
                i += 1;
            }
            ']' => {
                out.push(Tok {
                    kind: TokKind::RBracket,
                    line,
                });
                i += 1;
            }
            '=' => {
                out.push(Tok {
                    kind: TokKind::Eq,
                    line,
                });
                i += 1;
            }
            ',' => {
                out.push(Tok {
                    kind: TokKind::Comma,
                    line,
                });
                i += 1;
            }
            ';' => {
                out.push(Tok {
                    kind: TokKind::Semi,
                    line,
                });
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
                out.push(Tok {
                    kind: TokKind::Str(s),
                    line: start_line,
                });
            }
            _ => {
                let start = i;
                while i < chars.len() {
                    let ch = chars[i];
                    if ch.is_whitespace()
                        || matches!(ch, '{' | '}' | '[' | ']' | '=' | ',' | ';' | '#' | '"')
                    {
                        break;
                    }
                    i += 1;
                }
                let word: String = chars[start..i].iter().collect();
                if word == "->" {
                    out.push(Tok {
                        kind: TokKind::Arrow,
                        line,
                    });
                } else {
                    out.push(Tok {
                        kind: TokKind::Word(word),
                        line,
                    });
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
            Some(Tok {
                kind: TokKind::Word(w),
                ..
            }) => Ok(w),
            Some(Tok {
                kind: TokKind::Str(s),
                ..
            }) => Ok(s),
            Some(t) => Err(format!(
                "line {}: expected {what}, found {:?}",
                t.line, t.kind
            )),
            None => Err(format!("line {line}: expected {what}, found end of input")),
        }
    }

    fn expect_str(&mut self, what: &str, line: usize) -> Result<String, String> {
        match self.bump() {
            Some(Tok {
                kind: TokKind::Str(s),
                ..
            }) => Ok(s),
            Some(t) => Err(format!(
                "line {}: expected quoted string for {what}, found {:?}",
                t.line, t.kind
            )),
            None => Err(format!(
                "line {line}: expected quoted string for {what}, found end of input"
            )),
        }
    }

    fn expect_eq(&mut self, line: usize) -> Result<(), String> {
        match self.bump() {
            Some(Tok {
                kind: TokKind::Eq, ..
            }) => Ok(()),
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

    fn parse_field_val(&mut self, key: &str, line: usize) -> Result<FieldVal, String> {
        if matches!(self.peek().map(|t| &t.kind), Some(TokKind::LBracket)) {
            self.pos += 1;
            let mut items = Vec::new();
            loop {
                while matches!(
                    self.peek().map(|t| &t.kind),
                    Some(TokKind::Newline | TokKind::Comma)
                ) {
                    self.pos += 1;
                }
                match self.peek().map(|t| &t.kind) {
                    Some(TokKind::RBracket) => {
                        self.pos += 1;
                        break;
                    }
                    None => {
                        return Err(format!("line {line}: unclosed '[' in field '{key}'"));
                    }
                    _ => {
                        let item = self.expect_ident("list item", line)?;
                        items.push(item);
                    }
                }
            }
            Ok(FieldVal::List(items))
        } else {
            let val_tok = self
                .bump()
                .ok_or_else(|| format!("line {line}: expected value after '{key}='"))?;
            Ok(FieldVal::Scalar(parse_value(&val_tok)?))
        }
    }

    fn parse_kv_block_scalar(
        &mut self,
        ctx: &str,
        line: usize,
    ) -> Result<BTreeMap<String, Value>, String> {
        let raw = self.parse_kv_block_rich(ctx, line)?;
        let mut out = BTreeMap::new();
        for (k, v) in raw {
            match v {
                FieldVal::Scalar(sv) => {
                    out.insert(k, sv);
                }
                FieldVal::List(_) => {
                    return Err(format!(
                        "line {line}: list value is not valid for field '{k}' in {ctx}"
                    ));
                }
            }
        }
        Ok(out)
    }

    fn parse_kv_block_rich(
        &mut self,
        ctx: &str,
        line: usize,
    ) -> Result<BTreeMap<String, FieldVal>, String> {
        match self.bump() {
            Some(Tok {
                kind: TokKind::LBrace,
                ..
            }) => {}
            Some(t) => {
                return Err(format!(
                    "line {}: expected '{{' in {ctx}, found {:?}",
                    t.line, t.kind
                ))
            }
            None => return Err(format!("line {line}: expected '{{' in {ctx}")),
        }
        let mut fields = BTreeMap::new();
        loop {
            while matches!(
                self.peek().map(|t| &t.kind),
                Some(TokKind::Newline | TokKind::Comma | TokKind::Semi)
            ) {
                self.pos += 1;
            }
            match self.peek().map(|t| &t.kind) {
                Some(TokKind::RBrace) => {
                    self.pos += 1;
                    break;
                }
                None => return Err(format!("line {line}: unclosed '{{' in {ctx}")),
                _ => {
                    let kv_line = self.peek().map(|t| t.line).unwrap_or(line);
                    let key = self.expect_ident("attribute name", kv_line)?;
                    self.expect_eq(kv_line)?;
                    let val = self.parse_field_val(&key, kv_line)?;
                    if fields.insert(key.clone(), val).is_some() {
                        return Err(format!("line {kv_line}: duplicate field '{key}' in {ctx}"));
                    }
                }
            }
        }
        Ok(fields)
    }

    fn expect_stmt_end(&mut self, _line: usize) -> Result<(), String> {
        if self.at_stmt_end() {
            self.skip_seps();
            Ok(())
        } else {
            let t = self.peek().unwrap();
            Err(format!(
                "line {}: unexpected trailing token {:?}",
                t.line, t.kind
            ))
        }
    }
}

fn value_as_string(v: Value) -> String {
    match v {
        Value::Str(s) | Value::Sym(s) => s,
        other => other.to_string(),
    }
}

fn take_opt_str_rich(
    fields: &mut BTreeMap<String, FieldVal>,
    key: &str,
    ctx: &str,
    line: usize,
) -> Result<Option<String>, String> {
    match fields.remove(key) {
        None => Ok(None),
        Some(FieldVal::Scalar(v)) => Ok(Some(value_as_string(v))),
        Some(FieldVal::List(_)) => Err(format!(
            "line {line}: field '{key}' in {ctx} expects a scalar value, not a list"
        )),
    }
}

fn take_opt_list_rich(
    fields: &mut BTreeMap<String, FieldVal>,
    key: &str,
) -> Vec<String> {
    match fields.remove(key) {
        None => Vec::new(),
        Some(FieldVal::List(items)) => items,
        Some(FieldVal::Scalar(v)) => {
            let s = value_as_string(v);
            s.split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect()
        }
    }
}

fn ensure_no_extra_fields_rich(
    fields: &BTreeMap<String, FieldVal>,
    ctx: &str,
    line: usize,
) -> Result<(), String> {
    if let Some((k, _)) = fields.iter().next() {
        return Err(format!("line {line}: unknown field '{k}' in {ctx}"));
    }
    Ok(())
}

pub fn parse_program(input: &str) -> Result<Program, String> {
    let toks = tokenize(input)?;
    let mut cur = Cursor { toks, pos: 0 };
    let mut prog = Program::default();

    let mut world_ids = BTreeSet::new();
    let mut use_names = BTreeSet::new();
    let mut event_ids = BTreeSet::new();
    let mut tobe_ids = BTreeSet::new();
    let mut relation_ids = BTreeSet::new();
    let mut subject_ids = BTreeSet::new();
    let mut situation_ids = BTreeSet::new();
    let mut claim_ids = BTreeSet::new();
    let mut broke_ids = BTreeSet::new();
    let mut ask_ids = BTreeSet::new();
    let mut decision_ids = BTreeSet::new();
    let mut forbid_ids = BTreeSet::new();
    let mut change_ids = BTreeSet::new();
    let mut glossary_ids = BTreeSet::new();
    let mut timeline_seq: usize = 0;

    cur.skip_seps();
    while let Some(tok) = cur.bump() {
        let line = tok.line;
        let TokKind::Word(kw) = tok.kind else {
            return Err(format!(
                "line {line}: expected statement keyword, found {:?}",
                tok.kind
            ));
        };

        match kw.as_str() {
            // ----------------------------------------------------------------
            // PX 0.4 situated worlds, uses, and provenance events
            // ----------------------------------------------------------------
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
                        return Err(format!(
                            "line {line}: unknown probe option '{k}' (expected 'cost')"
                        ));
                    }
                    match v {
                        Value::Num(r) if r.is_positive() => cost = r,
                        _ => {
                            return Err(format!(
                                "line {line}: probe cost must be a positive number"
                            ))
                        }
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
                let fields = cur.parse_kv_block_scalar(&format!("world '{id}'"), line)?;
                if fields.contains_key("_world") {
                    return Err(format!("line {line}: '_world' is reserved"));
                }
                let attrs: AttrMap = fields;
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
                    return Err(format!(
                        "line {line}: expected 'ask' after use '{name}', found '{kw_ask}'"
                    ));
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
                                return Err(format!(
                                    "line {line}: duplicate 'probes' clause in use '{name}'"
                                ));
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
                    return Err(format!(
                        "line {line}: use '{name}' must specify at least one 'ask' attribute"
                    ));
                }
                prog.uses.push(UseSpec {
                    name,
                    ask,
                    probes,
                    needs,
                });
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
                        return Err(format!(
                            "line {line}: unknown observe option '{k}' (expected 'source')"
                        ));
                    }
                    source = Some(value_as_string(v));
                }
                let seq = prog.events.len();
                let tseq = timeline_seq;
                timeline_seq += 1;
                prog.events.push(Event {
                    id,
                    seq,
                    timeline_seq: tseq,
                    line,
                    kind: EventKind::Observe {
                        attr,
                        value,
                        source,
                    },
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
                    return Err(format!(
                        "line {line}: expected 'from' in derive '{id}', found '{kw_from}'"
                    ));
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
                                    return Err(format!(
                                        "line {line}: duplicate 'assuming' in derive '{id}'"
                                    ));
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
                    return Err(format!(
                        "line {line}: derive '{id}' requires at least one parent after 'from'"
                    ));
                }
                if in_assuming && assuming.is_empty() {
                    return Err(format!(
                        "line {line}: 'assuming' in derive '{id}' requires at least one world id"
                    ));
                }
                let (attr, value) = cur.parse_kv(line)?;
                let mut note = None;
                if !cur.at_stmt_end() {
                    let (k, v) = cur.parse_kv(line)?;
                    if k != "note" {
                        return Err(format!(
                            "line {line}: unknown derive option '{k}' (expected 'note')"
                        ));
                    }
                    note = Some(value_as_string(v));
                }
                let seq = prog.events.len();
                let tseq = timeline_seq;
                timeline_seq += 1;
                prog.events.push(Event {
                    id,
                    seq,
                    timeline_seq: tseq,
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
                let target = cur.expect_ident("target event or claim id", line)?;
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
                            return Err(format!(
                                "line {line}: unknown retract option '{k}' (expected 'reason')"
                            ));
                        }
                        reason = Some(value_as_string(v));
                    }
                }
                if !event_ids.insert(id.clone()) {
                    return Err(format!("line {line}: duplicate event id '{id}'"));
                }
                let tseq = timeline_seq;
                timeline_seq += 1;
                prog.events.push(Event {
                    id,
                    seq,
                    timeline_seq: tseq,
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
                    return Err(format!(
                        "line {line}: expected 'by' in commit '{id}', found '{kw_by}'"
                    ));
                }
                let actor = cur.expect_ident("actor", line)?;
                let kw_on = cur.expect_ident("'on'", line)?;
                if kw_on != "on" {
                    return Err(format!(
                        "line {line}: expected 'on' in commit '{id}', found '{kw_on}'"
                    ));
                }
                let use_name = cur.expect_ident("use or tobe name", line)?;
                let mut note = None;
                if !cur.at_stmt_end() {
                    let (k, v) = cur.parse_kv(line)?;
                    if k != "note" {
                        return Err(format!(
                            "line {line}: unknown commit option '{k}' (expected 'note')"
                        ));
                    }
                    note = Some(value_as_string(v));
                }
                let seq = prog.events.len();
                let tseq = timeline_seq;
                timeline_seq += 1;
                prog.events.push(Event {
                    id,
                    seq,
                    timeline_seq: tseq,
                    line,
                    kind: EventKind::Commit {
                        actor,
                        use_name,
                        note,
                    },
                });
                cur.expect_stmt_end(line)?;
            }

            // ----------------------------------------------------------------
            // PX 0.5 practice, historicity, modality, and handback primitives
            // ----------------------------------------------------------------
            "tobe" => {
                let id = cur.expect_ident("tobe id", line)?;
                match cur.peek().map(|t| &t.kind) {
                    Some(TokKind::Word(w)) if w == "done" => {
                        return Err(format!(
                            "line {line}: tobe '{id}' cannot have a 'done' state; only human practical confirmation in reality realizes a to-be (see THEORY.md P1/P6)"
                        ));
                    }
                    Some(TokKind::Word(w)) if w == "changed" => {
                        cur.pos += 1;
                        if !tobe_ids.contains(&id) {
                            return Err(format!(
                                "line {line}: tobe '{id}' changed before initial 'tobe {id}' declaration"
                            ));
                        }
                        let new_text = cur.expect_str("new tobe text", line)?;
                        if new_text.trim().is_empty() {
                            return Err(format!(
                                "line {line}: tobe '{id}' changed text cannot be empty"
                            ));
                        }
                        let kw_because = cur.expect_ident("'because'", line)?;
                        if kw_because != "because" {
                            return Err(format!(
                                "line {line}: tobe '{id} changed' requires 'because \"<human verbatim>\"', found '{kw_because}'"
                            ));
                        }
                        let because = cur.expect_str("change rationale", line)?;
                        if because.trim().is_empty() {
                            return Err(format!(
                                "line {line}: tobe '{id} changed' requires a non-empty 'because' reason from the human"
                            ));
                        }
                        let mut by = None;
                        while !cur.at_stmt_end() {
                            let (k, v) = cur.parse_kv(line)?;
                            match k.as_str() {
                                "by" => by = Some(value_as_string(v)),
                                "done" => {
                                    return Err(format!(
                                        "line {line}: tobe '{id}' forbids 'done' attribute"
                                    ));
                                }
                                other => {
                                    return Err(format!(
                                        "line {line}: unknown tobe change option '{other}' (expected 'by')"
                                    ));
                                }
                            }
                        }
                        let tseq = timeline_seq;
                        timeline_seq += 1;
                        let change_id = format!("{id}_change_{}", prog.tobe_changes.len() + 1);
                        prog.tobe_changes.push(TobeChange {
                            id: change_id,
                            tobe_id: id,
                            new_text,
                            because,
                            by,
                            line,
                            timeline_seq: tseq,
                        });
                        cur.expect_stmt_end(line)?;
                    }
                    _ => {
                        if !tobe_ids.insert(id.clone()) {
                            return Err(format!(
                                "line {line}: duplicate tobe '{id}' (use 'tobe {id} changed \"...\" because \"...\"' to evolve it)"
                            ));
                        }
                        let text = cur.expect_str("tobe text", line)?;
                        if text.trim().is_empty() {
                            return Err(format!("line {line}: tobe '{id}' text cannot be empty"));
                        }
                        let mut by = None;
                        while !cur.at_stmt_end() {
                            if matches!(cur.peek().map(|t| &t.kind), Some(TokKind::Word(w)) if w == "done")
                            {
                                return Err(format!(
                                    "line {line}: tobe '{id}' cannot have a 'done' state; only human practical confirmation realizes a to-be"
                                ));
                            }
                            let (k, v) = cur.parse_kv(line)?;
                            match k.as_str() {
                                "by" => by = Some(value_as_string(v)),
                                "done" => {
                                    return Err(format!(
                                        "line {line}: tobe '{id}' cannot have a 'done' attribute"
                                    ));
                                }
                                other => {
                                    return Err(format!(
                                        "line {line}: unknown tobe option '{other}' (expected 'by')"
                                    ));
                                }
                            }
                        }
                        let tseq = timeline_seq;
                        timeline_seq += 1;
                        prog.tobes.push(Tobe {
                            id,
                            text,
                            by,
                            line,
                            timeline_seq: tseq,
                        });
                        cur.expect_stmt_end(line)?;
                    }
                }
            }
            "relation" => {
                let id = cur.expect_ident("relation id", line)?;
                if !relation_ids.insert(id.clone()) {
                    return Err(format!("line {line}: duplicate relation '{id}'"));
                }
                let statement = cur.expect_str("relation statement", line)?;
                if statement.trim().is_empty() {
                    return Err(format!(
                        "line {line}: relation '{id}' statement cannot be empty"
                    ));
                }
                let ctx = format!("relation '{id}'");
                let mut fields = cur.parse_kv_block_rich(&ctx, line)?;
                let under = take_opt_str_rich(&mut fields, "under", &ctx, line)?.ok_or_else(|| {
                    format!(
                        "line {line}: relation '{id}' requires 'under=<tobe_id>' (every relation must anchor to a to-be)"
                    )
                })?;
                let cancel = take_opt_str_rich(&mut fields, "cancel", &ctx, line)?.ok_or_else(|| {
                    format!(
                        "line {line}: relation '{id}' requires 'cancel=\"<why cancelling breaks the activity>\"' (Cancel Test, P1)"
                    )
                })?;
                if cancel.trim().is_empty() {
                    return Err(format!(
                        "line {line}: relation '{id}' has empty 'cancel' reason; state what breaks if cancelled"
                    ));
                }
                let source = take_opt_str_rich(&mut fields, "source", &ctx, line)?;
                let author = take_opt_str_rich(&mut fields, "author", &ctx, line)?;
                let use_name = take_opt_str_rich(&mut fields, "use", &ctx, line)?;
                let depends = take_opt_list_rich(&mut fields, "depends");
                let rej_short = take_opt_list_rich(&mut fields, "rejected");
                let rej_long = take_opt_list_rich(&mut fields, "rejected_alternatives");
                if !rej_short.is_empty() && !rej_long.is_empty() {
                    return Err(format!(
                        "line {line}: relation '{id}' cannot specify both 'rejected' and 'rejected_alternatives'"
                    ));
                }
                let rejected_alternatives = if !rej_short.is_empty() {
                    rej_short
                } else {
                    rej_long
                };
                let determinacy = match take_opt_str_rich(&mut fields, "determinacy", &ctx, line)? {
                    Some(ds) => Determinacy::parse(&ds).ok_or_else(|| {
                        format!(
                            "line {line}: relation '{id}' has unknown determinacy '{ds}' (expected determined|impl_defined|nondeterministic|vague)"
                        )
                    })?,
                    None => Determinacy::Determined,
                };
                let tier = match take_opt_str_rich(&mut fields, "tier", &ctx, line)? {
                    Some(ts) => crate::ir::ContractTier::parse(&ts).ok_or_else(|| {
                        format!(
                            "line {line}: relation '{id}' has unknown tier '{ts}' (expected core|task)"
                        )
                    })?,
                    None => crate::ir::ContractTier::Core,
                };
                let status = match take_opt_str_rich(&mut fields, "status", &ctx, line)? {
                    Some(ss) => crate::ir::ContractStatus::parse(&ss).ok_or_else(|| {
                        format!(
                            "line {line}: relation '{id}' has unknown status '{ss}' (expected active|retired)"
                        )
                    })?,
                    None => crate::ir::ContractStatus::Active,
                };
                ensure_no_extra_fields_rich(&fields, &ctx, line)?;
                prog.relations.push(Relation {
                    id,
                    statement,
                    under,
                    cancel,
                    source,
                    author,
                    use_name,
                    depends,
                    determinacy,
                    tier,
                    status,
                    rejected_alternatives,
                    line,
                });
                cur.expect_stmt_end(line)?;
            }
            "allow" => {
                let term = cur.expect_str("allowed jargon term", line)?;
                if term.trim().is_empty() {
                    return Err(format!("line {line}: 'allow' term cannot be empty"));
                }
                let kw_because = cur.expect_ident("'because'", line)?;
                if kw_because != "because" {
                    return Err(format!(
                        "line {line}: 'allow' requires 'because \"<reason>\"', found '{kw_because}'"
                    ));
                }
                let because = cur.expect_str("allow rationale", line)?;
                if because.trim().is_empty() {
                    return Err(format!(
                        "line {line}: 'allow' requires a non-empty 'because' reason"
                    ));
                }
                prog.allows.push(AllowTerm {
                    term,
                    because,
                    line,
                });
                cur.expect_stmt_end(line)?;
            }
            "subject" => {
                let id = cur.expect_ident("subject id", line)?;
                if !subject_ids.insert(id.clone()) {
                    return Err(format!("line {line}: duplicate subject '{id}'"));
                }
                let ctx = format!("subject '{id}'");
                let mut fields = cur.parse_kv_block_rich(&ctx, line)?;
                let kind_str = take_opt_str_rich(&mut fields, "kind", &ctx, line)?.ok_or_else(|| {
                    format!(
                        "line {line}: subject '{id}' requires 'kind=<proof|model|property|static|cases|measured|replay>'"
                    )
                })?;
                let kind = SubjectKind::parse(&kind_str).ok_or_else(|| {
                    format!(
                        "line {line}: subject '{id}' has unknown kind '{kind_str}' (expected proof|model|property|static|cases|measured|replay)"
                    )
                })?;
                let run = take_opt_str_rich(&mut fields, "run", &ctx, line)?;
                let instrument = take_opt_str_rich(&mut fields, "instrument", &ctx, line)?;
                let artifact = take_opt_str_rich(&mut fields, "artifact", &ctx, line)?;
                let scope = take_opt_list_rich(&mut fields, "scope");
                let anchors = take_opt_list_rich(&mut fields, "anchors");
                let probe_fail = take_opt_str_rich(&mut fields, "probe_fail", &ctx, line)?;
                let green = take_opt_str_rich(&mut fields, "green", &ctx, line)?;
                let red = take_opt_str_rich(&mut fields, "red", &ctx, line)?;
                let unreadable = take_opt_str_rich(&mut fields, "unreadable", &ctx, line)?;
                let note = take_opt_str_rich(&mut fields, "note", &ctx, line)?;
                let device = match take_opt_str_rich(&mut fields, "device", &ctx, line)? {
                    Some(ds) => Some(DeviceTarget::parse(&ds).ok_or_else(|| {
                        format!(
                            "line {line}: subject '{id}' has unknown device '{ds}' (expected any|cpu|gpu|cuda|rocm|mps)"
                        )
                    })?),
                    None => None,
                };
                let max_abs_err = match take_opt_str_rich(&mut fields, "max_abs_err", &ctx, line)? {
                    Some(es) => {
                        let r = Rational::parse_scientific_decimal(&es).map_err(|e| {
                            format!("line {line}: subject '{id}' invalid max_abs_err '{es}': {e}")
                        })?;
                        if r.num < 0 {
                            return Err(format!(
                                "line {line}: subject '{id}' max_abs_err must be non-negative"
                            ));
                        }
                        Some(es.trim().to_string())
                    }
                    None => None,
                };
                let max_rel_err = match take_opt_str_rich(&mut fields, "max_rel_err", &ctx, line)? {
                    Some(es) => {
                        let r = Rational::parse_scientific_decimal(&es).map_err(|e| {
                            format!("line {line}: subject '{id}' invalid max_rel_err '{es}': {e}")
                        })?;
                        if r.num < 0 {
                            return Err(format!(
                                "line {line}: subject '{id}' max_rel_err must be non-negative"
                            ));
                        }
                        Some(es.trim().to_string())
                    }
                    None => None,
                };
                let forbid_nan = match take_opt_str_rich(&mut fields, "forbid_nan", &ctx, line)? {
                    Some(bs) => match bs.trim().to_ascii_lowercase().as_str() {
                        "true" => true,
                        "false" => false,
                        _ => {
                            return Err(format!(
                                "line {line}: subject '{id}' forbid_nan expects true or false, got '{bs}'"
                            ))
                        }
                    },
                    None => false,
                };
                let forbid_oom = match take_opt_str_rich(&mut fields, "forbid_oom", &ctx, line)? {
                    Some(bs) => match bs.trim().to_ascii_lowercase().as_str() {
                        "true" => true,
                        "false" => false,
                        _ => {
                            return Err(format!(
                                "line {line}: subject '{id}' forbid_oom expects true or false, got '{bs}'"
                            ))
                        }
                    },
                    None => false,
                };
                let deterministic_runs =
                    match take_opt_str_rich(&mut fields, "deterministic_runs", &ctx, line)? {
                        Some(ns) => {
                            let n: usize = ns.trim().parse().map_err(|_| {
                                format!(
                                    "line {line}: subject '{id}' deterministic_runs expects positive integer, got '{ns}'"
                                )
                            })?;
                            if n == 0 {
                                return Err(format!(
                                    "line {line}: subject '{id}' deterministic_runs must be >= 1"
                                ));
                            }
                            Some(n)
                        }
                        None => None,
                    };
                ensure_no_extra_fields_rich(&fields, &ctx, line)?;
                prog.subjects.push(Subject {
                    id,
                    kind,
                    run,
                    instrument,
                    artifact,
                    scope,
                    anchors,
                    probe_fail,
                    green,
                    red,
                    unreadable,
                    note,
                    device,
                    max_abs_err,
                    max_rel_err,
                    forbid_nan,
                    forbid_oom,
                    deterministic_runs,
                    line,
                });
                cur.expect_stmt_end(line)?;
            }
            "situation" => {
                let id = cur.expect_ident("situation id", line)?;
                if !situation_ids.insert(id.clone()) {
                    return Err(format!("line {line}: duplicate situation '{id}'"));
                }
                let description = cur.expect_str("situation description", line)?;
                if description.trim().is_empty() {
                    return Err(format!(
                        "line {line}: situation '{id}' description cannot be empty"
                    ));
                }
                let mut setup = None;
                let mut family = None;
                let mut rev = None;
                let mut expected = None;
                if matches!(cur.peek().map(|t| &t.kind), Some(TokKind::LBrace)) {
                    let ctx = format!("situation '{id}'");
                    let mut fields = cur.parse_kv_block_rich(&ctx, line)?;
                    setup = take_opt_str_rich(&mut fields, "setup", &ctx, line)?;
                    family = take_opt_str_rich(&mut fields, "family", &ctx, line)?;
                    rev = take_opt_str_rich(&mut fields, "rev", &ctx, line)?;
                    if let Some(exp_s) = take_opt_str_rich(&mut fields, "expected", &ctx, line)? {
                        expected = Some(Outcome::parse(&exp_s).ok_or_else(|| {
                            format!(
                                "line {line}: situation '{id}' unknown expected outcome '{exp_s}' (expected green|red|unreadable)"
                            )
                        })?);
                    }
                    ensure_no_extra_fields_rich(&fields, &ctx, line)?;
                }
                prog.situations.push(Situation {
                    id,
                    description,
                    setup,
                    family,
                    rev,
                    expected,
                    line,
                });
                cur.expect_stmt_end(line)?;
            }
            "claim" => {
                let id = cur.expect_ident("claim id", line)?;
                if !claim_ids.insert(id.clone()) || event_ids.contains(&id) {
                    return Err(format!("line {line}: duplicate claim/event id '{id}'"));
                }
                let kw_for = cur.expect_ident("'for'", line)?;
                if kw_for != "for" {
                    return Err(format!(
                        "line {line}: expected 'for' in claim '{id}', found '{kw_for}'"
                    ));
                }
                let relation = cur.expect_ident("relation id", line)?;
                let ctx = format!("claim '{id}'");
                let mut fields = cur.parse_kv_block_rich(&ctx, line)?;
                let mod_str = take_opt_str_rich(&mut fields, "modality", &ctx, line)?.ok_or_else(|| {
                    format!(
                        "line {line}: claim '{id}' requires 'modality=<necessary|model|general|cases|measured|unchanged|sorry>'"
                    )
                })?;
                let modality = Modality::parse(&mod_str).ok_or_else(|| {
                    format!("line {line}: claim '{id}' has unknown modality '{mod_str}'")
                })?;
                let verdict = match take_opt_str_rich(&mut fields, "verdict", &ctx, line)? {
                    Some(vs) => ClaimVerdict::parse(&vs).ok_or_else(|| {
                        format!(
                            "line {line}: claim '{id}' has unknown verdict '{vs}' (expected holds|flips|noeffect|violated|sorry|hole)"
                        )
                    })?,
                    None => {
                        if modality == Modality::Sorry {
                            ClaimVerdict::Sorry
                        } else {
                            ClaimVerdict::Holds
                        }
                    }
                };
                let subject = take_opt_str_rich(&mut fields, "subject", &ctx, line)?;
                let situation = take_opt_str_rich(&mut fields, "situation", &ctx, line)?;
                let family = take_opt_str_rich(&mut fields, "family", &ctx, line)?;
                let outcome = match take_opt_str_rich(&mut fields, "outcome", &ctx, line)? {
                    Some(os) => Some(Outcome::parse(&os).ok_or_else(|| {
                        format!(
                            "line {line}: claim '{id}' has unknown outcome '{os}' (expected green|red|unreadable)"
                        )
                    })?),
                    None => None,
                };
                let rev = take_opt_str_rich(&mut fields, "rev", &ctx, line)?;
                let seen_green = take_opt_str_rich(&mut fields, "seen_green", &ctx, line)?;
                let seen_red = take_opt_str_rich(&mut fields, "seen_red", &ctx, line)?;
                let obs_hash = take_opt_str_rich(&mut fields, "obs_hash", &ctx, line)?;
                let detail = take_opt_str_rich(&mut fields, "detail", &ctx, line)?;
                let use_name = take_opt_str_rich(&mut fields, "use", &ctx, line)?;
                ensure_no_extra_fields_rich(&fields, &ctx, line)?;

                let tseq = timeline_seq;
                timeline_seq += 1;
                prog.claims.push(Claim {
                    id,
                    timeline_seq: tseq,
                    line,
                    relation,
                    modality,
                    verdict,
                    subject,
                    situation,
                    family,
                    outcome,
                    rev,
                    seen_green,
                    seen_red,
                    obs_hash,
                    detail,
                    use_name,
                });
                cur.expect_stmt_end(line)?;
            }
            "broke" => {
                let id = cur.expect_ident("broke id", line)?;
                if !broke_ids.insert(id.clone()) {
                    return Err(format!("line {line}: duplicate broke event id '{id}'"));
                }
                let kw_on = cur.expect_ident("'on'", line)?;
                if kw_on != "on" {
                    return Err(format!(
                        "line {line}: expected 'on' in broke '{id}', found '{kw_on}'"
                    ));
                }
                let relation = cur.expect_ident("relation id", line)?;
                let description = cur.expect_str("breakdown description", line)?;
                if description.trim().is_empty() {
                    return Err(format!(
                        "line {line}: broke '{id}' description cannot be empty"
                    ));
                }
                let mut by = None;
                let mut at = None;
                while !cur.at_stmt_end() {
                    let (k, v) = cur.parse_kv(line)?;
                    match k.as_str() {
                        "by" => by = Some(value_as_string(v)),
                        "at" => at = Some(value_as_string(v)),
                        other => {
                            return Err(format!(
                                "line {line}: unknown broke option '{other}' (expected 'by' or 'at')"
                            ));
                        }
                    }
                }
                let tseq = timeline_seq;
                timeline_seq += 1;
                prog.brokes.push(BrokeEvent {
                    id,
                    timeline_seq: tseq,
                    line,
                    relation,
                    description,
                    by,
                    at,
                });
                cur.expect_stmt_end(line)?;
            }
            "ask" => {
                let id = cur.expect_ident("ask id", line)?;
                if !ask_ids.insert(id.clone()) {
                    return Err(format!("line {line}: duplicate ask id '{id}'"));
                }
                let question = cur.expect_str("human decision question", line)?;
                if question.trim().is_empty() {
                    return Err(format!("line {line}: ask '{id}' question cannot be empty"));
                }
                let mut under = None;
                let mut relation = None;
                let mut options = None;
                let mut why = None;
                if matches!(cur.peek().map(|t| &t.kind), Some(TokKind::LBrace)) {
                    let ctx = format!("ask '{id}'");
                    let mut fields = cur.parse_kv_block_rich(&ctx, line)?;
                    under = take_opt_str_rich(&mut fields, "under", &ctx, line)?;
                    relation = take_opt_str_rich(&mut fields, "relation", &ctx, line)?;
                    options = take_opt_str_rich(&mut fields, "options", &ctx, line)?;
                    why = take_opt_str_rich(&mut fields, "why", &ctx, line)?;
                    ensure_no_extra_fields_rich(&fields, &ctx, line)?;
                }
                let tseq = timeline_seq;
                timeline_seq += 1;
                prog.asks.push(AskItem {
                    id,
                    timeline_seq: tseq,
                    line,
                    question,
                    under,
                    relation,
                    options,
                    why,
                });
                cur.expect_stmt_end(line)?;
            }
            "decide" => {
                let id = cur.expect_ident("decision id", line)?;
                if !decision_ids.insert(id.clone()) {
                    return Err(format!("line {line}: duplicate decision id '{id}'"));
                }
                let kw_on = cur.expect_ident("'on'", line)?;
                if kw_on != "on" {
                    return Err(format!(
                        "line {line}: expected 'on' in decide '{id}', found '{kw_on}'"
                    ));
                }
                let ask_id = cur.expect_ident("ask id", line)?;
                let kw_by = cur.expect_ident("'by'", line)?;
                if kw_by != "by" {
                    return Err(format!(
                        "line {line}: expected 'by' in decide '{id}', found '{kw_by}'"
                    ));
                }
                let by = cur.expect_ident("actor", line)?;
                let decision = cur.expect_str("human decision", line)?;
                if decision.trim().is_empty() {
                    return Err(format!("line {line}: decide '{id}' text cannot be empty"));
                }
                let mut rejected_alternatives = Vec::new();
                if matches!(cur.peek().map(|t| &t.kind), Some(TokKind::LBrace)) {
                    let ctx = format!("decide '{id}'");
                    let mut fields = cur.parse_kv_block_rich(&ctx, line)?;
                    let rej_short = take_opt_list_rich(&mut fields, "rejected");
                    let rej_long = take_opt_list_rich(&mut fields, "rejected_alternatives");
                    if !rej_short.is_empty() && !rej_long.is_empty() {
                        return Err(format!(
                            "line {line}: decide '{id}' cannot specify both 'rejected' and 'rejected_alternatives'"
                        ));
                    }
                    rejected_alternatives = if !rej_short.is_empty() {
                        rej_short
                    } else {
                        rej_long
                    };
                    ensure_no_extra_fields_rich(&fields, &ctx, line)?;
                }
                let tseq = timeline_seq;
                timeline_seq += 1;
                prog.decisions.push(DecisionEvent {
                    id,
                    timeline_seq: tseq,
                    line,
                    ask_id,
                    by,
                    decision,
                    rejected_alternatives,
                });
                cur.expect_stmt_end(line)?;
            }
            "forbids" => {
                let id = cur.expect_ident("forbids id", line)?;
                if !forbid_ids.insert(id.clone()) {
                    return Err(format!("line {line}: duplicate forbids id '{id}'"));
                }
                let reason = cur.expect_str("architectural boundary reason", line)?;
                if reason.trim().is_empty() {
                    return Err(format!("line {line}: forbids '{id}' reason cannot be empty"));
                }
                let ctx = format!("forbids '{id}'");
                let mut fields = cur.parse_kv_block_rich(&ctx, line)?;
                let from = take_opt_list_rich(&mut fields, "from");
                let to = take_opt_list_rich(&mut fields, "to");
                let allow_type_imports = match take_opt_str_rich(
                    &mut fields,
                    "allow_type_imports",
                    &ctx,
                    line,
                )? {
                    Some(v) => match v.trim().to_ascii_lowercase().as_str() {
                        "true" | "yes" | "1" => true,
                        "false" | "no" | "0" => false,
                        other => {
                            return Err(format!(
                                "line {line}: forbids '{id}' invalid allow_type_imports '{other}' (expected true|false)"
                            ));
                        }
                    },
                    None => false,
                };
                ensure_no_extra_fields_rich(&fields, &ctx, line)?;
                if from.is_empty() {
                    return Err(format!(
                        "line {line}: forbids '{id}' requires non-empty 'from' pattern(s)"
                    ));
                }
                if to.is_empty() {
                    return Err(format!(
                        "line {line}: forbids '{id}' requires non-empty 'to' pattern(s)"
                    ));
                }
                prog.forbids.push(ForbidRule {
                    id,
                    reason,
                    from,
                    to,
                    allow_type_imports,
                    line,
                });
                cur.expect_stmt_end(line)?;
            }
            "change" => {
                let id = cur.expect_ident("change window id", line)?;
                if !change_ids.insert(id.clone()) {
                    return Err(format!("line {line}: duplicate change id '{id}'"));
                }
                let reason = cur.expect_str("change window reason", line)?;
                if reason.trim().is_empty() {
                    return Err(format!("line {line}: change '{id}' reason cannot be empty"));
                }
                let ctx = format!("change '{id}'");
                let mut fields = cur.parse_kv_block_rich(&ctx, line)?;
                let allows = take_opt_list_rich(&mut fields, "allows");
                let expires = take_opt_str_rich(&mut fields, "expires", &ctx, line)?.ok_or_else(
                    || {
                        format!(
                            "line {line}: change '{id}' requires 'expires=\"<rev_or_date>\"'"
                        )
                    },
                )?;
                if expires.trim().is_empty() {
                    return Err(format!(
                        "line {line}: change '{id}' expires cannot be empty"
                    ));
                }
                let by = take_opt_str_rich(&mut fields, "by", &ctx, line)?;
                ensure_no_extra_fields_rich(&fields, &ctx, line)?;
                if allows.is_empty() {
                    return Err(format!(
                        "line {line}: change '{id}' requires non-empty 'allows=[...]' list"
                    ));
                }
                prog.changes.push(ChangeWindow {
                    id,
                    reason,
                    allows,
                    expires,
                    by,
                    line,
                });
                cur.expect_stmt_end(line)?;
            }
            "import" => {
                let path = cur.expect_str("import relative .px path", line)?;
                if path.trim().is_empty() {
                    return Err(format!("line {line}: 'import' path cannot be empty"));
                }
                prog.imports.push(ImportDecl { path, line });
                cur.expect_stmt_end(line)?;
            }
            "glossary" => {
                let is_shorthand = matches!(
                    cur.peek().map(|t| &t.kind),
                    Some(TokKind::Word(w)) if w == "allow"
                );
                if is_shorthand {
                    let _ = cur.bump();
                    cur.expect_eq(line)?;
                    let allow = match cur.parse_field_val("allow", line)? {
                        FieldVal::List(v) => v,
                        FieldVal::Scalar(v) => vec![value_as_string(v)],
                    };
                    for term in &allow {
                        if term.trim().is_empty() {
                            return Err(format!(
                                "line {line}: 'glossary' allow list cannot contain an empty term"
                            ));
                        }
                    }
                    let mut because = None;
                    let mut by = None;
                    while !cur.at_stmt_end() {
                        let (k, v) = cur.parse_kv(line)?;
                        match k.as_str() {
                            "because" => {
                                let s = value_as_string(v);
                                if s.trim().is_empty() {
                                    return Err(format!(
                                        "line {line}: 'glossary' because reason cannot be empty"
                                    ));
                                }
                                because = Some(s);
                            }
                            "by" => {
                                let s = value_as_string(v);
                                if s.trim().is_empty() {
                                    return Err(format!(
                                        "line {line}: 'glossary' by actor cannot be empty"
                                    ));
                                }
                                by = Some(s);
                            }
                            other => {
                                return Err(format!(
                                    "line {line}: unknown glossary option '{other}' (expected 'because' or 'by')"
                                ));
                            }
                        }
                    }
                    prog.glossaries.push(GlossaryDecl {
                        id: None,
                        allow,
                        because,
                        by,
                        line,
                    });
                } else {
                    let id = cur.expect_ident("glossary id", line)?;
                    if !glossary_ids.insert(id.clone()) {
                        return Err(format!("line {line}: duplicate glossary id '{id}'"));
                    }
                    let ctx = format!("glossary '{id}'");
                    let mut fields = cur.parse_kv_block_rich(&ctx, line)?;
                    let Some(allow_val) = fields.remove("allow") else {
                        return Err(format!(
                            "line {line}: glossary '{id}' requires 'allow=[...]'"
                        ));
                    };
                    let allow = match allow_val {
                        FieldVal::List(v) => v,
                        FieldVal::Scalar(v) => vec![value_as_string(v)],
                    };
                    for term in &allow {
                        if term.trim().is_empty() {
                            return Err(format!(
                                "line {line}: glossary '{id}' allow list cannot contain an empty term"
                            ));
                        }
                    }
                    let because = take_opt_str_rich(&mut fields, "because", &ctx, line)?;
                    let by = take_opt_str_rich(&mut fields, "by", &ctx, line)?;
                    ensure_no_extra_fields_rich(&fields, &ctx, line)?;
                    prog.glossaries.push(GlossaryDecl {
                        id: Some(id),
                        allow,
                        because,
                        by,
                        line,
                    });
                }
                cur.expect_stmt_end(line)?;
            }
            other => {
                return Err(format!("line {line}: unknown statement keyword '{other}'"));
            }
        }
    }

    Ok(prog)
}
