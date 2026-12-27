#![forbid(unsafe_code)]

use praxis::eval::{eval_all, eval_use, sensitivity, CommitStatus, EvalStatus, UseEval};
use praxis::history::{NodeStatus, ResolvedHistory};
use praxis::inquire::{inquire_adaptive, inquire_batch, BatchOutcome, PlanNode, Strategy};
use praxis::ir::{escape_str, Value};
use std::env;
use std::fs;
use std::process::ExitCode;

fn usage_text() -> &'static str {
    "PX 0.4 minimal pure-Rust kernel\n\n\
     Usage:\n\
       praxis check <file.px>\n\
       praxis eval <file.px> [--use <name>] [--json]\n\
       praxis inquire <file.px> --use <name> [--mode adaptive|batch] [--strategy auto|exact|ec2] [--json]\n\
       praxis sensitivity <file.px> [--use <name>] [--json]\n\
       praxis trace <file.px> [--json]\n"
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print!("{}", usage_text());
        return ExitCode::SUCCESS;
    }
    match run(&args) {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}

fn run(args: &[String]) -> Result<String, String> {
    let cmd = args[0].as_str();
    let file = args
        .get(1)
        .ok_or_else(|| format!("missing input .px file\n\n{}", usage_text()))?;
    let source = fs::read_to_string(file).map_err(|e| format!("cannot read '{file}': {e}"))?;
    let (prog, hist) = praxis::load(&source)?;

    let mut use_filter: Option<String> = None;
    let mut mode = "adaptive".to_string();
    let mut strategy = Strategy::Auto;
    let mut as_json = false;

    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--use" => {
                i += 1;
                use_filter = Some(
                    args.get(i)
                        .ok_or_else(|| "--use requires a value".to_string())?
                        .clone(),
                );
            }
            "--mode" => {
                i += 1;
                mode = args
                    .get(i)
                    .ok_or_else(|| "--mode requires 'adaptive' or 'batch'".to_string())?
                    .clone();
            }
            "--strategy" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or_else(|| "--strategy requires auto|exact|ec2".to_string())?;
                strategy = match s.as_str() {
                    "auto" => Strategy::Auto,
                    "exact" => Strategy::Exact,
                    "ec2" => Strategy::Ec2,
                    other => return Err(format!("unknown strategy '{other}' (expected auto|exact|ec2)")),
                };
            }
            "--json" => as_json = true,
            other => return Err(format!("unknown flag '{other}'")),
        }
        i += 1;
    }

    match cmd {
        "check" => Ok(format!(
            "OK: {} worlds, {} uses, {} events ({} active independent, {} circular-blocked, {} commits)",
            prog.worlds.len(),
            prog.uses.len(),
            hist.nodes.len(),
            hist.active_evidence.len(),
            hist.blocked_circular.len(),
            hist.commits.len()
        )),
        "eval" => {
            let results: Vec<UseEval> = match &use_filter {
                Some(name) => {
                    let u = prog
                        .use_spec(name)
                        .ok_or_else(|| format!("unknown use '{name}'"))?;
                    vec![eval_use(&prog, &hist, u)]
                }
                None => eval_all(&prog, &hist),
            };
            if as_json {
                Ok(eval_to_json(&hist, &results))
            } else {
                Ok(eval_to_text(&hist, &results))
            }
        }
        "inquire" => {
            let name = use_filter
                .as_deref()
                .ok_or_else(|| "inquire requires --use <name>".to_string())?;
            let u = prog
                .use_spec(name)
                .ok_or_else(|| format!("unknown use '{name}'"))?;
            match mode.as_str() {
                "adaptive" => {
                    let plan = inquire_adaptive(&prog, &hist, u, strategy)?;
                    if as_json {
                        Ok(adaptive_to_json(&plan))
                    } else {
                        Ok(adaptive_to_text(&plan))
                    }
                }
                "batch" => {
                    let plan = inquire_batch(&prog, &hist, u)?;
                    if as_json {
                        Ok(batch_to_json(&plan))
                    } else {
                        Ok(batch_to_text(&plan))
                    }
                }
                other => Err(format!("unknown mode '{other}' (expected adaptive|batch)")),
            }
        }
        "sensitivity" => {
            let targets: Vec<&praxis::ir::UseSpec> = match &use_filter {
                Some(name) => vec![prog
                    .use_spec(name)
                    .ok_or_else(|| format!("unknown use '{name}'"))?],
                None => prog.uses.iter().collect(),
            };
            let pairs: Vec<(String, Vec<praxis::eval::SensitivityEntry>)> = targets
                .into_iter()
                .map(|u| (u.name.clone(), sensitivity(&prog, &hist, u)))
                .collect();
            if as_json {
                Ok(sensitivity_to_json(&pairs))
            } else {
                Ok(sensitivity_to_text(&pairs))
            }
        }
        "trace" => {
            if as_json {
                Ok(trace_to_json(&hist))
            } else {
                Ok(trace_to_text(&hist))
            }
        }
        other => Err(format!("unknown subcommand '{other}'\n\n{}", usage_text())),
    }
}

fn jstr(s: &str) -> String {
    format!("\"{}\"", escape_str(s))
}

fn kv_text(kvs: &[(String, Value)]) -> String {
    kvs.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn kv_json(kvs: &[(String, Value)]) -> String {
    let body: Vec<String> = kvs
        .iter()
        .map(|(k, v)| format!("{}:{}", jstr(k), jstr(&v.to_string())))
        .collect();
    format!("{{{}}}", body.join(","))
}

fn list_json(items: &[String]) -> String {
    format!("[{}]", items.iter().map(|s| jstr(s)).collect::<Vec<_>>().join(","))
}

fn eval_to_text(hist: &ResolvedHistory, results: &[UseEval]) -> String {
    let mut lines = Vec::new();
    if !hist.blocked_circular.is_empty() {
        lines.push("blocked_circular:".to_string());
        for b in &hist.blocked_circular {
            let assump: Vec<&str> = b.transitive_assumptions.iter().map(|s| s.as_str()).collect();
            lines.push(format!(
                "  - {} ({}={}) blocked: depends on candidate assumption [{}]",
                b.id,
                b.attr.as_deref().unwrap_or("?"),
                b.value.as_ref().map(|v| v.to_string()).unwrap_or_default(),
                assump.join(", ")
            ));
        }
    }
    for r in results {
        match &r.status {
            EvalStatus::Unsupported { missing } => {
                lines.push(format!(
                    "{}: UNSUPPORTED missing=[{}]",
                    r.use_name,
                    missing.join(", ")
                ));
            }
            EvalStatus::Conflict(c) => {
                let mus_str: Vec<String> = c
                    .muses
                    .iter()
                    .map(|m| format!("{{{}}}", m.join(", ")))
                    .collect();
                let robust = match &c.robust_value {
                    Some(v) => format!(" robust_under_mcs=({})", kv_text(v)),
                    None => String::new(),
                };
                lines.push(format!(
                    "{}: CONFLICT mus=[{}]{}",
                    r.use_name,
                    mus_str.join(", "),
                    robust
                ));
            }
            EvalStatus::Ready {
                value,
                surviving_worlds,
                ..
            } => {
                lines.push(format!(
                    "{}: READY value=({}) worlds=[{}]",
                    r.use_name,
                    kv_text(value),
                    surviving_worlds.join(", ")
                ));
            }
            EvalStatus::Breakdown {
                classes,
                witness_pair,
                ..
            } => {
                let cls: Vec<String> = classes
                    .iter()
                    .map(|c| format!("({}) <- [{}]", kv_text(&c.ask_values), c.world_ids.join(",")))
                    .collect();
                lines.push(format!(
                    "{}: BREAKDOWN witness=({}, {}) classes=[{}]",
                    r.use_name,
                    witness_pair.0,
                    witness_pair.1,
                    cls.join(" | ")
                ));
            }
        }
        match &r.commit_status {
            CommitStatus::None => {}
            CommitStatus::Current { commit_id, actor } => {
                lines.push(format!("  commit: CURRENT ({commit_id} by {actor})"));
            }
            CommitStatus::Stale {
                commit_id,
                actor,
                reason,
            } => {
                lines.push(format!("  commit: STALE ({commit_id} by {actor}: {reason})"));
            }
        }
    }
    lines.join("\n")
}

fn eval_to_json(hist: &ResolvedHistory, results: &[UseEval]) -> String {
    let blocked: Vec<String> = hist
        .blocked_circular
        .iter()
        .map(|b| {
            let assump: Vec<String> = b.transitive_assumptions.iter().cloned().collect();
            format!(
                "{{\"id\":{},\"hash\":{},\"assumptions\":{}}}",
                jstr(&b.id),
                jstr(&b.hash),
                list_json(&assump)
            )
        })
        .collect();
    let uses: Vec<String> = results
        .iter()
        .map(|r| {
            let status_json = match &r.status {
                EvalStatus::Unsupported { missing } => {
                    format!("\"status\":\"UNSUPPORTED\",\"missing\":{}", list_json(missing))
                }
                EvalStatus::Conflict(c) => {
                    let muses: Vec<String> = c.muses.iter().map(|m| list_json(m)).collect();
                    let mcses: Vec<String> = c.mcses.iter().map(|m| list_json(m)).collect();
                    let robust = match &c.robust_value {
                        Some(v) => kv_json(v),
                        None => "null".to_string(),
                    };
                    format!(
                        "\"status\":\"CONFLICT\",\"muses\":[{}],\"mcses\":[{}],\"truncated\":{},\"robust_value\":{}",
                        muses.join(","),
                        mcses.join(","),
                        c.mus_truncated,
                        robust
                    )
                }
                EvalStatus::Ready {
                    value,
                    surviving_worlds,
                    supporting_evidence,
                } => format!(
                    "\"status\":\"READY\",\"value\":{},\"surviving_worlds\":{},\"supporting_evidence\":{}",
                    kv_json(value),
                    list_json(surviving_worlds),
                    list_json(supporting_evidence)
                ),
                EvalStatus::Breakdown {
                    classes,
                    witness_pair,
                    surviving_worlds,
                } => {
                    let cls: Vec<String> = classes
                        .iter()
                        .map(|c| {
                            format!(
                                "{{\"ask\":{},\"worlds\":{},\"weight\":{}}}",
                                kv_json(&c.ask_values),
                                list_json(&c.world_ids),
                                c.total_weight
                            )
                        })
                        .collect();
                    format!(
                        "\"status\":\"BREAKDOWN\",\"witness_pair\":[{},{}],\"surviving_worlds\":{},\"classes\":[{}]",
                        jstr(&witness_pair.0),
                        jstr(&witness_pair.1),
                        list_json(surviving_worlds),
                        cls.join(",")
                    )
                }
            };
            let commit_json = match &r.commit_status {
                CommitStatus::None => "\"commit\":null".to_string(),
                CommitStatus::Current { commit_id, actor } => format!(
                    "\"commit\":{{\"state\":\"CURRENT\",\"id\":{},\"actor\":{}}}",
                    jstr(commit_id),
                    jstr(actor)
                ),
                CommitStatus::Stale {
                    commit_id,
                    actor,
                    reason,
                } => format!(
                    "\"commit\":{{\"state\":\"STALE\",\"id\":{},\"actor\":{},\"reason\":{}}}",
                    jstr(commit_id),
                    jstr(actor),
                    jstr(reason)
                ),
            };
            format!("{{\"use\":{},{status_json},{commit_json}}}", jstr(&r.use_name))
        })
        .collect();
    format!(
        "{{\"evidence_fingerprint\":{},\"blocked_circular\":[{}],\"uses\":[{}]}}",
        jstr(&hist.current_evidence_fingerprint),
        blocked.join(","),
        uses.join(",")
    )
}

fn adaptive_to_text(plan: &praxis::inquire::AdaptivePlan) -> String {
    let mut lines = vec![format!(
        "inquire {} [adaptive/{}] worst_cost={:.3} expected_cost={:.3} indistinguishable={}",
        plan.use_name,
        plan.strategy_used,
        plan.worst_cost,
        plan.expected_cost,
        plan.has_indistinguishable_leaf
    )];
    render_node(&plan.root, 1, &mut lines);
    lines.join("\n")
}

fn render_node(node: &PlanNode, depth: usize, out: &mut Vec<String>) {
    let indent = "  ".repeat(depth);
    match node {
        PlanNode::Resolved { value, worlds } => {
            out.push(format!(
                "{indent}READY ({}) <- [{}]",
                kv_text(value),
                worlds.join(", ")
            ));
        }
        PlanNode::Indistinguishable { worlds, classes } => {
            let cls: Vec<String> = classes
                .iter()
                .map(|c| format!("({})", kv_text(&c.ask_values)))
                .collect();
            out.push(format!(
                "{indent}INDISTINGUISHABLE worlds=[{}] residual=[{}]",
                worlds.join(", "),
                cls.join(" | ")
            ));
        }
        PlanNode::Ask {
            probe,
            cost,
            branches,
            ..
        } => {
            out.push(format!("{indent}ASK {probe} (cost={cost})"));
            for (val, child) in branches {
                out.push(format!("{indent}  if {probe}={val}:"));
                render_node(child, depth + 2, out);
            }
        }
    }
}

fn node_to_json(node: &PlanNode) -> String {
    match node {
        PlanNode::Resolved { value, worlds } => format!(
            "{{\"kind\":\"READY\",\"value\":{},\"worlds\":{}}}",
            kv_json(value),
            list_json(worlds)
        ),
        PlanNode::Indistinguishable { worlds, classes } => {
            let cls: Vec<String> = classes
                .iter()
                .map(|c| {
                    format!(
                        "{{\"ask\":{},\"worlds\":{}}}",
                        kv_json(&c.ask_values),
                        list_json(&c.world_ids)
                    )
                })
                .collect();
            format!(
                "{{\"kind\":\"INDISTINGUISHABLE\",\"worlds\":{},\"classes\":[{}]}}",
                list_json(worlds),
                cls.join(",")
            )
        }
        PlanNode::Ask {
            probe,
            cost,
            worst_cost,
            expected_cost,
            branches,
        } => {
            let br: Vec<String> = branches
                .iter()
                .map(|(v, c)| format!("{}:{}", jstr(&v.to_string()), node_to_json(c)))
                .collect();
            format!(
                "{{\"kind\":\"ASK\",\"probe\":{},\"cost\":{cost},\"worst_cost\":{worst_cost},\"expected_cost\":{expected_cost},\"branches\":{{{}}}}}",
                jstr(probe),
                br.join(",")
            )
        }
    }
}

fn adaptive_to_json(plan: &praxis::inquire::AdaptivePlan) -> String {
    format!(
        "{{\"use\":{},\"mode\":\"adaptive\",\"strategy\":{},\"worst_cost\":{},\"expected_cost\":{},\"has_indistinguishable_leaf\":{},\"tree\":{}}}",
        jstr(&plan.use_name),
        jstr(&plan.strategy_used),
        plan.worst_cost,
        plan.expected_cost,
        plan.has_indistinguishable_leaf,
        node_to_json(&plan.root)
    )
}

fn batch_to_text(plan: &praxis::inquire::BatchPlan) -> String {
    let mut lines = vec![format!(
        "inquire {} [batch] optimal={} probes=[{}] total_cost={:.3} indistinguishable_pairs={}",
        plan.use_name,
        plan.optimal,
        plan.probes.join(", "),
        plan.total_cost,
        plan.indistinguishable_pairs.len()
    )];
    for row in &plan.table {
        let lhs = if row.probe_values.is_empty() {
            "(no probes)".to_string()
        } else {
            kv_text(&row.probe_values)
        };
        let rhs = match &row.outcome {
            BatchOutcome::Ready { value, worlds } => {
                format!("READY ({}) <- [{}]", kv_text(value), worlds.join(", "))
            }
            BatchOutcome::Indistinguishable { worlds, classes } => {
                let cls: Vec<String> = classes
                    .iter()
                    .map(|c| format!("({})", kv_text(&c.ask_values)))
                    .collect();
                format!(
                    "INDISTINGUISHABLE worlds=[{}] residual=[{}]",
                    worlds.join(", "),
                    cls.join(" | ")
                )
            }
        };
        lines.push(format!("  {lhs} => {rhs}"));
    }
    lines.join("\n")
}

fn batch_to_json(plan: &praxis::inquire::BatchPlan) -> String {
    let indist: Vec<String> = plan
        .indistinguishable_pairs
        .iter()
        .map(|(a, b)| format!("[{},{}]", jstr(a), jstr(b)))
        .collect();
    let rows: Vec<String> = plan
        .table
        .iter()
        .map(|r| {
            let outcome = match &r.outcome {
                BatchOutcome::Ready { value, worlds } => format!(
                    "{{\"kind\":\"READY\",\"value\":{},\"worlds\":{}}}",
                    kv_json(value),
                    list_json(worlds)
                ),
                BatchOutcome::Indistinguishable { worlds, classes } => {
                    let cls: Vec<String> = classes
                        .iter()
                        .map(|c| {
                            format!(
                                "{{\"ask\":{},\"worlds\":{}}}",
                                kv_json(&c.ask_values),
                                list_json(&c.world_ids)
                            )
                        })
                        .collect();
                    format!(
                        "{{\"kind\":\"INDISTINGUISHABLE\",\"worlds\":{},\"classes\":[{}]}}",
                        list_json(worlds),
                        cls.join(",")
                    )
                }
            };
            format!(
                "{{\"probe_values\":{},\"outcome\":{outcome}}}",
                kv_json(&r.probe_values)
            )
        })
        .collect();
    format!(
        "{{\"use\":{},\"mode\":\"batch\",\"optimal\":{},\"probes\":{},\"total_cost\":{},\"indistinguishable_pairs\":[{}],\"table\":[{}]}}",
        jstr(&plan.use_name),
        plan.optimal,
        list_json(&plan.probes),
        plan.total_cost,
        indist.join(","),
        rows.join(",")
    )
}

fn sensitivity_to_text(pairs: &[(String, Vec<praxis::eval::SensitivityEntry>)]) -> String {
    let mut lines = Vec::new();
    for (u, entries) in pairs {
        if entries.is_empty() {
            lines.push(format!("{u}: no single-premise withdrawal breaks READY"));
        } else {
            lines.push(format!("{u}: load-bearing premises ({}):", entries.len()));
            for e in entries {
                lines.push(format!(
                    "  - drop {} ({}={}) admits [{}]",
                    e.evidence_id,
                    e.attr,
                    e.value,
                    e.newly_admitted_worlds.join(", ")
                ));
            }
        }
    }
    lines.join("\n")
}

fn sensitivity_to_json(pairs: &[(String, Vec<praxis::eval::SensitivityEntry>)]) -> String {
    let body: Vec<String> = pairs
        .iter()
        .map(|(u, entries)| {
            let es: Vec<String> = entries
                .iter()
                .map(|e| {
                    format!(
                        "{{\"evidence_id\":{},\"attr\":{},\"value\":{},\"newly_admitted_worlds\":{}}}",
                        jstr(&e.evidence_id),
                        jstr(&e.attr),
                        jstr(&e.value.to_string()),
                        list_json(&e.newly_admitted_worlds)
                    )
                })
                .collect();
            format!("{{\"use\":{},\"load_bearing\":[{}]}}", jstr(u), es.join(","))
        })
        .collect();
    format!("[{}]", body.join(","))
}

fn trace_to_text(hist: &ResolvedHistory) -> String {
    let mut lines = vec![format!(
        "evidence_fingerprint: {}",
        hist.current_evidence_fingerprint
    )];
    for n in &hist.nodes {
        let status = match &n.status {
            NodeStatus::ActiveIndependent => "ACTIVE".to_string(),
            NodeStatus::BlockedCircular { assumptions } => {
                let a: Vec<&str> = assumptions.iter().map(|s| s.as_str()).collect();
                format!("BLOCKED_CIRCULAR(assuming=[{}])", a.join(","))
            }
            NodeStatus::Retracted { by } => format!("RETRACTED(by={by})"),
            NodeStatus::InvalidatedByAncestor { retracted_ancestors } => {
                format!("INVALIDATED_BY_ANCESTOR([{}])", retracted_ancestors.join(","))
            }
            NodeStatus::RetractRecord { target } => format!("RETRACT_RECORD(target={target})"),
            NodeStatus::CommitActive { actor, use_name } => {
                format!("COMMIT_ACTIVE(by={actor}, on={use_name})")
            }
            NodeStatus::CommitRetracted { actor, use_name, by } => {
                format!("COMMIT_RETRACTED(by={actor}, on={use_name}, retracted_by={by})")
            }
        };
        let payload = match (&n.attr, &n.value) {
            (Some(a), Some(v)) => format!(" {a}={v}"),
            _ => String::new(),
        };
        lines.push(format!(
            "#{} {} [{}] sha256:{} parents=[{}]{} -> {}",
            n.seq,
            n.id,
            n.kind_label,
            &n.hash[..12],
            n.parents.join(","),
            payload,
            status
        ));
    }
    lines.join("\n")
}

fn trace_to_json(hist: &ResolvedHistory) -> String {
    let nodes: Vec<String> = hist
        .nodes
        .iter()
        .map(|n| {
            let assump: Vec<String> = n.transitive_assumptions.iter().cloned().collect();
            format!(
                "{{\"seq\":{},\"id\":{},\"kind\":{},\"hash\":{},\"parents\":{},\"assumptions\":{},\"status\":{}}}",
                n.seq,
                jstr(&n.id),
                jstr(&n.kind_label),
                jstr(&n.hash),
                list_json(&n.parents),
                list_json(&assump),
                jstr(&format!("{:?}", n.status))
            )
        })
        .collect();
    format!(
        "{{\"evidence_fingerprint\":{},\"nodes\":[{}]}}",
        jstr(&hist.current_evidence_fingerprint),
        nodes.join(",")
    )
}
