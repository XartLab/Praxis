#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::process;
use std::time::Instant;

use real_rust_numerics::{run_attention_benchmark, run_softmax_benchmark, NumericalAudit};

fn format_sci(v: f64) -> String {
    if v == 0.0 {
        "0".to_string()
    } else {
        format!("{v:.6e}")
    }
}

fn emit_metrics_json(mode: &str, audit: &NumericalAudit, elapsed_ms: f64) -> String {
    format!(
        "{{\"mode\":\"{}\",\"device_actual\":\"cpu\",\"max_abs_err\":\"{}\",\"max_rel_err\":\"{}\",\"nan_count\":{},\"inf_count\":{},\"oom_detected\":false,\"output_digest\":\"{}\",\"elements\":{},\"throughput_ms\":\"{:.3}\"}}",
        mode,
        format_sci(audit.max_abs_err),
        format_sci(audit.max_rel_err),
        audit.nan_count,
        audit.inf_count,
        audit.output_digest,
        audit.elements,
        elapsed_ms
    )
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut mode = "softmax".to_string();
    let mut metrics_out: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => {
                i += 1;
                if let Some(m) = args.get(i) {
                    mode = m.clone();
                }
            }
            "--metrics-out" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    metrics_out = Some(p.clone());
                }
            }
            _ => {}
        }
        i += 1;
    }

    let t0 = Instant::now();
    let audit = match mode.as_str() {
        "softmax" => run_softmax_benchmark(false),
        "softmax-naive-bug" => run_softmax_benchmark(true),
        "attention" => run_attention_benchmark(),
        other => {
            eprintln!("unknown mode: {other}");
            process::exit(2);
        }
    };
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let json = emit_metrics_json(&mode, &audit, elapsed_ms);
    if let Some(ref out_path) = metrics_out {
        if let Err(e) = fs::write(out_path, &json) {
            eprintln!("failed writing metrics to {out_path}: {e}");
            process::exit(2);
        }
    }
    println!("PRAXIS_METRICS_JSON:{json}");

    // Fail non-zero on NaN/Inf or tolerance violation (> 1e-5 abs, > 1e-4/1e-3 rel)
    let rel_limit = if mode == "attention" { 1e-3 } else { 1e-4 };
    if audit.nan_count > 0
        || audit.inf_count > 0
        || audit.max_abs_err > 1e-5
        || audit.max_rel_err > rel_limit
    {
        eprintln!(
            "NUMERICAL_FAIL mode={mode} nan={} inf={} max_abs_err={:.6e} max_rel_err={:.6e}",
            audit.nan_count, audit.inf_count, audit.max_abs_err, audit.max_rel_err
        );
        process::exit(1);
    }
    println!(
        "PASS mode={mode} elements={} max_abs_err={:.6e} max_rel_err={:.6e} digest={}",
        audit.elements, audit.max_abs_err, audit.max_rel_err, audit.output_digest
    );
}
