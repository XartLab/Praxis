//! 10,000-trial randomized algebraic-law & clean-room reference-oracle property test suite
//! (AnTT `A7` dual-checker & algebraic-law differential testing, zero external dependencies).

use praxis_core::ref_oracle::cross_check;
use praxis_kernel::history::{resolve_history, sha256_hex};
use praxis_kernel::ir::Outcome;
use praxis_kernel::mutate::{
    generate_mutants_pure, parse_unified_diff_changed_lines, MutOperator, MutateConfig,
};
use praxis_kernel::obs::{
    compute_kill_ratio_pct, compute_record_hash, compute_scope_sha256, parse_and_verify_obs_jsonl,
    parse_record_json, record_to_json, MutationWitnessMeta, ObservationRecord, GENESIS_HASH,
};
use praxis_kernel::praxis::{
    verify_praxis_pure, HonestTier, RelationStatus, VerifyOptions,
};
use praxis_kernel::render::render_handback_verified;
use praxis_kernel::vet::vet_program_pure;
use praxis_kernel::PRAXIS_KERNEL_BUILD_ID;
use std::collections::{BTreeMap, BTreeSet};

/// Deterministic SplitMix64 PRNG (zero external dependencies).
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn bool(&mut self, num: usize, den: usize) -> bool {
        self.usize(den) < num
    }
}

/// Build a randomized syntactically valid Praxis `.px` program plus matching/adversarial
/// `VerifyOptions` (including cycles, retractions, taint chains, observations, mutation witnesses,
/// stale scopes, `sorry` holes, `TrustedAdmission` bypasses, and `vague` relations).
fn gen_random_case(rng: &mut Rng, trial: usize) -> (String, VerifyOptions) {
    let n_rels = 1 + rng.usize(5); // 1..=5 relations
    let mut px = String::new();
    px.push_str("tobe g_main \"保障核心业务结算与退款规则按预期成立\" by=owner\n\n");

    // Pick random dependencies (sometimes acyclic, sometimes intentionally cyclic).
    let allow_cycle = rng.bool(1, 6);
    let mut rel_deps: Vec<Vec<usize>> = vec![Vec::new(); n_rels];
    for i in 0..n_rels {
        if allow_cycle && n_rels >= 2 && rng.bool(1, 3) {
            let target = rng.usize(n_rels);
            rel_deps[i].push(target);
        } else if i > 0 && rng.bool(2, 5) {
            let target = rng.usize(i);
            rel_deps[i].push(target);
        }
    }

    // Track whether any relation is vague.
    let mut rel_vague = vec![false; n_rels];
    for i in 0..n_rels {
        let vague = rng.bool(1, 8);
        rel_vague[i] = vague;
        let dep_clause = if rel_deps[i].is_empty() {
            String::new()
        } else {
            let ds: Vec<String> = rel_deps[i].iter().map(|d| format!("r{d}")).collect();
            format!(", depends=[{}]", ds.join(", "))
        };
        let det_clause = if vague { ", determinacy=vague" } else { "" };
        px.push_str(&format!(
            "relation r{i} \"第 {i} 号结算规则在边界金额下保持账目一致\" {{ under=g_main, cancel=\"第 {i} 号结算规则出现账目不一致\", source=\"owner-req\"{dep_clause}{det_clause} }}\n"
        ));
    }
    px.push('\n');

    // Decide some vague relations via `ask` + `decide`.
    for i in 0..n_rels {
        if rel_vague[i] && rng.bool(1, 2) {
            px.push_str(&format!(
                "ask a{i} \"第 {i} 号结算规则的四舍五入尾差归属？\" {{ under=g_main, relation=r{i}, options=\"平台承担 | 原路退回\", why=\"业务规则取舍\" }}\n"
            ));
            if rng.bool(1, 2) {
                px.push_str(&format!(
                    "decide d{i} on a{i} by owner \"平台承担\"\n"
                ));
            }
        }
    }

    // Build subjects + optional scope snapshots + optional observation records.
    let mut opts = VerifyOptions::default();
    let use_obs = rng.bool(2, 3);
    opts.require_obs_log = use_obs && rng.bool(1, 2);
    opts.require_seen_red = use_obs && rng.bool(1, 2);
    opts.require_mutation_witness = use_obs && rng.bool(1, 2);
    opts.allow_spec_edit = rng.bool(1, 10);
    opts.git_anchor_bypass = rng.bool(1, 12);
    opts.require_slot = match rng.usize(5) {
        0 => Some("without-holes".to_string()),
        1 => Some("with-holes".to_string()),
        _ => None,
    };
    opts.min_kill_ratio_pct = if use_obs && rng.bool(1, 3) {
        Some([50u8, 75u8, 80u8, 100u8][rng.usize(4)])
    } else {
        None
    };
    opts.require_clean_env = use_obs && rng.bool(1, 4);

    let mut obs_records: Vec<ObservationRecord> = Vec::new();
    let mut prev_hash = GENESIS_HASH.to_string();

    let scope_bytes = format!("pub fn calc(x: i64) -> i64 {{ if x >= 0 {{ x + {} }} else {{ 0 }} }}\n", trial % 7)
        .into_bytes();
    let mut scope_map = BTreeMap::new();
    scope_map.insert("src/calc.rs".to_string(), scope_bytes.clone());
    let live_scope_sha = compute_scope_sha256(&scope_map);

    let mut claim_counter = 0usize;

    for i in 0..n_rels {
        let kind_idx = rng.usize(5);
        let (kind_str, run_cmd, has_scope) = match kind_idx {
            0 => ("cases", format!("cargo test calc_case_{i}"), true),
            1 => ("property", format!("cargo test prop_case_{i}"), true),
            2 => ("proof", "lake build".to_string(), false),
            3 => ("cases", "true".to_string(), false), // intentional empty/noop check
            _ => ("static", format!("cargo clippy --test t_{i}"), false),
        };

        let scope_attr = if has_scope {
            opts.scope_snapshots
                .insert(format!("s{i}"), scope_map.clone());
            ", scope=\"src/calc.rs\""
        } else {
            ""
        };

        let art_attr = if kind_str == "proof" {
            let art_path = format!("proof_{i}.lean");
            let lean_src = if rng.bool(1, 4) {
                "theorem t : True := by sorry\n"
            } else {
                "theorem t : True := trivial\n"
            };
            opts.artifacts
                .insert(art_path.clone(), lean_src.as_bytes().to_vec());
            format!(", artifact=\"{art_path}\"")
        } else {
            String::new()
        };

        px.push_str(&format!(
            "subject s{i} {{ kind={kind_str}, run=\"{run_cmd}\"{scope_attr}{art_attr} }}\n"
        ));

        // Emit 0..=2 claims for relation r_i
        let n_claims = rng.usize(3);
        for _ in 0..n_claims {
            let cid = format!("c{claim_counter}");
            claim_counter += 1;

            let mode = rng.usize(6);
            if mode == 0 {
                // `sorry` hole claim
                px.push_str(&format!(
                    "claim {cid} for r{i} {{ modality=sorry, verdict=sorry, detail=\"待补充核验\" }}\n"
                ));
                continue;
            }

            let modality = match rng.usize(4) {
                0 => "cases",
                1 => "general",
                2 => "necessary",
                _ => "model",
            };
            let outcome = match rng.usize(4) {
                0 | 1 => "green",
                2 => "red",
                _ => "unreadable",
            };
            let rev = "v1";

            let mut obs_hash_attr = String::new();
            let mut seen_red_attr = String::new();

            if use_obs && rng.bool(4, 5) {
                // Create observation record (sometimes matching, sometimes stale)
                let stale_scope = has_scope && rng.bool(1, 6);
                let rec_scope = if !has_scope {
                    String::new()
                } else if stale_scope {
                    sha256_hex(b"stale_scope_bytes")
                } else {
                    live_scope_sha.clone()
                };
                let rec_art = if kind_str == "proof" {
                    let p = format!("proof_{i}.lean");
                    sha256_hex(opts.artifacts.get(&p).unwrap())
                } else {
                    String::new()
                };
                let rec_cmd = if rng.bool(1, 10) {
                    sha256_hex(b"other_cmd")
                } else {
                    sha256_hex(run_cmd.as_bytes())
                };
                let rec_outcome = match outcome {
                    "green" => Outcome::Green,
                    "red" => Outcome::Red,
                    _ => Outcome::Unreadable,
                };
                let seq = obs_records.len();
                let mut rec = ObservationRecord {
                    seq,
                    timestamp_s: 1_700_000_000 + seq as u64,
                    subject_id: format!("s{i}"),
                    subject_kind: kind_str.to_string(),
                    instrument: "run".to_string(),
                    situation_id: String::new(),
                    rev: rev.to_string(),
                    command_sha256: rec_cmd,
                    artifact_sha256: rec_art.clone(),
                    scope_sha256: rec_scope.clone(),
                    kernel_build_id: if rng.bool(1, 10) {
                        "0000000000000000".to_string()
                    } else {
                        PRAXIS_KERNEL_BUILD_ID.to_string()
                    },
                    slot: match rng.usize(4) {
                        0 => "without-holes".to_string(),
                        1 => "with-holes".to_string(),
                        _ => opts.require_slot.clone().unwrap_or_default(),
                    },
                    env_mode: match rng.usize(3) {
                        0 => "clean".to_string(),
                        1 => "clean:RUST_LOG".to_string(),
                        _ => String::new(),
                    },
                    vacuous_reason: if rng.bool(1, 12) {
                        "cargo:running 0 tests".to_string()
                    } else {
                        String::new()
                    },
                    mutation_witness: None,
                    exit_code: if rec_outcome == Outcome::Green { 0 } else { 1 },
                    outcome: rec_outcome,
                    stdout_sha256: sha256_hex(b"ok"),
                    stderr_sha256: sha256_hex(b""),
                    prev_hash: prev_hash.clone(),
                    record_hash: String::new(),
                    hw_metrics: None,
                    note: String::new(),
                };
                rec.record_hash = compute_record_hash(&rec);
                let h_green = rec.record_hash.clone();
                prev_hash = h_green.clone();
                obs_records.push(rec);
                obs_hash_attr = format!(", obs_hash=\"{h_green}\"");

                // Optionally attach either a mutation witness or manual probe_fail `seen_red`.
                if outcome == "green" && rng.bool(3, 5) {
                    let make_mw = rng.bool(3, 5);
                    let seq2 = obs_records.len();
                    let mw = if make_mw {
                        let invalid_mw = rng.bool(1, 5);
                        let (tested, killed, survived, mut_sha) = if invalid_mw {
                            match rng.usize(3) {
                                0 => (4, 0, 4, sha256_hex(b"mut_scope")), // killed == 0
                                1 => (2, 3, 0, sha256_hex(b"mut_scope")), // killed > tested
                                _ => (4, 2, 2, rec_scope.clone()), // mutated_scope == live_scope
                            }
                        } else {
                            let k = 1 + rng.usize(4); // 1..=4
                            let s = 4 - k;
                            (4 + rng.usize(2), k, s, sha256_hex(format!("mut_{trial}_{i}").as_bytes()))
                        };
                        Some(MutationWitnessMeta {
                            engine: "praxis-mutate-5op-v1".to_string(),
                            operator: "ROR".to_string(),
                            target_file: "src/calc.rs".to_string(),
                            line: 1,
                            mutated_scope_sha256: mut_sha,
                            tested,
                            killed,
                            survived,
                            compile_errors: rng.usize(2),
                            timeouts: rng.usize(2),
                            diff_base: if rng.bool(1, 3) { "HEAD~1".to_string() } else { String::new() },
                        })
                    } else {
                        None
                    };
                    let mut red_rec = ObservationRecord {
                        seq: seq2,
                        timestamp_s: 1_700_000_000 + seq2 as u64,
                        subject_id: format!("s{i}"),
                        subject_kind: kind_str.to_string(),
                        instrument: if make_mw {
                            "mutation_witness".to_string()
                        } else {
                            "probe_fail".to_string()
                        },
                        situation_id: String::new(),
                        rev: rev.to_string(),
                        command_sha256: sha256_hex(run_cmd.as_bytes()),
                        artifact_sha256: rec_art,
                        scope_sha256: rec_scope,
                        kernel_build_id: PRAXIS_KERNEL_BUILD_ID.to_string(),
                        slot: match rng.usize(4) {
                            0 => "without-holes".to_string(),
                            1 => "with-holes".to_string(),
                            _ => opts.require_slot.clone().unwrap_or_default(),
                        },
                        env_mode: match rng.usize(3) {
                            0 => "clean".to_string(),
                            1 => "clean:RUST_LOG".to_string(),
                            _ => String::new(),
                        },
                        vacuous_reason: String::new(),
                        mutation_witness: mw,
                        exit_code: 1,
                        outcome: Outcome::Red,
                        stdout_sha256: sha256_hex(b"fail"),
                        stderr_sha256: sha256_hex(b""),
                        prev_hash: prev_hash.clone(),
                        record_hash: String::new(),
                    hw_metrics: None,
                        note: String::new(),
                    };
                    red_rec.record_hash = compute_record_hash(&red_rec);
                    let h_red = red_rec.record_hash.clone();
                    prev_hash = h_red.clone();
                    obs_records.push(red_rec);
                    seen_red_attr = format!(", seen_red=\"{h_red}\"");
                }
            }

            px.push_str(&format!(
                "claim {cid} for r{i} {{ modality={modality}, subject=s{i}, outcome={outcome}, rev=\"{rev}\"{obs_hash_attr}{seen_red_attr} }}\n"
            ));

            // Occasionally retract the claim
            if rng.bool(1, 7) {
                px.push_str(&format!(
                    "retract {cid} reason=\"旧版本结论作废\"\n"
                ));
            }
        }

        // Occasionally emit a `broke` event
        if rng.bool(1, 9) {
            px.push_str(&format!(
                "broke b{i} on r{i} \"线上对账出现尾差\"\n"
            ));
        }
    }

    if use_obs {
        opts.obs_log = Some(obs_records);
    }

    (px, opts)
}

#[test]
fn ten_thousand_trial_algebraic_laws_and_ref_oracle_differential() {
    let mut rng = Rng::new(0x5052_4158_4953_0504); // "PRAXIS\x05\x04"
    let trials: usize = std::env::var("PRAXIS_ORACLE_TRIALS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(10_000);

    let mut clean_count = 0usize;
    let mut valid_count = 0usize;
    let mut cycle_count = 0usize;
    let mut blocked_count = 0usize;
    let mut strict_mw_trials = 0usize;
    let mut net_verified_count = 0usize;
    let mut slot_contam_count = 0usize;
    let mut low_kill_ratio_count = 0usize;
    let mut unclean_env_count = 0usize;

    for trial in 0..trials {
        let (src, opts) = gen_random_case(&mut rng, trial);
        let prog = praxis_kernel::parser::parse_program(&src)
            .unwrap_or_else(|e| panic!("trial {trial} generated unparseable .px: {e}\n{src}"));
        let hist = resolve_history(&prog)
            .unwrap_or_else(|e| panic!("trial {trial} history resolution failed: {e}"));

        // Run kernel verification twice for Law 1 (Determinism / Idempotence).
        let report = verify_praxis_pure(&prog, &hist, &opts);
        let report2 = verify_praxis_pure(&prog, &hist, &opts);

        // Law 1: Determinism / Idempotence.
        assert_eq!(report.clean, report2.clean, "trial {trial}: non-deterministic clean");
        assert_eq!(
            report.is_valid(),
            report2.is_valid(),
            "trial {trial}: non-deterministic is_valid"
        );
        assert_eq!(
            report.hard_violations.len(),
            report2.hard_violations.len(),
            "trial {trial}: non-deterministic hard_violations"
        );
        assert_eq!(
            report.relations.len(),
            report2.relations.len(),
            "trial {trial}: non-deterministic relations len"
        );
        for (a, b) in report.relations.iter().zip(report2.relations.iter()) {
            assert_eq!(a.honest_tier, b.honest_tier, "trial {trial}: non-deterministic tier");
            assert_eq!(a.status.is_held(), b.status.is_held(), "trial {trial}: non-deterministic held");
        }

        // Law 2: Clean-room independent reference oracle agreement (0 disagreements across 10,000 trials).
        let disagreements = cross_check(&prog, &hist, &opts, &report);
        assert!(
            disagreements.is_empty(),
            "trial {trial}: ref_oracle disagreed with praxis-kernel:\n{}\n--- src ---\n{src}",
            disagreements
                .iter()
                .map(|d| d.to_string())
                .collect::<Vec<_>>()
                .join("\n")
        );

        // Law 3: Clean soundness invariant.
        if report.clean {
            clean_count += 1;
            assert!(report.is_valid(), "trial {trial}: clean=true requires is_valid=true");
            assert!(
                report.trusted_admissions.is_empty(),
                "trial {trial}: clean=true forbids TrustedAdmission bypasses"
            );
            for re in &report.relations {
                assert!(
                    re.honest_tier == HonestTier::VerifiedHeld
                        || re.honest_tier == HonestTier::BoundedOrAttention,
                    "trial {trial}: clean=true forbids UnverifiedOrBlocked/ConfirmedViolation, got {:?}",
                    re.honest_tier
                );
                assert!(re.status.is_held(), "trial {trial}: clean=true requires every relation Held");
            }
        }

        // Law 4: Cycle exclusion law.
        let has_cycle_viol = report
            .hard_violations
            .iter()
            .any(|v| v.code == "E_DEPENDENCY_CYCLE");
        if has_cycle_viol {
            cycle_count += 1;
            assert!(!report.is_valid(), "trial {trial}: cycle violation must invalidate report");
            assert!(!report.clean, "trial {trial}: cycle violation must force clean=false");
        }

        // Law 5: Taint blocking monotonicity.
        let blocked_ids: BTreeSet<&str> = report
            .relations
            .iter()
            .filter_map(|re| match re.status {
                RelationStatus::Blocked { .. } => Some(re.relation.id.as_str()),
                _ => None,
            })
            .collect();
        if !blocked_ids.is_empty() {
            blocked_count += 1;
            for re in &report.relations {
                if blocked_ids.contains(re.relation.id.as_str()) {
                    assert!(!re.status.is_held());
                    assert_ne!(re.honest_tier, HonestTier::VerifiedHeld);
                }
            }
        }

        // Law 6: Strict mutation-witness soundness law.
        if opts.require_mutation_witness {
            strict_mw_trials += 1;
            if report.is_valid() {
                for re in &report.relations {
                    if let RelationStatus::Held { .. } = &re.status {
                        // Every active supporting executable green claim must bind a valid mutation witness with killed >= 1.
                        let obs_map: BTreeMap<&str, &ObservationRecord> = opts
                            .obs_log
                            .as_deref()
                            .unwrap_or(&[])
                            .iter()
                            .map(|r| (r.record_hash.as_str(), r))
                            .collect();
                        for c in prog.claims.iter().filter(|c| {
                            c.relation == re.relation.id
                                && !hist.retracted_claims.contains_key(&c.id)
                                && c.outcome == Some(Outcome::Green)
                        }) {
                            if let Some(sid) = &c.subject {
                                if let Some(s) = prog.subjects.iter().find(|s| &s.id == sid) {
                                    if !s.run.as_deref().unwrap_or("").trim().is_empty() {
                                        let red_hash = c.seen_red.as_deref().unwrap_or("");
                                        let red_rec = obs_map.get(red_hash).unwrap_or_else(|| {
                                            panic!("trial {trial}: held executable claim missing seen_red record under strict mode")
                                        });
                                        let mw = red_rec.mutation_witness.as_ref().unwrap_or_else(|| {
                                            panic!("trial {trial}: held executable claim missing mutation_witness under strict mode")
                                        });
                                        assert!(mw.killed >= 1 && mw.killed <= mw.tested);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Law 8: Phase 4 slot, kill-ratio, and clean-env diagnostic coverage & soundness.
        if report.hard_violations.iter().any(|v| v.code == "E_SLOT_CONTAMINATION") {
            slot_contam_count += 1;
            assert!(!report.is_valid());
            assert!(!report.clean);
        }
        if report.hard_violations.iter().any(|v| v.code == "E_INSUFFICIENT_KILL_RATIO") {
            low_kill_ratio_count += 1;
            assert!(!report.is_valid());
        }
        if report.hard_violations.iter().any(|v| v.code == "E_UNCLEAN_ENV_OBSERVATION") {
            unclean_env_count += 1;
            assert!(!report.is_valid());
        }
        if opts.require_slot.as_deref() == Some("without-holes") && report.clean {
            assert!(
                report.trusted_admissions.is_empty(),
                "trial {trial}: without-holes clean verdict forbids TrustedAdmission"
            );
            assert!(
                !report.relations.iter().any(|re| matches!(re.status, RelationStatus::SorryOrHole { .. })),
                "trial {trial}: without-holes clean verdict forbids active holes/sorry"
            );
        }

        // Law 7: Round-trip `The Net` lossless bijection law on valid reports (sample every 5th valid trial).
        if report.is_valid() {
            valid_count += 1;
            if valid_count % 5 == 0 {
                let (_rendered, net) = render_handback_verified(&prog, &hist, &report, false);
                assert!(
                    net.ok && !net.incomplete,
                    "trial {trial}: valid report failed round-trip The Net: {:?}",
                    net.mismatches
                );
                net_verified_count += 1;
            }
        }
    }

    assert!(clean_count > 0, "expected some clean trials across {trials} runs");
    assert!(valid_count > 50, "expected >50 valid trials across {trials} runs");
    assert!(cycle_count > 100, "expected >100 cyclic trials across {trials} runs");
    assert!(blocked_count > 100, "expected >100 taint-blocked trials across {trials} runs");
    assert!(strict_mw_trials > 1000, "expected >1000 strict mutation-witness trials");
    assert!(slot_contam_count > 100, "expected >100 slot contamination trials");
    assert!(low_kill_ratio_count > 20, "expected >20 low kill-ratio trials");
    assert!(unclean_env_count > 50, "expected >50 unclean env trials");
    assert!(net_verified_count > 10, "expected >10 round-trip Net checks");

    eprintln!(
        "[A7 oracle] trials={trials} disagreements=0 clean={clean_count} valid={valid_count} cycles={cycle_count} blocked={blocked_count} strict_mw={strict_mw_trials} slot_contam={slot_contam_count} low_kr={low_kill_ratio_count} unclean_env={unclean_env_count} net_checked={net_verified_count}"
    );
}

#[test]
fn algebraic_law_obs_chain_and_mutation_engine_determinism_500_cases() {
    let mut rng = Rng::new(0xA700_0503_DEAD_BEEF);

    // 1. Obs-log JSON round-trip & 1-byte tamper sensitivity across 250 randomized records.
    for i in 0..250 {
        let mut rec = ObservationRecord {
            seq: 0,
            timestamp_s: 1_700_000_000 + i as u64,
            subject_id: format!("s_{i}"),
            subject_kind: "cases".to_string(),
            instrument: if i % 2 == 0 {
                "mutation_witness".to_string()
            } else {
                "run".to_string()
            },
            situation_id: String::new(),
            rev: format!("r{i}"),
            command_sha256: sha256_hex(format!("cmd_{i}").as_bytes()),
            artifact_sha256: String::new(),
            scope_sha256: sha256_hex(format!("scope_{i}").as_bytes()),
            kernel_build_id: PRAXIS_KERNEL_BUILD_ID.to_string(),
            slot: match i % 3 {
                0 => "without-holes".to_string(),
                1 => "with-holes".to_string(),
                _ => String::new(),
            },
            env_mode: if i % 2 == 0 { "clean".to_string() } else { String::new() },
            vacuous_reason: if i % 7 == 0 {
                "cargo:running 0 tests".to_string()
            } else {
                String::new()
            },
            mutation_witness: if i % 2 == 0 {
                Some(MutationWitnessMeta {
                    engine: "praxis-mutate-5op-v1".to_string(),
                    operator: ["ROR", "LCR", "AOR", "BCR", "CBR"][i % 5].to_string(),
                    target_file: "src/lib.rs".to_string(),
                    line: 1 + (i % 40),
                    mutated_scope_sha256: sha256_hex(format!("mut_{i}").as_bytes()),
                    tested: 6,
                    killed: 1 + (i % 5),
                    survived: 5 - (i % 5),
                    compile_errors: i % 2,
                    timeouts: 0,
                    diff_base: if i % 4 == 0 { "HEAD~1".to_string() } else { String::new() },
                })
            } else {
                None
            },
            exit_code: if i % 2 == 0 { 1 } else { 0 },
            outcome: if i % 2 == 0 { Outcome::Red } else { Outcome::Green },
            stdout_sha256: sha256_hex(b"out"),
            stderr_sha256: sha256_hex(b""),
            prev_hash: GENESIS_HASH.to_string(),
            record_hash: String::new(),
                    hw_metrics: None,
            note: String::new(),
        };
        rec.record_hash = compute_record_hash(&rec);

        let line = record_to_json(&rec);
        let parsed = parse_record_json(&line).expect("valid record must round-trip");
        assert_eq!(parsed, rec);
        parse_and_verify_obs_jsonl(&line).expect("untampered chain must verify");

        // Flip 1 character in `scope_sha256` -> chain MUST reject.
        let mut tampered = rec.clone();
        tampered.scope_sha256 = sha256_hex(format!("tampered_scope_{i}").as_bytes());
        assert!(
            parse_and_verify_obs_jsonl(&record_to_json(&tampered)).is_err(),
            "tampered scope_sha256 must break obs chain"
        );

        // Flip `slot` -> chain MUST reject.
        let mut tampered_slot = rec.clone();
        tampered_slot.slot = if rec.slot == "without-holes" {
            "with-holes".to_string()
        } else {
            "without-holes".to_string()
        };
        assert!(
            parse_and_verify_obs_jsonl(&record_to_json(&tampered_slot)).is_err(),
            "tampered slot must break obs chain"
        );

        // If mutation_witness present, inflate `killed` by 1 -> chain MUST reject.
        if let Some(mut mw) = rec.mutation_witness.clone() {
            mw.killed += 1;
            let mut tampered_mw = rec.clone();
            tampered_mw.mutation_witness = Some(mw);
            assert!(
                parse_and_verify_obs_jsonl(&record_to_json(&tampered_mw)).is_err(),
                "tampered mut_killed must break obs chain"
            );
        }
    }

    // 2. Pure mutation engine algebraic laws across 250 randomized Rust & Python snippets.
    for i in 0..250 {
        let is_py = rng.bool(1, 2);
        let ext = if is_py { "py" } else { "rs" };
        let code = if is_py {
            concat!(
                "# comment: x == 0 and True\n",
                "def compute(a, b):\n",
                "    msg = \"a + b == 0\"\n",
                "    print(a + b)\n",
                "    if a >= b and a != 0:\n",
                "        return a + b\n",
                "    return 0 if False else 1\n",
                "def test_compute():\n",
                "    assert compute(2, 1) == 3\n",
            )
            .to_string()
        } else {
            concat!(
                "// comment: x == 0 && true\n",
                "pub fn compute(a: i64, b: i64) -> i64 {\n",
                "    let _s = \"a + b == 0\";\n",
                "    println!(\"{}\", a + b);\n",
                "    if a >= b && a != 0 {\n",
                "        return a + b;\n",
                "    }\n",
                "    if true { 1 } else { 0 }\n",
                "}\n",
                "#[cfg(test)]\n",
                "mod tests {\n",
                "    #[test]\n",
                "    fn t() { assert_eq!(super::compute(2, 1), 3); }\n",
                "}\n",
            )
            .to_string()
        };

        let mut files = BTreeMap::new();
        files.insert(format!("src/mod_{i}.{ext}"), code.into_bytes());

        let cfg = MutateConfig {
            operators: MutOperator::all(),
            arid_filter: true,
            max_mutants: 8,
            max_per_line: 2,
            seed: i as u64,
            changed_lines: None,
        };
        let (m1, s1) = generate_mutants_pure(&files, &cfg);
        let (m2, s2) = generate_mutants_pure(&files, &cfg);

        // Determinism
        assert_eq!(m1, m2);
        assert_eq!(s1, s2);
        // Bound & non-empty
        assert!(!m1.is_empty(), "expected non-empty mutants for snippet {i}");
        assert!(m1.len() <= cfg.max_mutants);
        // Clone dedup: all mutated_file_sha256 must be distinct
        let hashes: BTreeSet<&str> = m1.iter().map(|c| c.mutated_file_sha256.as_str()).collect();
        assert_eq!(hashes.len(), m1.len(), "clone deduplication invariant violated");
        // Arid protection: never mutate line 1 (comment), string literal line 3, print line 4, or test block (Python >= 8, Rust >= 10)
        let max_prod_line = if is_py { 7 } else { 8 };
        for cand in &m1 {
            assert!(
                cand.line >= 5 && cand.line <= max_prod_line,
                "arid filter leaked into line {} ({:?}): {} -> {}",
                cand.line,
                cand.operator,
                cand.original,
                cand.replacement
            );
        }
    }
}

#[test]
fn algebraic_law_phase4_diff_parser_kill_ratio_and_vet_500_cases() {
    let mut rng = Rng::new(0x5048_3400_CAFE_BABE);

    // 1. Kill-ratio algebraic laws (200 cases): bounded 0..=100, timeout/compile_error invariant, monotone in killed.
    for _ in 0..200 {
        let k = rng.usize(50);
        let s = rng.usize(50);
        let ce = rng.usize(20);
        let to = rng.usize(20);
        let base = MutationWitnessMeta {
            engine: "praxis-mutate-5op-v1".to_string(),
            operator: "ROR".to_string(),
            target_file: "a.rs".to_string(),
            line: 1,
            mutated_scope_sha256: "deadbeef".to_string(),
            tested: k + s + ce + to,
            killed: k,
            survived: s,
            compile_errors: ce,
            timeouts: to,
            diff_base: String::new(),
        };
        let r_base = compute_kill_ratio_pct(&base);
        assert!(r_base <= 100);
        // Invariance under compile_errors and timeouts perturbation:
        let mut perturbed = base.clone();
        perturbed.compile_errors = ce + 17;
        perturbed.timeouts = to + 29;
        assert_eq!(compute_kill_ratio_pct(&perturbed), r_base);
        // Monotonicity: converting a survivor into a kill cannot decrease kill ratio.
        if s > 0 {
            let mut better = base.clone();
            better.killed += 1;
            better.survived -= 1;
            assert!(compute_kill_ratio_pct(&better) >= r_base);
        }
    }

    // 2. Unified diff parser & changed-lines filter laws (150 cases).
    for i in 0..150 {
        let start1 = 1 + rng.usize(20);
        let len1 = 1 + rng.usize(5);
        let del_start = 30 + rng.usize(10);
        let diff = format!(
            "--- a/src/f_{i}.py\n+++ b/src/f_{i}.py\n@@ -1,2 +{start1},{len1} @@\n@@ -{del_start},4 +{del_start},0 @@\n--- a/src/gone.py\n+++ /dev/null\n@@ -1,3 +0,0 @@\n"
        );
        let parsed1 = parse_unified_diff_changed_lines(&diff);
        let parsed2 = parse_unified_diff_changed_lines(&diff);
        assert_eq!(parsed1, parsed2, "diff parser must be deterministic");
        assert!(!parsed1.contains_key("/dev/null"));
        assert!(!parsed1.contains_key("src/gone.py"));
        let lines = parsed1.get(&format!("src/f_{i}.py")).unwrap();
        assert_eq!(lines.len(), len1);
        for ln in start1..start1 + len1 {
            assert!(lines.contains(&ln));
        }
        assert!(!lines.contains(&del_start) || (del_start >= start1 && del_start < start1 + len1));
    }

    // 3. `vet_program_pure` partition & churn-ordering laws (150 cases).
    let px = r#"
tobe g_v "仓内核心逻辑均受契约保护" by=owner
relation r_v "已绑定模块行为准确" { under=g_v, cancel="逻辑失真", source="owner-req" }
subject s_v { kind=cases, run="pytest tests/v.py", scope="src/f0.py" }
claim c_v for r_v { modality=cases, subject=s_v, outcome=green, rev="v1" }
"#;
    let prog = praxis_kernel::parser::parse_program(px).unwrap();
    let hist = resolve_history(&prog).unwrap();
    for _ in 0..150 {
        let n_files = 1 + rng.usize(12);
        let mut repo_files = BTreeSet::new();
        let mut churn = BTreeMap::new();
        let mut covered = BTreeSet::new();
        for f in 0..n_files {
            let p = format!("src/f{f}.py");
            repo_files.insert(p.clone());
            churn.insert(p.clone(), rng.usize(30));
            if rng.bool(1, 2) {
                covered.insert(p);
            }
        }
        let mut scopes = BTreeMap::new();
        scopes.insert("s_v".to_string(), covered);
        let v1 = vet_program_pure(&prog, &hist, &repo_files, &scopes, &churn, None);
        let v2 = vet_program_pure(&prog, &hist, &repo_files, &scopes, &churn, None);
        assert_eq!(v1, v2, "vet_program_pure must be deterministic");
        // Exact partition invariant: covered + uncovered == total.
        assert_eq!(v1.covered_source_files + v1.uncovered_files.len(), v1.total_source_files);
        assert!(v1.scope_coverage_pct <= 100);
        // Uncovered files sorted strictly descending by churn, ascending by path.
        for w in v1.uncovered_files.windows(2) {
            assert!(
                w[0].churn > w[1].churn || (w[0].churn == w[1].churn && w[0].path < w[1].path),
                "uncovered_files sort invariant violated: {:?} vs {:?}",
                w[0],
                w[1]
            );
        }
    }
}

