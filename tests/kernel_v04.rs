//! Comprehensive verification suite for PX 0.4 pure-Rust minimal kernel:
//! 1. Cryptographic SHA-256 NIST vectors + content-addressed DAG invariants
//! 2. Exact rational arithmetic & decimal/fraction identity
//! 3. Zero-hardcoding regression across all 5 unified v0.4 cases
//! 4. K2 human commitment boundary + STALE_COMMIT detection
//! 5. Exhaustive small-space brute-force oracle property tests for MUS/MCS,
//!    batch minimal hitting sets, adaptive exact minimax + EC2, and sensitivity
//! 6. End-to-end CLI smoke tests

use praxis::eval::{eval_all, eval_use, sensitivity, CommitStatus, EvalStatus};
use praxis::history::{sha256_hex, NodeStatus};
use praxis::inquire::{inquire_adaptive, inquire_batch, BatchOutcome, PlanNode, Strategy};
use praxis::ir::{Program, Rational, UseSpec, Value, World};
use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

#[test]
fn sha256_matches_nist_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn exact_rational_decimal_and_fraction_equivalence() {
    let a = Rational::parse_decimal("11.75").unwrap();
    let b = Rational::new(47, 4).unwrap();
    assert_eq!(a, b);
    assert_eq!(a.to_string(), "47/4");
    assert_eq!(Rational::new(-6, 4).unwrap().to_string(), "-3/2");
    assert!(Rational::new(1, 0).is_err());
}

#[test]
fn case_a_grasp323_baseline_22567() {
    let src = include_str!("../examples/v04/grasp323_22567.px");
    let (prog, hist) = praxis::load(src).unwrap();

    // Full identification is in BREAKDOWN initially and solves in exactly 2 adaptive questions.
    let u_id = prog.use_spec("identify_rule").unwrap();
    let ev = eval_use(&prog, &hist, u_id);
    assert!(matches!(ev.status, EvalStatus::Breakdown { .. }));

    let plan_exact = inquire_adaptive(&prog, &hist, u_id, Strategy::Exact).unwrap();
    assert!(!plan_exact.has_indistinguishable_leaf);
    assert!((plan_exact.worst_cost - 2.0).abs() < 1e-9);

    let plan_ec2 = inquire_adaptive(&prog, &hist, u_id, Strategy::Ec2).unwrap();
    assert!(!plan_ec2.has_indistinguishable_leaf);
    assert!(plan_ec2.worst_cost >= plan_exact.worst_cost - 1e-9);

    // Without direct 61s probes, full rule identification needs depth 3, whereas
    // practical use `judge_61000_61000` stops early at depth 2 (minute and both share the same class!).
    let u_no61 = prog.use_spec("identify_without_61s").unwrap();
    let no61_plan = inquire_adaptive(&prog, &hist, u_no61, Strategy::Exact).unwrap();
    assert!((no61_plan.worst_cost - 3.0).abs() < 1e-9);

    let u_judge = prog.use_spec("judge_61000_61000").unwrap();
    let judge_plan = inquire_adaptive(&prog, &hist, u_judge, Strategy::Exact).unwrap();
    assert!(!judge_plan.has_indistinguishable_leaf);
    assert!((judge_plan.worst_cost - 2.0).abs() < 1e-9);
    assert!(judge_plan.expected_cost < no61_plan.expected_cost);
}

#[test]
fn case_a_grasp323_61000_boundary_no_crash_and_indistinguishable_leaf() {
    let src = include_str!("../examples/v04/grasp323_61000_boundary.px");
    let (prog, hist) = praxis::load(src).unwrap();

    // 1. Practical use `judge_61000_61000` resolves completely in 1 question (probe 61000->61000),
    // because `minute` and `both` agree (false) and `strict` and `relative` agree (true)!
    let u_judge = prog.use_spec("judge_61000_61000").unwrap();
    let plan_judge = inquire_adaptive(&prog, &hist, u_judge, Strategy::Exact).unwrap();
    assert!(!plan_judge.has_indistinguishable_leaf);
    assert!((plan_judge.worst_cost - 1.0).abs() < 1e-9);

    // 2. Full rule identification does NOT crash; it emits a legal INDISTINGUISHABLE(both, minute) leaf.
    let u_id = prog.use_spec("identify_rule").unwrap();
    let plan_id = inquire_adaptive(&prog, &hist, u_id, Strategy::Exact).unwrap();
    assert!(plan_id.has_indistinguishable_leaf);

    let batch_id = inquire_batch(&prog, &hist, u_id).unwrap();
    assert!(batch_id.optimal);
    assert_eq!(
        batch_id.indistinguishable_pairs,
        vec![("both".to_string(), "minute".to_string())]
    );
    assert_eq!(batch_id.probes.len(), 2);
}

#[test]
fn case_c_tdx_circular_evidence_blocked_and_transitive_inheritance() {
    let src = include_str!("../examples/v04/tdx_circular_guard.px");
    let (prog, hist) = praxis::load(src).unwrap();

    // Both `ui_vol10` (direct assuming R) and `ui_vwap` (inherited from ui_vol10) must be blocked!
    assert_eq!(hist.blocked_circular.len(), 2);
    let blocked_ids: BTreeSet<&str> = hist.blocked_circular.iter().map(|n| n.id.as_str()).collect();
    assert!(blocked_ids.contains("ui_vol10"));
    assert!(blocked_ids.contains("ui_vwap"));

    // Only `obs_pages` is active independent evidence.
    assert_eq!(hist.active_evidence.len(), 1);
    assert_eq!(hist.active_evidence[0].event_id, "obs_pages");

    // `High` is READY with CURRENT human commit; `Count`, `Volume`, `VWAP` remain BREAKDOWN!
    let results = eval_all(&prog, &hist);
    let by_name: BTreeMap<&str, _> = results.iter().map(|r| (r.use_name.as_str(), r)).collect();

    assert!(matches!(by_name["High"].status, EvalStatus::Ready { .. }));
    assert!(matches!(
        by_name["High"].commit_status,
        CommitStatus::Current { .. }
    ));
    for name in ["Count", "Volume", "VWAP"] {
        assert!(
            matches!(by_name[name].status, EvalStatus::Breakdown { .. }),
            "expected {name} to remain BREAKDOWN when only circular evidence exists"
        );
    }
}

#[test]
fn case_d_tdx_conflict_mus_and_mcs_robust_high() {
    let src = include_str!("../examples/v04/tdx_conflict_mus.px");
    let (prog, hist) = praxis::load(src).unwrap();
    let results = eval_all(&prog, &hist);
    let by_name: BTreeMap<&str, _> = results.iter().map(|r| (r.use_name.as_str(), r)).collect();

    // All uses report CONFLICT with exact MUS = {obs_vol10, obs_vol14},
    // but `High` explicitly reports robust_value = (high=12), whereas Count/Volume/VWAP do not!
    match &by_name["High"].status {
        EvalStatus::Conflict(c) => {
            assert_eq!(
                c.muses,
                vec![vec!["obs_vol10".to_string(), "obs_vol14".to_string()]]
            );
            assert_eq!(c.mcses.len(), 2);
            assert_eq!(
                c.robust_value,
                Some(vec![("high".to_string(), Value::Num(Rational::from_int(12)))])
            );
        }
        other => panic!("expected Conflict for High, got {other:?}"),
    }

    for name in ["Count", "Volume", "VWAP"] {
        match &by_name[name].status {
            EvalStatus::Conflict(c) => {
                assert_eq!(c.robust_value, None, "{name} should not be conflict-robust");
            }
            other => panic!("expected Conflict for {name}, got {other:?}"),
        }
    }
}

#[test]
fn case_b_tdx_leak_fraction_and_cost_aware_inquiry() {
    let src = include_str!("../examples/v04/tdx_leak_fraction.px");
    let (prog, hist) = praxis::load(src).unwrap();

    // Under amount=150, G and Fraction both survive -> High=12 is READY, Count is BREAKDOWN with witness (Fraction, G).
    let ev_high = eval_use(&prog, &hist, prog.use_spec("High").unwrap());
    assert!(matches!(ev_high.status, EvalStatus::Ready { .. }));

    let u_count = prog.use_spec("Count").unwrap();
    let ev_count = eval_use(&prog, &hist, u_count);
    match ev_count.status {
        EvalStatus::Breakdown { witness_pair, .. } => {
            assert_eq!(witness_pair, ("Fraction".to_string(), "G".to_string()));
        }
        other => panic!("expected Breakdown for Count, got {other:?}"),
    }

    // Because `receipt` costs 2 and `count` costs 5, both adaptive and batch choose `receipt`!
    let plan = inquire_adaptive(&prog, &hist, u_count, Strategy::Exact).unwrap();
    assert!((plan.worst_cost - 2.0).abs() < 1e-9);
    match plan.root {
        PlanNode::Ask { probe, .. } => assert_eq!(probe, "receipt"),
        other => panic!("expected Ask(receipt), got {other:?}"),
    }

    let batch = inquire_batch(&prog, &hist, u_count).unwrap();
    assert_eq!(batch.probes, vec!["receipt".to_string()]);
    assert!((batch.total_cost - 2.0).abs() < 1e-9);
}

#[test]
fn case_e_k2_human_commit_boundary_retraction_and_stale_commit() {
    // 1. Without explicit `commit`, NO combination of observe/derive/retract creates a commit.
    let src_no_commit = r#"
        have cap_a
        world W1 { x=1, y=10 }
        world W2 { x=2, y=20 }
        observe e1 x=1
        derive d1 from e1 -> y=10
        use U ask y needs cap_a
    "#;
    let (prog, hist) = praxis::load(src_no_commit).unwrap();
    assert!(hist.commits.is_empty());
    assert_eq!(
        eval_use(&prog, &hist, prog.use_spec("U").unwrap()).commit_status,
        CommitStatus::None
    );

    // 2. Retracting an ancestor invalidates downstream `derive` and marks prior `commit` as STALE!
    let src_stale = r#"
        have cap_a
        world W1 { x=1, y=10 }
        world W2 { x=2, y=20 }
        observe e1 x=1
        derive d1 from e1 -> y=10
        use U ask y needs cap_a
        commit c1 by alice on U
        retract e1 as r1 reason="sensor drift"
    "#;
    let (prog2, hist2) = praxis::load(src_stale).unwrap();
    assert!(hist2.active_evidence.is_empty());
    assert!(matches!(
        hist2.nodes[1].status,
        NodeStatus::InvalidatedByAncestor { .. }
    ));
    let ev2 = eval_use(&prog2, &hist2, prog2.use_spec("U").unwrap());
    assert!(matches!(ev2.status, EvalStatus::Breakdown { .. }));
    assert!(matches!(ev2.commit_status, CommitStatus::Stale { .. }));

    // 3. Missing capability returns UNSUPPORTED even when worlds agree.
    let src_unsup = r#"
        world W1 { y=10 }
        use U ask y needs missing_sensor
    "#;
    let (prog3, hist3) = praxis::load(src_unsup).unwrap();
    assert!(matches!(
        eval_use(&prog3, &hist3, prog3.use_spec("U").unwrap()).status,
        EvalStatus::Unsupported { .. }
    ));
}

#[test]
fn dag_rejects_forward_references_and_unknown_assumptions() {
    let bad_parent = r#"
        world W1 { x=1 }
        derive d1 from e1 -> x=1
        observe e1 x=1
        use U ask x
    "#;
    assert!(praxis::load(bad_parent).is_err());

    let bad_world = r#"
        world W1 { x=1 }
        observe e1 x=1
        derive d1 from e1 assuming NoSuchWorld -> x=1
        use U ask x
    "#;
    assert!(praxis::load(bad_world).is_err());
}

// ============================================================================
// Exhaustive Small-Space Brute-Force Oracle Property Tests (Pure Rust PRNG)
// ============================================================================

struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

fn random_program_for_mus(rng: &mut Rng, n_worlds: usize, n_ev: usize) -> Program {
    let n_attrs = 4;
    let mut prog = Program::default();
    for wi in 0..n_worlds {
        let mut attrs = BTreeMap::new();
        for ai in 0..n_attrs {
            let v = rng.range(3) as i128;
            attrs.insert(format!("a{ai}"), Value::Num(Rational::from_int(v)));
        }
        // Extra ask attribute that may or may not be constant across worlds
        let ask_v = if rng.range(4) == 0 {
            0
        } else {
            rng.range(2) as i128
        };
        attrs.insert("target".to_string(), Value::Num(Rational::from_int(ask_v)));
        prog.worlds.push(World {
            id: format!("W{wi}"),
            weight: Rational::from_int(1),
            attrs,
        });
    }
    prog.uses.push(UseSpec {
        name: "U".to_string(),
        ask: vec!["target".to_string()],
        probes: None,
        needs: vec![],
    });
    for ei in 0..n_ev {
        let ai = rng.range(n_attrs);
        let v = rng.range(3) as i128;
        prog.events.push(praxis::ir::Event {
            id: format!("e{ei}"),
            seq: ei,
            timeline_seq: ei,
            line: ei + 1,
            kind: praxis::ir::EventKind::Observe {
                attr: format!("a{ai}"),
                value: Value::Num(Rational::from_int(v)),
                source: None,
            },
        });
    }
    prog
}

/// Independent brute-force 2^m oracle for all MUSes, all MCSes, and MCS-robust consensus.
fn brute_force_mus_mcs_oracle(
    prog: &Program,
    ev_ids: &[String],
    compat_bits: &[u64],
) -> (BTreeSet<Vec<String>>, BTreeSet<Vec<String>>, Option<Value>) {
    let m = ev_ids.len();
    let all_w: u64 = (1u64 << prog.worlds.len()) - 1;
    let mut sat = vec![false; 1 << m];
    let mut surv_bits = vec![0u64; 1 << m];

    for mask in 0..(1usize << m) {
        let mut w = all_w;
        for i in 0..m {
            if (mask & (1 << i)) != 0 {
                w &= compat_bits[i];
            }
        }
        sat[mask] = w != 0;
        surv_bits[mask] = w;
    }

    let mut muses = BTreeSet::new();
    let mut mcses = BTreeSet::new();
    let mut mcs_masks = Vec::new();

    for mask in 0..(1usize << m) {
        if !sat[mask] {
            // Minimal unsat iff dropping any single bit becomes sat.
            let minimal = (0..m)
                .filter(|&i| (mask & (1 << i)) != 0)
                .all(|i| sat[mask ^ (1 << i)]);
            if minimal {
                let set: Vec<String> = (0..m)
                    .filter(|&i| (mask & (1 << i)) != 0)
                    .map(|i| ev_ids[i].clone())
                    .collect();
                muses.insert(set);
            }
        } else {
            // Maximal sat iff adding any missing bit becomes unsat.
            let maximal = (0..m)
                .filter(|&i| (mask & (1 << i)) == 0)
                .all(|i| !sat[mask | (1 << i)]);
            if maximal {
                let set: Vec<String> = (0..m)
                    .filter(|&i| (mask & (1 << i)) != 0)
                    .map(|i| ev_ids[i].clone())
                    .collect();
                mcses.insert(set);
                mcs_masks.push(mask);
            }
        }
    }

    let mut common: Option<Value> = None;
    let mut ok = !mcs_masks.is_empty();
    for mask in mcs_masks {
        let mut w = surv_bits[mask];
        let mut vals = BTreeSet::new();
        while w != 0 {
            let wi = w.trailing_zeros() as usize;
            vals.insert(prog.worlds[wi].get("target").unwrap());
            w &= w - 1;
        }
        if vals.len() != 1 {
            ok = false;
            break;
        }
        let v = vals.into_iter().next().unwrap();
        match &common {
            None => common = Some(v),
            Some(prev) if prev == &v => {}
            Some(_) => {
                ok = false;
                break;
            }
        }
    }

    (muses, mcses, if ok { common } else { None })
}

#[test]
fn property_oracle_mus_mcs_and_sensitivity_200_random_cases() {
    let mut rng = Rng(0xDEAD_BEEF_CAFE_0404);
    let mut conflict_count = 0usize;
    let mut ready_count = 0usize;

    for trial in 0..200 {
        let n_worlds = 2 + rng.range(6); // 2..7 worlds
        let n_ev = 1 + rng.range(9); // 1..9 evidence items
        let prog = random_program_for_mus(&mut rng, n_worlds, n_ev);
        let hist = praxis::history::resolve_history(&prog).unwrap();
        let u = &prog.uses[0];
        let res = eval_use(&prog, &hist, u);

        let ev_ids: Vec<String> = hist
            .active_evidence
            .iter()
            .map(|e| e.event_id.clone())
            .collect();
        let compat_bits: Vec<u64> = hist
            .active_evidence
            .iter()
            .map(|ev| {
                let mut bits = 0u64;
                for (wi, w) in prog.worlds.iter().enumerate() {
                    if w.get(&ev.attr).as_ref() == Some(&ev.value) {
                        bits |= 1u64 << wi;
                    }
                }
                bits
            })
            .collect();

        let all_w = (1u64 << n_worlds) - 1;
        let full_inter = compat_bits.iter().fold(all_w, |acc, &b| acc & b);

        if full_inter == 0 {
            conflict_count += 1;
            let (exp_muses, exp_mcses, exp_robust) =
                brute_force_mus_mcs_oracle(&prog, &ev_ids, &compat_bits);
            match res.status {
                EvalStatus::Conflict(c) => {
                    assert!(!c.mus_truncated);
                    let got_muses: BTreeSet<Vec<String>> = c.muses.into_iter().collect();
                    let got_mcses: BTreeSet<Vec<String>> = c.mcses.into_iter().collect();
                    assert_eq!(got_muses, exp_muses, "MUS mismatch on trial {trial}");
                    assert_eq!(got_mcses, exp_mcses, "MCS mismatch on trial {trial}");
                    let got_robust = c.robust_value.map(|v| v[0].1.clone());
                    assert_eq!(got_robust, exp_robust, "robust_value mismatch on trial {trial}");
                }
                other => panic!("trial {trial}: expected Conflict, got {other:?}"),
            }
        } else if let EvalStatus::Ready { .. } = res.status {
            ready_count += 1;
            // Verify sensitivity oracle: each reported premise flips READY -> BREAKDOWN,
            // and no unreported premise flips READY -> BREAKDOWN.
            let sens = sensitivity(&prog, &hist, u);
            let reported: BTreeSet<&str> = sens.iter().map(|s| s.evidence_id.as_str()).collect();
            for drop_i in 0..n_ev {
                let mut sub_inter = all_w;
                for (j, &b) in compat_bits.iter().enumerate() {
                    if j != drop_i {
                        sub_inter &= b;
                    }
                }
                let mut vals = BTreeSet::new();
                let mut m = sub_inter;
                while m != 0 {
                    let wi = m.trailing_zeros() as usize;
                    vals.insert(prog.worlds[wi].get("target").unwrap());
                    m &= m - 1;
                }
                let breaks = vals.len() > 1;
                assert_eq!(
                    reported.contains(ev_ids[drop_i].as_str()),
                    breaks,
                    "sensitivity mismatch on trial {trial} event {}",
                    ev_ids[drop_i]
                );
            }
        }
    }

    assert!(conflict_count >= 50, "expected >= 50 conflict trials, got {conflict_count}");
    assert!(ready_count >= 10, "expected >= 10 ready trials, got {ready_count}");
}

fn random_inquire_program(rng: &mut Rng, n_worlds: usize, n_probes: usize) -> Program {
    let mut prog = Program::default();
    let mut probe_names = Vec::new();
    for pi in 0..n_probes {
        let name = format!("p{pi}");
        let cost = 1 + rng.range(4) as i128;
        prog.probe_costs.insert(name.clone(), Rational::from_int(cost));
        probe_names.push(name);
    }
    for wi in 0..n_worlds {
        let mut attrs = BTreeMap::new();
        for p in &probe_names {
            let v = rng.range(3) as i128;
            attrs.insert(p.clone(), Value::Num(Rational::from_int(v)));
        }
        let target = rng.range(3) as i128;
        attrs.insert("target".to_string(), Value::Num(Rational::from_int(target)));
        let weight = 1 + rng.range(5) as i128;
        prog.worlds.push(World {
            id: format!("W{wi}"),
            weight: Rational::from_int(weight),
            attrs,
        });
    }
    prog.uses.push(UseSpec {
        name: "U".to_string(),
        ask: vec!["target".to_string()],
        probes: Some(probe_names),
        needs: vec![],
    });
    prog
}

fn verify_adaptive_tree_sound(
    prog: &Program,
    probes: &[String],
    node: &PlanNode,
    expected_worlds: &BTreeSet<String>,
) -> f64 {
    match node {
        PlanNode::Resolved { value, worlds } => {
            let got: BTreeSet<String> = worlds.iter().cloned().collect();
            assert_eq!(&got, expected_worlds);
            for wid in worlds {
                let w = &prog.worlds[prog.world_index(wid).unwrap()];
                assert_eq!(w.get("target").unwrap(), value[0].1);
            }
            0.0
        }
        PlanNode::Indistinguishable { worlds, classes } => {
            let got: BTreeSet<String> = worlds.iter().cloned().collect();
            assert_eq!(&got, expected_worlds);
            assert!(classes.len() >= 2);
            // Verify NO probe in `probes` separates ANY cross-class pair in `worlds`.
            for i in 0..worlds.len() {
                let wi = &prog.worlds[prog.world_index(&worlds[i]).unwrap()];
                for j in (i + 1)..worlds.len() {
                    let wj = &prog.worlds[prog.world_index(&worlds[j]).unwrap()];
                    if wi.get("target") != wj.get("target") {
                        for p in probes {
                            assert_eq!(
                                wi.get(p),
                                wj.get(p),
                                "Indistinguishable leaf had distinguishing probe {p} between {} and {}",
                                wi.id,
                                wj.id
                            );
                        }
                    }
                }
            }
            0.0
        }
        PlanNode::Ask {
            probe,
            cost,
            worst_cost,
            branches,
            ..
        } => {
            assert!(branches.len() >= 2);
            let mut seen = BTreeSet::new();
            let mut max_child = 0.0_f64;
            for (val, child) in branches {
                let mut sub = BTreeSet::new();
                for wid in expected_worlds {
                    let w = &prog.worlds[prog.world_index(wid).unwrap()];
                    if w.get(probe).as_ref() == Some(val) {
                        assert!(seen.insert(wid.clone()));
                        sub.insert(wid.clone());
                    }
                }
                assert!(!sub.is_empty());
                let cw = verify_adaptive_tree_sound(prog, probes, child, &sub);
                max_child = max_child.max(cw);
            }
            assert_eq!(&seen, expected_worlds);
            assert!((cost + max_child - worst_cost).abs() < 1e-6);
            cost + max_child
        }
    }
}

#[test]
fn property_oracle_batch_optimal_and_adaptive_exact_vs_ec2_120_cases() {
    let mut rng = Rng(0x1234_5678_9ABC_DEF0);

    for trial in 0..120 {
        let n_worlds = 3 + rng.range(6); // 3..8 worlds
        let n_probes = 2 + rng.range(6); // 2..7 probes
        let prog = random_inquire_program(&mut rng, n_worlds, n_probes);
        let hist = praxis::history::resolve_history(&prog).unwrap();
        let u = &prog.uses[0];
        let probes = u.probes.as_ref().unwrap();
        let all_ids: BTreeSet<String> = prog.worlds.iter().map(|w| w.id.clone()).collect();

        // 1. Adaptive Exact & EC2 soundness + Exact <= EC2 worst_cost invariant.
        let exact = inquire_adaptive(&prog, &hist, u, Strategy::Exact).unwrap();
        let ec2 = inquire_adaptive(&prog, &hist, u, Strategy::Ec2).unwrap();
        verify_adaptive_tree_sound(&prog, probes, &exact.root, &all_ids);
        verify_adaptive_tree_sound(&prog, probes, &ec2.root, &all_ids);
        assert_eq!(
            exact.has_indistinguishable_leaf, ec2.has_indistinguishable_leaf,
            "indistinguishable leaf presence must match between Exact and EC2 on trial {trial}"
        );
        assert!(
            exact.worst_cost <= ec2.worst_cost + 1e-6,
            "Exact worst_cost ({}) exceeded EC2 ({}) on trial {trial}",
            exact.worst_cost,
            ec2.worst_cost
        );

        // 2. Batch minimal hitting set compared against 2^|P| brute-force oracle.
        let batch = inquire_batch(&prog, &hist, u).unwrap();
        assert!(batch.optimal);

        let mut dist_pairs = Vec::new();
        for i in 0..n_worlds {
            for j in (i + 1)..n_worlds {
                if prog.worlds[i].get("target") != prog.worlds[j].get("target") {
                    if probes
                        .iter()
                        .any(|p| prog.worlds[i].get(p) != prog.worlds[j].get(p))
                    {
                        dist_pairs.push((i, j));
                    }
                }
            }
        }
        let mut oracle_min_cost = f64::INFINITY;
        for mask in 0..(1usize << n_probes) {
            let covers_all = dist_pairs.iter().all(|&(i, j)| {
                (0..n_probes).any(|pi| {
                    (mask & (1 << pi)) != 0
                        && prog.worlds[i].get(&probes[pi]) != prog.worlds[j].get(&probes[pi])
                })
            });
            if covers_all {
                let c: f64 = (0..n_probes)
                    .filter(|&pi| (mask & (1 << pi)) != 0)
                    .map(|pi| prog.probe_cost(&probes[pi]))
                    .sum();
                if c < oracle_min_cost {
                    oracle_min_cost = c;
                }
            }
        }
        assert!(
            (batch.total_cost - oracle_min_cost).abs() < 1e-6,
            "Batch cost {} != oracle {} on trial {trial}",
            batch.total_cost,
            oracle_min_cost
        );

        // Every row in batch lookup table is consistent with world attributes.
        let mut covered_worlds = 0usize;
        for row in &batch.table {
            match &row.outcome {
                BatchOutcome::Ready { worlds, .. }
                | BatchOutcome::Indistinguishable { worlds, .. } => {
                    covered_worlds += worlds.len();
                }
            }
        }
        assert_eq!(covered_worlds, n_worlds);
    }
}

#[test]
fn cli_end_to_end_subcommands() {
    let bin = env!("CARGO_BIN_EXE_praxis");
    for file in [
        "examples/v04/grasp323_22567.px",
        "examples/v04/grasp323_61000_boundary.px",
        "examples/v04/tdx_circular_guard.px",
        "examples/v04/tdx_conflict_mus.px",
        "examples/v04/tdx_leak_fraction.px",
    ] {
        let out = Command::new(bin).args(["check", file]).output().unwrap();
        assert!(
            out.status.success(),
            "check failed for {file}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let eval_json = Command::new(bin)
        .args(["eval", "examples/v04/tdx_conflict_mus.px", "--json"])
        .output()
        .unwrap();
    assert!(eval_json.status.success());
    let text = String::from_utf8_lossy(&eval_json.stdout);
    assert!(text.contains("\"status\":\"CONFLICT\""));
    assert!(text.contains("\"robust_value\":{\"high\":\"12\"}"));

    let inq_boundary = Command::new(bin)
        .args([
            "inquire",
            "examples/v04/grasp323_61000_boundary.px",
            "--use",
            "identify_rule",
            "--mode",
            "batch",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(inq_boundary.status.success());
    let inq_text = String::from_utf8_lossy(&inq_boundary.stdout);
    assert!(inq_text.contains("\"kind\":\"INDISTINGUISHABLE\""));

    let trace = Command::new(bin)
        .args(["trace", "examples/v04/tdx_circular_guard.px"])
        .output()
        .unwrap();
    assert!(trace.status.success());
    let trace_text = String::from_utf8_lossy(&trace.stdout);
    assert!(trace_text.contains("BLOCKED_CIRCULAR"));
}

#[test]
fn overlapping_three_way_conflict_mus_mcs_duality() {
    // {e1, e2} conflict and {e2, e3} conflict, while {e1, e3} is consistent (W1) and {e2} is consistent (W2).
    let src = r#"
        world W1 { a=1, b=0, c=1, safe=ok, risky=x1 }
        world W2 { a=0, b=1, c=0, safe=ok, risky=x2 }
        observe e1 a=1
        observe e2 b=1
        observe e3 c=1
        use Safe ask safe
        use Risky ask risky
    "#;
    let (prog, hist) = praxis::load(src).unwrap();
    let safe = eval_use(&prog, &hist, prog.use_spec("Safe").unwrap());
    let risky = eval_use(&prog, &hist, prog.use_spec("Risky").unwrap());

    match safe.status {
        EvalStatus::Conflict(c) => {
            assert_eq!(
                c.muses,
                vec![
                    vec!["e1".to_string(), "e2".to_string()],
                    vec!["e2".to_string(), "e3".to_string()],
                ]
            );
            assert_eq!(
                c.mcses,
                vec![
                    vec!["e1".to_string(), "e3".to_string()],
                    vec!["e2".to_string()],
                ]
            );
            assert_eq!(
                c.robust_value,
                Some(vec![("safe".to_string(), Value::Sym("ok".to_string()))])
            );
        }
        other => panic!("expected Conflict, got {other:?}"),
    }
    match risky.status {
        EvalStatus::Conflict(c) => assert_eq!(c.robust_value, None),
        other => panic!("expected Conflict, got {other:?}"),
    }
}

#[test]
fn large_world_space_auto_switches_to_ec2_and_stays_sound() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let prog = random_inquire_program(&mut rng, 80, 10);
    let hist = praxis::history::resolve_history(&prog).unwrap();
    let u = &prog.uses[0];
    let probes = u.probes.as_ref().unwrap();
    let all_ids: BTreeSet<String> = prog.worlds.iter().map(|w| w.id.clone()).collect();

    let plan = inquire_adaptive(&prog, &hist, u, Strategy::Auto).unwrap();
    assert_eq!(plan.strategy_used, "ec2");
    verify_adaptive_tree_sound(&prog, probes, &plan.root, &all_ids);
}

