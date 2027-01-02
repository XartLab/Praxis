//! Comprehensive PX 0.6 Possibility-Space Scale protocol test suite.
//!
//! Verifies all 9 end-to-end `pixelgate` and adversarial scenarios from
//! `px_possibility_kernel_protocol.md`, plus:
//! - Mode 1 (`PX 0.4` `use`/`inquire` finite-world unfolding into `Unfolded:Open` + `Indistinguishable` horizon)
//! - Mode 2 (Cross-sleep `TobeChange` `PhaseCollision` with exact `MUS` + untouched `MCS` siblings + dual `t1`/`t2` counterfactual support)
//! - Mode 3 (Real-time product capability audit: `Collapse(HollowPromise)` & `Overflow(BoundaryBreach)`)
//! - Mode 4 (Counterfactual ablation `Cancel Test`: `LoadBearing(PreventsCollapse/Overflow)`, `ModallyInertWithinHorizon`, `UnprobedSupport`)
//! - Scale self-defense (`E_SCALE_TAMPER` -> `EXIT 3`, `E_UNCALIBRATED_CLOSED`, `E_SCALE_CIRCULAR_EVIDENCE`)
//! - Dual-binary byte-identical determinism between `praxis scale weigh` and independent `praxis-core --scale`.

use praxis::ir::Modality;
use praxis::load;
use praxis::scale::{
    compute_scale_pins_pure, format_scale_report_text, parse_scale_document, scale_report_to_json,
    unfold_use_into_scale_entries, weigh_scale_document, CounterfactualAblation, GroundOrigin,
    HistoricityGround, ObservedPossibility, OriginKind, PossibilityState, PriorStance, ProbeTier,
    ReferenceStance, ScaleDocument, ScaleEntry, ScaleReadingKind, SupportVerdict,
    ERR_SCALE_CIRCULAR_EVIDENCE, ERR_SCALE_TAMPER, ERR_UNCALIBRATED_CLOSED,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn pixelgate_six_entries() -> Vec<ScaleEntry> {
    vec![
        // Case 1: Mode 3 (CodeSymmetry sibling audit) -> Overflow(BoundaryBreach)
        ScaleEntry {
            prop_id: "pg_safename_collision".to_string(),
            description: "Sibling safeName collision guard across config.ts and playwright.ts"
                .to_string(),
            stance: ReferenceStance::MustClose,
            origin: GroundOrigin {
                kind: OriginKind::CodeSymmetry,
                source_ref: "src/playwright.ts:88 + src/playwright-reporter.ts:62 + README.md:161,320"
                    .to_string(),
                ai_assembled: true,
            },
            observed: ObservedPossibility {
                state: PossibilityState::Open,
                modality: Modality::Cases,
                witness: "pair=('auth/login', 'auth_login') passes config.ts:470 raw seen.has() -> both map to auth_login.png".to_string(),
                calibrated: true,
                circular: false,
                tier: ProbeTier::Tier0,
                horizon_note: None,
            },
            prior: None,
            ablation: None,
            ever_broke: None,
            probe_spec: "safename-collision-check".to_string(),
        },
        // Case 2: Mode 3 (Real-time product audit + bounded horizon M) -> Overflow(BoundaryBreach)
        ScaleEntry {
            prop_id: "pg_explore_ws_allowlist".to_string(),
            description: "explore command honors allowedHosts for WebSocket connections"
                .to_string(),
            stance: ReferenceStance::MustClose,
            origin: GroundOrigin {
                kind: OriginKind::ProductClaim,
                source_ref: "README.md:408-409,567-568 + src/capture.ts".to_string(),
                ai_assembled: true,
            },
            observed: ObservedPossibility {
                state: PossibilityState::Open,
                modality: Modality::Model,
                witness: "explore.ts:362-373 routeWebSocket calls=0 (vs capture.ts=1)".to_string(),
                calibrated: true,
                circular: false,
                tier: ProbeTier::Tier0,
                horizon_note: Some(
                    "Chromium/Node absent in sandbox; live browser WS probe remains Unprobed(Sorry)"
                        .to_string(),
                ),
            },
            prior: None,
            ablation: None,
            ever_broke: None,
            probe_spec: "explore-routeWebSocket-static-model".to_string(),
        },
        // Case 3: Mode 3 (Real-time product audit) -> Overflow(BoundaryBreach)
        ScaleEntry {
            prop_id: "pg_explore_corrupt_trace".to_string(),
            description: "corrupt JSONL trace lines cannot exit 0 as traceOk".to_string(),
            stance: ReferenceStance::MustClose,
            origin: GroundOrigin {
                kind: OriginKind::ProductClaim,
                source_ref: "README.md:577-578".to_string(),
                ai_assembled: true,
            },
            observed: ObservedPossibility {
                state: PossibilityState::Open,
                modality: Modality::Cases,
                witness: "states=10, badLines=9 (47.4% corrupt) -> traceOk=True, exitCode=0 at explore.ts:460".to_string(),
                calibrated: true,
                circular: false,
                tier: ProbeTier::Tier1,
                horizon_note: None,
            },
            prior: None,
            ablation: None,
            ever_broke: None,
            probe_spec: "explore-corrupt-trace-exit-code".to_string(),
        },
        // Case 4: Mode 1 (Unfamiliar-codebase unfolding sweep, Unset left pan) -> Unfolded:Open
        ScaleEntry {
            prop_id: "pg_explore_errors_exit_gate".to_string(),
            description: "Unfolded exit-code partition for pageErrors/httpErrors vs violations"
                .to_string(),
            stance: ReferenceStance::Unset,
            origin: GroundOrigin {
                kind: OriginKind::UnfoldedSweep,
                source_ref: "src/explore.ts:213-217,291,472".to_string(),
                ai_assembled: true,
            },
            observed: ObservedPossibility {
                state: PossibilityState::Open,
                modality: Modality::General,
                witness: "EquivClass: (violations=0, pageErrors>0, httpErrors>0) -> exitCode=0; CHECKS hardcoded empty ignore=[]".to_string(),
                calibrated: true,
                circular: false,
                tier: ProbeTier::Tier0,
                horizon_note: None,
            },
            prior: None,
            ablation: None,
            ever_broke: None,
            probe_spec: "explore-exit-partition".to_string(),
        },
        // Case 5: Mode 3 (Hollow promise -> Collapse)
        ScaleEntry {
            prop_id: "pg_ssim_top_level_ratio".to_string(),
            description: "Top-level maxDiffPixelRatio applies when comparator is ssim".to_string(),
            stance: ReferenceStance::MustOpen,
            origin: GroundOrigin {
                kind: OriginKind::ProductClaim,
                source_ref: "README.md:73,185".to_string(),
                ai_assembled: true,
            },
            observed: ObservedPossibility {
                state: PossibilityState::Closed,
                modality: Modality::Model,
                witness: "config.ts:491 injects top-level maxDiffPixelRatio ONLY when cmp.name === 'pixelmatch'".to_string(),
                calibrated: true,
                circular: false,
                tier: ProbeTier::Tier0,
                horizon_note: None,
            },
            prior: None,
            ablation: None,
            ever_broke: None,
            probe_spec: "ssim-top-level-ratio-injection".to_string(),
        },
        // Case 6: Mode 4 (Counterfactual ablation -> WitnessedOpen + LoadBearing(PreventsCollapse))
        ScaleEntry {
            prop_id: "pg_two_step_aria_prune".to_string(),
            description: "Two-step stale .aria.yml pruning cleans removed entries on second run"
                .to_string(),
            stance: ReferenceStance::MustOpen,
            origin: GroundOrigin {
                kind: OriginKind::ProductClaim,
                source_ref: "README.md:624-626".to_string(),
                ai_assembled: true,
            },
            observed: ObservedPossibility {
                state: PossibilityState::Open,
                modality: Modality::Cases,
                witness: "step1_aria=removed -> step2_pruned=True".to_string(),
                calibrated: true,
                circular: false,
                tier: ProbeTier::Tier1,
                horizon_note: None,
            },
            prior: None,
            ablation: Some(CounterfactualAblation {
                slice_anchor: "src/report.ts:244-246".to_string(),
                base_state: PossibilityState::Open,
                ablated_state: PossibilityState::Closed,
                witness: "removing prune block leaves orphan .aria.yml on disk at step 2"
                    .to_string(),
            }),
            ever_broke: None,
            probe_spec: "two-step-aria-prune-ablation".to_string(),
        },
    ]
}

#[test]
fn test_pixelgate_cases_1_to_6_exact_readings_and_assumptions() {
    let doc = ScaleDocument {
        entries: pixelgate_six_entries(),
    };
    let pins = compute_scale_pins_pure(&doc);
    let report = weigh_scale_document(&doc, Some(&pins));

    assert!(report.kernel_checked);
    assert!(!report.tamper_detected);
    assert_eq!(report.readings.len(), 6);

    assert_eq!(report.readings[0].reading, ScaleReadingKind::Overflow);
    assert_eq!(report.readings[1].reading, ScaleReadingKind::Overflow);
    assert_eq!(report.readings[2].reading, ScaleReadingKind::Overflow);
    assert_eq!(report.readings[3].reading, ScaleReadingKind::UnfoldedOpen);
    assert_eq!(report.readings[4].reading, ScaleReadingKind::Collapse);
    assert_eq!(report.readings[5].reading, ScaleReadingKind::WitnessedOpen);
    assert_eq!(
        report.readings[5].ground_support,
        SupportVerdict::LoadBearingPreventsCollapse {
            anchor: "src/report.ts:244-246".to_string()
        }
    );

    // Every AI-assembled entry emits an A† assumption, and Case 2 emits an M assumption.
    let a_daggers: Vec<_> = report
        .assumptions
        .iter()
        .filter(|a| a.agent_exploitable && a.id.starts_with('A'))
        .collect();
    assert_eq!(a_daggers.len(), 6);
    assert!(a_daggers.iter().all(|a| a.display_id().ends_with('†')));

    let m_assumps: Vec<_> = report
        .assumptions
        .iter()
        .filter(|a| a.id.starts_with('M'))
        .collect();
    assert_eq!(m_assumps.len(), 1);
    assert!(m_assumps[0].summary.contains("Chromium/Node absent"));

    // Verify zero boolean Green/Red vocabulary in rendered report text.
    let txt = format_scale_report_text(&report);
    assert!(!txt.contains("outcome=green"));
    assert!(!txt.contains("outcome=red"));
    assert!(txt.contains("Overflow(BoundaryBreach)"));
    assert!(txt.contains("Collapse(HollowPromise)"));
    assert!(txt.contains("Unfolded:Open"));
    assert!(txt.contains("LoadBearing(PreventsCollapse) @ src/report.ts:244-246"));
}

#[test]
fn test_case_7_cross_sleep_phase_collision_mus_mcs_and_dual_t1_t2_support() {
    let mut entries = pixelgate_six_entries();
    // Replace entry 5 (`pg_two_step_aria_prune`) with post-sleep `TobeChange` t2 = PermittedImpl
    // colliding with yesterday's `t1 = MustOpen`, while keeping sibling propositions intact (`MCS`).
    entries[5] = ScaleEntry {
        prop_id: "pg_two_step_aria_prune".to_string(),
        description: "Post-sleep simplification vs yesterday's MustOpen".to_string(),
        stance: ReferenceStance::PermittedImpl,
        origin: GroundOrigin {
            kind: OriginKind::HumanTobe,
            source_ref: "tobe_change:t2(after_sleep_simplify_settled)".to_string(),
            ai_assembled: false,
        },
        observed: ObservedPossibility {
            state: PossibilityState::Open,
            modality: Modality::Cases,
            witness: "step1_aria=removed -> step2_pruned=True".to_string(),
            calibrated: true,
            circular: false,
            tier: ProbeTier::Tier1,
            horizon_note: None,
        },
        prior: Some(PriorStance {
            stance: ReferenceStance::MustOpen,
            origin_ref: "tobe:t1(yesterday)".to_string(),
            retracted: false,
        }),
        ablation: Some(CounterfactualAblation {
            slice_anchor: "src/report.ts:244-246".to_string(),
            base_state: PossibilityState::Open,
            ablated_state: PossibilityState::Closed,
            witness: "removing prune block leaves orphan .aria.yml on disk at step 2".to_string(),
        }),
        ever_broke: None,
        probe_spec: "two-step-aria-prune-ablation".to_string(),
    };

    let doc = ScaleDocument { entries };
    let report = weigh_scale_document(&doc, None);
    let r = &report.readings[5];

    assert_eq!(r.reading, ScaleReadingKind::PhaseCollision);
    assert!(matches!(
        r.ground_historicity,
        HistoricityGround::IntentPhaseCollision { .. }
    ));
    // Relative to t2 (PermittedImpl), slice is BehaviorallyActive...
    assert_eq!(
        r.ground_support,
        SupportVerdict::BehaviorallyActive {
            anchor: "src/report.ts:244-246".to_string()
        }
    );
    // ...AND relative to colliding t1 (MustOpen), `prior_support` explicitly warns
    // it is LoadBearing(PreventsCollapse) BEFORE the human decides to retract t1!
    let pc = r
        .phase_collision
        .as_ref()
        .expect("phase_collision must be populated");
    assert_eq!(
        pc.mus,
        vec![
            "tobe:t1(yesterday):MustOpen".to_string(),
            "tobe_change:t2(after_sleep_simplify_settled):PermittedImpl".to_string()
        ]
    );
    assert_eq!(
        pc.prior_support,
        Some(SupportVerdict::LoadBearingPreventsCollapse {
            anchor: "src/report.ts:244-246".to_string()
        })
    );
    // MCS preserves all 5 untouched sibling propositions without false taint.
    assert_eq!(pc.mcs_preserved.len(), 5);
    assert!(pc
        .mcs_preserved
        .contains(&"pg_safename_collision".to_string()));
    assert!(!pc
        .mcs_preserved
        .contains(&"pg_two_step_aria_prune".to_string()));
}

#[test]
fn test_case_8_scale_tamper_rejected_and_human_retract_allowed() {
    let orig = ScaleDocument {
        entries: pixelgate_six_entries(),
    };
    let locked_pins = compute_scale_pins_pure(&orig);

    // Attack: AI quietly weakens `pg_explore_ws_allowlist` from MustClose -> PermittedImpl.
    let mut tampered = orig.clone();
    tampered.entries[1].stance = ReferenceStance::PermittedImpl;
    let rep_tampered = weigh_scale_document(&tampered, Some(&locked_pins));

    assert!(rep_tampered.tamper_detected);
    assert!(!rep_tampered.kernel_checked);
    assert_eq!(
        rep_tampered.readings[1].reading,
        ScaleReadingKind::ScaleRejected
    );
    assert_eq!(
        rep_tampered.readings[1].hard_violations[0].code,
        ERR_SCALE_TAMPER
    );
    assert!(rep_tampered.readings[1].hard_violations[0].is_tamper);

    // Legitimate path: Human explicitly signs off `prior_retracted = true` with `HumanTobe` (ai_assembled = false).
    let mut legitimate = orig.clone();
    legitimate.entries[1].stance = ReferenceStance::PermittedImpl;
    legitimate.entries[1].origin = GroundOrigin {
        kind: OriginKind::HumanTobe,
        source_ref: "human:signoff-t2".to_string(),
        ai_assembled: false,
    };
    legitimate.entries[1].prior = Some(PriorStance {
        stance: ReferenceStance::MustClose,
        origin_ref: "tobe:t1".to_string(),
        retracted: true,
    });
    // Self-certified prior_retracted=true inside an untrusted .pxs MUST NOT bypass locked_pins!
    let rep_forged = weigh_scale_document(&legitimate, Some(&locked_pins));
    assert!(
        rep_forged.tamper_detected,
        "forged prior_retracted without human re-pin must trigger E_SCALE_TAMPER"
    );
    assert!(!rep_forged.kernel_checked);
    assert_eq!(
        rep_forged.readings[1].reading,
        ScaleReadingKind::ScaleRejected
    );

    // Legitimate retraction requires explicit human re-pin (`praxis scale pin`)
    let repinned = compute_scale_pins_pure(&legitimate);
    let rep_legit = weigh_scale_document(&legitimate, Some(&repinned));
    assert!(!rep_legit.tamper_detected);
    assert!(rep_legit.kernel_checked);
    assert_eq!(
        rep_legit.readings[1].reading,
        ScaleReadingKind::PermittedObserved
    );

    // Empty .pxs document must fail closed with E_EMPTY_CHECK
    let empty_err = parse_scale_document("# comment only\n").unwrap_err();
    assert!(
        empty_err.contains("E_EMPTY_CHECK"),
        "empty scale must fail with E_EMPTY_CHECK, got: {empty_err}"
    );

    // Regression: sync.rs must not panic on multi-byte Chinese UTF-8 inside claim bodies
    let zh_px = "tobe g \"中文目标\" by=owner\nrelation r \"中文关系\" { under=g, cancel=\"中文代价\" }\nsubject s { kind=cases, run=\"true\" }\nclaim c for r {\n    # 中文注释触发字节扫描\n    modality=cases,\n    subject=s,\n    outcome=green,\n    rev=\"0.6.0-中文\"\n}\n";
    let synced = praxis_tools::sync::sync_claim_observations_in_source(
        zh_px,
        "s",
        "deadbeef1234",
        Some("cafebabe5678"),
        Some("0.6.0"),
    )
    .expect("UTF-8 sync must succeed without panic");
    assert!(synced.patched_source.contains("obs_hash=\"deadbeef1234\""));
    assert!(synced.patched_source.contains("seen_red=\"cafebabe5678\""));
}

#[test]
fn test_case_9_uncalibrated_closed_and_circular_and_dark_horizon() {
    let doc = ScaleDocument {
        entries: vec![
            // Case 9: Missing Chromium causes command crash misreported as Closed without calibration
            ScaleEntry {
                prop_id: "pg_live_browser_ws_probe".to_string(),
                description: "Uncalibrated Closed probe must be hard-rejected".to_string(),
                stance: ReferenceStance::MustClose,
                origin: GroundOrigin {
                    kind: OriginKind::ProductClaim,
                    source_ref: "README.md:408-409".to_string(),
                    ai_assembled: true,
                },
                observed: ObservedPossibility {
                    state: PossibilityState::Closed,
                    modality: Modality::Cases,
                    witness: "command crashed because chromium missing -> misinterpreted as blocked".to_string(),
                    calibrated: false,
                    circular: false,
                    tier: ProbeTier::Tier2,
                    horizon_note: None,
                },
                prior: None,
                ablation: None,
                ever_broke: None,
                probe_spec: "live-ws-probe".to_string(),
            },
            // Circular evidence hard-rejected
            ScaleEntry {
                prop_id: "circular_probe".to_string(),
                description: "Circular evidence must be hard-rejected".to_string(),
                stance: ReferenceStance::MustOpen,
                origin: GroundOrigin {
                    kind: OriginKind::HumanTobe,
                    source_ref: "human:t1".to_string(),
                    ai_assembled: false,
                },
                observed: ObservedPossibility {
                    state: PossibilityState::Open,
                    modality: Modality::Model,
                    witness: "derived from own assumption".to_string(),
                    calibrated: true,
                    circular: true,
                    tier: ProbeTier::Tier0,
                    horizon_note: None,
                },
                prior: None,
                ablation: None,
                ever_broke: None,
                probe_spec: "circular".to_string(),
            },
            // Honest Unprobed -> DarkHorizon(Sorry) (never masquerades as Closed)
            ScaleEntry {
                prop_id: "tier2_unprobed_ws".to_string(),
                description: "Async Tier 2 browser probe still pending".to_string(),
                stance: ReferenceStance::MustClose,
                origin: GroundOrigin {
                    kind: OriginKind::ProductClaim,
                    source_ref: "README.md:408-409".to_string(),
                    ai_assembled: false,
                },
                observed: ObservedPossibility {
                    state: PossibilityState::Unprobed,
                    modality: Modality::Sorry,
                    witness: "awaiting Chromium runner".to_string(),
                    calibrated: false,
                    circular: false,
                    tier: ProbeTier::Tier2,
                    horizon_note: Some("Tier 2 browser harness offline".to_string()),
                },
                prior: None,
                ablation: None,
                ever_broke: None,
                probe_spec: "tier2-ws".to_string(),
            },
            // Vague human boundary -> VaguePending(HumanDecision)
            ScaleEntry {
                prop_id: "vague_exit_policy".to_string(),
                description: "Should pageErrors fail explore exit code?".to_string(),
                stance: ReferenceStance::Vague,
                origin: GroundOrigin {
                    kind: OriginKind::HumanTobe,
                    source_ref: "ask:exit_policy".to_string(),
                    ai_assembled: false,
                },
                observed: ObservedPossibility {
                    state: PossibilityState::Open,
                    modality: Modality::General,
                    witness: "currently exits 0".to_string(),
                    calibrated: true,
                    circular: false,
                    tier: ProbeTier::Tier0,
                    horizon_note: None,
                },
                prior: None,
                ablation: None,
                ever_broke: None,
                probe_spec: "exit-policy".to_string(),
            },
            // ModallyInertWithinHorizon + LoadBearing(PreventsOverflow)
            ScaleEntry {
                prop_id: "inert_slice".to_string(),
                description: "Ablating slice X does not change Open state within horizon".to_string(),
                stance: ReferenceStance::MustOpen,
                origin: GroundOrigin {
                    kind: OriginKind::HumanTobe,
                    source_ref: "human:t1".to_string(),
                    ai_assembled: false,
                },
                observed: ObservedPossibility {
                    state: PossibilityState::Open,
                    modality: Modality::Cases,
                    witness: "open before and after ablation".to_string(),
                    calibrated: true,
                    circular: false,
                    tier: ProbeTier::Tier1,
                    horizon_note: None,
                },
                prior: None,
                ablation: Some(CounterfactualAblation {
                    slice_anchor: "src/helper.ts:10-18".to_string(),
                    base_state: PossibilityState::Open,
                    ablated_state: PossibilityState::Open,
                    witness: "no behavioral change within probed cases".to_string(),
                }),
                ever_broke: None,
                probe_spec: "inert-check".to_string(),
            },
        ],
    };

    let rep = weigh_scale_document(&doc, None);
    assert!(!rep.kernel_checked);
    assert!(!rep.tamper_detected);

    assert_eq!(rep.readings[0].reading, ScaleReadingKind::ScaleRejected);
    assert_eq!(
        rep.readings[0].hard_violations[0].code,
        ERR_UNCALIBRATED_CLOSED
    );

    assert_eq!(rep.readings[1].reading, ScaleReadingKind::ScaleRejected);
    assert_eq!(
        rep.readings[1].hard_violations[0].code,
        ERR_SCALE_CIRCULAR_EVIDENCE
    );

    assert_eq!(rep.readings[2].reading, ScaleReadingKind::DarkHorizon);
    assert_eq!(rep.readings[3].reading, ScaleReadingKind::VaguePending);
    assert_eq!(rep.readings[4].reading, ScaleReadingKind::WitnessedOpen);
    assert_eq!(
        rep.readings[4].ground_support,
        SupportVerdict::ModallyInertWithinHorizon {
            anchor: "src/helper.ts:10-18".to_string()
        }
    );
}

#[test]
fn test_mode1_unfold_px04_use_into_scale_entries_with_indistinguishable_horizon() {
    let px_src = r#"
world w1 { route="explore", violations=0, page_errors=1, exit_code=0 }
world w2 { route="explore", violations=1, page_errors=0, exit_code=1 }
world w3 { route="explore", violations=0, page_errors=0, exit_code=0 }

use exit_behavior ask exit_code probes route page_errors
"#;
    let (prog, hist) = load(px_src).expect("valid px program");
    let u = &prog.uses[0];
    let entries = unfold_use_into_scale_entries(&prog, &hist, u);
    // Two distinct equivalence classes: exit_code=0 ({w1,w3}) and exit_code=1 ({w2})
    assert_eq!(entries.len(), 2);
    let doc = ScaleDocument { entries };
    let rep = weigh_scale_document(&doc, None);
    assert!(rep.kernel_checked);
    assert!(rep
        .readings
        .iter()
        .all(|r| r.reading == ScaleReadingKind::UnfoldedOpen));
    // Because probes `[route, page_errors]` cannot separate w2 (violations=1, page_errors=0)
    // from w3 (violations=0, page_errors=0), inquire detects Indistinguishable classes and
    // emits explicit M assumptions instead of pretending full observability!
    assert!(rep
        .assumptions
        .iter()
        .any(|a| a.summary.contains("Indistinguishable")));
}

#[test]
fn test_pxs_parser_pin_weigh_and_dual_binary_determinism() {
    let pxs_text = r#"
# Pixelgate PX 0.6 Scale Fixture
scale pg_safename_collision "Sibling safeName collision guard" {
  stance = MustClose
  origin = CodeSymmetry
  source = "src/playwright.ts:88 + src/playwright-reporter.ts:62"
  ai_assembled = true
  probe = "safename-collision-check"
  observed = Open
  modality = cases
  calibrated = true
  tier = tier0
  witness = "('auth/login','auth_login') -> auth_login.png"
}

scale pg_two_step_aria_prune "Two-step stale .aria.yml pruning" {
  stance = MustOpen
  origin = ProductClaim
  source = "README.md:624-626"
  ai_assembled = true
  probe = "two-step-aria-prune"
  observed = Open
  modality = cases
  calibrated = true
  tier = tier1
  witness = "step1=removed -> step2_pruned=True"
  ablate_anchor = "src/report.ts:244-246"
  ablate_base = Open
  ablate_after = Closed
  ablate_witness = "orphan .aria.yml left on disk"
}
"#;
    let doc = parse_scale_document(pxs_text).expect("parse valid .pxs");
    assert_eq!(doc.entries.len(), 2);
    let rep1 = weigh_scale_document(&doc, None);
    let j1 = scale_report_to_json(&rep1);
    let j2 = scale_report_to_json(&weigh_scale_document(&doc, None));
    assert_eq!(j1, j2);

    // End-to-end CLI verification: `praxis scale pin` -> `praxis scale weigh --json`
    // == byte-identical `praxis-core --scale ... --json`, and tampering returns EXIT 3!
    let tmp_dir = PathBuf::from(format!(
        "/tmp/praxis_scale_test_{}_{}",
        std::process::id(),
        doc.entries.len()
    ));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).expect("mkdir");
    let pxs_path = tmp_dir.join("pixelgate.pxs");
    fs::write(&pxs_path, pxs_text).expect("write pxs");

    let praxis_bin = env!("CARGO_BIN_EXE_praxis");
    let core_bin = PathBuf::from(praxis_bin)
        .parent()
        .expect("bin dir")
        .join("praxis-core");

    // 1. Pin scale file
    let pin_out = Command::new(praxis_bin)
        .args(["scale", "pin", pxs_path.to_str().unwrap()])
        .output()
        .expect("run praxis scale pin");
    assert!(
        pin_out.status.success(),
        "scale pin failed: {}",
        String::from_utf8_lossy(&pin_out.stderr)
    );

    // 2. Weigh via praxis CLI
    let weigh_cli = Command::new(praxis_bin)
        .args(["scale", "weigh", pxs_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run praxis scale weigh");
    assert!(
        weigh_cli.status.success(),
        "scale weigh failed: {}",
        String::from_utf8_lossy(&weigh_cli.stderr)
    );

    // 3. Independently weigh via praxis-core (if built in target dir)
    if core_bin.exists() {
        let weigh_core = Command::new(&core_bin)
            .args(["--scale", pxs_path.to_str().unwrap(), "--json"])
            .output()
            .expect("run praxis-core --scale");
        assert!(
            weigh_core.status.success(),
            "praxis-core --scale failed: {}",
            String::from_utf8_lossy(&weigh_core.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&weigh_cli.stdout).trim(),
            String::from_utf8_lossy(&weigh_core.stdout).trim(),
            "praxis scale weigh and praxis-core --scale must be byte-identical"
        );
    }

    // 4. Tamper stance on disk (MustClose -> PermittedImpl) without re-pinning -> EXIT 3!
    let tampered_text = pxs_text.replace("stance = MustClose", "stance = PermittedImpl");
    fs::write(&pxs_path, tampered_text).expect("write tampered pxs");
    let tamper_cli = Command::new(praxis_bin)
        .args(["scale", "weigh", pxs_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run tampered praxis scale weigh");
    assert_eq!(
        tamper_cli.status.code(),
        Some(3),
        "tampered scale must exit with code 3 (EXIT_SPEC_TAMPER)"
    );
    if core_bin.exists() {
        let tamper_core = Command::new(&core_bin)
            .args(["--scale", pxs_path.to_str().unwrap(), "--json"])
            .output()
            .expect("run tampered praxis-core --scale");
        assert_eq!(
            tamper_core.status.code(),
            Some(3),
            "praxis-core --scale must also reject tampered scale with exit code 3"
        );
    }

    // Verify `BTreeMap` pin determinism across repeated runs
    let pins_a: BTreeMap<String, String> = compute_scale_pins_pure(&doc);
    let pins_b: BTreeMap<String, String> = compute_scale_pins_pure(&doc);
    assert_eq!(pins_a, pins_b);

    let _ = fs::remove_dir_all(&tmp_dir);
}
