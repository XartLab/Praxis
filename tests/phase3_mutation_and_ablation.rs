//! Phase 3 Integration Tests (I17–I22):
//! - I17: Automated clean-compiling mutation witness 6-invariant integrity
//! - I18: Strict `--require-mutation-witness` lane (`E_NO_MUTATION_WITNESS`) vs non-strict `COLLUDING_PROBE_UNCHECKED†`
//! - I19: Compile-time `PRAXIS_KERNEL_BUILD_ID` (`--version`, `.verdict.axioms`, `KERNEL_BUILD_DRIFT†`) + `EvidenceCalibration`
//! - I20: True round-trip `The Net` (`parse_handback_back` bijection) + `praxis-core --cross-check`
//! - I21: End-to-end `praxis observe --witness-mutate` on real multi-file Rust & Python projects (+ ablation flags & `replay --exec`)
//! - I22: Share-nothing parallel determinism `schedule_oracle` (`--jobs 1` vs `--jobs 4` byte-identical witness) + `observe --all --in-part`

use praxis::history::sha256_hex;
use praxis::ir::Outcome;
use praxis::obs::{
    compute_record_hash, compute_scope_sha256, parse_record_json, record_to_json,
    MutationWitnessMeta, ObservationRecord, GENESIS_HASH,
};
use praxis::praxis::{HonestTier, VerifyOptions};
use praxis::render::{parse_handback_back, render_handback_verified, verify_handback_net};
use praxis::trust::EvidenceCalibration;
use praxis::PRAXIS_KERNEL_BUILD_ID;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn praxis_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_praxis"))
}

fn praxis_core_bin() -> PathBuf {
    let p = praxis_bin();
    p.parent().unwrap().join("praxis-core")
}

fn make_temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "praxis_phase3_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

#[test]
fn i17_i18_i19_mutation_witness_integrity_strict_lane_and_build_drift() {
    let scope_bytes = b"pub fn fee(x: i64) -> i64 { if x >= 100 { x - 10 } else { x } }\n".to_vec();
    let mut scope_map = BTreeMap::new();
    scope_map.insert("src/fee.rs".to_string(), scope_bytes);
    let live_scope_sha = compute_scope_sha256(&scope_map);
    let cmd = "cargo test fee_test";
    let cmd_sha = sha256_hex(cmd.as_bytes());

    let make_obs_pair = |mw: Option<MutationWitnessMeta>,
                         instrument: &str,
                         build_id: &str|
     -> (Vec<ObservationRecord>, String, String) {
        let mut r0 = ObservationRecord {
            seq: 0,
            timestamp_s: 1_700_000_001,
            subject_id: "s_fee".to_string(),
            subject_kind: "cases".to_string(),
            instrument: "run".to_string(),
            situation_id: String::new(),
            rev: "r1".to_string(),
            command_sha256: cmd_sha.clone(),
            artifact_sha256: String::new(),
            scope_sha256: live_scope_sha.clone(),
            kernel_build_id: build_id.to_string(),
            slot: String::new(),
            env_mode: String::new(),
            vacuous_reason: String::new(),
            mutation_witness: None,
            exit_code: 0,
            outcome: Outcome::Green,
            stdout_sha256: sha256_hex(b"ok"),
            stderr_sha256: sha256_hex(b""),
            prev_hash: GENESIS_HASH.to_string(),
            record_hash: String::new(),
            hw_metrics: None,
            note: String::new(),
        };
        r0.record_hash = compute_record_hash(&r0);
        let h_green = r0.record_hash.clone();

        let mut r1 = ObservationRecord {
            seq: 1,
            timestamp_s: 1_700_000_002,
            subject_id: "s_fee".to_string(),
            subject_kind: "cases".to_string(),
            instrument: instrument.to_string(),
            situation_id: String::new(),
            rev: "r1".to_string(),
            command_sha256: cmd_sha.clone(),
            artifact_sha256: String::new(),
            scope_sha256: live_scope_sha.clone(),
            kernel_build_id: build_id.to_string(),
            slot: String::new(),
            env_mode: String::new(),
            vacuous_reason: String::new(),
            mutation_witness: mw,
            exit_code: 1,
            outcome: Outcome::Red,
            stdout_sha256: sha256_hex(b"fail"),
            stderr_sha256: sha256_hex(b""),
            prev_hash: h_green.clone(),
            record_hash: String::new(),
            hw_metrics: None,
            note: String::new(),
        };
        r1.record_hash = compute_record_hash(&r1);
        let h_red = r1.record_hash.clone();
        (vec![r0, r1], h_green, h_red)
    };

    let build_px = |h_green: &str, h_red: &str| {
        format!(
            r#"
tobe g_fee "满百减十计费规则在边界金额下始终准确" by=owner
relation r_fee "满一百元订单减免十元，未满一百元按原价计费" {{ under=g_fee, cancel="边界金额减免金额算错", source="owner-req" }}
subject s_fee {{ kind=cases, run="{cmd}", scope="src/fee.rs" }}
claim c_fee for r_fee {{ modality=cases, subject=s_fee, outcome=green, rev="r1", obs_hash="{h_green}", seen_red="{h_red}" }}
"#
        )
    };

    // 1. Valid clean-compiling mutation witness -> passes strict `--require-mutation-witness` and upgrades SHELL_CORRESPONDENCE to `Measured`.
    let valid_mw = MutationWitnessMeta {
        engine: "praxis-mutate-5op-v1".to_string(),
        operator: "ROR".to_string(),
        target_file: "src/fee.rs".to_string(),
        line: 1,
        mutated_scope_sha256: sha256_hex(b"mutated_src_fee"),
        tested: 4,
        killed: 3,
        survived: 1,
        compile_errors: 0,
        timeouts: 0,
        diff_base: String::new(),
    };
    let (obs_ok, hg, hr) = make_obs_pair(Some(valid_mw.clone()), "mutation_witness", PRAXIS_KERNEL_BUILD_ID);
    let mut opts = VerifyOptions::default();
    opts.scope_snapshots.insert("s_fee".to_string(), scope_map.clone());
    opts.obs_log = Some(obs_ok);
    opts.require_obs_log = true;
    opts.require_seen_red = true;
    opts.require_mutation_witness = true;

    let (_p, _h, rep_ok) = praxis::load_and_verify_pure(&build_px(&hg, &hr), &opts).unwrap();
    assert!(rep_ok.is_valid(), "violations={:?}", rep_ok.hard_violations);
    assert!(rep_ok.clean);
    assert_eq!(rep_ok.relations[0].honest_tier, HonestTier::VerifiedHeld);
    assert!(rep_ok
        .numbered_assumptions
        .iter()
        .any(|a| a.category == "SHELL_CORRESPONDENCE" && a.calibration == EvidenceCalibration::Measured));
    assert!(!rep_ok.axioms.iter().any(|a| a.category == "KERNEL_BUILD_DRIFT"));
    assert!(!rep_ok
        .axioms
        .iter()
        .any(|a| a.category == "COLLUDING_PROBE_UNCHECKED"));
    let axioms_view = rep_ok.to_verdict_axioms();
    assert_eq!(axioms_view.kernel_build_id, PRAXIS_KERNEL_BUILD_ID);

    // 2. I17: `killed == 0` -> MUST fail with `E_INVALID_MUTATION_WITNESS`.
    let mut bad_zero = valid_mw.clone();
    bad_zero.killed = 0;
    bad_zero.survived = 4;
    let (obs_zero, hg0, hr0) = make_obs_pair(Some(bad_zero), "mutation_witness", PRAXIS_KERNEL_BUILD_ID);
    let mut opts_zero = opts.clone();
    opts_zero.obs_log = Some(obs_zero);
    let (_, _, rep_zero) = praxis::load_and_verify_pure(&build_px(&hg0, &hr0), &opts_zero).unwrap();
    assert!(!rep_zero.is_valid());
    assert!(rep_zero
        .hard_violations
        .iter()
        .any(|v| v.code == "E_INVALID_MUTATION_WITNESS"));

    // 3. I17: `mutated_scope_sha256 == scope_sha256` (no actual code change) -> MUST fail with `E_INVALID_MUTATION_WITNESS`.
    let mut bad_same = valid_mw.clone();
    bad_same.mutated_scope_sha256 = live_scope_sha.clone();
    let (obs_same, hgs, hrs) = make_obs_pair(Some(bad_same), "mutation_witness", PRAXIS_KERNEL_BUILD_ID);
    let mut opts_same = opts.clone();
    opts_same.obs_log = Some(obs_same);
    let (_, _, rep_same) = praxis::load_and_verify_pure(&build_px(&hgs, &hrs), &opts_same).unwrap();
    assert!(!rep_same.is_valid());
    assert!(rep_same
        .hard_violations
        .iter()
        .any(|v| v.code == "E_INVALID_MUTATION_WITNESS"));

    // 4. I17: `killed > tested` -> MUST fail with `E_INVALID_MUTATION_WITNESS`.
    let mut bad_over = valid_mw.clone();
    bad_over.killed = 5;
    bad_over.tested = 4;
    let (obs_over, hgo, hro) = make_obs_pair(Some(bad_over), "mutation_witness", PRAXIS_KERNEL_BUILD_ID);
    let mut opts_over = opts.clone();
    opts_over.obs_log = Some(obs_over);
    let (_, _, rep_over) = praxis::load_and_verify_pure(&build_px(&hgo, &hro), &opts_over).unwrap();
    assert!(!rep_over.is_valid());
    assert!(rep_over
        .hard_violations
        .iter()
        .any(|v| v.code == "E_INVALID_MUTATION_WITNESS"));

    // 5. I18: Manual `probe_fail` rejected under `--require-mutation-witness` (`E_NO_MUTATION_WITNESS`),
    //    and allowed with `COLLUDING_PROBE_UNCHECKED†` disclosure under non-strict mode.
    let (obs_probe, hgp, hrp) = make_obs_pair(None, "probe_fail", PRAXIS_KERNEL_BUILD_ID);
    let mut opts_strict = opts.clone();
    opts_strict.obs_log = Some(obs_probe.clone());
    opts_strict.require_mutation_witness = true;
    let (_, _, rep_strict) = praxis::load_and_verify_pure(&build_px(&hgp, &hrp), &opts_strict).unwrap();
    assert!(!rep_strict.is_valid());
    assert!(rep_strict
        .hard_violations
        .iter()
        .any(|v| v.code == "E_NO_MUTATION_WITNESS"));

    let mut opts_nonstrict = opts_strict.clone();
    opts_nonstrict.require_mutation_witness = false;
    let (_, _, rep_nonstrict) =
        praxis::load_and_verify_pure(&build_px(&hgp, &hrp), &opts_nonstrict).unwrap();
    assert!(rep_nonstrict.is_valid());
    assert!(rep_nonstrict
        .numbered_assumptions
        .iter()
        .any(|a| a.category == "COLLUDING_PROBE_UNCHECKED"));

    // 6. I19: `KERNEL_BUILD_DRIFT†` emitted when obs record was signed by a different kernel build ID.
    let (obs_drift, hgd, hrd) = make_obs_pair(Some(valid_mw), "mutation_witness", "deadbeef00001111");
    let mut opts_drift = opts.clone();
    opts_drift.obs_log = Some(obs_drift);
    let (_, _, rep_drift) = praxis::load_and_verify_pure(&build_px(&hgd, &hrd), &opts_drift).unwrap();
    assert!(rep_drift.is_valid());
    assert!(rep_drift
        .numbered_assumptions
        .iter()
        .any(|a| a.category == "KERNEL_BUILD_DRIFT" && a.calibration == EvidenceCalibration::MachineChecked));
}

#[test]
fn i20_true_round_trip_the_net_and_version_build_id() {
    let src = r#"
tobe g_net "退款流程状态与历史故障均透明呈现" by=owner
relation r_held "普通订单退款按原金额退回" { under=g_net, cancel="退款金额与原支付金额不符", source="owner-req" }
relation r_gap "异常风控订单需人工复核" { under=g_net, cancel="异常风控订单被自动放行", source="owner-req" }
subject s_ok { kind=cases, run="cargo test refund_ok" }
claim c_ok for r_held { modality=cases, subject=s_ok, outcome=green, rev="r1" }
broke b_old on r_held "历史版本曾发生重复退款"
claim c_ok2 for r_held { modality=cases, subject=s_ok, outcome=green, rev="r2" }
claim c_gap for r_gap { modality=sorry, verdict=sorry, detail="风控规则待定" }
"#;
    let (prog, hist, report) = praxis::load_and_verify_pure(src, &VerifyOptions::default()).unwrap();
    assert!(report.is_valid());
    let (rendered, net) = render_handback_verified(&prog, &hist, &report, false);
    assert!(net.ok && !net.incomplete, "mismatches={:?}", net.mismatches);

    // Round-trip parser recovers structured counts and boundary note.
    let parsed = parse_handback_back(&rendered).expect("valid rendered handback must parse back");
    assert_eq!(parsed.held_items.len(), 1);
    assert_eq!(parsed.attention_items.len(), 1);
    assert!(parsed.boundary_note.is_some());

    // Tamper 1: Drop the historical `broke` disclosure -> Net MUST catch `E_THE_NET_LOSSY`.
    let no_broke = rendered.replace("；历史曾破损（历史版本曾发生重复退款），之后已有新核验覆盖", "");
    assert_ne!(no_broke, rendered, "expected rendered handback to contain historical broke clause");
    let net_no_broke = verify_handback_net(&prog, &report, &no_broke);
    assert!(net_no_broke.incomplete);
    assert!(net_no_broke
        .mismatches
        .iter()
        .any(|m| m.contains("E_THE_NET_LOSSY") && m.contains("historical broke")));

    // Tamper 2: Drop the mandatory boundary disclosure line -> Net MUST catch `E_THE_NET_LOSSY`.
    let no_boundary: String = rendered
        .lines()
        .filter(|l| !l.trim_start().starts_with("边界提醒："))
        .collect::<Vec<_>>()
        .join("\n");
    let net_no_boundary = verify_handback_net(&prog, &report, &no_boundary);
    assert!(net_no_boundary.incomplete);
    assert!(net_no_boundary
        .mismatches
        .iter()
        .any(|m| m.contains("E_THE_NET_LOSSY") && m.contains("boundary disclosure")));

    // Check `--version` on both `praxis` and `praxis-core` embeds `PRAXIS_KERNEL_BUILD_ID`.
    for bin in [praxis_bin(), praxis_core_bin()] {
        let out = Command::new(&bin).arg("--version").output().unwrap();
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(PRAXIS_KERNEL_BUILD_ID),
            "binary {:?} --version missing kernel build ID: {stdout}",
            bin
        );
    }
}

#[test]
fn i21_i22_end_to_end_witness_mutate_python_and_schedule_oracle_and_in_part() {
    let dir = make_temp_dir("py_mutate_parallel");

    // Multi-file Python project with genuine arithmetic/relational/logical/boolean/boundary logic.
    write_file(
        &dir.join("pkg/pricing.py"),
        r#"# Discount and fee pricing module
def calc_total(amount, is_vip):
    if amount <= 0:
        return 0
    if is_vip and amount >= 100:
        discount = 20
    elif amount >= 200:
        discount = 10
    else:
        discount = 0
    fee = 5 if amount < 50 else 0
    return amount - discount + fee
"#,
    );

    write_file(
        &dir.join("pkg/test_genuine.py"),
        r#"from pricing import calc_total

def run_tests():
    assert calc_total(0, False) == 0
    assert calc_total(-10, True) == 0
    assert calc_total(100, True) == 80
    assert calc_total(100, False) == 100
    assert calc_total(200, False) == 190
    assert calc_total(30, False) == 35
    assert calc_total(50, False) == 50

if __name__ == "__main__":
    run_tests()
"#,
    );

    write_file(
        &dir.join("pkg/test_vacuous.py"),
        r#"# Vacuous / colluding test: always exits 0 without testing pricing logic!
assert True
"#,
    );

    let px_path = dir.join("pricing.px");
    write_file(
        &px_path,
        r#"tobe g_price "计价模块对会员满减、普通满减与小额运费的计算准确" by=owner

relation r_genuine "正常金额、会员满减与小额运费计算结果符合预期" { under=g_price, cancel="计价金额与规则不符", source="owner-req" }
relation r_vacuous "空壳断言测试不应通过严格变异目击门槛" { under=g_price, cancel="空壳断言未能发现计价错误", source="owner-req" }

subject s_genuine {
    kind=cases,
    run="python3 pkg/test_genuine.py",
    scope="pkg/pricing.py"
}

subject s_vacuous {
    kind=cases,
    run="python3 pkg/test_vacuous.py",
    scope="pkg/pricing.py"
}

claim c_genuine for r_genuine { modality=cases, subject=s_genuine, outcome=green, rev="v1" }
claim c_vacuous for r_vacuous { modality=cases, subject=s_vacuous, outcome=green, rev="v1" }
"#,
    );

    // 1. Run normal `observe` (green) + `--witness-mutate --jobs 1` on `s_genuine`.
    let log_j1 = dir.join("j1.obs.jsonl");
    let out_j1_green = Command::new(praxis_bin())
        .current_dir(&dir)
        .args([
            "observe",
            "pricing.px",
            "--subject",
            "s_genuine",
            "--rev",
            "v1",
            "--log",
            log_j1.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out_j1_green.status.success(),
        "j1 green failed: stderr={}",
        String::from_utf8_lossy(&out_j1_green.stderr)
    );
    let out_j1 = Command::new(praxis_bin())
        .current_dir(&dir)
        .args([
            "observe",
            "pricing.px",
            "--subject",
            "s_genuine",
            "--rev",
            "v1",
            "--witness-mutate",
            "--max-mutants",
            "8",
            "--seed",
            "42",
            "--jobs",
            "1",
            "--log",
            log_j1.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out_j1.status.success(),
        "j1 failed: stdout={}\nstderr={}",
        String::from_utf8_lossy(&out_j1.stdout),
        String::from_utf8_lossy(&out_j1.stderr)
    );

    // 2. Run normal `observe` (green) + `--witness-mutate --jobs 4` on `s_genuine` -> `schedule_oracle` MUST match `--jobs 1`!
    let log_j4 = dir.join("j4.obs.jsonl");
    let out_j4_green = Command::new(praxis_bin())
        .current_dir(&dir)
        .args([
            "observe",
            "pricing.px",
            "--subject",
            "s_genuine",
            "--rev",
            "v1",
            "--log",
            log_j4.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out_j4_green.status.success());
    let out_j4 = Command::new(praxis_bin())
        .current_dir(&dir)
        .args([
            "observe",
            "pricing.px",
            "--subject",
            "s_genuine",
            "--rev",
            "v1",
            "--witness-mutate",
            "--max-mutants",
            "8",
            "--seed",
            "42",
            "--jobs",
            "4",
            "--log",
            log_j4.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out_j4.status.success(),
        "j4 failed: stdout={}\nstderr={}",
        String::from_utf8_lossy(&out_j4.stdout),
        String::from_utf8_lossy(&out_j4.stderr)
    );

    let recs_j1: Vec<ObservationRecord> = fs::read_to_string(&log_j1)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| parse_record_json(l).unwrap())
        .collect();
    let recs_j4: Vec<ObservationRecord> = fs::read_to_string(&log_j4)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| parse_record_json(l).unwrap())
        .collect();
    assert_eq!(recs_j1.len(), 2, "expected green + mutation_witness records");
    assert_eq!(recs_j4.len(), 2);

    let mw1 = recs_j1[1].mutation_witness.as_ref().expect("j1 missing mutation_witness");
    let mw4 = recs_j4[1].mutation_witness.as_ref().expect("j4 missing mutation_witness");
    assert!(mw1.killed >= 1, "genuine Python test must kill >=1 clean-compiling mutant");
    // Schedule oracle: deterministic fields across `--jobs 1` and `--jobs 4` must be bit-identical!
    assert_eq!(mw1, mw4, "schedule_oracle mismatch between --jobs 1 and --jobs 4!");
    assert_eq!(recs_j1[1].scope_sha256, recs_j4[1].scope_sha256);
    assert_eq!(recs_j1[1].command_sha256, recs_j4[1].command_sha256);
    assert_eq!(recs_j1[1].kernel_build_id, PRAXIS_KERNEL_BUILD_ID);

    // 3. Run `--witness-mutate` on vacuous test `s_vacuous` -> MUST kill 0 mutants and exit non-zero (fail closed)!
    let log_vac = dir.join("vac.obs.jsonl");
    let out_vac = Command::new(praxis_bin())
        .current_dir(&dir)
        .args([
            "observe",
            "pricing.px",
            "--subject",
            "s_vacuous",
            "--rev",
            "v1",
            "--witness-mutate",
            "--max-mutants",
            "6",
            "--seed",
            "42",
            "--jobs",
            "2",
            "--log",
            log_vac.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !out_vac.status.success(),
        "vacuous test MUST fail --witness-mutate (killed == 0)!"
    );

    // 4. Write a clean single-relation `.px` bound to the `j1` green + mutation_witness hashes,
    //    and verify BOTH `praxis verify --require-obs --require-mutation-witness` AND
    //    `praxis-core --require-obs --require-mutation-witness --cross-check` AND `praxis replay --exec`.
    let verified_px = dir.join("verified.px");
    write_file(
        &verified_px,
        &format!(
            r#"tobe g_price "计价模块对会员满减、普通满减与小额运费的计算准确" by=owner
relation r_genuine "正常金额、会员满减与小额运费计算结果符合预期" {{ under=g_price, cancel="计价金额与规则不符", source="owner-req" }}
subject s_genuine {{ kind=cases, run="python3 pkg/test_genuine.py", scope="pkg/pricing.py" }}
claim c_genuine for r_genuine {{ modality=cases, subject=s_genuine, outcome=green, rev="v1", obs_hash="{}", seen_red="{}" }}
"#,
            recs_j1[0].record_hash, recs_j1[1].record_hash
        ),
    );
    // Copy j1 log to verified.px.obs.jsonl
    fs::copy(&log_j1, dir.join("verified.px.obs.jsonl")).unwrap();

    let v_out = Command::new(praxis_bin())
        .current_dir(&dir)
        .args([
            "check",
            "verified.px",
            "--log",
            "verified.px.obs.jsonl",
            "--require-obs-log",
            "--require-seen-red",
            "--require-mutation-witness",
        ])
        .output()
        .unwrap();
    assert!(
        v_out.status.success(),
        "praxis check failed: stdout={}\nstderr={}",
        String::from_utf8_lossy(&v_out.stdout),
        String::from_utf8_lossy(&v_out.stderr)
    );

    let core_out = Command::new(praxis_core_bin())
        .current_dir(&dir)
        .args([
            "verified.px",
            "--log",
            "verified.px.obs.jsonl",
            "--require-obs-log",
            "--require-seen-red",
            "--require-mutation-witness",
            "--cross-check",
        ])
        .output()
        .unwrap();
    assert!(
        core_out.status.success(),
        "praxis-core --cross-check failed (code {:?}): stdout={}\nstderr={}",
        core_out.status.code(),
        String::from_utf8_lossy(&core_out.stdout),
        String::from_utf8_lossy(&core_out.stderr)
    );

    let replay_out = Command::new(praxis_bin())
        .current_dir(&dir)
        .args([
            "replay",
            "verified.px",
            "--log",
            "verified.px.obs.jsonl",
            "--exec",
        ])
        .output()
        .unwrap();
    assert!(
        replay_out.status.success(),
        "praxis replay --exec failed: stdout={}\nstderr={}",
        String::from_utf8_lossy(&replay_out.stdout),
        String::from_utf8_lossy(&replay_out.stderr)
    );

    // 5. Test `observe --all --in-part` non-avalanche mode: one broken subject (`s_bad`) and one good (`s_genuine`).
    let batch_px = dir.join("batch.px");
    write_file(
        &batch_px,
        r#"tobe g_b "批量核验容错测试" by=owner
relation r_a "正常规则" { under=g_b, cancel="正常规则失败", source="owner-req" }
relation r_b "故障规则" { under=g_b, cancel="故障规则失败", source="owner-req" }
subject s_a { kind=cases, run="python3 pkg/test_genuine.py", scope="pkg/pricing.py" }
subject s_b { kind=cases, run="python3 -c 'import sys; sys.exit(1)'", scope="pkg/pricing.py" }
claim c_a for r_a { modality=cases, subject=s_a, outcome=green, rev="v1" }
claim c_b for r_b { modality=cases, subject=s_b, outcome=red, rev="v1" }
"#,
    );
    let batch_log = dir.join("batch.obs.jsonl");
    let out_in_part = Command::new(praxis_bin())
        .current_dir(&dir)
        .args([
            "observe",
            "batch.px",
            "--all",
            "--in-part",
            "--rev",
            "v1",
            "--log",
            batch_log.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    // Both s_a (green) and s_b (red) MUST be recorded even though s_b failed (non-avalanche).
    let batch_recs: Vec<ObservationRecord> = fs::read_to_string(&batch_log)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| parse_record_json(l).unwrap())
        .collect();
    assert_eq!(
        batch_recs.len(),
        2,
        "observe --all --in-part must record both subjects without avalanche abort; stderr={}",
        String::from_utf8_lossy(&out_in_part.stderr)
    );
    assert_eq!(batch_recs[0].subject_id, "s_a");
    assert_eq!(batch_recs[0].outcome, Outcome::Green);
    assert_eq!(batch_recs[1].subject_id, "s_b");
    assert_eq!(batch_recs[1].outcome, Outcome::Red);

    // 6. Test ablation flags (`--ops ROR --no-arid --no-compile-gate`) run cleanly.
    let log_ab = dir.join("ablation_flag.obs.jsonl");
    let out_ab = Command::new(praxis_bin())
        .current_dir(&dir)
        .args([
            "observe",
            "pricing.px",
            "--subject",
            "s_genuine",
            "--rev",
            "v1",
            "--witness-mutate",
            "--ops",
            "ROR",
            "--no-arid",
            "--no-compile-gate",
            "--max-mutants",
            "4",
            "--seed",
            "7",
            "--jobs",
            "2",
            "--log",
            log_ab.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out_ab.status.success(),
        "ablation flags run failed: stderr={}",
        String::from_utf8_lossy(&out_ab.stderr)
    );
    let ab_recs: Vec<ObservationRecord> = fs::read_to_string(&log_ab)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| parse_record_json(l).unwrap())
        .collect();
    assert_eq!(ab_recs.len(), 1);
    assert_eq!(
        ab_recs[0].mutation_witness.as_ref().unwrap().operator,
        "ROR"
    );

    // Clean up temp directory.
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn i21_end_to_end_witness_mutate_real_rust_project() {
    let dir = make_temp_dir("rust_mutate");
    // Standalone tiny Rust source compiled directly with `rustc --test` (fast, zero network, offline).
    write_file(
        &dir.join("src/clamp.rs"),
        r#"pub fn clamp_score(x: i32, lo: i32, hi: i32) -> i32 {
    if x < lo {
        return lo;
    }
    if x > hi {
        return hi;
    }
    x
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_clamp_bounds() {
        assert_eq!(clamp_score(-5, 0, 100), 0);
        assert_eq!(clamp_score(0, 0, 100), 0);
        assert_eq!(clamp_score(50, 0, 100), 50);
        assert_eq!(clamp_score(100, 0, 100), 100);
        assert_eq!(clamp_score(150, 0, 100), 100);
    }
}
"#,
    );

    write_file(
        &dir.join("clamp.px"),
        r#"tobe g_clamp "分数截断函数在上下边界内外返回合法值" by=owner
relation r_clamp "输入分数超出区间时截断至上下边界，区间内原样返回" { under=g_clamp, cancel="分数截断超出合法区间", source="owner-req" }
subject s_clamp {
    kind=cases,
    run="rustc --test src/clamp.rs -o ./clamp_test_bin && ./clamp_test_bin",
    scope="src/clamp.rs"
}
claim c_clamp for r_clamp { modality=cases, subject=s_clamp, outcome=green, rev="r1" }
"#,
    );

    let log_rs = dir.join("rust.obs.jsonl");
    let out = Command::new(praxis_bin())
        .current_dir(&dir)
        .args([
            "observe",
            "clamp.px",
            "--subject",
            "s_clamp",
            "--rev",
            "r1",
            "--witness-mutate",
            "--build-cmd",
            "rustc --test src/clamp.rs -o ./clamp_test_bin",
            "--max-mutants",
            "6",
            "--seed",
            "1",
            "--jobs",
            "2",
            "--log",
            log_rs.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "rust witness-mutate failed: stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let recs: Vec<ObservationRecord> = fs::read_to_string(&log_rs)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| parse_record_json(l).unwrap())
        .collect();
    assert_eq!(recs.len(), 1);
    let mw = recs[0].mutation_witness.as_ref().unwrap();
    assert!(mw.killed >= 1, "Rust test must kill >=1 clean-compiling mutant");
    assert_eq!(mw.compile_errors, 0, "clean-compiling gate must produce 0 compile errors on valid ROR/CBR mutants");
    // Ensure original file on disk is completely untouched (share-nothing worktree isolation).
    let on_disk = fs::read_to_string(dir.join("src/clamp.rs")).unwrap();
    assert!(on_disk.contains("if x < lo") && on_disk.contains("if x > hi"));

    // Verify record_to_json preserves legacy byte compatibility when optional fields are absent.
    let legacy = ObservationRecord {
        seq: 0,
        timestamp_s: 1,
        subject_id: "s".to_string(),
        subject_kind: "cases".to_string(),
        instrument: "run".to_string(),
        situation_id: String::new(),
        rev: "r1".to_string(),
        command_sha256: sha256_hex(b"cmd"),
        artifact_sha256: String::new(),
        scope_sha256: String::new(),
        kernel_build_id: String::new(),
        slot: String::new(),
        env_mode: String::new(),
        vacuous_reason: String::new(),
        mutation_witness: None,
        exit_code: 0,
        outcome: Outcome::Green,
        stdout_sha256: sha256_hex(b""),
        stderr_sha256: sha256_hex(b""),
        prev_hash: GENESIS_HASH.to_string(),
        record_hash: String::new(),
            hw_metrics: None,
        note: String::new(),
    };
    let legacy_json = record_to_json(&legacy);
    assert!(!legacy_json.contains("kernel_build_id"));
    assert!(!legacy_json.contains("mut_engine"));
    assert!(!legacy_json.contains("\"slot\""));
    assert!(!legacy_json.contains("\"env_mode\""));
    assert!(!legacy_json.contains("\"vacuous_reason\""));

    let _ = fs::remove_dir_all(&dir);
}
