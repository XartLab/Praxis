//! Relocated algebraic-law property tests for `praxis-tools` (`mutate`, `vet`, `render::The Net`),
//! keeping `praxis-core` strictly isolated from `praxis-tools` with zero lost test coverage.

use praxis_kernel::history::resolve_history;
use praxis_kernel::praxis::{verify_praxis_pure, VerifyOptions};
use praxis_tools::mutate::{
    generate_mutants_pure, parse_unified_diff_changed_lines, MutOperator, MutateConfig,
};
use praxis_tools::render::render_handback_verified;
use praxis_tools::vet::vet_program_pure;
use std::collections::{BTreeMap, BTreeSet};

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

#[test]
fn algebraic_law_the_net_roundtrip_bijection_100_cases() {
    let mut rng = Rng::new(0x5052_4158_4953_0007);
    let mut checked = 0usize;
    for i in 0..100 {
        let n_rels = 1 + rng.usize(4);
        let mut px = String::from("tobe g_main \"保障核心业务结算与退款规则按预期成立\" by=owner\n\n");
        for r in 0..n_rels {
            px.push_str(&format!(
                "relation r{r} \"第{r}项结算约束在当前版本成立\" {{ under=g_main, cancel=\"规则失效\", source=\"owner-req\" }}\n"
            ));
            px.push_str(&format!(
                "subject s{r} {{ kind=cases, run=\"cargo test --offline t{r}\", scope=\"src/m{r}.rs\" }}\n"
            ));
            if rng.bool(3, 4) {
                px.push_str(&format!(
                    "claim c{r} for r{r} {{ modality=cases, subject=s{r}, outcome=green, rev=\"r{i}\" }}\n"
                ));
            }
        }
        let (prog, hist) = praxis_kernel::load(&px).expect("valid generated px");
        let report = verify_praxis_pure(&prog, &hist, &VerifyOptions::default());
        if report.is_valid() {
            let (_rendered, net) = render_handback_verified(&prog, &hist, &report, false);
            assert!(
                net.ok && !net.incomplete,
                "case {i}: valid report failed round-trip The Net: {:?}",
                net.mismatches
            );
            checked += 1;
        }
    }
    assert!(
        checked >= 50,
        "expected >= 50 verified Net round-trip cases, got {checked}"
    );
}

#[test]
fn algebraic_law_mutation_engine_determinism_250_cases() {
    let mut rng = Rng::new(0xA700_0503_DEAD_BEEF);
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

        assert_eq!(m1, m2);
        assert_eq!(s1, s2);
        assert!(!m1.is_empty(), "expected non-empty mutants for snippet {i}");
        assert!(m1.len() <= cfg.max_mutants);
        let hashes: BTreeSet<&str> = m1.iter().map(|c| c.mutated_file_sha256.as_str()).collect();
        assert_eq!(hashes.len(), m1.len(), "clone deduplication invariant violated");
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
fn algebraic_law_phase4_diff_parser_and_vet_300_cases() {
    let mut rng = Rng::new(0x5048_3400_CAFE_BABE);

    // 1. Unified diff parser & changed-lines filter laws (150 cases).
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
        assert!(
            !lines.contains(&del_start)
                || (del_start >= start1 && del_start < start1 + len1)
        );
    }

    // 2. `vet_program_pure` partition & churn-ordering laws (150 cases).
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
        assert_eq!(
            v1.covered_source_files + v1.uncovered_files.len(),
            v1.total_source_files
        );
        assert!(v1.scope_coverage_pct <= 100);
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
