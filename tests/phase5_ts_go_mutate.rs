//! Phase 5 Wave 4B tests: first-class TypeScript/JavaScript and Go mutation support.
//!
//! Verifies pure-kernel deterministic mutant generation for `.ts`/`.tsx`/`.js`/`.jsx` and `.go`:
//! - Strict equality `===` <-> `!==` ROR mutations in TypeScript/JavaScript
//! - Backtick template literal (TS/JS) and raw string literal (Go) masking (zero string corruption)
//! - Test file (`*.test.ts`, `*_test.go`) & inline test block (`describe`/`it`/`test`, `func Test...`, `import (...)`) arid suppression
//! - Relational/logical/arithmetic/boolean/boundary operators in both TS/JS and Go

use praxis::mutate::{generate_mutants_pure, MutOperator, MutateConfig};
use std::collections::BTreeMap;

#[test]
fn typescript_js_strict_eq_template_masking_and_test_suppression() {
    let ts_src = r#"import type { User } from "./types";
export interface AuthResult { ok: boolean; }

export function checkAccess(role: string, retries: number, active: boolean): boolean {
    const banner = `role === "admin" && retries >= 0`;
    console.log("debug", role === "admin");
    if (role === "admin" && active === true && retries < 3) {
        return retries !== 0 ? true : false;
    }
    return false;
}

describe("inline test block must be arid-filtered", () => {
    it("should not mutate test assertions", () => {
        if (1 === 1 && true) { return; }
    });
});
"#;

    let mut files = BTreeMap::new();
    files.insert("src/auth.ts".to_string(), ts_src.as_bytes().to_vec());
    // Dedicated test file must be skipped entirely when arid_filter = true
    files.insert(
        "src/auth.test.ts".to_string(),
        b"export const x = (a === b && true);\n".to_vec(),
    );

    let cfg = MutateConfig {
        max_mutants: 32,
        max_per_line: 4,
        arid_filter: true,
        ..MutateConfig::default()
    };
    let (mutants, stats) = generate_mutants_pure(&files, &cfg);

    // 1. Must generate `===` -> `!==` and `!==` -> `===` ROR mutants in `src/auth.ts`
    assert!(
        mutants
            .iter()
            .any(|m| m.rel_path == "src/auth.ts"
                && m.operator == MutOperator::Ror
                && m.original == "==="
                && m.replacement == "!=="),
        "expected === -> !== ROR mutant in TypeScript, got: {:?}",
        mutants
            .iter()
            .map(|m| (&m.rel_path, m.line, &m.original, &m.replacement))
            .collect::<Vec<_>>()
    );
    assert!(
        mutants
            .iter()
            .any(|m| m.rel_path == "src/auth.ts"
                && m.operator == MutOperator::Ror
                && m.original == "!=="
                && m.replacement == "==="),
        "expected !== -> === ROR mutant in TypeScript"
    );

    // 2. Must NOT mutate inside template literal (line 5), console.log (line 6), or describe/it block (lines 13-17), or auth.test.ts
    for m in &mutants {
        assert_ne!(
            m.rel_path, "src/auth.test.ts",
            "arid_filter must skip *.test.ts test files"
        );
        assert_ne!(
            m.line, 5,
            "template literal backtick string on line 5 must never be mutated: {m:?}"
        );
        assert_ne!(
            m.line, 6,
            "console.log arid line 6 must never be mutated: {m:?}"
        );
        assert!(
            m.line < 13,
            "inline describe/it test block (lines >= 13) must be skipped: {m:?}"
        );
    }

    // 3. Must also support BCR (`true`/`false`), LCR (`&&`), and CBR (`0` <-> `1`) on TS
    assert!(mutants.iter().any(|m| m.operator == MutOperator::Lcr));
    assert!(mutants.iter().any(|m| m.operator == MutOperator::Bcr));
    assert!(mutants.iter().any(|m| m.operator == MutOperator::Cbr));
    assert!(stats.skipped_test_block_lines >= 5);
}

#[test]
fn go_raw_string_masking_test_suppression_and_operators() {
    let go_src = r#"package billing

import (
    "fmt"
    "log"
)

func ComputeFee(amount int, vip bool) int {
    rawQuery := `SELECT * FROM fees WHERE amount >= 100 && vip == true`
    fmt.Println(rawQuery)
    log.Printf("amount=%d", amount)
    if amount >= 100 && !vip {
        return amount + 5
    }
    if amount == 0 {
        return 0
    }
    return amount - 1
}

func TestComputeFeeInline(t *testing.T) {
    if ComputeFee(100, false) != 105 {
        t.Fatal("bad")
    }
}
"#;

    let mut files = BTreeMap::new();
    files.insert("billing/fee.go".to_string(), go_src.as_bytes().to_vec());
    files.insert(
        "billing/fee_test.go".to_string(),
        b"package billing\nfunc TestFoo() { if 1 == 1 && true {} }\n".to_vec(),
    );

    let cfg = MutateConfig {
        max_mutants: 32,
        max_per_line: 4,
        arid_filter: true,
        ..MutateConfig::default()
    };
    let (mutants, stats) = generate_mutants_pure(&files, &cfg);

    // 1. Must generate ROR (`>=`, `==`), LCR (`&&`), AOR (`+`, `-`), CBR (`0` <-> `1`) in billing/fee.go
    assert!(mutants.iter().any(|m| m.operator == MutOperator::Ror && m.original == ">="));
    assert!(mutants.iter().any(|m| m.operator == MutOperator::Lcr && m.original == "&&"));
    assert!(mutants.iter().any(|m| m.operator == MutOperator::Aor && m.original == "+"));
    assert!(mutants.iter().any(|m| m.operator == MutOperator::Cbr && m.original == "0"));

    // 2. Must NOT mutate raw backtick string (line 9), fmt.Println (10), log.Printf (11), import block (3-6), inline Test func (>=21), or *_test.go
    for m in &mutants {
        assert_ne!(
            m.rel_path, "billing/fee_test.go",
            "arid_filter must skip *_test.go files"
        );
        assert_ne!(m.line, 9, "Go raw backtick string on line 9 must not be mutated: {m:?}");
        assert_ne!(m.line, 10, "fmt.Println arid line must not be mutated: {m:?}");
        assert_ne!(m.line, 11, "log.Printf arid line must not be mutated: {m:?}");
        assert!(m.line < 21, "Go Test function block must be skipped: {m:?}");
    }
    assert!(stats.skipped_test_block_lines >= 5);
}
