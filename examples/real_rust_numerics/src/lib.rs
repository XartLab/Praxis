#![forbid(unsafe_code)]

//! Pure-Rust zero-dependency numerical kernels for Praxis Stage D verification:
//! 1. Single-pass Online Softmax (`f32`) compared against a two-pass `f64` reference oracle.
//! 2. Scaled Dot-Product Attention (`f32` with online softmax) compared against `f64` oracle.
//! 3. Deliberate naive-softmax overflow path (`naive_softmax_f32`) for `probe_fail` / red-team
//!    `E_NUMERICAL_NAN_INF` verification.

/// Deterministic 64-bit FNV-1a-based digest over IEEE-754 f32 bit patterns (hex string).
pub fn f32_slice_digest_hex(values: &[f32]) -> String {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x8422_2325_cbf2_9ce4;
    for (idx, &v) in values.iter().enumerate() {
        let bits = v.to_bits() as u64;
        h1 ^= bits.wrapping_add((idx as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        h1 = h1.wrapping_mul(0x0000_0100_0000_01b3);
        h2 ^= bits.rotate_left(17) ^ h1;
        h2 = h2.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h1:016x}{h2:016x}")
}

/// Deterministic LCG pseudo-random generator (zero external crates).
pub struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self
            .state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.state
    }

    /// Uniform f32 in `[lo, hi]`.
    pub fn next_f32(&mut self, lo: f32, hi: f32) -> f32 {
        let u = ((self.next_u64() >> 40) as f32) / ((1u32 << 24) as f32);
        lo + u * (hi - lo)
    }
}

/// Numerically-stable Online Softmax (Milakov & Gimelshein 2018) in `f32`.
/// Maintains running maximum `m` and rescaled normalizer `d` in a single pass before normalization.
pub fn online_softmax_f32(logits: &[f32]) -> Vec<f32> {
    if logits.is_empty() {
        return Vec::new();
    }
    // @px-label:start online_softmax_core
    let mut m = f32::NEG_INFINITY;
    let mut d = 0.0_f32;
    for &x in logits {
        let m_new = if x > m { x } else { m };
        if m.is_finite() {
            d = d * (m - m_new).exp() + (x - m_new).exp();
        } else {
            d = (x - m_new).exp();
        }
        m = m_new;
    }
    logits.iter().map(|&x| (x - m).exp() / d).collect()
    // @px-label:end online_softmax_core
}

/// Naive unshifted softmax in `f32`: deliberately overflows to `inf`/`NaN` for logits > 88.7.
/// Used to verify Praxis `probe_fail` and `E_NUMERICAL_NAN_INF` fail-closed guards.
pub fn naive_softmax_f32(logits: &[f32]) -> Vec<f32> {
    if logits.is_empty() {
        return Vec::new();
    }
    let exps: Vec<f32> = logits.iter().map(|&x| x.exp()).collect();
    let sum: f32 = exps.iter().copied().sum();
    exps.into_iter().map(|e| e / sum).collect()
}

/// High-precision `f64` shifted softmax reference oracle.
pub fn reference_softmax_f64(logits: &[f32]) -> Vec<f64> {
    if logits.is_empty() {
        return Vec::new();
    }
    let max_val = logits
        .iter()
        .map(|&x| x as f64)
        .fold(f64::NEG_INFINITY, f64::max);
    let exps: Vec<f64> = logits.iter().map(|&x| ((x as f64) - max_val).exp()).collect();
    let sum: f64 = exps.iter().copied().sum();
    exps.into_iter().map(|e| e / sum).collect()
}

/// Scaled Dot-Product Attention (`f32`) using Online Softmax per query row:
/// `Q`: `[seq_q, d_k]`, `K`: `[seq_k, d_k]`, `V`: `[seq_k, d_v]` -> `Out`: `[seq_q, d_v]`.
pub fn scaled_dot_product_attention_f32(
    q: &[f32],
    k: &[f32],
    v: &[f32],
    seq_q: usize,
    seq_k: usize,
    d_k: usize,
    d_v: usize,
) -> Vec<f32> {
    assert_eq!(q.len(), seq_q * d_k);
    assert_eq!(k.len(), seq_k * d_k);
    assert_eq!(v.len(), seq_k * d_v);

    let inv_sqrt_dk = 1.0_f32 / (d_k as f32).sqrt();
    let mut out = vec![0.0_f32; seq_q * d_v];
    let mut scores = vec![0.0_f32; seq_k];

    for i in 0..seq_q {
        let q_row = &q[i * d_k..(i + 1) * d_k];
        for j in 0..seq_k {
            let k_row = &k[j * d_k..(j + 1) * d_k];
            let mut dot = 0.0_f32;
            for t in 0..d_k {
                dot += q_row[t] * k_row[t];
            }
            scores[j] = dot * inv_sqrt_dk;
        }
        let weights = online_softmax_f32(&scores);
        let out_row = &mut out[i * d_v..(i + 1) * d_v];
        for j in 0..seq_k {
            let w = weights[j];
            let v_row = &v[j * d_v..(j + 1) * d_v];
            for c in 0..d_v {
                out_row[c] += w * v_row[c];
            }
        }
    }
    out
}

/// High-precision `f64` reference oracle for Scaled Dot-Product Attention.
pub fn reference_attention_f64(
    q: &[f32],
    k: &[f32],
    v: &[f32],
    seq_q: usize,
    seq_k: usize,
    d_k: usize,
    d_v: usize,
) -> Vec<f64> {
    assert_eq!(q.len(), seq_q * d_k);
    assert_eq!(k.len(), seq_k * d_k);
    assert_eq!(v.len(), seq_k * d_v);

    let inv_sqrt_dk = 1.0_f64 / (d_k as f64).sqrt();
    let mut out = vec![0.0_f64; seq_q * d_v];
    let mut scores = vec![0.0_f64; seq_k];

    for i in 0..seq_q {
        let q_row = &q[i * d_k..(i + 1) * d_k];
        for j in 0..seq_k {
            let k_row = &k[j * d_k..(j + 1) * d_k];
            let mut dot = 0.0_f64;
            for t in 0..d_k {
                dot += (q_row[t] as f64) * (k_row[t] as f64);
            }
            scores[j] = dot * inv_sqrt_dk;
        }
        let max_s = scores.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        let exps: Vec<f64> = scores.iter().map(|&s| (s - max_s).exp()).collect();
        let denom: f64 = exps.iter().copied().sum();
        let out_row = &mut out[i * d_v..(i + 1) * d_v];
        for j in 0..seq_k {
            let w = exps[j] / denom;
            let v_row = &v[j * d_v..(j + 1) * d_v];
            for c in 0..d_v {
                out_row[c] += w * (v_row[c] as f64);
            }
        }
    }
    out
}

/// Numerical verification summary comparing `f32` outputs against `f64` oracle.
#[derive(Debug, Clone)]
pub struct NumericalAudit {
    pub max_abs_err: f64,
    pub max_rel_err: f64,
    pub nan_count: usize,
    pub inf_count: usize,
    pub output_digest: String,
    pub elements: usize,
}

pub fn compare_f32_vs_f64(actual: &[f32], reference: &[f64]) -> NumericalAudit {
    assert_eq!(actual.len(), reference.len());
    let mut max_abs_err = 0.0_f64;
    let mut max_rel_err = 0.0_f64;
    let mut nan_count = 0usize;
    let mut inf_count = 0usize;
    for (&a, &r) in actual.iter().zip(reference.iter()) {
        if a.is_nan() {
            nan_count += 1;
            continue;
        }
        if a.is_infinite() {
            inf_count += 1;
            continue;
        }
        let abs_e = ((a as f64) - r).abs();
        if abs_e > max_abs_err {
            max_abs_err = abs_e;
        }
        let denom = r.abs().max(1e-6);
        let rel_e = abs_e / denom;
        if rel_e > max_rel_err {
            max_rel_err = rel_e;
        }
    }
    NumericalAudit {
        max_abs_err,
        max_rel_err,
        nan_count,
        inf_count,
        output_digest: f32_slice_digest_hex(actual),
        elements: actual.len(),
    }
}

pub fn run_softmax_benchmark(use_naive_bug: bool) -> NumericalAudit {
    let cases: Vec<Vec<f32>> = vec![
        vec![-1000.0, -500.0, 0.0, 500.0, 500.5, 499.2],
        vec![120.0, 120.25, 119.75, 118.5, 115.0],
        vec![-3.0, -1.5, 0.0, 1.5, 3.0, 2.25, -0.75, 0.5],
        {
            let mut rng = DeterministicRng::new(2026_0501);
            (0..64).map(|_| rng.next_f32(-40.0, 40.0)).collect()
        },
    ];
    let mut all_act = Vec::new();
    let mut all_ref = Vec::new();
    for c in &cases {
        let act = if use_naive_bug {
            naive_softmax_f32(c)
        } else {
            online_softmax_f32(c)
        };
        let rf = reference_softmax_f64(c);
        all_act.extend_from_slice(&act);
        all_ref.extend_from_slice(&rf);
    }
    compare_f32_vs_f64(&all_act, &all_ref)
}

pub fn run_attention_benchmark() -> NumericalAudit {
    let seq_q = 16;
    let seq_k = 32;
    let d_k = 16;
    let d_v = 16;
    let mut rng = DeterministicRng::new(0x5EED_A77E_0001);
    let q: Vec<f32> = (0..seq_q * d_k).map(|_| rng.next_f32(-2.0, 2.0)).collect();
    let k: Vec<f32> = (0..seq_k * d_k).map(|_| rng.next_f32(-2.0, 2.0)).collect();
    let v: Vec<f32> = (0..seq_k * d_v).map(|_| rng.next_f32(-1.5, 1.5)).collect();

    let act = scaled_dot_product_attention_f32(&q, &k, &v, seq_q, seq_k, d_k, d_v);
    let rf = reference_attention_f64(&q, &k, &v, seq_q, seq_k, d_k, d_v);
    compare_f32_vs_f64(&act, &rf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn online_softmax_handles_extreme_logits_within_tolerance() {
        let audit = run_softmax_benchmark(false);
        assert_eq!(audit.nan_count, 0);
        assert_eq!(audit.inf_count, 0);
        assert!(
            audit.max_abs_err <= 1e-5,
            "max_abs_err {} exceeded 1e-5",
            audit.max_abs_err
        );
        assert!(
            audit.max_rel_err <= 1e-4,
            "max_rel_err {} exceeded 1e-4",
            audit.max_rel_err
        );
    }

    #[test]
    fn naive_softmax_overflows_on_extreme_logits() {
        let audit = run_softmax_benchmark(true);
        assert!(audit.nan_count > 0, "naive softmax must exhibit NaN on extreme logits");
    }

    #[test]
    fn attention_matches_f64_oracle_and_is_bit_deterministic() {
        let a1 = run_attention_benchmark();
        let a2 = run_attention_benchmark();
        assert_eq!(a1.nan_count, 0);
        assert_eq!(a1.inf_count, 0);
        assert!(
            a1.max_abs_err <= 1e-5,
            "attention max_abs_err {} exceeded 1e-5",
            a1.max_abs_err
        );
        assert!(
            a1.max_rel_err <= 1e-3,
            "attention max_rel_err {} exceeded 1e-3",
            a1.max_rel_err
        );
        assert_eq!(a1.output_digest, a2.output_digest);
    }
}
