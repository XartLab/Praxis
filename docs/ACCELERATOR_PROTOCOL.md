# Praxis Pluggable Accelerator Protocol (`praxis-accel-v1`)

> **Trusted Computing Base (TCB) Rule (AnTT `advice/` separation):**
> Accelerators — whether the built-in zero-dependency pure-Rust multi-threaded `u64` bitset engine (`--accel native`) or an external Rust CUDA / PTX / WGPU GPU binary (`--accel <path-to-bin>`) — are **100% untrusted advice**.
>
> Every result returned by an accelerator MUST pass deterministic verification against `praxis-kernel` (`verify_eval_proposal`). Any mismatch in `status`, `surviving_worlds`, or `class_count` fails closed immediately with **`E_ACCEL_VERIFY_MISMATCH`**.

## 1. Why Out-of-Process JSONL IPC?

`praxis` keeps its core workspace strictly at:
- **0 external crates** (`Cargo.lock` locked to `praxis`, `praxis-core`, `praxis-kernel`)
- **`#![forbid(unsafe_code)]`**
- **< 15s offline cold build**

By defining a minimal, versioned stdin/stdout JSONL protocol (`praxis-accel-v1`), GPU engineers can build independent pure-Rust CUDA (`cudarc` / PTX), ROCm, or WebGPU (`wgpu`) accelerator binaries in a separate crate and plug them directly into `praxis eval`, `praxis inquire`, or `praxis check` via `--accel /path/to/my-gpu-accel` without introducing a single third-party crate or `unsafe` block into Praxis's TCB.

## 2. Wire Format (One JSON Object Per Line)

### Request (`praxis` → accelerator `stdin`)

```json
{"protocol":"praxis-accel-v1","op":"eval_use","use_name":"u_route","ask":["route"],"worlds":[{"id":"w1","attrs":{"route":"fast","err":"0"}},{"id":"w2","attrs":{"route":"safe","err":"1"}}],"evidence":[{"attr":"err","value":"0"}]}
```

### Response (accelerator `stdout` → `praxis`)

```json
{"protocol":"praxis-accel-v1","op":"eval_use","use_name":"u_route","status":"READY","surviving_worlds":["w1"],"class_count":1,"backend":"rust-cuda-ptx-v1"}
```

Required fields:
- `protocol`: MUST equal `"praxis-accel-v1"`.
- `status`: one of `"READY"`, `"BREAKDOWN"`, `"CONFLICT"`, or `"UNSUPPORTED"`.
- `surviving_worlds`: array of surviving world IDs (compared as a sorted set against `praxis-kernel`).
- `class_count`: integer count of distinct equivalence classes projected onto `ask` (`1` for `READY`, `>= 2` for `BREAKDOWN`, `0` for `CONFLICT`/`UNSUPPORTED`).
- `backend`: human-readable backend identifier (e.g. `"rust-cuda-sm90"` or `"native-u64-bitset(8T)"`).

## 3. Fail-Closed Guarantees

1. Non-zero exit status from the accelerator binary → `E_ACCEL_VERIFY_MISMATCH`.
2. Missing or mismatched `protocol` field → `E_ACCEL_VERIFY_MISMATCH`.
3. Any tampered or buggy `status`, `surviving_worlds`, or `class_count` → `E_ACCEL_VERIFY_MISMATCH` (caught unconditionally by `praxis_kernel::eval::eval_use`).
4. Hardware execution claims (`device="cuda"`, `max_abs_err`, `forbid_nan`, `forbid_oom`, `deterministic_runs`) are verified independently at Layer 1 inside `praxis-kernel` and `ref_oracle` against cryptographically hash-chained `.obs.jsonl` records.
