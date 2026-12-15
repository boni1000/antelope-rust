# Step 3 Baseline Gates: Byte-Identical Spring Fixture Digests & Hot-Path Regression Gates (PR 0)

This report records the pinned pre-refactor Spring regression gates and release-mode hot-path performance baselines captured on unmodified `main` (`5ceedf05f3352ced617e1056741343989ef17089`) before any Step 3 profile-module extraction or dispatch changes land.

Every subsequent Step 3 PR MUST:
1. Keep every pinned SHA-256 digest in both gate suites **100% byte-identical** (zero drift across state, receipts, `action_mroot`, SHiP streams, and deterministic Spring v8 snapshot export).
2. **Never edit any pinned `*_SHA256` constant** in `crates/core/antelope-chain/tests/spring_refactor_gate.rs` or `crates/node/antelope-node/tests/spring_refactor_ship_gate.rs`. If a pinned digest ever has to move, that change MUST land in its own dedicated PR stating the exact reason.
3. Pass the interleaved trial-by-trial A/B hot-path gate on the same host (`--warmup 5 --trials 30 --interleave-base <BASE_BINARY>`) within the fixed median regression limits (**`3.0%`** for `host_call_*`, `extension_intrinsic_dispatch`, and `per_tx_apply`; **`5.0%`** for `extension_intrinsic_call`, `state_point_lookup`, `ship_delta_build`, and `snapshot_export`).

### PR 1a Persisted Identity Placement Rule

PR 1a's persisted chain/profile identity record MUST live **strictly outside every `StorageSlot`** — stored in a dedicated backend metadata DBI, table, or field that is explicitly excluded from `StorageSlot::ALL` (`NUM_STORAGE_SLOTS`), Spring v8 snapshot export (`export_to_v8_snapshot_*`), and SHiP delta streams (`SHIP_TABLE_ORDER`). Settling this boundary up front ensures PR 1a never disturbs `*_STATE_SHA256`, `*_V8_EXPORT_SHA256`, or `*_SHIP_*_SHA256`.

---

## 1. Pinned Byte-Identical Spring Fixture Gates

### 1.1 Chain-Layer Gate Suite (`crates/core/antelope-chain/tests/spring_refactor_gate.rs`)

All four test groups run completely offline in-memory (`MemBackend` + `export_to_v8_snapshot_writer`) in **`~3.1 s`** (debug build) and hash:
- **Canonical final state** across every entry in all `NUM_STORAGE_SLOTS` (`StorageSlot::ALL`),
- **Canonical transaction & action receipts** (excluding non-consensus wall-clock `elapsed_us`),
- **Per-block `action_mroot`s**, and
- **Deterministic 25-section Spring v8 snapshot export** (verified byte-identical across import → re-export round-trips).

| Gate Test | Named Fixtures & Chain Specs | Covered Spring Consensus Features | Pinned SHA-256 Digests (`main` `5ceedf05f335`) |
| :--- | :--- | :--- | :--- |
| `gate_telos_testnet_savanna_v8` | `specs/telos-testnet.toml`<br>`telos_testnet_458494128_minimal.bin.gz`<br>`telos_testnet_blocks_458494129_458494130.json` | Spring v8 snapshot import, real `eosio::onblock` + `eosio::claimrewards` -> inline `eosio.token::transfer` + notifications (5 action receipts), BLS12-381 Savanna QC verification, `finality_mroot_claim`, v8 export round-trip | `action_mroot_129`: `5c1c73e022ae81458615738c9ea9b4a75d138cfa028b424c42431c78642dd3cf`<br>`action_mroot_130`: `f0405fda8a2d15a562b4b1405f548afa406215440d171c87e0f08f0eb07f94da`<br>`state_sha256`: `e1cdd637aa410b7cc6a3650118fa555b57d2204ed461bc95d6b8dee3cd7a59f0`<br>`receipts_sha256`: `191835af8c21686b64c4788d3e07f06d7a32a3ff5bec682dcba185f81282003f`<br>`v8_export_sha256`: `eae000b20b1ecaa3ba29d6761f75e199d4aa86fbc91f1726a1752e9099782d0d` |
| `gate_wax_mainnet_testnet_legacy_v6_and_deferred` | `specs/wax.toml`, `specs/wax-testnet.toml`<br>`wax_471480332_v6_block_state.fc` + `wax_471480333.fc`<br>`waxtest_442192036_block_state.fc` + `waxtest_442192037.fc`<br>`wax_deferred_vectors.json` | Legacy v6 & v8 checkpoint loading via `LegacyReplayState::from_chain_state`, DPoS successor authentication, deferred `send_deferred`/`onerror`/`setrand` inline & notification receipts + legacy `action_mroot` parity, Leap v6 snapshot import (`contract_tables` across all 6 table groups) -> v8 snapshot export round-trip | `legacy_ckpt_sha`: `9aa6debd2413f90483132748b5913310f72bb5459a15d29567f9bcd10ffedeb3`<br>`deferred_state_sha256`: `4f7413a7755a87cbdb9c53fd50ef09c7e71ae97a5d8d6408c4acf8e228ce7e08`<br>`deferred_receipts_sha`: `e4dfd2dbbeeeaf7ea4ac2faa0665b51de105d4b4797fddff8da0ca9ef60e09b6`<br>`leap_v6_state_sha256`: `9866a475c205650d7e4edebb5ecff4a6096feae716df18e669c29e1ecb29ab62`<br>`leap_v6_to_v8_export`: `1a0772ef6d21007fff03af69cbcb5fc073d9fa39511162eb77eb96bbedca5659` |
| `gate_alcor_legacy_to_savanna_handoff_and_features` | `specs/alcor-testnet.toml`<br>`alcor_legacy_blocks_1_to_33.fc`<br>`alcor_transition_blocks_34_to_86.fc` | Legacy genesis seeding (`#1`), real `eosio.boot` WASM install (`#17`), protocol-feature activations, IF genesis, Legacy DPoS -> Savanna handoff (`#84`), proper Savanna blocks (`#85..=#86`) with BLS12-381 QC verification (`#86`), v8 export round-trip | `state_sha256`: `a2d2d21db12723635e30957000a5fdeb7e80023879680179b272f6f14f97c235`<br>`receipts_sha256`: `490dbc7b79cf6893af0a96613f330851ec9e05c1e7b6cf3b00dd45c804df663f`<br>`mroots_sha256`: `3b36b626c2cb81225a400d3c2f8dcb4bbc992268bd801a2d34c57a702e8dbf70`<br>`v8_export_sha256`: `1f9f075b98ac759ff13323311d9d8f6317c382186ae29f6bd456f52d3d7f057c` |
| `gate_vaulta_and_jungle4_features_cfa_cfd_deferred` (Vaulta) | `specs/vaulta.toml` | Context-free actions (CFA) + non-empty CFD (`get_context_free_data`), zlib-compressed empty CFD (`78da030000000001`, `#117`) across both direct apply and `PreRecoveryPool` hints, deferred schedule/cancel/execute lifecycle + RAM billing/refunds, live `preactivate_feature` -> header activations (`DisableDeferredTrxsStage1`, `DisableDeferredTrxsStage2`, `Savanna`), v8 export round-trip | `state_sha256`: `51eb75c55163ac5425979a3ca10bfafa6466ac76ec959613862349971e924563`<br>`receipts_sha256`: `e3f4b5255f74643d9d0d4532c61d1c6ed776887693bae013890de7d3179b2ac4`<br>`mroots_sha256`: `a319c2e9f47b33b13893cf38db64e9bc70649003fa1bc1bdee4afd069320d5e6`<br>`v8_export_sha256`: `07f458e004c86e192c4061db377103cf14edc7be1ce2673e1314187918146944` |
| `gate_vaulta_and_jungle4_features_cfa_cfd_deferred` (Jungle4) | `specs/jungle4.toml` | Identical Spring protocol-feature, CFA/CFD, zlib-empty-CFD (`#117`), and deferred lifecycle suite parameterized over Jungle4 `chain_id` | `state_sha256`: `008a3530bcc2d693dad5ca440e03a683525c4d7a548dc20730e4ef04d752a293`<br>`receipts_sha256`: `27625f998d72c3c53cf5162795e76eda8fe8c7044faa4af5a424953b7cab4d60`<br>`mroots_sha256`: `8269fd03d5217559a6810df814eec3c42eb35f7ba54f967381c9e7eb85a55a28`<br>`v8_export_sha256`: `6cd80a76aac4932a3739d14d9a5b032c863a788af6746c1606813f40e9a14e16` |

### 1.2 Node-Layer SHiP Gate Suite (`crates/node/antelope-node/tests/spring_refactor_ship_gate.rs`)

Runs offline in **`~1.7 s`** (debug build) and pins exact binary wire SHA-256 digests of Spring SHiP deltas (`pack_deltas`), traces (`pack_block_ship_traces`, non-debug deterministic mode), Savanna `finality_data_t`, full-state SHiP snapshot deltas, and v8 snapshot export parity at the node layer.

| Gate Test | Named Fixtures & Chain Specs | Covered Node / SHiP Features | Pinned SHA-256 Digests (`main` `5ceedf05f335`) |
| :--- | :--- | :--- | :--- |
| `ship_gate_telos_testnet_savanna_v8` | `specs/telos-testnet.toml`<br>`telos_testnet_458494128_minimal.bin.gz`<br>`telos_testnet_blocks_458494129_458494130.json` | Per-block 19-table SHiP delta wire encoding + decode round-trip, SHiP `transaction_trace_v0` + `partial_transaction_v0`, Savanna `finality_data_t`, full-state streaming SHiP deltas (`write_ship_full_state_deltas`), cross-crate v8 snapshot export parity (`eae000b2...`) | `ship_deltas_sha256`: `c0a01136807ce6ae28f148b6b5fb3d18bb095219c4be87df6a014d24e6a28655`<br>`ship_traces_sha256`: `4968aa524f45c43e92813d5207180c492ce378fd41d3ec528d52f3b98670cd51`<br>`ship_finality_sha256`: `9c0efff7eb1944eff652bc89f5111d30fd4d2a188ef174f70086a188f0d36e0c`<br>`ship_full_state_sha256`: `22fb6afa25702ad6a6665ff322cc83c1e589814ed39638b924315156f866c82c`<br>`v8_export_sha256`: `eae000b20b1ecaa3ba29d6761f75e199d4aa86fbc91f1726a1752e9099782d0d` |
| `ship_gate_alcor_legacy_to_savanna_1_to_100` | `specs/alcor-testnet.toml`<br>`alcor_legacy_blocks_1_to_33.fc`<br>`alcor_transition_blocks_34_to_86.fc`<br>`alcor_genesis_blocks_87_to_100.fc` | Full `backfill_ship` native-v2 `BlockLog` -> sealed `ShipDiskStore` across `#1..=#100`, genesis full-state SHiP deltas (`#1`), legacy -> Savanna handoff (`#84`), `finality_data_t` presence strictly on proper Savanna blocks (`#85..=#100`), live vs. backfill SHiP parity (`#85..=#100`), live Spring `v1.2.2-alcor-testnet.5` canonical snapshot root at LIB `#85`, deterministic v8 snapshot export at `#100` | `ship_deltas_sha256`: `2bcde824bfa731e6b5e52ceae37d4a6c56b899a6662766a7f56325ad6ca22a9f`<br>`ship_traces_sha256`: `c78d26575b642a0e451b75ff4686dca6826bfe5274b1a2bc673853baaf0efd97`<br>`ship_finality_sha256`: `0bb2ccec744eb81500c4d77cca7f7604da6d2293e15fee24a67d69ee84ad4733`<br>`alcor_85_spring_root`: `d94594e7b57e82f8c6590ce739a0128e2bdac6ed1ee98cc653844976f7de21c5`<br>`v8_export_100_sha256`: `675918eaeb66a6acc41bec2fa9252c865d8a107d5444d6ebc31ee2881ac46303` |

---

## 2. Step 3 Hot-Path Release Benchmark Methodology & Baselines

### 2.1 Methodology & Fixed Regression Gates

Benchmarks live in `crates/node/antelope-node/examples/bench_step3_hotpaths.rs` and use fixed deterministic seeds (zero randomness).

- **Primary gate (Interleaved Trial-by-Trial A/B):** Run `--interleave-base <BASE_BINARY>` on the same host with **`--warmup 5 --trials 30`** (minimum `>= 30` measured trials recommended for merge sign-off). The harness spawns persistent `--ab-worker` child processes for both `<BASE_BINARY>` and the PR binary, initializes each benchmark fixture once via `PREP`, and alternates round execution order (`base -> pr` on even rounds, `pr -> base` on odd rounds) with a short untimed pre-touch wake loop right before `Instant::now()` so pipe wakeups do not skew cold-cache/P-state latency.
- **Quick check (`--compare <BASELINE_JSON>`):** Retained for fast single-binary checks against a JSON baseline recorded on the same host.
- **Fixed strict median regression limits (`max_regression_pct`):**
  - **`3.0%` on median:** `host_call_current_time`, `host_call_db_find_i64`, `host_call_db_get_i64`, `host_call_sha256_64b`, `extension_intrinsic_dispatch`, and `per_tx_apply`.
  - **`5.0%` on median:** `extension_intrinsic_call`, `state_point_lookup`, `ship_delta_build`, and `snapshot_export`.
  - `iqr_pct = ((p75 - p25) / median) * 100` and `cv_pct = (stddev / mean) * 100` are reported alongside paired per-round medians as dispersion diagnostics; pass/fail enforces the fixed `3.0%` / `5.0%` limits above.
- **Why `extension_intrinsic_dispatch` passes `sig_len = 63`:** Inspecting `antelope-crypto::verify_ed25519` shows `EdVerifyingKey::from_bytes(&pk)` performs Edwards point decompression *before* `verify_strict` checks canonical `S`. Passing a 63-byte signature exercises the full `HostRuntime::dispatch("ed25519_verify", ...)` -> `lookup_crypto_extension` -> `dispatch_crypto_extension` (deadline, activation gate, context-free/privileged checks) -> `try_dispatch_modern_crypto` (3x `GuardPageSemantics::validate_span` + `check_no_aliasing`) path and returns `-1` strictly before any elliptic-curve math (`~21 ns/op`), keeping dispatch overhead sharply separated from the full `~27.5 us` RFC 8032 verification in `extension_intrinsic_call`.

### 2.2 Measured Standalone 30-Trial Release Baseline (`windows` `x86_64`, `--release`, `warmup = 5`, `trials = 30`)

Captured on unmodified `main` (`5ceedf05f3352ced617e1056741343989ef17089`) with quick `--compare` self-check verified on the same host (`10/10 PASS`):

| Hot Path | Workload Scope | `ops / trial` | Median (ns/op) | Min (ns/op) | p95 (ns/op) | Max (ns/op) | IQR (%) | CV (%) | Fixed Gate (%) | Quick `--compare` Delta (%) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `host_call_current_time` | `HostRuntime::dispatch_id(IntrinsicId::CurrentTime)` | 15,000,000 | **2.61** | 2.49 | 2.86 | 3.18 | 4.80 | 5.11 | **3.00** | +2.01 (`PASS`) |
| `host_call_db_find_i64` | `HostRuntime::dispatch_id(IntrinsicId::DbFindI64)` (64-row table) | 2,000,000 | **22.13** | 21.49 | 23.06 | 23.29 | 1.20 | 1.81 | **3.00** | -0.38 (`PASS`) |
| `host_call_db_get_i64` | `HostRuntime::dispatch_id(IntrinsicId::DbGetI64)` (32B read) | 1,500,000 | **32.62** | 30.52 | 35.35 | 43.16 | 5.73 | 7.00 | **3.00** | -1.04 (`PASS`) |
| `host_call_sha256_64b` | `HostRuntime::dispatch_id(IntrinsicId::Sha256)` (64B digest) | 800,000 | **63.15** | 58.48 | 74.36 | 76.19 | 8.47 | 6.88 | **3.00** | -3.08 (`FASTER`) |
| `extension_intrinsic_dispatch` | `HostRuntime::dispatch("ed25519_verify")` early return (`sig_len = 63`) | 2,000,000 | **20.83** | 19.55 | 23.43 | 24.47 | 6.57 | 5.64 | **3.00** | +2.98 (`PASS`) |
| `extension_intrinsic_call` | `HostRuntime::dispatch("ed25519_verify")` full RFC 8032 TEST 2 verify | 1,500 | **27,221.13** | 26,487.00 | 28,247.71 | 28,386.00 | 2.66 | 1.90 | **5.00** | +1.26 (`PASS`) |
| `per_tx_apply` | Full `SavannaChainController::apply_block_detailed` (40 blocks x 20 txs) | 800 | **51,008.19** | 48,746.12 | 55,254.86 | 58,356.62 | 4.90 | 4.13 | **3.00** | +2.29 (`PASS`) |
| `state_point_lookup` | `ChainState::kv_get` -> `FinalizedBackend::get` (4,096 KV rows) | 400,000 | **119.50** | 112.63 | 128.71 | 141.40 | 5.34 | 4.92 | **5.00** | -0.95 (`PASS`) |
| `ship_delta_build` | `build_ship_block_deltas_ordered` + `to_ship_bytes` (all 19 SHiP tables) | 1,600 | **23,310.69** | 22,453.12 | 25,151.50 | 26,095.50 | 3.64 | 3.47 | **5.00** | +2.38 (`PASS`) |
| `snapshot_export` | `ChainState::export_to_v8_snapshot_writer` (25 sections) | 25 | **1,734,580.00** | 1,668,072.00 | 1,820,344.20 | 1,865,752.00 | 4.40 | 3.17 | **5.00** | -9.38 (`FASTER`) |

### 2.3 Interleaved A/B Self-vs-Self Verification (`--warmup 5 --trials 30 --interleave-base <SELF>`)

Proves the persistent `--ab-worker` interleaved A/B runner stays cleanly inside every strict `3.0%` / `5.0%` median threshold (`10/10 PASS`):

| Hot Path | Base Median (ns/op) | PR Median (ns/op) | Median Delta (%) | Paired Median Delta (%) | Base IQR (%) | PR IQR (%) | Fixed Gate (%) | Status |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `host_call_current_time` | 2.62 | 2.67 | +1.59 | +0.62 | 4.37 | 8.54 | **3.00** | `PASS` |
| `host_call_db_find_i64` | 21.98 | 21.99 | +0.01 | -0.25 | 1.41 | 2.32 | **3.00** | `PASS` |
| `host_call_db_get_i64` | 32.47 | 32.63 | +0.50 | +0.75 | 6.47 | 5.26 | **3.00** | `PASS` |
| `host_call_sha256_64b` | 61.99 | 63.66 | +2.70 | +2.44 | 5.51 | 4.36 | **3.00** | `PASS` |
| `extension_intrinsic_dispatch` | 21.96 | 21.83 | -0.61 | -1.49 | 12.59 | 13.53 | **3.00** | `PASS` |
| `extension_intrinsic_call` | 27,523.80 | 27,638.00 | +0.41 | -0.19 | 3.11 | 2.33 | **5.00** | `PASS` |
| `per_tx_apply` | 56,303.69 | 56,471.81 | +0.30 | +0.78 | 8.62 | 14.12 | **3.00** | `PASS` |
| `state_point_lookup` | 122.67 | 127.34 | +3.81 | +2.75 | 13.87 | 13.44 | **5.00** | `PASS` |
| `ship_delta_build` | 25,452.94 | 25,583.16 | +0.51 | -0.94 | 12.67 | 13.69 | **5.00** | `PASS` |
| `snapshot_export` | 1,628,504.00 | 1,594,646.00 | -2.08 | -3.09 | 7.18 | 6.68 | **5.00** | `PASS` |

---

## 3. Exact Reproduction Commands

### 3.1 Run Both Pinned Spring Refactor Gate Suites

```bash
# Chain-layer pinned Spring fixture gates (Telos v8, WAX v6/deferred/Leap v6->v8, Alcor #1..#86, Vaulta & Jungle4)
cargo test --locked -p antelope-chain --test spring_refactor_gate

# Node-layer pinned Spring SHiP gates (Telos v8 SHiP + Alcor #1..#100 backfill & v8 export parity)
cargo test --locked -p antelope-node --test spring_refactor_ship_gate
```

### 3.2 Primary Gate: Interleaved Trial-by-Trial A/B Comparison

```bash
# 1. Build the unmodified base commit (`main`) benchmark binary and copy it aside
cargo build --release --locked -p antelope-node --example bench_step3_hotpaths
cp target/release/examples/bench_step3_hotpaths ./bench_step3_base

# 2. Check out the Step 3 PR branch and run interleaved A/B (`--warmup 5 --trials 30`)
cargo run --release --locked -p antelope-node --example bench_step3_hotpaths -- \
  --warmup 5 --trials 30 --interleave-base ./bench_step3_base
```

### 3.3 Quick Check: Standalone JSON Baseline & `--compare`

```bash
# 1. Capture baseline JSON on base commit (`main`)
cargo run --release --locked -p antelope-node --example bench_step3_hotpaths -- \
  --warmup 5 --trials 30 --json-out step3-baseline.json

# 2. Quick compare on the same host against fixed 3% / 5% gates
cargo run --release --locked -p antelope-node --example bench_step3_hotpaths -- \
  --warmup 5 --trials 30 --compare step3-baseline.json
```
