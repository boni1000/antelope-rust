# Step 3 Baseline Gates: Byte-Identical Spring Fixture Digests & Hot-Path Noise Bands (PR 0)

This report records the pinned pre-refactor Spring regression gates and release-mode hot-path performance baselines captured on unmodified `main` (`5ceedf05f3352ced617e1056741343989ef17089`) before any Step 3 profile-module extraction or dispatch changes land.

Every subsequent Step 3 PR MUST:
1. Keep every pinned SHA-256 digest in both gate suites **100% byte-identical** (zero drift across state, receipts, `action_mroot`, SHiP streams, and deterministic Spring v8 snapshot export).
2. Stay within the measured `noise_band_pct = max(2.0 * iqr_pct, 3.0)` on all six hot paths when measured on the same machine with `--compare`.

---

## 1. Pinned Byte-Identical Spring Fixture Gates

### 1.1 Chain-Layer Gate Suite (`crates/core/antelope-chain/tests/spring_refactor_gate.rs`)

All four test groups run completely offline in-memory (`MemBackend` + `export_to_v8_snapshot_writer`) in **`~3.3 s`** (debug build) and hash:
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

Runs offline in **`~1.9 s`** (debug build) and pins exact binary wire SHA-256 digests of Spring SHiP deltas (`pack_deltas`), traces (`pack_block_ship_traces`, non-debug deterministic mode), Savanna `finality_data_t`, full-state SHiP snapshot deltas, and v8 snapshot export parity at the node layer.

| Gate Test | Named Fixtures & Chain Specs | Covered Node / SHiP Features | Pinned SHA-256 Digests (`main` `5ceedf05f335`) |
| :--- | :--- | :--- | :--- |
| `ship_gate_telos_testnet_savanna_v8` | `specs/telos-testnet.toml`<br>`telos_testnet_458494128_minimal.bin.gz`<br>`telos_testnet_blocks_458494129_458494130.json` | Per-block 19-table SHiP delta wire encoding + decode round-trip, SHiP `transaction_trace_v0` + `partial_transaction_v0`, Savanna `finality_data_t`, full-state streaming SHiP deltas (`write_ship_full_state_deltas`), cross-crate v8 snapshot export parity (`eae000b2...`) | `ship_deltas_sha256`: `c0a01136807ce6ae28f148b6b5fb3d18bb095219c4be87df6a014d24e6a28655`<br>`ship_traces_sha256`: `4968aa524f45c43e92813d5207180c492ce378fd41d3ec528d52f3b98670cd51`<br>`ship_finality_sha256`: `9c0efff7eb1944eff652bc89f5111d30fd4d2a188ef174f70086a188f0d36e0c`<br>`ship_full_state_sha256`: `22fb6afa25702ad6a6665ff322cc83c1e589814ed39638b924315156f866c82c`<br>`v8_export_sha256`: `eae000b20b1ecaa3ba29d6761f75e199d4aa86fbc91f1726a1752e9099782d0d` |
| `ship_gate_alcor_legacy_to_savanna_1_to_100` | `specs/alcor-testnet.toml`<br>`alcor_legacy_blocks_1_to_33.fc`<br>`alcor_transition_blocks_34_to_86.fc`<br>`alcor_genesis_blocks_87_to_100.fc` | Full `backfill_ship` native-v2 `BlockLog` -> sealed `ShipDiskStore` across `#1..=#100`, genesis full-state SHiP deltas (`#1`), legacy -> Savanna handoff (`#84`), `finality_data_t` presence strictly on proper Savanna blocks (`#85..=#100`), live vs. backfill SHiP parity (`#85..=#100`), live Spring `v1.2.2-alcor-testnet.5` canonical snapshot root at LIB `#85`, deterministic v8 snapshot export at `#100` | `ship_deltas_sha256`: `2bcde824bfa731e6b5e52ceae37d4a6c56b899a6662766a7f56325ad6ca22a9f`<br>`ship_traces_sha256`: `c78d26575b642a0e451b75ff4686dca6826bfe5274b1a2bc673853baaf0efd97`<br>`ship_finality_sha256`: `0bb2ccec744eb81500c4d77cca7f7604da6d2293e15fee24a67d69ee84ad4733`<br>`alcor_85_spring_root`: `d94594e7b57e82f8c6590ce739a0128e2bdac6ed1ee98cc653844976f7de21c5`<br>`v8_export_100_sha256`: `675918eaeb66a6acc41bec2fa9252c865d8a107d5444d6ebc31ee2881ac46303` |

---

## 2. Step 3 Hot-Path Release Benchmark Baseline & Noise Bands

Measured with `crates/node/antelope-node/examples/bench_step3_hotpaths.rs` (`--release`, `--warmup 5 --trials 15`, `windows` `x86_64`, fixed deterministic workload seeds, zero randomness) on unmodified `main` (`5ceedf05f3352ced617e1056741343989ef17089`).

### 2.1 Measured Baseline Table (`warmup = 5`, `trials = 15`)

`iqr_pct = ((p75 - p25) / median) * 100`, `cv_pct = (stddev / mean) * 100`, `noise_band_pct = max(2.0 * iqr_pct, 3.0)`.

| Hot Path | Workload Scope | `ops / trial` | Median (ns/op) | Min (ns/op) | p95 (ns/op) | Max (ns/op) | IQR (%) | CV (%) | Noise Band (%) | Self-Compare Delta (%) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `host_call_by_id` | `HostRuntime::dispatch_id` (`CurrentTime` + `DbFindI64` + `DbGetI64` + `Sha256(64B)`) | 1,000,000 | **35.06** | 33.20 | 38.52 | 38.55 | 6.53 | 5.20 | **13.06** | +2.70 (`PASS`) |
| `extension_intrinsic_call` | `HostRuntime::dispatch("ed25519_verify", ...)` via `lookup_crypto_extension` (RFC 8032 vector) | 1,500 | **28,429.20** | 27,525.27 | 30,217.29 | 30,475.87 | 3.74 | 3.32 | **7.48** | +0.41 (`PASS`) |
| `per_tx_apply` | Full `SavannaChainController::apply_block_detailed` (K1 recovery + Wasmi KV upsert + receipt/mroot, 25 blocks x 20 txs) | 500 | **52,091.40** | 47,591.40 | 58,615.16 | 61,809.40 | 6.82 | 6.87 | **13.65** | +8.33 (`PASS`) |
| `state_point_lookup` | `ChainState::kv_get` -> `FinalizedBackend::get` over 4,096 populated KV rows | 400,000 | **126.41** | 118.97 | 132.58 | 134.08 | 5.34 | 3.64 | **10.67** | +0.49 (`PASS`) |
| `ship_delta_build` | `build_ship_block_deltas_ordered` + `to_ship_bytes` across all 19 `SHIP_TABLE_ORDER` tables | 1,500 | **25,783.40** | 24,297.60 | 28,609.27 | 29,237.27 | 5.25 | 5.36 | **10.50** | +6.02 (`PASS`) |
| `snapshot_export` | `ChainState::export_to_v8_snapshot_writer` across populated multi-table state (25 sections) | 25 | **1,839,060.00** | 1,607,812.00 | 2,142,900.80 | 2,377,160.00 | 10.90 | 10.18 | **21.79** | -1.21 (`PASS`) |

> **Important methodological note:** Always compare before/after Step 3 PRs against a `--json-out` baseline captured on the **same host** under comparable background load using `--compare <BASELINE_JSON>`. Absolute nanoseconds vary across CPU models and operating systems; the noise band formula `max(2.0 * iqr_pct, 3.0)` adapts automatically to the host's observed trial dispersion.

---

## 3. Exact Reproduction Commands

### 3.1 Run Both Pinned Spring Refactor Gate Suites

```bash
# Chain-layer pinned Spring fixture gates (Telos v8, WAX v6/deferred/Leap v6->v8, Alcor #1..#86, Vaulta & Jungle4)
cargo test --locked -p antelope-chain --test spring_refactor_gate

# Node-layer pinned Spring SHiP gates (Telos v8 SHiP + Alcor #1..#100 backfill & v8 export parity)
cargo test --locked -p antelope-node --test spring_refactor_ship_gate
```

### 3.2 Record & Compare Hot-Path Release Benchmarks

```bash
# 1. Capture baseline JSON on base commit (`main`)
cargo run --release -p antelope-node --example bench_step3_hotpaths -- \
  --warmup 5 --trials 15 --json-out step3-baseline.json

# 2. Verify PR branch stays within baseline noise_band_pct (exits non-zero on regression)
cargo run --release -p antelope-node --example bench_step3_hotpaths -- \
  --warmup 5 --trials 15 --compare step3-baseline.json
```
