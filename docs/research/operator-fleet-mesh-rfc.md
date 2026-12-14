# Operator Fleet Mesh, Scan-Resistant L1 Cache & Dynamic `fleet-router` Integration

**Status:** Draft RFC — not yet implemented
**Pinned Inputs (read-only cross-repo baseline):**
- `eosrio/antelope-rust` @ `ef8ff40` (unprefixed paths)
- `eosrio/fleet-router` @ `bb5aa1e` (**FR:** prefix)
- `eosrio/hyperion-tools` @ `81da2f2` (**HT:** prefix)

**Citation convention:** Repo-relative paths without a prefix belong to `antelope-rust` (`ef8ff40`). Paths prefixed **FR:** belong to `eosrio/fleet-router` (`bb5aa1e`). Paths prefixed **HT:** belong to `eosrio/hyperion-tools` (`81da2f2`). Line numbers refer to those exact commits.

---

## Executive Summary

Multi-chain Antelope operators routinely co-locate several chains (for example Vaulta, WAX, Telos, and downstream indexers such as Hyperion/Elasticsearch or WormDB) across a modest fleet of NVMe and HDD servers. Today, every component in the stack solves its local problem well, yet the fleet as a whole still carries four operational bottlenecks:

1. **Multi-node OS page-cache contention:** `MdbxBackend` relies on the host kernel's unified page cache. On shared multi-node hosts, a single 40–80 B hot contract row pins an entire 4 KiB OS page (~50× amplification), and background snapshot exports, `DeepApi` scans, or co-located Elastic/Hyperion compactions evict hot state pages unpredictably across Linux, macOS, and Windows.
2. **Static `fleet-router` configuration and blind round-robin state reads:** Operators hand-maintain static server lists and frozen block ranges in `fleet-router`'s `config.json`, wait for HTTP/WS probe failure thresholds before draining a restarting node, and spray `get_table_rows` / `get_account` traffic round-robin across live API nodes — forcing every replica to cache the exact same hottest rows instead of multiplying fleet-wide working-set capacity.
3. **Manual frozen-archive slicing and single-copy fragility:** Carving static block ranges (`slice-log`) and manually coordinating Spring-format archives across `antelope-ship-archive` servers does not take advantage of `antelope-node`'s immutable 64-block columnar Zstd `native-v2` stride segments (`ANTBLKZ2`/`ANTSHPZ2`) or provide automated rack-aware replication (`RF=N`) and self-healing.
4. **Compute contention on live serving lanes:** Heavy `send_read_only_transaction` / `compute_transaction` dry-runs and bulk MVCC scans share pools with latency-sensitive chain reads unless operators wire separate static tiers by hand.

This RFC specifies a four-phase, strictly opt-in architecture spanning `antelope-rust`, `hyperion-tools`, and `fleet-router`:

- **Phase 1 (§2):** A scan-resistant, byte-budgeted **S3-FIFO L1 hot-row cache** (`CachedFinalizedBackend<B>`) in `antelope-state`, with strict MVCC watermark isolation (`FM-06`/`L1-01`), bounded negative caching, and a lightweight Top-K warm-contract sketch.
- **Phase 2 (§3):** A decentralized, mutually authenticated, zero-SPOF **`[fleet_mesh]`** control plane (strictly isolated from `[ha_mesh]` producer signing quorums and public P2P) for signed capability gossip, instant `antelope-node drain` propagation, **contract-affinity bounded-load rendezvous routing** in `fleet-router`, and role-aware `Route::Push` / `Route::Exec` placement.
- **Phase 3 (§4):** A **distributed `native-v2` stride storage fabric (`RF=N`)** backed by a shared zero-`unsafe` reader crate (`antelope-native-v2`), failure-domain-aware Weighted Rendezvous Hashing (HRW) placement, streaming SHA-256-verified pull, a **Safe Prune Gate (`FM-05`)**, and autonomous bit-rot healing with `antelope-log-repair` fallback.
- **Phase 4 (§5):** **Horizontal compute offload (Stage 4A, zero consensus change)** for `Route::Exec`, `DeepApi` scans, offline `repack`/replay, and speculative signature pre-recovery, followed by an honest, mainnet-measured design for an **opt-in declared-access-list parallel lane (Stage 4B, Alcor v2 protocol experiment)**.

### Explicit Non-Goals

- **No central coordinator or external metadata store:** `[fleet_mesh]` never requires etcd, ZooKeeper, Consul, or a leader-elected control plane. Membership and stride placement converge via bounded gossip and deterministic HRW hashing.
- **No merging into `[ha_mesh]` signing quorums:** API nodes, archive boxes, and `fleet-router` instances NEVER participate in `HaQuorumEngine` elections, signing leases, `safety.dat` quorums, or threshold-BLS cosigning (`FM-01`).
- **No consensus changes in Phases 1–4A:** Determinism, WASM execution, RAM billing, SHiP output, and Savanna finality remain byte-identical to single-node `antelope-node`. Only Stage 4B (§5.2) proposes an opt-in future protocol feature.
- **No SSD-wear justification for L1 caching:** Live Vaulta `strict` NVMe writes are already ~8.5 GB/day (~3.1 TB/yr), well within enterprise NVMe endurance. Phase 1 targets **read isolation, multi-node host density, and predictable p99 latency** — not write-endurance reduction.
- **No regression for standalone or static deployments:** When `hot_row_cache_mb = 0` and `[fleet_mesh]` is disabled, `antelope-node` incurs zero wrapper/CPU/RAM overhead (`FM-02`). `fleet-router` remains 100% compatible with static `config.json` server pools and `/v1/archive/describe` probing.

### High-Level Architecture & Trust Boundaries

```mermaid
flowchart TB
  subgraph PUBLIC["Public Untrusted Zone"]
    P2P["Antelope P2P Peers (+topo1, +bpauth2)"]
    CLIENTS["Public HTTP Chain API & SHiP WS Clients"]
  end

  subgraph EDGE["Operator Ingress Layer"]
    FR["fleet-router (roles: router_ro)"]
  end

  subgraph HA["Isolated Producer HA Quorum (AHAM01/AHAM02, safety.dat)"]
    BP1["antelope-node (bp_active)"]
    BP2["antelope-node (bp_standby)"]
    WIT["HA Witness (ha_state.dat / SB-04)"]
    BP1 <-->|"ha_mesh ONLY"| BP2
    BP1 <-->|"ha_mesh ONLY"| WIT
    BP2 <-->|"ha_mesh ONLY"| WIT
  end

  subgraph FLEET["Operator [fleet_mesh] Plane (AFMS01/AFMS02, ANTELOPE_FLEET_MESH_V1)"]
    SENTRY["antelope-node (sentry / push_lane)"]
    API1["antelope-node (live_api + L1 S3-FIFO)"]
    API2["antelope-node (live_api + L1 S3-FIFO)"]
    EXEC["antelope-node (exec_worker / deep_api)"]
    ARCH1["antelope-ship-archive (archive_v2, rack-a)"]
    ARCH2["antelope-ship-archive (archive_v2, rack-b)"]
  end

  CLIENTS --> FR
  P2P <--> SENTRY
  SENTRY <-->|"Private P2P"| BP1
  SENTRY <-->|"Private P2P"| BP2

  FR -.->|"router_ro gossip observer"| API1
  FR -.->|"router_ro gossip observer"| ARCH1
  FR -->|"Contract-affinity HRW (Route::State)"| API1
  FR -->|"Contract-affinity HRW (Route::State)"| API2
  FR -->|"Route::Push (lag-bounded)"| SENTRY
  FR -->|"Route::Exec"| EXEC
  FR -->|"Frozen Block/SHiP"| ARCH1
  FR -->|"Frozen Block/SHiP"| ARCH2

  BP1 -.->|"Read-only status/stride publish (NO quorum link)"| SENTRY
  API1 <-->|"Descriptor gossip & native-v2 stride pull (RF=N)"| ARCH1
  API2 <-->|"Descriptor gossip & native-v2 stride pull (RF=N)"| ARCH2
  ARCH1 <-->|"HRW replica heal (AFMS01/AFMS02)"| ARCH2
```

```text
Trust Plane Separation (Hard Cryptographic Boundaries)
======================================================
1. Public P2P (+topo1 / +bpauth2)   : Untrusted internet / BP schedule peers. NEVER receives
                                      [fleet_mesh] endpoints, failure domains, or L1 sketches.
2. [ha_mesh] (AHAM01 / AHAM02)      : Producer & witness signing quorum ONLY (HA-01..HA-04).
                                      Pinned producer/witness keys; owns ha_state.dat & SB-04.
3. [fleet_mesh] (AFMS01 / AFMS02)   : Operator discovery, drain signals, warm-contract hints,
                                      and native-v2 stride replication. Distinct wire magic,
                                      HKDF domain (ANTELOPE_FLEET_MESH_V1), port, and roles.
```

---

## §0. Verified Cross-Repo Baseline

Every design seam in this RFC builds directly on primitives verified in the three pinned commits.

### §0.1 `eosrio/antelope-rust` (`ef8ff40`)

| Existing Primitive | Verified Evidence | Relevance to RFC |
| --- | --- | --- |
| `FinalizedBackend` trait (`get`, `get_with_bytes`, `begin_read_scope`, `scan_prefix_at_watermark_bounded`, `for_each_in_slot`, `apply_batch`, `apply_batch_refs`, `begin_bulk_load`, `clear_all`) + `impl<B> FinalizedBackend for Arc<B>` | `crates/storage/antelope-state/src/backend.rs:356-800` | Exact zero-`unsafe` decorator seam for `CachedFinalizedBackend<B>` (§2). |
| `MvccWatermark` & atomic watermark+prefix scan (`ckpt:v1`/`ckpt:v2`) | `crates/storage/antelope-state/src/backend.rs:89-173`, `:419-502`; `state.rs:51-138` | Defines exact snapshot boundary enforced by `FM-06` (`L1-01`). |
| `ChainState<B>` live unfinalized overlay (`live_overlay`, `live_overlay_live`, `tombstone_skips`), `commit_irreversible_with_hook` (deduplicated per-slot `apply_batch_refs`), `begin_read_scope` | `crates/storage/antelope-state/src/state.rs:341-367`, `:1370-1540`, `:2652` | Finalized writes flow through one deduplicated `apply_batch_refs` call per LIB batch; live overlay stays untouched above L1. |
| `MdbxBackend` (`NoWriteMap`, 34 perma-opened DBIs, `RO_POOL_SHARDS = 32`, `PINNED_RO` thread-local scope, `DEFAULT_MAX_READERS = 126`) | `crates/storage/antelope-state/src/mdbx_backend.rs:35-56`, `:195`, `:215-285`, `:2230-2920` | Provides lock-free MVCC `RO` snapshots (`supports_snapshot_reads() == true`) and `unpin_current_thread()` before `RW` commit. |
| `ReversibleOverlay` bounded-RAM ring + `AWAL` disk spillover | `crates/storage/antelope-state/src/reversible.rs:16-136`, `:368-447` | Handles reversible forks & finality stalls cleanly above finalized L1. |
| 34 physical `StorageSlot`s (`0..=33`; `34..=35` reserved) & 32-byte BE primary KV key `(code, scope, table, pk)` | `crates/storage/antelope-state/src/tables.rs:265-320`; `keys.rs:534-584` | Enables zero-allocation `code: u64` extraction from `&key[0..8]` for the warm-contract Top-K sketch. |
| `FinalizedReadView` (`[http].read_mode = "irreversible"`, `read_view_concurrency = 8..=31`) & `BudgetedBackend` | `crates/node/antelope-node/src/read_view.rs:52-72`, `:242-249`, `:573-679` | Off-thread HTTP API readers pin MVCC scopes via `begin_read_scope()`; must obey `FM-06`. |
| `DeepApiServer` (`ADEP` v1 binary protocol, `SCAN_PREFIX`, `SCAN_CONTRACT_ROWS`, credit-paced deltas) | `crates/node/antelope-node/src/deep_api.rs:1-42`, `:466-481` | Bulk watermark scans bypass L1 admission and honor pinned MVCC snapshots (§2, §5.1). |
| Portable v8 snapshot export (`for_each_in_slot`) & bulk import (`begin_bulk_load`) | `crates/storage/antelope-state/src/snapshot_io.rs:307`, `:4994-5872` | Explicitly bypasses/invalidates L1 so snapshot sweeps never evict hot rows. |
| `[ha_mesh]` Raft-lite quorum (`HA-01`..`HA-04`), `AHAM01`/`AHAM02` (`X25519` + `X25519MLKEM768` + pinned Ed25519 + `ChaCha20-Poly1305`), `MAX_MESH_FRAME_BYTES = 4 MiB` | `crates/node/antelope-node/src/ha_mesh/mod.rs:5-42`, `:279-360`; `transport.rs:36-56`, `:176-450`; `protocol.rs:65-71`, `:253-360` | Proven zero-`unsafe` encrypted transport blueprint reused with strict domain separation (`FM-01`). |
| `native-v2` columnar Zstd stride store (`ANTBLKZ2`/`ANTSHPZ2`/`ANTTIPW2`, `DEFAULT_FRAME_BLOCKS = 64`, `DEFAULT_STRIDE = 1_000_000`, `verify_sealed_segment`, `enforce_retention`) | `crates/node/antelope-node/src/zstd_segment.rs:1-161`, `:2167`, `:4070-4130`; `block_log.rs:139-201`; `ship_store.rs:171-315`; `segment_catalog.rs:73-385` | Immutable sealed stride segments + `O(1)` verification + `enforce_retention` hook for `FM-05` Safe Prune Gate. |
| Configurable durability cadence (`strict`, `checkpoint`, `periodic`, `none`; `SB-04` never relaxed) | `crates/node/antelope-node/src/durability.rs:4-28`, `:71-196` | Grounds honest write-amplification baseline and optional follow-on write-back discussion. |
| Off-thread HTTP API (`compute_transaction`, `send_read_only_transaction`, `/v1/producer/drain`, `/v1/node/get_supported_apis`) & `antelope-node drain` CLI | `crates/node/antelope-node/src/http_api.rs:125-186`, `:3242`, `:3322-3328`, `:3458-3472`; `producer.rs:3595-3635`; `main.rs:104`, `:733-752`, `:3654-3740` | Direct hook for instant `draining` gossip over `[fleet_mesh]` and `Exec` offloading. |
| Strict `#[serde(deny_unknown_fields)]` TOML config (`NodeConfigFile`) & public P2P extensions `(+topo1,bpauth2)` | `crates/node/antelope-node/src/config.rs:1-5`, `:1423-1452`; `p2p.rs:1045-1052`; `bp_peering/transport.rs:81-94`, `:276-320` | Establishes config schema discipline and the public P2P privacy boundary (`FM-04`). |
| Opt-in `--tx-access-log` NDJSON collector (`TxAccessRecord`, `TxAccessCollector`) | `crates/core/antelope-chain/src/access_log.rs:1-114`; `crates/node/antelope-node/src/replay.rs:873` | Produced the 1,000-block Vaulta and WAX mainnet measurements grounding Stage 4B (§5.2). |

### §0.2 `eosrio/fleet-router` (`bb5aa1e`)

| Existing Primitive | Verified Evidence | Relevance to RFC |
| --- | --- | --- |
| Dual-client SHiP shadow comparator (`probe` and `tee` modes) already landed | FR: `src/shadow/mod.rs:1-12`, `:220-250` | Already tracks primary vs. shadow parity; `[fleet_mesh]` integrates cleanly beside it in `Runtime`. |
| HTTP Chain API route classifier (`Route::{Block, Info, State, Exec, Push, SupportedApis, Options, NotFound, IllegalTarget}`) | FR: `src/chain_api/route.rs:14-76`, `:175-223` | Exact route classes enhanced in Phase 2 (`State` contract affinity, `Exec` pool, `Push` sentry lane). |
| Consistent-hash chunk routing (`RENDEZVOUS_CHUNK_SHIFT = 12`) via `rendezvous(u64, &str)` FNV-1a HRW | FR: `src/chain_api/pick.rs:43`, `:144-154`; `src/fleet/planner.rs:147-158` | Proves HRW cache-affinity pattern already works for frozen blocks; generalized to `Route::State` contracts. |
| Pure planner (`plan_block`, `state_order`, `info_primary`, `push_targets`, `next_attempt`, `BUSY_TTL = 2s`) | FR: `src/chain_api/pick.rs:36`, `:229-559`; `src/chain_api/mod.rs:647-660`, `:833-858` | Today `state_order` uses priority -> weighted load -> round-robin for both `State` and `Exec`; clean drop-in upgrade seam. |
| Strict fc-compatible zero-escape top-level JSON extractor (`top_level_value`, `TopLevel`) | FR: `src/chain_api/hint.rs:1-13`, `:61-201` | Reused verbatim to extract `"code"` / `"account_name"` hints safely without inventing parameter errors. |
| `ApiDirectory`, `ApiSlot`, `Verification`, and active probes (`/v1/chain/get_info`, `/v1/node/get_supported_apis`, `/v1/archive/describe`) | FR: `src/chain_api/directory.rs:25-104`, `:140-442`; `src/chain_api/probe.rs:58-80`, `:239-394` | Preserved 100% for backward compatibility; `[fleet_mesh]` reconciles into `ApiDirectory` and `FleetHub` with instant drain flags. |
| `FleetHub`, `FleetView`, `LogCoverage`, `UpstreamView`, `BlockFailureQuarantine`, `can_take_over` | FR: `src/fleet/mod.rs:1-155`; `src/fleet/view.rs:46-281`; `src/fleet/planner.rs:253-267`; `src/models.rs:91-268` | Dynamic mesh discovery and `quarantined_ranges` map directly onto existing sticky coverage and quarantine types. |
| Transactional `Generation` hot-reload with `inherit_observations` and graceful draining | FR: `src/runtime.rs:34-260` | Allows mesh-driven pool updates without dropping active SHiP WebSocket sessions. |

### §0.3 `eosrio/hyperion-tools` (`81da2f2`)

| Existing Primitive | Verified Evidence | Relevance to RFC |
| --- | --- | --- |
| `hyperion-ship` core library (`archive` + `chain-api` features: `binio`, `blocklog`, `catalog`, `shiplog`, `protocol`, `chainapi`) | HT: `crates/core/Cargo.toml:1-50`; `crates/core/src/lib.rs:1-54` | Single integration point for adding `native-v2` (`antelope-native-v2`) archive reader support across the toolkit. |
| `antelope-ship-archive` (the frozen range server in `hyperion-tools` at `81da2f2` — serves SHiP WS, `/v1/archive/describe`, `/v1/node/get_supported_apis`, `/v1/chain/{get_block_header,get_block_info,get_raw_block}`, `/health`, `/ready`, `/metrics`) | HT: `crates/ship-archive/Cargo.toml:2-15`; `src/store.rs:1-300`; `src/api/describe.rs:1-77`; `src/http.rs:1-196`; `src/session.rs:1-250` | Primary consumer of Phase 3 `native-v2` strides and `[fleet_mesh]` `archive_v2` storage placement (note: there is no separate `range-server` crate at `81da2f2`). |
| `archive-server` lazy on-demand ABI-decoding HTTP archive server | HT: `crates/archive-server/src/main.rs:1-250` | Gains zero-repack `ANTSHPZ2` reads via `hyperion-ship` + `antelope-native-v2`. |
| `antelope-log-repair` offline extent `scan`, `verify`, `prepare`, `apply`, and `recover-tail` tool | HT: `crates/log-repair/src/main.rs:27-48`, `:235-250` | Retained as the human-approved offline recovery fallback when `RF=0` catastrophic loss or legacy Spring corruption occurs (§4.5). |
| `slice-log` manual block-range extractor | HT: `crates/slice-log/src/main.rs:1-100` | Remains useful for ad-hoc test fixtures, while Phase 3 eliminates manual production range slicing. |

---

## §1. Security Boundaries & Core Invariants (`FM-01`..`FM-06`)

Every phase in this RFC MUST uphold six non-negotiable invariants. Any PR that weakens an invariant fails review automatically.

### `FM-01` — Cryptographic & Authority Isolation from `[ha_mesh]` (`HA-01`..`HA-04`)

`[fleet_mesh]` reuses the zero-`unsafe` encrypted transport design of `[ha_mesh]` (`ha_mesh/transport.rs:1-56`: pinned Ed25519 mutual authentication, ephemeral X25519 or hybrid `X25519MLKEM768` forward-secret key exchange, `HKDF-SHA256`, and `ChaCha20-Poly1305` with strictly monotonic `u64` nonces), **subject to strict cryptographic and operational separation**:

1. **Distinct wire magic and domain separation:** `[fleet_mesh]` uses wire banners `AFMS01` (classical X25519) and `AFMS02` (hybrid `X25519MLKEM768`), never `AHAM01`/`AHAM02` (`ha_mesh/transport.rs:36-38`). Every signature transcript and HKDF `info` label is bound to `ANTELOPE_FLEET_MESH_V1`:
   - `antelope-fleet-mesh-v1-client-hello` / `antelope-fleet-mesh-v1-server-hello`
   - `antelope-fleet-mesh-v1-aead-c2s` / `antelope-fleet-mesh-v1-aead-s2c`
   - `antelope-fleet-mesh-v2-pq-client-hello` / `antelope-fleet-mesh-v2-pq-server-hello`
   - `antelope-fleet-mesh-v2-pq-aead-c2s` / `antelope-fleet-mesh-v2-pq-aead-s2c`
   - `ANTELOPE_FLEET_DESC_V1` (signed `FleetNodeDescriptor`) and `ANTELOPE_FLEET_STRIDE_V1` (signed `StrideManifest`).
   Cross-protocol handshake or frame replay between `[ha_mesh]` and `[fleet_mesh]` fails unconditionally at both magic inspection and Ed25519 transcript verification.
2. **Distinct socket, keypair, and process authority:** `[fleet_mesh]` binds its own TCP port and loads its own Ed25519 identity key (`fleet_mesh.identity_key_file`). Startup validation MUST fail closed if `fleet_mesh.identity_key_file` resolves to the same key bytes as `ha_mesh.identity_key_file` or if `fleet_mesh.listen == ha_mesh.listen`.
3. **Zero quorum leakage:** API nodes, archive servers, exec workers, and `fleet-router` (`router_ro`) NEVER receive `[ha_mesh]` messages, NEVER vote in `HaQuorumEngine`, NEVER hold `HaSigningGate` leases, and NEVER store `safety.dat` quorum or threshold-BLS cosigner shares. On a producer node that runs both `[ha_mesh]` and `[fleet_mesh]`, `[fleet_mesh]` operates strictly as an outbound status/drain/stride publisher (and read-only peer observer) with zero write path into `HaQuorumEngine`, `HaFenceStore`, or `HaSafetyStore`.

### `FM-02` — Zero Consensus Impact & Zero Overhead When Disabled

1. **Consensus neutrality:** Phases 1–4A never alter block validation, transaction ordering, WASM host semantics, RAM deltas, SHiP output, or Savanna voting.
2. **Zero disabled overhead:** When `[storage].hot_row_cache_mb == 0` (default), `ChainState` runs directly on the raw `MdbxBackend` / `RedbBackend` / `MemBackend` with no cache wrapper allocated on the hot path. When `[fleet_mesh].enabled == false` (default), zero sockets open, zero gossip tasks spawn, and `ZstdSegmentStore::enforce_retention` runs unmodified.

### `FM-03` — Bounded Resources, Anti-Replay & Fail-Closed Admission

1. **Fail-closed cluster admission:** Every inbound and outbound `[fleet_mesh]` connection authenticates against `SHA-256(cluster_id)` and `chain_id` plus either a static pinned Ed25519 allowlist (`[fleet_mesh.peers]`) or an operator-pinned Ed25519 cluster CA public key (`cluster_ca_pubkey`) issuing short-lived signed `FleetNodeCert` grants binding `(node_id, node_pubkey, allowed_roles, not_before, not_after)`. Unrecognized peers, expired certificates, or role claims outside `allowed_roles` are dropped before frame dispatch.
2. **Anti-replay monotonicity:** Handshakes enforce `±30 s` clock skew (`MAX_HANDSHAKE_SKEW_MS = 30_000`, matching `ha_mesh/transport.rs:44`) plus a 60 s seen-nonce bloom/set. Gossiped `FleetNodeDescriptor` records require strictly monotonic `(epoch, seq)` per `node_id` and bounded `ttl_ms` (default `15_000 ms`, max `60_000 ms`).
3. **Hard memory & fanout caps:**
   - `MAX_MESH_FRAME_BYTES = 4 MiB` (matching `ha_mesh/transport.rs:40`)
   - `MAX_DESCRIPTOR_BYTES = 64 KiB`
   - `MAX_CLUSTER_PEERS = 256` (configurable ceiling; prevents descriptor table OOM)
   - `MAX_WARM_CONTRACTS = 64`, `MAX_QUARANTINED_RANGES = 64` per descriptor
   - Gossip fanout bounded to `K = 6` active links, max `2` descriptor broadcasts/sec/node (immediate bypass allowed for urgent `draining` transitions, rate-limited to 1/s).

### `FM-04` — Strict Privacy & Topology Non-Leakage Boundary

1. Operator mesh metadata — internal `[fleet_mesh]` addresses, private HTTP/SHiP/Deep API endpoints, `failure_domain` names, `capacity` telemetry, `warm_contracts` sketches, and peer rosters — MUST NEVER be serialized into:
   - public Antelope P2P `HandshakeMessage`, `TopologyReport` (`+topo1`, `p2p.rs:1042-1052`), or `+bpauth2` frames (`bp_peering/transport.rs:81-94`);
   - unauthenticated public Chain API responses (`/v1/chain/*`, `/v1/node/get_supported_apis`);
   - public SHiP WebSocket status/ABI frames.
2. Operator inspection endpoints (e.g., `/v1/fleet/status` on `antelope-node` monitor/admin port and `/api/v1/fleet_mesh` on `fleet-router`) inherit the existing fail-closed admin auth/loopback policy (`http_api.rs:147-152`, `FR: src/api.rs`).

### `FM-05` — Safe Prune Gate for Replicated Strides

When `[fleet_mesh.storage].safe_prune_gate = true` and a live `antelope-node` has `[blocks].max_retained_files` or `[ship].max_retained_files` (or `retain_blocks`) configured (`zstd_segment.rs:4090-4130`):

1. **No silent un-replicated unlink:** `enforce_retention` MUST NOT delete a local sealed stride (`<prefix>-<start>-<end>.{zblk,zseg}` + `.zidx`) until at least `target_rf` distinct, non-expired `archive_v2` peers in **distinct `failure_domain`s** advertise a matching `(data_sha256, index_sha256)` for that exact `(chain_id, kind, start_block, end_block)` AND the local node has verified each peer's signed manifest attestation (backed by periodic random-chunk challenge-response verification so a buggy/lying peer cannot satisfy `RF` without holding the bytes).
2. **Explicit disk-full & emergency override policy:** Blocking pruning while replication lags can fill local NVMe if left unmonitored. Therefore `FM-05` mandates two watermarks and an explicit policy:
   - `warn_free_disk_bytes` (default `15%` of filesystem or `50 GiB`): emits `WARN` logs and increments `antelope_fleet_prune_gate_blocked_strides` / `antelope_fleet_disk_pressure_level = 1`.
   - `critical_free_disk_bytes` (default `5%` of filesystem or `15 GiB`): sets `antelope_fleet_disk_pressure_level = 2` and follows `[fleet_mesh.storage].disk_emergency_policy`:
     - `"halt_alert"` (default, fail-closed for archival sources): continues refusing un-replicated deletion so history is never silently destroyed; operator resolves by adding archive capacity or running an explicit audited override (`antelope-node fleet prune-override --kind ship --range <start>-<end> --allow-under-rf`).
     - `"prune_if_rf_ge_1"` (explicit opt-in for non-archival live nodes): permits pruning the oldest stride once at least `1` verified remote replica exists, even if `1 < target_rf`.

### `FM-06` — `L1-01` MVCC Watermark Isolation

The L1 hot-row cache MUST NEVER violate snapshot isolation for concurrent off-thread MVCC readers:
- `[http].read_mode = "irreversible"` (`FinalizedReadView` + `BudgetedBackend`, `read_view.rs:573-679`),
- `DeepApiServer` watermark scans (`deep_api.rs:466-481`),
- Portable v8 snapshot exports (`snapshot_io.rs:4994-5872`).

Specifically, any read executed inside an active `FinalizedBackend::begin_read_scope()` pinned at finalized generation `G_pin` MUST return byte-identical values to the underlying MVCC `RO` transaction at `G_pin`. If `apply_batch` / `apply_batch_refs` has started or committed any newer generation (`G_cur != G_pin`), L1 MUST be bypassed transparently to the pinned backend `RO` transaction (`§2.4`).

---

## §2. Phase 1 — Scan-Resistant L1 Hot-Row Cache (`antelope-state`)

### §2.1 Problem Statement & Honest Empirical Framing

`antelope-node` currently executes finalized state reads directly against `MdbxBackend` (`mdbx_backend.rs:2230-2257`) or `RedbBackend`, relying entirely on the operating system page cache to keep hot B+tree leaf pages resident. That works well on a dedicated single-node host with abundant free RAM, but degrades sharply under real operator density:

1. **Multi-node host page-cache contention:** Running Vaulta, WAX, and Hyperion/Elasticsearch (or WormDB) on the same server puts all processes in competition for one kernel page cache. A single Elasticsearch merge, `snapshot` export (`for_each_in_slot`), or `DeepApi` full-table scan sweeps gigabytes through the OS page cache and evicts hot `eosio.token` / `eosio` / top-dApp contract rows.
2. **~50× OS page amplification on small rows:** `libmdbx` stores rows on 4 KiB OS pages (or 16 KiB on Apple Silicon). A typical Antelope `key_value_object` row (32 B key + 8 B payer + 16–64 B payload ≈ 56–104 B) sits on a 4,096 B page alongside unrelated cold accounts. Keeping 10 million randomly scattered hot rows warm in the OS page cache can pin 30–40 GiB of page cache, whereas a compact row-level L1 cache stores the exact same hot rows in ~1–1.5 GiB (~30–50× higher effective density).
3. **Cross-platform predictability:** Relying on kernel page-cache heuristics produces divergent tail latency across Linux (`vm.swappiness`, cgroup v2 `memory.high`), macOS, and Windows (where `NoWriteMap` + `FILE_FLAG_RANDOM_ACCESS` behaves differently under memory pressure). An explicit in-process byte-budgeted L1 delivers identical deterministic hit rates on all three OSes.
4. **Honest write-amplification framing (non-driver):** Production telemetry from live Vaulta `strict` nodes shows sustained NVMe write volume is already only **~8.5 GB/day (~3.1 TB/year)** — a tiny fraction of a standard enterprise NVMe drive's multi-PB TBW rating. **SSD wear is therefore NOT the driver for Phase 1.** Phase 1 is strictly a synchronous write-through read-isolation cache. Wider **write-back coalescing** (buffering dirty finalized rows in RAM across longer multi-minute intervals before flushing to MDBX) is explicitly deferred as a separate optional follow-on experiment because it trades crash-recovery replay time and MVCC visibility freshness (`[http].read_mode = "irreversible"`) for lower write IOPS — a tradeoff most operators do not need while Vaulta writes are ~8.5 GB/day.

### §2.2 Exact Crate Seam in `antelope-state`

Two candidate seams exist in `crates/storage/antelope-state`:

| Candidate Seam | Mechanism | Tradeoffs |
| --- | --- | --- |
| **A. `CachedFinalizedBackend<B: FinalizedBackend>` decorator (Recommended)** | New zero-`unsafe` wrapper struct in `antelope-state::l1_cache` implementing `FinalizedBackend` (`backend.rs:356`). Node runtime constructs `Arc<CachedFinalizedBackend<MdbxBackend>>` (or `Arc<dyn FinalizedBackend>`) when `hot_row_cache_mb > 0`, and bare `Arc<MdbxBackend>` when `0`. | **One coherent cache shared automatically** by `ChainState` (writer/head reads), `FinalizedReadView` (`read_mode = "irreversible"`), and `DeepApiServer`; zero invasive changes to `MdbxBackend`, `RedbBackend`, or `ChainState::live_overlay`; exact zero overhead when disabled (`FM-02`). |
| B. Integrated cache inside `ChainState<B>` | Private cache field inside `ChainState` (`state.rs:341`). | Invisible to off-thread `FinalizedReadView` (`read_view.rs:573`, which holds `Arc<dyn FinalizedBackend>` directly without `ChainState`), duplicating cache misses on irreversible HTTP reads and complicating MVCC generation handshakes. |

**Decision:** Implement **Option A (`CachedFinalizedBackend<B>`)** in a new module `crates/storage/antelope-state/src/l1_cache.rs` (zero `unsafe`, `#![forbid(unsafe_code)]`), exposed via `antelope_state::{CachedFinalizedBackend, L1CacheConfig, L1CacheStats, WarmContractEntry}`.

```text
                       ┌───────────────────────────────────────────────┐
                       │  ChainState (writer + head HTTP queries)      │
                       │    1. Check live_overlay (unfinalized writes) │
                       │    2. Miss -> backend.get / get_with_bytes    │
                       └───────────────────────┬───────────────────────┘
                                               │
  Off-thread FinalizedReadView (read_view.rs) ─┼─► Arc<CachedFinalizedBackend<B>>
  Off-thread DeepApiServer (deep_api.rs) ──────┤     ├─ MVCC gen check (FM-06 / L1-01)
  Snapshot export (snapshot_io.rs) ────────────┘     ├─ 64-shard S3-FIFO (byte-budgeted)
                                                     ├─ Top-K warm-contract sketch
                                                     └─ Inner B: MdbxBackend / RedbBackend
```

### §2.3 Scan-Resistant Eviction: Sharded S3-FIFO

Classic LRU suffers two well-known failures on blockchain state workloads: (1) a single sequential table scan or one-shot bot sweep flushes the entire cache, and (2) every cache hit mutates doubly-linked list pointers under an exclusive mutex, destroying multi-thread scaling across HTTP workers (`read_view_concurrency = 8..31`).

`CachedFinalizedBackend<B>` uses **S3-FIFO** (Yang et al., SOSP '23) partitioned into **64 cache-line-padded shards** indexed by `ahash`/`xxhash64(slot as u8, key)`:

- **Three logical queues per shard (byte-budgeted):**
  - **Small FIFO (`S`, 10% of shard bytes):** All newly admitted entries enter `S` with a 2-bit saturating access counter `freq = 0`.
  - **Main FIFO (`M`, 90% of shard bytes):** When `S` exceeds its byte budget, its tail entry is inspected:
    - If `freq > 0`, it is promoted to the head of `M` (resetting `freq = 0`).
    - If `freq == 0`, it is evicted immediately and its 64-bit `(slot, key)` fingerprint is pushed into the **Ghost FIFO (`G`)** (capped at `90%` of estimated entry count; stores only 8-byte hashes, zero values).
  - **Main eviction:** When `M` exceeds its byte budget, tail entries with `freq > 0` are decremented (`freq -= 1`) and reinserted at the head of `M` (Clock-style second chance); entries with `freq == 0` are evicted.
  - **Ghost hit fast-promotion:** If an admitted key's fingerprint is present in `G`, it bypasses `S` and inserts directly into `M` (capturing medium-period hot working sets like hourly DeFi settlements without letting 1-hit scans touch `M`).
- **Near-lock-free read hits:** On a shard read hit (`RwLock::read` on the shard), incrementing `freq` uses an `AtomicU8` saturating fetch-update (`min(val + 1, 3)`) without acquiring a write lock! Write locks are taken only on miss admission, eviction, or LIB batch invalidation.
- **Strict byte accounting:** Every entry tracks exact `entry_bytes = FIXED_OVERHEAD + key.len() + value_len`, where `FIXED_OVERHEAD = 48` B covers slot/hash/metadata/allocator overhead. Total shard budget is `hot_row_cache_mb * 1024 * 1024 / 64`. Any single row with `key.len() + value.len() > max_entry_bytes` (default `64 KiB`) bypasses L1 completely so multi-MB `Code` WASM blobs never evict thousands of small `KeyValue` rows.

### §2.4 Exact MVCC Watermark Isolation (`FM-06` / `L1-01`)

`FinalizedReadView` (`read_view.rs:679`) and `ChainState::begin_read_scope` (`state.rs:2652`) pin an MVCC `RO` transaction via `FinalizedBackend::begin_read_scope()` so every read in a request observes one consistent LIB block even while the chain writer commits newer LIBs via `apply_batch_refs` (`state.rs:1504`). If a concurrent HTTP worker pinned at `LIB = 100` read a row from an L1 cache that had already been updated to `LIB = 101`, the response would suffer a torn cross-block read.

`CachedFinalizedBackend<B>` prevents this with a zero-allocation **seqlock-style commit generation protocol**:

```rust
// Conceptual state inside CachedFinalizedBackend<B> (zero unsafe)
pub struct CachedFinalizedBackend<B: FinalizedBackend> {
    inner: B,
    cache_id: u64,
    /// Even = quiescent at finalized generation `g / 2`.
    /// Odd  = `apply_batch` / `clear_all` / `bulk_load` in progress.
    commit_gen: AtomicU64,
    shards: [CachePadded<RwLock<S3FifoShard>>; 64],
    warm_sketch: WarmContractSketch,
    metrics: L1CacheMetrics,
    cfg: L1CacheConfig,
}
```

1. **Pinning a read scope (`begin_read_scope`):**
   - Read `g1 = commit_gen.load(Ordering::Acquire)`.
   - Call `let inner_guard = self.inner.begin_read_scope()?;` (pins MDBX `PINNED_RO` or Redb `ReadTransaction` at a concrete MVCC snapshot).
   - Read `g2 = commit_gen.load(Ordering::Acquire)`.
   - Record thread-local scope `(cache_id, pinned_gen)`:
     - If `g1 == g2 && (g1 & 1) == 0`, store `pinned_gen = Some(g1)` (the pinned MVCC txn is proven to match quiescent cache generation `g1`).
     - Otherwise (a write raced while opening the `RO` txn), store `pinned_gen = None` (conservative bypass: every lookup in this scope reads straight from the pinned MVCC `RO` txn).
   - Return a combined RAII guard that pops the thread-local entry BEFORE dropping `inner_guard`.

2. **Point reads (`get` and `get_with_bytes`):**
   - Check slot allowlist (see §2.5). Non-eligible slots go directly to `self.inner`.
   - Inspect thread-local `pinned_gen` for `self.cache_id`:
     - **Inside a `begin_read_scope`:**
       - If `pinned_gen` is `None`, increment `bypasses_total{reason="mvcc_stale"}` and read `self.inner` directly (no L1 admission either, since the value may be historical!).
       - If `pinned_gen == Some(pg)`:
         1. Check `commit_gen.load(Ordering::Acquire) == pg`. If not equal, bypass straight to `self.inner` (no L1 admission).
         2. Probe shard under `RwLock::read` and copy/borrow value.
         3. Re-check `commit_gen.load(Ordering::Acquire) == pg` **after** reading the shard (Acquire fence). If `commit_gen` advanced concurrently while reading, discard the cached copy and fall back to `self.inner`!
         4. On L1 miss: read from `self.inner`, then admit into L1 **only if** `commit_gen.load(Ordering::Acquire) == pg` STILL holds (guarded under the shard write lock while re-verifying `commit_gen == pg` so a stale historical value can never overwrite a newer generation!).
     - **Outside a `begin_read_scope` (unpinned single-point lookup, including single-threaded `ChainState` writer):**
       - Sample `g1 = commit_gen.load(Ordering::Acquire)`. If odd, bypass to `self.inner`.
       - Probe shard; re-check `commit_gen.load(Ordering::Acquire) == g1`. On miss, read `self.inner` and admit only if `commit_gen == g1` under shard write lock.

3. **Synchronous write-through / invalidation (`apply_batch`, `apply_batch_refs`, `clear_all`, `begin_bulk_load`):**
   - `apply_batch` / `apply_batch_refs` executes on the single chain-writer thread:
     1. `let g_odd = commit_gen.fetch_add(1, Ordering::AcqRel) + 1;` (now odd — immediately signals every concurrent pinned reader to bypass L1 to its pinned MVCC `RO` txn!).
     2. Commit atomically to `self.inner.apply_batch_refs(ops, durability_override)`.
     3. **On `Ok(())`:** For each `op` in `ops` touching an eligible slot, acquire its shard write lock and:
        - `StorageWriteOp::Put { slot, key, value }`: if the key is already cached (present or negative) and `key.len() + value.len() <= max_entry_bytes`, update its bytes in-place (preserving its S3-FIFO position and updating byte accounting); if `> max_entry_bytes`, remove it. Uncached keys are **not** blindly inserted on write (write-around prevents write-only churn from polluting read cache).
        - `StorageWriteOp::Delete { slot, key }`: if cached, convert to `Absent` (if negative budget allows) or remove; never leave stale live bytes.
     4. **On `Err(e)`:** Fail closed — remove every `(slot, key)` in `ops` from L1 shards (cannot assume whether a partial error occurred), bump `commit_gen` to `g_odd + 1` (even), and return `Err(e)`.
     5. `commit_gen.fetch_add(1, Ordering::Release);` (now even `G_new = G_old + 2`; future scopes pin `G_new`, while any still-open scope pinned at `G_old` continues bypassing cleanly to its MDBX MVCC snapshot until dropped!).
   - `clear_all()` and `begin_bulk_load()` bump `commit_gen` to odd, purge all 64 shards (and reset `warm_sketch`), execute the inner call, and bump `commit_gen` back to even when finished (for `BulkLoadWriter`, inside `finish()` / `Drop`!).

### §2.5 Slot Eligibility, Scan Bypass, Negative Cache & Top-K Warm-Contract Sketch

- **Eligible point-lookup slots (`tables.rs:265-317`):**
  - **Cached:** `KeyValue` (`12`), `Account` (`0`), `AccountMetadata` (`1`), `Permission` (`18`), `PermissionLink` (`20`), `ResourceLimits` (`21`), `ResourceUsage` (`22`), `TableId` (`9`), and primary lookups on `Index64`..`IndexLongDouble` (`13..=17`).
  - **Bypassed by design:** `Code` (`10`, multi-MB WASM already cached by `WasmModuleCache`), `SnapshotMeta` (`26`, tiny watermark keys always checked via MVCC `RO` txn), `BlockState` (`25`), `Transaction` (`7`) / `TransactionByExpiration` (`32`, write-once/expire-once dedup keys with zero read reuse), and auxiliary secondary range slots (`27..=31`).
- **Explicit bulk/scan bypass:** `for_each_in_slot` (`snapshot_io.rs:4994`), `scan_prefix_at_watermark` / `scan_prefix_at_watermark_bounded` (`deep_api.rs:466`), and `lower_bound_while` / `upper_bound_while` / `prev_*_while` (`backend.rs:609-731`) ALWAYS delegate directly to `self.inner` without populating L1.
- **Bounded negative caching:** Repeated misses (e.g., `db_find_i64` probing absent user rows or `get_currency_balance` querying zero-balance accounts) are stored as a compact `CachedEntry::Absent` marker inside S3-FIFO with a dedicated sub-budget cap of **`15%` of `hot_row_cache_mb`**. Negative entries follow the same `commit_gen` isolation rules and are updated/invalidated synchronously on `Put`.
- **Top-K warm-contract sketch:** Whenever an L1 hit or admission occurs on `StorageSlot::KeyValue`, `TableId`, or `Index64..IndexLongDouble`, the first 8 bytes of the key are the big-endian `code: u64` contract name (`keys.rs:536`). Updating a per-shard tiny counter map merged every 5 s into a **Space-Saving Top-64 sketch** (exponential decay `weight *= 0.875` every 60 s, `< 8 KiB` RAM) tracks the hottest 32–64 contract accounts and their estimated hit share. Phase 2 gossips this compact list in `FleetNodeDescriptor.warm_contracts` (§3.2).

### §2.6 Configuration & Prometheus Metrics

New `[storage]` section (or `[node]` fields with `#[serde(deny_unknown_fields)]`, `config.rs:220`):

```toml
[storage]
hot_row_cache_mb = 0                 # Default 0 = disabled (FM-02 zero overhead); e.g. 2048 for 2 GiB L1
hot_row_cache_max_entry_bytes = 65536 # Skip rows > 64 KiB
hot_row_cache_negative_pct = 15       # Max % of budget for Absent tombstones (0..=50)
```

Exported via `monitor.rs` under the `antelope_state_l1_*` prefix:

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `antelope_state_l1_hits_total` | Counter | `slot` | L1 positive row hits served from RAM |
| `antelope_state_l1_negative_hits_total` | Counter | `slot` | L1 bounded-negative (`Absent`) hits |
| `antelope_state_l1_misses_total` | Counter | `slot` | L1 misses forwarded to inner backend |
| `antelope_state_l1_bypasses_total` | Counter | `reason` | Bypasses (`mvcc_stale`, `scan`, `oversize`, `bulk`, `slot_excluded`) |
| `antelope_state_l1_evictions_total` | Counter | `queue` | S3-FIFO evictions (`small`, `main`, `negative_cap`) |
| `antelope_state_l1_invalidations_total` | Counter | `op` | Synchronous write-through updates/deletes (`put_update`, `delete`, `clear_all`, `error_purge`) |
| `antelope_state_l1_resident_bytes` | Gauge | — | Current accounted L1 bytes (`<= capacity_bytes`) |
| `antelope_state_l1_capacity_bytes` | Gauge | — | Configured hard L1 byte budget |
| `antelope_state_l1_entries` | Gauge | `kind` | Resident entry count (`live`, `absent`, `ghost`) |

---

## §3. Phase 2 — `[fleet_mesh]` Dynamic Capability Discovery & `fleet-router` Smart Routing

### §3.1 Transport, Admission & Decentralized Zero-SPOF Gossip

`[fleet_mesh]` brings automatic topology awareness to `antelope-node`, `antelope-ship-archive`, and `fleet-router` without introducing any central coordinator:

- **Wire transport (`AFMS01` / `AFMS02`):** Reuses the exact encrypted framing and handshake state machine from `ha_mesh/transport.rs:176-450` (extracted into a shared internal crate/module `antelope-mesh-transport` parameterized by `TransportProfile { magic_v1, magic_v2_pq, domains }`), instantiated with `ANTELOPE_FLEET_MESH_V1` domain separation (`FM-01`). Post-handshake frames are `u32 LE <= 4 MiB` `ChaCha20-Poly1305` ciphertexts with monotonic `u64` nonces.
- **Admission (`FM-03`):** Supports two operator-chosen modes (both fail-closed):
  1. **Pinned peer allowlist (`peers = [{ id, address, public_key, allowed_roles }]`)** — identical operational UX to `[ha_mesh]` for small static clusters (3–15 nodes).
  2. **Operator Cluster CA (`cluster_ca_pubkey` + local `node_cert_file`)** — an offline operator Ed25519 key signs compact `FleetNodeCert` files binding `(cluster_id, chain_id, node_id, node_pubkey, allowed_roles, not_before, not_after)` plus an optional revocation list (`revoked_node_ids`). Adding a new API or archive box requires zero config edits on existing nodes!
- **Zero-SPOF partial-mesh gossip:**
  - Each node starts with `seeds = ["node-a.fleet.example:19543", "node-b.fleet.example:19543"]` (any 2+ stable nodes; seeds hold zero special authority after bootstrap).
  - Maintains `6..=8` persistent encrypted peer links, biasing peer selection to cover at least 2 distinct `failure_domain`s.
  - **Push-on-change + periodic anti-entropy:**
    - Normal heartbeat: node bumps `seq` and gossips its signed `FleetNodeDescriptor` every `2,000 ms` (or whenever `head`/`lib` advances past a delta threshold or `capacity` shifts significantly).
    - **Fast-path urgent events (`< 100 ms` propagation):** `draining` transition, `quarantined_ranges` addition, or newly sealed `StrideManifest` bypasses the 2 s cadence and floods immediately across all active mesh links.
    - **Anti-entropy digest sync:** Every `5,000 ms`, each pair exchanges a compact `DigestSync { [(node_id, epoch, seq)] }` and pulls any missing/newer descriptors (plus delta stride catalogs).
  - **Liveness expiry:** If no fresh descriptor with a higher `(epoch, seq)` arrives within `ttl_ms` (default `15,000 ms`), peers mark the node `stale` (excluded from new routing) and garbage-collect it after `3 * ttl_ms`.

### §3.2 Signed `FleetNodeDescriptor` Schema

Every node signs its own canonical descriptor (canonical JSON with deterministic field order — or optional canonical CBOR in v2 — strictly `<= 64 KiB`) using its Ed25519 `[fleet_mesh]` identity key over `SHA-256("ANTELOPE_FLEET_DESC_V1" || canonical_body_bytes)`:

```json
{
  "schema_version": 1,
  "node_id": "vaulta-api-01",
  "cluster_id": "vaulta-prod",
  "failure_domain": "dc1/rack-a",
  "chain_id": "aca376f206b8fc25a6ed44dbdc66547c36c6c33e3a119ffbeaef943642f0e906",
  "software": {
    "name": "antelope-node",
    "version": "0.2.0-beta.1",
    "git_rev": "ef8ff40"
  },
  "roles": ["live_api", "ship_live"],
  "endpoints": {
    "fleet_mesh": "198.51.100.11:19543",
    "http_api": "http://198.51.100.11:8888",
    "ship_ws": "ws://198.51.100.11:8080",
    "deep_api": null,
    "archive_http": null
  },
  "head": {
    "num": 481205412,
    "id": "1caea22400000000000000000000000000000000000000000000000000000000"
  },
  "lib": {
    "num": 481205409,
    "id": "1caea22100000000000000000000000000000000000000000000000000000000"
  },
  "lag_ms": 120,
  "storage_ranges": {
    "blocks":      { "begin": 470000001, "end": 481205413, "format": "native-v2" },
    "trace":       { "begin": 470000001, "end": 481205413, "format": "native-v2" },
    "chain_state": { "begin": 470000001, "end": 481205413, "format": "native-v2" },
    "finality":    { "begin": 470000001, "end": 481205413, "format": "native-v2" }
  },
  "sealed_strides": {
    "catalog_epoch": 481,
    "catalog_sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "stride_count": 11,
    "recent": [
      { "kind": "blocks", "start": 480000001, "end": 481000000, "data_sha256": "e3b0c442...", "index_sha256": "2c26b46b..." },
      { "kind": "ship",   "start": 480000001, "end": 481000000, "data_sha256": "7d865e95...", "index_sha256": "b5bb9d80..." }
    ]
  },
  "capacity": {
    "priority": 10,
    "weight": 100,
    "max_http_in_flight": 128,
    "http_in_flight": 19,
    "max_ship_sessions": 64,
    "ship_sessions": 12,
    "free_disk_bytes": 1825361100800,
    "cpu_load_pct": 24,
    "l1_cache_mb": 4096,
    "l1_hit_rate_bps": 9410
  },
  "warm_contracts": [
    { "code": "eosio.token", "share_bps": 2840 },
    { "code": "eosio",       "share_bps": 1910 },
    { "code": "defiboxswap", "share_bps": 870 }
  ],
  "draining": null,
  "quarantined_ranges": [],
  "supported_apis": [
    "/v1/chain/get_abi",
    "/v1/chain/get_account",
    "/v1/chain/get_block",
    "/v1/chain/get_block_header",
    "/v1/chain/get_block_info",
    "/v1/chain/get_currency_balance",
    "/v1/chain/get_info",
    "/v1/chain/get_raw_block",
    "/v1/chain/get_table_rows"
  ],
  "epoch": 1734200000,
  "seq": 4192,
  "timestamp_ms": 1734210000000,
  "ttl_ms": 15000,
  "sig": "ed25519-sig:<128-hex>"
}
```

**Design note on `sealed_strides` scaling:** A full 500M-block chain at `stride = 1_000_000` has 500 block strides + 500 SHiP strides (1,000 manifests). Embedding all 1,000 full SHA-256 manifests inside every 2 s gossip heartbeat would exceed `MAX_DESCRIPTOR_BYTES` (`64 KiB`). Instead, `FleetNodeDescriptor` carries `catalog_epoch` + `catalog_sha256` (Merkle/sorted-list digest of the full local catalog) plus the `recent` window (latest `<= 8` sealed strides, covering live `FM-05` pruning immediately). Peers fetch full/delta manifests on demand via `GetStrideCatalog { since_epoch }` whenever `catalog_sha256` changes!

**Canonical role vocabulary (`FleetRole`):**

| Role | Meaning | Can Join `[ha_mesh]`? |
| --- | --- | --- |
| `bp_active` / `bp_standby` | Producer node publishing read-only status/drain/stride info | Separate `[ha_mesh]` only (`FM-01`) |
| `sentry` | Public P2P / low-lag transaction push ingress | Never |
| `live_api` | Live Chain API node serving `get_table_rows`, `get_account`, `get_info`, etc. | Never |
| `ship_live` | Live SHiP WebSocket streamer covering recent/full tip | Never |
| `archive_v2` | Immutable `native-v2` stride host (`antelope-ship-archive` or archival `antelope-node`) | Never |
| `exec_worker` | Dedicated off-producer `send_read_only_transaction` / `compute_transaction` node | Never |
| `deep_api` | Dedicated `ADEP` v1 MVCC scanner / delta streamer (`deep_api.rs`) | Never |
| `router_ro` | Read-only `fleet-router` observer; subscribes to gossip, never stores strides | Never |

### §3.3 `fleet-router` Integration & Backward Compatibility

`fleet-router` joins `[fleet_mesh]` via a new optional listener block (`"fleet_mesh": { "enabled": true, "cluster_id": "...", "seeds": [...], "identity_key_file": "...", "cluster_ca_pubkey": "..." }`) with `roles = ["router_ro"]`:

1. **100% static backward compatibility:** Existing `config.json` listeners without `"fleet_mesh"` behave identically to `bb5aa1e`. When both static `servers` and `"fleet_mesh"` are configured on the same listener, they merge cleanly:
   - Static server entries remain pinned; static `priority`, `weight`, `enabled`, `push_servers`, and `/api/v1` operator overrides (`disable`/`drain`/`enable`) ALWAYS override mesh-advertised values.
   - Dynamic mesh nodes are materialized into `Server` / `ApiUpstream` entries filtered strictly by `expected_chain_id` (`FR: src/runtime.rs:63`), and reconciled into `ApiDirectory` + `FleetHub` using the existing transactional `Generation` reload + `inherit_observations` mechanism (`FR: src/runtime.rs:129-146`) — debounced (e.g. 250 ms coalesce window) so bursty restarts trigger a single generation swap with zero dropped SHiP connections.
   - Frozen `archive_v2` peers discovered over `[fleet_mesh]` STILL undergo `fleet-router`'s existing `Verification` identity cross-check (`FR: src/chain_api/directory.rs:36-104`, `probe.rs:293-394`) against `/v1/archive/describe` and `/v1/chain/get_block_info` (or signed `StrideManifest` seam IDs once verified), preserving fail-closed chain integrity.

2. **Instant zero-downtime drain propagation (`antelope-node drain`):**
   - Today, `antelope-node drain` (`main.rs:733`, `/v1/producer/drain` at `http_api.rs:3458`) coordinates producer quiet-window exit locally, while `fleet-router` only discovers an API node is going away after `DOWN_AFTER_FAILURES = 2` failed probes (`FR: src/chain_api/directory.rs:25`) or transport errors.
   - Under Phase 2, `antelope-node drain` (extended to non-producer API/SHiP nodes as a general graceful node drain) immediately sets `draining = Some(DrainSignal { reason, deadline_unix_ms })` and floods an urgent descriptor update over `[fleet_mesh]`.
   - `fleet-router` immediately marks that node `mesh_draining = true` in `ApiSlot` (`FR: src/chain_api/directory.rs:420-427`) and `UpstreamView` (`FR: src/fleet/view.rs:169`) within `< 100 ms` — stopping all new HTTP requests immediately and proactively migrating active SHiP sessions via `can_take_over` (`FR: src/fleet/planner.rs:253-267`) BEFORE the node closes its sockets!

3. **Contract-Affinity Bounded-Load Rendezvous Routing for `Route::State`:**
   - **Baseline limitation:** `FR: src/chain_api/pick.rs:418-450` (`state_order`) currently sorts eligible live APIs by `(priority, weighted_load, round_robin)`. With `N` live API nodes each holding a `4 GiB` Phase 1 L1 cache, round-robin causes every node to cache the same hottest `4 GiB` of contract rows.
   - **Zero-regression hint extraction (`FR: src/chain_api/hint.rs`):** Add `state_affinity_key(path: &str, body: &[u8]) -> Option<u64>` reusing the exact strict, zero-escape `top_level_value` parser already proven at `FR: src/chain_api/hint.rs:129-201`:
     - `/v1/chain/get_table_rows`, `/v1/chain/get_table_by_scope`, `/v1/chain/get_currency_balance`, `/v1/chain/get_currency_stats` -> extract top-level string `"code"`.
     - `/v1/chain/get_account`, `/v1/chain/get_abi`, `/v1/chain/get_raw_abi`, `/v1/chain/get_raw_code_and_abi`, `/v1/chain/get_code_hash` -> extract top-level string `"account_name"`.
     - Validate non-empty ASCII Antelope name (`1..=13` chars in `.1-5a-z`), hash to `u64` via FNV-1a (reusing `FR: src/fleet/planner.rs:147-158`).
     - Any body containing escapes, duplicate keys, floats, missing key, or invalid syntax returns `None` and falls back to existing round-robin `state_order` — **never** inventing parameter errors!
   - **Bounded-load weighted HRW in `state_order` (`FR: src/chain_api/pick.rs:418`):**
     - Partition up, non-busy, non-draining live APIs serving `path` and within `live_lag_blocks` of `fleet_head`.
     - When `affinity_key = Some(k)` and `[chain_api].state_affinity = true`:
       - Split candidates within each priority tier into `normal` (`in_flight < ceil(cap * overload_ratio)`, default `overload_ratio = 0.75`) and `overloaded` (`>= 75%` of `cap`).
       - Sort `normal` candidates by weighted HRW score `rendezvous(k, slot.endpoint)` (weighted by `slot.weight` using deterministic virtual buckets or log-weight scaling, matching `tier_cmp` at `FR: src/chain_api/pick.rs:144-154`), breaking ties by `slot.index`.
       - Append `overloaded` candidates behind `normal` sorted by `by_load` (`FR: src/chain_api/pick.rs:132-138`).
       - **Hot-spot protection:** If a single whale contract (e.g. `eosio.token` or a popular game) saturates pick #1 above `75%` of its concurrency slots, excess traffic automatically spills deterministically to HRW pick #2, then pick #3 — keeping p99 latency flat while still concentrating that contract on `2` nodes instead of all `N`!
       - **Warm-contract transition boost:** If a newly joined node is still warming up (`l1_hit_rate_bps < 5000` for its first 60 s), `fleet-router` can optionally keep routing a contract to an existing peer advertising it in `warm_contracts` while gradually shifting traffic, avoiding cold-start spikes during rolling upgrades.
       - **Fast failover:** On `503` (`BUSY_TTL = 2 s`, `FR: src/chain_api/pick.rs:36`), transport error, or `mesh_draining`, `next_attempt` (`FR: src/chain_api/pick.rs:547-559`) immediately tries HRW pick #2.

4. **Role-Aware Routing for `Route::Push` and `Route::Exec`:**
   - **`Route::Push` (`FR: src/chain_api/route.rs:190-192`, `pick.rs:513-531`):** When static `push_servers` is empty and `[fleet_mesh]` is active, `push_targets` filters for healthy, non-draining nodes carrying role `sentry` (preferred tier 0) or explicitly opted-in `bp_active` (tier 1, disabled by default unless `allow_push_to_bp = true`) whose `lag_ms <= push_max_lag_ms` (default `1,000 ms`), preserving single-attempt at-most-once write semantics (`FR: src/chain_api/upstream.rs:164-174`).
   - **`Route::Exec` (`send_read_only_transaction`, `compute_transaction`; `FR: src/chain_api/route.rs:189`, `mod.rs:654-657`):** Split from `state_order` into a dedicated `exec_order`:
     - Tier 0: healthy, non-draining nodes advertising role `exec_worker` (sorted by lowest `(in_flight / weight, cpu_load_pct)`).
     - Tier 1 (optional fallback when `exec_fallback_to_live_api = true`): `live_api` nodes listing the endpoint, strictly excluding `bp_active` and `bp_standby`.
     - Prevents runaway WASM dry-runs from exhausting `live_api` slots or threatening block-production latency.

---

## §4. Phase 3 — Distributed `native-v2` Stride Storage Fabric (`RF=N`)

Today, scaling multi-TB chain history requires operators to manually slice Spring logs (`HT: crates/slice-log/src/main.rs:1-100`), copy terabytes onto fixed archive hosts, and maintain static `role: "frozen"` ranges in `fleet-router`. Phase 3 turns sealed `native-v2` columnar Zstd strides (`ANTBLKZ2`/`ANTSHPZ2`, `zstd_segment.rs:1-161`) into a self-replicating, self-healing `RF=N` storage fabric.

### §4.1 Shared Zero-`unsafe` `antelope-native-v2` Reader Crate

To prevent format drift and allow `hyperion-tools` to read `native-v2` segments directly without repacking back to uncompressed Spring logs:

1. **Extract `antelope-native-v2` (published leaf crate):**
   - Extracted from `crates/node/antelope-node/src/{zstd_segment.rs, segment_catalog.rs}` into a standalone workspace crate (`crates/storage/antelope-native-v2`) with `#![forbid(unsafe_code)]`.
   - **Minimal dependency footprint:** `ruzstd`, `thiserror`, pure-Rust IEEE CRC-32, `sha2` (optional `manifest` feature) — **zero** `libmdbx`, **zero** `tokio`, **zero** `wasmtime`, **zero** `rs_abieos`. Publishable to crates.io so `hyperion-tools` and `fleet-router` never depend on git URLs.
   - **Exposes:**
     - `NativeV2SegmentReader` (read-only sealed `.zblk`/`.zseg` + `.zidx` reader with bounded `LruFdCache` + stream-aware decoded chunk cache and `StreamMask` selective decompression, `zstd_segment.rs:331-400`);
     - `verify_sealed_segment` (`O(1)` header/footer CRC-32 + `.zidx` alignment plus optional full chunk-by-chunk SHA-256/CRC scrub, `zstd_segment.rs:2167`);
     - `StrideManifest` codec & SHA-256 verification helpers.
2. **`hyperion-tools` integration (`HT: crates/core`, `ship-archive`, `archive-server`, `log-repair`):**
   - `HT: crates/core` (`hyperion-ship`) adds an optional feature `native-v2 = ["dep:antelope-native-v2"]` extending `catalog::Catalog` (`HT: crates/core/src/lib.rs:42`) with a unified segment enum (`SpringSegment | NativeV2Segment`).
   - **`antelope-ship-archive`** (`HT: crates/ship-archive/src/store.rs:1-300`, the frozen range server in `hyperion-tools` at `81da2f2`) gains native zero-repack serving of `.zblk` + `.zseg` stride directories over both SHiP WS (`session.rs`) and HTTP (`/v1/archive/describe`, `/v1/chain/{get_block_header,get_block_info,get_raw_block}`, `api/describe.rs:1-77`) — preserving selective decompression (`fetch_traces=true, fetch_deltas=false` skips `delta_zstd` completely!) and `First::prev` seam continuity checks (`store.rs:294-300`).
   - **`archive-server`** (`HT: crates/archive-server/src/main.rs:1-250`) reads `ANTSHPZ2` `trace_zstd`/`delta_zstd` frames directly for lazy ABI decoding without storing uncompressed Spring logs.
   - **`antelope-log-repair`** (`HT: crates/log-repair/src/main.rs:1-250`) gains `verify` and donor-source read support for `ANTBLKZ2`/`ANTSHPZ2` sealed strides alongside Spring logs.

### §4.2 Immutable `StrideManifest` Schema

Whenever `ZstdSegmentStore::rotate_active_segment` (`zstd_segment.rs:3684`) seals a stride (`blocks-<start>-<end>.zblk/.zidx` or `ship-<start>-<end>.zseg/.zidx`), it computes the content hashes (streaming in 256 KiB chunks off the consensus writer thread) and persists an immutable sidecar `<prefix>-<start>-<end>.manifest.json`:

```json
{
  "manifest_version": 1,
  "chain_id": "aca376f206b8fc25a6ed44dbdc66547c36c6c33e3a119ffbeaef943642f0e906",
  "kind": "ship",
  "stream_mask": 14,
  "start_block": 480000001,
  "end_block": 481000000,
  "frame_blocks": 64,
  "prev_block_id": "1c9c3800...",
  "first_block_id": "1c9c3801...",
  "last_block_id": "1cab7a40...",
  "data_sha256": "7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730",
  "data_size_bytes": 1948271616,
  "index_sha256": "b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c",
  "index_size_bytes": 250000,
  "sealed_by_node_id": "vaulta-live-01",
  "sealed_at_ms": 1734209900000,
  "sig": "ed25519-sig:<128-hex>"
}
```

- `prev_block_id` (`Option<Checksum256>`, `None` only when `start_block == 1`) gives `antelope-ship-archive` the exact `First::prev` link (`HT: crates/ship-archive/src/store.rs:294-300`) required for gapless stitched SHiP handoffs even when an archive node does not hold the immediately preceding stride!
- `data_sha256` and `index_sha256` make every sealed stride strictly content-addressed and verifiable end-to-end regardless of which peer served the bytes.

### §4.3 Failure-Domain-Aware Weighted Rendezvous Hashing (HRW) Placement

With zero central scheduler, every `archive_v2` node in the cluster deterministically computes ownership of every known stride `S = (chain_id, kind, start_block, end_block)` from the gossiped roster of eligible `archive_v2` nodes (non-draining, `free_disk_bytes > reserve_floor`):

1. **Deterministic fixed-point weighted HRW score:**
   - Compute `h = u64::from_le_bytes(SHA-256("ANTELOPE_HRW_V1" || chain_id || kind_u8 || start_block_le || end_block_le || node_id)[0..8])`.
   - Convert `h` to `u` in `(0, 1]` using a deterministic fixed-point table or 64-bit integer approximation of `score = weight / (-ln(u))` (higher score wins; integer-deterministic across x86_64/aarch64/Windows/Linux so every node agrees on the exact ranking with zero float rounding drift).
   - `weight` defaults to the node's configured `[fleet_mesh.storage].capacity_weight` (e.g. proportional to disk TB, `1..=10_000`), avoiding dynamic free-space oscillation that would otherwise cause continuous stride rebalancing as disks fill!
2. **Failure-domain-aware `RF=N` selection (`target_rf = 2` or `3`):**
   - Iterate candidates in descending `score` order:
     - Pass 1 (strict diversity): pick the highest-scored candidate whose `failure_domain` has NOT yet been selected, until `owners.len() == target_rf` or all failure domains are exhausted.
     - Pass 2 (degraded fallback): if the cluster currently has fewer than `target_rf` distinct failure domains, fill remaining slots by score and raise `antelope_fleet_rf_domain_degraded = 1`.
3. **Churn minimization:** Adding or removing 1 of `N` archive boxes moves only `~1/N` of strides — never triggering a cluster-wide reshuffle.

### §4.4 Streaming Pull, Atomic Installation & `FM-05` Safe Prune Gate

```mermaid
sequenceDiagram
  participant LIVE as antelope-node (live)
  participant MESH as fleet_mesh Gossip
  participant A1 as archive_v2 (rack-a)
  participant A2 as archive_v2 (rack-b)

  LIVE->>LIVE: Seal stride ENDZ + compute SHA-256
  LIVE->>MESH: Urgent FleetNodeDescriptor (recent stride)
  MESH->>A1: HRW rank #1 (rack-a) -> schedule pull
  MESH->>A2: HRW rank #2 (rack-b) -> schedule pull
  A1->>LIVE: GetStrideFile (1 MiB chunks, rate-limited)
  LIVE-->>A1: Encrypted AFMS chunks
  A1->>A1: Verify SHA-256 + verify_sealed_segment + atomic rename
  A1->>MESH: Advertise verified stride (rack-a)
  A2->>A1: GetStrideFile + verify + atomic install
  A2->>MESH: Advertise verified stride (rack-b)
  LIVE->>LIVE: FM-05 Safe Prune Gate: 2 distinct domains verified -> unlink old local stride
```

- **Streaming pull over `[fleet_mesh]`:**
  - `GetStrideFile { chain_id, kind, start_block, end_block, file: Data | Index | Manifest, offset: u64, length: u32 }` -> `StrideFileChunk { offset, bytes, eof }` (chunks `<= 1 MiB` inside `MAX_MESH_FRAME_BYTES = 4 MiB`).
  - Sender and receiver enforce independent token-bucket bandwidth caps (`max_replication_mbps`, default `150 MB/s`) and concurrency caps (`max_concurrent_pulls = 2`) so bulk archival replication never starves live HTTP or SHiP reads.
  - Receiver supports resumable pulls from `.tmp` offset if a TCP link resets mid-transfer.
- **Atomic installation (Windows & Unix safe):**
  - Stream to `<retained_dir>/.tmp.<name>.<pid>.<seq>`, hashing incrementally.
  - Verify `data_sha256` and `index_sha256` against `StrideManifest`, verify `first_block_id`/`last_block_id` via `antelope_native_v2::verify_sealed_segment`, call `sync_all()` on both files, close handles, atomically `rename()` `.zidx` then `.zblk`/`.zseg` + `.manifest.json`, call `sync_dir` (`segment_catalog.rs:311-322`), register in the live catalog, and publish an updated `FleetNodeDescriptor`.
- **`FM-05` Safe Prune Gate hook (`zstd_segment.rs:4090-4130`):**
  - Inject an optional `Arc<dyn PruneGate>` into `ZstdSegmentStore`:
    ```rust
    pub enum PruneDecision { Allow, Defer { current_rf: u8, target_rf: u8 } }
    pub trait PruneGate: Send + Sync {
        fn may_evict(&self, kind: SegmentKind, first_bn: u32, last_bn: u32) -> PruneDecision;
    }
    ```
  - Inside `enforce_retention`, before removing an expired segment, call `gate.may_evict(...)`. If `Defer`, leave the segment intact on disk, record the blocked count in `antelope_fleet_prune_gate_blocked_strides`, and re-check on the next tick/descriptor update (respecting `disk_emergency_policy` from `FM-05`).
  - **Proof-of-possession hardening:** Before counting an `archive_v2` peer toward `target_rf`, the live node (or any verifier) issues a lightweight `VerifyStrideChunk { stride_key, chunk_index, nonce }` returning the raw 32-byte chunk header + 8-byte trailer + `SHA-256(nonce || chunk_bytes)` (single `pread`, `< 1 ms`), preventing a corrupted or misconfigured peer from falsely satisfying `FM-05` using cached metadata alone.

### §4.5 Autonomous Self-Healing & `antelope-log-repair` Fallback

1. **Replica loss / host death:**
   - When an `archive_v2` peer remains missing from gossip beyond `heal_grace_secs` (default `1,800 s`, absorbing planned maintenance/reboots without unnecessary terabyte transfers), the remaining HRW roster deterministically shifts rank `RF + 1` into the active owner set.
   - That newly promoted node pulls the under-replicated strides from surviving replicas (preferring same-region/lowest-RTT healthy holders) until `RF = target_rf` is restored.
   - Once the old node returns (or a new node stabilizes for `2 * heal_grace_secs`), excess non-owner copies gracefully drop only after confirming `>= target_rf` owners hold verified copies (`FM-05`).
2. **Bit-rot / silent I/O corruption detection & healing:**
   - Background low-IOPS scrubber (`scrub_mbps`, default `25 MB/s`) cycles through local sealed strides verifying chunk CRC-32s and full file SHA-256s; live read errors trigger immediate verification of the affected stride.
   - **On corruption detected:**
     1. Immediately publish `(kind, start_block, end_block)` in `FleetNodeDescriptor.quarantined_ranges` so `fleet-router` routes around the damaged stride within `< 1 s` (integrating directly with `FR: src/models.rs:233-268` `BlockFailureQuarantine`).
     2. If another healthy peer holds a verified replica (`RF >= 1`): pull the clean copy to `.tmp`, verify `(data_sha256, index_sha256)`, atomically swap over the damaged file (evicting `LruFdCache` first for Windows safety, `segment_catalog.rs:209-219`), clear `quarantined_ranges`, and increment `antelope_fleet_stride_heals_total{reason="bitrot"}`.
     3. **If `RF == 0` (no surviving mesh replica, or corruption in a legacy Spring archive):** Keep the range quarantined, emit critical alert `antelope_fleet_stride_unrecoverable_total`, and hand off to **`antelope-log-repair`** (`HT: crates/log-repair/src/main.rs:27-48`) for human-approved offline extent reconstruction (`scan` -> `prepare` via external SHiP/sandbox replay -> `apply --approve <PLAN_SHA256>`).

---

## §5. Phase 4 — Horizontal Compute Offload & Future Opt-In Parallel Execution

### §5.1 Stage 4A — Zero-Consensus-Change Horizontal Compute Offload

Stage 4A delivers immediate, risk-free fleet throughput gains without touching consensus rules:

1. **Dedicated `exec_worker` tier (`Route::Exec`):**
   - Deploy read-only follower `antelope-node` instances with `roles = ["exec_worker"]`, `[http].read_only_threads > 0` (`config.rs:415-422`), and generous L1 caches.
   - `fleet-router` routes `POST /v1/chain/send_read_only_transaction` and `POST /v1/chain/compute_transaction` (`FR: src/chain_api/route.rs:189`) strictly to `exec_worker` nodes via `exec_order` (§3.3), isolating arbitrary user WASM simulations from `live_api` table queries and producers.
2. **Dedicated `deep_api` MVCC scanner tier:**
   - Dedicated `antelope-node` replicas (`roles = ["deep_api"]`) serve `ADEP` v1 `SCAN_PREFIX` / `SCAN_CONTRACT_ROWS` (`deep_api.rs:466-481`) and WormDB/Hyperion bulk backfills. Because long-running `MDBX` `RO` snapshots pin freelist page reuse (`read_view.rs:18-19`), isolating bulk scanners onto dedicated replicas keeps MDBX file size flat and tail latency tight on `live_api` and producer nodes.
3. **Off-path `repack`, snapshot export & `--tx-access-log` replay:**
   - Operators run periodic portable v8 snapshot exports (`for_each_in_slot`), `native-v2` offline repacks, and replay analytics on standby/worker nodes discovered via `[fleet_mesh]`, avoiding CPU/I/O spikes on primary API nodes.
4. **Optional remote signature pre-recovery (speculative ingress lane only):**
   - Under extreme public `Route::Push` storms (e.g., token mints or high-TPS game events), `sentry` nodes may optionally offload secp256k1/secp256r1/WebAuthn/PQ signature recovery for incoming `packed_transaction`s to idle `exec_worker` peers over `[fleet_mesh]` before submitting into the mempool.
   - **Strict safety rule:** Remote recovery is a purely speculative pre-filter/cache hint (`trx_id -> recovered_keys`). Consensus block validation and production ALWAYS perform local cryptographic verification on canonical block execution unless verified by the local process's own trusted signature cache.

### §5.2 Stage 4B — Future Opt-In Parallel Execution (Alcor v2 Protocol Experiment)

Before designing any consensus-level parallel execution engine, we grounded the analysis in real mainnet data captured with `antelope-node replay --tx-access-log` (`crates/core/antelope-chain/src/access_log.rs:1-67`) across **1,000 consecutive blocks** on both **Vaulta Mainnet** and **WAX Mainnet**:

| Mainnet 1,000-Block `--tx-access-log` Measurement | Tables-Only Critical-Path Speedup | With Payer Accounting Serialization | Primary Contention Bottleneck |
| --- | :---: | :---: | --- |
| **Vaulta Mainnet** | `1.84×` | **`1.53×`** | Per-tx CPU/NET payer updates (`resource_usage_object`, `tables.rs:91`) serialize transactions sharing relay/payer accounts |
| **WAX Mainnet** | `1.41×` | **`1.35×`** | Single hot row `farmersworld::rands #1` touched in **991 / 1,000 blocks** (~70% of block CPU); even excluding it, `zy3.ko` caps scaling at **`1.7×`** |

#### Honest Architectural Conclusion

These empirical measurements rule out speculative retro-parallelism (e.g., Block-STM / optimistic MVCC re-execution over legacy undeclared Antelope transactions) as a high-ROI priority:

- On legacy mainnet traffic, serializing on shared singleton contract rows (`farmersworld::rands #1`, `zy3.ko`, DEX pool state) and shared CPU/NET payers (`resource_usage_object`) limits speculative parallelism to **1.35×–1.53×** while adding substantial abort/re-execution complexity and consensus surface area.
- Building **cross-machine distributed shard execution** for legacy traffic would actually *regress* latency: every cross-node RPC hop adds `0.2–1.0 ms` inside a `500 ms` (or `200 ms` Alcor) block window while existing single-host multi-core CPUs (`Winch` / `Cranelift` + Phase 1 L1 cache) are nowhere near saturated.

#### Opt-In Protocol Design (Alcor v2 Experiment — Gated by Protocol Feature)

Rather than forcing speculative re-execution onto legacy traffic, Stage 4B proposes a clean, **100% backward-compatible opt-in protocol feature** prototyped on Alcor v2 testnet first:

1. **Declared Access-List Parallel Lane (Transaction Extension):**
   - A new protocol-feature-gated transaction extension `parallel_access_list_v1` lets transactions explicitly declare their `(code, scope, table, primary_key?)` read set and write set (supporting both row-level and whole-table locks) plus `parallel_lane = true`.
   - **Deterministic conflict partitioning:** Within a block, the block producer groups declared-access transactions into conflict-free parallel waves (deterministic wave boundaries recorded in a block extension, or deterministically derived by greedy graph coloring over canonical transaction order).
   - **Fail-closed trap on undeclared access:** During parallel wave execution, the WASM host adapter (`antelope-chain/src/host_adapter.rs`) enforces that every `db_*` read/write/scan lies strictly within the transaction's declared access set; any undeclared access fails deterministically (soft/hard fail per rules) — guaranteeing identical execution on 1 core or 32 cores with zero optimistic rollback nondeterminism.
   - **Legacy compatibility:** Existing transactions without `parallel_access_list_v1` execute untouched in the deterministic serial lane (before or after parallel waves per block ordering), preserving 100% Spring compatibility for all existing contracts.
2. **Deferred Per-Block Payer Settlement:**
   - To recover the Vaulta `1.84× -> 1.53×` gap caused by `resource_usage_object` payer contention, parallel-lane transactions verify CPU/NET/RAM headroom against a read-only wave-start snapshot of each billed account's available quota (splitting per-account budgets deterministically across concurrent txs in the same wave, or enforcing max 1 tx per payer per sub-wave if unsplit) and apply the summed resource-usage and RAM deltas deterministically in canonical `tx_index` order at the wave barrier.
3. **Discounted CPU Billing Incentive:**
   - Protocol parameters grant parallel-lane transactions a configurable CPU billing multiplier `< 1.0` (e.g., `0.5×` billed CPU weight on Alcor v2). This creates a direct economic incentive for high-volume dApps and games to replace global singleton rows (like `rands #1` or global counters) with per-user/sharded rows and declare access lists.
4. **Single-Host Multi-Core First; Cross-Machine Shards Strictly Deferred:**
   - Stage 4B executes parallel waves across a deterministic Rayon/scoped worker pool on a **single host** sharing `ChainState` + `CachedFinalizedBackend<B>` (sub-microsecond wave barrier, zero network serialization).
   - Cross-machine shard execution is explicitly out of scope until real declared-access-list mainnet workloads saturate 16–32 local cores on a single server.

---

## §6. Cross-Repo Staged Implementation Plan, Observability & Verification Matrix

### §6.1 Phased Cross-Repo PR Sequence

Every PR in this roadmap is independently shippable, preserves 100% backward compatibility when disabled, and respects the crate boundaries in [`docs/ARCHITECTURE-RULES.md`](../ARCHITECTURE-RULES.md).

| Stage | Target Repo | PR Scope & Exact Modules | Deliverable / Ship Gate |
| --- | --- | --- | --- |
| **P1-1** | `antelope-rust` | Add `crates/storage/antelope-state/src/l1_cache.rs` (`CachedFinalizedBackend<B>`, 64-shard S3-FIFO, `commit_gen` MVCC isolation, negative cache, Top-64 warm-contract sketch) | Unit + concurrency + `FM-06` (`L1-01`) watermark tests green |
| **P1-2** | `antelope-rust` | Wire `[storage].hot_row_cache_mb` in `config.rs`, instantiate wrapper in `node_runtime`, export `antelope_state_l1_*` in `monitor.rs` | Zero overhead when `0`; multi-node noisy-neighbor benchmark report |
| **P2-1** | `antelope-rust` | Extract shared zero-`unsafe` `antelope-mesh-transport` from `ha_mesh/transport.rs` parameterized by `TransportProfile`; add `AFMS01`/`AFMS02` + `ANTELOPE_FLEET_MESH_V1` | `FM-01` cross-protocol replay rejection tests green; `[ha_mesh]` unchanged |
| **P2-2** | `antelope-rust` | Add `[fleet_mesh]` gossip service (`FleetNodeDescriptor`, CA/pinned admission, urgent `antelope-node drain` broadcast, `/v1/fleet/status` admin view) | Multi-node local mesh convergence & `< 100 ms` drain propagation E2E |
| **P2-3** | `fleet-router` | Add `src/fleet_mesh/` read-only observer (`roles = ["router_ro"]`), `ApiDirectory`/`FleetHub` debounced reconciliation, instant `mesh_draining` & `quarantined_ranges` handling | 100% static `config.json` parity; zero dropped SHiP sessions on drain |
| **P2-4** | `fleet-router` | Extend `src/chain_api/hint.rs` (`state_affinity_key`), add bounded-load weighted HRW in `src/chain_api/pick.rs` (`state_order`), add `exec_order` & role-aware `push_targets` | Contract-affinity hit-rate multiplier & hot-contract spillover verified |
| **P3-1** | `antelope-rust` | Extract & publish zero-`unsafe` `antelope-native-v2` crate (`NativeV2SegmentReader`, `verify_sealed_segment`, `StrideManifest`); add `PruneGate` trait hook in `zstd_segment.rs:4090` | Clean crates.io dry-run; `antelope-node` depends on workspace `antelope-native-v2` |
| **P3-2** | `hyperion-tools` | Consume `antelope-native-v2` in `HT: crates/core` (`hyperion-ship` `native-v2` feature), `antelope-ship-archive`, `archive-server`, and `antelope-log-repair`; add `[fleet_mesh]` `archive_v2` agent to `antelope-ship-archive` | Zero-repack `ANTBLKZ2`/`ANTSHPZ2` serving + `/v1/archive/describe` verified |
| **P3-3** | `antelope-rust` + `hyperion-tools` | Implement failure-domain-aware HRW placement, rate-limited `GetStrideFile` streaming pull, `VerifyStrideChunk` proof-of-possession, `FM-05` Safe Prune Gate, and bit-rot scrubber/auto-healer | Rack-loss healing, bit-rot quarantine/heal, and `FM-05` prune-block chaos tests |
| **P4A** | `antelope-rust` + `fleet-router` | Document & test `exec_worker` + `deep_api` tiers and optional speculative signature pre-recovery over `[fleet_mesh]` | Heavy `Route::Exec` load causes zero p99 regression on `Route::State` / BP |
| **P4B** | `antelope-rust` (Alcor v2) | Experimental protocol feature `PARALLEL_ACCESS_LIST_V1`: transaction extension, host-adapter access-set trap, deferred wave payer settlement, discounted CPU weight, single-host worker pool | Bit-for-bit replay determinism (`1` core == `N` cores) + Alcor testnet benchmark |

### §6.2 Prometheus Observability Catalog

#### `antelope-node`
- **Phase 1 L1 Cache:** `antelope_state_l1_hits_total{slot}`, `antelope_state_l1_negative_hits_total{slot}`, `antelope_state_l1_misses_total{slot}`, `antelope_state_l1_bypasses_total{reason}`, `antelope_state_l1_evictions_total{queue}`, `antelope_state_l1_invalidations_total{op}`, `antelope_state_l1_resident_bytes`, `antelope_state_l1_capacity_bytes`, `antelope_state_l1_entries{kind}`.
- **Phase 2 `[fleet_mesh]`:** `antelope_fleet_mesh_peers{state="connected|stale"}`, `antelope_fleet_mesh_handshakes_total{proto="afms01|afms02",result="ok|rejected|replay"}`, `antelope_fleet_mesh_descriptors_rx_total{result="accepted|stale_seq|bad_sig|oversize"}`, `antelope_fleet_mesh_draining`, `antelope_fleet_mesh_gossip_rtt_seconds`.
- **Phase 3 Stride Fabric:** `antelope_fleet_storage_local_strides{kind}`, `antelope_fleet_storage_under_replicated_strides{kind}`, `antelope_fleet_rf_domain_degraded`, `antelope_fleet_prune_gate_blocked_strides{kind}`, `antelope_fleet_disk_pressure_level`, `antelope_fleet_stride_pull_bytes_total{kind}`, `antelope_fleet_stride_heals_total{reason="replica_loss|bitrot"}`, `antelope_fleet_stride_unrecoverable_total{kind}`, `antelope_fleet_scrub_errors_total{kind}`.

#### `antelope-ship-archive` (`hyperion-tools`)
- `ship_archive_native_v2_chunks_decompressed_total{stream}`, `ship_archive_native_v2_chunk_cache_hits_total`, `ship_archive_native_v2_chunk_cache_misses_total`, `ship_archive_mesh_owned_strides{kind}`, `ship_archive_mesh_pulls_inflight`, `ship_archive_mesh_quarantined_ranges`.

#### `fleet-router`
- `fleet_router_mesh_peers_discovered{role}`, `fleet_router_mesh_reconciliations_total`, `fleet_router_mesh_draining_upstreams`, `fleet_router_api_affinity_requests_total{mode="hrw_primary|hrw_spillover|warm_boost|unhinted_rr"}`, `fleet_router_api_exec_requests_total{tier="exec_worker|live_fallback"}`, `fleet_router_api_push_lag_rejections_total`.

### §6.3 Verification, Chaos & Benchmark Gate Matrix

| Gate ID | Invariant / Phase | Concrete Automated Test or Benchmark | Pass Criteria |
| --- | --- | --- | --- |
| **G-01** | `FM-01` | Cross-protocol replay suite: send valid `AFMS01`/`AFMS02` handshakes & frames to `[ha_mesh]` listener and `AHAM01`/`AHAM02` to `[fleet_mesh]`; test shared key/port config startup | `100%` immediate handshake rejection; startup fails closed on key/port collision; `fleet_mesh` peer cannot mutate `HaQuorumEngine` or `safety.dat` |
| **G-02** | `FM-02` | Disabled-mode microbenchmark & consensus lockstep (`hot_row_cache_mb = 0`, `fleet_mesh.enabled = false`) | Zero extra allocations on `FinalizedBackend::get`; identical replay state commitment hashes vs. baseline `ef8ff40` |
| **G-03** | `FM-06` (`L1-01`) | Concurrent MVCC watermark isolation stress test: pin 16 `FinalizedReadView` + `DeepApiServer` readers at `LIB = N` while writer commits 500 LIB batches mutating/deleting hot cached keys (plus injected `apply_batch` error) | `0` torn reads across 100k concurrent checks; pinned readers see `100%` block-`N` values; unpinned readers see `N+500`; failed batch leaves zero dirty L1 entries |
| **G-04** | Phase 1 | Multi-node noisy-neighbor benchmark: 2 co-located `antelope-node` instances (Vaulta + WAX snapshots) + concurrent background `for_each_in_slot` full scan / 4 GiB OS page-cache sweeper | L1 hit rate stays `>= 90%` on Zipfian hot-contract reads; `p99` `get_table_rows` latency drops materially vs. `hot_row_cache_mb = 0` with RSS bounded strictly `<= hot_row_cache_mb + 5%` |
| **G-05** | `FM-03`, `FM-04` | Fuzz & privacy leak suite: oversized descriptors (`> 64 KiB`), stale `(epoch, seq)` replays, revoked CA certs, unpinned peers, and full inspection of P2P `+topo1`/`+bpauth2` + public HTTP responses | `100%` invalid frames rejected within bounded RAM; `0` `[fleet_mesh]` addresses, failure domains, or warm-contract entries ever appear in public P2P or unauthenticated HTTP output |
| **G-06** | Phase 2 | `fleet-router` affinity & drain E2E: 3 mock live APIs + 1 `exec_worker` + 1 `sentry` over `[fleet_mesh]`; fire 10k `get_table_rows` across 200 contracts + 1 hot whale contract + trigger `antelope-node drain` | Distinct contracts partition cleanly across all 3 APIs; whale contract spills deterministically to pick #2 at `75%` load without `503` storm; `drain` removes node in `< 200 ms` with `0` failed client requests |
| **G-07** | `FM-05` & Phase 3 | Rack-aware `RF=2`/`RF=3` chaos simulation: 1 live node (`max_retained_files = 2`) + 4 `archive_v2` nodes across 3 racks; (a) sever network to block replication, (b) kill rack-b, (c) flip bytes in sealed `.zseg` on rack-a, (d) destroy all replicas (`RF=0`) | (a) Prune gate blocks deletion and raises `antelope_fleet_prune_gate_blocked_strides > 0`; (b) HRW heals onto rack-c after `heal_grace_secs`; (c) bit-rot triggers `quarantined_ranges` + auto-heal from rack-c; (d) `RF=0` stays quarantined and exports cleanly to `antelope-log-repair` |
| **G-08** | Stage 4A | Mixed HTTP load test: saturate `send_read_only_transaction` while running steady `get_table_rows` + block production | `Route::Exec` saturates `exec_worker` only; `live_api` `p99` and BP block-production lead times remain unaffected |
| **G-09** | Stage 4B | Alcor v2 parallel-lane property & determinism suite: randomized conflict graphs, intentional undeclared-access traps, shared-payer waves executed on `1`, `4`, and `16` threads | Bit-for-bit identical block receipts, SHiP deltas, and `RollingSha256CommitmentHook` state root across all thread counts |
