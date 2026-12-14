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

- **Phase 1 (§2):** A scan-resistant, byte-budgeted **S3-FIFO L1 hot-row cache** (`CachedFinalizedBackend<B>`) in `antelope-state` scoped in Phase 1A strictly to **off-thread read-only consumers** (`FinalizedReadView`, `DeepApiServer`, `account_query_index`, and SHiP delta read scopes — never `ChainState` writer consensus reads or BP/producer nodes in the initial release), with strict MVCC watermark isolation (`FM-06`/`L1-01`), DoS-hardened negative caching, and a Top-K warm-contract sketch.
- **Phase 2 (§3):** A decentralized, mutually authenticated, zero-SPOF **`[fleet_mesh]`** control plane (strictly isolated from `[ha_mesh]` producer signing quorums and public P2P) for CA/pin-anchored capability gossip, instant `antelope-node drain` propagation, **contract-affinity bounded-load rendezvous routing** in `fleet-router`, fail-static resilience, and role-aware `Route::Exec` (plus opt-in `Route::Push`) placement.
- **Phase 3 (§4):** A **distributed `native-v2` stride storage fabric (`RF=N`)** backed by a shared zero-`unsafe` reader crate (`antelope-native-v2`), failure-domain-aware Weighted Rendezvous Hashing (HRW) placement, streaming SHA-256-verified pull, a **Safe Prune Gate (`FM-05`)**, and autonomous bit-rot healing with `antelope-log-repair` fallback.
- **Phase 4 (§5):** **Horizontal compute offload (Stage 4A, zero consensus change)** for `Route::Exec`, `DeepApi` scans, and offline `repack`/replay/snapshots, followed by an honest, mainnet-measured design sketch for an **experimental opt-in declared-access-list parallel lane (Stage 4B)** prototyped on a test network under its own dedicated consensus specification.

### Explicit Non-Goals

- **No central coordinator or external metadata store:** `[fleet_mesh]` never requires etcd, ZooKeeper, Consul, or a leader-elected control plane. Membership and stride placement converge via bounded gossip and deterministic HRW hashing.
- **No merging into `[ha_mesh]` signing quorums:** API nodes, archive boxes, and `fleet-router` instances NEVER participate in `HaQuorumEngine` elections, signing leases, `safety.dat` quorums, or threshold-BLS cosigning (`FM-01`). Producer processes (`bp_active`/`bp_standby`) never bind an inbound `[fleet_mesh]` listener or parse peer descriptors.
- **No consensus changes in Phases 1–4A:** Determinism, WASM execution, RAM billing, SHiP output, and Savanna finality remain byte-identical to single-node `antelope-node`. Phase 1A keeps L1 completely off `ChainState` consensus reads. Only Stage 4B (§5.2) proposes an opt-in future protocol feature.
- **No SSD-wear justification for L1 caching:** Sustained state write volume is small relative to enterprise NVMe endurance. Phase 1 targets **read isolation, multi-node host density, and predictable p99 latency** — not write-endurance reduction.
- **No regression for standalone or static deployments:** When `hot_row_cache_mb = 0` and `[fleet_mesh]` is disabled, `antelope-node` incurs zero wrapper/CPU/RAM overhead (`FM-02`). `fleet-router` remains 100% compatible with static `config.json` server pools, static `push_servers` defaults, and `/v1/archive/describe` probing.

### High-Level Architecture & Trust Boundaries

```mermaid
flowchart TB
  subgraph PUBLIC["Public Untrusted Zone"]
    P2P["Antelope P2P Peers (+topo1, +bpauth2)"]
    CLIENTS["Public HTTP Chain API & SHiP WS Clients"]
  end

  subgraph EDGE["Operator Ingress Layer"]
    FR["fleet-router (roles: router_ro, fail-static)"]
  end

  subgraph HA["Isolated Producer HA Quorum (AHAM01/AHAM02, safety.dat)"]
    BP1["antelope-node (bp_active, NO inbound fleet_mesh)"]
    BP2["antelope-node (bp_standby, NO inbound fleet_mesh)"]
    WIT["HA Witness (ha_state.dat / SB-04)"]
    BP1 <-->|"ha_mesh ONLY"| BP2
    BP1 <-->|"ha_mesh ONLY"| WIT
    BP2 <-->|"ha_mesh ONLY"| WIT
  end

  subgraph FLEET["Operator [fleet_mesh] Plane (AFMS01/AFMS02, ANTELOPE_FLEET_MESH_V1)"]
    SENTRY["antelope-node (sentry / push_lane)"]
    API1["antelope-node (live_api + off-thread L1 S3-FIFO)"]
    API2["antelope-node (live_api + off-thread L1 S3-FIFO)"]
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
  FR -->|"Route::Push (static default)"| SENTRY
  FR -->|"Route::Exec"| EXEC
  FR -->|"Frozen Block/SHiP"| ARCH1
  FR -->|"Frozen Block/SHiP"| ARCH2

  BP1 -.->|"Outbound-only status/drain emit (or delegated to sentry)"| SENTRY
  API1 <-->|"Descriptor gossip & native-v2 stride pull (RF=N)"| ARCH1
  API2 <-->|"Descriptor gossip & native-v2 stride pull (RF=N)"| ARCH2
  ARCH1 <-->|"HRW replica heal (AFMS01/AFMS02)"| ARCH2
```

```text
Trust Plane Separation (Hard Cryptographic & Process Boundaries)
================================================================
1. Public P2P (+topo1 / +bpauth2)   : Untrusted internet / BP schedule peers. NEVER receives
                                      [fleet_mesh] endpoints, failure domains, or L1 sketches.
2. [ha_mesh] (AHAM01 / AHAM02)      : Producer & witness signing quorum ONLY (HA-01..HA-04).
                                      Pinned producer/witness keys; owns ha_state.dat & SB-04.
                                      Producer processes NEVER bind inbound [fleet_mesh] sockets
                                      and NEVER parse other nodes' [fleet_mesh] descriptors.
3. [fleet_mesh] (AFMS01 / AFMS02)   : Operator discovery, drain signals, warm-contract hints,
                                      and native-v2 stride replication. Distinct wire magic,
                                      HKDF domain (ANTELOPE_FLEET_MESH_V1), server-nonce +
                                      role-bound handshake, distinct port, and distinct keys.
```

---

## §0. Verified Cross-Repo Baseline

Every design seam in this RFC builds directly on primitives verified in the three pinned commits.

### §0.1 `eosrio/antelope-rust` (`ef8ff40`)

| Existing Primitive | Verified Evidence | Relevance to RFC |
| --- | --- | --- |
| `FinalizedBackend` trait (`get`, `get_with_bytes`, `begin_read_scope`, `scan_prefix_at_watermark_bounded`, `for_each_in_slot`, `apply_batch`, `apply_batch_refs`, `begin_bulk_load`, `clear_all`) + `impl<B> FinalizedBackend for Arc<B>` | `crates/storage/antelope-state/src/backend.rs:356-800` | Exact zero-`unsafe` exclusive-ownership wrapper seam for `CachedFinalizedBackend<B>` (§2). |
| `MvccWatermark` & atomic watermark+prefix scan (`ckpt:v1`/`ckpt:v2`) | `crates/storage/antelope-state/src/backend.rs:89-173`, `:419-502`; `state.rs:51-138` | Defines exact snapshot boundary enforced by `FM-06` (`L1-01`). |
| `ChainState<B>` live unfinalized overlay (`live_overlay`, `live_overlay_live`, `tombstone_skips`), `commit_irreversible_with_hook` (deduplicated per-slot `apply_batch_refs`), `begin_read_scope` | `crates/storage/antelope-state/src/state.rs:341-367`, `:812`, `:1370-1540`, `:2652` | Finalized writes flow through one deduplicated `apply_batch_refs` call per LIB batch; in Phase 1A `ChainState` reads bypass L1 while writes keep L1 coherent. |
| `MdbxBackend` (`NoWriteMap`, 34 perma-opened DBIs, `RO_POOL_SHARDS = 32`, `PinnedRoScopeGuard` restoring `prev`, `unpin_current_thread` before `RW` txn, `DEFAULT_MAX_READERS = 126`) | `crates/storage/antelope-state/src/mdbx_backend.rs:35-56`, `:195`, `:215-285`, `:450-501`, `:2230-2920` | Provides lock-free MVCC `RO` snapshots (`supports_snapshot_reads() == true`); nested `PinnedRoScopeGuard` and `unpin_current_thread` drive the §2.4 LIFO stack proof. |
| `ReversibleOverlay` bounded-RAM ring + `AWAL` disk spillover | `crates/storage/antelope-state/src/reversible.rs:16-136`, `:368-447` | Handles reversible forks & finality stalls cleanly above finalized L1. |
| 34 physical `StorageSlot`s (`0..=33`; `34..=35` reserved) & 32-byte BE primary KV key `(code, scope, table, pk)` | `crates/storage/antelope-state/src/tables.rs:265-320`; `keys.rs:534-584` | Enables zero-allocation `code: u64` extraction from `&key[0..8]` for the warm-contract Top-K sketch. |
| All off-thread MVCC read-scope consumers: `FinalizedReadView` (`[http].read_mode = "irreversible"`, `BudgetedBackend`), `DeepApiServer`, `account_query_index`, SHiP delta read scope, and portable v8 snapshot exports (`for_each_in_slot`) | `crates/node/antelope-node/src/read_view.rs:52-72`, `:242-249`, `:573-679`; `deep_api.rs:1-42`, `:466-481`; `account_query_index.rs:932`; `crates/core/antelope-chain/src/ship.rs:609`, `:648`; `crates/storage/antelope-state/src/snapshot_io.rs:307`, `:4994-5872` | Complete inventory of finalized readers governed by `FM-06` (`L1-01`) and targeted by Phase 1A. |
| `[ha_mesh]` Raft-lite quorum (`HA-01`..`HA-04`), `AHAM01`/`AHAM02` (`X25519` + `X25519MLKEM768` + pinned Ed25519 + `ChaCha20-Poly1305`), `MAX_MESH_FRAME_BYTES = 4 MiB` | `crates/node/antelope-node/src/ha_mesh/mod.rs:5-42`, `:279-360`; `transport.rs:36-56`, `:176-450`; `protocol.rs:65-71`, `:253-360` | Proven zero-`unsafe` encrypted transport foundation; extracted with golden `AHAM01`/`AHAM02` byte-equality tests and strict `FM-01` separation. |
| `native-v2` columnar Zstd stride store (`ANTBLKZ2`/`ANTSHPZ2`/`ANTTIPW2`, `DEFAULT_FRAME_BLOCKS = 64`, `DEFAULT_STRIDE = 1_000_000`, `verify_sealed_segment`, `enforce_retention`) | `crates/node/antelope-node/src/zstd_segment.rs:1-161`, `:2167`, `:4070-4130`; `block_log.rs:139-201`; `ship_store.rs:171-315`; `segment_catalog.rs:73-385` | Immutable sealed stride segments + `O(1)` verification + `enforce_retention` hook for `FM-05` Safe Prune Gate. |
| Configurable durability cadence (`strict`, `checkpoint`, `periodic`, `none`; `SB-04` never relaxed) | `crates/node/antelope-node/src/durability.rs:4-28`, `:71-196` | Grounds optional follow-on write-back discussion independently of Phase 1 read caching. |
| Off-thread HTTP API (`compute_transaction`, `send_read_only_transaction`, `/v1/producer/drain`, `/v1/node/get_supported_apis`), `antelope-node drain` CLI, and local parallel `PreRecoveryPool` | `crates/node/antelope-node/src/http_api.rs:125-186`, `:3242`, `:3322-3328`, `:3458-3472`; `producer.rs:3595-3635`; `main.rs:104`, `:733-752`, `:3654-3740`; `crates/core/antelope-chain/src/prerecover.rs:765` | Direct hook for instant `draining` gossip over `[fleet_mesh]`, `Exec` offloading, and why remote sig recovery is rejected (§5.1). |
| Strict `#[serde(deny_unknown_fields)]` TOML config (`NodeConfigFile`) & public P2P extensions `(+topo1,bpauth2)` | `crates/node/antelope-node/src/config.rs:1-5`, `:1423-1452`; `p2p.rs:1045-1052`; `bp_peering/transport.rs:81-94`, `:276-320` | Establishes config schema discipline and the public P2P privacy boundary (`FM-04`). |
| Opt-in `--tx-access-log` NDJSON collector (`TxAccessRecord`, `TxAccessCollector`) | `crates/core/antelope-chain/src/access_log.rs:1-114`; `crates/node/antelope-node/src/replay.rs:873` | Produced the 1,000-block Vaulta and WAX mainnet measurements grounding Stage 4B (§5.2). |

### §0.2 `eosrio/fleet-router` (`bb5aa1e`)

| Existing Primitive | Verified Evidence | Relevance to RFC |
| --- | --- | --- |
| Dual-client SHiP shadow comparator (`probe` and `tee` modes) already landed | FR: `src/shadow/mod.rs:1-12`, `:220-250` | Already tracks primary vs. shadow parity; `[fleet_mesh]` integrates cleanly beside it in `Runtime`. |
| HTTP Chain API route classifier (`Route::{Block, Info, State, Exec, Push, SupportedApis, Options, NotFound, IllegalTarget}`) | FR: `src/chain_api/route.rs:14-76`, `:175-223` | Exact route classes enhanced in Phase 2 (`State` contract affinity, `Exec` pool, opt-in `Push` sentry lane). |
| Consistent-hash chunk routing (`RENDEZVOUS_CHUNK_SHIFT = 12`) via `rendezvous(u64, &str)` FNV-1a HRW | FR: `src/chain_api/pick.rs:43`, `:144-154`; `src/fleet/planner.rs:147-158` | Proves HRW cache-affinity pattern already works for frozen blocks; generalized to `Route::State` contracts. |
| Pure planner (`plan_block`, `state_order`, `info_primary`, `push_targets`, `next_attempt`, `BUSY_TTL = 2s`) | FR: `src/chain_api/pick.rs:36`, `:229-559`; `src/chain_api/mod.rs:647-660`, `:833-858` | Today `state_order` uses priority -> weighted load -> round-robin for both `State` and `Exec`; clean drop-in upgrade seam. |
| Strict fc-compatible zero-escape top-level JSON extractor (`top_level_value`, `TopLevel`) | FR: `src/chain_api/hint.rs:1-13`, `:61-201` | Reused verbatim to extract `"code"` / `"account_name"` hints safely without inventing parameter errors. |
| `ApiDirectory`, `ApiSlot`, `Verification`, and active probes (`/v1/chain/get_info`, `/v1/node/get_supported_apis`, `/v1/archive/describe`) | FR: `src/chain_api/directory.rs:25-104`, `:140-442`; `src/chain_api/probe.rs:58-80`, `:239-394` | Preserved 100% for backward compatibility; `[fleet_mesh]` reconciles into `ApiDirectory` and `FleetHub` while keeping active `chain_id` probes for every role. |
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

### `FM-01` — Cryptographic, Process & Authority Isolation from `[ha_mesh]` (`HA-01`..`HA-04`)

`[fleet_mesh]` builds on the zero-`unsafe` encrypted transport foundation of `[ha_mesh]` (`ha_mesh/transport.rs:1-56`: pinned Ed25519 mutual authentication, ephemeral X25519 or hybrid `X25519MLKEM768` forward-secret key exchange, `HKDF-SHA256`, and `ChaCha20-Poly1305` with strictly monotonic `u64` nonces), **subject to strict cryptographic, process, and operational separation**:

1. **Distinct wire magic and domain separation:** `[fleet_mesh]` uses wire banners `AFMS01` (classical X25519) and `AFMS02` (hybrid `X25519MLKEM768`), never `AHAM01`/`AHAM02` (`ha_mesh/transport.rs:36-38`). Every signature transcript and HKDF `info` label is bound to `ANTELOPE_FLEET_MESH_V1` AND includes an explicit initiator/responder role byte (`0x01` initiator, `0x02` responder) plus a server-sent random nonce (§3.1):
   - `antelope-fleet-mesh-v1-client-hello` / `antelope-fleet-mesh-v1-server-hello` / `antelope-fleet-mesh-v1-client-auth`
   - `antelope-fleet-mesh-v1-aead-c2s` / `antelope-fleet-mesh-v1-aead-s2c`
   - `antelope-fleet-mesh-v2-pq-client-hello` / `antelope-fleet-mesh-v2-pq-server-hello` / `antelope-fleet-mesh-v2-pq-client-auth`
   - `antelope-fleet-mesh-v2-pq-aead-c2s` / `antelope-fleet-mesh-v2-pq-aead-s2c`
   - `ANTELOPE_FLEET_DESC_V1` (signed `FleetNodeDescriptor`), `ANTELOPE_FLEET_STRIDE_V1` (signed `StrideManifest`), and `ANTELOPE_FLEET_CRL_V1` (signed `FleetRevocationList`).
   Cross-protocol handshake or frame replay between `[ha_mesh]` and `[fleet_mesh]` fails unconditionally at both magic inspection and Ed25519 transcript verification.
2. **Distinct socket, keypair, and key-collision fail-closed checks:** `[fleet_mesh]` binds its own TCP port and loads its own Ed25519 identity key (`fleet_mesh.identity_key_file`). Startup validation MUST fail closed if:
   - `fleet_mesh.identity_key_file` collides in raw key material with ANY of: `ha_mesh.identity_key_file`, any configured producer block-signing key (`[producer].signature_providers`), any Savanna BLS finalizer key, or any `+bpauth2` sentry peering key (`[p2p].bp_peering`);
   - `fleet_mesh.listen` conflicts in port/interface scope with `ha_mesh.listen`, `p2p.listen`, `p2p.bp_listen`, `http.listen`, `ship.listen`, or `deep_api.listen` — explicitly comparing wildcard bindings (`0.0.0.0:P` / `[::]:P`) against any specific `<ip>:P` on the same port `P`.
3. **Producer process isolation (zero inbound `[fleet_mesh]` attack surface on BPs):** Because BP/producer processes hold hot signing keys in memory, nodes configured as `bp_active` or `bp_standby` **NEVER bind an inbound `[fleet_mesh]` TCP listener and NEVER parse other members' untrusted descriptors or stride requests**. Producers either run in **outbound-only write-only emitter mode** (pushing their own signed status/drain/stride announcements to a pinned local `sentry` without accepting inbound connections or reading peer gossip) or delegate fleet publication entirely to a co-located `sentry`.
4. **Zero quorum leakage:** API nodes, archive servers, exec workers, sentries, and `fleet-router` (`router_ro`) NEVER receive `[ha_mesh]` messages, NEVER vote in `HaQuorumEngine`, NEVER hold `HaSigningGate` leases, and NEVER store `safety.dat` quorum or threshold-BLS cosigner shares.
5. **Immutable `[ha_mesh]` wire compatibility:** Extracting a shared `antelope-mesh-transport` crate MUST be gated by golden byte-equality tests for `AHAM01` and `AHAM02` handshake transcripts and AEAD frames captured before and after refactoring, proving `[ha_mesh]` wire bytes never change.

### `FM-02` — Zero Consensus Impact & Zero Overhead When Disabled

1. **Consensus neutrality (Phase 1A strict scoping):** Phases 1–4A never alter block validation, transaction ordering, WASM host semantics, RAM deltas, SHiP output, or Savanna voting. In Phase 1A, `CachedFinalizedBackend<B>` serves **off-thread read-only consumers ONLY** (`FinalizedReadView`, `DeepApiServer`, `account_query_index`, and SHiP delta read scopes) and is **NEVER used for `ChainState` consensus writer reads or enabled on BP/producer nodes**. Promotion of L1 to `ChainState` reads is gated behind a separate **Phase 1B consensus-promotion gate** (§2.2, `G-02`).
2. **Zero disabled overhead:** When `[storage].hot_row_cache_mb == 0` (default), `antelope-node` constructs the bare `MdbxBackend` / `RedbBackend` / `MemBackend` with zero cache wrapper allocated on any hot path. When `[fleet_mesh].enabled == false` (default), zero sockets open, zero gossip tasks spawn, and `ZstdSegmentStore::enforce_retention` runs unmodified.

### `FM-03` — Bounded Resources, Anti-Replay & Fail-Closed Admission

1. **Fail-closed cluster admission with authoritative identity:** Every inbound and outbound `[fleet_mesh]` connection authenticates against `SHA-256(cluster_id)` and `chain_id` plus either a static pinned Ed25519 allowlist (`[fleet_mesh.peers]`) or an operator-pinned Ed25519 cluster CA public key (`cluster_ca_pubkey`) verifying a short-lived signed `FleetNodeCert`. **`node_id`, `allowed_roles`, and `failure_domain` are taken authoritatively from the pinned allowlist entry or CA-signed `FleetNodeCert` — NEVER self-declared inside `FleetNodeDescriptor`** (§3.2). Unrecognized peers, expired/revoked certificates, or role claims outside `allowed_roles` are dropped before frame dispatch.
2. **Anti-replay & anti-shadowing monotonicity:** Transport handshakes bind a **server-sent 32-byte challenge nonce** and explicit initiator/responder role tags into signed transcripts (§3.1). Gossiped `FleetNodeDescriptor` records require strictly monotonic `(epoch, seq)` per `node_id`, bound `epoch <= local_unix_secs + max_skew_secs` (preventing a malicious or buggy `epoch = u64::MAX` from permanently shadowing future incarnations), and compute `ttl_ms` expiry strictly from **local monotonic receipt time** (never sender `timestamp_ms`).
3. **Hard memory & fanout caps:**
   - `MAX_MESH_FRAME_BYTES = 4 MiB` (matching `ha_mesh/transport.rs:40`)
   - `MAX_DESCRIPTOR_BYTES = 64 KiB`
   - `MAX_CLUSTER_PEERS = 256` (configurable ceiling; prevents descriptor table OOM)
   - `MAX_WARM_CONTRACTS = 64`, `MAX_QUARANTINED_RANGES = 64` per descriptor
   - Gossip fanout bounded to `K = 6` active links, max `2` descriptor broadcasts/sec/node (urgent `draining`/`quarantined_ranges` bypass rate-limited to `1/s`).

### `FM-04` — Strict Privacy & Topology Non-Leakage Boundary

1. Operator mesh metadata — internal `[fleet_mesh]` addresses, private HTTP/SHiP/Deep API endpoints, `failure_domain` names, `capacity` telemetry, `warm_contracts` sketches, and peer rosters — MUST NEVER be serialized into:
   - public Antelope P2P `HandshakeMessage`, `TopologyReport` (`+topo1`, `p2p.rs:1042-1052`), or `+bpauth2` frames (`bp_peering/transport.rs:81-94`);
   - unauthenticated public Chain API responses (`/v1/chain/*`, `/v1/node/get_supported_apis`);
   - public SHiP WebSocket status/ABI frames.
2. Operator inspection endpoints (e.g., `/v1/fleet/status` on `antelope-node` monitor/admin port and `/api/v1/fleet_mesh` on `fleet-router`) inherit the existing fail-closed admin auth/loopback policy (`http_api.rs:147-152`, `FR: src/api.rs`).

### `FM-05` — Safe Prune Gate for Replicated Strides

When `[fleet_mesh.storage].safe_prune_gate = true` and a live `antelope-node` has `[blocks].max_retained_files` or `[ship].max_retained_files` (or `retain_blocks`) configured (`zstd_segment.rs:4090-4130`):

1. **No silent un-replicated unlink:** `enforce_retention` MUST NOT delete a local sealed stride (`<prefix>-<start>-<end>.{zblk,zseg}` + `.zidx`) until at least `target_rf` distinct, non-expired `archive_v2` peers in **distinct CA/pin-authoritative `failure_domain`s** advertise a matching canonical `StrideManifest` `(data_sha256, index_sha256)` AND pass multiple fresh random-chunk `VerifyStrideChunk` challenges immediately before unlink (§4.4).
2. **Honest threat model:** `FM-05` + `VerifyStrideChunk` protects against software bugs, stale metadata, silent disk corruption, and operator misconfiguration (such as placing two replicas on the same rack or misconfigured retention). It does **not** claim Byzantine proof-of-storage against a malicious compromised cluster member relaying chunk challenges to another holder; cluster membership remains an authenticated operator trust boundary (`FM-03`).
3. **ENOSPC protection & disk-full emergency policy:** Blocking pruning while replication lags can fill local NVMe if left unmonitored. Operators SHOULD place `state-mdbx` on a separate mount or quota from `blocks/` and `ship/` whenever `safe_prune_gate = true`. Regardless of layout, `FM-05` enforces two watermarks set well above filesystem `ENOSPC`:
   - `warn_free_disk_bytes` (default `15%` of filesystem or `50 GiB`): emits `WARN` logs and raises `antelope_fleet_prune_gate_blocked_strides > 0` and `antelope_fleet_disk_pressure_level = 1`.
   - `critical_free_disk_bytes` (default `5%` of filesystem or `25 GiB`, strictly above MDBX growth reserve): sets `antelope_fleet_disk_pressure_level = 2` and follows `[fleet_mesh.storage].disk_emergency_policy`:
     - `"halt_alert"` (default, fail-closed for archival sources): cleanly pauses/halts non-critical log ingestion BEFORE `state-mdbx` can hit `ENOSPC`, keeps un-replicated history intact on disk, and alerts the operator to add archive capacity or issue an explicit audited override (`antelope-node fleet prune-override --kind ship --range <start>-<end> --allow-under-rf`).
     - `"prune_if_rf_ge_1"` (explicit opt-in for non-archival live nodes): permits pruning the oldest stride once at least `1` verified remote replica exists, even if `1 < target_rf`, falling back to clean write-halt before `ENOSPC` if `RF == 0`.

### `FM-06` — `L1-01` MVCC Watermark Isolation

The L1 hot-row cache MUST NEVER violate snapshot isolation for any concurrent off-thread MVCC reader:
1. `[http].read_mode = "irreversible"` (`FinalizedReadView` + `BudgetedBackend`, `read_view.rs:573-679`),
2. `DeepApiServer` watermark scans (`deep_api.rs:466-481`),
3. `account_query_index` background seeding (`account_query_index.rs:932`),
4. SHiP delta read scopes (`crates/core/antelope-chain/src/ship.rs:609`, `:648`),
5. Portable v8 snapshot exports (`snapshot_io.rs:4994-5872`).

Any read executed inside an active `FinalizedBackend::begin_read_scope()` (including arbitrarily nested scopes) pinned at finalized generation `G_pin` MUST return byte-identical values to the underlying MVCC `RO` transaction at `G_pin`. If `apply_batch` / `apply_batch_refs` / `clear_all` / `begin_bulk_load` has started or committed any newer generation (`G_cur != G_pin`), or if an outer scope resumes after an inner scope committed/unpinned, L1 MUST bypass transparently to the pinned backend `RO` transaction (`§2.4`).

---

## §2. Phase 1 — Scan-Resistant L1 Hot-Row Cache (`antelope-state`)

### §2.1 Problem Statement & Honest Empirical Framing

`antelope-node` currently executes finalized state reads directly against `MdbxBackend` (`mdbx_backend.rs:2230-2257`) or `RedbBackend`, relying entirely on the operating system page cache to keep hot B+tree leaf pages resident. That works well on a dedicated single-node host with abundant free RAM, but degrades sharply under real operator density:

1. **Multi-node host page-cache contention:** Running Vaulta, WAX, and Hyperion/Elasticsearch (or WormDB) on the same server puts all processes in competition for one kernel page cache. A single Elasticsearch merge, `snapshot` export (`for_each_in_slot`), or `DeepApi` full-table scan sweeps gigabytes through the OS page cache and evicts hot `eosio.token` / `eosio` / top-dApp contract rows.
2. **~50× OS page amplification on small rows:** `libmdbx` stores rows on 4 KiB OS pages (or 16 KiB on Apple Silicon). A typical Antelope `key_value_object` row (32 B key + 8 B payer + 16–64 B payload ≈ 56–104 B) sits on a 4,096 B page alongside unrelated cold accounts. Keeping 10 million randomly scattered hot rows warm in the OS page cache can pin 30–40 GiB of page cache, whereas a compact row-level L1 cache stores the exact same hot rows in ~1–2 GiB (dramatically higher effective density even after full structural overhead accounting).
3. **Cross-platform predictability:** Relying on kernel page-cache heuristics produces divergent tail latency across Linux (`vm.swappiness`, cgroup v2 `memory.high`), macOS, and Windows (where `NoWriteMap` + `FILE_FLAG_RANDOM_ACCESS` behaves differently under memory pressure). An explicit in-process byte-budgeted L1 delivers identical deterministic hit rates on all three OSes.
4. **Honest write-amplification framing (non-driver):** Sustained state write volume is small relative to enterprise NVMe endurance. **SSD wear is therefore NOT the driver for Phase 1.** Phase 1 is strictly a synchronous write-through read-isolation cache. Wider **write-back coalescing** (buffering dirty finalized rows in RAM across longer multi-minute intervals before flushing to MDBX) is explicitly deferred as a separate optional follow-on tradeoff because it increases crash-recovery replay windows and delays MVCC visibility freshness (`[http].read_mode = "irreversible"`) for marginal write savings.

### §2.2 Exact Crate Seam, Exclusive Ownership & Phase 1A vs. 1B Consensus Boundary

Two candidate seams exist in `crates/storage/antelope-state`:

| Candidate Seam | Mechanism | Tradeoffs |
| --- | --- | --- |
| **A. Exclusive-owner `CachedFinalizedBackend<B: FinalizedBackend>` with typed `ReadCachedView` + `WriterBypassView` (Recommended)** | Zero-`unsafe` wrapper in `antelope-state::l1_cache` that **solely owns `B`** (exposes NO raw `inner()` accessor) and hands out two `FinalizedBackend` views over `Arc<CachedFinalizedBackend<B>>`: (1) `ReadCachedView` (read-only; serves L1 hits to off-thread readers subject to `FM-06`), and (2) `WriterBypassView` (used by `ChainState` in Phase 1A: routes ALL writes through `commit_gen` + synchronous L1 write-through/invalidation while forwarding ALL consensus reads straight to `inner`!). When `hot_row_cache_mb == 0`, bare `Arc<B>` is used (`FM-02`). | **Guarantees both exclusive write visibility AND zero consensus exposure in Phase 1A:** impossible for any write to bypass `commit_gen`/L1 invalidation, impossible for L1 bugs to diverge consensus on `ChainState` or BPs, and shared automatically across all off-thread readers (`FinalizedReadView`, `DeepApiServer`, `account_query_index`, SHiP delta read scopes). |
| B. Integrated cache inside `ChainState<B>` | Private cache field inside `ChainState` (`state.rs:341`). | Invisible to off-thread `FinalizedReadView` (`read_view.rs:573`) and `account_query_index` (`account_query_index.rs:932`), which hold `Arc<dyn FinalizedBackend>` directly without `ChainState`, and couples cache code into the consensus writer path immediately. |

**Decision & Staged Rollout Boundary:**
- **Phase 1A (Initial Release — Off-Thread Read Consumers Only):** `CachedFinalizedBackend<B>` serves ONLY off-thread read-only consumers (`FinalizedReadView`, `DeepApiServer`, `account_query_index`, and SHiP delta read scopes via `ReadCachedView`). `ChainState` holds `WriterBypassView` so every finalized write (`apply_batch`, `apply_batch_refs`, `clear_all`, `begin_bulk_load`) updates `commit_gen` and synchronously updates/invalidates L1, while `ChainState` consensus reads **never** read from L1. BP/producer nodes refuse `[storage].hot_row_cache_mb > 0` in Phase 1A (fail-closed startup check).
- **Phase 1B (Future Consensus-Promotion Gate — Non-BP Followers Only):** Enabling L1 reads on `ChainState` (`WriterCachedView`) is strictly gated behind:
  1. Replaying `N` real Vaulta and WAX mainnet blocks (e.g. `N >= 100,000` blocks covering live contract mutations, deletions, and forks) with L1 enabled vs. disabled, asserting bit-for-bit identical block receipts and `RollingSha256CommitmentHook` state commitments (`G-02`);
  2. Shipping an opt-in sampled **shadow-verify mode** (`[storage].hot_row_cache_shadow_verify_rate`, e.g., `1/1000` reads) that reads **both** L1 and the inner backend on sampled lookups, compares results byte-for-byte, and on any mismatch logs `ERROR`, increments `antelope_state_l1_shadow_mismatch_total`, and poisons L1 into permanent bypass (`antelope_state_l1_poisoned = 1`). Even after Phase 1B passes, L1 remains disabled by default on BP/producer nodes.

```text
                       ┌───────────────────────────────────────────────────────┐
                       │  ChainState (consensus writer — Phase 1A bypasses L1) │
                       │    reads  -> WriterBypassView -> inner B directly     │
                       │    writes -> WriterBypassView -> commit_gen + L1 sync │
                       └───────────────────────────┬───────────────────────────┘
                                                   │ (sole owner; NO raw inner() accessor)
  FinalizedReadView (read_view.rs:679) ────────────┼─► Arc<CachedFinalizedBackend<B>>
  DeepApiServer (deep_api.rs:466) ─────────────────┤     ├─ ReadCachedView (off-thread RO)
  account_query_index (account_query_index.rs:932) ┤     ├─ LIFO Vec<ScopeFrame> MVCC stack
  SHiP delta read scope (ship.rs:648) ─────────────┤     ├─ 64-shard S3-FIFO (keyed hasher)
  Snapshot export (snapshot_io.rs:4994) ───────────┘     └─ Inner B: MdbxBackend / RedbBackend
```

### §2.3 Scan-Resistant Eviction, Keyed Hashing & True Byte Budgeting

Classic LRU suffers two well-known failures on blockchain state workloads: (1) a single sequential table scan or one-shot bot sweep flushes the entire cache, and (2) every cache hit mutates doubly-linked list pointers under an exclusive mutex, destroying multi-thread scaling across HTTP workers (`read_view_concurrency = 8..31`).

`CachedFinalizedBackend<B>` uses **S3-FIFO** (Yang et al., SOSP '23) partitioned into **64 cache-line-padded shards**:

- **Per-process CSPRNG-keyed hashing & exact key equality:**
  - Because public HTTP callers (`get_table_rows`, `get_account`, `get_currency_balance`) freely choose lookup keys (especially absent keys), both shard routing (`shard_idx = hash(slot, key) & 63`) and per-shard hash tables MUST use a **per-process randomly keyed hasher** (`ahash::RandomState` or `SipHash-1-3` seeded from OS CSPRNG at backend construction), neutralizing hash-collision / shard-pinning DoS.
  - Live and negative shard tables MUST store and compare the **exact full `(StorageSlot, Box<[u8]>)` key** on lookup — 64-bit hashes/fingerprints are permitted **ONLY** inside the Ghost FIFO ring (where a rare `2^-64` collision at worst causes a single harmless promotion to Main).
- **Three logical queues per shard:**
  - **Small FIFO (`S`, 10% of data budget):** Newly admitted entries enter `S` with an `AtomicU8` saturating access counter `freq = 0` (capped at `3`).
  - **Main FIFO (`M`, 90% of data budget):** When `S` exceeds its byte budget, its tail entry is inspected: if `freq > 0`, promote to head of `M` (reset `freq = 0`); if `freq == 0`, evict and push its 64-bit keyed fingerprint into the **Ghost FIFO (`G`)**. When `M` exceeds its byte budget, tail entries with `freq > 0` decrement `freq -= 1` and re-queue at head of `M`; `freq == 0` entries evict.
  - **Ghost hit fast-promotion:** If an admitted key's 64-bit fingerprint is in `G`, it bypasses `S` and inserts directly into `M`.
  - **Near-lock-free read hits:** On a shard hit under `RwLock::read`, incrementing `freq` uses an `AtomicU8` compare-and-update without acquiring a write lock. Write locks are taken only on admission, eviction, or LIB batch invalidation.
- **Honest full-footprint byte accounting (`hot_row_cache_mb`):**
  - Small Antelope rows (`56–104 B`) are dominated by metadata if overhead is undercounted. Rather than assuming a flat placeholder constant, `CachedFinalizedBackend` accounts for **every resident structure inside `hot_row_cache_mb`**:
    1. **Sub-budget carve-out at construction:**
       - `sketch_budget`: fixed ceiling for the Top-64 warm-contract sketch (e.g. `<= 64 KiB` across all 64 shards).
       - `ghost_budget`: fixed ring allocation (`<= 5%` of `hot_row_cache_mb`, storing exact `VecDeque<u64>` / open-addressed fingerprint ring whose `capacity() * size_of::<u64>()` is bounded strictly at startup).
       - `data_budget = total_budget - sketch_budget - ghost_budget` divided evenly across the 64 shards.
    2. **Exact per-entry structural byte charge:** For each cached live or negative entry, account `entry_bytes = size_of::<S3Entry>() + key_alloc_bytes + val_alloc_bytes + HASH_BUCKET_OVERHEAD`, where `key_alloc_bytes` and `val_alloc_bytes` use exact boxed/vec allocation capacity (preferring compact `Box<[u8]>` over `Vec<u8>` to eliminate excess capacity and shrink header size from 24 B to 16 B!), and `HASH_BUCKET_OVERHEAD` accounts for the shard `HashMap` bucket slot + load-factor slack (measured empirically in unit tests via a counting allocator against `G-04`'s `<= hot_row_cache_mb + 5%` RSS ceiling).
    3. **Oversize row cap:** Any row with `key.len() + value.len() > max_entry_bytes` (default `64 KiB`) bypasses L1 completely.

### §2.4 Exact MVCC Watermark Isolation Proof (`FM-06` / `L1-01`)

`FinalizedReadView` (`read_view.rs:679`), `account_query_index` (`account_query_index.rs:932`), SHiP delta read scopes (`crates/core/antelope-chain/src/ship.rs:648`), and `ChainState::begin_block` (`state.rs:812`) pin MVCC `RO` snapshots via `FinalizedBackend::begin_read_scope()`. Critically, `MdbxBackend::pin_ro_scope` (`mdbx_backend.rs:450-466`) supports **nested scopes**: opening an inner scope replaces `PINNED_RO` with a fresh `RO` transaction and stores the outer `PinnedRoEntry` inside `PinnedRoScopeGuard.prev`, restoring the outer snapshot on drop (`mdbx_backend.rs:268-285`). Furthermore, `MdbxBackend::apply_batch` / `apply_batch_refs` calls `self.env.unpin_current_thread()` (`mdbx_backend.rs:468-478`, `:2810`, `:2854`) before beginning an `RW` transaction.

To remain 100% sound under **all** of these interactions, `CachedFinalizedBackend<B>` enforces five rules:

```rust
// Conceptual state inside CachedFinalizedBackend<B> (zero unsafe)
pub struct CachedFinalizedBackend<B: FinalizedBackend> {
    inner: B,                         // Private; NO inner() accessor ever exposed!
    cache_id: u64,
    /// Even = quiescent at finalized generation `g / 2`.
    /// Odd  = `apply_batch*` / `clear_all` / `begin_bulk_load` in progress (or poisoned on panic).
    commit_gen: AtomicU64,
    poisoned: AtomicBool,
    shards: [CachePadded<RwLock<S3FifoShard>>; 64],
    warm_sketch: WarmContractSketch,
    metrics: L1CacheMetrics,
    cfg: L1CacheConfig,
}

#[derive(Clone, Copy)]
struct ScopeFrame {
    cache_id: u64,
    token: u64,
    /// `Some(even_gen)` iff inner RO txn was pinned while `commit_gen` stayed stable at `even_gen`.
    /// `None` forces unconditional bypass to `inner` for this scope frame.
    pinned_gen: Option<u64>,
}
// thread_local! { static SCOPE_STACK: RefCell<Vec<ScopeFrame>> = const { RefCell::new(Vec::new()) }; }
```

1. **Exclusive handle ownership (no unguarded mutations):** `CachedFinalizedBackend<B>` owns `B` privately and exposes **no** `inner()` / `into_inner()` escape hatch while live. Every finalized read scope and every mutation (`apply_batch`, `apply_batch_refs`, `clear_all`, `begin_bulk_load`, and any inherent maintenance op) passes through the wrapper. External processes MUST NOT concurrently mutate the same MDBX environment (enforced operationally alongside `.antelope.lock` single-writer discipline).
2. **Nested LIFO read-scope stack (`begin_read_scope`):**
   - Read `g1 = commit_gen.load(Ordering::Acquire)`.
   - Open `let inner_guard = self.inner.begin_read_scope()?;` (pins inner MDBX/Redb `RO` txn at its snapshot).
   - Read `g2 = commit_gen.load(Ordering::Acquire)`.
   - Compute `pinned_gen = (!self.poisoned.load(Ordering::Acquire) && g1 == g2 && (g1 & 1) == 0).then_some(g1)`.
   - Push `ScopeFrame { cache_id: self.cache_id, token: next_token(), pinned_gen }` onto thread-local `SCOPE_STACK`.
   - Return `CachedScopeGuard { cache_id, token, _inner: inner_guard }` whose `Drop`:
     - Pops `SCOPE_STACK` strictly **before** dropping `_inner`.
     - If the top frame matches `(cache_id, token)` (normal LIFO), pops it cleanly, restoring the exact outer frame's `pinned_gen` in lockstep with `PinnedRoScopeGuard` restoring the outer `PINNED_RO` txn!
     - If a caller ever drops guards out of LIFO order, removes the matching frame AND clears `pinned_gen = None` on all remaining frames for `cache_id` (fail-safe bypass so an outer scope can never observe a newer generation).
3. **Point reads (`get` and `get_with_bytes` on `ReadCachedView`):**
   - If `self.poisoned.load(Ordering::Acquire)` or slot is excluded (§2.5), delegate directly to `self.inner`.
   - Inspect the **topmost** `ScopeFrame` in `SCOPE_STACK` matching `self.cache_id`:
     - **Inside a `begin_read_scope`:**
       - If `top.pinned_gen` is `None`, increment `bypasses_total{reason="mvcc_stale"}` and read `self.inner` directly (zero L1 admission).
       - If `top.pinned_gen == Some(pg)`:
         1. Check `commit_gen.load(Ordering::Acquire) == pg`. If unequal, bypass straight to `self.inner` (zero L1 admission).
         2. Probe shard under `RwLock::read` using exact `(slot, key)` equality; clone/borrow bytes.
         3. Re-check `commit_gen.load(Ordering::Acquire) == pg` **after** reading the shard. If `commit_gen` changed concurrently, discard the cached copy and read `self.inner`.
         4. On L1 miss: read from `self.inner`, then admit into L1 **only if** `commit_gen.load(Ordering::Acquire) == pg` STILL holds under the shard write lock (preventing a historical MVCC value from overwriting a newer generation).
     - **Outside a `begin_read_scope` (unpinned single-point lookup):**
       - Sample `g1 = commit_gen.load(Ordering::Acquire)`. If odd, bypass to `self.inner`.
       - Probe shard; re-check `commit_gen.load(Ordering::Acquire) == g1`. On miss, read `self.inner` and admit only if `commit_gen == g1` under shard write lock.
4. **Synchronous write-through, writer-thread unpin & mid-commit panic safety (`apply_batch`, `apply_batch_refs`, `clear_all`, `begin_bulk_load`):**
   - Create an RAII `CommitGuard` that executes on entry:
     1. Clears `pinned_gen = None` on **all** active `SCOPE_STACK` frames on the current thread matching `self.cache_id`. This explicitly matches `MdbxBackend::unpin_current_thread()` (`mdbx_backend.rs:2810`, `:2854`): if the writer thread held an active read scope when `apply_batch` or `clear_all` ran, both the inner `PINNED_RO` slot and the wrapper's `pinned_gen` are invalidated together, guaranteeing subsequent reads in that scope bypass L1 directly to `self.inner` with zero stale L1 hits.
     2. Atomically advances `commit_gen.fetch_add(1, Ordering::AcqRel)` to an **odd** value — immediately forcing every concurrent off-thread pinned reader to bypass L1 to its own pinned MVCC `RO` snapshot.
   - Commit atomically to `self.inner.apply_batch_refs(ops, durability_override)`:
     - **On `Ok(())`:** For each `op` touching an eligible slot, acquire its shard write lock and:
       - `StorageWriteOp::Put { slot, key, value }`: if `(slot, key)` is already cached (live or negative) and `key.len() + value.len() <= max_entry_bytes`, update its bytes in-place (preserving S3-FIFO position and exact byte delta); if `> max_entry_bytes`, remove it. Uncached keys use write-around (not inserted on write).
       - `StorageWriteOp::Delete { slot, key }`: remove live entry (or convert to `Absent` only if previously tracked and within negative budget); never leave stale live bytes.
     - **On `Err(e)`:** Fail closed — remove every `(slot, key)` in `ops` from L1 shards before releasing `CommitGuard`, then return `Err(e)`.
   - On normal completion, `CommitGuard::finish()` advances `commit_gen.fetch_add(1, Ordering::Release)` to the next **even** generation (`G_new = G_old + 2`). Any off-thread scope pinned at `G_old` continues observing `G_old != G_new` and bypassing cleanly to its MDBX MVCC snapshot until dropped.
   - **Mid-commit panic safety:** If a panic unwinds inside `apply_batch*`, `clear_all`, or shard invalidation before `CommitGuard::finish()` runs, `CommitGuard::drop()` intentionally **does NOT advance `commit_gen` back to even** — leaving `commit_gen` odd permanently, setting `self.poisoned.store(true, Ordering::Release)`, setting Prometheus gauge `antelope_state_l1_poisoned = 1`, and logging `ERROR`. Every subsequent read fails closed to direct inner-backend access until process restart.
   - `clear_all()` and `begin_bulk_load()` hold `CommitGuard` (keeping `commit_gen` odd across the entire bulk load until `BulkLoadWriter::finish()` completes; a dropped unfinished `BulkLoadWriter` poisons L1 fail-closed) and purge all 64 shards + `warm_sketch`.

### §2.5 Slot Eligibility, Scan Bypass, Negative-Cache DoS Defense & Top-K Warm-Contract Sketch

- **Eligible point-lookup slots (`tables.rs:265-317`):**
  - **Cached:** `KeyValue` (`12`), `Account` (`0`), `AccountMetadata` (`1`), `Permission` (`18`), `PermissionLink` (`20`), `ResourceLimits` (`21`), `ResourceUsage` (`22`), `TableId` (`9`), and primary lookups on `Index64`..`IndexLongDouble` (`13..=17`).
  - **Bypassed by design:** `Code` (`10`, multi-MB WASM already cached by `WasmModuleCache`), `SnapshotMeta` (`26`, tiny watermark keys always read via MVCC `RO` txn), `BlockState` (`25`), `Transaction` (`7`) / `TransactionByExpiration` (`32`), and auxiliary secondary range slots (`27..=31`).
- **Explicit bulk/scan bypass:** `for_each_in_slot` (`snapshot_io.rs:4994`), `scan_prefix_at_watermark` / `scan_prefix_at_watermark_bounded` (`deep_api.rs:466`), and `lower_bound_while` / `upper_bound_while` / `prev_*_while` (`backend.rs:609-731`) ALWAYS delegate directly to `self.inner` without populating L1.
- **DoS-hardened negative caching:** Public HTTP callers can probe millions of arbitrary nonexistent accounts or primary keys. To prevent negative-cache pollution and eviction storms:
  - Negative entries (`CachedEntry::Absent`) are capped at `<= 15%` of `data_budget`.
  - **Public-caller admission gate:** Public HTTP read paths (`FinalizedReadView`) MUST NOT admit an `Absent` entry on a first miss. By default (`hot_row_cache_public_negative_admission = "ghost_gated"`), a miss on a public HTTP read only records the keyed 64-bit fingerprint in the Ghost ring (or is completely ineligible for negative admission when set to `"off"`), admitting an `Absent` entry into Main **only after `>= 2` repeated misses** hit Ghost within the current window! Single-shot random-key probing therefore never consumes live or negative cache bytes.
- **Top-K warm-contract sketch:** On L1 hits and admissions in `StorageSlot::KeyValue`, `TableId`, or `Index64..IndexLongDouble`, the first 8 bytes of the key are the big-endian `code: u64` contract name (`keys.rs:536`). Updating a bounded per-shard counter merged every 5 s into a **Space-Saving Top-64 sketch** (exponential decay `weight *= 0.875` every 60 s, accounted inside `hot_row_cache_mb`) tracks the hottest 32–64 contract accounts and their estimated hit share for `FleetNodeDescriptor.warm_contracts` (§3.2).

### §2.6 Configuration & Prometheus Metrics

New `[storage]` section (`#[serde(deny_unknown_fields)]`, `config.rs:1423`):

```toml
[storage]
hot_row_cache_mb = 0                           # Default 0 = disabled (FM-02); refused on BP/producer nodes in Phase 1A
hot_row_cache_max_entry_bytes = 65536          # Skip rows > 64 KiB
hot_row_cache_negative_pct = 15                # Max % of data budget for Absent entries (0..=50)
hot_row_cache_public_negative_admission = "ghost_gated" # "off" | "ghost_gated" (requires >= 2 misses via Ghost)
hot_row_cache_shadow_verify_rate = 0           # Optional Phase 1B sampled 1-in-N byte-equality check (0 = off)
```

Exported via `monitor.rs` under the `antelope_state_l1_*` prefix:

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `antelope_state_l1_hits_total` | Counter | `slot` | L1 positive row hits served from RAM |
| `antelope_state_l1_negative_hits_total` | Counter | `slot` | L1 bounded-negative (`Absent`) hits |
| `antelope_state_l1_misses_total` | Counter | `slot` | L1 misses forwarded to inner backend |
| `antelope_state_l1_bypasses_total` | Counter | `reason` | Bypasses (`mvcc_stale`, `writer_phase1a`, `poisoned`, `scan`, `oversize`, `bulk`, `slot_excluded`) |
| `antelope_state_l1_evictions_total` | Counter | `queue` | S3-FIFO evictions (`small`, `main`, `negative_cap`) |
| `antelope_state_l1_invalidations_total` | Counter | `op` | Synchronous write-through updates/deletes (`put_update`, `delete`, `clear_all`, `error_purge`) |
| `antelope_state_l1_resident_bytes` | Gauge | — | Current accounted L1 bytes including structural, Ghost, and Top-K overhead (`<= capacity_bytes`) |
| `antelope_state_l1_capacity_bytes` | Gauge | — | Configured hard L1 byte budget |
| `antelope_state_l1_entries` | Gauge | `kind` | Resident entry count (`live`, `absent`, `ghost`) |
| `antelope_state_l1_poisoned` | Gauge | — | `1` if a mid-commit panic or shadow-verify mismatch permanently failed L1 open into inner-backend bypass (`0` healthy) |
| `antelope_state_l1_shadow_mismatch_total` | Counter | — | Sampled shadow-verify mismatches (Phase 1B; triggers immediate poison) |

---

## §3. Phase 2 — `[fleet_mesh]` Dynamic Capability Discovery & `fleet-router` Smart Routing

### §3.1 Transport Handshake Hardening, Admission & Decentralized Zero-SPOF Gossip

`[fleet_mesh]` brings automatic topology awareness to `antelope-node`, `antelope-ship-archive`, and `fleet-router` without introducing any central coordinator:

- **Hardened 3-message challenge-response wire transport (`AFMS01` / `AFMS02`):**
  - Extracted alongside `[ha_mesh]` into a shared zero-`unsafe` `antelope-mesh-transport` crate (with golden byte-equality tests guaranteeing `AHAM01`/`AHAM02` wire bytes stay 100% untouched, `FM-01`).
  - Rather than relying on a timestamp skew window alone for client hello freshness, `AFMS01` (`X25519`) and `AFMS02` (`X25519MLKEM768`) run a **1.5-RTT server-nonce challenge-response handshake** with explicit initiator/responder role binding:
    1. **ClientHello (`role = 0x01`):** Sends `AFMS01`/`AFMS02` magic + `node_id` + ephemeral key share `c_share` + 32-byte random `c_nonce` + `c_ts` (+ `FleetNodeCert` in CA mode).
    2. **ServerHello (`role = 0x02`):** Responder checks `c_ts` within `±30 s`, verifies peer allowlist / `FleetNodeCert` + CRL, generates ephemeral `s_share` + 32-byte random `s_nonce` + `s_ts`, and signs `SHA-256("antelope-fleet-mesh-v1-server-hello" || 0x02 || cluster_hash || chain_id || server_id || client_id || s_share || s_nonce || s_ts || c_share || c_nonce)`.
    3. **ClientAuth (`role = 0x01`):** Initiator verifies responder's Ed25519 signature over the full transcript including `c_nonce`, then signs `SHA-256("antelope-fleet-mesh-v1-client-auth" || 0x01 || cluster_hash || chain_id || client_id || server_id || c_share || c_nonce || s_share || s_nonce)` — proving live possession of its Ed25519 key over the **server-sent `s_nonce`**! Explicit role bytes (`0x01` vs `0x02`) make reflection and role-confusion attacks (analogous to `bpauth1 -> bpauth2`) cryptographically impossible.
    4. Both sides derive directional `ChaCha20-Poly1305` keys via `HKDF-SHA256` bound to `cluster_hash || chain_id || c_nonce || s_nonce` with domain labels `antelope-fleet-mesh-v1-aead-{c2s,s2c}` (or `-v2-pq-aead-{c2s,s2c}`). Post-handshake frames are `u32 LE <= 4 MiB` with strictly monotonic `u64` nonces.
- **Admission & CA revocation (`FM-03`):**
  1. **Pinned allowlist (`[fleet_mesh.peers]`):** Each entry pins `(id, public_key, allowed_roles, failure_domain, allowed_endpoint_cidrs?)`.
  2. **Operator Cluster CA (`cluster_ca_pubkey` + local `node_cert_file`):** Offline operator Ed25519 CA signs short-lived `FleetNodeCert` files (`24 h`–`7 d` lifetime, automated operator rotation) binding `(cluster_id, chain_id, node_id, node_pubkey, allowed_roles, failure_domain, not_before, not_after)`. For immediate emergency revocation before cert expiry, operators publish a signed, monotonic-versioned **`FleetRevocationList`** (`ANTELOPE_FLEET_CRL_V1`, `{ crl_version: u64, issued_at_ms: u64, revoked_node_ids: Vec<String>, ca_sig }`) gossiped eagerly across all mesh links; any node presenting a revoked `node_id` is disconnected immediately and its descriptors purged.
- **Zero-SPOF partial-mesh gossip:**
  - Non-producer nodes start with `seeds = ["node-a.fleet.example:19543", "node-b.fleet.example:19543"]` (seeds hold zero special authority after bootstrap) and maintain `6..=8` persistent encrypted peer links covering at least 2 distinct `failure_domain`s.
  - Producer processes (`bp_active`/`bp_standby`) NEVER listen on `[fleet_mesh]` and NEVER ingest peer descriptors (`FM-01`); they emit outbound-only signed descriptors to their pinned local `sentry` (or delegate publication to `sentry`).
  - **Normal cadence:** Bumps `seq` and gossips every `2,000 ms`.
  - **Fast-path urgent events (`< 100 ms` propagation):** `draining` transition, `quarantined_ranges` addition, `FleetRevocationList` update, or newly sealed `StrideManifest` floods immediately (rate-limited to `1/s`).
  - **Anti-entropy digest sync:** Every `5,000 ms`, peers exchange `DigestSync { crl_version, [(node_id, epoch, seq)] }` and pull missing/newer descriptors and delta stride catalogs.
  - **Relayed verification, anti-shadowing & local TTL:** Every descriptor (direct or multi-hop relayed) is verified against the **originator's** pinned Ed25519 key or CA-signed `FleetNodeCert` (never trusting merely the relay link). Receivers reject any descriptor whose `epoch > local_unix_secs + 300` (anti-shadowing) or `(epoch, seq) <= last_seen(node_id)`. Expiry (`ttl_ms`, default `15,000 ms`, max `60,000 ms`) is computed strictly from **local monotonic receipt time** (`received_at + ttl_ms`), never sender `timestamp_ms`.

### §3.2 Signed `FleetNodeDescriptor` Schema & Authoritative Identity Rules

Every descriptor (canonical deterministic JSON, strictly `<= 64 KiB`) is signed by its originator's Ed25519 `[fleet_mesh]` identity key over `SHA-256("ANTELOPE_FLEET_DESC_V1" || canonical_body_bytes)`:

- **Authoritative identity enforcement (anti-spoofing):** On receipt, the verifier checks that `node_id` matches the authenticated `FleetNodeCert` / pinned allowlist entry, `roles` is a strict subset of `cert.allowed_roles`, and `failure_domain` equals `cert.failure_domain` verbatim — **rejecting any mismatch**. In CA mode, a relayed descriptor carries the originator's compact `FleetNodeCert` (or its hash if already cached by peers) so every multi-hop receiver independently verifies the CA signature on `(node_id, node_pubkey, allowed_roles, failure_domain)` before accepting the descriptor. A misconfigured node can therefore never self-declare a fake `failure_domain` to bypass `FM-05`!
- **Endpoint SSRF validation:** Receivers validate every URL/host in `endpoints`:
  1. The resolved IP address MUST match either the peer's authenticated transport IP (for direct links) or an explicit operator-configured `allowed_endpoint_cidrs` list (e.g. RFC 5737 test example `198.51.100.0/24`); arbitrary external/internal IPs are rejected.
  2. Loopback (`127.0.0.0/8`, `::1`) and link-local (`169.254.0.0/16`, `fe80::/10`, cloud metadata ranges) addresses are **unconditionally rejected** unless `allow_loopback_endpoints = true` is explicitly set for local single-host test rigs.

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
  "ttl_ms": 15000,
  "sig": "ed25519-sig:<128-hex>"
}
```

**Design note on `sealed_strides` scaling:** A full 500M-block chain at `stride = 1_000_000` has 1,000 block+SHiP manifests. Carrying `catalog_epoch` + `catalog_sha256` plus the latest `<= 8` `recent` strides keeps descriptors comfortably `<= 64 KiB`, while peers pull full/delta manifests on demand via `GetStrideCatalog { since_epoch }` whenever `catalog_sha256` changes.

**Canonical role vocabulary (`FleetRole`):**

| Role | Meaning | Inbound `[fleet_mesh]`? | Can Join `[ha_mesh]`? |
| --- | --- | :---: | :---: |
| `bp_active` / `bp_standby` | Producer node (outbound-only emit or sentry-delegated) | **NEVER (`FM-01`)** | Separate `[ha_mesh]` only |
| `sentry` | Public P2P / low-lag transaction push ingress | Yes | Never |
| `live_api` | Live Chain API node serving `get_table_rows`, `get_account`, `get_info`, etc. | Yes | Never |
| `ship_live` | Live SHiP WebSocket streamer covering recent/full tip | Yes | Never |
| `archive_v2` | Immutable `native-v2` stride host (`antelope-ship-archive` or archival `antelope-node`) | Yes | Never |
| `exec_worker` | Dedicated off-producer `send_read_only_transaction` / `compute_transaction` node | Yes | Never |
| `deep_api` | Dedicated `ADEP` v1 MVCC scanner / delta streamer (`deep_api.rs`) | Yes | Never |
| `router_ro` | Read-only `fleet-router` observer; subscribes to gossip, never stores strides | Outbound-only | Never |

### §3.3 `fleet-router` Integration, Fail-Static Resilience & Smart Routing

`fleet-router` joins `[fleet_mesh]` via a new optional listener block (`"fleet_mesh": { "enabled": true, "cluster_id": "...", "seeds": [...], "identity_key_file": "...", "cluster_ca_pubkey": "...", "allowed_endpoint_cidrs": [...], "allow_mesh_push": false }`) with `roles = ["router_ro"]`:

1. **100% static backward compatibility & universal `chain_id` identity probing:**
   - Existing `config.json` listeners without `"fleet_mesh"` behave identically to `bb5aa1e`.
   - When both static `servers` and `"fleet_mesh"` are configured, static server entries remain pinned; static `priority`, `weight`, `enabled`, `push_servers`, and `/api/v1` operator overrides (`disable`/`drain`/`enable`) ALWAYS override mesh-advertised values.
   - Dynamic mesh nodes are materialized into `Server` / `ApiUpstream` entries filtered strictly by `expected_chain_id` (`FR: src/runtime.rs:63`), validated against `allowed_endpoint_cidrs` (SSRF check), and reconciled into `ApiDirectory` + `FleetHub` via `Generation` hot-reload + `inherit_observations` (`FR: src/runtime.rs:129-146`) with a 250 ms coalesce window.
   - **Active identity probing for EVERY role:** Before `fleet-router` routes a single client request to ANY mesh-discovered node (`live_api`, `ship_live`, `exec_worker`, `sentry`, or `archive_v2`), `fleet-router`'s existing active prober (`FR: src/chain_api/probe.rs:239-394`) MUST independently verify the target endpoint's `chain_id` (via `/v1/chain/get_info` for live roles, `/v1/archive/describe` + `/v1/chain/get_block_info` `Verification` for `archive_v2`, and SHiP `get_status_request_v1` for SHiP roles). Gossip accelerates discovery and drain; direct probing remains the ground-truth health & chain-identity gate.
   - **Fail-static protection against mesh collapse:** If the `[fleet_mesh]` control view collapses abruptly (for example, CA certificate expiry, host clock jump, or a gossip partition causing `> 50%` of previously healthy mesh upstreams to expire within one TTL window while their direct HTTP/SHiP probes remain healthy), `fleet-router` MUST enter **fail-static mode**: freeze and retain the last-known-good upstream set, keep running direct HTTP/SHiP probes to drop genuinely dead boxes, emit `fleet_router_mesh_fail_static_active = 1` + `ERROR` log, and resume automatic mesh pruning only after healthy gossip peers recover!

2. **Instant zero-downtime drain propagation (`antelope-node drain`):**
   - Today, `antelope-node drain` (`main.rs:733`, `/v1/producer/drain` at `http_api.rs:3458`) coordinates producer quiet-window exit locally, while `fleet-router` only detects a disappearing API node after `DOWN_AFTER_FAILURES = 2` failed probes (`FR: src/chain_api/directory.rs:25`) or transport errors.
   - Under Phase 2, `antelope-node drain` (extended to non-producer API/SHiP nodes as a general graceful node drain) sets `draining = Some(DrainSignal { reason, deadline_unix_ms })` and floods an urgent descriptor over `[fleet_mesh]`.
   - `fleet-router` immediately marks `mesh_draining = true` in `ApiSlot` (`FR: src/chain_api/directory.rs:420-427`) and `UpstreamView` (`FR: src/fleet/view.rs:169`) within `< 100 ms`, stopping new HTTP requests immediately and proactively migrating active SHiP sessions via `can_take_over` (`FR: src/fleet/planner.rs:253-267`) BEFORE the node closes its sockets.

3. **Contract-Affinity Bounded-Load Rendezvous Routing for `Route::State`:**
   - **Baseline limitation:** `FR: src/chain_api/pick.rs:418-450` (`state_order`) currently sorts eligible live APIs by `(priority, weighted_load, round_robin)`. With `N` live API nodes each holding a `4 GiB` Phase 1 L1 cache, round-robin causes every node to cache the exact same hottest `4 GiB` of contract rows.
   - **Zero-regression hint extraction (`FR: src/chain_api/hint.rs`):** Add `state_affinity_key(path: &str, body: &[u8]) -> Option<u64>` reusing the exact strict, zero-escape `top_level_value` parser at `FR: src/chain_api/hint.rs:129-201`:
     - `/v1/chain/get_table_rows`, `/v1/chain/get_table_by_scope`, `/v1/chain/get_currency_balance`, `/v1/chain/get_currency_stats` -> extract top-level string `"code"`.
     - `/v1/chain/get_account`, `/v1/chain/get_abi`, `/v1/chain/get_raw_abi`, `/v1/chain/get_raw_code_and_abi`, `/v1/chain/get_code_hash` -> extract top-level string `"account_name"`.
     - Validate non-empty ASCII Antelope name (`1..=13` chars in `.1-5a-z`), hash to `u64` via FNV-1a (reusing `FR: src/fleet/planner.rs:147-158`).
     - Any body containing escapes, duplicate keys, floats, missing key, or invalid syntax returns `None` and falls back to existing round-robin `state_order` — **never** inventing parameter errors.
   - **Bounded-load weighted HRW in `state_order` (`FR: src/chain_api/pick.rs:418`):**
     - Filter up, probed-verified, non-busy, non-draining live APIs serving `path` within `live_lag_blocks` of `fleet_head`.
     - When `affinity_key = Some(k)` and `state_affinity = true`:
       - Split candidates within each priority tier into `normal` (`in_flight < ceil(cap * overload_ratio)`, default `0.75`) and `overloaded` (`>= 75%` of `cap`).
       - Sort `normal` candidates by weighted HRW score `rendezvous(k, slot.endpoint)` (matching `tier_cmp` at `FR: src/chain_api/pick.rs:144-154`), breaking ties by `slot.index`. Append `overloaded` candidates behind `normal` sorted by `by_load` (`FR: src/chain_api/pick.rs:132-138`).
       - **Hot-spot spillover & warm boost:** If a mega-hot contract saturates pick #1 above `75%` of its slots, excess calls deterministically spill to HRW pick #2, then pick #3 — flattening p99 latency while concentrating that contract on `2` nodes instead of all `N`. During a newly joined node's first 60 s (`l1_hit_rate_bps < 5000`), optional warm-contract boost keeps routing a contract to an existing warm peer while gradually shifting traffic.
       - **Fast failover:** On `503` (`BUSY_TTL = 2 s`, `FR: src/chain_api/pick.rs:36`), transport failure, or `mesh_draining`, `next_attempt` (`FR: src/chain_api/pick.rs:547-559`) immediately falls through to HRW pick #2.

4. **Role-Aware Routing for `Route::Push` (Static Default) and `Route::Exec`:**
   - **`Route::Push` (`FR: src/chain_api/route.rs:190-192`, `pick.rs:513-531`) — static by default:** Because any node on the transaction push lane can observe, delay, or silently drop signed user transactions, **`push_targets` MUST remain strictly static by default (`allow_mesh_push = false`)**, honoring `config.json` `push_servers` (or static `get_info` primary) identically to `bb5aa1e`. Only when an operator explicitly opts into `allow_mesh_push = true` on a listener does `fleet-router` admit healthy, verified, non-draining CA/pin-authorized `sentry` nodes with `lag_ms <= push_max_lag_ms` (default `1,000 ms`), while preserving single-attempt at-most-once write semantics (`FR: src/chain_api/upstream.rs:164-174`) and excluding `bp_active` unless `allow_push_to_bp = true`.
   - **`Route::Exec` (`send_read_only_transaction`, `compute_transaction`; `FR: src/chain_api/route.rs:189`, `mod.rs:654-657`):** Split from `state_order` into a dedicated `exec_order`:
     - Tier 0: healthy, verified, non-draining nodes carrying authoritative role `exec_worker` (sorted by lowest `(in_flight / weight, cpu_load_pct)`).
     - Tier 1 (optional fallback when `exec_fallback_to_live_api = true`): `live_api` nodes listing the endpoint, strictly excluding `bp_active` and `bp_standby`.

---

## §4. Phase 3 — Distributed `native-v2` Stride Storage Fabric (`RF=N`)

Today, scaling multi-TB chain history requires operators to manually slice Spring logs (`HT: crates/slice-log/src/main.rs:1-100`), copy terabytes onto fixed archive hosts, and maintain static `role: "frozen"` ranges in `fleet-router`. Phase 3 turns sealed `native-v2` columnar Zstd strides (`ANTBLKZ2`/`ANTSHPZ2`, `zstd_segment.rs:1-161`) into a self-replicating, self-healing `RF=N` storage fabric.

### §4.1 Shared Zero-`unsafe` `antelope-native-v2` Reader Crate

To prevent format drift and allow `hyperion-tools` to read `native-v2` segments directly without repacking back to uncompressed Spring logs:

1. **Extract `antelope-native-v2` (published leaf crate):**
   - Extracted from `crates/node/antelope-node/src/{zstd_segment.rs, segment_catalog.rs}` into a standalone workspace crate (`crates/storage/antelope-native-v2`) with `#![forbid(unsafe_code)]`.
   - **Minimal dependency footprint:** `ruzstd`, `thiserror`, pure-Rust IEEE CRC-32, `sha2` (optional `manifest` feature) — **zero** `libmdbx`, **zero** `tokio`, **zero** `wasmtime`, **zero** `rs_abieos`. Publishable to crates.io so `hyperion-tools` and `fleet-router` never depend on git URLs.
   - **Exposes:** `NativeV2SegmentReader` (bounded `LruFdCache` + stream-aware decoded chunk cache and `StreamMask` selective decompression, `zstd_segment.rs:331-400`), `verify_sealed_segment` (`zstd_segment.rs:2167`), and `StrideManifest` verification helpers.
   - **Orphan-file startup safety:** Catalog loading MUST require all three paired artifacts (`.zblk`/`.zseg`, `.zidx`, and optional `.manifest.json`) to match before admitting a sealed stride; an orphaned `.zidx` without its data file (or vice versa after a mid-rename crash) is quarantined/refused at startup rather than half-mounted.
2. **`hyperion-tools` integration (`HT: crates/core`, `ship-archive`, `archive-server`, `log-repair`):**
   - `HT: crates/core` (`hyperion-ship`) adds an optional feature `native-v2 = ["dep:antelope-native-v2"]` extending `catalog::Catalog` (`HT: crates/core/src/lib.rs:42`) with a unified segment enum (`SpringSegment | NativeV2Segment`).
   - **`antelope-ship-archive`** (`HT: crates/ship-archive/src/store.rs:1-300`, the frozen range server in `hyperion-tools` at `81da2f2`) gains native zero-repack serving of `.zblk` + `.zseg` stride directories over both SHiP WS (`session.rs`) and HTTP (`/v1/archive/describe`, `/v1/chain/{get_block_header,get_block_info,get_raw_block}`, `api/describe.rs:1-77`) — preserving selective decompression (`fetch_traces=true, fetch_deltas=false` skips `delta_zstd` completely) and `First::prev` seam continuity checks (`store.rs:294-300`).
   - **`archive-server`** (`HT: crates/archive-server/src/main.rs:1-250`) reads `ANTSHPZ2` `trace_zstd`/`delta_zstd` frames directly for lazy ABI decoding without storing uncompressed Spring logs.
   - **`antelope-log-repair`** (`HT: crates/log-repair/src/main.rs:1-250`) gains `verify` and donor-source read support for `ANTBLKZ2`/`ANTSHPZ2` sealed strides alongside Spring logs.

### §4.2 Immutable `StrideManifest`, Trust Model & Deterministic Hash Scoping

Whenever `ZstdSegmentStore::rotate_active_segment` (`zstd_segment.rs:3684`) seals a stride (`blocks-<start>-<end>.zblk/.zidx` or `ship-<start>-<end>.zseg/.zidx`), it computes the content hashes (streaming in 256 KiB chunks off the consensus writer thread) and persists `<prefix>-<start>-<end>.manifest.json`:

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

- **Canonical single-sealer hash scoping:** Different Zstd encoder builds or compression levels do not guarantee byte-identical compressed bytes across independent sealing nodes. Replica matching for `FM-05` is therefore keyed on a **canonical sealed stride's exact `(data_sha256, index_sha256)`** propagated by pull from the sealing node (not by expecting two separate live nodes to independently compress identical `.zseg` bytes). When two live nodes seal the same range, archive owners deterministically pick the canonical manifest by lowest `(sealed_by_node_id, data_sha256)` tie-breaker once cross-verified.
- **Block-stride vs. SHiP-stride trust distinction:**
  - **Block strides (`ANTBLKZ2`) are self-verifying:** Before installing a pulled block stride, every `archive_v2` receiver MUST verify the internal header hash chain across the stride (`block[i].previous == block_id(block[i-1])`), verify `first_block.previous == prev_block_id` (matching the preceding stride's `last_block_id`), and cross-check `last_block_id` against an independent canonical view (`fleet_lib` or `>= 2` independent peers).
  - **SHiP strides (`ANTSHPZ2`) are trusted-sealer data:** Because `traces`, `deltas`, and `finality_data` cannot be cryptographically derived from block IDs alone without full WASM re-execution, SHiP strides rely on the authenticated `sealed_by_node_id` sealer's signature (plus seam `first_block_id`/`last_block_id`/`prev_block_id` matching the verified block stride). High-assurance operators may optionally enable `ship_quorum_sealers = 2`, requiring two independent sealing nodes to agree on the uncompressed canonical payload SHA-256 (or matching block/trace/delta digests) before `archive_v2` promotes the SHiP stride.
- `prev_block_id` (`Option<Checksum256>`, `None` only when `start_block == 1`) gives `antelope-ship-archive` the exact `First::prev` link (`HT: crates/ship-archive/src/store.rs:294-300`) required for gapless stitched SHiP handoffs.

### §4.3 Failure-Domain-Aware Weighted Rendezvous Hashing (HRW) Placement

With zero central scheduler, every `archive_v2` node deterministically computes ownership of every known stride `S = (chain_id, kind, start_block, end_block)` from the gossiped roster of eligible `archive_v2` nodes (non-draining, `free_disk_bytes > reserve_floor`):

1. **Deterministic integer-fixed-point weighted HRW score:**
   - Compute `h = u64::from_le_bytes(SHA-256("ANTELOPE_HRW_V1" || chain_id || kind_u8 || start_block_le || end_block_le || node_id)[0..8])`.
   - Convert `h` via deterministic integer/fixed-point arithmetic approximating `weight / (-ln(u))` (identical across x86_64/aarch64/Windows/Linux with zero floating-point drift).
   - `weight` uses the node's configured `[fleet_mesh.storage].capacity_weight` (`1..=10_000`), avoiding dynamic free-space oscillation.
2. **Authoritative failure-domain `RF=N` selection (`target_rf = 2` or `3`):**
   - Iterate candidates in descending `score` order using each peer's CA/pin-authoritative `failure_domain` (`FM-03`):
     - Pass 1 (strict diversity): pick the highest-scored candidate whose `failure_domain` has NOT yet been selected, until `owners.len() == target_rf` or all failure domains are exhausted.
     - Pass 2 (degraded fallback): if fewer than `target_rf` distinct failure domains currently exist, fill remaining slots by score and raise `antelope_fleet_rf_domain_degraded = 1`.
3. **Churn minimization:** Adding or removing 1 of `N` archive boxes moves only `~1/N` of strides.

### §4.4 Streaming Pull, Path/Crash Safety & `FM-05` Safe Prune Gate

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
  A1->>A1: Verify SHA-256 + block chain + atomic install (manifest last)
  A1->>MESH: Advertise verified stride (rack-a)
  A2->>A1: GetStrideFile + verify + atomic install
  A2->>MESH: Advertise verified stride (rack-b)
  LIVE->>A1: VerifyStrideChunk (multi-chunk random probes)
  LIVE->>A2: VerifyStrideChunk (multi-chunk random probes)
  LIVE->>LIVE: FM-05 Safe Prune Gate: 2 distinct domains verified -> unlink old local stride
```

- **Hardened `GetStrideFile` RPC over `[fleet_mesh]`:**
  - `GetStrideFile { chain_id, kind, start_block, end_block, file: Data | Index | Manifest, offset: u64, length: u32 }` -> `StrideFileChunk { offset, bytes, eof }`.
  - **Zero path construction from network input:** The sender resolves `(chain_id, kind, start_block, end_block)` strictly via an in-memory lookup in its verified `SegmentCatalog` — NEVER interpolating request fields into filesystem paths.
  - **Strict bounds & rate limits:** Reject `length == 0`, `length > 1 MiB`, or `offset > file_len` immediately. Both ends enforce token-bucket bandwidth caps (`max_replication_mbps`, default `150 MB/s`) and concurrency caps (`max_concurrent_pulls = 2`).
- **Crash-safe atomic installation & safe resume:**
  - Stream to `<retained_dir>/.tmp.<name>.<pid>.<seq>`, hashing incrementally.
  - **Resumed pull re-hash rule:** If resuming an interrupted download from an existing `.tmp` file at offset `K > 0`, the receiver MUST read and hash all existing `.tmp` bytes from offset `0..K` into a fresh SHA-256 state before appending chunks from `K` onward — never trusting an unhashed on-disk `.tmp` prefix across crashes.
  - Verify `data_sha256` & `index_sha256`, run `verify_sealed_segment` (`zstd_segment.rs:2167`) + block-stride chain checks (§4.2), call `sync_all()` on both files, close handles, atomically `rename()` `.zblk`/`.zseg`, then `.zidx`, then write & atomically `rename()` `.manifest.json` **last** as the commit sentinel, and call `sync_dir` (`segment_catalog.rs:311-322`). Startup ignores any partial files lacking a valid matched pair (and removes stale `.tmp.*` files).
- **`FM-05` Safe Prune Gate hook (`zstd_segment.rs:4090-4130`):**
  - Inject an optional `Arc<dyn PruneGate>` into `ZstdSegmentStore`:
    ```rust
    pub enum PruneDecision { Allow, Defer { current_rf: u8, target_rf: u8 } }
    pub trait PruneGate: Send + Sync {
        fn may_evict(&self, kind: SegmentKind, first_bn: u32, last_bn: u32) -> PruneDecision;
    }
    ```
  - Immediately before unlinking an expired sealed stride, the gate selects `>= target_rf` distinct-`failure_domain` peers advertising matching `(data_sha256, index_sha256)` and runs **`K >= 3` fresh random-chunk `VerifyStrideChunk { stride_key, chunk_index, nonce }` probes** per peer (verifying the returned 32-byte chunk header, 8-byte trailer, and `SHA-256(nonce || chunk_bytes)` against the local stride before unlinking). If any probe fails or `< target_rf` distinct domains pass, `may_evict` returns `Defer`.

### §4.5 Autonomous Self-Healing, Drop-Race Prevention & `antelope-log-repair` Fallback

1. **Replica loss & drop-race prevention:**
   - When an `archive_v2` peer remains missing from gossip beyond `heal_grace_secs` (default `1,800 s`, absorbing quick reboots), the HRW rank `RF + 1` peer deterministically promotes into the owner set and pulls under-replicated strides from surviving replicas until `RF = target_rf` is restored.
   - **Eliminating simultaneous drop races on stale gossip:** When a returning or newly added node changes HRW ownership, an archive node MUST NOT drop a previously owned stride unless ALL three guards pass:
     1. **Ownership hysteresis:** This node has NOT appeared in ANY computed HRW owner set (across any roster snapshot observed locally) for at least `2 * heal_grace_secs`;
     2. **Fresh pre-unlink verification:** Immediately before unlinking, re-verify `>= target_rf` currently healthy, distinct-`failure_domain` active owners hold the stride via fresh `VerifyStrideChunk` probes;
     3. **Delete rate limit:** Enforce a hard local deletion cap (`max_deletes_per_hour`, default `2`), bounding blast radius from any transient topology flap.
2. **Bit-rot / silent I/O corruption detection & healing:**
   - Background low-IOPS scrubber (`scrub_mbps`, default `25 MB/s`) cycles through local sealed strides verifying chunk CRC-32s and full file SHA-256s; live read errors trigger immediate verification of the affected stride.
   - **On corruption detected:**
     1. Immediately publish `(kind, start_block, end_block)` in `FleetNodeDescriptor.quarantined_ranges` so `fleet-router` routes around the damaged stride within `< 1 s` (integrating with `FR: src/models.rs:233-268` `BlockFailureQuarantine`).
     2. If another healthy peer holds a verified replica (`RF >= 1`): pull the clean copy to `.tmp`, verify `(data_sha256, index_sha256)` + block chain, atomically swap over the damaged file (evicting `LruFdCache` first for Windows safety, `segment_catalog.rs:209-219`), clear `quarantined_ranges`, and increment `antelope_fleet_stride_heals_total{reason="bitrot"}`.
     3. **If `RF == 0` (no surviving mesh replica, or corruption in a legacy Spring archive):** Keep the range quarantined, emit critical alert `antelope_fleet_stride_unrecoverable_total`, and hand off to **`antelope-log-repair`** (`HT: crates/log-repair/src/main.rs:27-48`) for human-approved offline extent reconstruction (`scan` -> `prepare` via external SHiP/sandbox replay -> `apply --approve <PLAN_SHA256>`).

---

## §5. Phase 4 — Horizontal Compute Offload & Future Opt-In Parallel Execution

### §5.1 Stage 4A — Zero-Consensus-Change Horizontal Compute Offload

Stage 4A delivers immediate, risk-free fleet throughput gains without touching consensus rules:

1. **Dedicated `exec_worker` tier (`Route::Exec`):**
   - Deploy read-only follower `antelope-node` instances with authoritative role `exec_worker`, `[http].read_only_threads > 0` (`config.rs:415-422`), and Phase 1A off-thread L1 caches.
   - `fleet-router` routes `POST /v1/chain/send_read_only_transaction` and `POST /v1/chain/compute_transaction` (`FR: src/chain_api/route.rs:189`) strictly to `exec_worker` nodes via `exec_order` (§3.3), isolating arbitrary user WASM simulations from `live_api` table queries and producers.
2. **Dedicated `deep_api` MVCC scanner tier:**
   - Dedicated `antelope-node` replicas (`roles = ["deep_api"]`) serve `ADEP` v1 `SCAN_PREFIX` / `SCAN_CONTRACT_ROWS` (`deep_api.rs:466-481`) and WormDB/Hyperion bulk backfills. Because long-running `MDBX` `RO` snapshots pin freelist page reuse (`read_view.rs:18-19`), isolating bulk scanners onto dedicated replicas keeps MDBX file size flat and tail latency tight on `live_api` and producer nodes.
3. **Off-path `repack`, snapshot export & `--tx-access-log` replay:**
   - Operators run periodic portable v8 snapshot exports (`for_each_in_slot`), `native-v2` offline repacks, and replay analytics on standby/worker nodes discovered via `[fleet_mesh]`, avoiding CPU/I/O spikes on primary API nodes.
4. **Explicitly Rejected Offload — Remote Signature Pre-Recovery:**
   - Offloading secp256k1/secp256r1/WebAuthn/PQ signature recovery to remote `[fleet_mesh]` workers is **explicitly rejected**:
     - Trusting a remote `"valid"` verdict risks P2P peer penalties or bans if a buggy/compromised worker causes a `sentry` to relay invalid transactions;
     - Trusting a remote `"invalid"` verdict allows a single faulty/compromised worker to silently censor valid user transactions;
     - Re-verifying locally negates the CPU savings, and local `PreRecoveryPool` (`crates/core/antelope-chain/src/prerecover.rs:765`) is already multi-threaded, fast, and strictly cheaper than a LAN RPC round-trip.

### §5.2 Stage 4B — Future Experimental Opt-In Parallel Execution (Dedicated Spec Required)

Before designing any consensus-level parallel execution engine, we grounded the analysis in real mainnet data captured with `antelope-node replay --tx-access-log` (`crates/core/antelope-chain/src/access_log.rs:1-67`) across **1,000 consecutive blocks** on both **Vaulta Mainnet** and **WAX Mainnet**:

| Mainnet 1,000-Block `--tx-access-log` Measurement | Tables-Only Critical-Path Speedup | With Payer Accounting Serialization | Primary Contention Bottleneck |
| --- | :---: | :---: | --- |
| **Vaulta Mainnet** | `1.84×` | **`1.53×`** | Per-tx CPU/NET payer updates (`resource_usage_object`, `tables.rs:91`) serialize transactions sharing relay/payer accounts |
| **WAX Mainnet** | `1.41×` | **`1.35×`** | Single hot row `farmersworld::rands #1` touched in **991 / 1,000 blocks** (~70% of block CPU); even excluding it, `zy3.ko` caps scaling at **`1.7×`** |

#### Honest Architectural Conclusion

These empirical measurements rule out speculative retro-parallelism (e.g., Block-STM / optimistic MVCC re-execution over legacy undeclared Antelope transactions) as a high-ROI priority:

- On legacy mainnet traffic, serializing on shared singleton contract rows (`farmersworld::rands #1`, `zy3.ko`, DEX pool state) and shared CPU/NET payers (`resource_usage_object`) limits speculative parallelism to **1.35×–1.53×** while adding substantial abort/re-execution complexity and consensus surface area.
- Building **cross-machine distributed shard execution** for legacy traffic would actually *regress* latency: every cross-node RPC hop adds `0.2–1.0 ms` inside a `500 ms` (or `200 ms`) block window while existing single-host multi-core CPUs (`Winch` / `Cranelift`) are nowhere near saturated.

#### Experimental Opt-In Protocol Direction (Requires Dedicated Consensus Specification)

Stage 4B is an **exploratory protocol concept** — it will receive its own dedicated consensus RFC/specification (analogous to [`docs/research/sync-call-invariants.md`](./sync-call-invariants.md)) and be prototyped on a test network **before any implementation begins**. That dedicated consensus spec MUST specify and prove:

1. **Declared Access-List Parallel Lane (Non-Breaking Transaction Extension):**
   - A protocol-feature-gated transaction extension `parallel_access_list_v1` allows transactions to declare their exact read and write sets (`(code, scope, table, primary_key?)`), **covering the entire dynamic action tree**: top-level actions, inline actions, `require_recipient` notifications, and any future `sync_call` frames.
   - Any runtime `db_*` access or sub-action outside the declared access list traps deterministically as a transaction failure (no silent fallback to serial execution inside a parallel wave), guaranteeing identical execution across `1` core or `N` cores. Legacy transactions without the extension remain in the deterministic serial lane with 100% Spring parity.
2. **Exact Per-Wave Payer & RAM-Quota Settlement Rules:**
   - To eliminate the Vaulta `1.84× -> 1.53×` payer serialization bottleneck without introducing non-deterministic resource overdraws, the spec must define exact wave-start quota partitioning (for CPU, NET, and **RAM** — including cross-transaction RAM payer debit/credit ordering within a wave) and deterministic wave-boundary settlement in canonical `tx_index` order.
3. **Hardware-Bounded Configurable CPU Billing Multiplier:**
   - Protocol parameters may expose a **configurable** CPU billing multiplier `< 1.0` for parallel-lane transactions to incentivize contracts to shard singleton rows (like `rands #1`) and adopt declared access lists.
   - **Mandatory DoS safety bound:** The multiplier MUST be strictly bounded below by `1 / min_validator_parallel_lanes` (never granting a discount exceeding the real parallel speedup guaranteed by minimum-spec validator hardware), preventing a worst-case full-parallel block from exceeding a validator's block-production/validation deadline.
4. **Single-Host Multi-Core First; Cross-Machine Shards Deferred:**
   - Parallel waves execute on a single host's deterministic worker pool; cross-machine shard execution remains out of scope until real declared-access-list workloads saturate 16–32 local cores.

---

## §6. Cross-Repo Staged Implementation Plan, Observability & Verification Matrix

### §6.1 Phased Cross-Repo PR Sequence

Every PR in this roadmap is independently shippable, preserves 100% backward compatibility when disabled, and respects the crate boundaries in [`docs/ARCHITECTURE-RULES.md`](../ARCHITECTURE-RULES.md).

| Stage | Target Repo | PR Scope & Exact Modules | Deliverable / Ship Gate |
| --- | --- | --- | --- |
| **P1-1** | `antelope-rust` | Add `crates/storage/antelope-state/src/l1_cache.rs` (`CachedFinalizedBackend<B>` with exclusive ownership, `ReadCachedView` + `WriterBypassView`, LIFO `SCOPE_STACK`, 64-shard S3-FIFO with CSPRNG-keyed hasher & full structural+Ghost+Top-K byte accounting, ghost-gated negative admission, panic poisoning) | Unit + concurrency + `FM-06` (`L1-01`) nested-scope/unpin/poison tests (`G-03`) green |
| **P1-2** | `antelope-rust` | Wire `[storage].hot_row_cache_mb` in `config.rs` (fail-closed on BP/producer nodes), route `FinalizedReadView` / `DeepApiServer` / `account_query_index` / SHiP delta scopes through `ReadCachedView` and `ChainState` through `WriterBypassView`, export `antelope_state_l1_*` in `monitor.rs` | Zero overhead when `0`; noisy-neighbor & public-miss DoS benchmarks (`G-04`) |
| **P1B** | `antelope-rust` | Optional follow-on consensus promotion for non-BP followers: add `WriterCachedView` + `hot_row_cache_shadow_verify_rate` | `G-02` Phase 1B replay parity (`N` real Vaulta + WAX blocks, `0` divergences) |
| **P2-1** | `antelope-rust` | Extract shared zero-`unsafe` `antelope-mesh-transport` from `ha_mesh/transport.rs` with golden `AHAM01`/`AHAM02` byte-equality tests; add `AFMS01`/`AFMS02` server-nonce + role-bound handshake under `ANTELOPE_FLEET_MESH_V1` | `FM-01` cross-protocol replay & golden byte-equality tests (`G-01`) green |
| **P2-2** | `antelope-rust` | Add `[fleet_mesh]` gossip service (CA-signed `FleetNodeCert` + `FleetRevocationList` + pinned allowlist with authoritative `node_id`/`roles`/`failure_domain`, SSRF CIDR guard, BP outbound-only mode, urgent `antelope-node drain` broadcast, `/v1/fleet/status`) | Multi-node mesh convergence, `< 100 ms` drain, & BP isolation tests (`G-01`, `G-05`) |
| **P2-3** | `fleet-router` | Add `src/fleet_mesh/` read-only observer (`roles = ["router_ro"]`), debounced `ApiDirectory`/`FleetHub` reconciliation, universal `chain_id` probing for all roles, fail-static freeze on mesh collapse, instant `mesh_draining` & `quarantined_ranges` | 100% static `config.json` parity; zero dropped SHiP sessions on drain; fail-static verified |
| **P2-4** | `fleet-router` | Extend `src/chain_api/hint.rs` (`state_affinity_key`), add bounded-load weighted HRW in `src/chain_api/pick.rs` (`state_order`), add `exec_order`, and keep `push_targets` static by default (`allow_mesh_push = false`) | Contract-affinity hit-rate multiplier, hot-contract spillover & safe `Route::Push` defaults (`G-06`) |
| **P3-1** | `antelope-rust` | Extract & publish zero-`unsafe` `antelope-native-v2` crate (`NativeV2SegmentReader`, orphan-safe catalog checks, `verify_sealed_segment`, `StrideManifest`); add `PruneGate` trait hook in `zstd_segment.rs:4090` | Clean crates.io dry-run; `antelope-node` depends on workspace `antelope-native-v2` |
| **P3-2** | `hyperion-tools` | Consume `antelope-native-v2` in `HT: crates/core` (`hyperion-ship` `native-v2` feature), `antelope-ship-archive`, `archive-server`, and `antelope-log-repair`; add `[fleet_mesh]` `archive_v2` agent to `antelope-ship-archive` | Zero-repack `ANTBLKZ2`/`ANTSHPZ2` serving + `/v1/archive/describe` verified |
| **P3-3** | `antelope-rust` + `hyperion-tools` | Implement failure-domain HRW placement, catalog-resolved `GetStrideFile`, resume-from-0 re-hash, manifest-last atomic install, multi-chunk `VerifyStrideChunk` `FM-05` Prune Gate, drop-race hysteresis, ENOSPC guard, and bit-rot auto-healer | Rack-loss healing, drop-race, bit-rot quarantine/heal, and `FM-05` chaos tests (`G-07`) |
| **P4A** | `antelope-rust` + `fleet-router` | Document & test dedicated `exec_worker` + `deep_api` tiers and off-path `repack`/snapshot/replay orchestration | Heavy `Route::Exec` load causes zero p99 regression on `Route::State` / BP (`G-08`) |
| **P4B** | `antelope-rust` (dedicated spec first) | Author standalone consensus specification for experimental `PARALLEL_ACCESS_LIST_V1` (full action-tree access sets, wave RAM/CPU/NET settlement, hardware-bounded configurable CPU multiplier), then prototype on a test network | Dedicated consensus spec approved; `1` core == `N` cores replay determinism (`G-09`) |

### §6.2 Prometheus Observability Catalog

#### `antelope-node`
- **Phase 1 L1 Cache:** `antelope_state_l1_hits_total{slot}`, `antelope_state_l1_negative_hits_total{slot}`, `antelope_state_l1_misses_total{slot}`, `antelope_state_l1_bypasses_total{reason}`, `antelope_state_l1_evictions_total{queue}`, `antelope_state_l1_invalidations_total{op}`, `antelope_state_l1_resident_bytes`, `antelope_state_l1_capacity_bytes`, `antelope_state_l1_entries{kind}`, `antelope_state_l1_poisoned`, `antelope_state_l1_shadow_mismatch_total`.
- **Phase 2 `[fleet_mesh]`:** `antelope_fleet_mesh_peers{state="connected|stale|revoked"}`, `antelope_fleet_mesh_handshakes_total{proto="afms01|afms02",result="ok|rejected|replay|role_mismatch"}`, `antelope_fleet_mesh_descriptors_rx_total{result="accepted|stale_seq|epoch_skew|bad_sig|cert_mismatch|ssrf_rejected|oversize"}`, `antelope_fleet_mesh_crl_version`, `antelope_fleet_mesh_draining`, `antelope_fleet_mesh_gossip_rtt_seconds`.
- **Phase 3 Stride Fabric:** `antelope_fleet_storage_local_strides{kind}`, `antelope_fleet_storage_under_replicated_strides{kind}`, `antelope_fleet_rf_domain_degraded`, `antelope_fleet_prune_gate_blocked_strides{kind}`, `antelope_fleet_disk_pressure_level`, `antelope_fleet_stride_pull_bytes_total{kind}`, `antelope_fleet_stride_heals_total{reason="replica_loss|bitrot"}`, `antelope_fleet_stride_unrecoverable_total{kind}`, `antelope_fleet_scrub_errors_total{kind}`.

#### `antelope-ship-archive` (`hyperion-tools`)
- `ship_archive_native_v2_chunks_decompressed_total{stream}`, `ship_archive_native_v2_chunk_cache_hits_total`, `ship_archive_native_v2_chunk_cache_misses_total`, `ship_archive_mesh_owned_strides{kind}`, `ship_archive_mesh_pulls_inflight`, `ship_archive_mesh_quarantined_ranges`.

#### `fleet-router`
- `fleet_router_mesh_peers_discovered{role}`, `fleet_router_mesh_reconciliations_total`, `fleet_router_mesh_fail_static_active`, `fleet_router_mesh_draining_upstreams`, `fleet_router_api_affinity_requests_total{mode="hrw_primary|hrw_spillover|warm_boost|unhinted_rr"}`, `fleet_router_api_exec_requests_total{tier="exec_worker|live_fallback"}`, `fleet_router_api_push_lag_rejections_total`.

### §6.3 Verification, Chaos & Benchmark Gate Matrix

| Gate ID | Invariant / Phase | Concrete Automated Test or Benchmark | Pass Criteria |
| --- | --- | --- | --- |
| **G-01** | `FM-01` | Golden `AHAM01`/`AHAM02` byte-equality test before & after `antelope-mesh-transport` extraction; cross-protocol replay (`AFMS*` <-> `AHAM*`); reflection/role-swap test; key-collision checks across `ha_mesh`, BP signing, BLS finalizer, and `+bpauth2` keys; wildcard port-overlap check; verify `bp_active`/`bp_standby` binds zero inbound `[fleet_mesh]` sockets | `100%` golden byte equality; `100%` replay/reflection/collision rejection; zero inbound mesh sockets or descriptor parsing on BP roles |
| **G-02** | `FM-02` & Phase 1B | (a) Disabled-mode microbenchmark (`hot_row_cache_mb = 0`, `fleet_mesh.enabled = false`); (b) **Phase 1B consensus-promotion gate:** replay `N` real Vaulta + WAX mainnet blocks with L1 enabled vs. disabled + sampled shadow-verify mode | (a) Zero wrapper allocations & identical replay commitment vs. `ef8ff40`; (b) byte-identical block receipts and `RollingSha256CommitmentHook` state commitments across all `N` blocks, `0` shadow mismatches |
| **G-03** | `FM-06` (`L1-01`) | Concurrent MVCC watermark isolation & soundness suite: (a) 16 concurrent `FinalizedReadView` / `DeepApiServer` / `account_query_index` / SHiP-delta readers pinned at `LIB = N` across 500 LIB commits; (b) **nested `begin_read_scope` LIFO stack test** (outer at `G`, inner at `G+2`, inner drops -> outer still reads `G` cleanly); (c) **writer-thread unpin-during-`apply_batch` test**; (d) **panic-mid-commit test** verifying permanent odd `commit_gen` + `antelope_state_l1_poisoned == 1`; (e) compile-time visibility check (`compile_fail` doctest) proving callers cannot obtain a raw unguarded inner backend handle | `0` torn reads across 100k concurrent checks; nested outer scope never reads `G+2`; writer unpin forces bypass; mid-commit panic poisons cleanly; `compile_fail` confirms exclusive ownership |
| **G-04** | Phase 1 | Multi-node noisy-neighbor + DoS benchmark: 2 co-located `antelope-node` instances + concurrent `for_each_in_slot` full scan + public HTTP random-key miss flood (`1M` unique absent keys) | L1 Zipfian hit rate `>= 90%`; public single-shot misses do not pollute live/negative cache; true allocator-measured RSS (data + structural + Ghost + Top-K) stays strictly `<= hot_row_cache_mb + 5%` |
| **G-05** | `FM-03`, `FM-04` | Fuzz, trust & privacy suite: oversized descriptors (`> 64 KiB`), `epoch = u64::MAX` anti-shadowing, forged `failure_domain`/role outside `FleetNodeCert`, relayed bad-originator sig, SSRF loopback/non-CIDR endpoints, `FleetRevocationList` eviction, and full scan of P2P `+topo1`/`+bpauth2` + public HTTP output | `100%` invalid frames/spoofs rejected within bounded RAM; `0` `[fleet_mesh]` endpoints, failure domains, or warm-contract entries leak to public P2P or unauthenticated HTTP |
| **G-06** | Phase 2 | `fleet-router` affinity, drain & fail-static E2E: 3 mock `live_api` + 1 `exec_worker` + 1 `sentry`; verify `get_table_rows` partitioning across 200 contracts + whale spillover at `75%`, universal `chain_id` probe on all roles, static `Route::Push` default (`allow_mesh_push = false`), `antelope-node drain`, and simulated CA/partition mesh collapse | Clean contract partitioning & deterministic spillover; `drain` removes node in `< 200 ms` with `0` failed requests; mesh collapse activates `fleet_router_mesh_fail_static_active = 1` with `0` traffic blackhole |
| **G-07** | `FM-05` & Phase 3 | Rack-aware `RF=2`/`RF=3` chaos simulation: 1 live node + 4 `archive_v2` nodes across 3 racks; (a) sever replication -> prune gate blocks & halts cleanly before `ENOSPC`; (b) kill rack-b -> HRW heals onto rack-c; (c) stale-gossip simultaneous drop race -> hysteresis prevents dual drop; (d) flip bytes in `.zseg` -> quarantine + auto-heal; (e) crash mid-rename (orphan `.zidx`) & resumed `.tmp` corruption -> refused / re-hashed from offset `0`; (f) `RF=0` -> quarantine + `antelope-log-repair` handoff | All 6 chaos scenarios pass with zero silent data loss, zero path traversal, and verified block-header hash chains |
| **G-08** | Stage 4A | Mixed HTTP load test: saturate `send_read_only_transaction` while running steady `get_table_rows` + block production | `Route::Exec` saturates `exec_worker` only; `live_api` `p99` and BP block-production lead times remain unaffected |
| **G-09** | Stage 4B | Experimental test-network parallel-lane determinism suite (post dedicated spec): randomized conflict graphs, inline/`require_recipient`/`sync_call` access-tree traps, shared-payer RAM/CPU/NET waves across `1`, `4`, and `16` threads | Bit-for-bit identical block receipts, SHiP deltas, and `RollingSha256CommitmentHook` state root across all thread counts |
