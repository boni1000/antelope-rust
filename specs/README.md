# Chain Specifications (`specs/`)

Public, data-driven chain specification files loaded at runtime via `--chain-spec <PATH>`.

## Design Rule

- **Timing & identity constants** (`block_interval_ms`, `epoch_ms`, `blocks_per_round`, `system_account`, `system_account_prefix`, `default_key_prefix`) are loaded purely from TOML.
- **Fork extensions** (`[extensions]`) select among **compiled-in** key types, custom host intrinsics, and fork protocol feature modules. Adding a brand-new cryptographic curve or host function requires implementing its Rust module and enabling it here.
- **Public data only:** Never place private peer endpoints, IP addresses, ports, API secrets, or signing keys in `specs/`.

## Schema

```toml
[network]
name = "network-slug"
chain_id = "<64-char lowercase hex SHA-256 of genesis_state>"

[timing]
block_interval_ms = 500
epoch_ms = 946684800000 # 2000-01-01T00:00:00.000Z
blocks_per_round = 12

[identity]
system_account = "eosio"
system_account_prefix = "eosio."
default_key_prefix = "EOS"

[extensions]
profile = "spring" # default when omitted
key_types = ["K1", "R1", "WA", "BLS"]
custom_intrinsics = []
custom_features = []
```

## Included Specs

| File | Network | Block Time | Blocks/Round | Epoch (UTC) | Notes |
| --- | --- | --- | --- | --- | --- |
| `vaulta.toml` | Vaulta (formerly EOS) Mainnet | 500 ms | 12 | `2000-01-01` | Reference Savanna baseline (`W=21, T=15`) |
| `telos.toml` | Telos Mainnet | 500 ms | 12 | `2000-01-01` | Savanna active (`teloszero-core`) |
| `jungle4.toml` | Jungle4 Public Testnet | 500 ms | 12 | `2000-01-01` | Public Savanna testing & upgrade drills |
| `alcor-testnet.toml` | Alcor Testnet | 200 ms | 30 | `2025-01-01` | Non-500 ms fork: `EM`/`ED` keys, priority actions |
| `wax.toml` | WAX Mainnet | 500 ms | 12 | `2000-01-01` | [RSA compatibility testing](../docs/wax-rsa.md) |
| `wax-testnet.toml` | WAX Testnet | 500 ms | 12 | `2000-01-01` | [RSA compatibility testing](../docs/wax-rsa.md) |
| `wire-testnet.toml` | Wire Testnet | 500 ms | 12 | `2025-01-01` | [Native sysio v1 codec](wire-sysio-parity.md), offline only |

## Inspecting signed blocks

`antelope-node blocks inspect --chain-spec specs/wire-testnet.toml block.bin` reads one binary FC signed block, without log or network framing. It reports the block ID and checks the transaction root, not the producer signatures or QC against a trusted schedule. An individual block does not authenticate the chain ID.

`extensions.profile = "wire_sysio_v1"` selects the native layout, with key tags `K1, R1, WA, EM, ED, BLS` in that order. Do not mix Spring feature or intrinsic lists into this profile. `run`, replay, genesis import and light-client operations reject it rather than opening Spring state. The [public network directory](https://docs.wire.network/docs/introduction/network-information) lists RPC services, not P2P seeds. Keep operational peer settings outside consensus specs.
