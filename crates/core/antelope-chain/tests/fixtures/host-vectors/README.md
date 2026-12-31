# Host function test vectors (drafts 1–3)

Each JSON file covers one host function and one feature configuration. Each
implementation reads the same files in its own unit test. A case describes one call
(arguments and linear memory) and the single outcome every implementation must produce.

`mldsa_verify.json`, `ed25519_verify.json`, `fndsa_verify.json`, `lms_verify.json`,
`bip340_verify.json`, and `ed25519_verify_batch.json` are the draft-1 files currently
vendored here.

Draft 2 adds fixed-width pointers, void success and execution-mode constraints.
Draft 3 adds `requires_feature` for calls that depend on features beyond import
activation, and `chain_settings` on a case. Only the files that use either are
`schema_version: 3`; older files keep their versions.

## Files

| File | Import | Activation | Cases | Return convention |
|---|---|---|---:|---|
| `mldsa_verify.json` | `env.mldsa_verify` | `protocol_feature` (`MLDSA_VERIFY`) | 71 | `0` valid, `-1` invalid |
| `ed25519_verify.json` | `env.ed25519_verify` | `genesis` (`alcor-testnet.toml`) | 58 | `0` valid, `-1` invalid |
| `fndsa_verify.json` | `env.fndsa_verify` | `genesis` (`pq-devnet.toml`) | 51 | `1` valid, `0` invalid; `msg > 64 KiB` traps `other` |
| `lms_verify.json` | `env.lms_verify` | `genesis` (`pq-devnet.toml`) | 60 | `1` valid, `0` invalid; msg/sig/pk caps trap `other` |
| `bip340_verify.json` | `env.bip340_verify` | `protocol_feature` (`MODERN_CRYPTO_V2`) | 58 | `0` valid, `-1` invalid |
| `ed25519_verify_batch.json` | `env.ed25519_verify_batch` | `protocol_feature` (`MODERN_CRYPTO_V2`) | 54 | `0` valid, `-1` invalid |
| `ed25519_point_add.json`, `secp256k1_point_add.json` | `env.<name>` | `protocol_feature` (`MODERN_CRYPTO_V2`) | 36, 35 | `0` writes the point, `-1` invalid and output unchanged |
| `ed25519_weighted_sum.json`, `secp256k1_weighted_sum.json` | `env.<name>` | `protocol_feature` (`MODERN_CRYPTO_V2`) | 42, 37 | as for the point additions |
| `sha1`, `sha256`, `sha512`, `ripemd160` | `env.<name>` | `genesis` | 17 each | void, fixed digest output |
| `assert_sha1`, `assert_sha256`, `assert_sha512`, `assert_ripemd160` | `env.<name>` | `genesis` | 19 each | void or mismatch trap |
| `sha3.json` | `env.sha3` | `protocol_feature` (`CRYPTO_PRIMITIVES`) | 20 | void, SHA3-256 or Keccak-256 |
| `blake2_f.json` | `env.blake2_f` | `protocol_feature` (`CRYPTO_PRIMITIVES`) | 18 | `0` success, `-1` invalid size |
| `mod_exp.json` | `env.mod_exp` | `protocol_feature` (`CRYPTO_PRIMITIVES`) | 21 | `0` success, `-1` invalid size |
| `recover_key.json` | `env.recover_key` | `genesis` | 36 | `34` packed K1/R1 key or trap |
| `assert_recover_key.json` | `env.assert_recover_key` | `genesis` | 42 | void or mismatch/decode/activation trap |
| `recover_key_webauthn.json` | `env.recover_key` | `genesis`, requires `WEBAUTHN_KEY` | 25 | full packed size, prefix copy or trap |
| `assert_recover_key_webauthn.json` | `env.assert_recover_key` | `genesis`, requires `WEBAUTHN_KEY` | 25 | void or trap |
| `k1_recover.json` | `env.k1_recover` | `protocol_feature` (`CRYPTO_PRIMITIVES`) | 25 | `0` success, `-1` failure |
| `alt_bn128_add.json` | `env.alt_bn128_add` | `protocol_feature` (`CRYPTO_PRIMITIVES`) | 30 | `0` success, `-1` failure |
| `alt_bn128_mul.json` | `env.alt_bn128_mul` | `protocol_feature` (`CRYPTO_PRIMITIVES`) | 33 | `0` success, `-1` failure |
| `alt_bn128_pair.json` | `env.alt_bn128_pair` | `protocol_feature` (`CRYPTO_PRIMITIVES`) | 31 | `0` true, `1` false, `-1` invalid |
| `bls_g1_add`, `bls_g2_add` | `env.<name>` | `protocol_feature` (`BLS_PRIMITIVES2`) | 24, 23 | `0` success, `-1` invalid |
| `bls_g1_weighted_sum`, `bls_g2_weighted_sum` | `env.<name>` | `protocol_feature` (`BLS_PRIMITIVES2`) | 39, 38 | `0` success, `-1` invalid; draft 3, count cases per `bls_count_size_check` |
| `bls_pairing.json` | `env.bls_pairing` | `protocol_feature` (`BLS_PRIMITIVES2`) | 35 | `0` writes Fp12, `-1` invalid; draft 3, count cases as for the weighted sums |
| `bls_g1_map`, `bls_g2_map` | `env.<name>` | `protocol_feature` (`BLS_PRIMITIVES2`) | 17, 18 | `0` success, `-1` invalid |
| `bls_fp_mod`, `bls_fp_mul`, `bls_fp_exp` | `env.<name>` | `protocol_feature` (`BLS_PRIMITIVES2`) | 19, 23, 24 | `0` success, `-1` invalid |

## Scope

In scope: functions whose result depends only on their arguments and linear memory
(signature verification, hashing, curve arithmetic).

Out of scope for draft 1: functions that read chain state, CPU billing, deadlines,
and the bytes left in memory after a trap.

An unmarked case describes a consensus rule that holds in every execution mode.
In draft 2, `applies_to: "speculative"` marks a local policy expectation, not a
reason to reject a block. `applies_to: "block_validation"` is for validation only.
Reject unsupported modes rather than silently running cases under the wrong rules.

### Signed-block validation

For `mod_exp`, cost 106 is permitted in both modes. The `cost-107` and
`exp-too-long` pairs use identical operands and output prefill. A speculative
push must trap. Apply the validation twin as a transaction in a signed block:
the contract must observe return code `0` and the full modulus-width result.
Local block production also applies the speculative limits, so it cannot be
used to select these transactions for inclusion.

## File layout

| Field | Meaning |
|---|---|
| `function`, `module`, `signature` | The import and its WebAssembly type. A runner asserts these against its own table. |
| `activation` | `protocol_feature` with the feature digest, or `genesis`. A runner asserts the digest equals the one in its chain configuration. `before` states what happens to a contract importing the function before activation. |
| `requires_feature` | Optional in draft 3, forbidden in drafts 1 and 2. Match both `feature_name` and `feature_digest` against the chain, then enable that feature for every call in this file. Reject unsupported prerequisites. This does not change when the import becomes available. |
| `args` | Logical arguments in call order. A `span` or `out_span` takes two wasm params (pointer, length) unless it declares `fixed_bytes`; a scalar takes one. |
| `memory` | Default linear memory: `{ "pages": n }`, or `"none"` for a module without memory. A case may override it. |
| `blobs` | Named byte strings reused by cases (keys, long signatures). |
| `sources` | Where expected results come from. Every case names one. |
| `cases` | The calls. `id` is unique in the file and never reused for a different case. |

## Giving bytes

A byte string is exactly one of:

- `{ "hex": "..." }`: lowercase hex, even length; `""` is empty.
- `{ "blob": "name" }`: an entry of `blobs`.
- `{ "repeat": { "byte": "61", "count": 65536 } }`
- `{ "concat": [ ... ] }`: other byte strings joined in order.

## Placing arguments in memory

A span input has two forms.

- **Placed**: `{ "data": ... }`. The runner chooses the address. It must be inside
  memory and must not overlap any other span of the call. The outcome must not depend
  on the choice, so a runner may vary it.
- **Explicit**: `{ "ptr": p, "len": n }`, optionally with `data`. The runner passes
  exactly `p` and `n`. This is how boundary and overlap cases are written.
  - With `data` and no `len`, the length is the data's length.
  - With both, `len` is passed as given, even if it differs from the data's length.
  - `data` is written at `ptr` only if it fits inside memory. Explicit spans are
    written in argument order, so where two overlap the later one's bytes win.

In draft 2 a `span` or `out_span` with `fixed_bytes: N` takes one wasm `i32`
pointer and exactly `N` bytes. For example, `sha256` takes a `(ptr, len)` input
and a `fixed_bytes: 32` output. Its explicit output may be `{ "ptr": 256 }`
or include 32 bytes of `data`. Do not supply `len`. Placed data must also be
exactly `N` bytes. Only spans may declare a positive fixed width.
The schema cannot match input names to declarations. Every consumer must check
these widths and reject a bare `ptr` on a variable-length span.

Memory not written by the case is zero. Every argument in `args` must appear in
`inputs`; a case may not name an argument the file does not declare.

## Outcomes

A case expects exactly one of:

- `{ "return": n }`: the call returns `n` and the transaction continues.
  A draft-2 void import uses `null` for **both** `signature.result` and
  `expect.return`. Omitting `return` is not a successful void call.
  `expect.outputs` maps each `out_span` name to the full post-call lowercase hex
  string, including untouched bytes. The fixtures prefill outputs with sentinels
  and the contract compares them and the neighboring in-bounds guard bytes.
  `sha3` copies at most 32 bytes. `blake2_f` and `mod_exp` leave the output
  unchanged on `-1` and preserve oversized tails on success.
- `{ "trap": kind }`: the call aborts the transaction.
  - `access_violation`: a span reaches outside linear memory, or the module has no memory.
  - `aliasing`: two non-empty spans of the call overlap. Spring applies this to every pair of
    spans of a function registered through `REGISTER_HOST_FUNCTION`, read-only or not, before
    the function body runs (`preconditions.hpp` `core_precondition`), so the trap comes before
    any length rule and after the bounds check. An empty span overlaps nothing, and spans that
    only touch do not overlap. The functions that are not in Spring follow the same rule.
  - `other`: any other abort. `note` is required and says which.

A runner maps its own error types onto these kinds. A runner that cannot tell two
kinds apart must say so in its test, not treat them as equal silently.

## Sources

| Kind | Meaning |
|---|---|
| `standard` | Taken from a published vector set (NIST ACVP, an RFC, Wycheproof). `ref` names the set, its version and the test id. |
| `oracle` | Computed by an independent implementation that is not a node. `ref` names the library and version. |
| `rule` | Follows from the function's written contract (for example a length limit). `ref` points at the rule. |
| `observed` | Recorded from a node implementation and not confirmed independently. `ref` names the implementation and commit. |

Both implementations passing a file shows they agree with the file. It does not show
they agree on inputs the file lacks, and an `observed` case only pins what one of them
does today. Prefer `standard` and `oracle`; move `observed` cases to another kind when
someone confirms them.

### Chain settings

Chains that share a host function can still differ in one of its rules. Where a chain spec
setting (an `[extensions]` key) decides the outcome, the case names it:

```json
{ "id": "count/wrapping_u32/valid-to-end", "chain_settings": { "bls_count_size_check": "wrapping_u32" }, ... }
```

A case with `chain_settings` describes a consensus rule of the chains that have that setting,
and of no other chain. A case without it holds under every value. The only setting so far is
`bls_count_size_check`, for `bls_g1_weighted_sum`, `bls_g2_weighted_sum` and `bls_pairing`:

- `wrapping_u32`: the count times the element size is a 32-bit product, as in Spring. A count
  for which it wraps passes the size check, and the elements are read from linear memory past
  the spans: `-1` at the first invalid point, an access violation when a read leaves memory.
- `checked_u64`: the product is 64-bit. The same call is a size mismatch and returns `-1`
  without reading an element.

Where the two differ, the file holds the same call twice, as `count/wrapping_u32/<name>` and
`count/checked_u64/<name>`. A node that implements one form runs the cases of that form and
skips the other; it must not treat the other form's cases as failures or as passes.

Replaying the `wrapping_u32` cases on a Spring node: Spring reserves memory in proportion to
the count before it reads the first element (SB-03 in `docs/SPRING-FORK-BACKPORTS.md`), about
2^27 elements for these cases. A node that cannot reserve that much ends its process instead
of producing the outcome the case describes. Use a disposable node with no production role.

## Rules for runners

1. Reject a file whose `schema_version` the runner does not know.
2. Run every case on every execution engine the node ships.
   Check that the engine named is the engine that ran: where an optimizing engine
   falls back to another one without an error, a run that fell back counts as a failure.
3. Run each case as a real contract call, not a direct call into the crypto library.
   The memory and trap cases test the host boundary.
4. Fail on an unknown field or an unresolved `blob` or `source` name.
5. Vendor the files at a pinned commit and record their hash. Do not download them
   during the test.
6. Run a case with `chain_settings` only on a chain that has those settings, and reject a
   setting or value the runner does not know. A runner that can configure the setting runs the
   file once per value, with the untagged cases under every value.

## Changing the files

- Adding a case: allowed at any time.
- Changing a case's expected outcome: a consensus change. It needs both
  implementations' maintainers to agree, and the case keeps its `id`.
- Removing a case: only with a reason recorded in the commit.

## Generated files

Regenerate the draft-2 files offline from the repository root:

```sh
dir=crates/core/antelope-chain/tests/fixtures/host-vectors
node tools/host-vectors/gen_hashes.mjs "$dir"
node tools/host-vectors/gen_blake2_modexp.mjs "$dir"
node tools/host-vectors/gen_recover_key.mjs "$dir"
node tools/host-vectors/gen_k1_recover.mjs "$dir"
node tools/host-vectors/gen_bn254.mjs "$dir"
node tools/host-vectors/gen_bls.mjs "$dir"
```

The hash generator checks `node:crypto` against published short messages and
uses separate Keccak answers. The arithmetic generator uses [EIP-152](https://eips.ethereum.org/EIPS/eip-152)
compression vectors and checks a BigInt modular exponentiation oracle against
[EIP-198](https://eips.ethereum.org/EIPS/eip-198). Spring-specific memory, flag
and size rules are identified separately in each file's `sources`.

The legacy recovery imports take a fixed digest pointer and FC-encoded signatures
and keys. A K1 or R1 key needs 34 bytes: a variant tag and 33 compressed bytes.
Run `recover_key.json` and `assert_recover_key.json` before `WEBAUTHN_KEY` activation, with two supported key
types. WebAuthn (variant 2) decodes but is not yet permitted. The generator
verifies the assertion against its matching R1 point before encoding it.
The `unknown-tag` cases use 127, outside the known variant tables. Variant 3
is separate: it traps as unknown on chains that do not assign it and as
unactivated on chains that do. The portable expectation is the trap, not its cause.

In contrast, `k1_recover` takes the signature first and returns a 65-byte
uncompressed key even when the header has the compression bit set. Its vectors
combine Spring's published answer with SEC 1 recovery identities. Zero digest
and equal scalars let the generator check both high-X recovery IDs using only
point decompression, independent of the implementation under test.

The two `_webauthn.json` files reuse the inactive assertion with `WEBAUTHN_KEY`
active (three supported key types). The imports remain available at genesis.
The recovered key includes the presence byte and length-prefixed relying party
ID. Unlike K1/R1, a 33-byte destination is enough: `recover_key` copies the
prefix that fits but returns the full size. `assert_recover_key` compares the
entire key, including the variant. The same generator writes all four files.

The BN254 cases combine Spring's known answers and EIP-196/197 with explicit
field, scalar and subgroup boundaries. In particular, the pairing cases
distinguish a well-formed product different from one (`1`) from a malformed
input (`-1`). The generator derives an on-twist G2 point outside the subgroup
independently of the host library.

The BLS12-381 files use Spring's little-endian encodings. Unlike `alt_bn128_pair`,
`bls_pairing` writes a 576-byte Fp12 element, not a boolean. Every BLS result
span must have exactly the specified size: an extra byte fails as well as a
missing one. All failures returning `-1` must leave the entire output unchanged.
The generator combines [Spring's known answers](https://github.com/AntelopeIO/spring/blob/e6a99f68b/unittests/bls_primitives_tests.cpp)
with BigInt field arithmetic, group identities and pairing cancellation.
The G1 tests use the order-three point `(0, 2)` to distinguish Spring's on-curve
check from a prime-order subgroup check.

`ed25519_verify.json` is written by `tools/host-vectors/gen_ed25519.mjs`, which needs
no dependency and no network:

    bun tools/host-vectors/gen_ed25519.mjs <output.json>

The output is deterministic. The script implements RFC 8032 itself, reproduces the
RFC's published vectors, and compares every signature it makes with the one the
runtime's built-in Ed25519 makes; it stops if any of those differ.

Its `edge/` cases are inputs on which verification rules differ. Their expected
outcomes follow one stated rule set: S below the group order, both points on the
curve, neither of small order, and the equation checked without the cofactor. They
are `observed` until a second node implementation confirms them. Two tags describe
each one:

- `equation:cofactorless-holds`, `equation:cofactored-only` or `equation:fails`: whether
  `[S]B = R + [k]A` holds as written, only after multiplying both sides by 8, or not
  at all, with no check on the points. `k` is SHA-512 of `R || A || message` reduced
  modulo the group order.
- `builtin-verifier:accept` or `builtin-verifier:reject`: present only where the
  runtime's built-in verifier gives the other answer than the expected outcome. An
  implementation that verifies with a library of that kind will differ on these
  cases, and a difference here is a consensus difference.

The following files are also written by deterministic, zero-dependency generators under
`tools/host-vectors/` (no network, no secret material emitted to JSON):

    bun tools/host-vectors/gen_lms.mjs <output.json>
    bun tools/host-vectors/gen_bip340.mjs <output.json>
    bun tools/host-vectors/gen_ed25519_batch.mjs <output.json>
    bun tools/host-vectors/gen_curve_ops.mjs <output-directory>

- `gen_lms.mjs` embeds and verifies RFC 8554 Appendix F Test Case 1 (`H5_W8 x H5_W8`) and
  Test Case 2 (`H10_W4 x H5_W8`, plus its extracted top-level `LMS H10_W4` signature), and
  implements RFC 8554 SHA-256 LMS (`H5`, `H10`, `H15`, `H20`, `H25` — typecodes `5..=9`;
  `LMOTS_SHA256_N32_W4`/`W8` — typecodes `3`/`4`, plus genuine self-consistent `W1`/`W2`
  signatures rejected as unsupported parameters) and 2-level HSS (`L = 2`, `Nspk = 1`) directly
  over `node:crypto` SHA-256. In addition to raw RFC 8554 signatures, `env.lms_verify` accepts
  the Antelope wire convention `key_hint(32) || raw_sig` where `key_hint = SHA-256(pk)`; those
  cases are tagged `wire` and sourced under `wire-hint` (`observed`).
- `gen_bip340.mjs` implements secp256k1 and BIP-340 in pure BigInt, verifies all 19
  official BIP-340 test vectors (`0..=18`), and self-checks every case.
- `gen_ed25519_batch.mjs` computes every expected outcome via an independent pure-BigInt
  RFC 8032 strict verifier cross-checked byte-for-byte against `node:crypto` Ed25519. It
  covers framing/limit boundaries (`max_batch_items = 128`, `max_batch_bytes = 262144`,
  `max_message_size = 65536`), canonical RFC 8032 point decoding, mixed-order fallback,
  and batch-verification attacks (`S + L`, error-cancelling pairs, torsion-cancelling pairs,
  and a single bad item buried in a 16-item batch). Consensus invariant: for every well-framed
  in-cap batch, **the batch result equals the logical AND of `env.ed25519_verify` on each item**
  (and rejects non-canonical point encodings).
- `gen_curve_ops.mjs` writes the four point-function files. It implements the Ed25519 and
  secp256k1 group laws in affine BigInt arithmetic and checks them against the runtime's
  built-in Ed25519 public-key derivation and the secp256k1 key pairs of BIP-340 test vectors
  0 to 3 before it writes anything. The cases pin the rules a second implementation is most likely to get
  differently: scalars are reduced modulo the group order before they multiply, also for an
  Edwards point of small order; the Edwards identity is a valid operand and result, while a
  secp256k1 sum at infinity returns `-1`; only canonical encodings decode; the output must
  be exactly one point wide and is untouched on `-1`.
- `fndsa_verify.json` holds deterministic **Draft FIPS 206** (`FN-DSA-512` `logn = 9`, 897 B pk /
  666 B raw sig; `FN-DSA-1024` `logn = 10`, 1,793 B pk / 1,280 B raw sig) vectors generated via
  Thomas Pornin's `fn-dsa 0.4.0` crate in **pure raw mode with empty domain context**
  (`DOMAIN_NONE`, `HASH_ID_RAW` — no pre-hashing, no context string). Like `env.lms_verify`,
  `env.fndsa_verify` also accepts Antelope's `key_hint(32) || raw_sig` wire payload (`698` /
  `1,312` B where `key_hint = SHA-256(pk)`). Cases are marked `observed` until confirmed
  against a second Draft FIPS 206 implementation.
