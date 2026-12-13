# sync_call appendix B: the call-tree digest (adopted)

Status: adopted on 2026-12-13. It belongs to [sync-call-invariants.md](sync-call-invariants.md) (v1) and specifies decision Q1: an action's receipt commits to the calls the action made. Stage 5 implements it. Nothing here is implemented.

Every byte layout below is consensus. After activation none of it can change without another protocol feature.

## B.1 What is committed

One receipt is produced per receiver run of an action: the action's own receiver, and each notified receiver. Each run is frame 0 of its own call tree (appendix A). The receipt of a run commits to the calls made during that run and to nothing from any other run.

A **call** here is one invocation of the `call` host function that returned to its caller, whatever it returned. That includes a call that never ran a callee (`-1`, `-2`, `-4`), a call whose frame was rolled back, and a call nested inside a frame that was rolled back. An invocation that traps fails the transaction, so no receipt exists.

Calls are numbered from 1 in the order `call` was invoked within the run. A call made by a callee is numbered when it is invoked, so the numbering is pre-order over the tree.

## B.2 The call record

For each call, in `fc::raw` encoding (`name` and integers little-endian, `varuint32` as LEB128):

| Field | Type | Meaning |
|---|---|---|
| `call_ordinal` | `varuint32` | 1-based position in the order above |
| `sender_ordinal` | `varuint32` | `call_ordinal` of the frame that made the call; 0 if frame 0 made it |
| `sender` | `name` | receiver of the frame that made the call (the `sender` the callee sees, A2) |
| `receiver` | `name` | the account passed to `call`, whether or not it exists or has code |
| `flags` | `uint64` | the flags argument exactly as the caller passed it |
| `state` | `uint8` | bit 0: the frame is read-only (the caller's frame is read-only, or flag bit 0 was set). Bit 1: committed (B.3). Bits 2 to 7 are zero. |
| `result` | `int64` | the value `call` returned to the caller |
| `data_hash` | `checksum256` | SHA-256 of the call data bytes, with no length prefix |
| `return_hash` | `checksum256` | SHA-256 of the return value the caller can read after the call, with no length prefix. When `result < 0` that value is empty (F2). |

A record is at least 99 bytes.

`sender` can be derived from `sender_ordinal` by walking the tree. It is in the record so that a proof of one call shows who made it without the records of its ancestors.

## B.3 The committed bit

A callee's state changes survive only if its own frame and every frame between it and frame 0 returned a status of 0 or more (F4, F5). A call that returned success inside a frame that later failed has left nothing behind.

`committed` is 1 exactly when `result >= 0` for this call and for every call on the path from it up to frame 0. It is 0 for a call that never ran a callee.

Without this bit, a proof of a single successful call would be read as proof that its effects are in state, which is false when an ancestor rolled back. It is known only when the run ends, so the records are finalised then.

## B.4 The digests

`||` is concatenation. `u32_le` is four bytes little-endian.

```
leaf_i        = SHA-256( record_i )
root          = Savanna Merkle root of leaf_1 .. leaf_n
calls_digest  = SHA-256( u32_le(n) || root )
```

The Merkle root is the function the block's `action_mroot` already uses under Savanna (`savanna_merkle_root`): one leaf is its own root; otherwise the left subtree takes the largest power of two that is less than the number of leaves, and a node is `SHA-256(left || right)`.

`calls_digest` includes `n` so that a proof fixes the number of calls and therefore the shape of every Merkle path.

## B.5 How it enters the action digest

Today, with `base_hash = SHA-256(pack(account, name, authorization))` and `payload_hash = SHA-256(pack(data) || pack(return_value))`:

```
act_digest = SHA-256( base_hash || payload_hash )                                   (64-byte input)
```

Under this feature:

```
no calls:           act_digest = SHA-256( base_hash || payload_hash )               (unchanged)
one or more calls:  act_digest = SHA-256( 0x01 || base_hash || payload_hash || calls_digest )   (97-byte input)
```

- A run that makes no calls keeps the digest it has today, bit for bit. Existing proofs and light clients are unaffected for those actions (Q1).
- The leading byte is the format number. A later feature that changes the record uses another value.
- The receipt is otherwise unchanged. `act_digest` goes into the receipt leaf and so into `action_mroot` exactly as today.
- The feature requires Savanna, and Savanna requires the action-return-value form of the digest, so the older `SHA-256(pack(action))` form never coexists with this one.

**The two forms of the action digest cannot be confused.** Their inputs have different lengths, 64 and 97 bytes. A verifier that does not know the extended form computes the 64-byte form and fails; it cannot be made to accept a different action.

Inside the call tree the same holds for the hashes that build its structure: a leaf's input is a record of at least 99 bytes and an interior node's is 64, so a record cannot stand in for a node, and `calls_digest` takes 36 bytes and commits to `n`, which fixes the tree's shape.

This is a statement about those structural hashes only. A Merkle node and today's action digest both take 64 bytes, as they do in the existing action tree. `base_hash`, `payload_hash`, `data_hash` and `return_hash` are hashes of bytes a contract chooses, of any length, as `payload_hash` is today; nothing here relies on the length of their inputs, and a verifier never reads one of them as a digest of another kind.

An earlier idea, folding `calls_digest` into `payload_hash` and keeping a 64-byte outer hash, is rejected for that reason: the two forms would be indistinguishable to a verifier, and a contract could search for call data that makes the extended form parse as an ordinary action with different data.

## B.6 What a proof of a call contains

To show that a given call happened in a given action of a finalized block:

1. the existing proof that the action's receipt is in `action_mroot`, with `act_digest` computed in the extended form;
2. `base_hash` and `payload_hash` (or the action and its return value), and `n`;
3. the call's record, and the sibling hashes on its path within the call tree.

The verifier takes the position from the record and not from the proof:

- it rejects a record unless `1 <= call_ordinal <= n`;
- the leaf index is `call_ordinal - 1`, and the number of siblings and the side each one is on follow from that index and `n` under the Savanna tree's rule (B.4). A proof supplies sibling hashes only; a proof that carries its own left/right directions, or more or fewer siblings than the shape requires, is rejected;
- it recomputes `calls_digest` from `n` and the root, and `act_digest` in the extended form, and compares that with the receipt.

A verifier that requires `committed = 1` knows the call's state changes were kept by this action. It does not know that the transaction's later actions did not change the same rows.

## B.7 Requirements on the implementation

- The record is built from the owned copies of the call data and return value (appendix A.4). A frame's memory is never hashed after the frame has continued running.
- The digest is identical in block production, validation, replay and speculative execution, and on every execution tier (D9). Nothing subjective enters it: no elapsed time, no console output, no RAM deltas.
- Hashing is bounded by the total call bytes per transaction (B5, appendix D) and one leaf per call (B4).
- The per-action digest cache used for notifications applies only to a run with no calls.
- Read-only transactions compute the same digest; their receipts are not in a block.

## B.8 Test vectors

The action is account `router`, name `swap`, authorization `alice@active`, data `0102030405`. Both vectors were computed by two independent scripts that agree. They are not yet checked against a Rust implementation, since none exists.

`base_hash = 707657050833e2ea45489cbe93ea97fb87f982bae5d172a72a33968f421b421a`

**Vector 1.** Empty action return value. One call: `router` to `pool`, flags 1, read-only and committed (`state = 3`), result 8, data `67657471756f7465`, return value `0001020304050607`.

```
payload_hash   74727cfabb916c4eaa04c477268c88b643b6f0817c6e5d56406ec5ad63aa161d
without calls  210980032f255d924c9b4b922706db4840e80070774fe6c075eb23f3e938827b
record 1       0100000000005c9535bd00000000001029ad010000000000000003080000000000000002c58da37331fd1f54461effc91a0eaad7e022033bc3761a8d31283ef2b52a898a851ff82ee7048ad09ec3847f1ddf44944104d2cbd17ef4e3db22c6785a0d45
leaf 1 = root  e48ada0dda58a8b56b8373355431533a1ba39a6e3ce7c2cbe00dd9b6ced5a57f
calls_digest   7faa3c43eeaba5a491380370a4bde2a8bd132626ec5657f1434cf44439f8816b
act_digest     48c6a892ba932837687f4b56e6f7762bf610f8269cde0b50a58bd07b25504504
```

**Vector 2.** Action return value `2a`. Three calls:

| # | sender ordinal | sender | receiver | flags | state | result | data | return value |
|---|---|---|---|---|---|---|---|---|
| 1 | 0 | `router` | `poola` | 0 | 2 (committed) | 0 | `a1` | empty |
| 2 | 0 | `router` | `poolb` | 0 | 0 (rolled back) | -10005 | `b2b2` | empty |
| 3 | 2 | `poolb` | `oracle` | 1 | 1 (read-only, inside a rolled-back frame) | 2 | `c3` | `beef` |

```
payload_hash   dd7b2e0cd38fd4c278bf365c549b2c5e4edd9fff70cbfe900b6950efe7bfeaa5
without calls  6e5ac0576a3e0881bbcf301c18f012d290b66c9f1f83f0f2b5f2ab68c2fc1dc2
leaf 1         82fe1e37e95266fa66d32b2bdda75ee856dc276b3656851efa45f56a17f430e6
leaf 2         9913f980573ba48dd810ff9a6c00ec04bf649e1bd884a306a1f31d053ad053b6
leaf 3         fa8a2af1c582b057056cc1592f6263b0e78e178d64acd7cf8121f2bb67ee7dc3
root           220be670d209518fb7000eabc12143cdbf01adbfe7850a701c36428405dec525
calls_digest   72ccd86c391818069741936de592a5a0ecac367341c41c8f90c87a43a7664f19
act_digest     3fa5a3704b237c51d26fbe6023df9f414c5b8d545c286bbbd59bcd700204a08d
```

The root of vector 2 is `SHA-256( SHA-256(leaf 1 || leaf 2) || leaf 3 )`.

## B.9 Points considered

- Whether the record should also carry the RAM allowance the caller granted (appendix C). It is left out: it is an input the caller chose, visible in traces, and no proof use case needs it.
- Queued inline actions (A9) are not in the record. Each has its own receipt. Which call queued an action is in the trace (appendix E), not in consensus data.
- The light client and the proof tooling must learn the extended form before activation. That work is not specified here.
