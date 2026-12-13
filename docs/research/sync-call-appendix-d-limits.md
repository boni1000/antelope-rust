# sync_call appendix D: the limits (adopted, two values provisional)

Status: adopted on 2026-12-13, except the two provisional values below. It belongs to [sync-call-invariants.md](sync-call-invariants.md) (v1) and specifies the four consensus limits of section 4: what each one counts, when it is checked, how it is stored and set, and its default and hard maximum. Stage 2 implements depth and data size; stage 6 confirms the two new limits by measurement. Nothing here is implemented.

Two of the four defaults are **provisional**. Q5 left them to measurement and no measurement exists yet. They are marked below and must be confirmed or replaced before activation (D.7).

## D.1 The four parameters

| Parameter | Counts | Default | Hard maximum | Minimum |
|---|---|---|---|---|
| `max_sync_call_depth` | frames above frame 0 on the stack | 8 | 16 | 1 |
| `max_sync_call_data_size` | bytes of one call's data, and separately of one return value | 524,288 (512 KiB) | 4,194,304 (4 MiB) | 1 |
| `max_sync_calls_per_transaction` | `call` invocations in one transaction (B4) | 128, provisional | 1,024, provisional | 1 |
| `max_sync_call_bytes_per_transaction` | call data bytes plus return value bytes in one transaction (B5) | 2,097,152 (2 MiB), provisional | 16,777,216 (16 MiB), provisional | 1 |

- Depth default and hard maximum are decided (B7, Q5). The data-size default is Spring's.
- Each parameter is a `uint32`.
- A value outside its range is rejected when the parameter is set, and the transaction that tried fails (B1).
- Each parameter is validated on its own. A data-size limit above the bytes-per-transaction limit is legal; the transaction limit is then the tighter one at call time.

## D.2 What each limit counts

**Depth.** Frame 0, the action or notification, has depth 0. A call made by a frame of depth `d` creates a frame of depth `d + 1`. The call is refused when `d + 1 > max_sync_call_depth`. Depth is per receiver run: each inline action and each notification starts again at 0.

**Data size.** The `data_len` of a `call`, and the `len` of a `set_call_return_value`, each compared with `max_sync_call_data_size`.

**Calls per transaction.** One for every `call` invocation that passes the checks before it in D.3. It counts calls that return `-1`, `-2` or `-4`, calls whose frame is rolled back, and calls nested in a frame that is rolled back: each cost a lookup, a trace entry and a digest leaf whatever came of it.

**Bytes per transaction.** The `data_len` of every counted call, added when the call is made, plus the length of the return value of every call that returns `>= 0`, added when it returns.

Both transaction counters:

- cover every action, inline action and notification of the transaction;
- are never reduced. A rollback restores state; it does not give back work the node has done;
- are not chain state. They live with the transaction and are not part of any savepoint;
- apply to read-only transactions in the same way.

## D.3 Order of checks in `call`

This extends D6. A failed check of kind "trap" fails the transaction (F1) and cannot be caught.

| # | Step | On failure |
|---|---|---|
| 1 | the feature is active and the caller is not context-free | trap |
| 2 | no unknown flag bit | trap |
| 3 | depth | trap |
| 4 | `data_len <= max_sync_call_data_size` | trap |
| 5 | `data_ptr` and `data_len` lie inside the caller's memory; the call data is copied out | trap |
| 6 | calls per transaction, after adding this call | trap |
| 7 | bytes per transaction, after adding `data_len` | trap |
| 8 | the caller's pending RAM allowance is taken and reset to zero (appendix C.2); the caller's return-value buffer is cleared | cannot fail |
| 9 | the account exists and has code | `-1` |
| 10 | the code exports `sync_call` with exactly the expected type | `-2` |
| 11 | re-entry (appendix C.7) | `-4` |
| 12 | run the callee | its result |

- Step 5 comes before any status can be returned, because a call that returns `-1`, `-2` or `-4` still has a record with a data hash (appendix B) and a trace with the data (appendix E). The copy is the frame's owned call data (appendix A.4). A zero `data_len` is valid with `data_ptr` anywhere up to and including the end of memory, as for the existing host functions.
- Step 8 comes before any status can be returned, so that every call consumes the allowance in the same way, and so that after a call that returns a negative status `get_call_return_value` reads an empty value and never the value of an earlier call (F2).
- From step 6 on, the call is counted and gets a record.

When the callee returns `>= 0`, the return value's length is added to the byte counter; exceeding the limit there is a trap.

`set_call_return_value` traps when `len > max_sync_call_data_size`.

Exceeding a limit is always a trap and never a status. A contract that could observe "limit reached" could branch on how much work the rest of the transaction had done.

## D.4 Which value applies

Each check reads the limit in chain state at that moment (F6). A privileged callee that changes a limit and commits changes it for calls made after it returns. Frames already on the stack are not re-checked, and the counters are not reset.

## D.5 Storage and how the parameters are set

- The four values are part of the chain configuration in global state. They are covered by snapshots and by the state integrity hash from activation on.
- Before activation they do not exist: the stored and served configuration is byte-identical to today's, and the parameters can be neither read nor set (B1).
- At activation they are created with the defaults of D.1.
- They are read and set through the existing `get_parameters_packed` and `set_parameters_packed`, by parameter id. An id that is not available is rejected as unknown, as today.

Ids, on chains with the Antelope profile:

| Id | Parameter |
|---|---|
| 18 | `max_sync_call_depth` |
| 19 | `max_sync_call_data_size` |
| 20 | `max_sync_calls_per_transaction` |
| 21 | `max_sync_call_bytes_per_transaction` |

Ids 18 and 19 are the ones Spring's development builds used for the same two parameters, with the same type. Ids 0 to 17 are unchanged.

Setting a parameter never allocates (B1). The memory and native stack for nested frames come from a per-transaction budget sized for the hard maximum depth and reserved when a transaction makes its first call (appendix A.8). That budget is an implementation matter and not a consensus parameter.

## D.6 Why these numbers

**Depth 8, maximum 16.** Decided in B7.

**Data size, maximum 4 MiB.** A frame keeps an owned copy of its call data and of its return value (appendix A.4). With `S` the data-size limit and depth `D`, the copies held at one time are at most `2 * S * D`: 8 MiB at the defaults and 128 MiB at both hard maxima. The byte limit below caps the total copied in a transaction, so the amount held at once is in practice bounded by it.

**Calls, 128 by default.** The largest use case the design is sized for is a routed swap: a router calling several pools, each pool calling a hook and reading an oracle, plus read-only quotes beforehand. Five pools with four calls each is about 25 calls; an aggregator quoting twenty pools is 20 to 40. 128 leaves room for several such actions in one transaction.

**Bytes, 2 MiB by default.** Typical call data and return values are tens to hundreds of bytes, so the default is far above ordinary use and exists to bound hashing (appendix B), copying, and the size of the transaction's trace, which carries every call's data and return value (appendix E).

The two provisional hard maxima are chosen so that a transaction at the maxima adds at most 1,024 trace entries and 16 MiB of call bytes to its trace.

## D.7 What stage 6 must measure

On each execution tier, for a small and a large contract:

1. the fixed cost of one call that does nothing: instantiation, savepoint for a read-write frame, trace entry, digest leaf;
2. memory held per nested frame, up to depth 16;
3. the trace size and the hashing time of a transaction at the default limits and at the hard maxima.

The provisional values stand only if:

- a transaction at the hard maxima stays inside the per-transaction memory budget on every tier, with no fallback that changes its result (B6);
- the unbillable part of a call's fixed cost, if any is found, multiplied by the hard maximum for calls, is small against the minimum transaction CPU charge. Wall-clock billing already includes instantiation; this checks that nothing escapes it;
- the largest trace is one the state-history stream and its clients carry without special handling.

Otherwise the values are lowered here, by amendment, before activation.

## D.8 Open points

None of these blocks the adopted parts above.


- **Chains with the Wire profile.** Upstream Wire numbers its parameters differently: its configuration has 19 parameters, ids 0 to 18, with the three key-value limits at 16, 17 and 18 (read from `chain_config.hpp` at upstream commit `6508c9e8`). Id 18 therefore already has a meaning there, and ids 3 to 15 do not mean what they mean on the Antelope profile. This appendix assigns ids for the Antelope profile only. The feature is not offered on the Wire profile until ids are assigned for it.
- **Configuration in state history.** The four values would be visible to indexers only through a new version of the configuration row in the table deltas. Whether and how to add it is not decided; appendix E covers call traces only.
- **A fixed minimum CPU charge per call (Q6)** stays open and is not needed if D.7 holds.
- **Lowering a limit while transactions are in flight** needs no special rule: every check reads current state (D.4).
