# sync_call appendix C: the RAM allowance functions and the re-entry flag (adopted)

Status: adopted on 2026-12-13. It may still be amended before activation if contract-side review finds a problem with how it is used from CDT. It belongs to [sync-call-invariants.md](sync-call-invariants.md) (v1) and specifies the names, signatures and exact rules left open by A8 and R2. Stage 3 implements the allowance; stage 4 the flag. Nothing here is implemented.

Amended on 2026-12-17 after the contract-side review and the stage 2 to 4 test tables: the getter in an action, context-free actions and the functions a call frame cannot use (C.1), rows a callee grows or shrinks (C.3), the units of the allowance and read-only frames (C.4), and a note for router authors (C.4). C.8 lists the changes. Only the first changes a result that was already specified.

Names, signatures, flag values and status codes below are consensus. After activation they cannot change without another protocol feature.

## C.1 The host functions under this feature

The four functions of section 1 are unchanged. Two are added:

| Host function | Available in | Meaning |
|---|---|---|
| `set_call_ram_allowance(bytes: i64)` | actions and calls, not context-free | sets the allowance for the next `call` this frame makes |
| `get_call_ram_allowance() -> i64` | actions and calls, not context-free | bytes this frame may still add to its caller's RAM usage; `0` in an action |

All six imports are rejected by `setcode` before activation and whitelisted by it (D1). A function used outside the contexts listed traps, as the existing four do.

- `get_call_ram_allowance` in an action (frame 0) returns `0` and does not trap; in a context-free action it still traps, like the other five. An action has no caller it could charge, and a helper that reads the allowance can then run in both an action and a call. Amended on 2026-12-17; it trapped before.
- `get_call_return_value` traps in a context-free action, as `call` does (A6). A context-free action cannot call, so there is nothing to read. Spring registers it with the same `context_aware_check` as `call`; section 1 is corrected to match.
- In a frame above 0, these functions trap: `read_action_data`, `action_data_size`, `set_action_return_value`, `send_deferred`, `cancel_deferred`, `require_recipient` and `send_context_free_inline`. What they read or write belongs to the action, which a call frame cannot reach (appendix A.3; A1, A5). `require_auth`, `require_auth2` and `has_auth` trap there too (section 2). A callee reads its input with `get_call_data` and returns a value with `set_call_return_value`.

CDT emits the original four. A contract that uses the allowance declares the two new imports itself until a CDT release carries them.

## C.2 Granting an allowance

`set_call_ram_allowance(bytes)`:

- `bytes` is a count of bytes. A negative value traps.
- It sets the allowance that the **next** `call` made by this frame will carry. Calling it again before that `call` replaces the value.
- Every `call` invocation that gets past its trapping checks consumes it: the frame's pending allowance returns to zero whatever `call` then returns, including `-1`, `-2` and `-4`. The exact point is step 8 of appendix D.3. A caller that wants an allowance on two calls sets it twice.
- The default is zero. A frame that never calls this function grants nothing.
- It is legal in a read-only frame and has no effect there, since every callee below a read-only frame is read-only and cannot write. It does not trap, so that one function body can serve both read-only and read-write callers.
- It changes no state and needs no savepoint: the pending value lives in the calling frame and dies with it.

There is no upper bound on the value. What it can cost the caller is bounded by the caller's own RAM quota, which is checked at transaction end as today.

## C.3 Who a call frame may charge

In a frame above 0, a table operation that increases an account's RAM usage is allowed only when the account is:

1. the frame's own `receiver`; or
2. the frame's `sender`, the receiver of the frame that made this call, within the allowance (C.4).

Any other payer traps. This is A8, and it holds whether or not the callee's account is privileged. In an action a privileged account is exempt from the payer rule; in a call frame it is not, because the frame carries no authorizations and an exemption would let it charge accounts that never consented. A privileged contract that must bill a third party does so from an action, or queues an inline action (A9). Decided on 2026-12-13 and recorded as an amendment to A7.

- The callee names the payer through the existing `payer` argument of the table functions. No new table function is needed.
- When `sender` and `receiver` are the same account (a self-call), rule 1 applies and no allowance is involved.
- An operation that does not increase any account's usage is allowed as it is today: an update that shrinks a row, an erase, and a refund to the existing payer of a row.
- Growing an existing row while keeping its payer charges that payer the extra bytes, and the payer must pass this rule. If it is the frame's `receiver`, growth is allowed. If it is the `sender`, the growth counts against the allowance (C.4). If it is any other account, growth traps. Shrinking such a row is allowed and refunds its payer. Moving a row to a new payer charges the new payer for the whole row, under the same rule, and refunds the previous payer; moving a row away from a third party is therefore allowed.
- Frame 0 is unchanged. An action or notification follows today's payer rules.

The allowance is not transitive. If A calls B with an allowance and B calls C, C's `sender` is B. C can charge B, up to what B granted, and can never charge A.

## C.4 How the allowance is counted

Each frame above 0 holds two numbers: `granted`, fixed when the frame is created, and `net`, the net number of bytes this frame's own table operations have added to its `sender`'s usage so far. `net` starts at zero and may go below zero when the frame frees bytes its `sender` was paying for.

**The rule: after every table operation of the frame, `net <= granted`.** An operation that would break it traps.

- So the most a call can cost its caller is the allowance it granted, at every moment and at return. This is the property a caller needs.
- Bytes the frame frees for its `sender` make room for later growth in the same frame. A callee that shrinks one caller-paid row and grows another by the same amount needs no allowance.
- Only the frame's own operations count. Operations of frames it calls are charged under their own allowances, to their own senders.
- `get_call_ram_allowance()` returns `granted - net`, limited to the range of a non-negative `i64`.
- A trap for exceeding the allowance is a trap, not a status. The callee can avoid it by reading the remaining allowance first.
- `net` and `granted - net` are computed without overflow for every `granted` up to the largest `i64` and every amount a frame can free. An implementation that tracks them in 64 bits must check every step.
- **Units.** The bytes counted are the billable bytes the operation adds to or removes from the account's RAM usage, the same figure the transaction-end quota check uses. That is the row's data plus the per-row overhead, plus the per-entry overhead of each secondary-index entry it stores or removes, plus the table overhead of each table, primary or secondary-index, it creates or removes. A grant of exactly the bytes an operation adds is enough; one byte less traps.
- **Read-only frames.** A read-only frame still has the `granted` its caller set, and `get_call_ram_allowance()` returns it, but the frame cannot write and so cannot spend it. Every frame above a read-only frame has `granted = 0`, because the setter is a no-op in a read-only frame (C.2).

**Note for contract authors (not consensus).** A caller that grants an allowance pays for every row its callee charges to it, including rows the callee opens for users. A router or aggregator that calls on behalf of users should grant only what one call needs, and recover the cost from the user in its own action, for example by charging the user before the call. An open-ended allowance lets anyone who can make the router call spend the router's RAM.

## C.5 Commit, rollback and the transaction check

- Bytes charged to the caller are RAM deltas of the callee's frame, against the caller's account. On commit they are appended to the frame below with the frame's other deltas (appendix A.6), and the caller's account joins the accounts whose usage is validated at transaction end.
- On rollback they vanish with the frame (F4). The caller's usage is as it was before the call.
- The allowance itself is consumed by the call either way (C.2).
- The transaction-end check is unchanged: an account over its quota fails the transaction, whoever caused the charge.

## C.6 The re-entry flag

`flags` of `call` is a bit set:

| Bit | Value | Name | Meaning |
|---|---|---|---|
| 0 | `1` | `force_read_only` | the callee's frame and everything below it is read-only (Spring's bit, unchanged) |
| 1 | `2` | `allow_reentry` | the frames below this call may enter the calling account read-write (R2) |

Any other bit set traps (D3).

- Both bits together are legal. Nothing below a read-only frame can be read-write, so `allow_reentry` then has no effect.
- The flag is recorded on the calling frame for as long as it waits on that call, and cleared when the call returns.

## C.7 The re-entry check

Made by `call` after the argument checks and the lookups for account, code and entry point (D6), and before a frame is pushed:

1. If the new frame would be read-only, it is allowed (R4).
2. Otherwise, look at every frame on the stack whose `receiver` is the account being called, frame 0 included. If any of them did not set `allow_reentry` on the call it is now waiting on, the call returns `-4` and no callee runs (R1, R3).
3. Otherwise the frame is pushed read-write.

This is step 11 of appendix D.3.

Notes:

- Every frame on the stack except the top one is waiting on exactly one call, so "the call it is waiting on" is well defined. The top frame is the caller; if the caller's own account is the one being called (a self-call), the caller is a frame of that account and the flag it is passing on this very call is the one that counts.
- A `-4` call is a call for appendix B and appendix D: it gets a record, with `result = -4`, and it counts against the per-transaction call limit.
- The order relative to the other statuses is fixed: a call to a missing account returns `-1` and a call to code without the entry point returns `-2`, even when the account is on the stack. `-4` is returned only when the callee would otherwise have run.

## C.8 Decisions

Decided on 2026-12-13:

- **Net counting.** C.4 counts net bytes, checked after every table operation. Counting gross increases was the alternative; it would make a callee that rearranges caller-paid rows need an allowance for bytes it has just freed.
- **The setter in a read-only frame** is a no-op (C.2); a negative value still traps. Trapping was the stricter alternative and would break shared code paths.
- **Names.** `set_call_ram_allowance` and `get_call_ram_allowance` are final.
- **Privileged callees** have no exemption from C.3 (amendment to A7, section 10 of the main document).

Amended on 2026-12-17:

- **The getter in an action** returns `0` (C.1). It trapped before. This is the only change to a result that was already specified.
- **`get_call_return_value` in a context-free action** traps (C.1). Section 1 did not exclude it; Spring traps.
- **Functions a call frame cannot use** are listed in C.1. This writes down what appendix A.3 already implies.
- **Units and read-only frames** are stated in C.4. Neither changes the rule.
- **Growing a row paid by a third party** traps (C.3). This follows from the rule; the case is now written down.
- **The note for router authors** (C.4) is guidance, not consensus.
