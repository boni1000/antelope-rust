# sync_call: security and execution invariants (v1, locked)

Status: locked on 2026-12-12 as the basis for implementation. Every question that needed a decision is decided (section 10). Nothing here is implemented.

Amended on 2026-12-13: D7 (how state history carries calls) and A7 (privileged callees). Both amendments are listed at the end of section 10. Appendices B to E were adopted the same day (section 11).

Amended on 2026-12-17: appendix C (its section C.8 lists the changes), the context-free cell of `get_call_return_value` in section 1, a note under R5 and four entries in section 8. Listed at the end of section 10.

From here the invariants in sections 2 to 6 change only by a recorded amendment, reviewed like code. The items in section 11 are still to be specified, each as an appendix reviewed before the code that depends on it. Section 12 is the build order.

This states what must always hold for synchronous contract-to-contract calls in antelope-rust, as a runtime-gated protocol feature. For each area it gives what Spring does, what is kept, what is changed and why. The questions that had to be answered before implementation are collected at the end with their answers; most of them cannot be changed after activation without a second protocol feature.

## 1. Where Spring stands

Read from Spring `release/2.0` at commit `8a7415a7` (paths under `libraries/chain/`).

- Sync calls are not on Spring `main` and not in any stable release. They shipped only in four 2.0 development prereleases (July to August 2025), with no sync-call commits since.
- So there is no production behaviour to match bit for bit. There is a CDT interface worth staying compatible with: `[[eosio::call]]`, `call_wrapper`, and the four host functions.
- Spring's original design document is no longer reachable. Everything below is from code and tests.

Interface, unchanged in this proposal:

| Host function | Available in | Meaning |
|---|---|---|
| `call(receiver: i64, flags: i64, data_ptr, data_len) -> i64` | actions and calls, not context-free | `>= 0` return size; `-1` no account or no code; `-2` no valid entry point; `-3` invalid status from callee (any value that is neither `0` nor `<= -10000`, positive values included); `<= -10000` callee's own status |
| `get_call_return_value(ptr, len) -> i32` | actions and calls, not context-free | copies up to `len`, returns total size |
| `get_call_data(ptr, len) -> i32` | calls only | same |
| `set_call_return_value(ptr, len)` | calls only | later call overwrites |

Callee entry point: export `sync_call(sender: i64, receiver: i64, data_size: i32) -> i64`. A missing or wrongly typed export is legal code and gives `-2`.

## 2. Authority model

**Spring**
- The callee sees `receiver` (itself) and `sender` (the immediate caller's receiver). Nothing else identifies the caller.
- No authorization is carried. `require_auth`, `require_auth2` and `has_auth` trap in a callee. There is no `eosio.code` check.
- A callee may write only tables whose code is itself.
- A callee cannot send inline actions, context-free inlines, deferred transactions or notifications, and cannot set an action return value.
- Privilege comes from the callee's own account, never from the caller.
- **RAM is not accounted inside a call.** `sync_call_context::update_db_usage` is an empty function with a comment that it needs investigation. Rows a callee stores are not billed, refunded, or checked against a payer.
  - The payer checks are skipped too, so a callee can name any account as payer of a row and no usage is recorded.
  - A later update or erase of such a row in an ordinary action then subtracts from that payer bytes it was never charged.
  - Erases inside a callee are never refunded. No Spring test covers RAM in calls.

**Keep**
- A1. No authorization crosses a call boundary. A user's signature on an action is consent to that contract, not to everything it calls. Carrying it would let any contract spend a user's authority in an arbitrary callee.
- A2. `sender` is the immediate caller's receiver. In a notification that is the notified account, not the action's code account. The protocol guarantees it, so a callee may authorise on it: a call-aware `transfer` where `from == sender` is sound. It always names a contract account that is executing, never a user, and it says nothing about who signed the transaction.
  - Inside a callee the existing `get_sender` intrinsic returns the same value as the `sender` argument: the immediate caller, at every depth. Spring settled on this after first gating it differently in a dev build.
- A3. A callee writes only its own tables.
- A4. Privilege is the callee's own.
- A5. No notifications, deferred transactions or context-free inline actions from a callee. A callee has no action to notify anyone about. Inline actions are treated separately in A9.
- A6. Context-free actions cannot call.

**Change**
- A7. **RAM must be accounted in a call exactly as in an action.** Every store, update and remove updates usage, is recorded as a RAM delta against the call, and is verified at transaction end. This is about accounting, not about who may be charged: the payer rule in a call frame is A8, and a privileged callee has no exemption from it (appendix C.3).
- A8. **A call frame may increase RAM usage only for the callee's own account, or for its immediate caller up to an allowance that caller granted for this call.** A callee has no authorizations, so these are the only two accounts that can have consented: the callee by running, the caller by naming a byte cap. Any other payer on a store or a growing update traps. Decreases and refunds to an existing payer are allowed, as under `RAM_RESTRICTIONS` today.
  - The allowance is set by the caller for one call (a host function called before `call`, so the `call` signature stays as CDT emits it). Default is zero.
  - It is not transitive. A callee cannot pass its caller's allowance further down; it can only grant its own.
  - The callee can read the remaining allowance, so it can refuse work it would otherwise have to pay for.
  - Bytes charged to the caller are part of the frame's savepoint (F4) and of the transaction-end RAM check.

Why this matters: without A7 a contract can store unlimited rows for free through a call. Without A8 it can charge them to anyone.

- A9. **A read-write call frame may queue inline actions under its own `eosio.code` authority. They do not run during the call.**
  - Each is authorised when queued, exactly as `send_inline` is today, against the callee's own `eosio.code`. No caller authority is involved, so A1 holds.
  - When the frame commits, its queued actions join the enclosing action's inline queue in the order `send_inline` was called across all frames. They run after the enclosing action, as inlines do today. Nothing executes synchronously.
  - When the frame rolls back (F4), they are dropped.
  - In the queued action, `get_sender` is the callee that queued it, not the enclosing action's receiver.
  - Read-only frames cannot queue. The existing inline limits (size, depth, per-transaction action count) apply unchanged.
  - A failing queued action fails the transaction, as today.

**Consequences to state plainly:**
- A callee still cannot charge the end user for storage. It can pay itself, or be paid for by a caller that granted an allowance. A caller in an action frame can recover that cost from the user by its own means.
- With A9, a call can cause an existing token to move, but the movement happens after the enclosing action, not inside the call. A caller cannot observe a balance change before the call returns. Checks that depend on the transfer having happened (flash-loan repayment) must run in a later inline action, as they do today.
- Without A9, calls are for reads and for state the called contract owns. They cannot pay anyone in an existing token.

## 3. Failure and state semantics

**Spring**
- A trap in the callee (assert, deadline, limit, forbidden API) aborts the whole transaction. The caller cannot catch it.
- The caller can observe only negative statuses. On those, the return value is cleared.
- There is no undo per call. If a callee writes and then returns an error status, the writes stay.
- `eosio_exit` in a callee is success and keeps any return value already set.

**Keep**
- F1. A trap anywhere in the call tree fails the transaction. Deadline, CPU, memory and depth failures must never be catchable: a contract that could catch them could branch on subjective conditions.
- F2. The return value is discarded on a negative status.
- F3. `eosio_exit` is success.

**Change**
- F4. **A call that returns a negative status leaves no state behind.** Each call frame runs in its own savepoint. Status `>= 0` commits it into the caller's frame; any negative status rolls back the callee's table writes, RAM deltas (including bytes charged to the caller's allowance), resource-limit changes and queued inline actions (A9). Console output and the call trace are kept.

Why: with Spring's rule a caller that handles an error is handling a callee that may be half-updated, and it cannot tell. CDT's `call_wrapper` in its `no_op` mode makes this easy to hit: it returns an empty result on any negative status, even after the callee wrote state. Every contract author will assume error means nothing happened. Making that true costs little here: the state journal already records every mutation inside a transaction, committing a frame is constant time, and undoing one is proportional to what the frame wrote.

- F5. Rollback covers everything the callee's subtree did, including nested calls that themselves succeeded.
- F6. A privileged callee's changes to global state take effect for the caller at return, and are rolled back with the frame on failure. Cached global properties must be refreshed at call return, not at the end of the outer action.
  - This includes the sync-call limits themselves. Each `call` is checked against the limits in state at that moment, so a change committed by a privileged callee applies to calls made after it returns. Frames already on the stack are not re-checked.

## 4. Bounds and denial of service

**Spring**
- `max_sync_call_depth`, default 16, consensus parameter, counted per action (each inline action or notification starts again at 0).
- `max_sync_call_data_size`, default 512 KiB, applied separately to call data and to the return value.
- No limit on the number of calls. No per-call or per-instantiation charge. Trace growth is an open Spring issue.
- Every frame gets a fresh linear memory and a full wasm call-depth budget.

**Keep**
- B1. Depth and data size as consensus parameters, hidden and unsettable before activation.
  - **Both have a hard upper bound enforced when the parameter is set.** Spring validates only `depth >= 1`. Node resources for nesting scale with depth, so an unbounded parameter lets a governance action force arbitrarily large allocations on every node. Hard maximum for depth: 16.
  - Changing a limit never allocates inside the transaction that changes it. Spring grows its pools inside `set_parameters` even when that transaction later fails, and never shrinks them.
- B2. Fresh memory and globals per frame. A re-entered contract never sees its outer frame's memory.
- B3. One transaction deadline shared by all frames, checked on every return path.

**Change**
- B4. **A consensus limit on calls per transaction.** Each call costs an instantiation, a savepoint and a trace entry whatever the callee does. Unbounded count means unbounded trace size and memory for validators.
- B5. **A consensus limit on total call data plus return bytes per transaction**, so depth times size is not the only bound on memory held.
- B6. **No resource condition of the node may change the result of a call.** Spring does not check remaining native stack per nested frame: its JIT runs on the current thread stack and its OC tier switches stacks only above a call depth the default never reaches. We must not copy that. Today an exhausted instance pool surfaces as a non-deterministic engine error, and a low native stack switches engine. Under nesting both become reachable by a contract. Required: pool exhaustion falls back to a fresh instance; stack shortage falls back to the interpreter; neither ever fails the transaction, and every engine gives the same result at every depth up to the limit.
- B7. The default depth is chosen for this implementation, not copied. Default: 8, which covers a router, pool, hook and oracle chain with headroom. At current settings the compiled tiers fit about four nested frames on a 32 MiB thread before falling back to the interpreter, so 8 at full speed needs either larger execution-thread stacks or a smaller per-frame reservation. See Q5.
- B8. A cold compile triggered by a call must not evict the module of any frame still on the stack, and its time must be excluded from billing as it is for actions.

## 5. Reentrancy

**Spring**
- A→B→A and self-calls are allowed, limited only by depth.
- Iterator handles in callers stay valid across a call. Rows erased by a descendant are nulled in every ancestor's cache; later use traps. Removal of a whole table, when a callee erases its last row, is not propagated: ancestors' end iterators then refer to a table that no longer exists.

**The risk.** A re-entered contract runs with fresh memory but the same tables. If A calls out before finishing its own bookkeeping and the callee calls back into A, the inner A acts on half-updated state. This is the most common class of contract bug where synchronous calls exist. Spring leaves it entirely to contract authors.

**Proposal**
- R1. **Read-write re-entry is off unless the contract being re-entered allowed it.** An account already on the call stack (including the action's receiver) may be entered again only read-only.
- R2. A caller opts in with a new flag bit on its outgoing call, `allow_reentry`. It permits that call's subtree to re-enter the caller read-write. The consent is given by the contract that bears the risk, per call site.
  - The flag speaks only for the account that set it. If A calls B without it and B calls C with it, C may re-enter B read-write and may not re-enter A.
  - The exact rule: an account may be entered read-write only if every frame of that account already on the stack set `allow_reentry` on the call it is waiting on. One frame that did not opt in is enough to refuse.
  - The flag is not inherited. A callee that wants to be re-entered itself must set it on its own outgoing calls.
- R3. A refused re-entry returns a new status, `-4`, without running the callee. It is a status, not a trap, so the intermediate contract can handle it.
- R4. Read-only re-entry stays allowed without a flag. It can still observe half-updated state; that is documented, not prevented. See Q2.

Use cases that need R2: callbacks into the lender in a flash loan, and hooks that settle back into the caller.

**Iterators and caches**
- R5. An iterator handle in any frame never yields a row that no longer exists and never yields a stale value. After a call returns, a read through a caller's handle sees current state; a handle to an erased row traps deterministically. The same holds for table handles and end iterators when the table itself was removed, and when it was removed and created again within the call.
  - R5 covers the host's handles, not a contract's own memory. CDT's `multi_index` keeps rows it has loaded inside the contract, and a callee's writes do not update them; a caller that read a row before a read-write call must find it again after the call to see the callee's change.
- R6. Every internal cache a frame holds about another contract's tables (payer, row counts, end iterators) is invalid after a read-write call returns. This is an implementation rule that follows from R5; our per-action table caches are not shared across frames today.

## 6. Determinism, traces and gating

**Spring**
- Feature `SYNC_CALL`, depends on Savanna. Activation whitelists the four imports, so `setcode` rejects them before it.
- Calls produce no receipt, no sequence numbers and nothing in `action_mroot`. State-history support was added and reverted; the Trace API change was closed.
- `flags` bit 0 forces read-only. Read-only is inherited downward and cannot be lifted. Unknown bits trap.

**Keep**
- D1. Import whitelist at `setcode`, plus a call-time check that the feature is active.
- D2. Read-only inherited downward. Read-only transactions may call; every frame is read-only.
- D3. Unknown flag bits trap.

**Change**
- D4. **Our own feature digest, not Spring's.** Sections 2 to 5 change consensus behaviour, so activating under Spring's digest would claim compatibility we do not have. Use the private feature range, and require both chain-spec opt-in and on-chain activation, as for the modern crypto intrinsics.
- D5. **Same import names and signatures as Spring**, so CDT output runs unmodified. Differences are in semantics only and are listed in the feature description.
- D6. **Argument checks before receiver lookup:** flags, then depth, then data size, then account, code and entry point. Spring's order is depth (trap), data size (trap), account (`-1`), flags (trap), empty code (`-1`), entry point (`-2`), so invalid flags to a missing account return `-1` instead of trapping.
- D7. **Calls are visible in state history.** The existing state-history action-trace versions stay byte-identical; calls are carried only in a separate call-trace stream that clients opt into (appendix E). Spring added call traces to its state history and then reverted that, leaving them in native traces only. Spring's shape is a reasonable start: a flat list of call traces per action, linked by call ordinal and sender ordinal (0 is the action), created before validation so a call that traps on depth or size still leaves an entry. The stream carries, for each action that made calls, its call traces (ordinal, parent ordinal, receiver, read-only, status, data, return value, RAM deltas, console). Without it an indexer cannot explain a table change made by a callee.
- D8. **Lockstep must cover callees.** Today the second engine replays the primary's recorded host calls, so a `call` would be one opaque result and the callee's code would run on one engine only.
- D9. The result of a call is identical in block production, speculative execution, validation and replay. The only subjective input remains the deadline, and it can only fail the transaction (F1).

**Not settled: whether calls are consensus-visible.** Antelope has no state root. `action_mroot` is the only commitment a light client or an inter-chain proof can check, and under Spring's design it says nothing about what a call did. See Q1.

## 7. What our code needs before any of this is safe

From a read of the execution path on current `main`. None of these is a design choice; each is a precondition.

1. The host backend holds the only mutable reference to chain state, and the prepared-module cache is borrowed for the whole run. A nested run needs its own host runtime and a module handle that outlives eviction.
2. The pending resource-limits cell is borrowed across the entire wasm run. A nested write to it would panic the node.
3. The compiled engines reject host re-entry into the same store by design. A callee needs its own store and instance.
4. Wasm call-depth counters are per instance. Total depth is unbounded unless the call depth is carried in the backend.
5. Host errors all become one trap path. Structured statuses need a separate return path, and F4 needs a savepoint that also snapshots iterator caches, pending limits, RAM deltas and scheduled events.
6. The negative-memory-grow fallback re-executes a whole action after rollback. With calls it would replay the tree unless each frame handles its own retry.
7. `has_auth` and the RAM payer checks read the action's authorizations. In a callee there is no action; A1 and A8 must be enforced explicitly, not inherited by accident.
8. Call data and return values are copied between frames. Spring hands the callee a view into the caller's linear memory; a frame must never hold a reference into another frame's memory.

## 8. Tests the feature must pass before activation

- Differential: every engine tier and lockstep give identical results, traces and RAM deltas for the same call tree, at every depth up to the limit.
- RAM: stored, updated and removed rows in a callee are billed and refunded exactly, also when the store and the remove are in different transactions and only one of them is in a call; a foreign payer traps; the transaction-end check still fails an over-quota account.
- RAM allowance: charged to the caller up to the cap and not one byte over; zero by default; not usable by a nested callee; restored on rollback.
  - A grant of exactly the bytes an operation adds passes and one byte less traps, with row, table and secondary-index overhead counted (appendix C.4).
  - The getter returns `0` in an action. A read-only callee reads its caller's pending value and cannot spend it; frames above it read `0`.
- Payers of existing rows (stage 3): in a call, growing a row paid by a third party traps and shrinking it refunds that payer; growing a row paid by the caller counts against the allowance; growing one paid by the callee is allowed (appendix C.3).
- Action-only functions: each function appendix C.1 lists traps in a frame above 0, and `get_call_return_value` traps in a context-free action.
- Entry point: the export must have exactly the type `(i64, i64, i32) -> i64`; a missing export and an export of any other type both return `-2`, and deploying such code is accepted.
- Queued inline actions: order across frames matches call order; dropped on rollback; refused in a read-only frame; authorised against the callee, not the caller; `get_sender` in the queued action is the callee.
- Rollback: a callee that writes, calls a child that writes, and returns an error leaves nothing; the same with status 0 leaves everything.
- Re-entry: refused read-write, allowed with the flag, allowed read-only; self-call; indirect cycle.
- Iterators: caller iterates, callee erases the row, caller's next use traps on every engine; callee modifies, caller reads the new value.
- Limits: depth, data size, return size, calls per transaction and total bytes, each at the limit and one over.
- Node resources: exhausted instance pool, low native stack and a cold compile inside a call all give the normal result.
- Deadline (stage 2): a deadline hit at any depth ends the transaction with the deadline error on every engine tier, and the next transaction runs the same caller and callee normally.
- Gating: imports rejected at `setcode` before activation; parameters unsettable before activation; replay across the activation block.
- Restart: activation, restart, call. Spring crashed here twice.

## 9. Questions and their answers

- **Q1 (decided: yes, option b). Should an action's receipt commit to its calls?** Option a: as Spring, nothing. Option b: fold a digest of the call tree (receiver, data hash, status, return-value hash per call) into the action digest under this feature. Option b is chosen. It lets a proof show what an action called, and it cannot be added later without another feature. Under b, an action that makes no calls keeps exactly the digest it has today, so existing proof and light-client tooling is unaffected for ordinary actions; only an action with at least one call uses the extended form.
- **Q2 (decided: allowed). Is read-only re-entry allowed by default (R4)?** Allowing it keeps price and balance getters simple. Refusing it removes the read-of-half-updated-state bug class and costs a flag on honest callers. It is allowed.
- **Q3 (decided: the callee, or the immediate caller by allowance). Who pays for a callee's new rows?** Charging only the callee lets anyone drain a token-like callee by making it open rows for fresh accounts. A8 adds a per-call allowance under which the immediate caller, and nobody else, can be charged up to a byte cap it set. The cost is one more host function and one more thing in the savepoint.
- **Q4 (decided: roll back). Roll back on error status (F4), or follow Spring?** Following Spring would be one less divergence, but see the reasoning under F4.
- **Q5 (decided for depth: default 8, hard maximum 16; the other two limits await measurement). Default depth and the two new limits (B4, B5).** Depth is set in B7. The two new limits need measurements of nested instantiation cost on each tier.
- **Q6 (open, not blocking). Per-call CPU charge.** Wall-clock billing already includes instantiation. A fixed minimum per call would make cost predictable for contract authors; it is not needed for safety if B4 holds.
- **Q7 (closed). Is `-4` free for R3?** Yes. CDT's dispatcher uses `-10000` for a bad header version and `-10001` for an unknown function, and Spring maps every other non-zero callee status to `-3`.
- **Q8 (decided: no). Should a callee be able to learn the transaction's first authorizer read-only?** Useful for logging; dangerous if contracts start authorising on it.
- **Q9 (decided: yes, inline actions only). May a callee queue inline actions (A9)?** Without it calls cannot move existing tokens, and atomic swaps through calls would need a new token standard. With it, the frame savepoint must also cover the queued actions, and traces must attribute each queued action to the call that queued it. Inline actions only, with A5 keeping notifications, deferred transactions and context-free inlines out.

## 10. Decisions

| Question | Decision | Main reason |
|---|---|---|
| Q1 receipts commit to calls | yes | proofs over actions must be able to show what an action called |
| Q2 read-only re-entry by default | allow | quotes and hooks read the caller's state |
| Q3 who pays for rows | callee, or immediate caller by allowance | callee-only is a RAM drain on token-like callees |
| Q4 rollback on error status | yes | try-and-fall-back routing is unsafe without it |
| Q5 default depth | default 8, hard maximum 16 | covers the deepest use case below with headroom |
| Q8 first-authorizer getter | no | contracts would start authorising on it |
| Q9 queued inline actions from a callee | yes, inline only | without it a call cannot move an existing token |

Decided on 2026-12-12.

Amendments, decided on 2026-12-13:

| Invariant | Amendment | Main reason |
|---|---|---|
| D7 | calls are carried in a separate state-history stream, not in a new action-trace variant | the trace log stores one encoding per block; a new variant would need a second encoding, or re-encoding for every client that did not ask for calls |
| A7 | a privileged callee has no exemption from the payer rule (A8) inside a call frame | a call frame carries no authorizations, so an exemption would let a privileged callee charge accounts that never consented; an action or a queued inline action remains available for that |

Amendments, decided on 2026-12-17, after the contract-side review of appendix C:

| Invariant | Amendment | Main reason |
|---|---|---|
| A8, appendix C | `get_call_ram_allowance` returns `0` in an action instead of trapping | an action has no caller to charge, and one helper can then serve actions and calls |
| A6, section 1 | `get_call_return_value` traps in a context-free action | a context-free action cannot call; Spring traps |
| A8, appendix C | the units of the allowance, read-only frames, growth of rows paid by a third party, and the functions a call frame cannot use are written down | each followed from the adopted text; contract authors and the test tables need them stated |
| R5 | a note that contract-side caches such as `multi_index` are not covered | the CDT review found callers that would read a stale row |
| Section 8 | tests for the above, and for a deadline hit inside a nested call | each is a boundary an implementation can get wrong |

Use cases the design is sized for, in order of value: on-chain quotes and oracle reads; try-and-fall-back routing; swap hooks; flash loans and flash swaps; deposits proven through action proofs.

## 11. Not yet specified

These were needed before code that depends on them, and are not invariants. Each is a short appendix reviewed on its own. All four were adopted on 2026-12-13. Appendix C may still be amended before activation if contract-side review finds a problem with how it is used from CDT.

- The byte layout of the call-tree digest and how it enters the action digest (Q1): [appendix B](sync-call-appendix-b-call-digest.md).
- Names and signatures of the two allowance host functions (A8) and the numeric value of the `allow_reentry` flag bit (R2): [appendix C](sync-call-appendix-c-host-interface.md).
- Default values and hard maxima for calls per transaction and total call bytes (B4, B5), from measurements: [appendix D](sync-call-appendix-d-limits.md). Its values for these two limits stay provisional until the stage 6 measurements.
- The state-history ABI for call traces (D7): [appendix E](sync-call-appendix-e-state-history.md). Its carrier is a separate stream (section 10).

A comparison of all published Spring branches (123 heads) found no newer sync-call interface than the commit this document was read from. Spring's feature digest for `SYNC_CALL` is not adopted (D4).

## 12. Build order

One protocol feature. It cannot be activated until every stage is done, and until then it is reachable only on a development chain that opts in through its chain spec (D4). Each stage is one or more reviewed PRs, and each names the invariants it implements and the section 8 tests it adds.

| Stage | Delivers | Invariants | Depends on |
|---|---|---|---|
| 0 | Appendices: the execution frame (appendix A), call-tree digest layout, allowance host functions and flag bit, state-history format | section 7, Q1, A8, R2, D7 | nothing |
| 1 | Engine preconditions with no behaviour change: an execution frame separate from the action, per-frame savepoints over state and RAM, frame-scoped iterator caches, nested instantiation within a fixed stack and memory budget | section 7 | appendix A |
| 2 | Read-only calls end to end: the three host functions, entry-point lookup, status codes, depth and size limits, feature gate | A1 to A4, B1 to B3, B6, B7, D1 to D6 | 1 |
| 3 | Read-write calls: rollback on error, RAM accounting and the caller allowance, iterator invalidation across frames | F1 to F6, A8, R5, R6 | 2, appendix for A8 |
| 4 | Re-entry flag and queued inline actions | R1 to R4, A9 | 3, appendix for R2 |
| 5 | Call-tree digest in receipts, call traces in state history, lockstep comparison coverage | Q1, D7 to D9 | 3, appendices for Q1 and D7 |
| 6 | The full section 8 test matrix on all execution tiers, measurements for B4 and B5, then activation on a test network | B4, B5, section 8 | all |

Rules for every stage:
- Stage 1 changes the path every action runs through on every chain. It merges only with replay of existing chains unchanged and no measurable slowdown.
- No stage may make the feature reachable on a chain that has not opted in.
- A PR that needs to depart from an invariant stops and proposes an amendment first.
- Every PR in stages 1 to 5 is reviewed against these invariants before it merges.

Costs accepted with these decisions:
- Q1 changes the action digest for actions that make calls, so the light client and bridge tooling must learn the new form before activation.
- Contracts written against Spring's development builds will trap where Spring let a callee name any RAM payer.
- Depth 8 at full speed needs work on nested execution in the compiled tiers, which fit about four nested frames today.

