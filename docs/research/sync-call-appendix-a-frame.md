# sync_call appendix A: the execution frame (draft 2)

Status: draft, open for correction by whoever implements stage 1. It belongs to [sync-call-invariants.md](sync-call-invariants.md) (v1) and is the interface stage 1 builds. Nothing here is implemented.

It answers four questions: what a frame holds, what stays with the action, where the savepoint and the iterator caches hang, and which of today's per-action fields move. Where it names a mechanism it says "proposal"; everything else is a requirement.

## A.1 What stage 1 is

Stage 1 makes the execution path able to run a second contract from inside a host call, and changes nothing a chain can observe. There is no `call` host function yet. Every existing chain must replay unchanged, and an action that makes no calls must cost what it costs today.

## A.2 How it works today

Read from `crates/core/antelope-chain/src/exec.rs` and `host_adapter.rs` on `main`.

- One `ApplyHostBackend` is built per receiver run of an action (`run_wasm_apply_slot`). It is the host side of exactly one wasm instance.
- It holds the only `&mut ChainState`, a `&mut ActionIteratorCaches` shared by the primary receiver and the notified receivers of the same action, and a `&mut` to the transaction's pending resource limits.
- The prepared-module cache is borrowed mutably for the whole run (`PreparedCache::execute_cached_slot`).
- A savepoint is opened around a run only when the module can hit the negative-memory-grow fallback. It is a state undo session plus a clone of the iterator caches and of the pending limits. On that fallback the action is rolled back, the module is prepared again, and the action runs again.
- Everything a contract produces is buffered in the backend and drained when the run ends (`ApplyHostOutputs`): return value, console, notifications, inline actions, RAM deltas, proposed schedule and finalizers.

So all four things a nested run needs are held exclusively by the run that would start it.

## A.3 Three scopes

Today's backend mixes three lifetimes. Stage 1 separates them. No field changes meaning.

| Scope | Lives for | Holds |
|---|---|---|
| Transaction | the transaction | block and chain parameters, the transaction and its context-free data, the deadline and cancel flag, pending resource limits, remaining NET, the authorization cache. Unchanged. |
| Action | one receiver run of one action | the action and its authorizations, the context-free flag, the notification lists, context-free inline actions, deferred-transaction NET, the action's return value, the order of scheduled events |
| Frame | one wasm instance run | everything in A.4 |

The action's own run is frame 0. Each call pushes one frame. With no calls there is exactly one frame, and the split is only a regrouping of fields.

What moves out of the backend into the frame: `receiver`, `sender`, `privileged`, `read_only`, `console`, `inline_actions`, `ram_deltas`, `validate_ram_usage`, `local_pending_limits`, `proposed_schedule`, `proposed_finalizers`, `table_cache`, `sec_key_cache`, `last_kv_key`, and the iterator caches.

What stays with the action and is unreachable from frames above 0: `act` and its authorizations, `already_notified` and `new_notified`, `cfa_inline_actions`, `deferred_net_usage`, the action's `return_value`. This is how A1 and A5 hold by construction: a callee has no path to the action's authorizations or to the notification and deferred queues, so the host functions that need them fail in a callee without a per-function check that could be forgotten.

## A.4 What a frame holds

- **Identity:** `receiver` (the account whose code runs and whose tables it may write), `sender` (the receiver of the frame below; for frame 0, today's inline sender), `depth` (0 for the action).
- **Rights:** `read_only` (true if the transaction is read-only or the call was read-only, and then true for every frame above it), `privileged` (of this frame's receiver), `allow_reentry` (the flag on the call this frame is currently waiting on, R2), and the RAM allowance this frame has granted to the call it is waiting on (A8).
- **Input and output:** an owned copy of the call data, and an owned buffer for the return value. Neither is a view into another frame's memory (section 7, item 8).
- **Buffered effects:** console, queued inline actions, RAM deltas, accounts whose RAM must be validated, local pending limits, proposed schedule and finalizers. These are what `ApplyHostOutputs` carries today.
- **Caches:** the iterator caches and the three small per-run caches.
- **A savepoint,** when the frame has one (A.6).

## A.5 One frame touches state at a time

Requirement: at any moment exactly one frame can read or write chain state, and it is the top one.

Proposal: keep today's ownership and lend it. The `call` host function runs with exclusive access to the caller's backend. It builds the callee's backend by reborrowing the caller's `&mut ChainState` and pending limits for the duration of the call. The caller's backend cannot be used until the callee's is gone, and the compiler enforces that. No shared cell is put around chain state, so the path of an action that makes no calls is untouched.

This needs two things from the engine side:

- **A module handle that does not borrow the cache during the run.** Proposal: split `execute_cached_slot` into a lookup that returns a pinned handle (a short borrow of the cache) and a run on that handle (no borrow of the cache). A pinned module survives eviction until the frame ends (B8). Frame 0 uses the same two steps.
- **Its own instance and store per frame.** An instance is never entered while it is already running. Two frames of the same contract, which read-only re-entry allows, are two instances with separate memory and globals (B2).

## A.6 The savepoint

A frame's buffered effects are local to it. On success they are merged into the frame below, in order. On rollback the frame is dropped and they vanish with it. So a savepoint only has to cover what a frame changes outside itself:

1. chain state: one undo session;
2. the transaction's pending resource limits;
3. the block-level caches derived from state (cached resource limits, global properties, whitelisted intrinsics): invalidated on rollback, as today.

That is what the negative-grow savepoint already does. Stage 1 turns it into a frame savepoint type with `commit` and `rollback`, and the existing retry becomes its first user.

- A read-only frame cannot change any of the three, so it gets no savepoint. Read-only calls cost no undo session.
- A read-write frame above 0 always gets one (F4).
- Frame 0 gets one only when its module can hit the negative-grow fallback, as today. An action that makes no calls opens no new undo session.
- The negative-grow retry is handled by the frame that hit it: that frame alone rolls back and runs again. The frames below it are not replayed (section 7, item 6).
- On commit, the frame's RAM deltas, queued inline actions and accounts to validate are appended to the frame below. Queued inline actions keep call order across frames (A9).

## A.7 Iterator caches

Requirement (R5, R6): after a read-write call returns having changed state, nothing the caller cached about tables is trusted. A handle to a row that no longer exists traps. A handle to a row that still exists reads its current value. The same holds for table handles and end iterators when a table was removed, or removed and created again.

- Frame 0 keeps today's arrangement: its iterator caches are shared with the notified receivers of the same action.
- Every frame above 0 starts with empty caches of its own and discards them when it ends. Handles never cross frames.
- Looking a stale handle up again by its key is not enough: a row erased and stored again under the same key would silently rebind the handle, where it must trap. So erasure is tracked, not inferred.
- Proposal: each savepoint records the rows and tables retired under it. On commit the retirements are passed to the caches of the frames below, which null the matching handles; surviving handles reload their values on next use, and the three small caches are cleared. On rollback the retirements are discarded with the savepoint, since state is exactly as before. A read-only callee retires nothing.
- Two existing behaviours are pinned by test before any change: stepping back from the end iterator of a retired table, which differs today from an unknown end iterator, and a key erased and stored again.

The mechanism is for the owner of this piece to choose. The characterisation tests of today's behaviour come first.

## A.8 Limits carried by the frame stack

- `depth` is checked against the consensus limit before a frame is pushed (B1, B7).
- Wasm call depth is per instance today. Native stack and memory for nested instances must come from a budget fixed per transaction and sized for the hard maximum depth, so that no node can fail a call another node completes (B6). Proposal: reserve it when the first call of a transaction is made, never at parameter-change time.
- There is one deadline and one cancel flag per transaction (B3). A frame gets the time that remains when it starts.

## A.9 How a frame ends

A frame ends in exactly one of two ways, and the engine must keep them apart (section 7, item 5):

- **Returned:** a status and a return value. The caller continues. This path does not exist today, because every host error becomes a trap.
- **Trapped:** as an action trap today. It unwinds every frame and fails the transaction (F1).

## A.10 What stage 1 delivers

1. The scope split of A.3 and A.4, as a refactor.
2. Pinned module handles and one instance per frame (A.5).
3. The frame savepoint, with the negative-grow retry moved onto it (A.6).
4. Frame-scoped iterator caches with the stale rule (A.7).
5. A test-only host function that runs a second module from inside a host call. Without it nothing above can be shown to compose. It is compiled only into tests and is not registered on any chain.

Suggested ownership: items 1 to 3 and 5 with one owner, since they share the borrow structure; item 4 separately.

Acceptance for the stage:

- every existing chain's replay and lockstep comparison is unchanged;
- no measurable slowdown on the standard transfer benchmark, and no new undo session, allocation or lock on the path of an action that makes no calls;
- with the test-only host function: a nested run reads and writes state; a rolled-back nested run leaves state, pending limits and the caller's caches as they were; two frames of one contract run at once; a pinned module survives eviction; the hard maximum depth runs on every execution tier within the fixed budget.

## A.11 Open points

- Whether console output of a rolled-back frame is kept in its call trace. Proposed: yes. It is not state, and it is what a developer needs to see.
- Whether the block-level caches of A.6 item 3 can be restored instead of invalidated on rollback. Invalidating is correct and simple; it only matters if rolled-back calls turn out to be common.
- This appendix was written from the action execution path (`exec.rs`, `host_adapter.rs`), not from the engine crates. A.5 and A.8 state what is needed from them, not how they work today.
