# sync_call appendix E: call traces in state history (draft 1)

Status: draft for review. It belongs to [sync-call-invariants.md](sync-call-invariants.md) (v1) and specifies D7: how calls become visible to state-history clients. Stage 5 implements it. Nothing here is implemented.

The format below is not consensus. It is a wire format that indexers will depend on, so it should be settled before any client is written against it.

**This draft proposes a different carrier from the one D7 names, and so needs an amendment to D7 before it can be adopted.** D7 says calls are carried in a new action-trace variant. E.2 explains why a separate stream meets the same requirements at lower risk, and E.7 gives the alternative that follows D7 to the letter.

## E.1 Requirements

From D7 and section 3:

1. Every existing state-history message and every existing action-trace version stays byte-identical, for every block, before and after activation.
2. A client sees calls only if it asked for them.
3. A client that asked can explain every table change and RAM change a callee made: which call, in which action, with what data and result.
4. A rolled-back frame leaves a trace (F4), and so does a call that never ran a callee.
5. Each inline action queued from a call frame (A9) can be attributed to the call that queued it.

## E.2 Why a separate stream

The state-history log stores each block's traces already encoded, as one `transaction_trace[]` blob written when the block is applied. Every client is served those same bytes.

If calls went inside the action trace, the stored blob would contain a new `action_trace` variant. A client that did not ask for calls must not receive it (requirement 2), so the node would have to keep two encodings of every block's traces, or decode and re-encode the blob for each such client. Either way the bytes old clients receive would come from a new code path, and requirement 1 would rest on that path being perfect.

With a separate stream the existing blob is produced by the existing code and is never touched. Calls go in a second blob per block, in a second log, fetched by a new request field. This is how finality data was added to the protocol.

## E.3 Protocol additions

All additions are new variant alternatives appended to the existing lists, so existing indices do not move.

```
get_status_request_v2   {}

get_status_result_v2    get_status_result_v1 fields, then
                          call_traces_begin_block: uint32
                          call_traces_end_block:   uint32

get_blocks_request_v2   get_blocks_request_v1 fields, then
                          fetch_call_traces: bool

get_blocks_result_v2    get_blocks_result_v1 fields, then
                          call_traces: bytes?
```

- A `v2` request is answered with a `v2` result. A `v0` or `v1` request is answered exactly as today.
- `call_traces` is present when the client set `fetch_call_traces` and the block is inside the call-trace log. It is encoded and compressed the same way as `traces`.
- For a block with no calls it holds an empty array. Before activation the call-trace log is empty and both range fields are 0.

## E.4 The call-trace blob

The blob is a `transaction_call_traces[]`. Only transactions with at least one call appear, in block order; only actions with at least one call appear, in action order.

```
transaction_call_traces_v0
  id:       checksum256              transaction id, as in transaction_trace
  actions:  action_call_traces[]

action_call_traces_v0
  action_ordinal:   varuint32        the action_ordinal of the action_trace this belongs to
  console_markers:  varuint32[]      see below
  calls:            call_trace[]     in call_ordinal order

call_trace_v0
  call_ordinal:         varuint32
  sender_ordinal:       varuint32    0 when the action's own frame made the call
  sender:               name
  receiver:             name
  flags:                uint64
  read_only:            bool
  committed:            bool
  result:               int64
  ram_allowance:        uint64       the allowance the caller granted for this call (appendix C)
  data:                 bytes
  return_value:         bytes
  elapsed:              int64
  console:              string
  console_markers:      varuint32[]
  account_ram_deltas:   account_delta[]
  queued_actions:       varuint32[]  action_ordinals of the inline actions this frame queued
```

Each of the three is a variant with one alternative, so a later version can be added.

- `call_ordinal`, `sender_ordinal`, `sender`, `receiver`, `flags`, `read_only`, `committed` and `result` have the meanings of the call record in appendix B. A client can recompute the action's `calls_digest` from this blob and check it against the receipt.
- `data` and `return_value` are the bytes whose hashes the record commits to. `return_value` is empty when `result < 0`.
- `elapsed` and `console` follow the rules of the same fields in `action_trace`: outside debug mode `elapsed` is 0 and `console` is empty.
- `console` holds only what this frame itself printed, and is kept for a frame that was rolled back (F4). `console_markers` gives, for each call this frame made, the length of `console` at the moment the call was made, so a reader can interleave a callee's output at the right place. The action's own markers are in `action_call_traces`, since `action_trace` cannot change. This is Spring's arrangement.
- `account_ram_deltas` lists the deltas of this frame's own table operations, including bytes charged to its caller. For a call with `committed = false` the list is empty: those deltas were undone, and listing them would break any client that sums deltas.
- `queued_actions` is empty for a frame that was rolled back or is read-only.

There are no `except` or `error_code` fields. A call that traps fails its transaction, and a failed transaction has no action traces in a block.

## E.5 What a client that does not ask sees

Nothing changes in its messages. For an action that made calls it will observe, without explanation:

- an `act_digest` in the receipt that it cannot recompute from the action and return value alone (appendix B);
- table deltas for rows in other contracts' tables;
- `account_ram_deltas` on the action that include the deltas of every committed call frame. The action's list is the net effect of the whole receiver run, so that a client summing action deltas still arrives at the right account totals;
- inline actions whose `creator_action_ordinal` is this action, although a callee queued them.

## E.6 Not covered

- The node's own JSON traces, as returned by transaction submission and served by trace APIs. A trapped call appears there, since a failed transaction is reported to its sender. Their format is a separate, smaller decision.
- The configuration row carrying the four limits (appendix D.8).
- Pruning and retention of the call-trace log, which should follow the trace log's settings.

## E.7 The alternative that follows D7 as written

An `action_trace_v2` with the `action_trace_v1` fields plus `call_traces`, `console_markers` and a `creator_call_ordinal`, emitted only to clients that send a `v2` request. It keeps one stream and one cursor for clients. It requires the node to store or produce two encodings of each block's traces, for as long as any `v0` or `v1` client exists.

## E.8 Open points

- Which of E.3 to E.4 and E.7 is adopted. This draft recommends the separate stream.
- Whether `ram_allowance` belongs in the trace. It is the one input of a call that is neither in the record nor derivable, and it tells an indexer how many bytes the caller put at risk; it costs one integer per call.
- Whether a client may ask for call traces without traces. Proposed: yes, the two fields are independent, as the existing fetch fields are.
