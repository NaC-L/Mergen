# ADR 0010: Runtime return-target handoff

Status: Accepted. Amends ADR 0005 and ADR 0009; advances
`kLiftAbiVersion` to 5. `GuestCpuStateV1` and `GuestMemoryV1` layouts remain
unchanged.

## Context

Path-sensitive lifting models direct calls with a bounded shadow return stack.
A nested `RET` may read a runtime return target different from the statically
modeled continuation, including a VM exit. Treating that as
`ReturnAddressMismatch` discards a valid architectural transfer. Returning
`ReturnPending` after reading the target would make the host execute the same
RET read a second time.

## Decision

For nested `RET`, the guest-memory callback read remains mandatory. If the
returned value matches the shadow continuation, existing return dispatch runs.
If it differs, the lifter executes the architectural RET pop, commits RSP and
sets `state.rip` to the callback-provided target, then returns
`LiftExitCode::ReturnTargetPending` (10). The host resumes at `state.rip`; it
must not execute the RET again. The callback is invoked exactly once.

Callback disagreement remains `SpeculationMismatch` with pre-RET state. An
ordinary top-level RET still returns `ReturnPending` before reading or consuming
its stack slot. In optional `recover_dispatch` mode only, a top-level RET with
an eligible bounded target witness executes once; if it does not match the
effective host continuation, it returns `ReturnTargetPending` (10) with
committed RIP/RSP. A root RET without such a witness retains the pre-RET
`ReturnPending` boundary. Tracked external `PUSH; RET` targets retain the
pre-RET `ReturnPending` behavior from ADR 0009, allowing the host to execute
that RET.

A specialized path may identify a logical root even with stale shadow frames:
the return slot is untracked and RSP is exactly the original entry RSP plus
zero. It then retains pre-RET `ReturnPending`, without reading or popping the
slot. The original RSP is captured in the function entry block and reused by
the initial snapshot. Reloaded or generic RSP values do not satisfy this SSA
proof. Tracked written targets and finite target routing take precedence.

The CPU-state and callback records do not change. The ABI version advances
because exit code 10 adds a distinct state-commit contract.

## Consequences

Untracked nested return targets hand off to the host without duplicate memory
reads or loss of RET effects. The lifter does not decode or validate the
runtime destination; the host owns execution beyond that handoff. This does not
make arbitrary indirect branches liftable.

`ReturnPending` and `ReturnTargetPending` are intentionally distinct:
`ReturnPending` stops before RET, while `ReturnTargetPending` reports an executed
RET and committed target/RSP.

The `rewrite_smoke` host compares complete calls, not individual lifted
fragments. A resumed callee has no inherited shadow stack, so its
`ReturnPending` is not completion of the original call: the host decodes and
executes that pending RET (including an imm16 stack adjustment), then resumes
the caller. Only the original return sentinel completes the run, with entry
RSP restored. Already-committed code-10/code-11 transfers are never replayed.
Host continuation is bounded to 64 handoffs; exhaustion fails the test.
The C++ function-table, virtual-dispatch, struct-array, and switch-loop samples
exercise this boundary against native execution.
