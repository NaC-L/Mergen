# ADR 0011: Unbounded indirect-target handoff

Status: Accepted. Amends ADR 0004, ADR 0005, and ADR 0008. Initially added
handoff in ABI v6; ABI v9 adds opt-in host-call continuation while preserving
the default terminal-transfer behavior.

## Context

Path-sensitive lifting (ADR 0008) routes an indirect `JMP`/`CALL` through
every candidate of a constant, constant select, or bounded integer target set.
Dispatch through caller-supplied bytecode, such as `movzx edx, byte [rsi];
jmp [table+rdx*8]` with RSI unknown, has no such set: the index spans 256
values, the table size is unknown, and entries beyond the real handlers are
arbitrary image bytes. Raising the candidate bound or guessing the table size
cannot give a sound lift, so the whole lift used to fail.

## Decision

When path-sensitive lifting cannot bound an indirect `JMP`/`CALL` target, the
lifted code executes that instruction and returns
`LiftExitCode::IndirectTargetPending` (11) instead of failing the lift:

- The target operand is evaluated as usual. A memory operand performs its
  guest-memory read callback exactly once, with the usual `MemoryFault` and
  `SpeculationMismatch` behavior and pre-instruction state.
- `CALL` then pushes its continuation with the write callback and advances
  RSP by -8. A write fault exits with `MemoryFault` and pre-`CALL` state.
- All effects are committed and `state.rip` is the runtime target. The host
  resumes there and must not execute the transfer again. The shadow return
  stack is abandoned; the host owns execution beyond the handoff.

The handoff is a terminal exit, like the pre-`RET` `ReturnPending` of an
external tracked `RET` target (ADR 0009). It satisfies ADR 0004's reachable-exit
requirement, so a lift whose only exits are handoffs is complete. Bounded
targets keep candidate routing, and every bounded candidate must still decode
as file-backed code.

Loader-bound import slots use this same contract (ADR 0015). Their ordinal
or hint/name file values are not runtime addresses and are never speculated,
including under static lifting or trusted-image opt-in. The host must bind
the runtime IAT before execution and handle the exit or supply the opt-in
host-call bridge below. The lifter never loads DLLs or guesses import addresses.

### Opt-in host-call continuation (ABI v9)

`LiftOptions::host_calls` / `--host-calls` additionally lifts the continuation
of an unbounded indirect CALL. Unknown JMPs and bounded internal calls keep
their existing behavior. This option may expose additional reachable unsupported
instructions and therefore fail a lift that the default terminal mode accepts.

The target read, return-address push, and CPU commit occur exactly once
before `GuestMemoryV1::host_call(context, frame)`. Their fault exits retain
pre-CALL state and do not invoke the bridge. A null bridge returns code 11
with the committed transfer, as before. The callback receives a dedicated,
temporary 416-byte CPU frame copied from the complete internal state; neither
the host record nor the private live-output backing is exposed.

Any nonzero status declines: the host must leave guest memory unchanged,
and the lift returns code 11 without replaying the transfer.
Scratch CPU edits are discarded. `GuestHostCallStatus::Completed` (zero)
commits the host's CPU/memory effects. The host executes the callee's return;
lifting continues only if the returned RIP equals the CALL continuation.
Otherwise code 11 preserves where the host actually stopped. RSP is not
constrained to a particular cleanup convention.

Completion copies only architectural fields before `reserved` back to
internal state, preserving the reserved field and immutable entry GS input.
Registers, flags, vectors, and MXCSR reload from that state; memory facts,
branch constraints, and image provenance are
discarded. Subsequent image reads remain runtime-authoritative, even under
static/trusted-image options. Fresh same-path writes may establish new facts.
The outer shadow-return context survives; the bridge introduces no shadow
frame. Restricted live outputs apply only when the lifted function exits.

The frame may not escape the callback, and the callback must return normally
without unwinding through lifted frames. Separate-state reentry is permitted.
The host remains responsible for runtime IAT binding, external execution,
guest-memory coherence, and the invocation-wide immutable-image assertions.
No native Windows function signatures or import-name special cases are
invented by this bridge.

`build/mergen_v2_run_example.exe --host-calls` exercises a fixed synthetic
CALL to an allowlisted native `triple(14)` service, returns through the
bridge, and checks that the lifted `add eax, 1` produces 43. It never executes
the protected fixtures or an arbitrary runtime function pointer.

### Explicit observed-control-flow profiles

`LiftOptions::dispatch_targets` and `--dispatch-profile=<path>` select
profile-guided lifting. The file contains one source VA and destination VA per
nonblank line, using the CLI's existing integer syntax. Destinations are sorted
and deduplicated. Empty, unreadable or malformed profiles, non-code addresses,
and conditional destinations other than the instruction's target/fallthrough
are errors. The CLI does not execute the input or collect a profile.

This mode enters generic CPU bodies from the root. No preferred register
values, concrete RSP, stack-alignment assumption or shadow-return context seeds
architectural state. Direct CALLs push once without a private shadow stack;
their continuations are decoded only when actual control-flow guidance reaches
them. An indirect operand is evaluated once, and observed cases compare that
actual value. Even a provable but unlisted indirect destination retains code 11.
Every RET reads/pops its actual slot once and selects an observed arm or exits
10 with committed target/RSP. Guest faults retain their pre-instruction state.

For an unknown conditional predicate, only listed successors are decoded.
An absent source lists no successors. The live predicate selects an arm; an
unlisted arm exits 11 at its actual successor, preserving any LOOP-family RCX
decrement. A proven constant predicate remains authoritative even when omitted
by the profile; `unprofiled_branch` records that disagreement. Unknown-arm
handoffs never invoke host services. Profiled indirect/RET arms are
`runtime_guarded`, not proof that the profile's observations remain true.

Profiles and heuristic `--recover-dispatch` are separate, incompatible modes.
`--host-calls` has no effect in profile mode: uncovered CALLs/RETs retain their
committed handoff rather than invoking a callback. Keep all live outputs if the
host intends to resume; return-value-only publication is analysis, not a
resumable CPU frame.

A profile is coverage guidance, not a full-devirtualization claim. Code 10 at
an internal VM handler is incomplete. Completed-call verification requires the
original caller sentinel, exact post-RET RSP (including any immediate), and
native-equivalent results; code 10 alone is insufficient.

## Consequences

Unbounded dispatch no longer fails the whole lift. The lifted IR covers every
reachable instruction up to the handoff; code reached only through the runtime
target is not lifted. Hosts that previously relied on
`ir.unresolved_indirect_target` for unknown register or memory targets now
receive a successful lift that hands off at run time.
