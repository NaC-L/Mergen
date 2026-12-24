# ADR 0009: Guarded memory speculation

Status: Accepted. Extends ADR 0008 and amends ADR 0005 (`kLiftAbiVersion == 4`,
exit code 9). ADR 0010 adds runtime RET-target handoff (ABI version 5, exit
code 10). ADR 0012 optionally bypasses read callbacks for host-certified
immutable image bytes and directly maps host-owned stack backing (ABI v7);
otherwise guest memory remains callback-authoritative (ADR 0003).

## Context

Protected code derives control flow from memory: VM dispatchers read bytecode
and handler tables from the image and reload values they spilled to the stack.
Under ADR 0008 every callback read is opaque at lift time, so such targets are
unresolved and the lift fails.

## Decision

Path-sensitive lifting (ADR 0008) carries scalar store facts per path. Each
fact identifies a byte range using an LLVM SSA base and constant offset
(compared modulo 2^64), plus the stored value. Absolute addresses have no
base. A successful scalar guest write records its range and value after the
write callback succeeds; bytes of older same-base facts outside the written
range stay known, while facts on other bases are dropped because they may
alias. A subsequent scalar read is forwarded when the facts it overlaps cover
every byte with known values; bytes are extracted and combined little-endian.
A read that overlaps an unknown range or is only partly covered suppresses
speculation. Conditional writes clear the facts. A successful atomic exchange
(`XCHG` with memory) records its register operand as the new value; other
atomic and all vector writes invalidate their ranges, and repeated string
instructions do not track facts.

Address normalization preserves exact i64 identities: constant ADD/SUB
offsets, low-64-bit truncation of widened ADD/SUB over zero-extended i64
inputs, and cancelling XOR pairs. This keeps stack facts usable when RSP is
restored through flag-producing arithmetic or reversible XORs. Narrower,
lossy register writes are not treated as restoration; alias invalidation
and runtime read guards are unchanged.

If no tracked write overlaps, a scalar read may expect bytes from any PE
section, including writable sections, mapped at the preferred image base,
only when the entire read is file-backed according to `PeImage::readVa`
(including raw section bytes beyond a shorter `VirtualSize`). The address
may be a constant or a bounded integer expression (ADR 0008, at most 16
values); in the latter case every candidate must be file-backed and untouched
by absolute tracked writes. The expectation selects candidate bytes by
address. Import address tables are loader-bound and never supply file-byte
expectations (ADR 0015), even in read-only sections. Relocations and unmapped
addresses remain opaque. Other addresses may still use same-path store facts;
otherwise they remain callback-only.

The lifted code still performs the callback read with unchanged address, size,
and fault behavior. It compares the returned value with the expectation. A
mismatch exits with `SpeculationMismatch` (9); as for `MemoryFault`,
`state.rip` identifies the reading instruction and state holds every earlier
instruction's effects and none of its own. On a match, later code uses the
memory-indirect `JMP`/`CALL` targets. A `RET` whose current stack slot has an
exact, constant tracked value is routed as a guarded indirect transfer when
the target is file-backed, even with pending shadow calls. If it matches an
earlier shadow continuation, skipped frames are unwound; otherwise shadow state
is preserved. An external target returns `ReturnPending` at the RET without
reading or consuming the stack slot, leaving execution of that RET to the host.
A slot holding a bounded non-constant value is routed through a runtime
equality check per candidate only when every candidate is file-backed code
and none is a shadow continuation; otherwise the RET behaves as untracked.

When a nested RET's callback value differs from the shadow continuation, ADR
0010 commits the RET pop and returns `ReturnTargetPending`; the host resumes at
the callback-provided target. The memory callback executes once.

Without ADR 0012 opt-in, direct-graph lifting and 128-bit reads make no
lifting-time memory assumptions.


## Advisory dispatch witnesses

The explicit `recover_dispatch` option (CLI `--recover-dispatch`) adds a
separate, non-authoritative hint state to path lifting. It starts with unknown
entry registers except for an abstract entry-RSP-relative address. Reached
guest stores, scalar LLVM arithmetic and non-IAT file bytes can suggest a
bounded code target after a runtime join. These witnesses never enter memory
facts, read expectations, constant folding, branch constraints, fault checks,
or exhaustive finite-target proofs.

This is a **target-equality guard**, not a memory guard: the original indirect
operand is evaluated once, with all existing reads, guards and faults. Each
witness expression supplies at most 16 distinct file-backed executable
candidates. A shared physical dispatch site may accumulate candidates from
multiple witnesses; the ordinary instruction/byte limits still bound its
emission. A matching CALL/JMP uses normal transfer machinery, including exactly
one CALL push; an unmatched target retains code 11 or the enabled host-call
bridge. Hints never make an unmatched path `unreachable`, and existing real
exhaustive finite-target routing is unchanged.

RET candidates use the actual stack target read and pop exactly once, including
the instruction's immediate adjustment. Normal shadow continuations unwind
their actual frames; a matched internal target retains the exact shadow context.
An activated root RET or unmatched nested RET commits RSP/RIP and falls back to
`ReturnTargetPending` (code 10), rather than rereading the consumed instruction.
A root RET with no eligible witness keeps the original pre-RET code-1 boundary.
With both `host_calls` and recovery enabled, a historical post-pop return-slot
code witness can enable the foreign-RET bridge. Only the callback executes the
actual callee and its RET. Its completed CPU frame's actual RIP is compared with
continuation candidates; missing/declined callbacks or unmatched completed RIP
retain the committed code-10 handoff. No preferred address is passed as actual
CPU state, and the lifter does not add a logical-return-slot read or CALL push.

The metadata domain contains finite integers and entry-stack-relative affine
addresses, not arbitrary symbolic expressions. It evaluates produced LLVM
integer DAGs (up to 128 bits), supported scalar comparisons/selects and
`ctpop`/`bswap`/`fshl`/`fshr`. Unsupported operations, opaque inputs, atomics'
unknown old values, and narrowing a stack symbol below 64 bits lose witnesses.
Exact LLVM-equivalent aliases and bindings can persist only along one acyclic
entry/full-shadow witness segment; joins, forks, transfers and new work clear
SSA annotations. Values, not LLVM SSA identities, cross headers.

The implementation caps each expression at 16 values, evaluation at depth 48
and 256 visited nodes, local annotations at 256, historical stores at 512,
recent stores at 64, and relocation intervals at 16. New annotation keys replace
the oldest key in a fixed 256-slot ring; existing keys refresh in place. Scope
resets discard the entire map. Eviction can lose a witness but cannot alter
actual state or expand the metadata bound. A reached qword-stride counted loop
can suggest a file-backed interval plus one observed addend without scanning
or unrolling the table. File words are demand-loaded and IAT bytes
remain excluded. Unknown aliases retain historical guesses, never memory facts.
Pure witness work is bounded by the existing instruction allowance; exhaustion
leaves real target fallbacks and does not claim complete recovery. At a branch
the witnesses cannot decide, an edge that repeats a loop waits until no other
witness is left, and waiting loops take turns, so a loop that never settles
cannot starve the code after it or beside it.

Stale stores, aliases, callbacks or file bytes can make a witness inaccurate.
Runtime equality prevents it from overriding the actual transfer, but optional
candidates can still encounter unsupported/invalid code or exhaust native
emission limits and fail an explicitly requested recovery with its truthful
diagnostic. There is no transactional candidate rollback. Ordinary pre-join
memory speculation retains code-9 mismatches.

Without the option, a Guarded lift is lifted a second time with recovery and
runtime joins, unless `LiftOptions::retry_recovery` is cleared, in three cases:
it is refused at the instruction or byte limit, it leaves an indirect JMP at
code 11, or its optimized code has more than 32 LLVM instructions per guest
instruction because separate paths multiplied. A second lift for size alone may
visit at most 32 instruction states per guest instruction; otherwise the limits
are the same. After a refusal any successful second lift is used, and if it
fails too the first diagnostic is returned. Otherwise the second result is used
only if it adds a guarded target at such a JMP or halves an oversized result,
and keeps every indirect target the first one had. Unlike requested recovery,
the second lift leaves every root RET at its code-1 boundary and never calls the
host at a RET. Code 10 keeps its ordinary meaning there: a nested RET whose
return address changed. Recovery replaces some exact target proofs with
witnesses, so on its own it can lose targets; the second lift therefore starts
with the JMP targets of the first as additional candidates. JMP
candidates are shared by every return context of the same instruction, CALL
candidates only within one, and each is still compared with the actual target.
Otherwise, including when the second lift fails, the first result is returned
unchanged. The recovery report's `recover_dispatch` tells which one was used.
Static lifts, dispatch profiles and unresolved indirect CALLs alone never
trigger the second lift.

The second lift starts as soon as its reason is certain: before the first result
is optimized for an unresolved JMP, and after the first cleanup passes for size,
when even a third of the remaining code is oversized. If it wins, the first
result is not optimized further. If it does not, optimization continues, and the
final size decides as described above.

## Consequences

Without ADR 0012 opt-in, lifted code never computes with a speculative value
the host did not return. Executions with changed image or spilled bytes exit
with `SpeculationMismatch` rather than producing wrong state. As with
`ReturnPending`, this reports that the lifted graph does not cover the
execution; it is not a host fault. With trusted image opt-in, the host
guarantees immutable bytes instead of returning them through a callback.

Every speculated read keeps its callback and adds one comparison unless the
host opts into ADR 0012 trusted immutable image reads.

## Deferred scope

Relocation-aware image modeling, zero-filled uninitialized section data,
128-bit speculation, and direct native execution of external imports remain
unsupported. Default import transfers use the runtime IAT and ADR 0011
terminal handoff (ADR 0015). The opt-in ABI v9 host-call bridge covers the
caller's continuation when the host executes the callee and returns there;
it does not lift the external callee or invent its implementation.
