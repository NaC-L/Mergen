# ADR 0008: Automatic bounded VM-style lifting

Status: Accepted. Extends the completeness policy in ADR 0004. The CLI and
`LiftRequest` have no mode switch; indirect-control-flow handling is automatic.
ADR 0009 updates the guest ABI to version 4 for guarded-memory speculation;
ADR 0010 advances it to version 5 for runtime RET-target handoff. The state
record layout remains unchanged.

## Decision

The ordinary two-argument lift first traverses direct control flow. If it
encounters an indirect `CALL`/`JMP`, or the reachable graph contains both a
`PUSH` and a `RET` (regardless of intervening instructions or traversal order),
it restarts from the entry with path-sensitive lifting. This preserves compact
direct-graph output for functions with no pushed stack values while making
bounded VM dispatch unrolling automatic.

A `PUSH` and `RET` alone usually mean a function that saves a register. If
path-sensitive lifting of such a graph exhausts its limits, and the graph has
no indirect transfer and decoded completely, the direct graph is returned
instead. It stays exact: every `RET` either returns to the continuation on the
shadow stack or stops for the host. `recover_dispatch` never uses this fallback.
A direct `CALL` whose continuation is `UD2` is lifted in the same order, because
its callee is not expected to return there.

If reading or decoding an instruction fails after the direct traversal has seen
a direct `CALL`, a conditional branch or a `DIV`/`IDIV`, it also restarts
through path-sensitive lifting with the remaining instruction and byte budgets.
The direct graph assumes every callee returns to its continuation, both branch
directions are possible and a divide can succeed; obfuscated code places junk
where that is false. In Guarded mode the same applies when reachable
instructions overlap. The path lifter still rejects every unsupported
instruction it reaches, including a continuation actually reached by a
returning callee. A divide by a constant zero ends its path. Without a direct
`CALL`, a failed restart reports the original diagnostic.

A graph that writes its own instructions at a constant address is lifted
path-sensitively. Instructions decode from the bytes that path stored; an
unknown stored value, or such a write under a runtime join, is a typed failure.
Writes through computed addresses are not detected (ADR 0003).

Path-sensitive states retain separate register and flag values and carry
conditional path constraints. Register-indirect targets may be resolved from a
constant, a select of constant addresses, or a finite integer expression with
at most 16 possible values. The supported expression evaluator handles
constants, integer casts, select unions, bit masks, add/subtract/multiply,
bitwise OR/XOR, and constant shifts.

Finite address/target evaluation also intersects up to 64 recent selected
branch constraints with finite/mask domains and KnownBits before applying the
16-value cap. It recognizes unsigned/equality CMP outcomes and signed
comparisons with a constant (`SF xor OF` of that same subtraction), including the
emitted JA/JBE/JAE/JB/JE/JNE flag expressions through NOT/AND/OR; conservative
unions never invent a restriction from an unknown component. Integer
extensions, low-bit projections, masks, and modular constant ADD/SUB
normalizations match only the same underlying SSA value. A truncated
projection cannot bound discarded source bits, a mask is not inverted into
a source bound, and separate callback reads remain unrelated.

The current visit's borrowed constraint context is installed before emitting
MOV/MOVZX/MOVSXD table loads and cleared at canonical entries and runtime
headers. Address enumeration therefore removes infeasible slots before reading
their bytes, rather than pruning only the later target expression. Absolute
qword tables and signed relative dword tables are supported: read exactly
eight or four little-endian bytes respectively; sign-extend a relative dword
and add its actual table-relative base modulo 2^64, not the PE image base.
Every enumerated slot must be fully file-backed and eligible under the
existing image-read rules; one unavailable slot makes the expectation unknown.
Guarded writable-image speculation remains available under ADR 0009.

Index values, table addresses, target candidates, and correlated assignments
each remain capped at 16, with at most 64 nonconstant evaluation nodes and
structural depth 12. Constant-arm image select chains are walked iteratively
under the same node budget, so all 16 distinct entries fit. A candidate list
is never truncated to meet a cap. Constrained operand evaluation runs first.
When recursion fails only on an unsupported leaf, a node's complete finite
proof (including cancelling arithmetic) may replace that recursion, intersected
with the node's range and KnownBits. Only newly collected descendants and their
assignment domains are rolled back; constrained siblings remain intact and
spent node budget is never restored. A whole-expression finite proof remains
a last resort when no node-local proof succeeds. Empty/inconsistent, poisoned,
or over-budget analysis remains unknown; RET's existing unconstrained evaluator
is unchanged.

LLVM's KnownBits stops six operations deep. A predicate it leaves undecided is
analyzed again over its whole integer expression, limited to 1,024 nodes and
depth 256; anything unsupported or over budget contributes unknown bits.

A conditional-branch predicate left undecided by LLVM simplification/KnownBits
is evaluated concretely under every combination of its bounded inputs
(AND-masked values, at most 16 combinations and 64 nonconstant nodes). Integer
compares and select conditions are evaluated per combination, so flags derived
from one input stay correlated. Up to 64 recent selected-branch constraints
may reject combinations, but only when they use those same masked SSA inputs;
separate callback reads are never equated. Unsupported or over-budget
constraints are ignored. An edge folds only when at least one combination
survives and every survivor agrees. Failed evaluations, poison-generating
flags, and poison-producing shifts leave the predicate undecided.

Identical comparison expression trees can reuse a selected branch outcome
on the same path. These proofs select edges, not architectural register or
memory values. ADR 0017 discards all such constraints and old store facts at
runtime headers. Only fresh checks can bound the current iteration; Static's
invocation-wide immutable read-only image trust is separately defined by ADR 0013.

Every indirect-target candidate must be routed under a runtime equality check;
no candidate may be silently omitted. Every reachable candidate must decode and
emit successfully.

Authoritative exhaustive sets retain proven routing (guarded image
expectations first verify the actual read); non-authoritative advisory sets
compare the once-evaluated actual target and retain an unmatched
`IndirectTargetPending` fallback. CALL matches and fallbacks each push exactly
once, after a successful target read. No historical target-only table
provenance is inferred after a header: Guarded retains its existing handoff
when image expectations are unavailable. A missing sound bound hands off;
an accepted bounded candidate outside executable code remains a diagnostic.

Guest memory is callback-owned by default under `GuestMemoryV1`. ADR 0009 adds
path-sensitive guarded scalar reads from file-backed PE sections and byte-precise
store forwarding. Callback reads retain their original address, size, fault
behavior, and state commit rules; mismatches exit with `SpeculationMismatch`.
ADR 0012 defines explicit host opt-ins for trusted immutable image reads and
directly mapped host-owned stack backing.

Exploration is bounded by `LiftLimits`, which defaults to 15,000 instruction
visits and 150,000 decoded bytes. The instruction budget was raised from 10,000
after measuring the protected Themida virtualized fixture's minimum successful
bound at 13,875 visits under its recovery options; the byte budget is unchanged.
another instruction visit. ADR 0017 permits up to three bounded stages:
join-free specialization, cycle-local joins, then broader runtime-parent joins.
Stages advance only on instruction/byte exhaustion and keep the same limits;
successful earlier stages are retained. Runtime execution of an emitted backedge
consumes no lifting visits. Exhaustion of all permitted stages, a candidate
outside valid file-backed code, a missing reachable exit, or any unsupported
instruction is a diagnostic failure;
no partial IR is returned. ADR 0011 replaces the former failure for a target
expression that cannot be bounded with a runtime `IndirectTargetPending` handoff,
including when a runtime join loses prior target facts.

## Rationale

An opt-in switch makes VM dispatch harder to exercise and is unnecessary when
the lifter can retain a direct-graph fast path and automatically restart at the
first indirect edge. Finite-domain evaluation supports common computed handler
tables while keeping candidate dispatch complete, callback memory authoritative,
and work bounded.

## Deferred scope

This is not generic VMProtect devirtualization. Unbounded table loads and
targets, relocation-aware image modeling, and unsupported VM-memory models
remain unsupported. ADR 0009
preserves callback authority by checking every speculative value at runtime.
