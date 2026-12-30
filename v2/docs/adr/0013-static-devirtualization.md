# ADR 0013: Static devirtualization mode

Status: Accepted. Adds an explicit `LiftMode::Static` / CLI `--static` mode and LLVM O2 output. The default guarded mode retains ADR 0009 semantics.

## Context

Guarded speculation preserves host callback behavior and emits runtime comparisons before using guessed image/store values. These guards are required for the default ABI contract, but opaque callbacks prevent static optimization from removing VM dispatch.

## Decision

Static mode is an explicit trust boundary. The caller asserts that:

- File-backed bytes in readable, non-writable PE sections, excluding runtime-initialized bytes and loader-bound IAT ranges (ADR 0015), equal the lifting input at the preferred image base, are immutable, and are readable for the execution.
- Memory is exclusively owned for the invocation, with no concurrent mutation that would invalidate same-path forwarded store facts. Successful callbacks observe and commit the same memory state in instruction order.
- The PE image has not been changed by relocation, patching, or other loader actions that alter those assumed bytes. Import binding is permitted only in the excluded IAT ranges.

In path-sensitive lifting only, a scalar read fully covered by known same-path store facts, or by a read-only file-backed image range, uses the expected value directly and emits no read callback or mismatch guard for that access. Unknown, writable-image, partially covered, and vector reads retain the existing callback behavior. Atomic transactions and writes remain ordered and execute normally. The ABI layout and exit codes do not change.

Every supported atomic operation may use fully covering same-path store facts
as its old value, captured before recording the updated bytes. The indivisible
atomic callback, flat atomic RMW, or compare-exchange still executes exactly
once. Missing and failing callbacks retain their original exits and
pre-instruction CPU state. Image bytes never supply an atomic old value.
Unknown or partly covered slots and Guarded mode use the runtime old value.
Successful operations record their exact updated bytes where known, including
the conditional compare-exchange result. This relies on exclusive memory and
ordered coherent callbacks, not a post-transaction mismatch guard.

Address facts normalize exact modular affine arithmetic and congruent
power-of-two alignments, including recombined low-byte/word ANDs. Writes through
a related base retain other facts only when conservative modular envelopes
prove the accessed ranges disjoint. Possible aliases invalidate them. Constant
conditional stores take only their selected effect; unknown conditions
invalidate only the possibly written range using facts that dominate the merge.

`LiftOptions::stack_outside_image` (CLI `--stack-outside-image`, off by default)
adds one caller assertion: memory addressed from the entry RSP never overlaps
the PE image. Tracked values in one then survive stores to the other. Without
it, a store to an absolute image address, such as a VM context in a data
section, forgets every saved stack value, because the entry RSP is unknown.
The assertion covers only absolute ranges inside `SizeOfImage` and bases derived
from the entry RSP by constant offsets and alignment. Stores through any other
pointer still invalidate both, and an RSP reloaded after a runtime join does not
qualify. The lift is unsound if the guest runs on a stack inside the image. The
option does not change which image bytes are trusted. It also applies in Guarded
mode, where the existing mismatch guards still check every forwarded value.

The option also asserts that addresses within 64 KiB of the entry RSP do not wrap
around the address space. That holds for every Windows user stack, because the
lowest 64 KiB are never mapped. Conditional jumps that compare two such addresses
are then decided while lifting, including addresses made from an aligned RSP.
Protectors test this way whether their VM stack is full; without the assertion,
the lift also follows the code that moves it. A CALL whose return address RSP has
moved past is also closed: it cannot return anymore, so it does not count toward
the shadow-stack limit. Some protectors use CALL as a jump thousands of times.

A Static jump or RET target that depends on one unknown bit is resolved by visiting
the instruction again on two paths, on which that bit and every register and stack
value made from it are constants. VM branches work this way: a flag becomes a mask
that blends two bytecode addresses. This needs a target that is constant for both
values of the bit; otherwise the jump stays a handoff.

Each such branch can double the work that follows. After more than three of them,
if runtime joins are allowed, Static mode first looks for the place where the two
sides meet again: one side is followed to the end, and the other until four
handlers in a row match. A handler is the code between two computed jumps. It
matches when its address, its open calls and the image addresses it reads from
registers before overwriting them are the same; these include its place in the
bytecode. A second attempt then merges the sides at that place, like the arms of
a conditional branch below. The place is only a hint: a wrong one can lose
precision but not correctness. If that attempt leaves a jump unresolved or fails,
the paths are lifted separately, as before.

A path that runs the same four handlers again after an undecided branch is in a
loop of the VM's program. (Without an undecided branch the loop runs a known
number of times and is unrolled.) The path is lifted again with a loop header at
the first of these handlers. The header first assumes that every known register,
flag, stack slot and memory value is the same on each pass. Where the path
returns to the header, each assumption is checked against the values it brings
back. One that does not hold is dropped, so the loop reads that value from the
state or memory again, and the lift is repeated. The loop is closed only when
every path back confirms everything the header still assumes. If this does not
end after 64 attempts or leaves a jump unresolved, the other strategies follow.
The last of them that closes loops tries again with every header one handler
later. The first handler of a loop is reached from different handlers on the first
pass and on the others, and each can leave another slot encrypted for it.

Separate paths also stop once one of them has passed 1024 undecided branches: it
is in a loop that depends on the input, and unrolling it further cannot finish.

`LiftOptions::private_stack` (CLI `--private-stack`, off by default) covers a
protector that keeps its VM state on the stack only. The caller asserts the last
two points of the list below for the stack: nothing reads it below the entry RSP
after the lifted code exits, and the code reaches it only through addresses
computed from RSP. It has the same requirements as `private_sections`, implies
`stack_outside_image`, and is implied by `private_sections`. The Windows x64 ABI
gives both for a function that returns.

`LiftOptions::private_sections` (CLI `--private-section=<name>[,<name>...]`,
empty by default) names writable sections that belong to the lifted code alone,
such as a protector's VM data. It needs Static mode and flat memory without host
calls; anything else, or a name without a writable section, fails with
`lift.invalid_options`. It implies `private_stack`. The caller asserts
that, for each call:

- The sections hold their file bytes at entry, except loader-initialized ranges.
- Nothing reads the sections, or the stack below the entry RSP, after the lifted
  code exits. This includes exits other than a return, so an unfinished lift
  cannot be resumed in the original code.
- The code reaches its own stack only through addresses computed from RSP.

Reads of those sections, including atomic ones, then use the file bytes without
a mismatch guard until a store on that path may have changed them. A store whose
address is only known to lie within a small range forgets that range; any other
unknown store brings the guards back for the rest of the path.

The optimizer then moves the private memory that is written into allocas, and
LLVM deletes whatever only maintained it. This is all or nothing: if one access
may or may not touch private memory, no write is dropped. `private_memory_removed`
in the CLI response and recovery report says whether it happened. A slot chosen
at runtime among at most eight known ones becomes a choice between fixed slots,
so that it does not keep the whole copy in memory. The section name is
explicit because protectors keep their data and code in separate sections, so
nothing in the image tells VM data from the program's own globals.

If a private slot holds a reversibly encoded value, the optimizer can keep the
original value in a second copy of the memory. A read uses that copy only when
the control-flow edges prove that it sees no encoded bytes, or that the load and
its inverse use the same slot, key and encoding with no intervening write. Any
other read keeps the encoded bytes, which a VM may mix into its next key. The
encoded memory is removed when no result depends on it; otherwise nothing changes.
It then also removes the branches that this proof showed to be contradictory,
because their writes would keep every slot they might name.

In a loop this is proved for one arbitrary pass. When a pass starts, a slot can
hold what was there before the loop or what any earlier pass left, and a read has
to undo every encoding that is possible there. A key or condition from an earlier
pass counts only when it is the same on every pass, or when the loop hands the
key to the next one.

ADR 0017 runtime headers discard old conditional constraints and arbitrary
pre-loop store/image history, keeping `image_memory_unknown=true`. Static mode
alone continues to trust eligible readable, non-writable, file-backed image
bytes after that boundary, without a read callback or mismatch guard. This
invocation-wide assumption excludes runtime-initialized bytes and IAT ranges;
it does not restore writable-image expectations or forgotten alias facts.
Guarded mode, including ABI trusted-image reads, retains the sticky gate.
Unknown/writable post-header reads require a callback: missing `read` exits
`HostUnavailable`, and failure exits `MemoryFault`. Fresh same-path stores and
the explicitly certified literal stack-byte keys of ADR 0017 may establish exact
bytes again; REP reloads never clear the unknown-image marker.

`--recover-dispatch` does not broaden this trust. Its separate historical-store
and file-byte witnesses may suggest code candidates after a join, including
for writable image tables, but never replace an unauthorized load or restore a
forgotten image expectation. Static mode still executes unknown/writable reads and
the original ordered stores. Target-equality routing compares the actual,
once-read indirect/RET target, not guessed memory bytes. Actual memory facts
are cleared before these transfer-target reads, including lazily activated
root RETs; historical stores remain advisory only. Static atomic metadata
observes an already-authorized forwarded old value before the new store without
adding or replacing the atomic transaction.

Recovery can share an acyclic physical CPU region across exact shadow contexts.
Actual scalar/flag state and fresh same-path store facts remain local to that
straight-line region; real entries/joins discard them and retain sticky unknown
image provenance. Unsupported candidate code and resource exhaustion remain
truthful lift failures, not reasons to manufacture a transfer. Recovery is
optional structural coverage, not proof that all virtual API uses were found.

IAT reads are never folded from ordinal/name lookup file bytes, regardless of section permissions. They read runtime memory and an unbounded imported JMP/CALL uses `IndirectTargetPending` (ADR 0015), unless the opt-in host-call bridge executes a CALL and returns to its continuation (ADR 0011). Recovery plus host calls can also offer an already-consumed unmatched RET to that callback under ADR 0009; only its actual completed RIP selects a continuation, otherwise code 10 preserves the actual frame. After any bridge completion, old actual store facts and image provenance are discarded: subsequent reads cannot reuse pre-call store history. Invocation-wide exclusive memory and eligible immutable read-only-image assertions still apply through host execution. Retained historical preferred registers/stores are guesses for later target guards, never host-written output facts. Ordinary atomics, including LOCK CMPXCHG, still use one atomic callback.

Static mode first tries join-free path-sensitive lifting for completed direct graphs with the full limits, unrolling concrete loops such as VM dispatch over read-only image bytecode. Graphs containing a direct CALL also permit the bounded runtime-join retries (ADR 0017), preserving exact shadow-return contexts around inner runtime loops instead of merging shared-callee RET dispatch. No-CALL graphs still request only join-free specialization. Any path failure falls back to the already-complete, guard-free direct graph. Guarded mode keeps the direct fast path.

When join-free lifting leaves an indirect jump unresolved, or exhausts its
limits and runtime joins then fail or leave one, Static mode without
`recover_dispatch` or a dispatch profile makes one last attempt that merges
branch arms; for join-free lifting this needs runtime joins to be allowed. Its result is
used only if it resolves every jump or the runtime joins produced nothing.
When join-free lifting exhausts its limits, this attempt runs before the runtime
joins instead of after them, and they run only if it leaves a jump unresolved or
fails: on virtualized code they usually exhaust the same limits first.
Obfuscators branch on leftover register values and rejoin a few
instructions later, which doubles the paths each time. For an undecided
conditional branch, a bounded decode-ahead finds the first address that all of
its paths reach; it only chooses where to join. Values equal on every arrival
are kept, equal expressions are recomputed, differing constants become a select
on the branch condition, and other values become phis. A memory range not known
on every arrival becomes unknown and never reads as original image bytes. A
later branch on the same condition recovers the selected values. A store to one
of at most 16 known addresses forgets only those.

Addresses, jump targets and predicates in this attempt often mention unknown
register values that cancel out. They are evaluated as exact linear forms modulo
2^width over unknowns: OR and XOR are rewritten through AND, complements and XOR
chains have one normal form, and equal ANDs share a name. A value counts as
known only when every unknown cancels, for each combination of merged choices
(at most 256 combinations, 16 results, 32,768 nodes and 64 terms). This proves
identities and never samples. A proven address is replaced by its constant.

Sums between masks with mixed constants do not cancel this way. For those, at most
three values near the result count as unknown and the operations between are
computed from the lowest bit up, for every choice of the unknown bits and every
set of carries that lower bits can leave. A result bit that is always the same is
known. This is exact as well, and gives up beyond 64 sets of carries.

One key bit can also decide both how a value was encrypted and, in a later
handler, how it is decrypted. Joined paths hide that these belong together. An
address is then proved per case: the bits that decide the joins left in its form
are 0 or 1, at most 12 of them, and every case must give the same constant. A bit
tested by two equal instructions is one bit. The distance from the entry RSP is
proved in the same way.

This only runs when merging without it leaves an exit unresolved, because the
optimizer resolves plain writes to smaller code. Such histories would grow with
every handler, so they end where possible:

- A write to one of several known slots gives each of them a choice between its
  old and the new value. Nothing else is forgotten.
- A slot remembers its last value before it was encrypted. When a write or a join
  provably brings back that value, or that value plus a constant, the slot holds
  exactly that again.
- After `if (mark == 0) mark = -1`, the joined mark is not 0. Values that the side
  of a branch excludes are not possible values of a join.

This attempt also handles spin locks. A compare-exchange on an unmodified image
location, whose comparand equals the initial bytes there, continues as
successful; any other old value exits with `SpeculationMismatch` before the
instruction. That exit is precise because a failed exchange changes no memory.
A contended lock therefore returns to the host instead of spinning. Apart from
this comparison, image bytes still never supply an atomic old value.

`LiftOptions::prefer_loops` (CLI `--prefer-loops`, off by default) also lifts
and optimizes that direct graph after a successful path lift. The direct graph
is returned when it has no unresolved exit (a handoff other than the ordinary
pending `RET`) and no more optimized instructions than the path lift. Runtime
loops then stay loops instead of becoming one copy per possible iteration.
A path lift that used image bytes is always kept: the direct graph has no
image, so it would read that data at runtime and keep an interpreter over
constant bytecode. Size alone does not detect this, because callback memory
expansion can make the devirtualized form the larger one. Bytecode built only
from stored immediates is not covered by the image rule. The option costs a
second lift and optimization, and has no effect in Guarded mode or when no
direct graph was completed.

With flat memory, Static mode's optimizer turns atomic operations into plain
accesses, because the caller already guarantees exclusive memory; `raw_ir` keeps
them. It also repeats dead-store elimination, up to eight rounds, because one
round stops after a fixed amount of work that long traces exceed.

Both modes produce `raw_ir`, `optimized_ir`, and a typed `RecoveryReport`. The
optimized text is verified after an LLVM O2 per-module pipeline and is written
to `output.ll`; `output_no_opts.ll` remains raw IR. The CLI also publishes
`output_recovery.json` alongside `output_diagnostics.json` in the same
four-artifact transaction: a failed lift or publication does not leave a new
partial artifact set or replace the previous successful set. ADR 0017 defines
the report's evidence and guest-address mapping semantics. `--static` selects
Static mode; omission selects Guarded mode.

After O2, a bounded pure-integer simplifier recovers modular MBA identities:
XOR/AND addition, OR/AND sum and difference, and complement-based subtraction.
Complement proofs respect the bits demanded by each modular coefficient.
Small bit-0 truth tables eliminate proven parity predicates, including widened
products. Exact signatures over at most three word leaves can reduce linear
bitwise combinations; this proof declines nonuniform constant masks. Product
identities compare coefficients of formal products of assignment masks, not
just the values attained on uniform words. A modulo-eight residue check can
refute polynomial equalities over at most two leaves. Fresh arithmetic
replaces value uses without merging memory reads or changing independent
guest-flag computations. Finite-state dispatcher recovery and scalar cleanup
follow; the resulting module is verified.

In Static mode a second simplifier runs before that one, with the linear forms
that the merged attempt uses for addresses. It gives every integer value a form
and replaces the value by a constant, by an earlier value with the same form, or
by a new expression with fewer operations than would disappear. Rotations
distribute over XOR and combine, masks and zero extensions that do not matter
are dropped, and only the low bits of a rotation amount count. Phis and selects
are looked through when all sides agree under the branch conditions that lead to
them, so a branch that only chose between equal results becomes dead. Poison
flags are dropped first, and a value that can still be poison never replaces
another one. Both simplifiers repeat while the function gets smaller, at most 64
rounds. Values proven equal are always equal; a form over 48 terms is given up.
A sum whose halves share no bit, like `w * (2^32 + 1)` for a 32-bit `w`, counts
as their XOR when that lets something cancel.

A VM can pick a slot, the key of its contents, and how they are encoded with one
branch, so no single choice cancels. The simplifier therefore also runs the
function on up to 1,024 made-up inputs and notes which constant or earlier value
each value always equaled. More inputs, up to 65,536 in all, then drop guesses
that only fail on rare paths, because failed proofs are slow. That only picks
what to prove; nothing is replaced because inputs agreed. There are two proofs:

- Two values made of the same few leaves by sums, bitwise operations, left
  shifts and casts are compared one bit at a time from the lowest, for every
  carry that can reach it.
- Otherwise the claim is followed backwards through the function. A phi becomes
  what the edge taken supplies, the branch taken there becomes a fact, and an
  undecided choice or bit is tried both ways. The claim holds when both sides
  get the same form, or the facts contradict each other, on every path. Answers
  are remembered per block with only the facts they needed, so the work grows
  with the length of the function and not with its number of paths.

Two forms that are spelled differently still count as the same when their
difference is a sum of bitwise combinations of at most four unknowns that is
zero with each unknown all zeros or all ones. That decides every other input
too. It is checked separately for each range of bits that masks and zero
extensions leave.

A claim that reaches a loop is given up, as is one that needs too much work, and
a function has a limit for all its proofs together. Switches with up to four
cases become branches first, so that they provide conditions.

Finite-state dispatchers are not threaded once private memory is removed:
threading copies blocks for each state, which hides that the copies agree.

The `deobfuscation` CTest checks every `rewrite_smoke` sample against native
execution in one `--static --flat --live-out=rax` lift; `cpp_virtual_dispatch`
adds `--recover-dispatch` because its call target is runtime data. The four MBA
samples and six bounded bytecode interpreters also have structural checks: MBA
output must be canonical arithmetic, and VM checks additionally require ordinary
callback-memory Static mode with every output live, no guest-read callbacks,
no runtime interpreter cycles, and no unresolved/speculative handoffs.
Writes and their fault exits remain architectural effects. These cases do
not establish devirtualization of arbitrary runtime bytecode or arbitrary MBA.

## Consequences

Static output is only sound when the caller meets the assumptions above. It is not a safe default for an arbitrary loaded PE. Static mode does not resolve targets it cannot bound, add instruction semantics, or raise resource limits. Resource-exhausted indirect-graph path lifting may emit complete runtime loop joins under ADR 0017; lost indirect bounds retain precise host handoffs, not full devirtualization. Guarded mode remains the default and preserves callback/fault/mismatch semantics.

KnownBits and LLVM instruction simplification may fold branch predicates and known integer expressions before path forks or finite-target routing. Predicates they leave undecided are folded only by the ADR 0008 bounded-input evaluation; no solver is invoked and no candidate is guessed. The sampled inputs above only suggest what the optimizer then proves.
