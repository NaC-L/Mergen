# ADR 0017: Runtime loop joins in path-sensitive lifting

Status: Accepted. Extends ADR 0008 with bounded runtime joins. `IrEmitter::emitPaths` requires explicit runtime-join permission from its consumer. Optional `recover_dispatch` additionally enables ADR 0009 advisory target routing; ABI layout and default resource limits remain unchanged.

## Context

Path-sensitive lifting deliberately specializes concrete VM state. However, cloning every successor also clones runtime polling retries. A retry can therefore repeat a fully concrete inner decryption loop in the emitted graph until instruction/byte limits fail, despite the runtime control flow being a small cycle.

A join cannot reuse an earlier specialized snapshot: its SSA values, path predicates, and memory facts describe one particular traversal, not every subsequent iteration. Clearing store facts alone is also insufficient, because it can incorrectly make original image bytes appear unmodified again.

## Decision

Path lifting first runs its existing join-free specialization. If instruction-visit or decoded-byte limits are exhausted and runtime joins are permitted, it retries with cycle-local joins. Only resource exhaustion of that precision-preserving retry permits a final broader runtime-parent retry. Every stage uses the same limits and returns a successful result immediately; unsupported instructions, invalid code, and verification failures stop without further retries and retain their truthful diagnostics.

The join-enabled worklist records scalar ancestry and runtime-fork generations and interns exact shadow-return continuation vectors. A runtime header family is `(guest VA, exact return context, hint context, Static image provenance)`; the provenance flag is false outside Static mode. A cycle-local eligible backward edge must repeat that family with an unresolved runtime fork since its ancestor. Its key encodes cached actual `ConstantInt` GPR bindings and at most 64 certified literal stack bytes, normalized into sorted destination-RSP-relative byte locations. Only current same-path facts with the same nonconstant affine RSP root qualify; absolute memory, unknown bytes, symbolic/select-valued registers, flags and constraints do not. Every edge must certify all literals and image trust seeded by its target header. Undecided Jcc, CMOV-selector routing, multi-candidate indirect dispatch, multi-candidate RET routing, and completed host calls all advance the generation.

With `recover_dispatch`, stack history remains witness-only across joins and is excluded from header keys and seeding. Literal GPR specialization remains enabled. Otherwise, seeded historical stack targets could bypass the recovery plane's actual-read and target-equality guards; merely retaining those unseeded bytes in keys would create versions based on facts their bodies cannot assume.

Each family admits at most 16 exact keys, counting keys encountered before an exact-key recurrence creates a header. Existing admitted exact matches remain reusable after saturation. Other nonempty arrivals intersect their actual bindings with the common subset of those keys, then with the family's current partial key. Key extraction also runs for per-instruction history and forward successors, so any such arrival can narrow the partial key, not only an eligible runtime-cycle edge. Each monotonically weaker partial key is interned under an immutable ordinal without consuming another exact admission; missing/different future literals cannot enter an older seeded header. Only the current partial key of that same family permits recurrence without an ancestor-key match; an ordinal's use as a partial key in another family has no effect. An empty meet or more than 64 eligible stack bytes selects generic, never a truncated certification. Neither cap promotes a wholly concrete cycle or genericizes an unrelated sibling. The final runtime-parent retry retains its broader empty-state behavior and does not seed these keys.

Visits carry an enclosing-header chain. Generic descendants can reuse their headers; unrelated concrete siblings remain specialized during the cycle-local stage, regardless of LIFO order. Only if both precision stages exhaust their limits may the final runtime-parent stage also promote a concrete counted cycle reached through unresolved control or a generic region. This avoids repeatedly unrolling large inner loops before an outer retry edge is reached, but can genericize previously specialized siblings and lose finite target bounds. Such loss retains the existing precise host handoff. A wholly concrete path with neither runtime control nor a generic region still specializes and can fail its limits.

`LiftService` permits these retries for indirect or pushed-RET path routing, for a decode failure after a visited direct CALL (ADR 0008), and for Static completed direct graphs containing a CALL. Those graphs retain exact shadow-return contexts around inner runtime loops. Completed no-CALL graphs still request only join-free specialization; every completed direct graph retains its guard-free fallback after any path failure.

The runtime header is distinct from the specialized ancestor. The incoming instruction's existing branch/CALL/RET state commit writes every dirty internal CPU field to the normal state backing. A new header starts with an otherwise empty snapshot and `image_memory_unknown=true`; its Static image flag comes from the creating edge's family, and only its encoded GPR literals are seeded, with clean dirty flags. Certified stack bytes are materialized against a fresh header RSP reload without a guest read/write, fictitious store or advisory observation. Flags, vectors, MXCSR, constraints and arbitrary predecessor facts remain absent. All admitted edges independently certify the same key and image provenance, so no predecessor SSA identity needs to dominate the header and no new entry guard is required.

Key extraction uses destination-entry state: pre-pop RET paths project both literal RSP and stack offsets by the full pop, including `RET imm16`; already-popped RETs do not adjust twice. CALLs use the existing successful push and LOOP-family branches use the already-decremented counter. Faultable transfers, shadow updates and state commits retain their ordering. Static shared-CALL continuation/GPR identity remains separate from these runtime-header keys.

A Guarded nested RET reads its actual target without a store/header-value speculation guard. The shadow-return comparison handles a mismatch after consuming exactly one return, preserving `ReturnTargetPending` and the committed popped RSP instead of exiting early with `SpeculationMismatch`.

The invariants are:

- State commits and reloads cover the complete internal CPU state, not just selected live outputs. The backing is the existing private entry copy when flat memory or restricted live outputs select it (ADR 0014); joins do not publish that copy to the host. Unselected host fields retain their entry values.
- The immutable guest GS base remains the ABI v8 entry input. No host GS register is read or modified.
- Runtime shadow-stack storage is not reset at a header. Header identity includes the exact compile-time shadow-return continuation vector. With recovery enabled, distinct context wrappers may enter one physical CPU body, but a private context selector dispatches its exits to distinct exact-context epilogues. No shadow frames are discarded or guessed: normal returns unwind their matched frames, while a guarded internal RET target preserves them.
- Old conditional constraints and arbitrary old memory facts are absent at a header; only the key's newly certified stack invariants survive. The sticky unknown-image marker still prevents Guarded and ABI trusted-image reads from resurrecting pre-loop file bytes. Static runtime joins may retain ADR 0013 trust in readable, non-writable, file-backed bytes outside runtime-initialized and loader-bound IAT ranges. Canonical recovery entries and completed host calls do not establish that exception; their blocked provenance belongs to a different header family, preventing both enclosing-region and global-map reuse of a trusted header. A later header cannot clear their barrier. A concrete pc never authorizes writable image bytes.
- Unknown image provenance survives internal state reloads, including both REP string check/done blocks. Non-authorized image reads still require a callback: a missing callback exits `HostUnavailable`, and a failing callback exits `MemoryFault`. Fresh proven stores can establish exact bytes; direct mapped stack accesses retain their existing contract. Guarded reads of certified stack bytes still execute their transaction and mismatch check.
- Callback loads, stores, atomics, guest faults, stack pushes/pops, and runtime return-target checks retain their existing order and exit effects. Joining is not a callback cache or a host-service implementation.
- Identical repeated comparison expression trees can use an already selected branch outcome within the same specialized path. Constraints are discarded at runtime headers, so an outcome cannot constrain a later callback-changing iteration.
- A join that loses finite indirect-target knowledge uses the existing precise `IndirectTargetPending` handoff. Successful lifting is not a claim of full devirtualization.
- Losing a pre-loop PUSH fact with no shadow frame normally leaves the existing top-level `ReturnPending` boundary at the RET, with its pre-RET RSP. Recovery can lazily activate that RET only when a historical internal target or eligible foreign-host continuation witness exists. The activated instruction reads/pops the actual stack target once and commits RSP/RIP; unmatched routing uses code 10, not pre-RET code 1 or a reread. Without a witness, the original boundary is unchanged. Neither boundary proves the recovered guest function has finished.

## Optional two-plane dispatch recovery

Recovery separates authoritative CPU emission from pure witness exploration.
Physical CPU regions reuse scalar/flag state and, in Static mode, authorized
fresh store facts only along acyclic straight-line flow and known single
successors. Unknown predicates, calls, returns, cycles and canonical entries
end the region. A late target into an already-inlined instruction creates an
empty-snapshot entry variant instead of reusing non-dominating SSA or facts.
All joins retain unknown image provenance; neither recovery nor header keys
authorize writable-image bytes. The Static read-only image exception belongs
to runtime joins, not canonical recovery entries or completed host calls.
Bounded Guarded table reads retain runtime-checked target routing and canonical
recovery entrances; enumerating their file values does not make recovered
callee state authoritative. Static immutable-image expectations remain
exhaustive finite facts rather than advisory witnesses.

In the final RuntimeParent stage, a specialized direct CALL is promoted to a
shared canonical region only after a runtime fork or from an existing runtime
header region. The concrete acyclic prefix stays specialized: otherwise a
startup callee can lose known arguments or image expectations and expose
infeasible paths. Calls already inside a canonical generic region remain
canonical.

Static shared CALL entrances additionally qualify CPU bodies, regions and
witness traversal by the committed continuation and cached actual ConstantInt
GPR bindings. Those constant registers seed the new body; all other CPU fields
reload normally. The first instruction records one fresh memory fact: the
just-pushed qword at reloaded RSP equals that continuation. Other call sites,
constant bindings and non-CALL entrances have different identities. Linear
flow retains this qualification; cycles and new entries cannot reseed an old
slot. Seeding performs no guest transaction, and a failed CALL push exits before
the body. The promotion precondition applies to both Guarded and Static calls.

REP MOVS/STOS with known count and direction may expand into ordered scalar
iterations when the existing visit and decoded-byte budgets cover every
iteration. Overlapping copies preserve sequential behavior, and each fault
publishes exactly the completed prefix. Unknown or unaffordable repetitions
keep the runtime-loop path. RCX, RSI, RDI and, for SCAS/CMPS, RFLAGS reload after
it; every other cached register dominates the loop and keeps its value. Memory
values are forgotten, but absolute ranges written earlier stay excluded from
image expectations.

Ordered scalar-DAG observations replay on bounded preferred states to discover
later dispatch/RET arms. Same-entry, full-shadow, single-witness linear replay
may retain local SSA bindings; another incoming path, fork, transfer, context
wrapper or new work clears them. Preferred CPU and historical memory never
enter the authoritative snapshot, constraints or branch predicates. Each arm
compares the actual once-evaluated target; real mismatches retain handoffs.
Completed host frames reload actual CPU with forgotten memory/image facts.
Historical pre-host guesses may support a later target guard but cannot fold
host-written outputs.

Preferred stack atoms survive unit-scale LEAs and matching full/partial-register
alignment masks without becoming concrete addresses. Atomic OLD observations
precede post-transaction memory invalidation and add no read or architectural
fact. An uncertain conditional store invalidates only its possible write range;
other uncertain micro-effects still stop that witness.

Unknown loop-carried values and symbolic stack addresses may still have bounded
masked results. Advisory evaluation enumerates the possible results of an AND
with a constant mask only when there are at most 16 values. A stack atom's offset
is not its concrete address; masking an unknown stack base must not discard the
bounded scalar witnesses needed by alignment-dependent CRT dispatch.

Compiler-lowered remainder arithmetic can hide a small index behind correlated
wide multiplies and shifts. Advisory subtraction sampling substitutes only its
left scalar SSA leaf while evaluating the pure right-hand LLVM DAG, ignoring
historical annotations during those samples. Small signed inputs and power-of-two
boundaries contribute at most 16 distinct scalar observations; opaque operands,
excess values or the existing depth/node limits abandon discovery. These samples
are not a proof of remainder semantics or exhaustive bounds, and never enter
CPU/memory facts.

Specialized advisory dispatches use mutable actual-target switches. At worklist
quiescence, recovered addresses are shared with advisory JMP/CALL variants at the
same physical instruction and exact shadow-return context. Each variant retains
its own dominating CPU snapshot and preferred state; entrances from specialized
code initialize the private runtime context even without changing shadow depth.
RET/host-return dispatch and proven finite switches are not widened. Each arm
compares the actual once-read target, and unmatched targets retain their original
once-push handoff or host-call fallback.

`cpp_function_table` is checked against native execution for five inputs in
Guarded and Static recovery modes without host re-lifting. A Guarded-mode table
change after the first call must reach `IndirectTargetPending` at the changed
target with the second CALL's continuation pushed exactly once.

The same five-input Guarded/Static single-lift native comparison now covers
`cpp_virtual_dispatch`, `cpp_state_machine_loop` and `cpp_struct_array`. The state
machine exercises a handler discovered in a different runtime variant; the
struct-array program reaches the linked CRT's alignment-dependent `memset`
dispatch without replacing it with host semantics.

On Windows, `cpp_imports` exercises `cpp_import_loop` and `cpp_import_strings`
through ABI v9 against real, metadata-confirmed, allowlisted kernel32 APIs.
Bounded guest strings are translated before calls. Raw/O2 runs compare native
return values, last-error effects and exact API order/counts for eight inputs
per program, including clamping and index wrapping. Declining callbacks, changed
IAT targets and completed off-continuation calls retain precise handoffs. The
native string oracle is warmed once before paired comparisons to equalize the
observed first-use `lstrcmpA` last-error effect.

The five remaining C++ cases were also executed from their actual static/flat
raw and optimized artifacts with mapped guest image/stack addresses, without host
re-lifting; return values matched native execution. Their analysis files are
`build/rewrite_smoke/<case>/output_flat_static.ll`, generated with
`--static --flat --recover-dispatch --live-out=rax`; the two import cases also
use `--host-calls` and require real host-call callbacks at runtime. RAX-only
publication is for return-value analysis, not host resumption; keep the default
live outputs when the host must resume an unmatched target.

Exact-context wrappers and epilogues are separately bounded: each allocation
charges one instruction visit before IR allocation, and an epilogue also charges
its decoded control instruction's bytes. Same-context edges keep the existing
private selector and enter the shared body directly; wrappers are allocated
lazily only for real entrances that initialize/change the selector. Unused
wrapper blocks are neither emitted nor charged. The shared physical body is
charged for every emitted instruction/entry variant. Pure witness work uses the same
finite instruction allowance independently; saturation stops optional discovery
but drains all already-reached CPU work with truthful fallbacks. It does not
prove all API uses or the original function return were recovered.


## Profile-guided VMP execution

Explicit observed profiles use ADR 0011's generic, shadowless mode rather than
heuristic witness recovery. `testcases/vmp/*.targets` contain conditional,
indirect and internal RET edges captured with Unicorn x86-64 execution. They
are sample-specific coverage inputs, not trusted guest values.

The Windows `vmp` suite lifts all three copied VMProtect samples at
`0x1400113ca` and executes raw/O2 output for 12 argument cases each. Completion
requires the native root RET boundary or the original caller sentinel with
post-RET RSP, plus zero-extended `uint32_t(RCX + RDX + R8)`. Internal handoffs
fail the check. The older sample's real `RDTSC` operation uses an explicit
`__rdtsc` service callback; a missing callback correctly returns code 6.
Default lifting limits remain unchanged; this corpus supplies explicit bounds.

## Limits and completeness

`LiftLimits` continue to bound actual decoding/emission visits and decoded bytes in each stage; there are at most three stages, not an unbounded retry policy. Entirely concrete paths can still exhaust every stage and fail without partial IR; no visit threshold is reinterpreted as a runtime exit. A counted inner loop under unresolved runtime control may instead become a real CFG loop in the final stage. Runtime execution of an emitted backedge consumes no lifting visits. Runtime termination is the guest program's responsibility, and lifting limits are not an execution sandbox. ADR 0013's separately complete direct-graph fallback remains available for static direct-only lifts.

An unbounded runtime path can consume both precision stages' entire configured budgets before the broader retry. This bounded extra compilation is a deliberate specialization-preservation tradeoff, not an increase to production limits.

Unsupported reachable instructions and malformed code remain failures. The completed module must retain a reachable RET or existing handoff exit and pass the emitter's LLVM verifier; normal raw/O2 verification remains unchanged.

## Regression contract

`tests/SymbolicTests.cpp` adds safe synthetic raw/O2 JIT cases for runtime loop-carried GPRs, RFLAGS, vectors, MXCSR and memory; complete internal state with restricted/flat live outputs; callback-changing, masked and CMOV-selector polling; ordered memory/CALL/RET faults and a joined nested-return mismatch; distinct shadow contexts; post-join image aliasing, fresh stores, REP provenance and trusted-image callback requirements; counted inner loops under runtime polling; finite VM dispatch before unbounded polling; specialized siblings in both LIFO orders; guard-free static direct fallback with host-modified writable bytes; limit failures; and repeated-CMP correlation. Recovery regressions cover repeated physical handlers, late candidates, root/nested RET match and mutation handoffs, foreign-host RET completion/decline, cached scalar aliases and static-XCHG old-value ordering. These cases execute only generated synthetic fixtures, never protected input images.

Header-key regressions assert distinct register/stack pc phases with input-dependent repetition and different loop-carried data, missing pc bindings, CALL/RET destination rebasing, invalidated/partial stack knowledge, key/stack-byte caps, and CMOV literal-only safety. Saturated CFF tables retain hoisted invariants beyond 16 data phases; later changed/missing register or stack literals weaken keys without entering older seeded headers. One-/two-level direct wrappers exercise bounded and unbounded inner loops, exact returns and full CPU/stack state in raw/O2 output; low-limit direct-CALL failures preserve fallback. Read-only Static image expectations survive headers without callback reads; writable-image and Guarded trusted-image post-header reads remain runtime-authoritative. A Static mixed-provenance loop creates a trusted key-0 header on its no-host edge, then tests completed-host arrivals through both a pre-header sibling and an enclosing region. Raw/O2 assertions require host-written image values or the ordered read fault after the callback; the unchanged no-host path retains its image exemption.

The nested counted-loop regression places unresolved callback polling before a
large fixed-count inner loop whose full unrolling cannot fit the supplied
100-visit limit. It checks two complete runtime inner traversals against exact
accumulator/memory values and asserts inner read/write fault ordering. Separate
tests retain resource errors for entirely concrete paths and preserve the
independently complete static direct-graph fallback.

The unknown-counter regression uses an explicit 12-visit/64-byte budget: the first attempt exhausts it, while the generic graph and its runtime counter assertions remain complete. Synthetic tests need not exhaust the production default allowance proving this transition.

The preceding runtime-join integration checkpoint passed `cmake --build build`, all seven suites via `ctest --test-dir build --output-on-failure`, and `build/mergen_v2_run_example.exe`. That symbolic module included both sibling exploration orders, the counted-parent retry, CMOV polling, and the guard-free static fallback regressions.

Real fixtures are lift-only probes, for example:

```powershell
build/mergen_v2.exe testcases/themida/example2-virt.bin 0x140001000
build/mergen_v2.exe --static testcases/themida/example2-virt.bin 0x140001000
```

The API equivalent is `LiftService{}.lift(LiftRequest{image_bytes, Va{0x140001000}})`. Inspect the returned diagnostics/IR for the reached boundary; an import or unknown target handoff is not native execution or full function recovery.

At that default-off checkpoint, lift-only probes of both `example2.bin` and `example2-virt.bin` at `0x140001000` succeeded in normal and static modes with the then-current default limits and empty diagnostics. The virtualized modules contained three generic runtime headers and twelve `IndirectTargetPending` exits (ABI code 11) in raw IR. Successful LLVM emission therefore does not imply complete target recovery or full devirtualization. Neither protected fixture was executed.

## Protected dispatch structural probe

A lift-only `example2-virt.bin` probe at `0x140001000`, with static/flat memory,
host calls and dispatch recovery enabled, first completed at an explicit
13,875-instruction allowance; 13,874 failed at `0x140001155`. A 15,000 allowance
produced the same raw/O2 output sizes. The decoded-byte allowance remained
150,000. This measures bounded native-body and exact-context work, not permission
to ignore resource failures or extend the advisory search without a bound.

The optimized module contains seven callback instructions with seven distinct
guards on the callback-completed **actual** RIP:

| Physical foreign-RET gate | Completed callback RIP guard | Preferred argument witness |
| --- | --- | --- |
| `0x14017fa77` | `0x1401c888e` | RCX low 32 bits: -10 |
| `0x14017fa77` | `0x1401c8de2` | RCX low 32 bits: -11 |
| `0x14017ef9f` | `0x1401c8499` | R8: 16; RDX: `0x140002150` |
| `0x140192798` | `0x1401c8bbe` | R8: 255; RDX: entry-stack buffer |
| `0x140157ef9` | `0x1401ed8cd` | RCX: the same entry-stack buffer |
| `0x14013bf11` | `0x1401e51f8` | R8: 26; RDX: `0x140002162` |
| `0x14017fa77` | `0x1401fa846` | R8: historical 0; RDX: entry-stack buffer |

The compact replay trace also observed opaque import reads from IAT slots
`0x140002490`, `0x1400024C0`, `0x1400024B0`, and `0x1400024D0`
(GetStdHandle, WriteConsoleA, ReadConsoleA, CharUpperA). The seven argument
profiles are consistent with the expected two GetStdHandle, three WriteConsoleA,
one ReadConsoleA and one CharUpperA uses. Associating repeated uses with cached
import values is an inference, not a recovered numeric callee address: the loader
owns those pointer values. In particular the last preferred count of zero must
not replace the actual host-written ReadConsole count in CPU computation.

These are callback-return guards, not constants substituted for imported API
targets or evidence that seven APIs executed. The ordinary guest epilogue and
RET at `0x14000110D` are also reached structurally: saved GPRs are restored, the
actual stack target is read once, RSP is advanced once, and the caller handoff
commits that target and post-pop RSP with code 10. The compact probe recorded the
complete eight-frame PIC shadow context and an entry-stack-relative post-pop
offset of eight; frames must not be silently erased to manufacture a pre-RET
code-1 exit. Neither fixture nor its generated IR was executed by this
probe, and this record makes no native-equivalence claim.

## ABI-preserving comparison profile

For lift-only comparison of the two Themida fixtures at `0x140001000`, use:

```powershell
build/mergen_v2.exe --static --flat --host-calls --recover-dispatch --live-out=rax <pe-file> 0x140001000
```

`--host-calls` alone does not continue the protected foreign-RET API gates;
dispatch recovery supplies their guarded continuation witnesses. Pending
target exits remain valid fallback paths, not proof that the expected API
sequence is absent. Flat memory still requires valid host-mapped guest addresses
if a trusted host executes generated code; this comparison only emits IR.

After runtime-cookie exclusion (ADR 0015), both fixture lifts retain empty
diagnostics without assuming the file cookie. The protected output retains the
seven completed-RIP guards above and the original RET at `0x14000110D`.
The plain output also describes proven IAT origins with `!mergen.iat.slot`.
Protected foreign-RET gates without authoritative slot provenance remain
unnamed. Neither named metadata nor structural recovery proves native execution,
and neither protected fixture nor generated IR was executed for this check.

## Analyst recovery report and guest-address provenance

`LiftResult::recovery` describes the paths actually emitted by the selected
lift, not paths observed during execution. `IrEmitter::optimize` returns
`OptimizedIr` containing the verified O2 text and this typed report, collecting
raw evidence and O2 attribution from the same already-parsed LLVM module.
This adds no guest operation, target candidate, trust assumption, or ABI change.

Every emitted guest instruction, including zero-computation NOPs and pending
RET/INT boundaries, is catalogued by VA, decoded length, and flow kind. Actual
guest-derived LLVM operations carry `!mergen.guest` source metadata. Shared
publication and independent scaffolding do not inherit the last guest address.
The report lists each guest VA's raw blocks and optimized blocks using their
actual printed LLVM labels. An optimized block can contain several guest VAs;
O2 can drop or merge source metadata. An empty `optimized_blocks` list therefore
does not mean the instruction was absent, unsupported, or unexecuted. This is
surviving instruction attribution, not an exhaustive reverse map of optimized
machine operations.

Recovery events preserve distinct emitted routing outcomes and use three
evidence classes:

- `proven`: direct or bounded authoritative CPU/SSA routing under the recorded
  lift options. A target proven on one emitted path is not an unconditional
  target for all runtime inputs.
- `runtime_guarded`: shadow-return, host-continuation, or advisory target routing
  selected only by the actual runtime target check. A witness is not a CPU fact.
- `unknown`: an unresolved destination, host callee, or pending handoff. A
  concrete destination is omitted rather than guessed.

Event kinds are `direct_branch`, `conditional_branch`, `direct_call`,
`indirect_target`, `return_target`, `host_call`, `host_continuation`, `handoff`,
`interrupt`, and `unprofiled_branch` (an authoritative constant Jcc outcome
omitted by the supplied profile). Known targets and actual pending exit codes are included when
available. An ordinary root RET remains an unknown `handoff` with exit code 1,
not a report that the RET executed or the original function returned. Activated
RET mismatch paths retain code 10; unknown indirect transfers retain code 11.
Interrupt boundaries retain their existing interrupt exit. Late activation
removes obsolete exit evidence with its replaced terminator. Per-terminator event
tuples are finalized once after routing construction, avoiding repeated copies
as dispatch arms grow.

`output_recovery.json` is schema version 1:

- `scope` is `emitted_paths`; `entry` is a hexadecimal VA.
- `options` records `mode`, `memory`, `host_calls`, `recover_dispatch`, and
  supplied `dispatch_targets` pairs; profile observations are not emitted proof.
- `mapping_semantics` is `surviving_instruction_metadata`.
- `instructions` contains `address`, `size`, `flow`, `raw_blocks`, and
  `optimized_blocks`.
- `events` contains `source`, `kind`, `evidence`, `target` (hex VA or null), and
  `exit_code` (integer or null).

Instruction addresses, block lists, and events are sorted and deduplicated.
Events describe raw emitted outcomes, including outcomes O2 may subsequently
remove. They are not execution counts or a devirtualization percentage. Existing
`!mergen.iat.slot` describes proven slot-load provenance only; this report does
not assign API names to witnessed foreign RETs.

The lift-only comparison profile above was exercised on the protected fixture
and the plain fixture currently named `example2.bin_do_not_touch`, both read-only.
The protected report retains the original RET at `0x14000110D`, all seven guarded
completed-RIP continuation targets, and unknown code-10 fallback handoffs. Safe
synthetic runtime checks cover unchanged CPU/callback behavior; the protected
binaries and their generated IR are not executed.

## Finite-state dispatcher recovery

`src/ir/FiniteStateThreading.cpp` threads proven finite control states before and
after the normal O2 pipeline, with host-address rebasing and scalar cleanup but no
second full-O2 pipeline. Runtime joins, architectural publication, memory assumptions,
and lifting limits are unchanged. This is an IR transformation, not a new lifting
mode or an assumption that a guest register is disposable.

The selector proof admits integer constants, merge PHIs, select value arms, and
integer truncation/extension. It rejects memory/callback/argument-derived state
values, arithmetic recurrences, undef/poison leaves, and unsupported cycles.
Unknown select conditions remain real runtime predicates. Candidate analysis,
route length, cloned code, repeated transformations, and SSA repair are bounded;
unproven routing remains available instead of becoming an invented exit.

PHI-only forwarding exposes exact incoming tuples. Escaping values use
inner-header carry PHIs only after entry/backedge/use-edge dominance and
predecessor-compatibility checks. All carries are created before rewriting
escaping uses; their original entry seeds remain untouched. Routes and growth
checks are recomputed after normalization, so a forwarded-away block cannot
remain a clone destination. Select edges split only after
predecessor effects, using the already-computed condition with `freeze` rather
than re-reading memory or introducing poison-branch UB. Pure routing corridors
are evaluated for each proven state and cloned only onto the corresponding
incoming edge. A changed state on a backedge starts another routing iteration;
it is not evaluated using the previous iteration's binding. A finite-PHI latch
whose first predicate is independent runtime data may be copied onto its exact
incoming edges only when its SSA uses provably reach a branch or switch condition
within the bounded analysis. Flag- or store-only finite PHIs do not authorize
that latch copy. The copy preserves both successors and all ordinary memory
effects, exposing literal dispatcher inputs without bypassing the genuine bound.
Data-dependent algorithm branches and effectful handlers remain runtime code.

All PHIs in a block are bound simultaneously, including cross-carried values.
Edge PHIs and `SSAUpdater` preserve escaping calculations and prior-iteration
definitions. A route may re-enter the block of an instruction whose earlier
value it still carries, so planning carries only constants and other
non-instruction values, and a clone reuses only values it created itself.
Cloned instructions retain guest attribution; new unconditional
edges do not invent path-specific recovery evidence. SCCP, InstCombine, ADCE,
and SimplifyCFG clean up afterward without rerunning full O2 loop unrolling.
The final module and optimized guest-address mappings are verified as before.

Dispatcher control can disappear while state-label constants remain in
architecturally observable GPR stores or flag calculations. Removing those
stores without changing the public output contract would be incorrect,
especially on callback/fault exits. Likewise, an opaque predicate is removed
only when the corresponding edge condition is proven; runtime observations
never become authoritative state facts.

Synthetic regressions compare raw, ordinary-O2, and recovered execution:
complete CPU state, independently carried selector widths, callbacks and their
state snapshots, memory, ordered faults, runtime loop counts, and unsupported
state sources. The actual OLLVM-flattened `branch_mix` also checks native
equivalence and the optimized CFG: finite-label routing must disappear while
the genuine arithmetic loop remains. A smaller module or fewer switches alone
does not satisfy this contract.

