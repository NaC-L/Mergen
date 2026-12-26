# ADR 0014: Flat memory and live outputs

Status: Accepted. Adds opt-in `LiftOptions::memory = MemoryModel::Flat` (CLI `--flat`) and `LiftOptions::live` (CLI `--live-out=<fields>`). Defaults keep ADR 0005 callback memory and publish every state field, so default output is unchanged.

## Context

Under the default contract every non-stack access calls a `GuestMemoryV1` callback that may fault, and a fault must expose the exact pre-instruction state. RFLAGS and RIP are therefore observable at every memory access, and state is spilled to the host `GuestCpuStateV1` record at every branch. LLVM cannot remove that work: marking `%state` and `%memory` `noalias` removed none of the 18 RFLAGS and 30 RIP stores in the lifted `build/vm` interpreter. The stores are live under the contract. They also sit between the dispatch compares, so SimplifyCFG cannot form a `switch`.

## Decision

`MemoryModel::Flat` is an explicit trust boundary. The caller asserts that:

- Guest virtual addresses are valid host addresses in the calling process for every access the lifted code performs, including the PE image at its preferred base when the code reads it.
- No access faults. Lifted code performs no range or wrap check and never exits with `MemoryFault`. A bad address is undefined behavior in the host.
- Atomic read-modify-write operands (XCHG, XADD, CMPXCHG, including LOCK CMPXCHG, and BTS/BTR/BTC on memory) are naturally aligned. They lower to LLVM `atomicrmw`/strong `cmpxchg` with `seq_cst` ordering and natural alignment, which x86 emits as `LOCK`-prefixed instructions. In Static mode the optimized IR uses plain accesses instead (ADR 0013). Other explicit LOCK forms remain rejected (ADR 0015).
- The `GuestCpuStateV1` record is not guest-addressable.

In flat mode, scalar, vector, and atomic accesses dereference `inttoptr` guest addresses directly. The `GuestMemoryV1` memory callbacks, `trusted_image`, and private-stack fields are unused and may be null or zero. Host services (CPUID, RDTSC, XGETBV) still use `GuestMemoryV1`. Guarded-mode speculation guards on loads still compare the directly loaded value and exit with `SpeculationMismatch`; `--static` skips them as in ADR 0013.

Before and after O2, `IrEmitter::optimize` rewrites `inttoptr(X + C)` as a
non-inbounds byte GEP from one `inttoptr(X)` per base. The address bits are
identical (the GEP wraps like the 64-bit sum), but alias analysis can now
separate constant-offset guest slots, such as a frame's locals and its saved
state slot, and forward stores through loops. The rewrite itself adds no
access and changes no address; ordinary LLVM optimizations may then forward or
remove redundant flat accesses, exactly as they already could for identical
addresses under the trust boundary above.

Loader-bound IAT bytes (ADR 0015) remain runtime loads in flat mode too; neither static folding nor a guarded file-byte comparison applies to them.

Absolute GS MOV (moffs or ModRM; ADR 0016) adds the explicit `state->gs_base` before direct
addressing; the resulting address, not the encoded offset alone, must meet
the same host-mapping and no-fault assumptions. No implicit host GS is used.

`LiveOutputs` selects the `GuestCpuStateV1` fields written back at every exit: a 16-bit GPR mask plus `rip`, `rflags`, `xmm`, and `mxcsr` flags. Unselected fields keep their entry values. The CLI accepts a comma-separated list of `rax`–`r15`, `rip`, `rflags`, `xmm`, and `mxcsr`. An unknown or empty field fails with `cli.invalid_live_out`.

When either option differs from its default, the lifted function copies `%state` into a private, non-escaping `alloca` on entry and lifts over that copy. Before every `ret`, it writes the live fields back to the host record. SROA promotes the copy to SSA values, so per-branch spills and unselected fields' computations become dead. Memory callbacks cannot observe the private copy because they never receive its pointer. The ABI v9 host-call bridge (ADR 0011) receives a separate temporary CPU frame; completed state is copied back internally before live-output filtering. Neither the private backing nor the original host record escapes through the bridge.

Private-state exits share one publication epilogue, selecting the original
exit code and complete internal state from each incoming edge. Live fields
are copied there once; unselected fields retain their entry values. This
does not merge guest-memory transactions, expose intermediate private state,
or change the separate host-call frame and its completed-state reload.

ADR 0017 runtime loop headers spill and reload the complete internal CPU state
through this same private backing, independently of `LiveOutputs`. The live
filter applies only at exits; joins do not publish intermediate private values
or reset unselected fields to their entry values.

This decision left the function signature, CPU/service layouts, and exit codes unchanged. ADR 0016 subsequently advances the CPU record to ABI v8 (416 bytes). The private copy includes the appended guest GS base; `LiveOutputs` does not publish it because lifted instructions cannot change it. These lift-time options do not change runtime ABI negotiation.

## Consequences

For the `build/vm` rolling-key interpreter, `--static --flat --live-out=rax` produced 172 optimized instructions in 16 blocks, with a single `switch` over the 11 opcodes. `--static` alone produced 1,949 instructions in 209 blocks. The earlier Mergen lifter produced 311 instructions for the same input. The flat output matched a reference interpreter on encrypted bytecode that covers every opcode.

For `testcases/themida/example2-virt.bin` at `0x140001000`, lift-only
`--static --flat --host-calls --recover-dispatch` measurements with all fields
live reduced O2 host-record stores from 2,813 to 35 after shared publication.
Total stores fell from 4,350 to 1,422 and IR text from 1,126,852 to 1,082,846
bytes; seven host-call sites and 112 atomic operations remained. Neither the
protected binary nor its IR was executed, so this is output reduction, not
runtime-equivalence or throughput evidence.

Flat output is only sound when the caller meets the assumptions above. It is not a model for sandboxed or cross-process emulation. With restricted live outputs, a handoff exit (`ReturnPending`, `ReturnTargetPending`, `IndirectTargetPending`, `InterruptPending`) is only resumable if the caller keeps `rip` and the registers it needs live. Choosing that set is the caller's responsibility.
