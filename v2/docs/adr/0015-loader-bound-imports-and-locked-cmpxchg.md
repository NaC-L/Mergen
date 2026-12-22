# ADR 0015: Loader-bound imports, LOCK CMPXCHG, and LOCK SUB

Status: Accepted. Extends ADR 0002, ADR 0009, ADR 0011, ADR 0012, ADR 0013, and ADR 0014. Initially reused ABI v7; ADR 0016 appended guest GS in ABI v8. ABI v9 adds the opt-in host-call continuation (ADR 0011) and terminal interrupt handoff below.

## Context

A PE file's import-address-table slots contain ordinal or hint/name lookup values before the loader binds them. Those file values are not callable virtual addresses, even when the table resides in a read-only section. Speculating them as ordinary image data can make indirect calls attempt to decode an ordinal flag as code. Protected input also uses explicit LOCK CMPXCHG and LOCK SUB on memory; rejecting these LOCK forms prevents decoding instructions whose indivisible operations already exist in the ABI.

## Decision

### Import metadata and runtime transfers

`PeImage::parse` validates the regular import descriptor directory (directory 1), including file-backed DLL names, named hint/name records, ordinal reserved bits, and terminated lookup/IAT arrays. A missing OriginalFirstThunk uses FirstThunk as its lookup table, as in an unbound image. The optional IAT directory (directory 12) must be a complete file-backed array of 64-bit slots. Descriptor-derived IAT ranges are recorded even when directory 12 is absent; directory 12 is conservatively excluded even without descriptors. The terminal zero slots are included. Malformed metadata fails with `pe.malformed_import_directory`; an optional-header directory count exceeding its storage fails with `pe.optional_header_truncated`.

The supported regular-import shape is deliberately strict, not a claim to accept every loader-valid PE. The descriptor terminator must lie within the advertised directory size; each name and table must fit its contiguous file-backed mapping. Every nonzero lookup entry requires a nonzero IAT slot, and the lookup terminator requires a zero IAT slot. The IAT directory size must be divisible by eight and the complete range must be file-backed; virtual-only IAT ranges are rejected rather than synthesized. Bound imports with intact lookup metadata and nonzero bound slots can be classified, but bound FirstThunk-only and delay-load metadata are not resolved or reconstructed.

Any scalar image-byte expectation overlapping these loader-bound ranges is unavailable. This applies to constant and bounded addresses, partial-slot reads, guarded/static lifting, callback/flat memory, and trusted-image opt-in. It does not invalidate a value actually written and tracked earlier on the same path: the existing store-forwarding contract still applies. There is no file-thunk comparison or file-byte substitute for a runtime IAT read.

Validated regular-import records retain their exact IAT slot, DLL, and name or
ordinal. `PeImage::importAt` returns no identity for an absent, interior, or
overlapping import slot, or a slot overlapping a classified Load Config write.
Descriptors with identical lookup/IAT starts share a single parsed table and
their nonterminal slots remain ambiguous. Expansion from distinct tables must
not exceed the number of eight-byte slots that could fit in the file-backed
image, bounded by the smaller of file size and `SizeOfImage`. Directory-12-only
ranges remain unnamed. A host-call
instruction may carry `!mergen.iat.slot = !{i64 slot, !"DLL", !"name"}` (or an
`i16` ordinal) only when its actual full-width target SSA value came from a
runtime load of that exact slot. This describes slot provenance, not the
identity or signature of the runtime callee. Partial/transformed values,
callback-reloaded registers, and advisory dispatch witnesses do not establish
that provenance. Metadata adds no guest read, call, or runtime guard.

An unbounded indirect JMP/CALL through the runtime IAT uses the existing `IndirectTargetPending` contract. The target is read once; CALL pushes its continuation once. A read fault leaves the transfer unexecuted; a push fault leaves pre-CALL CPU state; successful transfer commits RIP/RSP and hands off to the host. Hosts must bind the runtime table and handle execution at the resulting address without re-executing the transfer.

By default this is import-aware lifting **up to a host handoff**, not native external-call integration or full devirtualization. The lifter neither loads DLLs nor resolves their functions. With `--host-calls` (ADR 0011), the host can execute the runtime callee and lifting covers its post-call continuation; without it, the handoff remains terminal. An unbound runtime table remains the host's responsibility. Bound images need an intact lookup table; FirstThunk-only images whose lookup metadata has already been replaced by addresses are not accepted. Delay-load descriptors are not interpreted; loader-written data other than the classified IAT and Load Config slots, and relocations, remain outside these image-byte assumptions.

### Loader-initialized Load Config slots

The PE32+ Load Config directory (directory 10) is validated against its
file-backed range and advertised `Size`. Its `SecurityCookie`, Guard CF
check and dispatch pointers, and Guard XFG check, dispatch, and table-dispatch
pointers identify loader-written eight-byte slots. Each present, nonzero VA
must identify mapped image storage; virtual-only storage is allowed. Older
structures omitting the fields and zero pointers have no slot exclusion.
A partial field, invalid directory/Size, or slot outside mapped image storage
fails with `pe.read_out_of_range` and a load-config message.

`PeImage::isRuntimeInitialized` covers IAT ranges and Load Config slots,
including partial overlaps. Neither CPU image expectations nor ordinary or
counted-loop dispatch witnesses may use their file values in guarded, static,
trusted-image, or flat modes. Proven same-path stores can still forward actual
values. This prevents loader-written bytes from causing a fabricated file-value
comparison or becoming an advisory fact; ABI v9 and host handoff semantics
are unchanged.

### Pre-instruction interrupt handoff (ABI v9)

`INT3` (`CC`) and `INT imm8` (`CD ib`) decode as terminal `Opcode::Int` /
`FlowKind::Interrupt`. They return `InterruptPending` (12) with RIP at the
interrupt and all earlier CPU/memory effects committed. The interrupt has not
executed: the host delivers it using the original instruction bytes. No OS
handler, vector privilege, or post-delivery state is invented. Unreachable
bytes after this terminal boundary are not decoded, and it satisfies the
reachable-exit requirement without a RET. `INT1`, `INTO`, and `HLT` remain
unsupported.

This boundary covers compiler stack-cookie failure paths reachable after an
opt-in host call without assuming the external callee preserves a cookie.

### LOCK CMPXCHG and LOCK SUB

The decoder accepts explicit LOCK on legacy memory CMPXCHG, SUB, ADD, ADC,
INC, DEC, and XADD at 8/16/32/64-bit widths. ADD, ADC, and SUB accept register
or immediate sources. Ordinary legacy-prefix-before-REX rules still apply.
Register destinations, repeated LOCK, HLE F2/F3 combinations, CMPXCHG8B/16B,
and other explicit LOCK forms remain rejected. LOCK is decoded with its
complete length, not stripped before non-atomic lowering.

Callback memory uses exactly one `GuestAtomicMemoryOperation::CompareExchange` transaction through `atomic_rmw`, with sequentially consistent ordering relative to guest-memory operations coordinated by the host. Neither private-stack backing nor read/write callbacks substitute for the atomic service. Nonzero callback status faults without committing CPU or memory effects; a missing service returns `HostUnavailable`. Fault RIP identifies the first prefix byte. Success preserves the accumulator; mismatch writes the returned old value to AL/AX/EAX/RAX (including EAX zero-extension). Both paths set flags from the accumulator-minus-old-value comparison.

LOCK SUB, ADD, ADC, INC, DEC, and XADD use exactly one existing
`GuestAtomicMemoryOperation::Add` transaction. The addend is computed modulo
the operand width: negate the source for SUB, include CF for ADC, or add
±1 for INC/DEC. Flags are computed from the returned old memory value and
the original operands according to the instruction; XADD also returns the
old value in its source register. There is no new ABI version or atomic
operation value, ordinary read/write callback, private-stack bypass,
image-value substitution, or split read-modify-write. Callback fault and
unavailability retain the same pre-instruction CPU state and first-prefix RIP
contract as LOCK CMPXCHG.

Flat memory uses the existing strong LLVM `cmpxchg` for CMPXCHG, with
sequentially consistent success and failure ordering, and one sequentially
consistent LLVM `atomicrmw add` for each additive operation. Both use the
returned old memory value and never a split load/store or callback emulation.
ADR 0014's existing caller obligations remain: valid host-address mapping,
no access faults, and naturally aligned atomic operands. Misaligned or
inaccessible flat operands are not a recoverable guest fault.

## Regression evidence required

PE regressions cover named/ordinal imports, absent OriginalFirstThunk/directory 12, IAT-only exclusion, overlapping read ranges, and malformed descriptor/name/thunk/directory metadata. Runtime regressions bind synthetic IAT slots and check guarded/static/trusted-image transfers and read/push faults without invoking external functions. Byte-fixture LOCK regressions cover all four widths, CMPXCHG success/mismatch, SUB register/immediate sources and sign-extension, SUB modular wrap and arithmetic flags, callback fault/unavailability, private-stack opt-in, wrap faults, unsupported-prefix and truncation rejection, safe native differential cases, and real aligned flat atomic execution. These synthetic fixtures do not execute the untrusted protected input binaries.
