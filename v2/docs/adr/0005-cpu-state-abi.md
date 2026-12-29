# ADR 0005: Versioned CPU-state and host-service ABI v1

Status: Accepted. This revision supersedes the CPU-state and guest-service
layouts, ABI version, and atomic-operation deferral recorded by ADR 0006. ADR
0007 appends MXCSR and defines scalar floating point (ABI version 3).

## Decision
`kLiftAbiVersion == 9` identifies the lifted entry point. ADR 0009 adds exit
code 9 for guarded-memory speculation mismatches; ADR 0010 adds code 10 for a
runtime RET-target handoff; ADR 0011 adds code 11 for an unbounded indirect
JMP/CALL handoff. ADR 0012 appends opt-in image and stack backing fields to
the guest-memory record. ADR 0016 appends the explicit guest GS base to the
CPU-state record; earlier field offsets and guest-service layout are unchanged.
ABI v9 appends the optional host-call bridge (ADR 0011) to the service table
and adds pre-instruction interrupt handoff (ADR 0015); the CPU layout stays
unchanged. All hosts must rebuild, even when the new option is disabled.

```text
uint32_t lifted(GuestCpuStateV1* state, const GuestMemoryV1* memory)
```

`GuestCpuStateV1` preserves the original general-purpose prefix exactly:

| Field | Offset | Size |
| --- | ---: | ---: |
| `gpr[16]` (RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8-R15) | 0 | 128 |
| `rip` | 128 | 8 |
| `rflags` | 136 | 8 |
| `xmm[16][16]` (XMM0-XMM15) | 144 | 256 |
| `mxcsr` (ADR 0007) | 400 | 4 |
| reserved, zero | 404 | 4 |
| `gs_base` (ADR 0016) | 408 | 8 |

The record has size 416 and alignment 8. Each XMM register is represented by
16 bytes in x86 little-endian order; byte 0 contains the low eight bits.
Callers must rebuild against ABI v9 and zero-initialize state they do not
explicitly provide; MXCSR normally starts at `0x1F80` (ADR 0007). Hosts set
`gs_base` to the guest architectural base before invoking GS-relative code;
it is immutable during an invocation and never reads the host thread's GS.

`GuestMemoryV1` is a 112-byte host-service table on the supported 64-bit host ABI:

| Offset | Callback |
| ---: | --- |
| 0 | `void* context` |
| 8 | `uint32_t read(context, address, size, uint64_t* value)` |
| 16 | `uint32_t write(context, address, size, uint64_t value)` |
| 24 | `uint32_t read128(context, address, uint8_t* value)` |
| 32 | `uint32_t write128(context, address, const uint8_t* value)` |
| 40 | `uint32_t atomic_rmw(context, address, size, operation, operand, expected, uint64_t* old_value)` |
| 48 | `uint32_t cpuid(context, leaf, subleaf, eax, ebx, ecx, edx)` |
| 56 | `uint32_t rdtsc(context, uint64_t* value)` |
| 64 | `uint32_t xgetbv(context, index, uint64_t* value)` |
| 72 | `uint32_t trusted_image` (ADR 0012; zero by default) |
| 80 | `uint8_t* stack_bytes` (ADR 0012; null by default) |
| 88 | `uint64_t stack_base` |
| 96 | `uint64_t stack_size` |
| 104 | `uint32_t host_call(context, GuestCpuStateV1* frame)` (ADR 0011; null by default) |

Every callback returns zero on success and nonzero on fault or rejection.
Scalar memory sizes are 1, 2, 4, or 8 bytes. Scalar values are little-endian
and zero-extended in the 64-bit slot. A scalar or 128-bit callback completes
the full access or faults; a failed read does not publish output bytes and a
failed write does not modify any guest byte. `read128` and `write128` are one
indivisible 16-byte guest transaction and must not be implemented by the
lifter as multiple scalar calls.

`GuestAtomicMemoryOperation` has the stable values `Exchange == 0`, `Add == 1`,
`CompareExchange == 2`, `BitSet == 3`, `BitReset == 4`, and
`BitComplement == 5`. Its callback accepts sizes 1, 2, 4, or 8 and performs
one indivisible, sequentially consistent read-modify-write transaction
relative to other guest-memory accesses coordinated by the host:

- Every successful operation returns the zero-extended pre-operation value in
  `old_value`.
- `Exchange` writes the low `size` bytes of `operand`.
- `Add` writes old plus `operand`, truncated to the selected size.
- `CompareExchange` writes `operand` only when old equals the low `size` bytes
  of `expected`. A mismatch is successful, returns the actual old value, and
  leaves memory unchanged.
- The bit operations use `operand` modulo `size * 8` as the bit position
  within the selected element. Immediate indices never advance the memory
  address; register indices on memory bit strings first select a signed
  element displacement. The selected element access must not cross the end
  of the guest address space.

An atomic callback fault leaves memory unchanged and does not publish a valid
old value. Mapping, permissions, and synchronization are host responsibilities;
ordinary read-followed-by-write callbacks are not a substitute for an atomic
callback.

LOCK CMPXCHG on memory selects this same `CompareExchange` service (ADR 0015).
Missing or faulting callbacks preserve the entire pre-instruction CPU state;
the fault RIP includes the first prefix byte. Success leaves the accumulator
untouched, while mismatch writes the old value to AL/AX/EAX/RAX (a 32-bit
write zero-extends), and both paths set flags from the accumulator comparison.

The three system callbacks are independent host opt-ins. `cpuid` receives EAX
and ECX as leaf and subleaf and publishes EAX, EBX, ECX, and EDX. `rdtsc`
publishes the host-approved timestamp value. `xgetbv` receives the XCR index
and publishes its value. The host decides availability and policy. If the
required callback is null or rejects the request, lifted code exits with
`HostUnavailable` before changing instruction-visible state. It must never
invent CPUID leaves, timestamp values, or XCR contents. A missing optional
`read128`, `write128`, or `atomic_rmw` callback also returns `HostUnavailable`;
a reported transaction fault or wrapped access returns `MemoryFault`. The
lifter must not split or weaken the requested transaction.

The exit codes are:

| Value | Name | Meaning |
| ---: | --- | --- |
| 1 | `ReturnPending` | Execution stopped at a return that cannot be consumed within the lifted graph. |
| 2 | `MemoryFault` | A guest-memory transaction failed. |
| 3 | `DivideError` | `DIV` or `IDIV` raised `#DE`. |
| 4 | `CallDepthExceeded` | A direct call exceeded the bounded shadow return stack. |
| 5 | `ReturnAddressMismatch` | A guest return address did not match the shadow return stack. |
| 6 | `HostUnavailable` | An optional system callback was absent or rejected the request. |
| 7 | `PrivilegedInstruction` | An instruction is unavailable under the CPL3-only execution model. |
| 8 | `SimdFloatingPointException` | An unmasked SIMD floating-point exception raised `#XM` (ADR 0007). |
| 9 | `SpeculationMismatch` | A guest-memory read differed from a lifting-time assumption; the reading instruction has no effects. |
| 10 | `ReturnTargetPending` | An unmatched or profile-mode RET was executed; `state.rip` is the runtime target and RSP is advanced. The host resumes at that target. |
| 11 | `IndirectTargetPending` | An unbounded indirect transfer committed, a profile-mode conditional successor was unlisted, or an opt-in host call declined/stopped outside its continuation. The host resumes at the actual `state.rip` without replaying committed effects; LOOP-family decrements are retained. |
| 12 | `InterruptPending` | INT3 / INT imm8 stopped before execution; the host performs delivery at `state.rip`. |
| 13 | `InvalidInstruction` | UD2 raised #UD; `state.rip` identifies UD2 and all preceding effects are committed. |


`ReturnTargetPending` and `IndirectTargetPending` are not faults: the
transfer's callback read and any push succeeded and are committed exactly once,
and the host must continue at `state.rip` without executing the transfer again.
`ReturnPending` remains the pre-RET stop. A top-level RET whose target is unknown
and whose RSP is provably below the entry RSP is a jump, such as `PUSH reg; RET`.
It exits with `ReturnTargetPending`, so it cannot pass for the function's return.
`InterruptPending` likewise leaves the pending instruction unexecuted.
The host-call service has its own completion/decline contract (ADR 0011),
not the transactional memory callback fault convention.
On a fault exit, `state.rip` identifies the faulting instruction and state
contains all preceding instruction effects but none of the faulting
instruction's effects. The ABI models execution at CPL3 because it has no
guest-CPL field. Privileged instructions such as `CLI` therefore exit with
`PrivilegedInstruction`; they must not be simulated with kernel-mode effects
such as clearing IF.

Lifted instructions update CF, PF, AF, ZF, SF, and OF where x86-64 defines
them and preserve every other RFLAGS bit. Architecturally undefined status
flags remain unchanged, except that AF after `OR`, `AND`, `XOR`, and `TEST` is
cleared. A masked shift or rotate count of zero changes no flags. `DIV` and
`IDIV` leave their undefined status flags unchanged.

- `ADD`, `OR`, `ADC`, `SBB`, `AND`, `SUB`, `XOR`, `CMP`, `TEST`, and `NEG`
  set all six status bits; `INC` and `DEC` preserve CF.
- `MUL` and all `IMUL` forms define CF and OF. Their other status bits remain
  unchanged.
- `SHL`, `SHR`, and `SAR` set PF, ZF, and SF from the result, including byte
  and word shifts with masked counts at or above their width. SAR sign-fills;
  SHL/SHR shift in zeroes. CF remains unchanged where SHL/SHR leave it
  undefined (count >= width); SAR retains the last shifted sign bit. AF and
  OF remain unchanged where undefined; OF is defined only for count one.
  Byte/word memory shifts perform a faultable operand read but skip the
  memory write for masked count zero.
  `ROL`, `ROR`, `RCL`, and `RCR` define CF and OF. A nonzero masked count equal
  to the byte or word width leaves a `ROL`/`ROR` destination unchanged but
  updates CF.
- Word `SHLD`/`SHRD` mask their counts to five bits. Counts 1 through 16
  execute the defined double shift (16 copies the source); count zero
  preserves destination and flags. Counts above 16 have undefined destination
  and status flags; this ABI preserves both. Memory forms still read the
  operand and may fault, but zero/undefined counts perform no memory write.
- Word `BSWAP` has an undefined destination, not a defined two-byte swap.
  This ABI retains the destination and flags, following the existing
  undefined-destination policy for zero-input `BSF`/`BSR`. Undefined-result
  preservation is deterministic ABI behavior, not a promise to reproduce
  processor-specific undefined outputs.
- `CLC`, `STC`, and `CMC` change only CF.
- Data movement, conditional movement, address generation, stack movement,
  exchange, byte swap, sign extension, and NOP operations do not change
  RFLAGS.

The semantic tests compare supported scalar, memory, string, stack, control
flow, XMM, and MOVD forms against the host CPU. BMI and host-service callbacks
have deterministic hand-computed or host-provided cases.

## Rationale

A repository-owned fixed-width record keeps guest state explicit and stable
across host-language ABIs. Appending XMM state preserves every established GPR,
RIP, and RFLAGS offset. Explicit indivisible callbacks preserve guest address
space ownership and the atomicity promised by x86 instructions. Host-system
callbacks expose only information the embedding host intentionally provides,
so unsupported execution fails closed instead of producing plausible but
false architectural state.

## Deferred scope

Stack return-address dispatch outside the lifted graph, guest privilege levels
other than CPL3, YMM/ZMM state, and executable runtime integration remain
outside this contract.
