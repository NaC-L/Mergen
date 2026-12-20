# ADR 0006: Guest-memory and divide ABI extension

Status: Superseded by ABI version 2 in ADR 0005. The following text documents
the historical read/write-only ABI version 1; it is not the current lifted entry point.

## Decision

`kLiftAbiVersion == 1` identifies the lifted entry point:

```text
uint32_t lifted(GuestCpuStateV0* state, const GuestMemoryV0* memory)
```

`GuestCpuStateV0` retains the 144-byte layout of ADR 0005. The host supplies valid pointers to both records and callable callbacks. `GuestMemoryV0` consists of an opaque context pointer at offset 0, a read callback at offset 8, and a write callback at offset 16; its size is 24 bytes on the supported 64-bit host ABI. Signatures and numeric exit codes are defined in `include/mergen/v2/CpuStateAbi.hpp`.

A read callback receives `(context, guest_address, size, uint64_t* value)` and a write receives `(context, guest_address, size, uint64_t value)`; each returns 0 on success and nonzero on fault. `size` is 4 or 8 bytes. Read values are little-endian, zero-extended in the 64-bit slot; writes use the low `size` bytes. The callback must either complete the full access or report a fault without making a partial write. The lifter checks for an access range crossing 2^64 before invoking a callback; effective-address calculations themselves wrap modulo 2^64. The host callback remains responsible for mapping, permissions, and guest-memory access failures.

Supported instructions may use one memory operand, with base/index/scale/displacement or RIP-relative addressing. `LEA` computes an address without invoking callbacks. `PUSH` stores using the old RSP minus 8; `POP` reads the old RSP and updates RSP before addressing a memory destination. `LEAVE` loads RBP from the old frame pointer and sets RSP to that frame pointer plus 8; a failed read leaves both registers unchanged. `RET` remains pending and does not read the stack. Memory `XCHG` is rejected: it is implicitly atomic on x86, while the ABI has no atomic callback.

`CMOVcc` supports all 16 conditions with register or memory sources at 32/64-bit width. It reads a memory source even when the condition is false, so an unmapped source faults without changing the destination. A 32-bit destination zero-extends its selected value even when the condition is false; `CMOVcc` never changes flags.

`ReturnPending == 1` has the ADR 0005 meaning. `MemoryFault == 2` and `DivideError == 3` set `state.rip` to the faulting instruction and publish preceding instructions' register/flag effects, but none from the faulting instruction. A failed write callback must leave guest memory unchanged. `DIV`/`IDIV` fault on zero divisor or quotient overflow, otherwise write quotient to RAX and remainder to RDX (32-bit forms zero-extend both results); their architecturally undefined status flags are left unchanged.

## Rationale

Guest addresses cannot safely be dereferenced as host pointers. Explicit callbacks preserve guest address-space ownership and make faults observable without claiming partial lift success. A separate ABI version prevents hosts built for the one-argument entry point from calling the new one.

## Deferred scope

Atomic and volatile memory operations, multi-instruction rollback, stack return-address execution, alignment/canonical-address policy, and an executable dispatcher remain outside this contract.
