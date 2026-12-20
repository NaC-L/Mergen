# ADR 0012: Opt-in trusted image and private stack backing

Status: Accepted. Amends ADR 0005 and ADR 0009; advances `kLiftAbiVersion`
to 7 and appends fields to `GuestMemoryV1` (104 bytes). Existing callback
fields and CPU-state layout retain their offsets.

## Decision

The host can opt into either optimization per invocation:

- `trusted_image != 0` asserts that file-backed bytes in PE sections
  marked `IMAGE_SCN_MEM_READ` but not `IMAGE_SCN_MEM_WRITE`, excluding the
  loader-bound IAT ranges in ADR 0015, equal the lifting input, remain immutable
  and readable without faults for the entire invocation, and are mapped at
  the preferred image base. Relocation, patching, access protection, or another
  loader action must not change these assumed bytes. The lifter may use them
  directly instead of calling `read` only when the complete scalar address
  set is bounded and wholly within such sections. Writable or execute-only
  sections, unknown addresses, and partial/non-file-backed ranges still use
  callbacks and the ADR 0009 mismatch guard. IAT reads always use runtime
  memory without a file-byte mismatch guard, including after import binding.
  Writes remain callback-authoritative.
  ADR 0017's runtime headers conservatively drop all image provenance, including
  trusted immutable expectations. Reads after such a header require `read`
  unless fresh same-path store facts or mapped stack backing establish the
  value; the original file-byte mismatch guard is not resurrected. A null
  callback exits `HostUnavailable`, and a failing callback exits `MemoryFault`.
- `stack_bytes != nullptr` maps the host's live writable backing for
  `[stack_base, stack_base + stack_size)` (a non-wrapping guest range). For
  complete scalar reads/writes inside that range, the lifter accesses those
  bytes directly, little-endian, with unaligned accesses supported. The host
  guarantees that the entire range is accessible without faults, is disjoint
  from trusted immutable image ranges, remains pinned and exclusively owned
  during the invocation, and that every guest-memory callback accessing or
  modifying this range observes the *same* backing immediately. A read or
  write crossing its boundary uses the callback for the whole transaction;
  atomic and vector accesses always retain their original callbacks and
  transaction semantics. `stack_bytes == nullptr` retains callback behavior.

The stack is write-through, not a deferred private copy: byte stores are
committed immediately in host-owned backing, including before faults and at
return/handoff exits. This avoids a fallible exit-time writeback that would
move guest faults to a later instruction and break architectural ordering.
The mapped range may include initialized caller stack slots; it need not be
entirely written by lifted code. The host must reject or disable the opt-in
when it cannot supply these guarantees. Neither opt-in changes the CLI mode.

## Consequences

The opt-ins transfer memory correctness obligations to the embedding host.
Without them, the ADR 0009 callback/guard behavior is unchanged. The lifter
checks access bounds before dereferencing the stack pointer and never reads
outside a file-backed immutable image range. Host callbacks must remain
coherent with direct stack writes, including after an early exit.

`SymbolicTests.cpp` exercises both opt-ins together on the encrypted
PUSH/RET interpreter with no memory callbacks: its image-backed program and
handler table resolve, the final handler returns, and its pushed target is
visible in host-owned stack backing.
