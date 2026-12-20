# ADR 0003: Guest memory uses explicit callbacks

## Status

Accepted for architectural direction; the current versioned callback ABI is
specified by ADR 0005. ADR 0006 records the earlier read/write-only ABI.

## Decision

Lifted memory operations address guest memory by guest virtual address and use
repository-defined read, write, and atomic callbacks supplied by the host. The callback
contract carries an opaque host context, access direction, guest address, byte
width, and an explicit success or fault result (ADR 0005).

Lifted IR must not convert a guest virtual address into a host pointer and dereference it. It must not assume that guest and host address spaces, permissions, alignment, or page boundaries coincide. PE image access during lifting and guest memory access during execution are separate contracts.

The original M0 subset supported no memory operands. The current ABI supplies
scalar, 128-bit, and indivisible atomic callbacks; this decision continues to
prohibit direct host dereferences of guest addresses.

## Rationale

Direct guest-address dereferences are unsound for emulation, analysis, sandboxing, sparse mappings, and cross-process execution. Callbacks make translation and access failure explicit, let the host enforce mapping and permissions, and keep generated IR independent of a particular memory backend.

## Consequences

- Memory access can fail and must lead to an explicit runtime termination outcome rather than undefined host behavior.
- Access width and guest-address arithmetic must be checked before invoking a callback.
- Endianness and architectural load/store semantics remain the lifter's responsibility.
- Hosts may implement callbacks with contiguous memory, paging, instrumentation, or another backend without changing lifted code.
- Callback ABI details must be versioned alongside the lift ABI.

## Deferred scope

Volatile-access policy, cross-callback concurrency, permissions, page-crossing
behavior, memory-mapped I/O, self-modifying code, caching, and performance
optimizations remain host responsibilities or deferred. Atomic memory `XCHG`,
`XADD`, `CMPXCHG`, and bit operations use the indivisible callback in ADR 0005.
