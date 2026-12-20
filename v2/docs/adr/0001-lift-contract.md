# ADR 0001: Raw CPU-state and termination IR ABI direction

## Status

Accepted architectural direction; the raw state, versioned ABI, and termination codes are now specified by ADR 0005.

## Decision

Future executable lifted IR will use a repository-owned, C-compatible ABI built from fixed-width integers and opaque pointers. Lifted entry points will receive a pointer to an explicitly laid-out raw guest CPU-state record rather than host-language classes or one host argument per guest register. Guest architectural state will be read from and written to that record at documented offsets.

Normal exits from lifted code will produce an explicit termination outcome. The outcome will identify why execution stopped and carry only the data required for the host to resume or dispatch execution, such as the relevant guest address. It will not encode termination implicitly through a host return address, exception, diagnostic string, or process exit.

ABI layout and termination values will be versioned repository contracts. IR generation will target those contracts through repository code rather than copying host compiler layouts.

The original M0 implementation returned textual `raw_ir` for a straight-line subset. Current IR still returns text from the lift service, but it also exposes an executable state-and-host-service ABI; ADR 0005 is authoritative for its layout and exit codes.

## Rationale

A raw state record keeps the IR boundary independent of C++ name mangling, object layout, and an ever-growing parameter list. Explicit termination makes control transfer inspectable and testable, and leaves the host—not generated code—in charge of policy. Fixed-width, versioned fields make ABI changes deliberate.

## Consequences

- Adding architectural state requires a reviewed layout/version change.
- Generated code must preserve the defined state and termination layouts exactly.
- Host integration must decode termination outcomes explicitly.
- Semantic tests execute the emitted textual IR through LLVM ORC under the current ABI.
- Diagnostics about lifting and runtime termination remain distinct concepts.

## Deferred scope

Executable-code loading outside the test harness, an external dispatcher, and state migration between ABI versions remain deferred. Concrete state layout, status flags, XMM state, and termination codes are implemented in ADR 0005.
