# ADR 0007: MXCSR state and scalar floating point

Status: Accepted. Originally extended the ABI in ADR 0005 to
`kLiftAbiVersion == 3`; ADR 0009 advanced the exit-code contract to version 4,
and ADR 0010 advances it to version 5 without changing the CPU-state record
layout.

## Decision

`GuestCpuStateV1` appends the architectural MXCSR at offset 400 as a
`uint32_t`, followed by a reserved `uint32_t` that callers zero. The record
grows from 400 to 408 bytes; every earlier offset is unchanged. Hosts start
guest code from the architectural default `0x1F80` unless they model another
state: all exceptions masked, round to nearest, DAZ and FTZ clear. A
zero-initialized MXCSR unmasks every exception.

Lifted `ADDSD`, `ADDSS`, `SUBSD`, `SUBSS`, `MULSD`, `MULSS`,
`CVTTSD2SI`, `CVTTSS2SI`, `CVTSI2SS`, `CVTSI2SD`, `CVTSS2SD`, `CVTSD2SS`,
`COMISS`, `COMISD`, `UCOMISS`, `UCOMISD`, `MINSS`, `MINSD`, `MAXSS`, and
`MAXSD`, `DIVSS`, `DIVSD`, `SQRTSS`, and `SQRTSD` use the guest MXCSR.
Integer conversions accept 32- and 64-bit
integer operands:

- The rounding control (bits 13-14), DAZ (bit 6), and FTZ (bit 15) select the
  result. Exception flags (bits 0-5) are sticky and OR-ed into MXCSR.
- For scalar arithmetic, invalid and denormal-operand conditions are detected
  before computation. A NaN source is returned quieted, first operand first;
  an invalid operation without a NaN source returns the default negative QNaN.
  `CVTTSD2SI` and `CVTTSS2SI` return the integer indefinite value for NaN or
  out-of-range sources; conversions apply DAZ but do not raise the
  denormal-operand exception. Widening and narrowing floating-point conversions
  recognize denormal operands, and preserve the NaN sign and available payload.
  Scalar compares set ZF/PF/CF from the relation and clear OF/SF/AF. Scalar
  minimum and maximum select the second operand for unordered or equal inputs.
- Overflow, underflow (tininess after rounding with an unbounded exponent),
  and precision are detected after computation. With underflow masked, the
  underflow flag requires an inexact tiny result, and FTZ replaces a tiny
  result by a signed zero, setting underflow and precision.
- An unmasked exception exits with `SimdFloatingPointException` (value 8).
  `state.rip` is the faulting instruction, the destination and all other
  state are unchanged, and MXCSR contains the flags the instruction raised.
  An unmasked overflow or underflow reports precision only when rounding with
  an unbounded exponent is inexact.

The emitted IR uses LLVM's round-to-nearest floating-point operations and
derives directed rounding and flags from exact error terms or integer
significand comparisons. It uses no target intrinsics. It therefore requires
the host to run lifted
code in LLVM's default floating-point environment: round to nearest with FTZ
and DAZ clear. Host exception masks and flags are neither read nor changed.

Other scalar and packed floating-point instructions remain unsupported and
fail closed until each has the same native differential coverage.

## Evidence

The semantic tests compare every pair from sets of special and random operands
with the host CPU under all four rounding modes with and without DAZ/FTZ,
with each exception individually unmasked (trapping natively through a vectored
exception handler), and with pre-set sticky flags across all pairs from the
special and random operand sets, plus memory sources.

## Rationale

Appending the field preserves every established offset. Deriving the rounding
and flags inside target-independent IR keeps lifted output analyzable and
avoids executing host MXCSR instructions, while the native differential tests
pin the architectural corner cases that a plain LLVM floating-point operation
would silently get wrong.
