# ADR 0002: Decoder boundary and semantic support

## Status

Accepted. Instruction bytes are decoded by Zydis v4.1.1 (MIT), fetched by CMake `FetchContent` at a pinned commit, behind the repository-owned `Decoder` adapter.

## Decision

Instruction-byte parsing will ultimately be delegated to a mature AMD64 decoder behind the repository-owned `Decoder` adapter. No decoder-library types, enums, allocation rules, or diagnostics will cross that adapter. The adapter will translate decoded facts into the repository model used by lifting and tests.

The boundary will distinguish two independent questions:

1. **Decode validity:** do the bytes form a valid instruction for the configured machine mode?
2. **Semantic support:** can this repository faithfully model and lift that valid instruction and its operands?

Malformed or truncated bytes are decode failures. A valid instruction outside the supported semantic subset is an unsupported-semantics failure. Neither condition may yield a successful lift.

`src/decode/Decoder.cpp` asks Zydis whether the bytes form a valid long-mode instruction, then translates only the repository's supported mnemonics and operand forms into `DecodedInstruction`. Invalid bytes map to truncation or malformed-encoding diagnostics; valid instructions outside the supported subset map to unsupported-opcode, -prefix, -operand-size, or control-flow diagnostics. Hardware-valid encodings are accepted only when they produce an operand form the emitter already supports (for example ignored REX.R/REX.X/VEX.R bits, SETcc and 0F 1F ignoring ModRM.reg, and the SAL /6 alias). LOCK is supported only for the memory operations listed in ADR 0015. MOV moffs A0–A3 supports 8/16/32/64-bit data and an optional GS override backed by the explicit guest GS base (ADR 0016); its offset is always 64-bit. GS also supports scalar register/memory MOV 88–8B with absolute ModRM/SIB addressing and a sign-extended disp32. Address-size overrides, FS, and other GS memory forms remain unsupported. Decoding an opcode does not imply support for every encoding or operand form.

## Rationale

A mature decoder avoids rebuilding the full x86 encoding grammar. Keeping it behind an adapter prevents a third-party API from becoming the project contract. Separating validity from support avoids incorrectly labelling valid programs as malformed and, more importantly, prevents successful decoding from being mistaken for correct semantics.

## Consequences

- Decoder replacement should not require changes to lift-service callers.
- Repository diagnostics must preserve the validity-versus-support distinction.
- Every translated operand and instruction form still needs semantic tests before it is supported.
- Decoder-library upgrades are contained and can be characterized at the adapter boundary.

## Migration evidence

The Zydis adapter replaced the hand-written decoder after a differential run over every decoder-test input, all instructions in a compiled `/O2` corpus, and 2,000,000 biased random 15-byte buffers: every input the hand-written decoder accepted decoded to a field-for-field identical `DecodedInstruction`, and every newly accepted input fell into the categories above.
