#pragma once

#include <compare>
#include <cstdint>
#include <limits>
#include <map>
#include <optional>
#include <variant>
#include <string>
#include <vector>

namespace mergen::v2 {

struct Va {
  std::uint64_t value = 0;

  constexpr explicit Va(std::uint64_t raw = 0) : value(raw) {}
  constexpr auto operator<=>(const Va&) const = default;
};

// Bound direct-graph decoding or automatic path-state exploration, including
// decoded bytes from repeated instruction addresses.
struct LiftLimits {
  std::uint64_t max_instructions = 15000;
  std::uint64_t max_bytes = 150000;
};

// Guarded lifting never computes with a memory value the host did not return
// (ADR 0009). Static lifting (ADR 0013) additionally assumes read-only image
// bytes and same-path stored values stay unchanged, and reads them without a
// callback or mismatch guard so LLVM can fold VM dispatch away.
enum class LiftMode : std::uint8_t {
  Guarded,
  Static,
};

// Callback memory goes through GuestMemoryV1 and faults precisely (ADR 0005).
// Flat memory (ADR 0014) treats guest virtual addresses as host addresses in
// the calling process: lifted code dereferences them directly, never calls a
// memory callback, and never exits with MemoryFault. Host services (CPUID,
// RDTSC, XGETBV) still use GuestMemoryV1.
enum class MemoryModel : std::uint8_t {
  Callback,
  Flat,
};

// GuestCpuStateV1 fields written back at every exit (ADR 0014). Unlisted
// fields keep their entry values, which lets LLVM delete their computation.
struct LiveOutputs {
  std::uint16_t gprs = 0xffff; // Bit N is Gpr N.
  bool rip = true;
  bool rflags = true;
  bool xmm = true;
  bool mxcsr = true;

  [[nodiscard]] constexpr bool all() const noexcept {
    return gprs == 0xffff && rip && rflags && xmm && mxcsr;
  }
};

struct LiftOptions {
  LiftMode mode = LiftMode::Guarded;
  MemoryModel memory = MemoryModel::Callback;
  LiveOutputs live;
  // Continue unknown indirect CALLs through the ABI v9 host callback.
  // With recover_dispatch, eligible witnessed foreign RETs may also invoke it.
  // Without the opt-in, the existing terminal handoff is unchanged.
  bool host_calls = false;
  // Explore non-authoritative VM target witnesses behind runtime equality
  // checks. Unknown targets still hand off; witnesses never fold guest state.
  // A witnessed root RET may execute once before returning code 10.
  bool recover_dispatch = false;
  // Guarded lifts that leave an indirect JMP unresolved, reach a lift limit, or
  // grow far beyond the guest code try recover_dispatch with joined paths;
  // the recovery report records whether that result was used. Clear this to get
  // every such handoff, for example to resolve targets in the host.
  bool retry_recovery = true;
  // Static mode only: also lift the direct graph, which keeps runtime loops,
  // and return it unless it is larger, has unresolved exits, or would read
  // image bytes that specialization resolved (ADR 0013).
  // Guarded mode already keeps loops, so this changes nothing there.
  bool prefer_loops = false;
  // The caller asserts that memory addressed from the entry RSP never overlaps
  // the PE image (ADR 0013). Stores to one then keep known values in the other;
  // Static mode forwards those values without a runtime check. The caller also
  // asserts that addresses within 64 KiB of the entry RSP do not wrap.
  bool stack_outside_image = false;
  // Static flat lifts only: names of writable PE sections that belong to the
  // lifted code alone, such as a protector's VM data (ADR 0013). They hold
  // their file bytes at entry, and nothing reads them, or the stack below the
  // entry RSP, once the lifted code exits. Implies private_stack.
  std::vector<std::string> private_sections;
  // Static flat lifts only: nothing reads the stack below the entry RSP once the
  // lifted code exits, and the code reaches its own stack only through addresses
  // computed from RSP (ADR 0013). Implies stack_outside_image.
  bool private_stack = false;
  // Native-observed destinations, guarded against actual guest targets.
  // An empty profile preserves ordinary lifting and unknown-target handoff.
  std::map<Va, std::vector<Va>> dispatch_targets;
};

// A complete lift covers reachable direct and proven bounded indirect paths
// through their return instructions.
enum class LiftStatus : std::uint8_t {
  Complete,
};

enum class LiftTermination : std::uint8_t {
  Return,
};

enum class Gpr : std::uint8_t {
  Rax = 0,
  Rcx,
  Rdx,
  Rbx,
  Rsp,
  Rbp,
  Rsi,
  Rdi,
  R8,
  R9,
  R10,
  R11,
  R12,
  R13,
  R14,
  R15,
};

enum class RegisterWidth : std::uint8_t {
  Bits8 = 8,
  Bits16 = 16,
  Bits32 = 32,
  Bits64 = 64,
  Bits128 = 128,
};

struct RegisterOperand {
  Gpr reg = Gpr::Rax;
  RegisterWidth width = RegisterWidth::Bits64;
  // Legacy AH/CH/DH/BH encoding; invalid with a REX prefix.
  bool high_byte = false;
};

struct VectorOperand {
  std::uint8_t index = 0; // XMM0..XMM15.
};

struct ImmediateOperand {
  // The value is normalized to the destination width. For sign-extended
  // encodings it already contains the extension required by the instruction.
  // `encoded_bits == 0` marks an implicit constant, such as the count of 1 in
  // the D1 shift/rotate forms.
  std::uint64_t value = 0;
  std::uint8_t encoded_bits = 0;
  bool sign_extended = false;
};

// Guest-virtual effective offset `base + index * scale + displacement`
// (modulo 2^64). RIP-relative operands have no base or index and use the
// address of the next instruction as their base. Absolute GS MOV additionally
// adds the explicit guest GS base to its offset.
struct MemoryOperand {
  std::optional<Gpr> base;
  std::optional<Gpr> index;
  std::uint8_t scale = 1;
  std::int64_t displacement = 0;
  bool rip_relative = false;
  // Access size. Ignored by LEA, which only computes the address.
  RegisterWidth width = RegisterWidth::Bits64;
  // Supported only for absolute scalar MOV; other GS/FS forms remain rejected.
  bool gs_relative = false;
};

using Operand = std::variant<RegisterOperand, ImmediateOperand, MemoryOperand, VectorOperand>;

enum class Opcode : std::uint8_t {
  Nop,
  Mov,
  // Group-1 ALU (flag-setting, two operands).
  Add,
  Or,
  Adc,
  Sbb,
  And,
  Sub,
  Xor,
  Cmp,
  Test,
  // One-operand read-modify-write.
  Not,
  Neg,
  Inc,
  Dec,
  Bswap,
  // Widening multiply/divide of RDX:RAX (EDX:EAX) by the operand. DIV and IDIV
  // raise #DE on a zero divisor or a quotient that does not fit.
  Mul,
  ImulWide,
  Div,
  Idiv,
  // Truncating signed multiply: dst = src1 * src2 (2- or 3-operand forms).
  Imul,
  // Shifts and rotates: dst, count (implicit 1, imm8, or CL).
  Rol,
  Ror,
  Rcl,
  Rcr,
  Shl,
  Shr,
  Sar,
  Xchg,
  // MOVSXD r64, r32.
  Movsxd,
  // LEA reg, mem: the effective address, without a memory access.
  Lea,
  // 16- or 64-bit stack operations through RSP.
  Push,
  Pop,
  // LEAVE: RSP = RBP, then pop RBP through guest memory.
  Leave,
  // 98: CWDE (32-bit operand) / CDQE (64-bit operand).
  Cdqe,
  // 99: CDQ (32-bit operand) / CQO (64-bit operand).
  Cqo,
  // 0F 40..4F: conditional move, in encoding order.
  CmovO,
  CmovNo,
  CmovB,
  CmovAe,
  CmovE,
  CmovNe,
  CmovBe,
  CmovA,
  CmovS,
  CmovNs,
  CmovP,
  CmovNp,
  CmovL,
  CmovGe,
  CmovLe,
  CmovG,
  // F8/F9/F5: clear, set, or complement the carry flag.
  Clc,
  Stc,
  Cmc,
  Movzx,
  Movsx,
  Popcnt,
  Lzcnt,
  Tzcnt,
  Bsf,
  Bsr,
  Shld,
  Shrd,
  Bt,
  Btr,
  Bts,
  Btc,
  Xadd,
  Cmpxchg,
  Andn,
  Pext,
  Pdep,
  Bextr,
  Bzhi,
  Blsi,
  Blsr,
  Blsmsk,
  SetO,
  SetNo,
  SetB,
  SetAe,
  SetE,
  SetNe,
  SetBe,
  SetA,
  SetS,
  SetNs,
  SetP,
  SetNp,
  SetL,
  SetGe,
  SetLe,
  SetG,
  Lahf,
  Sahf,
  Std,
  Cld,
  Cli,
  // INT3 / INT imm8 stop before OS-defined interrupt delivery.
  Int,
  Pushfq,
  Popfq,
  Movs,
  Stos,
  Scas,
  Rdtsc,
  Cpuid,
  Xgetbv,
  Movdqa,
  Movq,
  Movd,
  Punpcklqdq,
  Pand,
  Por,
  Pxor,
  // Unaligned (MOVDQU/MOVUPS) and aligned (MOVAPS) 128-bit moves.
  Movdqu,
  Movaps,
  Movups,
  // 66 0F packed-integer arithmetic, compare, and interleave.
  Paddb,
  Paddd,
  Paddq,
  Psubd,
  Psubq,
  Pmuludq,
  Pcmpgtd,
  Punpcklbw,
  Punpcklwd,
  Punpckldq,
  // Shuffles: dst, src, imm8 order.
  Pshufd,
  Pshuflw,
  // Scalar floating point under MXCSR (ADR 0007): F2/F3 0F 58 ADDSD/ADDSS,
  // F2/F3 0F 5C SUBSD/SUBSS, F2/F3 0F 59 MULSD/MULSS, and F2/F3 0F 2C
  // CVTTSD2SI/CVTTSS2SI r32/r64.
  Addsd,
  Addss,
  Subsd,
  Subss,
  Mulsd,
  Mulss,
  Cvttsd2si,
  Cvttss2si,
  Pause,
  Call,
  IndirectCall,
  Jmp,
  IndirectJmp,
  JccO,
  JccNo,
  JccB,
  JccAe,
  JccE,
  JccNe,
  JccBe,
  JccA,
  JccS,
  JccNs,
  JccP,
  JccNp,
  JccL,
  JccGe,
  JccLe,
  JccG,
  Loop,
  Loope,
  Loopne,
  Ret,
  // Explicit legacy LOCK SUB: memory destination, register or immediate source.
  LockedSub,
  LockedAdd,
  LockedAdc,
  LockedInc,
  LockedDec,
  LockedXadd,
  Ud2,
  Jrcxz,
  Lods,
  Cmps,
  Shlx,
  Shrx,
  Sarx,
  Rorx,
  Mulx,
  Movbe,
  Pandn,
  Movss,
  Movsd,
  Movhps,
  Movlps,
  Movhlps,
  Movlhps,
  Pcmpeqb,
  Pcmpeqw,
  Pcmpeqd,
  Pcmpgtb,
  Pcmpgtw,
  Pmovmskb,
  Movmskps,
  Movmskpd,
  Paddw,
  Psubb,
  Psubw,
  Pmullw,
  Pslldq,
  Psrldq,
  Psllw,
  Pslld,
  Psllq,
  Psrlw,
  Psrld,
  Psrlq,
  Psraw,
  Psrad,
  Punpckhbw,
  Punpckhwd,
  Punpckhdq,
  Punpckhqdq,
  Pmaxub,
  Pminub,
  Pmaxsw,
  Pminsw,
  Shufps,
  Packuswb,
  Packssdw,
  Cvtsi2sd,
  Cvtsi2ss,
  Cvtss2sd,
  Cvtsd2ss,
  Ucomisd,
  Ucomiss,
  Comisd,
  Comiss,
  Minsd,
  Minss,
  Maxsd,
  Maxss,
  Divsd,
  Divss,
  Sqrtsd,
  Sqrtss,
};

enum class FlowKind : std::uint8_t {
  Fallthrough,
  DirectBranch,
  IndirectBranch,
  ConditionalBranch,
  Call,
  IndirectCall,
  Return,
  Interrupt,
};

struct DecodedInstruction {
  Va address;
  std::uint8_t length = 0;
  Opcode opcode = Opcode::Nop;
  FlowKind flow = FlowKind::Fallthrough;
  // Static target of a relative branch/call, when known at decode time.
  // Indirect control flow carries its r/m64 target in operands instead.
  std::optional<Va> target;
  // F3/F2 repeat semantics on string instructions.
  enum class Repeat : std::uint8_t { None, Rep, Repne } repeat = Repeat::None;
  // PUSH immediate has no register operand from which to infer the stack width.
  RegisterWidth stack_width = RegisterWidth::Bits64;
  std::vector<Operand> operands;
};

} // namespace mergen::v2
