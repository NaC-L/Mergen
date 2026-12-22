#pragma once

#include <cstddef>
#include <cstdint>

namespace mergen::v2 {

// Versioned C-compatible ABI between lifted code and its host (ADR 0005).
// Lifted entry points have the signature:
//   std::uint32_t lifted(GuestCpuStateV1* state, const GuestMemoryV1* memory);
// and return a LiftExitCode value.
// ABI version 5 added runtime handoff for RET targets outside the shadow
// stack (ADR 0010); version 6 adds handoff for unbounded indirect JMP/CALL
// targets (ADR 0011); version 7 adds opt-in trusted image and directly mapped
// private stack memory (ADR 0012); version 8 appends the explicit guest GS
// base used by MOV moffs (ADR 0016); version 9 appends opt-in host-call
// continuation and adds pre-instruction interrupt handoff (ADR 0011/0015).
inline constexpr std::uint32_t kLiftAbiVersion = 9;

struct GuestCpuStateV1 {
  // Indexed by Gpr: RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8-R15.
  std::uint64_t gpr[16];
  std::uint64_t rip;
  // Architectural RFLAGS image. Lifted code updates CF, PF, AF, ZF, SF, and OF
  // where x86-64 defines them and preserves all other bits (ADR 0005).
  std::uint64_t rflags;
  // Architectural XMM0-XMM15 contents in little-endian byte order.
  std::uint8_t xmm[16][16];
  // Architectural MXCSR (ADR 0007). Hosts normally start from 0x1F80: all
  // exceptions masked, round to nearest, DAZ and FTZ clear. Lifted scalar
  // floating-point instructions read its control bits and set its flags.
  std::uint32_t mxcsr;
  std::uint32_t reserved;
  // Guest architectural GS base, unchanged during a lifted invocation. This
  // is supplied by the host; it never selects the host thread's implicit GS.
  std::uint64_t gs_base;
};

static_assert(offsetof(GuestCpuStateV1, gpr) == 0);
static_assert(offsetof(GuestCpuStateV1, rip) == 128);
static_assert(offsetof(GuestCpuStateV1, rflags) == 136);
static_assert(offsetof(GuestCpuStateV1, xmm) == 144);
static_assert(offsetof(GuestCpuStateV1, mxcsr) == 400);
static_assert(offsetof(GuestCpuStateV1, gs_base) == 408);
static_assert(sizeof(GuestCpuStateV1) == 416);
static_assert(alignof(GuestCpuStateV1) == 8);

// Status returned by memory callbacks. Zero succeeds; any nonzero value fails
// the instruction without publishing partial architectural effects.
enum class GuestMemoryStatus : std::uint32_t {
  Ok = 0,
  Fault = 1,
};

enum class GuestAtomicMemoryOperation : std::uint32_t {
  Exchange = 0,
  Add = 1,
  CompareExchange = 2,
  BitSet = 3,
  BitReset = 4,
  BitComplement = 5,
};

// A declined host call leaves the supplied frame and guest memory untouched.
// Completed means the host executed from frame.rip and published where it
// stopped; lifting continues only when RIP equals the CALL continuation.
enum class GuestHostCallStatus : std::uint32_t {
  Completed = 0,
  Declined = 1,
};

// Host-supplied guest services (ADR 0005). Addresses are guest virtual
// addresses. Scalar sizes are 1, 2, 4, or 8 bytes. Extended callback pointers
// may be null; lifted code must then fail closed rather than split a transaction
// or fabricate host information.
struct GuestMemoryV1 {
  void* context;
  std::uint32_t (*read)(void* context, std::uint64_t address, std::uint32_t size,
                        std::uint64_t* value);
  std::uint32_t (*write)(void* context, std::uint64_t address, std::uint32_t size,
                         std::uint64_t value);
  std::uint32_t (*read128)(void* context, std::uint64_t address, std::uint8_t* value);
  std::uint32_t (*write128)(void* context, std::uint64_t address,
                            const std::uint8_t* value);
  // One indivisible, sequentially consistent guest-memory transaction. A
  // mismatch succeeds and returns the old value without modifying memory;
  // a fault modifies no memory and publishes no old value. LOCK CMPXCHG uses
  // CompareExchange here, never a read/write pair or private stack shortcut.
  std::uint32_t (*atomic_rmw)(void* context, std::uint64_t address, std::uint32_t size,
                              GuestAtomicMemoryOperation operation, std::uint64_t operand,
                              std::uint64_t expected, std::uint64_t* old_value);
  std::uint32_t (*cpuid)(void* context, std::uint32_t leaf, std::uint32_t subleaf,
                         std::uint32_t* eax, std::uint32_t* ebx, std::uint32_t* ecx,
                         std::uint32_t* edx);
  std::uint32_t (*rdtsc)(void* context, std::uint64_t* value);
  std::uint32_t (*xgetbv)(void* context, std::uint32_t index, std::uint64_t* value);
  // ABI v7 opt-ins. When trusted_image is nonzero, the host guarantees that
  // readable, non-writable file-backed image bytes equal the lifting input and
  // can be read without faults for this call.
  // stack_bytes is the host's live backing for [stack_base, stack_base+stack_size);
  // callbacks must observe the same bytes. A null pointer disables this path.
  std::uint32_t trusted_image = 0;
  std::uint8_t* stack_bytes = nullptr;
  std::uint64_t stack_base = 0;
  std::uint64_t stack_size = 0;
  // ABI v9, used only with LiftOptions::host_calls. Called after the target
  // read and CALL push have committed. The frame is temporary and may not
  // escape; gs_base is immutable and host edits to it are not copied back.
  // Reserved is not architectural state; host edits to it are also ignored.
  // Return normally (no unwinding); any nonzero status declines without
  // effects. On Completed, all CPU/memory effects are committed, even if RIP
  // is not the continuation. The host owns executing the callee's RET.
  std::uint32_t (*host_call)(void* context, GuestCpuStateV1* frame) = nullptr;
};

static_assert(offsetof(GuestMemoryV1, context) == 0);
static_assert(offsetof(GuestMemoryV1, read) == 8);
static_assert(offsetof(GuestMemoryV1, write) == 16);
static_assert(offsetof(GuestMemoryV1, read128) == 24);
static_assert(offsetof(GuestMemoryV1, write128) == 32);
static_assert(offsetof(GuestMemoryV1, atomic_rmw) == 40);
static_assert(offsetof(GuestMemoryV1, cpuid) == 48);
static_assert(offsetof(GuestMemoryV1, rdtsc) == 56);
static_assert(offsetof(GuestMemoryV1, xgetbv) == 64);
static_assert(offsetof(GuestMemoryV1, trusted_image) == 72);
static_assert(offsetof(GuestMemoryV1, stack_bytes) == 80);
static_assert(offsetof(GuestMemoryV1, stack_base) == 88);
static_assert(offsetof(GuestMemoryV1, stack_size) == 96);
static_assert(offsetof(GuestMemoryV1, host_call) == 104);
static_assert(sizeof(GuestMemoryV1) == 112);

enum class LiftExitCode : std::uint32_t {
  // Ordinary top-level RET stops before executing; state.rip holds the RET VA.
  // In recover_dispatch, a guarded candidate RET may execute and return 10.
  // Explicit dispatch profiles execute every RET, including the root, instead.
  ReturnPending = 1,
  // A memory callback reported a fault. state.rip holds the faulting
  // instruction's VA; state reflects every earlier instruction and none of the
  // faulting one, which also performed no successful memory write.
  MemoryFault = 2,
  // DIV/IDIV raised #DE. State is as for MemoryFault.
  DivideError = 3,
  // A direct CALL exceeded the lift's bounded shadow return stack.
  CallDepthExceeded = 4,
  // A RET address did not match the top of the shadow return stack.
  ReturnAddressMismatch = 5,
  // An optional host-system callback was absent or rejected the operation.
  HostUnavailable = 6,
  // The instruction is privileged under the ABI's CPL3-only execution model.
  PrivilegedInstruction = 7,
  // An unmasked SIMD floating-point exception raised #XM. MXCSR holds the
  // exception flags the instruction set; otherwise state is as for
  // MemoryFault and the destination is unchanged.
  SimdFloatingPointException = 8,
  // A callback read disagreed with the lifting-time memory assumption.
  SpeculationMismatch = 9,
  // RET executed to a runtime target outside the shadow stack; state.rip is the
  // target and RSP has been advanced. The host resumes at state.rip.
  // Profile-mode RET misses use the same executed-RET boundary.
  ReturnTargetPending = 10,
  // An indirect JMP/CALL whose target set the lift could not bound was
  // executed: its target read and, for CALL, the return-address push are
  // committed, and state.rip is the runtime target. The host resumes there.
  // Under host_calls, also used when the host declines or stops somewhere
  // other than the continuation; committed effects are never replayed.
  // In profile mode, also covers an unlisted conditional successor: RIP and
  // any LOOP-family RCX decrement are committed. No host callback is invoked.
  IndirectTargetPending = 11,
  // INT3 / INT imm8 have not executed. RIP identifies the interrupt opcode;
  // the host performs delivery, with all prior instruction effects committed.
  InterruptPending = 12,
  // UD2 raises #UD before execution. RIP identifies UD2 and earlier effects
  // are committed.
  InvalidInstruction = 13,
};

} // namespace mergen::v2
