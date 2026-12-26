// Executes lifted IR through LLVM ORC and compares the resulting guest state
// with hand-computed vectors and, on x86-64 hosts, with the host CPU executing
// the same instruction bytes.

#include "mergen/v2/CpuStateAbi.hpp"
#include "mergen/v2/IrEmitter.hpp"
#include "mergen/v2/LiftService.hpp"

#include "support/PeFixtureBuilder.hpp"
#include "support/TestJit.hpp"
#include "support/TestSupport.hpp"

#include <llvm/AsmParser/Parser.h>
#include <llvm/ExecutionEngine/Orc/LLJIT.h>
#include <llvm/ExecutionEngine/Orc/ThreadSafeModule.h>
#include <llvm/IR/LLVMContext.h>
#include <llvm/IR/Module.h>
#include <llvm/Support/SourceMgr.h>
#include <llvm/Support/TargetSelect.h>
#include <llvm/Support/raw_ostream.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#if defined(_M_X64) || defined(__x86_64__)
#define MERGEN_V2_NATIVE_ORACLE 1
#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <sys/mman.h>
#endif
#endif

namespace {

using mergen::v2::GuestAtomicMemoryOperation;
using mergen::v2::GuestCpuStateV1;
using mergen::v2::DecodedInstruction;
using mergen::v2::DiagnosticCode;
using mergen::v2::DiagnosticStage;
using mergen::v2::FlowKind;
using mergen::v2::Gpr;
using mergen::v2::ImmediateOperand;
using mergen::v2::IrEmitter;
using mergen::v2::MemoryOperand;
using mergen::v2::Opcode;
using mergen::v2::Operand;
using mergen::v2::RegisterOperand;
using mergen::v2::RegisterWidth;
using mergen::v2::VectorOperand;
using mergen::v2::GuestMemoryV1;
using mergen::v2::LiftExitCode;
using mergen::v2::LiftRequest;
using mergen::v2::LiftService;
using mergen::v2::Va;
using namespace mergen::v2::tests::support;

using Bytes = std::vector<std::uint8_t>;

constexpr std::uint64_t kCarry = 1ULL << 0;
constexpr std::uint64_t kParity = 1ULL << 2;
constexpr std::uint64_t kAdjust = 1ULL << 4;
constexpr std::uint64_t kZero = 1ULL << 6;
constexpr std::uint64_t kSign = 1ULL << 7;
constexpr std::uint64_t kOverflow = 1ULL << 11;
constexpr std::uint64_t kStatusMask = kCarry | kParity | kAdjust | kZero | kSign | kOverflow;
// Architecturally reserved bit 1 always reads as one on hardware.
constexpr std::uint64_t kReservedOne = 1ULL << 1;

enum Alu : std::uint8_t { Add, Or, Adc, Sbb, And, Sub, Xor, Cmp };
constexpr std::array<const char*, 8> kAluNames = {"add", "or",  "adc", "sbb",
                                                  "and", "sub", "xor", "cmp"};

bool isLogical(std::uint8_t operation) {
  return operation == Or || operation == And || operation == Xor;
}

// --- Instruction encoders -------------------------------------------------

void appendImm32(Bytes& bytes, std::uint32_t value) {
  for (int index = 0; index < 4; ++index) {
    bytes.push_back(static_cast<std::uint8_t>(value >> (index * 8)));
  }
}

Bytes movImm64(std::uint8_t reg, std::uint64_t value) {
  Bytes bytes = {static_cast<std::uint8_t>(0x48 | (reg >= 8 ? 1 : 0)),
                 static_cast<std::uint8_t>(0xb8 + (reg & 7))};
  for (int index = 0; index < 8; ++index) {
    bytes.push_back(static_cast<std::uint8_t>(value >> (index * 8)));
  }
  return bytes;
}

Bytes groupImm32(std::uint8_t operation, std::uint8_t reg, bool wide, std::uint32_t imm) {
  Bytes bytes;
  const std::uint8_t rex = static_cast<std::uint8_t>((wide ? 0x48 : 0x40) | (reg >= 8 ? 1 : 0));
  if (rex != 0x40) {
    bytes.push_back(rex);
  }
  bytes.push_back(0x81);
  bytes.push_back(static_cast<std::uint8_t>(0xc0 | (operation << 3) | (reg & 7)));
  appendImm32(bytes, imm);
  return bytes;
}

Bytes groupImm8(std::uint8_t operation, std::uint8_t reg, bool wide, std::uint8_t imm) {
  Bytes bytes;
  const std::uint8_t rex = static_cast<std::uint8_t>((wide ? 0x48 : 0x40) | (reg >= 8 ? 1 : 0));
  if (rex != 0x40) {
    bytes.push_back(rex);
  }
  bytes.push_back(0x83);
  bytes.push_back(static_cast<std::uint8_t>(0xc0 | (operation << 3) | (reg & 7)));
  bytes.push_back(imm);
  return bytes;
}

Bytes accumulatorImm32(std::uint8_t operation, bool wide, std::uint32_t imm) {
  Bytes bytes;
  if (wide) {
    bytes.push_back(0x48);
  }
  bytes.push_back(static_cast<std::uint8_t>((operation << 3) | 0x05));
  appendImm32(bytes, imm);
  return bytes;
}

// Register-direct ModRM encoding: `opcode /r` with ModRM.reg and ModRM.rm.
Bytes registerForm(std::uint8_t opcode, std::uint8_t reg_field, std::uint8_t rm_field,
                   bool wide) {
  Bytes bytes;
  const std::uint8_t rex = static_cast<std::uint8_t>(
      (wide ? 0x48 : 0x40) | (reg_field >= 8 ? 4 : 0) | (rm_field >= 8 ? 1 : 0));
  if (rex != 0x40) {
    bytes.push_back(rex);
  }
  bytes.push_back(opcode);
  bytes.push_back(static_cast<std::uint8_t>(0xc0 | ((reg_field & 7) << 3) | (rm_field & 7)));
  return bytes;
}

// ALU dst, src using the x1 (r/m, reg) or x3 (reg, r/m) encoding.
Bytes aluRegisters(std::uint8_t operation, std::uint8_t dst, std::uint8_t src, bool wide,
                   bool reg_is_destination) {
  const auto opcode = static_cast<std::uint8_t>((operation << 3) | (reg_is_destination ? 3 : 1));
  return reg_is_destination ? registerForm(opcode, dst, src, wide)
                            : registerForm(opcode, src, dst, wide);
}

Bytes movRegisters(std::uint8_t dst, std::uint8_t src, bool wide, bool reg_is_destination) {
  return reg_is_destination ? registerForm(0x8b, dst, src, wide)
                            : registerForm(0x89, src, dst, wide);
}

Bytes testImm32(std::uint8_t reg, bool wide, std::uint32_t imm) {
  Bytes bytes = registerForm(0xf7, 0, reg, wide);
  appendImm32(bytes, imm);
  return bytes;
}

Bytes testAccumulatorImm32(bool wide, std::uint32_t imm) {
  Bytes bytes;
  if (wide) {
    bytes.push_back(0x48);
  }
  bytes.push_back(0xa9);
  appendImm32(bytes, imm);
  return bytes;
}

// REX + 0F <second> + ModRM register-direct.
Bytes twoByteForm(std::uint8_t second, std::uint8_t reg_field, std::uint8_t rm_field,
                  bool wide) {
  Bytes bytes = registerForm(0x0f, reg_field, rm_field, wide);
  bytes.insert(bytes.end() - 1, second);
  return bytes;
}

// REX (W, B) + base+reg short form, e.g. BSWAP (0F C8+r) or XCHG (90+r).
Bytes shortForm(Bytes opcode, std::uint8_t reg, bool wide) {
  Bytes bytes;
  const std::uint8_t rex =
      static_cast<std::uint8_t>((wide ? 0x48 : 0x40) | (reg >= 8 ? 1 : 0));
  if (rex != 0x40) {
    bytes.push_back(rex);
  }
  opcode.back() = static_cast<std::uint8_t>(opcode.back() + (reg & 7));
  bytes.insert(bytes.end(), opcode.begin(), opcode.end());
  return bytes;
}

Bytes withImm8(Bytes bytes, std::uint8_t imm) {
  bytes.push_back(imm);
  return bytes;
}

Bytes withImm32(Bytes bytes, std::uint32_t imm) {
  appendImm32(bytes, imm);
  return bytes;
}

Bytes accumulatorForm(std::uint8_t opcode, bool wide) {
  return wide ? Bytes{0x48, opcode} : Bytes{opcode};
}

// --- Guest memory ---------------------------------------------------------

// Guest memory backed by `bytes` at guest address `base`. Accesses outside
// the window fault, as do writes overlapping [read_only_begin, read_only_end).
struct TestMemory {
  std::uint64_t base = 0;
  Bytes bytes;
  std::uint64_t read_only_begin = 0;
  std::uint64_t read_only_end = 0;
  bool bad_size = false;
  bool bad_atomic_operation = false;
  std::uint32_t reads = 0;
  std::uint32_t writes = 0;
  std::uint32_t atomic_rmws = 0;
  bool cpuid_available = false;
  bool rdtsc_available = false;
  bool xgetbv_available = false;
  std::array<std::uint32_t, 4> cpuid_value{};
  std::uint64_t rdtsc_value = 0;
  std::uint32_t xgetbv_index = 0;
  std::uint64_t xgetbv_value = 0;

  [[nodiscard]] bool contains(std::uint64_t address, std::uint32_t size) const {
    return address >= base && size <= bytes.size() && address - base <= bytes.size() - size;
  }

  [[nodiscard]] bool writable(std::uint64_t address, std::uint32_t size) const {
    return contains(address, size) &&
           !(address < read_only_end && address + size > read_only_begin);
  }

  static std::uint32_t read(void* context, std::uint64_t address, std::uint32_t size,
                            std::uint64_t* value) {
    auto* const self = static_cast<TestMemory*>(context);
    ++self->reads;
    self->bad_size |= size != 1 && size != 2 && size != 4 && size != 8;
    if (!self->contains(address, size)) {
      return 1;
    }
    std::uint64_t result = 0;
    std::memcpy(&result, self->bytes.data() + (address - self->base), size);
    *value = result;
    return 0;
  }

  static std::uint32_t write(void* context, std::uint64_t address, std::uint32_t size,
                             std::uint64_t value) {
    auto* const self = static_cast<TestMemory*>(context);
    ++self->writes;
    self->bad_size |= size != 1 && size != 2 && size != 4 && size != 8;
    if (!self->writable(address, size)) {
      return 1;
    }
    std::memcpy(self->bytes.data() + (address - self->base), &value, size);
    return 0;
  }

  static std::uint32_t read128(void* context, std::uint64_t address, std::uint8_t* value) {
    auto* const self = static_cast<TestMemory*>(context);
    ++self->reads;
    if (!self->contains(address, 16)) {
      return 1;
    }
    std::memcpy(value, self->bytes.data() + (address - self->base), 16);
    return 0;
  }

  static std::uint32_t write128(void* context, std::uint64_t address,
                                const std::uint8_t* value) {
    auto* const self = static_cast<TestMemory*>(context);
    ++self->writes;
    if (!self->writable(address, 16)) {
      return 1;
    }
    std::memcpy(self->bytes.data() + (address - self->base), value, 16);
    return 0;
  }

  static std::uint32_t atomicRmw(void* context, std::uint64_t address, std::uint32_t size,
                                 GuestAtomicMemoryOperation operation, std::uint64_t operand,
                                 std::uint64_t expected, std::uint64_t* old_value) {
    auto* const self = static_cast<TestMemory*>(context);
    ++self->atomic_rmws;
    const bool valid_size = size == 1 || size == 2 || size == 4 || size == 8;
    self->bad_size |= !valid_size;
    if (!valid_size || !self->writable(address, size)) {
      return 1;
    }

    std::uint64_t old = 0;
    std::memcpy(&old, self->bytes.data() + (address - self->base), size);
    const std::uint64_t mask = size == 8 ? ~0ULL : (1ULL << (size * 8)) - 1;
    old &= mask;
    operand &= mask;
    expected &= mask;

    std::uint64_t replacement = old;
    bool write = true;
    switch (operation) {
    case GuestAtomicMemoryOperation::Exchange:
      replacement = operand;
      break;
    case GuestAtomicMemoryOperation::Add:
      replacement = (old + operand) & mask;
      break;
    case GuestAtomicMemoryOperation::CompareExchange:
      write = old == expected;
      replacement = operand;
      break;
    case GuestAtomicMemoryOperation::BitSet:
    case GuestAtomicMemoryOperation::BitReset:
    case GuestAtomicMemoryOperation::BitComplement: {
      const std::uint64_t bit = 1ULL << (operand % (size * 8));
      if (operation == GuestAtomicMemoryOperation::BitSet) {
        replacement = old | bit;
      } else if (operation == GuestAtomicMemoryOperation::BitReset) {
        replacement = old & ~bit;
      } else {
        replacement = old ^ bit;
      }
      break;
    }
    default:
      self->bad_atomic_operation = true;
      return 1;
    }

    *old_value = old;
    if (write) {
      std::memcpy(self->bytes.data() + (address - self->base), &replacement, size);
    }
    return 0;
  }

  static std::uint32_t cpuid(void* context, std::uint32_t, std::uint32_t,
                             std::uint32_t* eax, std::uint32_t* ebx, std::uint32_t* ecx,
                             std::uint32_t* edx) {
    const auto* const self = static_cast<TestMemory*>(context);
    *eax = self->cpuid_value[0];
    *ebx = self->cpuid_value[1];
    *ecx = self->cpuid_value[2];
    *edx = self->cpuid_value[3];
    return 0;
  }

  static std::uint32_t rdtsc(void* context, std::uint64_t* value) {
    const auto* const self = static_cast<TestMemory*>(context);
    *value = self->rdtsc_value;
    return 0;
  }

  static std::uint32_t xgetbv(void* context, std::uint32_t index, std::uint64_t* value) {
    const auto* const self = static_cast<TestMemory*>(context);
    if (index != self->xgetbv_index) {
      return 1;
    }
    *value = self->xgetbv_value;
    return 0;
  }
};

// --- Lifted execution -----------------------------------------------------

class LiftedRunner {
public:
  LiftedRunner() {
    llvm::InitializeNativeTarget();
    llvm::InitializeNativeTargetAsmPrinter();
  }

  // Lifted `code` + RET at kEntryVa, JIT-compiled once and runnable many times.
  struct Compiled {
    std::unique_ptr<llvm::orc::LLJIT> jit;
    std::uint32_t (*function)(GuestCpuStateV1*, const GuestMemoryV1*) = nullptr;
  };

  std::optional<Compiled> compile(
      const Bytes& code, std::string& error,
      mergen::v2::MemoryModel memory_model = mergen::v2::MemoryModel::Callback) const {
    Bytes image_code = code;
    image_code.push_back(0xc3);
    LiftService service;
    LiftRequest request{makePe(image_code), Va{kEntryVa}};
    request.options.memory = memory_model;
    auto lifted = service.lift(std::move(request));
    if (!lifted) {
      error = "lift failed: " + lifted.error().message;
      return std::nullopt;
    }

    auto context = std::make_unique<llvm::LLVMContext>();
    llvm::SMDiagnostic parse_error;
    std::unique_ptr<llvm::Module> module =
        llvm::parseAssemblyString(lifted.value().optimized_ir, parse_error, *context);
    if (!module) {
      error = "IR parse failed: " + parse_error.getMessage().str();
      return std::nullopt;
    }

    auto jit = mergen::v2::test::createTestJit();
    if (!jit) {
      error = "JIT creation failed: " + llvm::toString(jit.takeError());
      return std::nullopt;
    }
    if (auto added = (*jit)->addIRModule(
            llvm::orc::ThreadSafeModule(std::move(module), std::move(context)))) {
      error = "JIT add failed: " + llvm::toString(std::move(added));
      return std::nullopt;
    }
    auto symbol = (*jit)->lookup("lifted");
    if (!symbol) {
      error = "JIT lookup failed: " + llvm::toString(symbol.takeError());
      return std::nullopt;
    }
    Compiled compiled;
    compiled.function =
        symbol->toPtr<std::uint32_t (*)(GuestCpuStateV1*, const GuestMemoryV1*)>();
    compiled.jit = std::move(*jit);
    return compiled;
  }

  // Executes compiled code on `state` and `memory` (an empty, always-faulting
  // window when null).
  std::optional<std::uint32_t> execute(const Compiled& compiled, GuestCpuStateV1& state,
                                       std::string& error,
                                       TestMemory* memory = nullptr) const {
    TestMemory empty;
    TestMemory* const target = memory != nullptr ? memory : &empty;
    const GuestMemoryV1 table{
        target,
        &TestMemory::read,
        &TestMemory::write,
        &TestMemory::read128,
        &TestMemory::write128,
        &TestMemory::atomicRmw,
        target->cpuid_available ? &TestMemory::cpuid : nullptr,
        target->rdtsc_available ? &TestMemory::rdtsc : nullptr,
        target->xgetbv_available ? &TestMemory::xgetbv : nullptr,
    };
    const std::uint32_t exit = compiled.function(&state, &table);
    if (target->bad_size || target->bad_atomic_operation) {
      error = target->bad_size ? "memory callback received an invalid scalar size"
                               : "atomic callback received an invalid operation";
      return std::nullopt;
    }
    return exit;
  }

  // Lifts, compiles, and executes `code` once.
  std::optional<std::uint32_t> run(const Bytes& code, GuestCpuStateV1& state,
                                   std::string& error, TestMemory* memory = nullptr) const {
    auto compiled = compile(code, error);
    if (!compiled) {
      return std::nullopt;
    }
    return execute(*compiled, state, error, memory);
  }
};

GuestCpuStateV1 makeState(std::uint8_t reg, std::uint64_t value, std::uint64_t flags) {
  GuestCpuStateV1 state{};
  for (std::size_t index = 0; index < 16; ++index) {
    state.gpr[index] = 0x1111111111111111ULL * (index + 1);
  }
  state.gpr[reg] = value;
  state.rip = 0xdeadbeef;
  state.rflags = flags;
  state.mxcsr = 0x1f80;
  return state;
}

// --- Native oracle --------------------------------------------------------

#ifdef MERGEN_V2_NATIVE_ORACLE
class NativeRunner {
public:
  NativeRunner() {
#if defined(_WIN32)
    memory_ = static_cast<std::uint8_t*>(VirtualAlloc(
        nullptr, kSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
#else
    void* const mapped = mmap(nullptr, kSize, PROT_READ | PROT_WRITE | PROT_EXEC,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memory_ = mapped == MAP_FAILED ? nullptr : static_cast<std::uint8_t*>(mapped);
#endif
  }
  ~NativeRunner() {
    if (memory_ != nullptr) {
#if defined(_WIN32)
      VirtualFree(memory_, 0, MEM_RELEASE);
#else
      munmap(memory_, kSize);
#endif
    }
  }
  NativeRunner(const NativeRunner&) = delete;
  NativeRunner& operator=(const NativeRunner&) = delete;

  [[nodiscard]] bool available() const { return memory_ != nullptr; }

  // Guest-visible data page. Native code addresses it directly; lifted code
  // reaches a copy at the same numeric guest addresses through TestMemory.
  [[nodiscard]] std::uint8_t* data() const { return memory_ + kCodeSize; }
  static constexpr std::size_t kDataSize = 4096;

  // Executes `code` on the host CPU with `registers` and RFLAGS loaded from
  // `state`, then writes them back. RBX must not be listed. Listing RSP runs
  // the code on the guest stack. All callee-saved registers of both host ABIs
  // and the host flags are preserved around the code.
  bool run(const Bytes& code, const std::vector<std::uint8_t>& registers,
           GuestCpuStateV1& state,
           const std::vector<std::uint8_t>& xmm_registers = {}) const {
    const auto transfer = [](Bytes& thunk, std::uint8_t opcode, std::uint8_t reg) {
      thunk.insert(thunk.end(),
                   {static_cast<std::uint8_t>(0x48 | (reg >= 8 ? 0x04 : 0)), opcode,
                    static_cast<std::uint8_t>(0x43 | ((reg & 7) << 3)),
                    static_cast<std::uint8_t>(reg * 8)});
    };
#if defined(_WIN32)
    const auto transferXmm = [](Bytes& thunk, std::uint8_t opcode, std::uint8_t reg,
                                std::uint32_t offset) {
      thunk.push_back(0xf3);
      if (reg >= 8) {
        thunk.push_back(0x44);
      }
      thunk.insert(thunk.end(),
                   {0x0f, opcode, static_cast<std::uint8_t>(0x84 | ((reg & 7) << 3)), 0x24});
      appendImm32(thunk, offset);
    };
#endif
    const auto stateXmm = [](Bytes& thunk, std::uint8_t opcode, std::uint8_t reg) {
      thunk.push_back(0xf3);
      if (reg >= 8) {
        thunk.push_back(0x44);
      }
      thunk.insert(thunk.end(),
                   {0x0f, opcode,
                    static_cast<std::uint8_t>(0x83 | ((reg & 7) << 3))});
      appendImm32(thunk, static_cast<std::uint32_t>(144 + reg * 16));
    };
    bool guest_stack = false;

    // push rbx, rbp, rsi, rdi, r12, r13, r14, r15
    Bytes thunk = {0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57,
                   0x9c}; // save host flags, including DF
#if defined(_WIN32)
    thunk.insert(thunk.end(), {0x48, 0x89, 0xcb});                   // mov rbx, rcx
    thunk.insert(thunk.end(), {0x48, 0x81, 0xec, 0xa0, 0, 0, 0});  // sub rsp, 160
    for (std::uint8_t reg = 6; reg <= 15; ++reg) {
      transferXmm(thunk, 0x7f, reg, static_cast<std::uint32_t>((reg - 6) * 16));
    }
#else
    thunk.insert(thunk.end(), {0x48, 0x89, 0xfb}); // mov rbx, rdi
#endif
    thunk.insert(thunk.end(), {0x48, 0x83, 0xec, 0x10}); // sub rsp, 16
    thunk.insert(thunk.end(), {0x0f, 0xae, 0x1c, 0x24}); // stmxcsr [rsp] (host MXCSR)
    thunk.insert(thunk.end(), {0xff, 0xb3, 0x88, 0x00, 0x00, 0x00}); // push [rbx+136]
    thunk.push_back(0x9d);                                          // popfq
    for (const std::uint8_t reg : registers) {
      if (reg == 4) {
        guest_stack = true;
      } else {
        transfer(thunk, 0x8b, reg); // mov reg, [rbx+reg*8]
      }
    }
    for (const std::uint8_t reg : xmm_registers) {
      stateXmm(thunk, 0x6f, reg); // movdqu xmm, [rbx+144+reg*16]
    }
    if (guest_stack) {
      thunk.insert(thunk.end(), {0x48, 0x89, 0xa3}); // mov [rbx+host_rsp], rsp
      appendImm32(thunk, static_cast<std::uint32_t>(sizeof(GuestCpuStateV1)));
      thunk.insert(thunk.end(), {0x48, 0x8b, 0x63, 0x20});                   // mov rsp, [rbx+32]
    }
    thunk.insert(thunk.end(), {0x0f, 0xae, 0x93, 0x90, 0x01, 0x00, 0x00}); // ldmxcsr [rbx+400]
    code_offset_ = thunk.size();
    thunk.insert(thunk.end(), code.begin(), code.end());
    thunk.insert(thunk.end(), {0x0f, 0xae, 0x9b, 0x90, 0x01, 0x00, 0x00}); // stmxcsr [rbx+400]
    if (guest_stack) {
      thunk.insert(thunk.end(), {0x48, 0x89, 0x63, 0x20});                   // mov [rbx+32], rsp
      thunk.insert(thunk.end(), {0x48, 0x8b, 0xa3}); // mov rsp, [rbx+host_rsp]
      appendImm32(thunk, static_cast<std::uint32_t>(sizeof(GuestCpuStateV1)));
    }
    for (const std::uint8_t reg : xmm_registers) {
      stateXmm(thunk, 0x7f, reg); // movdqu [rbx+144+reg*16], xmm
    }
    thunk.push_back(0x9c); // pushfq
    for (const std::uint8_t reg : registers) {
      if (reg != 4) {
        transfer(thunk, 0x89, reg); // mov [rbx+reg*8], reg
      }
    }
    thunk.insert(thunk.end(), {0x8f, 0x83, 0x88, 0x00, 0x00, 0x00}); // pop [rbx+136]
    thunk.insert(thunk.end(), {0x0f, 0xae, 0x14, 0x24}); // ldmxcsr [rsp] (host MXCSR)
    thunk.insert(thunk.end(), {0x48, 0x83, 0xc4, 0x10}); // add rsp, 16
#if defined(_WIN32)
    for (std::uint8_t reg = 6; reg <= 15; ++reg) {
      transferXmm(thunk, 0x6f, reg, static_cast<std::uint32_t>((reg - 6) * 16));
    }
    thunk.insert(thunk.end(), {0x48, 0x81, 0xc4, 0xa0, 0, 0, 0}); // add rsp, 160
#endif
    thunk.push_back(0x9d); // restore host flags before returning to C++
    // pop r15, r14, r13, r12, rdi, rsi, rbp, rbx; ret
    thunk.insert(thunk.end(),
                 {0x41, 0x5f, 0x41, 0x5e, 0x41, 0x5d, 0x41, 0x5c, 0x5f, 0x5e, 0x5d, 0x5b, 0xc3});
    if (thunk.size() > kCodeSize) {
      return false;
    }
    std::memcpy(memory_, thunk.data(), thunk.size());
#if defined(_WIN32)
    FlushInstructionCache(GetCurrentProcess(), memory_, thunk.size());
#endif
    // The thunk saves the host RSP just past the state record.
    struct Frame {
      GuestCpuStateV1 state;
      std::uint64_t host_rsp;
    };
    static_assert(offsetof(Frame, host_rsp) == sizeof(GuestCpuStateV1));
    Frame frame{state, 0};
    auto* const function = reinterpret_cast<void (*)(Frame*)>(memory_);
    function(&frame);
    state = frame.state;
    return true;
  }

  // Guest code begins here in the most recent thunk; a #XM handler resumes
  // after a faulting single-instruction sequence relative to it.
  [[nodiscard]] std::uint8_t* code() const { return memory_ + code_offset_; }

private:
  static constexpr std::size_t kCodeSize = 4096;
  static constexpr std::size_t kSize = kCodeSize + kDataSize;
  std::uint8_t* memory_ = nullptr;
  mutable std::size_t code_offset_ = 0;
};
#endif

bool testNarrowShiftForms(const LiftedRunner& lifted) {
  constexpr std::array<std::uint8_t, 10> counts = {0, 1, 7, 8, 15, 16, 17, 31, 32, 255};
  constexpr std::array<const char*, 5> names = {"SHL", "SHR", "SAR", "SHLD", "SHRD"};
  constexpr std::uint64_t upper = 0x123456789abc0000ULL;
  std::uint64_t base = 0x1000;
  bool ok = true;
#ifdef MERGEN_V2_NATIVE_ORACLE
  NativeRunner native;
  if (!expect(native.available(), "narrow shifts native oracle is available")) {
    return false;
  }
  base = reinterpret_cast<std::uint64_t>(native.data());
#endif
  for (const unsigned bits : {8u, 16u}) {
    const unsigned size = bits / 8;
    const std::uint64_t mask = (1ULL << bits) - 1;
    const std::uint64_t sign = 1ULL << (bits - 1);
    for (unsigned operation = 0; operation < names.size(); ++operation) {
      const bool double_shift = operation >= 3;
      const bool left = operation == 0 || operation == 3;
      if (double_shift && bits == 8) {
        continue;
      }
      // AL/AX, CL/CX (aliases the count), AH, and memory at the read boundary.
      for (unsigned form = 0; form < 4; ++form) {
        if (form == 2 && (bits != 8 || double_shift)) {
          continue;
        }
        const bool memory_form = form == 3;
        const unsigned reg = form == 1 ? 1 : 0;
        const unsigned offset = form == 2 ? 8 : 0;
        const unsigned rm = memory_form ? 7 : form == 2 ? 4 : reg;
        for (const bool cl_count : {false, true}) {
          std::optional<LiftedRunner::Compiled> compiled;
          for (const std::uint8_t raw_count : counts) {
            const unsigned count = raw_count & 31;
            const bool undefined = double_shift && count > bits;
            const bool unchanged = count == 0 || undefined;
            Bytes code;
            if (bits == 16) {
              code.push_back(0x66);
            }
            if (double_shift) {
              code.insert(code.end(),
                          {0x0f, static_cast<std::uint8_t>(
                                     (left ? 0xa4 : 0xac) + (cl_count ? 1 : 0)),
                           static_cast<std::uint8_t>((memory_form ? 0 : 0xc0) | 0x10 | rm)});
            } else {
              const unsigned group = operation == 0 ? 4 : operation == 1 ? 5 : 7;
              code.insert(code.end(),
                          {static_cast<std::uint8_t>((cl_count ? 0xd2 : 0xc0) +
                                                     (bits == 16 ? 1 : 0)),
                           static_cast<std::uint8_t>((memory_form ? 0 : 0xc0) |
                                                     (group << 3) | rm)});
            }
            if (!cl_count) {
              code.push_back(raw_count);
            }
            const std::string name = std::string(names[operation]) + std::to_string(bits) +
                                     " form=" + std::to_string(form) +
                                     (cl_count ? " CL=" : " imm=") + std::to_string(raw_count);
            std::string error;
            if (!cl_count || !compiled) {
              compiled = lifted.compile(code, error);
              if (!expect(compiled.has_value(), name + ": compile: " + error)) {
                return false;
              }
            }
            for (const std::uint64_t value : {0ULL, 1ULL, 0x8001ULL, 0xffffULL, 0x7ffeULL}) {
              for (const std::uint64_t status : std::array<std::uint64_t, 2>{0, kStatusMask}) {
                auto initial = makeState(0, upper | value, 0x202ULL | status);
                initial.gpr[1] = (upper | value) & ~0xffULL;
                initial.gpr[1] |= raw_count;
                initial.gpr[2] = upper | 0xa55a;
                initial.gpr[7] = base + 14;
                TestMemory memory{base, Bytes(16, 0xaa)};
                std::memcpy(memory.bytes.data() + 14, &value, size);
                const Bytes before_bytes = memory.bytes;
                const std::uint64_t original =
                    memory_form ? value & mask : (initial.gpr[reg] >> offset) & mask;
                const std::uint64_t source = initial.gpr[2] & mask;
                std::uint64_t result = original;
                bool carry = (status & kCarry) != 0;
                if (!undefined) {
                  // Bit-at-a-time reference: no host oversized or signed shifts.
                  for (unsigned step = 0; step < count; ++step) {
                    carry = (result & (left ? sign : 1)) != 0;
                    if (left) {
                      result = ((result << 1) |
                                (double_shift ? ((source >> (bits - step - 1)) & 1) : 0)) &
                               mask;
                    } else {
                      result = (result >> 1) |
                               (double_shift ? (((source >> step) & 1) << (bits - 1))
                                : operation == 2 ? result & sign : 0);
                    }
                  }
                }
                std::uint64_t flags = initial.rflags;
                if (!unchanged) {
                  flags &= ~(kParity | kZero | kSign);
                  unsigned parity = 0;
                  for (unsigned bit = 0; bit < 8; ++bit) {
                    parity ^= static_cast<unsigned>((result >> bit) & 1);
                  }
                  flags |= (parity == 0 ? kParity : 0) | (result == 0 ? kZero : 0) |
                           ((result & sign) != 0 ? kSign : 0);
                  if (double_shift || operation == 2 || count < bits) {
                    flags = (flags & ~kCarry) | (carry ? kCarry : 0);
                  }
                  if (count == 1) {
                    const bool overflow =
                        left ? ((result & sign) != 0) != carry
                        : operation == 1 ? (original & sign) != 0
                        : operation == 2 ? false : ((original ^ result) & sign) != 0;
                    flags = (flags & ~kOverflow) | (overflow ? kOverflow : 0);
                  }
                }
                auto expected = initial;
                expected.rflags = flags;
                expected.rip = kEntryVa + code.size();
                Bytes expected_bytes = before_bytes;
                if (memory_form) {
                  std::memcpy(expected_bytes.data() + 14, &result, size);
                } else {
                  expected.gpr[reg] =
                      (initial.gpr[reg] & ~(mask << offset)) | (result << offset);
                }
                auto state = initial;
                const auto exit = lifted.execute(*compiled, state, error, &memory);
                ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                                 std::memcmp(&state, &expected, sizeof(state)) == 0 &&
                                 memory.bytes == expected_bytes &&
                                 memory.reads == (memory_form ? 1u : 0u) &&
                                 memory.writes == (memory_form && !unchanged ? 1u : 0u),
                             name + ": result, partial register, flags and memory effects: " + error);
#ifdef MERGEN_V2_NATIVE_ORACLE
                // Never consult hardware for undefined double-shift outputs.
                if (!undefined) {
                  auto native_state = initial;
                  std::memcpy(native.data(), before_bytes.data(), before_bytes.size());
                  if (!expect(native.run(code, {0, 1, 2, 7}, native_state),
                              name + ": native thunk fits")) {
                    return false;
                  }
                  std::uint64_t defined = kStatusMask;
                  if (count != 0) {
                    defined &= ~kAdjust;
                    if (count != 1) {
                      defined &= ~kOverflow;
                    }
                    if (!double_shift && operation != 2 && count >= bits) {
                      defined &= ~kCarry;
                    }
                  }
                  ok &= expect(std::memcmp(state.gpr, native_state.gpr, sizeof(state.gpr)) == 0 &&
                                   (state.rflags & defined) == (native_state.rflags & defined) &&
                                   std::memcmp(memory.bytes.data(), native.data(),
                                               memory.bytes.size()) == 0,
                               name + ": architecturally defined native results/flags");
                }
#endif
              }
            }
            if (memory_form) {
              // Read-only mapped operands suppress stores only for no-change
              // counts. Unmapped or straddling reads must still fault.
              for (const unsigned address_offset : {14u, 15u, 16u}) {
                TestMemory memory{base, Bytes(16, 0xa5), base, base + 16};
                auto state = makeState(0, upper | 0x8001, 0x202ULL | kStatusMask);
                state.gpr[1] = upper | raw_count;
                state.gpr[2] = upper | 0xa55a;
                state.gpr[7] = base + address_offset;
                auto expected = state;
                const bool mapped = address_offset + size <= memory.bytes.size();
                const bool succeeds = mapped && unchanged;
                expected.rip = succeeds ? kEntryVa + code.size() : kEntryVa;
                const Bytes before_bytes = memory.bytes;
                const auto exit = lifted.execute(*compiled, state, error, &memory);
                ok &= expect(exit && *exit == static_cast<std::uint32_t>(
                                                  succeeds ? LiftExitCode::ReturnPending
                                                           : LiftExitCode::MemoryFault) &&
                                 std::memcmp(&state, &expected, sizeof(state)) == 0 &&
                                 memory.bytes == before_bytes && memory.reads == 1 &&
                                 memory.writes == (mapped && !unchanged ? 1u : 0u),
                             name + ": read/write fault boundary offset=" +
                                 std::to_string(address_offset) + ": " + error);
              }
            }
          }
        }
      }
    }
  }
  // BSWAP16 has no defined destination value. Test the ABI directly, not the CPU.
  for (const Bytes& code : {Bytes{0x66, 0x0f, 0xc8}, Bytes{0x66, 0x41, 0x0f, 0xca}}) {
    std::string error;
    auto compiled = lifted.compile(code, error);
    if (!expect(compiled.has_value(), "BSWAP16 compiles: " + error)) {
      return false;
    }
    for (const std::uint64_t status : std::array<std::uint64_t, 2>{0, kStatusMask}) {
      auto state = makeState(0, 0x0123456789abcdefULL, 0x202ULL | status);
      auto expected = state;
      expected.rip = kEntryVa + code.size();
      const auto exit = lifted.execute(*compiled, state, error);
      ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                       std::memcmp(&state, &expected, sizeof(state)) == 0,
                   "BSWAP16 preserves all registers and flags per ABI: " + error);
    }
  }
  return ok;
}

// --- Hand-computed vectors ------------------------------------------------

struct Vector {
  const char* name;
  Bytes code;
  std::uint8_t reg;
  std::uint64_t value;
  std::uint64_t flags_in;
  std::uint64_t expected_value;
  std::uint64_t expected_status;
  // Status bits compared; architecturally undefined flags are masked out.
  std::uint64_t status_mask = kStatusMask;
};

bool testHandVectors(const LiftedRunner& lifted) {
  constexpr std::uint64_t kNoAdjust = kStatusMask & ~kAdjust;
  const std::vector<Vector> vectors = {
      {"add rax, 1 at INT64_MAX", groupImm8(Add, 0, true, 1), 0, 0x7fffffffffffffffULL,
       0, 0x8000000000000000ULL, kOverflow | kSign | kAdjust | kParity},
      {"sub rax, 1 at zero", groupImm8(Sub, 0, true, 1), 0, 0, 0,
       0xffffffffffffffffULL, kCarry | kSign | kAdjust | kParity},
      {"cmp rax, 5 equal keeps rax", groupImm8(Cmp, 0, true, 5), 0, 5, kCarry, 5,
       kZero | kParity},
      {"adc rax, 0 consumes CF", groupImm8(Adc, 0, true, 0), 0, 0xffffffffffffffffULL,
       kCarry, 0, kCarry | kZero | kParity | kAdjust},
      {"sbb rax, 0 consumes CF", groupImm8(Sbb, 0, true, 0), 0, 0, kCarry,
       0xffffffffffffffffULL, kCarry | kSign | kParity | kAdjust},
      {"and r9, 0 clears flags", groupImm8(And, 9, true, 0), 9, 0x1234,
       kCarry | kOverflow, 0, kZero | kParity},
      {"or eax zero-extends", groupImm32(Or, 0, false, 0x80000000u), 0,
       0xffffffff00000001ULL, 0, 0x80000001ULL, kSign},
      {"add eax carries out of bit 31", accumulatorImm32(Add, false, 1), 0,
       0x00000001ffffffffULL, 0, 0, kCarry | kZero | kParity | kAdjust},
      {"cmp eax keeps upper rax bits", accumulatorImm32(Cmp, false, 0), 0,
       0xabcdef0000000000ULL, 0, 0xabcdef0000000000ULL, kZero | kParity},
      {"xor eax, eax clears rax", registerForm(0x31, 0, 0, false), 0,
       0xffffffffffffffffULL, kCarry | kOverflow, 0, kZero | kParity},
      {"test rax, rax writes only flags", registerForm(0x85, 0, 0, true), 0,
       0x8000000000000000ULL, kCarry, 0x8000000000000000ULL, kSign | kParity},
      // INC/DEC preserve CF; NEG/NOT/BSWAP; narrow writes keep or clear upper bits.
      {"inc rax at INT64_MAX keeps CF", registerForm(0xff, 0, 0, true), 0,
       0x7fffffffffffffffULL, kCarry, 0x8000000000000000ULL,
       kCarry | kOverflow | kSign | kAdjust | kParity},
      {"dec eax at zero zero-extends", registerForm(0xff, 1, 0, false), 0,
       0xffffffff00000000ULL, 0, 0xffffffffULL, kSign | kAdjust | kParity},
      {"neg rax of zero clears CF", registerForm(0xf7, 3, 0, true), 0, 0, kCarry, 0,
       kZero | kParity},
      {"neg rax of INT64_MIN overflows", registerForm(0xf7, 3, 0, true), 0,
       0x8000000000000000ULL, 0, 0x8000000000000000ULL,
       kCarry | kOverflow | kSign | kParity},
      {"neg r8d of one zero-extends", registerForm(0xf7, 3, 8, false), 8,
       0xffffffff00000001ULL, 0, 0xffffffffULL, kCarry | kSign | kAdjust | kParity},
      {"not rax writes no flags", registerForm(0xf7, 2, 0, true), 0, 0x00ff00ff00ff00ffULL,
       kCarry | kZero | kOverflow, 0xff00ff00ff00ff00ULL, kCarry | kZero | kOverflow},
      {"not eax zero-extends", registerForm(0xf7, 2, 0, false), 0, 0x1234567800000000ULL, 0,
       0xffffffffULL, 0},
      {"bswap rax reverses bytes", shortForm({0x0f, 0xc8}, 0, true), 0,
       0x0102030405060708ULL, kSign, 0x0807060504030201ULL, kSign},
      {"bswap r10d zero-extends", shortForm({0x0f, 0xc8}, 10, false), 10,
       0xaaaaaaaa11223344ULL, 0, 0x44332211ULL, 0},
      {"add al, 1 wraps inside the low byte", {0x04, 0x01}, 0, 0x12345678abcdefffULL, 0,
       0x12345678abcdef00ULL, kCarry | kZero | kAdjust | kParity},
      {"inc ah overflows and keeps CF", {0xfe, 0xc4}, 0, 0x7f00, kCarry, 0x8000,
       kCarry | kOverflow | kSign | kAdjust},
      {"add rax, rax at INT64_MIN", registerForm(0x01, 0, 0, true), 0,
       0x8000000000000000ULL, 0, 0, kCarry | kOverflow | kZero | kParity},
      {"sub rax, rax ignores incoming flags", registerForm(0x29, 0, 0, true), 0, 0x1234,
       kCarry | kSign, 0, kZero | kParity},
      {"cmp eax, -1 sign-extends imm8", groupImm8(Cmp, 0, false, 0xff), 0,
       0xabcd000000000000ULL, 0, 0xabcd000000000000ULL, kCarry | kAdjust},
      {"adc r11, -1 with CF wraps to one", groupImm8(Adc, 11, true, 0xff), 11, 1, kCarry, 1,
       kCarry | kAdjust},
      {"sbb eax, 1 with CF reaches zero", groupImm8(Sbb, 0, false, 1), 0,
       0xffffffff00000002ULL, kCarry, 0, kZero | kParity},
      // Logical-op AF and multi-bit shift OF are architecturally undefined.
      {"xor rax sign-extends imm32", groupImm32(Xor, 0, true, 0x80000000u), 0, 0, kCarry,
       0xffffffff80000000ULL, kSign | kParity, kNoAdjust},
      {"or r15w preserves upper bits", {0x66, 0x41, 0x83, 0xcf, 0x01}, 15,
       0xffffffffffff0000ULL, kCarry | kOverflow, 0xffffffffffff0001ULL, 0, kNoAdjust},
      // Rotates write only CF/OF; a zero or masked-to-zero count writes no flags.
      {"rol rax, 1 moves MSB into CF", registerForm(0xd1, 0, 0, true), 0,
       0x8000000000000001ULL, kZero | kParity, 3, kZero | kParity | kCarry | kOverflow},
      {"ror eax, 1 zero-extends", registerForm(0xd1, 1, 0, false), 0,
       0xffffffff00000001ULL, 0, 0x80000000ULL, kCarry | kOverflow},
      {"rol rax, 0 writes no flags", withImm8(registerForm(0xc1, 0, 0, true), 0), 0, 0x1234,
       kCarry | kSign | kOverflow, 0x1234, kCarry | kSign | kOverflow},
      {"shl rax, 64 masks to a zero count", withImm8(registerForm(0xc1, 4, 0, true), 64), 0,
       5, kCarry | kOverflow, 5, kCarry | kOverflow},
      {"shl rax, 1 into the sign bit", registerForm(0xd1, 4, 0, true), 0,
       0x4000000000000000ULL, kCarry, 0x8000000000000000ULL, kOverflow | kSign | kParity,
       kNoAdjust},
      {"shl eax, 1 carries out of bit 31", registerForm(0xd1, 4, 0, false), 0,
       0xffffffff80000000ULL, 0, 0, kCarry | kOverflow | kZero | kParity, kNoAdjust},
      {"shr rax, 1 of one", registerForm(0xd1, 5, 0, true), 0, 1, 0, 0,
       kCarry | kZero | kParity, kNoAdjust},
      {"sar rax, 63 of INT64_MIN", withImm8(registerForm(0xc1, 7, 0, true), 63), 0,
       0x8000000000000000ULL, kCarry, 0xffffffffffffffffULL, kSign | kParity,
       kStatusMask & ~(kAdjust | kOverflow)},
  };

  bool ok = true;
  constexpr std::uint64_t kPreserved = kReservedOne | (1ULL << 9) | (1ULL << 10);
  for (const Vector& vector : vectors) {
    GuestCpuStateV1 state = makeState(vector.reg, vector.value, vector.flags_in | kPreserved);
    const GuestCpuStateV1 before = state;
    std::string error;
    const auto exit = lifted.run(vector.code, state, error);
    if (!expect(exit.has_value(), std::string(vector.name) + ": " + error)) {
      ok = false;
      continue;
    }
    ok &= expect(*exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending),
                 std::string(vector.name) + ": exit code");
    ok &= expect(state.gpr[vector.reg] == vector.expected_value,
                 std::string(vector.name) + ": destination value");
    ok &= expect((state.rflags & vector.status_mask) == vector.expected_status,
                 std::string(vector.name) + ": status flags");
    ok &= expect((state.rflags & ~kStatusMask) == kPreserved,
                 std::string(vector.name) + ": non-status RFLAGS bits preserved");
    ok &= expect(state.rip == kEntryVa + vector.code.size(),
                 std::string(vector.name) + ": rip at RET");
    for (std::size_t index = 0; index < 16; ++index) {
      if (index != vector.reg) {
        ok &= expect(state.gpr[index] == before.gpr[index],
                     std::string(vector.name) + ": untouched register preserved");
      }
    }
  }
  return ok;
}

bool testCarryControls(const LiftedRunner& lifted) {
  struct Case {
    const char* name;
    Bytes code;
    std::uint64_t initial_status;
    std::uint64_t expected_status;
    std::uint64_t expected_rax;
  };
  const std::array cases = {
      Case{"clc clears carry", {0xf8}, kStatusMask, kStatusMask & ~kCarry, 7},
      Case{"stc sets carry", {0xf9}, kZero | kOverflow, kCarry | kZero | kOverflow, 7},
      Case{"cmc clears carry", {0xf5}, kCarry | kParity, kParity, 7},
      Case{"cmc sets carry", {0xf5}, kZero, kCarry | kZero, 7},
      Case{"stc/cmc/adc", {0xf9, 0xf5, 0x48, 0x83, 0xd0, 0}, kCarry | kZero, 0, 7},
      Case{"clc/cmc/adc", {0xf8, 0xf5, 0x48, 0x83, 0xd0, 0}, kZero, 0, 8},
  };
  bool ok = true;
  constexpr std::uint64_t preserved = kReservedOne | (1ULL << 9);
  for (const Case& vector : cases) {
    GuestCpuStateV1 state = makeState(0, 7, preserved | vector.initial_status);
    std::string error;
    const auto exit = lifted.run(vector.code, state, error);
    if (!expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending),
                std::string(vector.name) + ": " + error)) {
      ok = false;
      continue;
    }
    ok &= expect(state.gpr[0] == vector.expected_rax,
                 std::string(vector.name) + ": RAX");
    ok &= expect(state.rflags == (preserved | vector.expected_status),
                 std::string(vector.name) + ": carry and untouched flag bits");
    ok &= expect(state.rip == kEntryVa + vector.code.size(),
                 std::string(vector.name) + ": stream reaches RET");
  }
  return ok;
}

bool testGuestMemory(const LiftedRunner& lifted) {
  bool ok = true;
  TestMemory memory{0x1000, Bytes(64)};
  GuestCpuStateV1 state = makeState(0, 0x1000, kReservedOne | kCarry);
  state.gpr[1] = 2;
  state.gpr[3] = 0x1000;
  const std::uint32_t source = 0x89abcdef;
  std::memcpy(memory.bytes.data() + 16, &source, sizeof(source));
  std::string error;
  // MOV eax, [rbx+rcx*4+8]; MOV [rbx+4], eax; LEA rdx, [rip+16].
  const Bytes code = {0x8b, 0x44, 0x8b, 0x08, 0x89, 0x43, 0x04,
                      0x48, 0x8d, 0x15, 0x10, 0,    0,    0};
  auto exit = lifted.run(code, state, error, &memory);
  ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending),
               "memory MOV/LEA: " + error);
  ok &= expect(state.gpr[0] == source, "memory load zero-extends eax");
  ok &= expect(state.gpr[2] == kEntryVa + code.size() + 16,
               "RIP-relative LEA uses the following instruction address");
  ok &= expect(state.rflags == (kReservedOne | kCarry), "MOV/LEA preserve flags");
  ok &= expect(state.rip == kEntryVa + code.size(), "memory stream stops at RET");
  std::uint32_t stored = 0;
  std::memcpy(&stored, memory.bytes.data() + 4, sizeof(stored));
  ok &= expect(stored == source, "memory store writes four bytes");

  // PUSH rsp stores the old value; POP [rsp] writes to the incremented RSP.
  memory.bytes.assign(64, 0);
  state = makeState(0, 0, kReservedOne | kCarry);
  state.gpr[4] = 0x1020;
  error.clear();
  exit = lifted.run({0x54, 0x8f, 0x04, 0x24}, state, error, &memory);
  ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending),
               "PUSH rsp / POP [rsp]: " + error);
  std::uint64_t pushed = 0;
  std::uint64_t popped = 0;
  std::memcpy(&pushed, memory.bytes.data() + 0x18, sizeof(pushed));
  std::memcpy(&popped, memory.bytes.data() + 0x20, sizeof(popped));
  ok &= expect(pushed == 0x1020 && popped == 0x1020 && state.gpr[4] == 0x1020,
               "stack operands use architectural RSP order");
  ok &= expect(state.rflags == (kReservedOne | kCarry), "stack operations preserve flags");

  // LEAVE discards the current stack pointer, then pops the saved RBP.
  const std::uint64_t saved_rbp = 0x8877665544332211ULL;
  std::memcpy(memory.bytes.data() + 0x20, &saved_rbp, sizeof(saved_rbp));
  state = makeState(0, 0, kReservedOne | kCarry);
  state.gpr[4] = 0x1010;
  state.gpr[5] = 0x1020;
  error.clear();
  exit = lifted.run({0xc9}, state, error, &memory);
  ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending),
               "LEAVE: " + error);
  ok &= expect(state.gpr[4] == 0x1028 && state.gpr[5] == saved_rbp &&
                   state.rflags == (kReservedOne | kCarry) && state.rip == kEntryVa + 1,
               "LEAVE restores RBP and advances the frame stack without changing flags");
  state = makeState(0, 0, kReservedOne | kCarry);
  state.gpr[4] = 0x1010;
  state.gpr[5] = 0x2000;
  error.clear();
  exit = lifted.run({0xc9}, state, error, &memory);
  ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault),
               "LEAVE unmapped frame: " + error);
  ok &= expect(state.gpr[4] == 0x1010 && state.gpr[5] == 0x2000 &&
                   state.rflags == (kReservedOne | kCarry) && state.rip == kEntryVa,
               "LEAVE read fault restores the pre-instruction RSP and RBP");

  // CMOVcc reads memory even when false; 32-bit CMOV zero-extends in both
  // cases unless the memory read faults.
  std::memcpy(memory.bytes.data() + 0x10, &source, sizeof(source));
  state = makeState(0, 0xabcdef0123456789ULL, kReservedOne | kZero);
  state.gpr[3] = 0x1010;
  const auto reads_before_cmov = memory.reads;
  error.clear();
  exit = lifted.run({0x0f, 0x45, 0x03}, state, error, &memory);
  ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending),
               "false CMOVNE from mapped memory: " + error);
  ok &= expect(memory.reads == reads_before_cmov + 1 &&
                   state.gpr[0] == 0x23456789ULL &&
                   state.rflags == (kReservedOne | kZero),
               "false CMOVNE reads memory and zero-extends the old low 32 bits");
  state.rflags = kReservedOne;
  error.clear();
  exit = lifted.run({0x0f, 0x45, 0x03}, state, error, &memory);
  ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending),
               "true CMOVNE from mapped memory: " + error);
  ok &= expect(state.gpr[0] == source && state.rflags == kReservedOne,
               "true CMOVNE zero-extends the loaded 32-bit value");
  state = makeState(0, 0xabcdef0123456789ULL, kReservedOne | kZero);
  state.gpr[3] = 0x2000;
  const auto reads_before_fault = memory.reads;
  error.clear();
  exit = lifted.run({0x0f, 0x45, 0x03}, state, error, &memory);
  ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault),
               "false CMOVNE from unmapped memory: " + error);
  ok &= expect(memory.reads == reads_before_fault + 1 &&
                   state.gpr[0] == 0xabcdef0123456789ULL &&
                   state.rflags == (kReservedOne | kZero) && state.rip == kEntryVa,
               "false CMOVNE still faults without publishing any instruction effects");

  // A fault in read-modify-write must not publish that instruction's registers or flags.
  memory.bytes.assign(64, 0);
  memory.read_only_begin = 0x1008;
  memory.read_only_end = 0x100c;
  std::uint32_t original = 7;
  std::memcpy(memory.bytes.data() + 8, &original, sizeof(original));
  state = makeState(0, 0, kReservedOne | kCarry);
  state.gpr[3] = 0x1008;
  error.clear();
  exit = lifted.run({0xb8, 0x01, 0, 0, 0, 0x01, 0x03}, state, error, &memory);
  ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault),
               "read-modify-write fault: " + error);
  std::memcpy(&stored, memory.bytes.data() + 8, sizeof(stored));
  ok &= expect(stored == original && state.gpr[0] == 1 && state.gpr[3] == 0x1008,
               "fault leaves memory and previous instruction's registers intact");
  ok &= expect(state.rflags == (kReservedOne | kCarry) && state.rip == kEntryVa + 5,
               "fault preserves flags and reports the faulting instruction VA");

  memory.read_only_begin = memory.read_only_end = 0;
  state = makeState(0, 0x2000, kReservedOne | kCarry);
  error.clear();
  exit = lifted.run({0x8b, 0x08}, state, error, &memory);
  ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault),
               "unmapped read fault: " + error);
  ok &= expect(state.gpr[1] == 0x2222222222222222ULL &&
                   state.rip == kEntryVa && state.rflags == (kReservedOne | kCarry),
               "read fault leaves destination and flags unchanged");
  // Scalar floating-point memory faults must not publish the destination or
  // MXCSR changes computed by the faulting instruction.
  for (const Bytes& code : {Bytes{0xf2, 0x0f, 0x58, 0x03},  // ADDSD xmm0, [rbx]
                            Bytes{0xf2, 0x0f, 0x2c, 0x03}, // CVTTSD2SI eax, [rbx]
                            Bytes{0xf3, 0x0f, 0x2c, 0x03}}) { // CVTTSS2SI eax, [rbx]
    state = makeState(0, 0x123456789abcdef0ULL, kReservedOne | kCarry);
    state.gpr[3] = 0x2000;
    for (unsigned index = 0; index < sizeof(state.xmm[0]); ++index) {
      state.xmm[0][index] = static_cast<std::uint8_t>(0x80 + index);
    }
    state.mxcsr = 0x1f81;
    const auto before = state;
    const auto scalar_reads_before = memory.reads;
    error.clear();
    exit = lifted.run(code, state, error, &memory);
    ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault),
                 "scalar floating-point unmapped source: " + error);
    ok &= expect(memory.reads == scalar_reads_before + 1 &&
                     state.gpr[0] == before.gpr[0] &&
                     std::memcmp(state.xmm[0], before.xmm[0], sizeof(state.xmm[0])) == 0 &&
                     state.mxcsr == before.mxcsr && state.rflags == before.rflags &&
                     state.rip == kEntryVa,
                 "scalar floating-point memory fault leaves architectural state unchanged");
  }

  // A multi-byte access past the end of the guest address space must not
  // reach a host callback with a wrapped range.
  state = makeState(0, ~0ULL - 1, kReservedOne);
  const auto reads_before = memory.reads;
  error.clear();
  exit = lifted.run({0x48, 0x8b, 0x08}, state, error, &memory);
  ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault),
               "wrapped guest read: " + error);
  ok &= expect(memory.reads == reads_before && state.rip == kEntryVa,
               "wrapped read faults before invoking the callback");
  const auto writes_before = memory.writes;
  error.clear();
  exit = lifted.run({0x48, 0x89, 0x08}, state, error, &memory);
  ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault),
               "wrapped guest write: " + error);
  ok &= expect(memory.writes == writes_before && state.rip == kEntryVa,
               "wrapped write faults before invoking the callback");
  return ok;
}

bool testDivide(const LiftedRunner& lifted) {
  struct Case {
    const char* name;
    Bytes code;
    std::uint64_t high;
    std::uint64_t low;
    std::uint64_t divisor;
    std::uint64_t quotient;
    std::uint64_t remainder;
    LiftExitCode exit;
  };
  const std::array cases = {
      Case{"div64 wide", {0x48, 0xf7, 0xf1}, 1, 0, 3,
           0x5555555555555555ULL, 1, LiftExitCode::ReturnPending},
      Case{"div32 wide", {0xf7, 0xf1}, 1, 0, 3,
           0x55555555ULL, 1, LiftExitCode::ReturnPending},
      Case{"idiv64 negative", {0x48, 0xf7, 0xf9}, ~0ULL, ~12ULL, 5,
           ~1ULL, ~2ULL, LiftExitCode::ReturnPending},
      Case{"idiv32 negative", {0xf7, 0xf9}, 0xffffffffULL, 0xfffffff3ULL, 5,
           0xfffffffeULL, 0xfffffffdULL, LiftExitCode::ReturnPending},
      Case{"div64 zero", {0x48, 0xf7, 0xf1}, 0, 10, 0,
           0, 0, LiftExitCode::DivideError},
      Case{"div64 overflow", {0x48, 0xf7, 0xf1}, 3, 0, 3,
           0, 0, LiftExitCode::DivideError},
      Case{"idiv64 overflow", {0x48, 0xf7, 0xf9}, ~0ULL, 0x8000000000000000ULL,
           ~0ULL, 0, 0, LiftExitCode::DivideError},
      Case{"div64 quotient fills 64 bits", {0x48, 0xf7, 0xf1}, 2, 0, 3,
           0xaaaaaaaaaaaaaaaaULL, 2, LiftExitCode::ReturnPending},
      Case{"idiv64 negative divisor truncates toward zero", {0x48, 0xf7, 0xf9}, 0, 7, ~1ULL,
           ~2ULL, 1, LiftExitCode::ReturnPending},
      Case{"div32 ignores upper halves and zero-extends", {0xf7, 0xf1},
           0xdead000000000000ULL, 0xbeef000000000064ULL, 0x1234567800000007ULL,
           14, 2, LiftExitCode::ReturnPending},
      Case{"div32 zero ignores upper divisor bits", {0xf7, 0xf1}, 0, 10,
           0xffffffff00000000ULL, 0, 0, LiftExitCode::DivideError},
      Case{"idiv32 INT32_MIN / -1 overflows", {0xf7, 0xf9}, 0xffffffffULL, 0x80000000ULL,
           0xffffffffULL, 0, 0, LiftExitCode::DivideError},
  };
  bool ok = true;
  for (const Case& test : cases) {
    GuestCpuStateV1 state = makeState(0, test.low, kReservedOne | kCarry | kOverflow);
    state.gpr[1] = test.divisor;
    state.gpr[2] = test.high;
    std::string error;
    const auto exit = lifted.run(test.code, state, error);
    const std::string label = test.name;
    if (!expect(exit && *exit == static_cast<std::uint32_t>(test.exit),
                label + ": " + error)) {
      ok = false;
      continue;
    }
    const bool fault = test.exit == LiftExitCode::DivideError;
    ok &= expect(state.gpr[0] == (fault ? test.low : test.quotient) &&
                     state.gpr[2] == (fault ? test.high : test.remainder),
                 label + ": quotient/remainder or fault rollback");
    ok &= expect(state.rflags == (kReservedOne | kCarry | kOverflow),
                 label + ": undefined flags remain unchanged");
    ok &= expect(state.rip == kEntryVa + (fault ? 0 : test.code.size()),
                 label + ": exit RIP");
  }
  return ok;
}

bool testScalarWave(const LiftedRunner& lifted) {
  bool ok = true;
  std::string error;

  // High-byte reads/writes and widening moves preserve unrelated register bits.
  GuestCpuStateV1 state =
      makeState(0, 0x1122334455667788ULL, kReservedOne | kCarry | kOverflow);
  auto exit = lifted.run({0xb4, 0x80, 0x0f, 0xb6, 0xcc, 0x0f, 0xbe, 0xd4},
                         state, error);
  ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending),
               "MOVZX/MOVSX high byte: " + error);
  ok &= expect(state.gpr[0] == 0x1122334455668088ULL &&
                   state.gpr[1] == 0x80 && state.gpr[2] == 0xffffff80ULL,
               "MOVZX/MOVSX use AH and apply the destination extension");
  ok &= expect(state.rflags == (kReservedOne | kCarry | kOverflow),
               "MOVZX/MOVSX preserve flags");

  // CBW and CWD are the operand-size-16 aliases of 98 and 99.
  state = makeState(0, 0x1122334455667780ULL, kReservedOne | kZero);
  state.gpr[2] = 0xabcdef0123456789ULL;
  error.clear();
  exit = lifted.run({0x66, 0x98, 0x66, 0x99}, state, error);
  ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending),
               "CBW/CWD: " + error);
  ok &= expect(state.gpr[0] == 0x112233445566ff80ULL &&
                   state.gpr[2] == 0xabcdef012345ffffULL,
               "CBW/CWD update only AX and DX");

  // Byte and word memory callbacks are used by ordinary MOV and ALU forms.
  TestMemory memory{0x1000, Bytes(64)};
  state = makeState(0, 0x1000, kReservedOne);
  error.clear();
  exit = lifted.run({0xc6, 0x00, 0x7f,
                     0x66, 0xc7, 0x40, 0x02, 0x34, 0x12,
                     0x80, 0x00, 0x01,
                     0x66, 0x83, 0x40, 0x02, 0x01},
                    state, error, &memory);
  ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending),
               "byte/word memory MOV and ADD: " + error);
  std::uint16_t word = 0;
  std::memcpy(&word, memory.bytes.data() + 2, sizeof(word));
  ok &= expect(memory.bytes[0] == 0x80 && word == 0x1235,
               "byte/word memory operations retain their access width");
  ok &= expect(memory.reads == 2 && memory.writes == 4 && !memory.bad_size,
               "byte/word read-modify-write uses 1/2-byte callbacks");

  // Population counts and scans cover both count semantics and flag subsets.
  state = makeState(1, 0x100, kReservedOne | kStatusMask);
  error.clear();
  exit = lifted.run({0xf3, 0x48, 0x0f, 0xb8, 0xc1,
                     0xf3, 0x48, 0x0f, 0xbd, 0xd1,
                     0xf3, 0x48, 0x0f, 0xbc, 0xd9,
                     0x48, 0x0f, 0xbc, 0xf1,
                     0x48, 0x0f, 0xbd, 0xf9},
                    state, error);
  ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending),
               "POPCNT/LZCNT/TZCNT/BSF/BSR: " + error);
  ok &= expect(state.gpr[0] == 1 && state.gpr[2] == 55 && state.gpr[3] == 8 &&
                   state.gpr[6] == 8 && state.gpr[7] == 8,
               "count and scan results");
  ok &= expect((state.rflags & kStatusMask) == 0,
               "final nonzero BSR clears ZF and preserves prior cleared undefined flags");

  state = makeState(1, 0, kReservedOne | kCarry);
  state.gpr[6] = 0xabcdef0123456789ULL;
  error.clear();
  exit = lifted.run({0x0f, 0xbc, 0xf1}, state, error);
  ok &= expect(exit && state.gpr[6] == 0xabcdef0123456789ULL &&
                   (state.rflags & kZero) != 0,
               "zero BSF keeps the full destination and sets ZF: " + error);

  // SHLD count zero preserves its low destination and flags. As on hardware,
  // the architectural EAX write still clears the upper half of RAX.
  state = makeState(0, 0xabcdef0123456789ULL,
                    kReservedOne | kCarry | kZero | kOverflow);
  state.gpr[2] = 0x0123456789abcdefULL;
  const GuestCpuStateV1 shld_before = state;
  error.clear();
  exit = lifted.run({0x0f, 0xa4, 0xd0, 0x00}, state, error);
  ok &= expect(exit && state.gpr[0] == static_cast<std::uint32_t>(shld_before.gpr[0]) &&
                   state.rflags == shld_before.rflags,
               "SHLD count zero preserves low destination and flags: " + error);
  state = shld_before;
  error.clear();
  exit = lifted.run({0x48, 0x0f, 0xa4, 0xd0, 0x04}, state, error);
  const std::uint64_t shld_expected =
      (shld_before.gpr[0] << 4) | (shld_before.gpr[2] >> 60);
  ok &= expect(exit && state.gpr[0] == shld_expected,
               "SHLD combines destination and source: " + error);
  state = makeState(0, 0xabcdef0123456789ULL, kReservedOne | kCarry);
  state.gpr[2] = 0x0123456789abcdefULL;
  error.clear();
  exit = lifted.run({0x48, 0x0f, 0xac, 0xd0, 0x04}, state, error);
  const std::uint64_t shrd_expected =
      (0xabcdef0123456789ULL >> 4) | (0x0123456789abcdefULL << 60);
  ok &= expect(exit && state.gpr[0] == shrd_expected,
               "SHRD combines destination and source: " + error);

  // BT-family register forms wrap the bit index within the register.
  state = makeState(0, 0x0a, kReservedOne | kZero);
  state.gpr[1] = 1;
  error.clear();
  exit = lifted.run({0x48, 0x0f, 0xa3, 0xc8,
                     0x48, 0x0f, 0xba, 0xe8, 0x00,
                     0x48, 0x0f, 0xba, 0xf0, 0x01,
                     0x48, 0x0f, 0xba, 0xf8, 0x03},
                    state, error);
  ok &= expect(exit && state.gpr[0] == 1 && (state.rflags & kCarry) != 0,
               "BT/BTS/BTR/BTC update selected bits and CF: " + error);
  ok &= expect((state.rflags & ~kCarry) == (kReservedOne | kZero),
               "BT family preserves undefined status flags");

  // XADD exchanges the old destination and reports ADD flags.
  state = makeState(0, 5, kReservedOne | kCarry | kOverflow);
  state.gpr[1] = 7;
  error.clear();
  exit = lifted.run({0x48, 0x0f, 0xc1, 0xc8}, state, error);
  ok &= expect(exit && state.gpr[0] == 12 && state.gpr[1] == 5,
               "XADD register result and exchange: " + error);
  ok &= expect((state.rflags & kStatusMask) == kParity, "XADD computes ADD flags");

  state = makeState(0, 0x1122334455660302ULL, kReservedOne);
  error.clear();
  exit = lifted.run({0x0f, 0xc0, 0xe0}, state, error); // xadd al, ah
  ok &= expect(exit && state.gpr[0] == 0x1122334455660205ULL,
               "XADD handles aliased low/high byte registers: " + error);

  // CMPXCHG selects either the source or accumulator and always reports CMP flags.
  state = makeState(0, 5, kReservedOne);
  state.gpr[1] = 9;
  state.gpr[2] = 5;
  error.clear();
  exit = lifted.run({0x48, 0x0f, 0xb1, 0xca}, state, error);
  ok &= expect(exit && state.gpr[0] == 5 && state.gpr[2] == 9 &&
                   (state.rflags & kStatusMask) == (kZero | kParity),
               "CMPXCHG equal path: " + error);
  state = makeState(0, 3, kReservedOne);
  state.gpr[1] = 9;
  state.gpr[2] = 5;
  error.clear();
  exit = lifted.run({0x48, 0x0f, 0xb1, 0xca}, state, error);
  ok &= expect(exit && state.gpr[0] == 5 && state.gpr[2] == 5 &&
                   (state.rflags & kStatusMask) == (kCarry | kAdjust | kSign),
               "CMPXCHG unequal path: " + error);

  // SETcc writes one byte and does not disturb flags or adjacent bytes.
  state = makeState(0, 0x1122334455667788ULL, kReservedOne | kZero | kOverflow);
  error.clear();
  exit = lifted.run({0x0f, 0x94, 0xc4}, state, error); // sete ah
  ok &= expect(exit && state.gpr[0] == 0x1122334455660188ULL &&
                   state.rflags == (kReservedOne | kZero | kOverflow),
               "SETE writes AH without changing flags: " + error);

  // LAHF/SAHF transfer only their architecturally defined status bits.
  state = makeState(0, 0x1122334455667788ULL,
                    kReservedOne | kCarry | kAdjust | kZero | kSign | kOverflow);
  error.clear();
  exit = lifted.run({0x9f}, state, error);
  ok &= expect(exit && ((state.gpr[0] >> 8) & 0xff) == 0xd3 &&
                   state.rflags ==
                       (kReservedOne | kCarry | kAdjust | kZero | kSign | kOverflow),
               "LAHF stores status bits and reserved bit 1 in AH: " + error);
  state = makeState(0, 0xd500, kReservedOne | kOverflow);
  error.clear();
  exit = lifted.run({0x9e}, state, error);
  ok &= expect(exit && (state.rflags & kStatusMask) == (0xd5 | kOverflow),
               "SAHF restores five status flags and preserves OF: " + error);

  constexpr std::uint64_t direction = 1ULL << 10;
  state = makeState(0, 0, kReservedOne | kCarry);
  error.clear();
  exit = lifted.run({0xfd}, state, error);
  ok &= expect(exit && state.rflags == (kReservedOne | kCarry | direction),
               "STD sets DF: " + error);
  error.clear();
  exit = lifted.run({0xfc}, state, error);
  ok &= expect(exit && state.rflags == (kReservedOne | kCarry),
               "CLD clears DF: " + error);

  // PUSHFQ forces bit 1 in the stack image and suppresses RF/VM. POPFQ changes
  // status flags and DF without accepting privileged flag changes.
  memory = TestMemory{0x1000, Bytes(64)};
  state = makeState(0, 0, kCarry | (1ULL << 9) | (3ULL << 12) |
                              (1ULL << 16) | (1ULL << 17));
  state.gpr[4] = 0x1020;
  error.clear();
  exit = lifted.run({0x9c}, state, error, &memory);
  std::uint64_t stacked_flags = 0;
  std::memcpy(&stacked_flags, memory.bytes.data() + 0x18, sizeof(stacked_flags));
  const std::uint64_t expected_stack =
      (kCarry | kReservedOne | (1ULL << 9) | (3ULL << 12));
  ok &= expect(exit && state.gpr[4] == 0x1018 && stacked_flags == expected_stack,
               "PUSHFQ stack image and RSP: " + error);

  const std::uint64_t popped_flags =
      kCarry | kZero | kOverflow | direction | (1ULL << 8) | (1ULL << 13) |
      (1ULL << 14) | (1ULL << 18) | (1ULL << 21);
  std::memcpy(memory.bytes.data() + 0x10, &popped_flags, sizeof(popped_flags));
  state = makeState(0, 0, kReservedOne | kParity | (1ULL << 9) | (1ULL << 12));
  state.gpr[4] = 0x1010;
  error.clear();
  exit = lifted.run({0x9d}, state, error, &memory);
  const std::uint64_t writable =
      kStatusMask | direction | (1ULL << 8) | (1ULL << 14) |
      (1ULL << 18) | (1ULL << 21);
  const std::uint64_t expected_pop =
      ((kReservedOne | kParity | (1ULL << 9) | (1ULL << 12)) & ~writable) |
      (popped_flags & writable);
  ok &= expect(exit && state.gpr[4] == 0x1018 && state.rflags == expected_pop,
               "POPFQ updates user flags and preserves privileged bits: " + error);

  state = makeState(0, 0x123456789abcdef0ULL, kReservedOne | kStatusMask);
  const GuestCpuStateV1 pause_before = state;
  error.clear();
  exit = lifted.run({0xf3, 0x90}, state, error);
  ok &= expect(exit && state.gpr[0] == pause_before.gpr[0] &&
                   state.rflags == pause_before.rflags,
               "PAUSE is an architectural state no-op: " + error);
  return ok;
}

bool testTerminalCliValidation() {
  const IrEmitter emitter;
  DecodedInstruction cli;
  cli.address = Va{kEntryVa};
  cli.length = 1;
  cli.opcode = Opcode::Cli;
  cli.flow = FlowKind::Fallthrough;
  const std::array terminal{cli};
  auto emitted = emitter.emit(terminal, Va{kEntryVa});
  bool ok = expect(static_cast<bool>(emitted),
                   "linear emitter accepts terminal CLI with public fallthrough flow");
  if (emitted) {
    ok &= expect(emitted.value().text.find("ret i32 7") != std::string::npos &&
                     emitted.value().text.find("unreachable") != std::string::npos,
                 "terminal CLI emits privilege exit and closes the synthetic continuation");
  }
  DecodedInstruction ret;
  ret.address = Va{kEntryVa + 1};
  ret.length = 1;
  ret.opcode = Opcode::Ret;
  ret.flow = FlowKind::Return;
  const std::array early{cli, ret};
  auto rejected = emitter.emit(early, Va{kEntryVa});
  ok &= expect(!rejected, "linear emitter rejects instructions supplied after CLI");
  if (!rejected) {
    ok &= expectDiagnostic(rejected.error(), DiagnosticStage::IrEmitter,
                           DiagnosticCode::IrEarlyReturn, Va{kEntryVa},
                           "CLI early terminator");
  }

  DecodedInstruction jump;
  jump.address = Va{kEntryVa};
  jump.length = 2;
  jump.opcode = Opcode::Jmp;
  jump.flow = FlowKind::DirectBranch;
  jump.target = Va{kEntryVa + 2};
  cli.address = *jump.target;
  const std::array graph{jump, cli};
  ok &= expect(static_cast<bool>(emitter.emit(graph, Va{kEntryVa})),
               "direct graph emitter requires no CLI successor");
  ret.address = Va{kEntryVa + 3};
  const std::array unreachable{jump, cli, ret};
  auto dead = emitter.emit(unreachable, Va{kEntryVa});
  ok &= expect(!dead, "direct graph rejects instructions reachable only by CLI fallthrough");
  if (!dead) {
    ok &= expectDiagnostic(dead.error(), DiagnosticStage::IrEmitter,
                           DiagnosticCode::IrInvalidInstruction, Va{kEntryVa},
                           "unreachable instruction after CLI");
  }
  return ok;
}

bool testScalarValidation() {
  const IrEmitter emitter;
  const auto rejects = [&](Opcode opcode, std::vector<Operand> operands,
                           DiagnosticCode code, const char* name) {
    DecodedInstruction instruction;
    instruction.address = Va{kEntryVa};
    instruction.length = 1;
    instruction.opcode = opcode;
    instruction.operands = std::move(operands);
    DecodedInstruction ret;
    ret.address = Va{kEntryVa + 1};
    ret.length = 1;
    ret.opcode = Opcode::Ret;
    ret.flow = FlowKind::Return;
    const std::array sequence = {instruction, ret};
    auto result = emitter.emit(sequence, Va{kEntryVa});
    if (!expect(!result, std::string(name) + ": emitter rejects form")) {
      return false;
    }
    return expectDiagnostic(result.error(), DiagnosticStage::IrEmitter, code,
                            Va{kEntryVa}, name);
  };

  bool ok = true;
  ok &= rejects(
      Opcode::Mov,
      {RegisterOperand{Gpr::Rax, RegisterWidth::Bits128},
       ImmediateOperand{0, 64, false}},
      DiagnosticCode::IrInvalidInstruction, "Bits128 is not a scalar GPR form");
  ok &= rejects(
      Opcode::Mov,
      {RegisterOperand{Gpr::Rax, RegisterWidth::Bits64}, VectorOperand{0}},
      DiagnosticCode::IrInvalidInstruction, "vector operand is not a scalar source");
  ok &= rejects(
      Opcode::SetE,
      {RegisterOperand{Gpr::R8, RegisterWidth::Bits8, true}},
      DiagnosticCode::IrInvalidInstruction, "high byte rejects extended register");
  ok &= rejects(
      Opcode::Movzx,
      {RegisterOperand{Gpr::Rax, RegisterWidth::Bits64},
       RegisterOperand{Gpr::Rax, RegisterWidth::Bits8, true}},
      DiagnosticCode::IrInvalidInstruction, "AH cannot coexist with required REX.W");

  ok &= rejects(Opcode::Bswap, {RegisterOperand{Gpr::Rax, RegisterWidth::Bits8}},
                DiagnosticCode::IrInvalidInstruction, "BSWAP rejects byte destination");
  ok &= rejects(
      Opcode::Shl,
      {RegisterOperand{Gpr::Rax, RegisterWidth::Bits16},
       RegisterOperand{Gpr::Rdx, RegisterWidth::Bits8}},
      DiagnosticCode::IrInvalidInstruction, "shift rejects non-CL count register");
  ok &= rejects(
      Opcode::Shrd,
      {RegisterOperand{Gpr::Rax, RegisterWidth::Bits16},
       RegisterOperand{Gpr::Rdx, RegisterWidth::Bits16},
       ImmediateOperand{1, 0, false}},
      DiagnosticCode::IrInvalidInstruction, "double shift rejects implicit count");
  ok &= rejects(
      Opcode::Cvttss2si,
      {RegisterOperand{Gpr::Rax, RegisterWidth::Bits16}, VectorOperand{1}},
      DiagnosticCode::IrInvalidInstruction, "CVTTSS2SI rejects 16-bit destination");
  ok &= rejects(
      Opcode::Cvttss2si,
      {RegisterOperand{Gpr::Rax, RegisterWidth::Bits32},
       MemoryOperand{Gpr::Rbx, std::nullopt, 1, 0, false, RegisterWidth::Bits64}},
      DiagnosticCode::IrInvalidInstruction, "CVTTSS2SI rejects m64 source");
  MemoryOperand gs_memory;
  gs_memory.gs_relative = true;
  ok &= rejects(Opcode::Lea,
                {RegisterOperand{Gpr::Rax, RegisterWidth::Bits64}, gs_memory},
                DiagnosticCode::IrInvalidInstruction, "GS does not broaden LEA");
  gs_memory.base = Gpr::Rbx;
  ok &= rejects(Opcode::Mov,
                {RegisterOperand{Gpr::Rax, RegisterWidth::Bits64}, gs_memory},
                DiagnosticCode::IrInvalidInstruction, "GS does not broaden base addressing");
  gs_memory.base.reset();
  gs_memory.index = Gpr::Rbx;
  ok &= rejects(Opcode::Mov,
                {RegisterOperand{Gpr::R11, RegisterWidth::Bits64}, gs_memory},
                DiagnosticCode::IrInvalidInstruction, "GS does not broaden index addressing");
  gs_memory.index.reset();
  gs_memory.rip_relative = true;
  ok &= rejects(Opcode::Mov,
                {RegisterOperand{Gpr::R11, RegisterWidth::Bits64}, gs_memory},
                DiagnosticCode::IrInvalidInstruction, "GS does not broaden RIP-relative addressing");
  return ok;
}

bool testNewDeterministicBehavior(const LiftedRunner& lifted) {
  bool ok = true;
  GuestCpuStateV1 state = makeState(0, 0x11111111, kReservedOne | kCarry);
  state.gpr[1] = 0xff00ff00;
  state.gpr[2] = 0xf0f0f0f0;
  std::string error;
  auto exit = lifted.run({0xc4, 0xe2, 0x70, 0xf2, 0xc2}, state, error);
  ok &= expect(exit && state.gpr[0] == 0x00f000f0 &&
                   (state.rflags & (kCarry | kZero | kOverflow)) == 0,
               "ANDN computes complement of first source and clears CF/OF: " + error);

  state = makeState(0, 0, kReservedOne | kOverflow);
  state.gpr[1] = 0xd;
  state.gpr[2] = 0xa;
  error.clear();
  exit = lifted.run({0xc4, 0xe2, 0x72, 0xf5, 0xc2}, state, error);
  ok &= expect(exit && state.gpr[0] == 2 && state.rflags == (kReservedOne | kOverflow),
               "PEXT compresses selected source bits without changing flags: " + error);
  state = makeState(0, 0, kReservedOne | kCarry);
  state.gpr[1] = 3;
  state.gpr[2] = 0xa;
  error.clear();
  exit = lifted.run({0xc4, 0xe2, 0x73, 0xf5, 0xc2}, state, error);
  ok &= expect(exit && state.gpr[0] == 0xa && state.rflags == (kReservedOne | kCarry),
               "PDEP expands low source bits into mask positions: " + error);
  state = makeState(0, 0, kReservedOne | kCarry);
  state.gpr[1] = 0x808;
  state.gpr[2] = 0x12345678;
  error.clear();
  exit = lifted.run({0xc4, 0xe2, 0x70, 0xf7, 0xc2}, state, error);
  ok &= expect(exit && state.gpr[0] == 0x56 &&
                   (state.rflags & (kCarry | kZero | kOverflow)) == 0,
               "BEXTR applies start and length fields: " + error);
  state.gpr[1] = 8;
  state.gpr[2] = 0xffffffff;
  error.clear();
  exit = lifted.run({0xc4, 0xe2, 0x70, 0xf5, 0xc2}, state, error);
  ok &= expect(exit && state.gpr[0] == 0xff &&
                   (state.rflags & (kCarry | kZero | kOverflow)) == 0,
               "BZHI masks upper source bits: " + error);
  state.gpr[1] = 8;
  error.clear();
  exit = lifted.run({0xc4, 0xe2, 0x78, 0xf3, 0xc9}, state, error);
  ok &= expect(exit && state.gpr[0] == 0 && (state.rflags & kZero) != 0,
               "BLSR clears the lowest set bit: " + error);

  TestMemory host;
  state = makeState(0, 7, kReservedOne | kCarry);
  state.gpr[1] = 2;
  error.clear();
  exit = lifted.run({0x0f, 0xa2}, state, error, &host);
  ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::HostUnavailable) &&
                   state.gpr[0] == 7 && state.rip == kEntryVa,
               "CPUID without a host callback exits without changing guest state: " + error);
  host.cpuid_available = true;
  host.cpuid_value = {3, 5, 7, 11};
  error.clear();
  exit = lifted.run({0x0f, 0xa2}, state, error, &host);
  ok &= expect(exit && state.gpr[0] == 3 && state.gpr[3] == 5 &&
                   state.gpr[1] == 7 && state.gpr[2] == 11 &&
                   state.rflags == (kReservedOne | kCarry),
               "CPUID uses four host-defined registers and preserves flags: " + error);
  host.rdtsc_available = true;
  host.rdtsc_value = 0x12345678abcdef01ULL;
  error.clear();
  exit = lifted.run({0x0f, 0x31}, state, error, &host);
  ok &= expect(exit && state.gpr[0] == 0xabcdef01 &&
                   state.gpr[2] == 0x12345678,
               "RDTSC splits callback result across EDX:EAX: " + error);
  state.gpr[1] = 2;
  host.xgetbv_available = true;
  host.xgetbv_index = 2;
  host.xgetbv_value = 0x1020304050607080ULL;
  error.clear();
  exit = lifted.run({0x0f, 0x01, 0xd0}, state, error, &host);
  ok &= expect(exit && state.gpr[0] == 0x50607080 &&
                   state.gpr[2] == 0x10203040,
               "XGETBV uses ECX input and returns EDX:EAX: " + error);
  error.clear();
  exit = lifted.run({0xfa}, state, error, &host);
  ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::PrivilegedInstruction) &&
                   state.rip == kEntryVa,
               "CLI is privileged and exits without emulated side effects: " + error);
  TestMemory data;
  data.base = 0x1000;
  data.bytes.assign(82, 0);
  data.bytes[64] = 0x91;
  data.bytes[65] = 0x92;
  data.bytes[66] = 0x93;
  state = makeState(0, 0, kReservedOne | kCarry);
  state.gpr[1] = 3;
  state.gpr[6] = 0x1040;
  state.gpr[7] = 0x1050;
  error.clear();
  exit = lifted.run({0xf3, 0xa4}, state, error, &data);
  ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                   data.bytes[80] == 0x91 && data.bytes[81] == 0x92 &&
                   state.gpr[1] == 1 && state.gpr[6] == 0x1042 &&
                   state.gpr[7] == 0x1052 && state.rip == kEntryVa,
               "REP MOVSB preserves exactly completed iterations on later fault: " + error);

  data.bytes.assign(16, 0);
  data.read_only_begin = 0x1008;
  data.read_only_end = 0x100c;
  state = makeState(0, 0x1008, kReservedOne | kCarry);
  state.gpr[1] = 1;
  error.clear();
  exit = lifted.run({0x0f, 0xc1, 0x08}, state, error, &data);
  ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                   state.gpr[0] == 0x1008 && state.gpr[1] == 1 &&
                   state.rflags == (kReservedOne | kCarry) &&
                   data.atomic_rmws == 1 && data.bytes[8] == 0,
               "XADD atomic callback fault leaves registers, flags and memory unchanged: " +
                   error);
  data.read_only_begin = data.read_only_end = 0;
  state = makeState(0, 0x1001, kReservedOne);
  const auto reads_before = data.reads;
  error.clear();
  exit = lifted.run({0x66, 0x0f, 0x6f, 0x00}, state, error, &data);
  ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                   state.rip == kEntryVa && data.reads == reads_before,
               "MOVDQA rejects unaligned memory before invoking guest callback: " + error);
  for (const std::uint8_t opcode : {0x28, 0x29}) {
    const auto reads = data.reads;
    const auto writes = data.writes;
    const auto initial = state;
    exit = lifted.run({0x66, 0x0f, opcode, 0}, state, error);
    ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                     state.rip == kEntryVa && data.reads == reads && data.writes == writes &&
                     std::memcmp(state.xmm[0], initial.xmm[0], 16) == 0,
                 "unaligned MOVAPD faults before either memory callback: " + error);
  }
  {
    TestMemory memory{0x2000, Bytes{7, 9, 7}};
    auto input = makeState(0, 0, kReservedOne | kCarry);
    input.gpr[1] = 2;
    input.gpr[6] = 0x2000;
    input.gpr[7] = 0x2002;
    exit = lifted.run({0xf3, 0xa6}, input, error, &memory);
    ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                     input.rip == kEntryVa && input.gpr[1] == 1 &&
                     input.gpr[6] == 0x2001 && input.gpr[7] == 0x2003 &&
                     (input.rflags & (kZero | kCarry)) == kZero,
                 "REPE CMPSB faults without committing a partially read iteration: " + error);
  }
  state = makeState(0, 0x1001, kReservedOne);
  const auto paddd_reads_before = data.reads;
  error.clear();
  exit = lifted.run({0x66, 0x0f, 0xfe, 0x00}, state, error, &data);
  ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                   state.rip == kEntryVa && data.reads == paddd_reads_before,
               "PADDD rejects unaligned m128 before invoking guest callback: " + error);

  // Carries wrap within each byte; they must not spill into adjacent lanes.
  constexpr std::array<std::uint8_t, 4> byte_lhs{0xff, 0x7f, 0x80, 0};
  constexpr std::array<std::uint8_t, 4> byte_rhs{1, 1, 0x7f, 0xff};
  constexpr std::array<std::uint8_t, 4> byte_sum{0, 0x80, 0xff, 0xff};
  for (const Bytes& code : {Bytes{0x66, 0x0f, 0xfc, 0xc1},
                            Bytes{0x66, 0x0f, 0xfc, 0x00}}) {
    state = makeState(0, data.base, kReservedOne | kStatusMask);
    for (unsigned i = 0; i < 16; ++i) {
      state.xmm[0][i] = byte_lhs[i % 4];
      state.xmm[1][i] = data.bytes[i] = byte_rhs[i % 4];
    }
    error.clear();
    exit = lifted.run(code, state, error, &data);
    ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                     state.rflags == (kReservedOne | kStatusMask),
                 "PADDB completes without changing flags: " + error);
    for (unsigned i = 0; i < 16; ++i) {
      ok &= expect(state.xmm[0][i] == byte_sum[i % 4] &&
                       state.xmm[1][i] == byte_rhs[i % 4] &&
                       data.bytes[i] == byte_rhs[i % 4],
                   "PADDB wraps each byte and preserves its source");
    }
  }
  for (const auto address : {data.base + 1, data.base + 16}) {
    state = makeState(0, address, kReservedOne | kCarry);
    std::fill_n(state.xmm[0], 16, 0xa5);
    const auto before = state;
    const auto reads_before_paddb = data.reads;
    error.clear();
    exit = lifted.run({0x66, 0x0f, 0xfc, 0x00}, state, error, &data);
    ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                     state.rip == kEntryVa &&
                     std::memcmp(state.xmm[0], before.xmm[0], 16) == 0 &&
                     state.rflags == before.rflags &&
                     data.reads == reads_before_paddb + (address == data.base + 16 ? 1 : 0),
                 "PADDB alignment/read faults preserve destination and flags: " + error);
  }
  return ok;
}

bool testGsMoffs(const LiftedRunner& lifted) {
  bool ok = true;
  constexpr std::uint64_t old = 0xfedcba9876543210ULL;
  for (const unsigned size : {1u, 2u, 4u, 8u}) {
    for (const bool store : {false, true}) {
      struct Form {
        bool modrm;
        std::uint64_t offset;
      };
      for (const Form form : {Form{false, 0x30}, Form{false, 0x188},
                              Form{true, 0x10}, Form{true, std::uint64_t{0} - 0x30}}) {
        const auto offset = form.offset;
        const unsigned reg = form.modrm ? 11 : 0;
        Bytes code{0x65};
        if (size == 2) {
          code.push_back(0x66);
        }
        if (form.modrm) {
          code.push_back(size == 8 ? 0x4c : 0x44);
          code.push_back(static_cast<std::uint8_t>(
              store ? (size == 1 ? 0x88 : 0x89) : (size == 1 ? 0x8a : 0x8b)));
          code.insert(code.end(), {0x1c, 0x25}); // R11, absolute signed disp32.
        } else {
          if (size == 8) {
            code.push_back(0x48);
          }
          code.push_back(static_cast<std::uint8_t>(
              store ? (size == 1 ? 0xa2 : 0xa3) : (size == 1 ? 0xa0 : 0xa1)));
        }
        for (unsigned shift = 0; shift < (form.modrm ? 32u : 64u); shift += 8) {
          code.push_back(static_cast<std::uint8_t>(offset >> shift));
        }
        std::string error;
        auto compiled = lifted.compile(code, error);
        if (!expect(compiled.has_value(), "GS absolute MOV compiles: " + error)) {
          ok = false;
          continue;
        }
        const std::uint64_t mask = size == 8 ? ~0ULL : (1ULL << (size * 8)) - 1;
        const auto memory_offset = std::uint64_t{0x7000} + offset - 0x6f00;
        const auto seededMemory = [&] {
          TestMemory memory{0x6f00, Bytes(0x300, 0xaa)};
          std::memcpy(memory.bytes.data() + memory_offset, &old, size);
          return memory;
        };
        auto state = makeState(reg, 0x123456789abcdef0ULL, 0x202 | kCarry | kOverflow);
        state.gs_base = 0x7000;
        const auto before = state;
        auto expected = before;
        expected.rip = kEntryVa + code.size();
        if (!store) {
          expected.gpr[reg] = size == 4 ? old & mask : (before.gpr[reg] & ~mask) | (old & mask);
        }
        auto memory = seededMemory();
        const auto before_bytes = memory.bytes;
        auto expected_bytes = before_bytes;
        if (store) {
          std::memcpy(expected_bytes.data() + memory_offset, &before.gpr[reg], size);
        }
        const auto exit = lifted.execute(*compiled, state, error, &memory);
        ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                         std::memcmp(&state, &expected, sizeof(state)) == 0 &&
                         memory.bytes == expected_bytes && memory.reads == (store ? 0u : 1u) &&
                         memory.writes == (store ? 1u : 0u) && memory.atomic_rmws == 0,
                     "GS absolute MOV uses guest base, exact width and ordinary callback: " + error);

        state = before;
        state.gs_base += 0x1000;
        expected = state;
        expected.rip = kEntryVa;
        memory = seededMemory();
        const auto fault = lifted.execute(*compiled, state, error, &memory);
        ok &= expect(fault && *fault == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                         std::memcmp(&state, &expected, sizeof(state)) == 0 &&
                         memory.bytes == before_bytes && memory.reads == (store ? 0u : 1u) &&
                         memory.writes == (store ? 1u : 0u),
                     "GS callback fault preserves full pre-instruction state and guest base");

        state = before;
        expected = before;
        expected.rip = kEntryVa;
        const GuestMemoryV1 unavailable{};
        const auto missing = compiled->function(&state, &unavailable);
        ok &= expect(missing == static_cast<std::uint32_t>(LiftExitCode::HostUnavailable) &&
                         std::memcmp(&state, &expected, sizeof(state)) == 0,
                     "GS absolute MOV never substitutes implicit host GS for absent callbacks");

        if (size > 1) {
          state = before;
          state.gs_base = ~0ULL - offset;
          expected = state;
          expected.rip = kEntryVa;
          memory = seededMemory();
          const auto wrapped = lifted.execute(*compiled, state, error, &memory);
          ok &= expect(wrapped && *wrapped == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                           std::memcmp(&state, &expected, sizeof(state)) == 0 &&
                           memory.bytes == before_bytes && memory.reads == 0 && memory.writes == 0,
                       "GS final access-span overflow faults before a callback");
        }

        TestMemory wrapped_memory{0x10, Bytes(16, 0xaa)};
        std::memcpy(wrapped_memory.bytes.data(), &old, size);
        auto wrapped_bytes = wrapped_memory.bytes;
        state = before;
        state.gs_base = std::uint64_t{0x10} - offset;
        expected = state;
        expected.rip = kEntryVa + code.size();
        if (store) {
          std::memcpy(wrapped_bytes.data(), &state.gpr[reg], size);
        } else {
          expected.gpr[reg] = size == 4 ? old & mask : (before.gpr[reg] & ~mask) | (old & mask);
        }
        const auto modular = lifted.execute(*compiled, state, error, &wrapped_memory);
        ok &= expect(modular && *modular == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                         std::memcmp(&state, &expected, sizeof(state)) == 0 &&
                         wrapped_memory.bytes == wrapped_bytes &&
                         wrapped_memory.reads == (store ? 0u : 1u) &&
                         wrapped_memory.writes == (store ? 1u : 0u),
                     "GS base plus signed absolute offset wraps modulo 2^64 before range checking");
      }
    }
  }
  return ok;
}

bool testLockCmpxchg(const LiftedRunner& lifted) {
  struct Form {
    Bytes code;
    unsigned size;
  };
  const Form forms[]{
      {{0xf0, 0x0f, 0xb0, 0x0c, 0x2b}, 1},
      {{0xf0, 0x66, 0x0f, 0xb1, 0x0c, 0x2b}, 2},
      {{0xf0, 0x0f, 0xb1, 0x0c, 0x2b}, 4},
      {{0xf0, 0x48, 0x0f, 0xb1, 0x0c, 0x2b}, 8},
  };
  bool ok = true;
  for (const Form& form : forms) {
    std::string error;
    auto compiled = lifted.compile(form.code, error);
    if (!expect(compiled.has_value(), "LOCK CMPXCHG compiles: " + error)) {
      ok = false;
      continue;
    }
    const std::uint64_t mask = form.size == 8 ? ~0ULL : (1ULL << (form.size * 8)) - 1;
    const auto initialState = [&](bool equal) {
      auto state = makeState(0, (0x76543210abcdef00ULL & ~mask) | (equal ? 5 : 3),
                             0x202 | kCarry | kOverflow);
      state.gpr[1] = 0x1234567800000009ULL;
      state.gpr[3] = 0x1004;
      state.gpr[5] = 4;
      return state;
    };
    const auto seededMemory = [&] {
      TestMemory memory{0x1000, Bytes(32, 0xaa)};
      const std::uint64_t old = 5;
      std::memcpy(memory.bytes.data() + 8, &old, form.size);
      return memory;
    };
    for (const bool equal : {true, false}) {
      auto state = initialState(equal);
      const auto before = state;
      auto memory = seededMemory();
      auto expected_bytes = memory.bytes;
      if (equal) {
        std::memcpy(expected_bytes.data() + 8, &state.gpr[1], form.size);
      }
      const auto exit = lifted.execute(*compiled, state, error, &memory);
      const std::uint64_t expected_rax =
          equal ? before.gpr[0] : form.size == 4 ? 5 : (before.gpr[0] & ~mask) | 5;
      const std::uint64_t expected_flags =
          (before.rflags & ~kStatusMask) | (equal ? kZero | kParity : kCarry | kAdjust | kSign);
      ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                       state.rip == kEntryVa + form.code.size() &&
                       state.gpr[0] == expected_rax && state.gpr[1] == before.gpr[1] &&
                       state.rflags == expected_flags && memory.bytes == expected_bytes &&
                       memory.atomic_rmws == 1 && memory.reads == 0 && memory.writes == 0,
                   std::string("LOCK CMPXCHG ") + (equal ? "success" : "mismatch") +
                       " size=" + std::to_string(form.size) + ": " + error);
    }
    auto state = initialState(true);
    auto expected_state = state;
    expected_state.rip = kEntryVa;
    auto memory = seededMemory();
    const auto before_bytes = memory.bytes;
    memory.read_only_begin = 0x1008;
    memory.read_only_end = 0x1008 + form.size;
    const auto exit = lifted.execute(*compiled, state, error, &memory);
    ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                     std::memcmp(&state, &expected_state, sizeof(state)) == 0 &&
                     memory.bytes == before_bytes && memory.atomic_rmws == 1 &&
                     memory.reads == 0 && memory.writes == 0,
                 "LOCK CMPXCHG callback fault preserves all pre-instruction state");

    state = initialState(true);
    memory = seededMemory();
    // Exposing private stack backing must not bypass the atomic callback.
    GuestMemoryV1 callbacks{&memory, &TestMemory::read, &TestMemory::write};
    callbacks.stack_bytes = memory.bytes.data();
    callbacks.stack_base = memory.base;
    callbacks.stack_size = memory.bytes.size();
    const auto unavailable = compiled->function(&state, &callbacks);
    ok &= expect(unavailable == static_cast<std::uint32_t>(LiftExitCode::HostUnavailable) &&
                     std::memcmp(&state, &expected_state, sizeof(state)) == 0 &&
                     memory.bytes == before_bytes && memory.atomic_rmws == 0 &&
                     memory.reads == 0 && memory.writes == 0,
                 "missing atomic callback does not split or directly map LOCK CMPXCHG");
    callbacks.atomic_rmw = [](void* context, std::uint64_t, std::uint32_t,
                              GuestAtomicMemoryOperation, std::uint64_t,
                              std::uint64_t, std::uint64_t* old) -> std::uint32_t {
      ++static_cast<TestMemory*>(context)->atomic_rmws;
      *old = ~0ULL; // Invalid output on failure must never reach architectural state.
      return 7;
    };
    state = initialState(true);
    const auto poisoned_fault = compiled->function(&state, &callbacks);
    ok &= expect(poisoned_fault == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                     std::memcmp(&state, &expected_state, sizeof(state)) == 0 &&
                     memory.bytes == before_bytes && memory.atomic_rmws == 1 &&
                     memory.reads == 0 && memory.writes == 0,
                 "nonzero atomic status ignores poisoned old-value output");
    memory.atomic_rmws = 0;
    callbacks.atomic_rmw = &TestMemory::atomicRmw;
    state = initialState(true);
    const auto mapped_exit = compiled->function(&state, &callbacks);
    ok &= expect(mapped_exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                     memory.atomic_rmws == 1 && memory.reads == 0 && memory.writes == 0,
                 "LOCK CMPXCHG retains atomic callback with private stack opt-in");
    if (form.size > 1) {
      state = initialState(true);
      state.gpr[3] = ~0ULL;
      state.gpr[5] = 0;
      expected_state = state;
      expected_state.rip = kEntryVa;
      memory = seededMemory();
      const auto wrapped = lifted.execute(*compiled, state, error, &memory);
      ok &= expect(wrapped && *wrapped == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                       std::memcmp(&state, &expected_state, sizeof(state)) == 0 &&
                       memory.bytes == before_bytes && memory.atomic_rmws == 0,
                   "wrapped LOCK CMPXCHG faults before the atomic callback");
    }
  }
  return ok;
}

// --- Native differential --------------------------------------------------

#ifdef MERGEN_V2_NATIVE_ORACLE
std::uint64_t nextRandom(std::uint64_t& seed) {
  seed ^= seed << 13;
  seed ^= seed >> 7;
  seed ^= seed << 17;
  return seed;
}

// Runs `code` from `initial` both lifted and natively and compares all GPRs,
// the status flags not listed in `ignored_status`, and, when `memory_image`
// is given, the data page. `registers` are the GPRs the code reads or writes.
bool compareWithNative(const LiftedRunner& lifted, const NativeRunner& native,
                       const std::string& name, const Bytes& code,
                       const GuestCpuStateV1& initial,
                       const std::vector<std::uint8_t>& registers,
                       std::uint64_t ignored_status, const Bytes* memory_image = nullptr,
                       const std::vector<std::uint8_t>& xmm_registers = {}) {
  GuestCpuStateV1 lifted_state = initial;
  GuestCpuStateV1 native_state = initial;
  TestMemory memory;
  if (memory_image != nullptr) {
    memory.base = reinterpret_cast<std::uint64_t>(native.data());
    memory.bytes = *memory_image;
    std::memcpy(native.data(), memory_image->data(), memory_image->size());
  }
  std::string error;
  const auto exit = lifted.run(code, lifted_state, error, &memory);
  if (!expect(exit.has_value(), name + ": " + error)) {
    return false;
  }
  if (!expect(native.run(code, registers, native_state, xmm_registers),
              name + ": native thunk fits")) {
    return false;
  }
  const std::uint64_t compared = kStatusMask & ~ignored_status;
  bool ok = expect(*exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending),
                   name + ": lifted code runs to RET");
  for (std::size_t index = 0; index < 16; ++index) {
    ok &= expect(lifted_state.gpr[index] == native_state.gpr[index],
                 name + ": GPR " + std::to_string(index) + " matches hardware");
  }
  ok &= expect((lifted_state.rflags & compared) == (native_state.rflags & compared),
               name + ": status flags match hardware");
  if (memory_image != nullptr) {
    ok &= expect(std::memcmp(memory.bytes.data(), native.data(), memory.bytes.size()) == 0,
                 name + ": memory matches hardware");
  }
  for (const std::uint8_t reg : xmm_registers) {
    ok &= expect(std::memcmp(lifted_state.xmm[reg], native_state.xmm[reg], 16) == 0,
                 name + ": XMM " + std::to_string(reg) + " matches hardware");
  }
  ok &= expect(lifted_state.mxcsr == native_state.mxcsr, name + ": MXCSR matches hardware");
  return ok;
}

bool testNativeLockSub(const LiftedRunner& lifted) {
  NativeRunner native;
  if (!expect(native.available(), "LOCK SUB native oracle is available")) {
    return false;
  }
  const auto base = reinterpret_cast<std::uint64_t>(native.data());
  constexpr std::size_t offset = 64; // Page backing is naturally aligned for every width.
  struct Form {
    Bytes code;
    unsigned size;
    bool register_source;
    std::uint64_t rhs;
  };
  std::vector<Form> forms;
  for (const unsigned size : {1u, 2u, 4u, 8u}) {
    Bytes prefix{0xf0};
    if (size == 2) {
      prefix.push_back(0x66);
    }
    prefix.push_back(size == 8 ? 0x49 : 0x41);
    Bytes code = prefix;
    code.insert(code.end(), {static_cast<std::uint8_t>(size == 1 ? 0x28 : 0x29), 0x0b});
    forms.push_back({code, size, true, 0}); // LOCK SUB [r11], CL/CX/ECX/RCX.
    for (const std::uint8_t immediate : {std::uint8_t{1}, std::uint8_t{0xff},
                                        std::uint8_t{0x80}}) {
      code = prefix;
      code.insert(code.end(), {static_cast<std::uint8_t>(size == 1 ? 0x80 : 0x83),
                               0x2b, immediate});
      const std::uint64_t rhs =
          size == 1 || immediate < 0x80 ? immediate : ~0ULL - (0xff - immediate);
      forms.push_back({code, size, false, rhs});
    }
    if (size > 1) {
      for (const std::uint32_t immediate : {1u, size == 2 ? 0x8000u : 0x80000000u}) {
        code = prefix;
        code.insert(code.end(), {0x81, 0x2b});
        if (size == 2) {
          code.push_back(static_cast<std::uint8_t>(immediate));
          code.push_back(static_cast<std::uint8_t>(immediate >> 8));
        } else {
          appendImm32(code, immediate);
        }
        const std::uint64_t rhs =
            size == 8 && immediate == 0x80000000u ? 0xffffffff80000000ULL : immediate;
        forms.push_back({code, size, false, rhs});
      }
    }
  }
  struct AtomicMemory : TestMemory {
    std::uint32_t expected_size = 0;
    std::uint64_t expected_operand = 0;
    bool bad_contract = false;
    bool fault = false;
  };
  const auto callbacksFor = [](AtomicMemory& memory) {
    GuestMemoryV1 callbacks{static_cast<TestMemory*>(&memory), &TestMemory::read,
                            &TestMemory::write};
    callbacks.stack_bytes = memory.bytes.data();
    callbacks.stack_base = memory.base;
    callbacks.stack_size = memory.bytes.size();
    callbacks.atomic_rmw = [](void* context, std::uint64_t address, std::uint32_t size,
                              GuestAtomicMemoryOperation operation, std::uint64_t operand,
                              std::uint64_t expected, std::uint64_t* old) -> std::uint32_t {
      auto* const memory = static_cast<AtomicMemory*>(static_cast<TestMemory*>(context));
      memory->bad_contract |= address != memory->base + offset ||
                              size != memory->expected_size ||
                              operation != GuestAtomicMemoryOperation::Add ||
                              operand != memory->expected_operand;
      if (memory->fault) {
        ++memory->atomic_rmws;
        *old = ~0ULL; // Poisoned output must not commit on any nonzero status.
        return 7;
      }
      return TestMemory::atomicRmw(context, address, size, operation, operand, expected, old);
    };
    return callbacks;
  };
  bool ok = true;
  for (const Form& form : forms) {
    const std::uint64_t mask = form.size == 8 ? ~0ULL : (1ULL << (form.size * 8)) - 1;
    const std::uint64_t sign = 1ULL << (form.size * 8 - 1);
    const std::string name = "LOCK SUB size=" + std::to_string(form.size) +
                             (form.register_source ? " register" : " immediate") +
                             " rhs=" + std::to_string(form.rhs);
    std::string error;
    auto callback_code = lifted.compile(form.code, error);
    auto flat_code = lifted.compile(form.code, error, mergen::v2::MemoryModel::Flat);
    if (!expect(callback_code && flat_code, name + " compiles in both modes: " + error)) {
      ok = false;
      continue;
    }
    const std::array<std::uint64_t, 10> old_values{
        0, 0, 1, 0x10, sign, sign - 1, mask, 0, 0x0f, 0x12};
    const std::array<std::uint64_t, 10> register_values{
        0, 1, 1, 1, 1, mask, mask, sign, 0x0f, 2};
    GuestCpuStateV1 fault_initial{};
    AtomicMemory fault_memory;
    for (std::size_t index = 0; index < old_values.size(); ++index) {
      const std::uint64_t rhs = (form.register_source ? register_values[index] : form.rhs) & mask;
      // Include equality for every immediate, and vary borrow, OF, AF, PF, ZF and SF.
      const std::uint64_t old = index == 8 && !form.register_source ? rhs : old_values[index];
      for (const std::uint64_t flags : {0x202ULL, 0x202ULL | kStatusMask}) {
        auto initial = makeState(1, (0xa5b6c7d8e9fa0000ULL & ~mask) | rhs, flags);
        initial.gpr[11] = base + offset;
        initial.gs_base = 0x13579bdf2468ace0ULL;
        AtomicMemory memory;
        memory.base = base;
        memory.bytes = Bytes(NativeRunner::kDataSize, 0xaa);
        std::memcpy(memory.bytes.data() + offset, &old, form.size);
        memory.expected_size = form.size;
        memory.expected_operand = (std::uint64_t{0} - rhs) & mask;
        const auto before_bytes = memory.bytes;
        std::memcpy(native.data(), before_bytes.data(), before_bytes.size());
        auto expected_state = initial;
        if (!expect(native.run(form.code, {1, 11}, expected_state), name + ": native thunk fits")) {
          return false;
        }
        Bytes expected_bytes(native.data(), native.data() + before_bytes.size());
        expected_state.rip = kEntryVa + form.code.size();
        expected_state.rflags = (initial.rflags & ~kStatusMask) |
                                (expected_state.rflags & kStatusMask);
        auto callbacks = callbacksFor(memory);
        auto state = initial;
        const auto callback_exit = callback_code->function(&state, &callbacks);
        const std::string vector_name = name + " vector=" + std::to_string(index) +
                                        " flags=" + std::to_string(flags);
        ok &= expect(callback_exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                         std::memcmp(&state, &expected_state, sizeof(state)) == 0 &&
                         memory.bytes == expected_bytes && !memory.bad_contract &&
                         !memory.bad_size && !memory.bad_atomic_operation &&
                         memory.atomic_rmws == 1 && memory.reads == 0 && memory.writes == 0,
                     vector_name + ": one Add(-rhs) commits memory, SUB flags and CPU like native");
        std::memcpy(native.data(), before_bytes.data(), before_bytes.size());
        memory.atomic_rmws = 0;
        state = initial;
        const auto flat_exit = flat_code->function(&state, &callbacks);
        ok &= expect(flat_exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                         std::memcmp(&state, &expected_state, sizeof(state)) == 0 &&
                         std::memcmp(native.data(), expected_bytes.data(), expected_bytes.size()) == 0 &&
                         memory.atomic_rmws == 0 && memory.reads == 0 && memory.writes == 0,
                     vector_name + ": flat atomic memory and architectural state match native");
        if (index == 1 && flags == (0x202ULL | kStatusMask)) {
          fault_initial = initial;
          fault_memory = memory;
          fault_memory.bytes = before_bytes;
          fault_memory.atomic_rmws = 0;
        }
      }
    }
    auto state = fault_initial;
    auto expected_state = state;
    expected_state.rip = kEntryVa;
    const auto before_bytes = fault_memory.bytes;
    auto callbacks = callbacksFor(fault_memory);
    fault_memory.fault = true;
    const auto fault_exit = callback_code->function(&state, &callbacks);
    ok &= expect(fault_exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                     std::memcmp(&state, &expected_state, sizeof(state)) == 0 &&
                     fault_memory.bytes == before_bytes && !fault_memory.bad_contract &&
                     fault_memory.atomic_rmws == 1 && fault_memory.reads == 0 &&
                     fault_memory.writes == 0,
                 name + ": fault ignores poisoned old value and preserves pre-instruction CPU/memory");
    state = fault_initial;
    fault_memory.atomic_rmws = 0;
    callbacks.atomic_rmw = nullptr;
    const auto missing_exit = callback_code->function(&state, &callbacks);
    ok &= expect(missing_exit == static_cast<std::uint32_t>(LiftExitCode::HostUnavailable) &&
                     std::memcmp(&state, &expected_state, sizeof(state)) == 0 &&
                     fault_memory.bytes == before_bytes && fault_memory.atomic_rmws == 0 &&
                     fault_memory.reads == 0 && fault_memory.writes == 0,
                 name + ": absent atomic callback cannot use read/write or private-stack backing");
    if (form.register_source) {
      const Bytes unlocked(form.code.begin() + 1, form.code.end());
      ok &= compareWithNative(lifted, native, "unchanged unlocked SUB size=" +
                              std::to_string(form.size), unlocked, fault_initial,
                              {1, 11}, 0, &before_bytes);
    }
  }
  return ok;
}

bool testNativeControlFlow(const LiftedRunner& lifted) {
  NativeRunner native;
  if (!expect(native.available(), "control-flow native oracle is available")) {
    return false;
  }
  bool ok = true;
  // Both paths merge at ADD; the taken path skips the immediate MOV.
  const Bytes join = {0x83, 0xf8, 0x00, 0x74, 0x05, 0xb8, 0x07, 0, 0, 0,
                      0x83, 0xc0, 0x01};
  for (const std::uint64_t value : {0ULL, 3ULL}) {
    auto state = makeState(0, value, kReservedOne | kCarry);
    ok &= compareWithNative(lifted, native, "conditional join " + std::to_string(value),
                            join, state, {0}, 0);
  }
  // Backward LOOP decrements RCX without changing the flags from STC.
  auto state = makeState(1, 4, kReservedOne | kZero);
  ok &= compareWithNative(lifted, native, "backward loop",
                          {0xf9, 0xe2, 0xfe}, state, {1}, 0);
  // LOOP[E/NE] tests ZF but does not update it; count reaching zero wins.
  for (const std::uint8_t opcode : {0xe1, 0xe0}) {
    for (const std::uint64_t count : {1ULL, 2ULL}) {
      for (const bool zero : {false, true}) {
        state = makeState(0, 0, kReservedOne | (zero ? kZero : 0));
        state.gpr[1] = count;
        const Bytes conditional = {opcode, 0x04, 0xb0, 0x09, 0xeb, 0x02, 0xb0, 0x07};
        ok &= compareWithNative(
            lifted, native, "loop condition " + std::to_string(opcode) + " " +
                                std::to_string(count) + " " + std::to_string(zero),
            conditional, state, {0, 1}, 0);
      }
    }
  }
  // A small bytecode dispatcher: [1] adds five, [2] adds nine, all other
  // bytes add one. Each byte advances the VM instruction pointer; ECX bounds
  // the interpreter loop.
  const Bytes vm = {0x41, 0x0f, 0xb6, 0x00, 0x49, 0xff, 0xc0, 0x3c, 0x01,
                    0x75, 0x06, 0x49, 0x83, 0xc2, 0x05, 0xeb, 0x0d, 0x3c,
                    0x02, 0x75, 0x06, 0x49, 0x83, 0xc2, 0x09, 0xeb, 0x03,
                    0x49, 0xff, 0xc2, 0xff, 0xc9, 0x75, 0xde};
  Bytes program(32, 0);
  program[0] = 1;
  program[1] = 2;
  program[2] = 7;
  program[3] = 1;
  state = makeState(0, 0, kReservedOne | kCarry);
  state.gpr[1] = 4;
  state.gpr[8] = reinterpret_cast<std::uint64_t>(native.data());
  state.gpr[10] = 100;
  ok &= compareWithNative(lifted, native, "VM bytecode dispatch loop", vm, state,
                          {0, 1, 8, 10}, 0, &program);
  TestMemory vm_memory;
  vm_memory.base = reinterpret_cast<std::uint64_t>(native.data());
  vm_memory.bytes = program;
  GuestCpuStateV1 vm_state = state;
  std::string vm_error;
  const auto vm_exit = lifted.run(vm, vm_state, vm_error, &vm_memory);
  ok &= expect(vm_exit && *vm_exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending),
               "VM fixture executes: " + vm_error);
  ok &= expect(vm_state.gpr[0] == 1 && vm_state.gpr[1] == 0 &&
                   vm_state.gpr[8] == vm_memory.base + 4 && vm_state.gpr[10] == 120 &&
                   vm_state.rip == kEntryVa + vm.size(),
               "VM input [1,2,7,1], count 4, accumulator 100 -> "
               "opcode 1, count 0, ip +4, accumulator 120");
  ok &= expect((vm_state.rflags & kStatusMask) == (kZero | kParity),
               "VM loop final status flags are ZF|PF");
  ok &= expect(vm_memory.bytes == program, "VM dispatch leaves bytecode memory unchanged");
  // ISA oracle for the synthetic recovery fixture's ordered affine relocation.
  // Targets are data here: this thunk never executes an indirect guest target.
  const Bytes relocate{
      0x48, 0x81, 0x07, 0x34, 0x12, 0, 0, // add qword [rdi],0x1234
      0x48, 0x01, 0x0f,                   // add [rdi],rcx
      0x48, 0x81, 0x2f, 0x34, 0x12, 0, 0, // sub qword [rdi],0x1234
      0x48, 0x83, 0xc7, 8, 0xff, 0xca, 0x75, 0xe7,
      0x48, 0x8b, 0x47, 0x98};            // mov rax,[rdi-104], original slot 3
  for (const unsigned passes : {1u, 2u}) {
    Bytes table(128, 0);
    for (unsigned slot = 0; slot < 16; ++slot) {
      writeU64(table, slot * 8, kSectionRva + (slot % 2 == 0 ? 0xc0 : 0xe0) +
                                      (passes == 2 ? kImageBase : 0));
    }
    state = makeState(0, 0, kReservedOne);
    state.gpr[1] = kImageBase;
    state.gpr[2] = 16;
    state.gpr[7] = reinterpret_cast<std::uint64_t>(native.data());
    ok &= compareWithNative(lifted, native,
                            "per-slot affine relocation pass " + std::to_string(passes),
                            relocate, state, {0, 1, 2, 7}, 0, &table);
  }
  return ok;
}

bool testNativeScalarWave(const LiftedRunner& lifted) {
  NativeRunner native;
  if (!expect(native.available(), "scalar native oracle executable memory is available")) {
    return false;
  }

  bool ok = true;
  GuestCpuStateV1 state =
      makeState(0, 0x1122334455668088ULL, kReservedOne | kCarry | kOverflow);
  ok &= compareWithNative(lifted, native, "movzx/movsx AH",
                          {0x0f, 0xb6, 0xcc, 0x0f, 0xbe, 0xd4},
                          state, {0, 1, 2}, 0);

  state = makeState(0, 0x1122334455667780ULL, kReservedOne | kZero);
  state.gpr[2] = 0xabcdef0123456789ULL;
  ok &= compareWithNative(lifted, native, "cbw/cwd",
                          {0x66, 0x98, 0x66, 0x99}, state, {0, 2}, 0);

  state = makeState(0, 0x1122334455667f88ULL, kReservedOne | kCarry);
  ok &= compareWithNative(lifted, native, "add ah, 1",
                          {0x80, 0xc4, 0x01}, state, {0}, 0);
  ok &= compareWithNative(lifted, native, "test ah, 80h",
                          {0xf6, 0xc4, 0x80}, state, {0}, 0);
  ok &= compareWithNative(lifted, native, "not ah",
                          {0xf6, 0xd4}, state, {0}, 0);
  ok &= compareWithNative(lifted, native, "neg ah",
                          {0xf6, 0xdc}, state, {0}, 0);
  ok &= compareWithNative(lifted, native, "inc ah",
                          {0xfe, 0xc4}, state, {0}, 0);
  ok &= compareWithNative(lifted, native, "dec ah",
                          {0xfe, 0xcc}, state, {0}, 0);

  state = makeState(0, 0x1122334455668001ULL, kReservedOne | kStatusMask);
  state.gpr[1] = 5;
  ok &= compareWithNative(lifted, native, "add ax, 1",
                          {0x66, 0x83, 0xc0, 0x01}, state, {0}, 0);
  ok &= compareWithNative(lifted, native, "xchg ax, cx",
                          {0x66, 0x87, 0xc8}, state, {0, 1}, 0);
  ok &= compareWithNative(lifted, native, "shl ax, 15",
                          {0x66, 0xc1, 0xe0, 0x0f}, state, {0},
                          kAdjust | kOverflow);
  state.gpr[1] = (state.gpr[1] & ~0xffULL) | 5;
  ok &= compareWithNative(lifted, native, "rcl ah, cl",
                          {0xd2, 0xd4}, state, {0, 1}, kOverflow);

  constexpr std::uint64_t multiply_undefined =
      kSign | kZero | kAdjust | kParity;
  state = makeState(0, 0x1122334455660007ULL, kReservedOne | kStatusMask);
  state.gpr[1] = 9;
  state.gpr[2] = 0xabcdef0123450000ULL;
  ok &= compareWithNative(lifted, native, "mul cx",
                          {0x66, 0xf7, 0xe1}, state, {0, 1, 2},
                          multiply_undefined);
  ok &= compareWithNative(lifted, native, "imul ax, cx",
                          {0x66, 0x0f, 0xaf, 0xc1}, state, {0, 1},
                          multiply_undefined);
  state.gpr[0] = 100;
  state.gpr[1] = 7;
  state.gpr[2] = 0;
  ok &= compareWithNative(lifted, native, "div cx",
                          {0x66, 0xf7, 0xf1}, state, {0, 1, 2},
                          kStatusMask);

  state = makeState(0, 0xabcdef0123456789ULL, kReservedOne | kStatusMask);
  state.gpr[2] = 0x0123456789abcdefULL;
  ok &= compareWithNative(lifted, native, "shld rax, rdx, 4",
                          {0x48, 0x0f, 0xa4, 0xd0, 0x04},
                          state, {0, 2}, kAdjust | kOverflow);
  ok &= compareWithNative(lifted, native, "shrd rax, rdx, 4",
                          {0x48, 0x0f, 0xac, 0xd0, 0x04},
                          state, {0, 2}, kAdjust | kOverflow);
  ok &= compareWithNative(lifted, native, "shld eax, edx, 0",
                          {0x0f, 0xa4, 0xd0, 0x00}, state, {0, 2}, 0);
  ok &= compareWithNative(lifted, native, "shrd eax, edx, 0",
                          {0x0f, 0xac, 0xd0, 0x00}, state, {0, 2}, 0);

  state = makeState(0, 0x0a, kReservedOne | kStatusMask);
  state.gpr[1] = 1;
  ok &= compareWithNative(
      lifted, native, "bt family register",
      {0x48, 0x0f, 0xa3, 0xc8,
       0x48, 0x0f, 0xba, 0xe8, 0x00,
       0x48, 0x0f, 0xba, 0xf0, 0x01,
       0x48, 0x0f, 0xba, 0xf8, 0x03},
      state, {0, 1}, kStatusMask & ~kCarry);

  state = makeState(0, 0x7fffffffffffffffULL, kReservedOne);
  state.gpr[1] = 1;
  ok &= compareWithNative(lifted, native, "xadd overflow",
                          {0x48, 0x0f, 0xc1, 0xc8}, state, {0, 1}, 0);

  state = makeState(0, 5, kReservedOne);
  state.gpr[1] = 9;
  state.gpr[2] = 5;
  ok &= compareWithNative(lifted, native, "cmpxchg equal",
                          {0x48, 0x0f, 0xb1, 0xca}, state, {0, 1, 2}, 0);
  state.gpr[0] = 3;
  state.gpr[2] = 5;
  ok &= compareWithNative(lifted, native, "cmpxchg unequal",
                          {0x48, 0x0f, 0xb1, 0xca}, state, {0, 1, 2}, 0);

  constexpr std::array<std::uint64_t, 16> condition_flags = {
      kOverflow, 0, kCarry, 0, kZero, 0, kCarry, 0,
      kSign, 0, kParity, 0, kSign, 0, kZero, 0,
  };
  for (std::uint8_t code = 0; code < condition_flags.size(); ++code) {
    state = makeState(0, 0x1122334455667788ULL,
                      kReservedOne | condition_flags[code]);
    ok &= compareWithNative(
        lifted, native, "setcc " + std::to_string(code),
        {0x0f, static_cast<std::uint8_t>(0x90 + code), 0xc0},
        state, {0}, 0);
  }

  state = makeState(0, 0x1122334455667788ULL,
                    kReservedOne | kCarry | kAdjust | kZero | kSign | kOverflow);
  ok &= compareWithNative(lifted, native, "lahf", {0x9f}, state, {0}, 0);
  state = makeState(0, 0xd500, kReservedOne | kOverflow);
  ok &= compareWithNative(lifted, native, "sahf", {0x9e}, state, {0}, 0);

  state = makeState(0, 0x123456789abcdef0ULL, kReservedOne | kStatusMask);
  ok &= compareWithNative(lifted, native, "pause", {0xf3, 0x90}, state, {}, 0);
  return ok;
}

bool testNativeDifferential(const LiftedRunner& lifted) {
  NativeRunner native;
  if (!expect(native.available(), "native oracle executable memory is available")) {
    return false;
  }

  const std::vector<std::uint64_t> edge_values = {
      0, 1, 0x0f, 0x10, 0x7f, 0x80, 0xff,
      0x7fffffffULL, 0x80000000ULL, 0xffffffffULL, 0x100000000ULL,
      0x7fffffffffffffffULL, 0x8000000000000000ULL, 0xffffffffffffffffULL};
  const std::vector<std::uint32_t> edge_immediates = {
      0, 1, 0x0f, 0x10, 0x7f, 0x80, 0xff, 0x7fffffffu, 0x80000000u, 0xffffffffu};
  // RBX and RSP are reserved by the native thunk.
  const std::array<std::uint8_t, 6> registers = {0, 1, 2, 9, 15, 5}; // rax rcx rdx r9 r15 rbp
  constexpr std::size_t kCases = 40;

  bool ok = true;
  std::uint64_t seed = 0x9e3779b97f4a7c15ULL;
  // Operations 0-7 are group-1 ALU; 8 is TEST.
  for (std::uint8_t operation = 0; operation < 9; ++operation) {
    const bool is_test = operation == 8;
    // Hardware leaves AF undefined for logical operations; ABI v0 clears it.
    const std::uint64_t ignored = is_test || isLogical(operation) ? kAdjust : 0;
    for (const bool wide : {false, true}) {
      const std::string prefix =
          std::string(is_test ? "test" : kAluNames[operation]) + (wide ? "64" : "32");
      for (std::size_t case_index = 0; case_index < kCases; ++case_index) {
        const std::uint64_t value = case_index < edge_values.size()
                                        ? edge_values[case_index]
                                        : nextRandom(seed);
        const std::uint64_t other = case_index < edge_values.size()
                                        ? edge_values[edge_values.size() - 1 - case_index]
                                        : nextRandom(seed);
        const std::uint32_t imm =
            static_cast<std::uint32_t>(case_index < edge_immediates.size()
                                           ? edge_immediates[case_index]
                                           : nextRandom(seed));
        const std::uint64_t flags_in =
            kReservedOne | (nextRandom(seed) & kStatusMask);
        const std::uint8_t dst = registers[case_index % registers.size()];
        // Every sixth case uses the same register for both operands.
        const std::uint8_t src = registers[(case_index + case_index / 6) % registers.size()];
        const std::string suffix = " #" + std::to_string(case_index);

        GuestCpuStateV1 state = makeState(dst, value, flags_in);
        if (src != dst) {
          state.gpr[src] = other;
        }
        const GuestCpuStateV1 accumulator_state = makeState(0, value, flags_in);

        if (is_test) {
          ok &= compareWithNative(lifted, native, prefix + " r,r" + suffix,
                                  registerForm(0x85, src, dst, wide), state, {dst, src},
                                  ignored);
          ok &= compareWithNative(lifted, native, prefix + " r,imm32" + suffix,
                                  testImm32(dst, wide, imm), state, {dst}, ignored);
          ok &= compareWithNative(lifted, native, prefix + " acc,imm32" + suffix,
                                  testAccumulatorImm32(wide, imm), accumulator_state, {0},
                                  ignored);
          continue;
        }

        ok &= compareWithNative(lifted, native, prefix + " r,imm32" + suffix,
                                groupImm32(operation, dst, wide, imm), state, {dst},
                                ignored);
        ok &= compareWithNative(lifted, native, prefix + " r,imm8" + suffix,
                                groupImm8(operation, dst, wide,
                                          static_cast<std::uint8_t>(imm)),
                                state, {dst}, ignored);
        ok &= compareWithNative(lifted, native, prefix + " acc,imm32" + suffix,
                                accumulatorImm32(operation, wide, imm), accumulator_state,
                                {0}, ignored);
        ok &= compareWithNative(lifted, native, prefix + " r/m,r" + suffix,
                                aluRegisters(operation, dst, src, wide, false), state,
                                {dst, src}, ignored);
        ok &= compareWithNative(lifted, native, prefix + " r,r/m" + suffix,
                                aluRegisters(operation, dst, src, wide, true), state,
                                {dst, src}, ignored);
      }
    }
  }

  // MOV between registers leaves RFLAGS untouched and zero-extends 32-bit writes.
  for (const bool wide : {false, true}) {
    for (std::size_t case_index = 0; case_index < kCases; ++case_index) {
      const std::uint8_t dst = registers[case_index % registers.size()];
      const std::uint8_t src = registers[(case_index + case_index / 6) % registers.size()];
      GuestCpuStateV1 state =
          makeState(dst, nextRandom(seed), kReservedOne | (nextRandom(seed) & kStatusMask));
      if (src != dst) {
        state.gpr[src] = nextRandom(seed);
      }
      const std::string name =
          std::string(wide ? "mov64" : "mov32") + " #" + std::to_string(case_index);
      ok &= compareWithNative(lifted, native, name + " 89", movRegisters(dst, src, wide, false),
                              state, {dst, src}, 0);
      ok &= compareWithNative(lifted, native, name + " 8B", movRegisters(dst, src, wide, true),
                              state, {dst, src}, 0);
    }
  }

  // Multi-instruction chains: flags and register values feed later instructions.
  for (std::size_t case_index = 0; case_index < 32; ++case_index) {
    const std::uint32_t low = static_cast<std::uint32_t>(nextRandom(seed));
    const std::uint32_t high = static_cast<std::uint32_t>(nextRandom(seed));
    Bytes chain = movImm64(1, nextRandom(seed));
    for (const Bytes& part :
         {groupImm32(Add, 1, true, low), groupImm8(Adc, 1, true, 0),
          movRegisters(2, 1, true, true), aluRegisters(Sub, 2, 9, false, false),
          aluRegisters(Sbb, 1, 2, true, true), groupImm32(Cmp, 1, true, low),
          aluRegisters(Adc, 9, 1, true, false), registerForm(0x85, 2, 9, true),
          groupImm8(Adc, 1, false, 1), aluRegisters(Xor, 15, 15, false, true),
          groupImm32(Sbb, 15, true, high)}) {
      chain.insert(chain.end(), part.begin(), part.end());
    }
    const GuestCpuStateV1 state =
        makeState(9, nextRandom(seed), kReservedOne | (nextRandom(seed) & kStatusMask));
    ok &= compareWithNative(lifted, native, "chain #" + std::to_string(case_index), chain,
                            state, {1, 2, 9, 15}, 0);
  }
  return ok;
}

// Unary, multiply, shift/rotate, exchange, and sign-extension instructions.
bool testNativeExtended(const LiftedRunner& lifted) {
  NativeRunner native;
  if (!expect(native.available(), "native oracle executable memory is available")) {
    return false;
  }
  const std::vector<std::uint64_t> edge_values = {
      0, 1, 0x0f, 0x10, 0x7f, 0x80, 0xff,
      0x7fffffffULL, 0x80000000ULL, 0xffffffffULL, 0x100000000ULL,
      0x7fffffffffffffffULL, 0x8000000000000000ULL, 0xffffffffffffffffULL};
  // RBX and RSP are reserved by the native thunk.
  const std::array<std::uint8_t, 6> registers = {0, 1, 2, 9, 15, 5};
  constexpr std::size_t kCases = 32;
  constexpr std::uint64_t kMultiplyUndefined = kSign | kZero | kAdjust | kParity;

  bool ok = true;
  std::uint64_t seed = 0x243f6a8885a308d3ULL;
  const auto valueAt = [&](std::size_t case_index) {
    return case_index < edge_values.size() ? edge_values[case_index] : nextRandom(seed);
  };
  const auto randomFlags = [&]() { return kReservedOne | (nextRandom(seed) & kStatusMask); };

  for (const bool wide : {false, true}) {
    const std::string width = wide ? "64" : "32";
    for (std::size_t case_index = 0; case_index < kCases; ++case_index) {
      const std::string suffix = " #" + std::to_string(case_index);
      const std::uint8_t dst = registers[case_index % registers.size()];
      const std::uint8_t src = registers[(case_index + case_index / 6) % registers.size()];
      GuestCpuStateV1 state = makeState(dst, valueAt(case_index), randomFlags());
      if (src != dst) {
        state.gpr[src] = valueAt(kCases - 1 - case_index);
      }
      // RAX spans small positive, small negative, and full-width multiplicands.
      GuestCpuStateV1 multiply_state = state;
      const std::uint64_t narrow_value = nextRandom(seed) >> (wide ? 40 : 52);
      const std::uint64_t multiplicands[3] = {narrow_value, 0 - narrow_value, nextRandom(seed)};
      multiply_state.gpr[0] = multiplicands[case_index % 3];

      // F7 /2 NOT, /3 NEG; FF /0 INC, /1 DEC; 0F C8+r BSWAP.
      ok &= compareWithNative(lifted, native, "not" + width + suffix,
                              registerForm(0xf7, 2, dst, wide), state, {dst}, 0);
      ok &= compareWithNative(lifted, native, "neg" + width + suffix,
                              registerForm(0xf7, 3, dst, wide), state, {dst}, 0);
      ok &= compareWithNative(lifted, native, "inc" + width + suffix,
                              registerForm(0xff, 0, dst, wide), state, {dst}, 0);
      ok &= compareWithNative(lifted, native, "dec" + width + suffix,
                              registerForm(0xff, 1, dst, wide), state, {dst}, 0);
      ok &= compareWithNative(lifted, native, "bswap" + width + suffix,
                              shortForm({0x0f, 0xc8}, dst, wide), state, {dst}, 0);

      // F7 /4 MUL, /5 IMUL into RDX:RAX; 0F AF, 6B, 69 truncating IMUL.
      ok &= compareWithNative(lifted, native, "mul" + width + suffix,
                              registerForm(0xf7, 4, src, wide), multiply_state, {0, 2, src},
                              kMultiplyUndefined);
      ok &= compareWithNative(lifted, native, "imul1op" + width + suffix,
                              registerForm(0xf7, 5, src, wide), multiply_state, {0, 2, src},
                              kMultiplyUndefined);
      ok &= compareWithNative(lifted, native, "imul r,r" + width + suffix,
                              twoByteForm(0xaf, dst, src, wide), state, {dst, src},
                              kMultiplyUndefined);
      ok &= compareWithNative(lifted, native, "imul r,r,imm8" + width + suffix,
                              withImm8(registerForm(0x6b, dst, src, wide),
                                       static_cast<std::uint8_t>(nextRandom(seed))),
                              state, {dst, src}, kMultiplyUndefined);
      ok &= compareWithNative(lifted, native, "imul r,r,imm32" + width + suffix,
                              withImm32(registerForm(0x69, dst, src, wide),
                                        static_cast<std::uint32_t>(nextRandom(seed))),
                              state, {dst, src}, kMultiplyUndefined);

      // XCHG r/m, reg (87) and XCHG rAX, reg (90+r); MOVSXD; CWDE/CDQE; CDQ/CQO.
      ok &= compareWithNative(lifted, native, "xchg" + width + suffix,
                              registerForm(0x87, src, dst, wide), state, {dst, src}, 0);
      if (dst != 0) {
        ok &= compareWithNative(lifted, native, "xchg rax" + width + suffix,
                                shortForm({0x90}, dst, wide), state, {0, dst}, 0);
      }
      ok &= compareWithNative(lifted, native, "cdqe" + width + suffix,
                              accumulatorForm(0x98, wide), state, {0}, 0);
      ok &= compareWithNative(lifted, native, "cqo" + width + suffix,
                              accumulatorForm(0x99, wide), state, {0, 2}, 0);
      if (wide) {
        ok &= compareWithNative(lifted, native, "movsxd" + suffix,
                                registerForm(0x63, dst, src, true), state, {dst, src}, 0);
      }
    }

    // Shifts and rotates by 1, imm8, and CL. Undefined results: AF for shifts
    // and OF when the masked count exceeds 1. Rotates leave AF unaffected.
    const std::array<const char*, 8> names = {"rol", "ror", "rcl", "rcr",
                                              "shl", "shr", "",    "sar"};
    const std::vector<std::uint8_t> edge_counts = {0,  1,  2,  7,  8,  31, 32,
                                                   33, 63, 64, 65, 95, 255};
    const std::uint8_t count_mask = wide ? 0x3f : 0x1f;
    for (const std::uint8_t operation : {0, 1, 2, 3, 4, 5, 7}) {
      const bool is_rotate = operation < 4;
      for (std::size_t case_index = 0; case_index < kCases; ++case_index) {
        const std::string name =
            std::string(names[operation]) + width + " #" + std::to_string(case_index);
        const std::uint8_t dst = registers[case_index % registers.size()];
        const std::uint8_t count = case_index < edge_counts.size()
                                       ? edge_counts[case_index]
                                       : static_cast<std::uint8_t>(nextRandom(seed));
        const std::uint8_t masked = count & count_mask;
        const std::uint64_t ignored =
            masked == 0 ? 0
                        : (is_rotate ? 0 : kAdjust) | (masked > 1 ? kOverflow : 0);
        GuestCpuStateV1 state = makeState(dst, valueAt(case_index), randomFlags());

        ok &= compareWithNative(lifted, native, name + " imm8",
                                withImm8(registerForm(0xc1, operation, dst, wide), count),
                                state, {dst}, ignored);
        ok &= compareWithNative(lifted, native, name + " by1",
                                registerForm(0xd1, operation, dst, wide), state, {dst},
                                is_rotate ? 0 : kAdjust);
        // CL count; RCX keeps random upper bits and may be the destination.
        GuestCpuStateV1 cl_state = state;
        if (dst != 1) {
          cl_state.gpr[1] = (nextRandom(seed) & ~0xffULL) | count;
        }
        const std::uint8_t cl_masked = static_cast<std::uint8_t>(cl_state.gpr[1]) & count_mask;
        const std::uint64_t cl_ignored =
            cl_masked == 0 ? 0
                           : (is_rotate ? 0 : kAdjust) | (cl_masked > 1 ? kOverflow : 0);
        ok &= compareWithNative(lifted, native, name + " cl",
                                registerForm(0xd3, operation, dst, wide), cl_state, {dst, 1},
                                cl_ignored);
      }
    }
  }
  return ok;
}

bool testNativeCmov(const LiftedRunner& lifted) {
  NativeRunner native;
  if (!expect(native.available(), "conditional-move native oracle is available")) {
    return false;
  }
  constexpr std::array<std::uint64_t, 8> statuses = {
      0, kCarry, kZero, kSign, kOverflow, kParity, kSign | kOverflow, kCarry | kZero};
  bool ok = true;
  for (const auto width : {RegisterWidth::Bits16, RegisterWidth::Bits32,
                           RegisterWidth::Bits64}) {
    const bool wide = width == RegisterWidth::Bits64;
    for (std::uint8_t condition = 0; condition < 16; ++condition) {
      for (const std::uint64_t flags : statuses) {
        GuestCpuStateV1 state =
            makeState(9, 0xabcdef0123456789ULL, kReservedOne | flags);
        state.gpr[10] = 0x98765432fedcba98ULL;
        Bytes code = twoByteForm(static_cast<std::uint8_t>(0x40 + condition), 9, 10, wide);
        if (width == RegisterWidth::Bits16) {
          code.insert(code.begin(), 0x66);
        }
        ok &= compareWithNative(
            lifted, native,
            "cmov" + std::to_string(condition) +
                std::to_string(static_cast<unsigned>(width)) +
                " flags " + std::to_string(flags),
            code, state, {9, 10}, 0);
      }
    }
    GuestCpuStateV1 same = makeState(9, 0xabcdef0123456789ULL, kReservedOne);
    Bytes same_code = twoByteForm(0x40, 9, 9, wide);
    if (width == RegisterWidth::Bits16) {
      same_code.insert(same_code.begin(), 0x66);
    }
    ok &= compareWithNative(lifted, native,
                            "cmovo same register " +
                                std::to_string(static_cast<unsigned>(width)),
                            same_code, same, {9}, 0);
  }
  return ok;
}

bool testNativeCarryControls(const LiftedRunner& lifted) {
  NativeRunner native;
  if (!expect(native.available(), "carry-control native oracle is available")) {
    return false;
  }
  bool ok = true;
  for (const std::uint64_t flags : {0ULL, kCarry, kZero | kOverflow | kParity, kStatusMask}) {
    const GuestCpuStateV1 state = makeState(0, ~0ULL, kReservedOne | flags);
    const std::string suffix = " flags " + std::to_string(flags);
    ok &= compareWithNative(lifted, native, "clc" + suffix, {0xf8}, state, {0}, 0);
    ok &= compareWithNative(lifted, native, "stc" + suffix, {0xf9}, state, {0}, 0);
    ok &= compareWithNative(lifted, native, "cmc" + suffix, {0xf5}, state, {0}, 0);
    ok &= compareWithNative(lifted, native, "clc/cmc/adc" + suffix,
                            {0xf8, 0xf5, 0x48, 0x83, 0xd0, 0}, state, {0}, 0);
    ok &= compareWithNative(lifted, native, "stc/cmc/sbb" + suffix,
                            {0xf9, 0xf5, 0x48, 0x83, 0xd8, 0}, state, {0}, 0);
  }
  return ok;
}

bool testNativeMemoryAndDivide(const LiftedRunner& lifted) {
  NativeRunner native;
  if (!expect(native.available(), "memory/divide native oracle is available")) {
    return false;
  }
  const auto base = reinterpret_cast<std::uint64_t>(native.data());
  std::uint64_t seed = 0xd1b54a32d192ed03ULL;
  bool ok = true;
  for (std::size_t index = 0; index < 16; ++index) {
    Bytes image(NativeRunner::kDataSize, 0);
    const std::uint64_t value = nextRandom(seed);
    std::memcpy(image.data() + 16, &value, sizeof(value));
    GuestCpuStateV1 state = makeState(0, nextRandom(seed), kReservedOne | kCarry);
    state.gpr[9] = base;
    state.gpr[10] = 2;
    const std::string suffix = " #" + std::to_string(index);
    // Indexed MOV eax, [r9+r10*4+8]; ADD [r9+16], eax.
    ok &= compareWithNative(lifted, native, "indexed load" + suffix,
                            {0x43, 0x8b, 0x44, 0x91, 0x08}, state, {0, 9, 10}, 0, &image);
    ok &= compareWithNative(lifted, native, "memory add" + suffix,
                            {0x41, 0x01, 0x41, 0x10}, state, {0, 9}, 0, &image);
    ok &= compareWithNative(lifted, native, "memory add64" + suffix,
                            {0x49, 0x01, 0x41, 0x10}, state, {0, 9}, 0, &image);
    if (index == 0) {
      for (const std::uint8_t segment : {0x26, 0x2e, 0x36, 0x3e}) {
        ok &= compareWithNative(lifted, native, "ignored legacy segment load",
                                {segment, 0x41, 0x8b, 0x41, 0x10},
                                state, {0, 9}, 0, &image);
        ok &= compareWithNative(lifted, native, "ignored legacy segment store",
                                {segment, 0x41, 0x89, 0x41, 0x10},
                                state, {0, 9}, 0, &image);
      }
    }
    for (const bool zero : {false, true}) {
      GuestCpuStateV1 cmov_state = state;
      cmov_state.rflags = kReservedOne | (zero ? kZero : 0);
      ok &= compareWithNative(lifted, native, "cmove64 memory" + suffix,
                              {0x49, 0x0f, 0x44, 0x41, 0x10}, cmov_state, {0, 9}, 0, &image);
      ok &= compareWithNative(lifted, native, "cmovne32 memory" + suffix,
                              {0x41, 0x0f, 0x45, 0x41, 0x10}, cmov_state, {0, 9}, 0, &image);
    }

    state.gpr[4] = base + 2048;
    ok &= compareWithNative(lifted, native, "push/pop stack" + suffix,
                            {0x54, 0x41, 0x5a}, state, {4, 10}, 0, &image);
    std::memcpy(image.data() + 2048, &value, sizeof(value));
    ok &= compareWithNative(lifted, native, "pop [rsp]" + suffix,
                            {0x8f, 0x04, 0x24}, state, {4}, 0, &image);
    state.gpr[5] = base + 2016;
    std::memcpy(image.data() + 2016, &value, sizeof(value));
    ok &= compareWithNative(lifted, native, "leave frame" + suffix,
                            {0xc9}, state, {4, 5}, 0, &image);

    for (const bool wide : {false, true}) {
      for (const bool is_signed : {false, true}) {
        const std::uint64_t divisor = 3 + (nextRandom(seed) % 1021);
        const std::uint64_t dividend = nextRandom(seed);
        const std::uint64_t low = wide ? dividend : static_cast<std::uint32_t>(dividend);
        const std::uint64_t high = is_signed ? (index & 1 ? (wide ? ~0ULL : 0xffffffffULL) : 0)
                                             : (index & 1 ? 1 : 0);
        GuestCpuStateV1 divide_state =
            makeState(0, low, kReservedOne | kCarry | kOverflow);
        divide_state.gpr[2] = high;
        divide_state.gpr[9] = base;
        std::memcpy(image.data() + 16, &divisor, wide ? 8 : 4);
        // F7 /6 DIV or /7 IDIV, sourcing the divisor from guest memory.
        const Bytes code = {static_cast<std::uint8_t>(wide ? 0x49 : 0x41),
                            0xf7, static_cast<std::uint8_t>(is_signed ? 0x79 : 0x71), 0x10};
        ok &= compareWithNative(lifted, native,
                                std::string(is_signed ? "idiv" : "div") +
                                    (wide ? "64" : "32") + " memory" + suffix,
                                code, divide_state, {0, 2, 9}, kStatusMask, &image);
      }
    }
  }
  return ok;
}
bool testNativeAdditionalSse2(const LiftedRunner& lifted, const NativeRunner& native) {
  const auto base = reinterpret_cast<std::uint64_t>(native.data());
  Bytes image(NativeRunner::kDataSize, 0);
  std::uint64_t seed = 0x52acde003992fa01ULL;
  bool ok = true;
  struct BinaryForm {
    const char* name;
    std::uint8_t prefix;
    std::uint8_t opcode;
    bool shuffle = false;
  };
  const BinaryForm binary[] = {
      {"ANDPS", 0, 0x54}, {"ANDPD", 0x66, 0x54}, {"ANDNPS", 0, 0x55},
      {"ANDNPD", 0x66, 0x55}, {"ORPS", 0, 0x56}, {"ORPD", 0x66, 0x56},
      {"XORPS", 0, 0x57}, {"XORPD", 0x66, 0x57}, {"PANDN", 0x66, 0xdf},
      {"PCMPEQB", 0x66, 0x74}, {"PCMPEQW", 0x66, 0x75}, {"PCMPEQD", 0x66, 0x76},
      {"PCMPGTB", 0x66, 0x64}, {"PCMPGTW", 0x66, 0x65},
      {"PADDW", 0x66, 0xfd}, {"PSUBB", 0x66, 0xf8}, {"PSUBW", 0x66, 0xf9},
      {"PMULLW", 0x66, 0xd5}, {"PUNPCKHBW", 0x66, 0x68}, {"PUNPCKHWD", 0x66, 0x69},
      {"PUNPCKHDQ", 0x66, 0x6a}, {"PUNPCKHQDQ", 0x66, 0x6d},
      {"PMAXUB", 0x66, 0xde}, {"PMINUB", 0x66, 0xda}, {"PMAXSW", 0x66, 0xee},
      {"PMINSW", 0x66, 0xea}, {"SHUFPS", 0, 0xc6, true},
      {"PACKUSWB", 0x66, 0x67}, {"PACKSSDW", 0x66, 0x6b},
  };
  for (const auto& form : binary) {
    for (const bool memory : {false, true}) {
      for (const bool boundary : {false, true}) {
        auto state = makeState(0, base + 64, kReservedOne | kStatusMask);
        for (unsigned lane = 0; lane < 16; ++lane) {
          const std::uint8_t edge[] = {0, 0xff, 0x80, 0x7f};
          state.xmm[0][lane] = boundary ? edge[lane % 4] : static_cast<std::uint8_t>(nextRandom(seed));
          state.xmm[1][lane] = boundary && lane < 8 ? edge[lane % 4]
                                                  : static_cast<std::uint8_t>(nextRandom(seed));
        }
        std::memcpy(image.data() + 64, state.xmm[1], 16);
        Bytes code;
        if (form.prefix != 0) {
          code.push_back(form.prefix);
        }
        code.insert(code.end(), {0x0f, form.opcode, static_cast<std::uint8_t>(memory ? 0 : 0xc1)});
        if (form.shuffle) {
          code.push_back(boundary ? 0xff : 0x1b);
        }
        ok &= compareWithNative(lifted, native, form.name, code, state, {0}, 0,
                                memory ? &image : nullptr, {0, 1});
      }
    }
  }

  auto state = makeState(0, base + 64, kReservedOne | kStatusMask);
  for (unsigned lane = 0; lane < 16; ++lane) {
    state.xmm[0][lane] = static_cast<std::uint8_t>(nextRandom(seed));
    state.xmm[1][lane] = static_cast<std::uint8_t>(nextRandom(seed));
  }
  for (const auto& [name, code] : std::vector<std::pair<const char*, Bytes>>{
           {"PMOVMSKB", {0x66, 0x0f, 0xd7, 0xc1}}, {"MOVMSKPS", {0x0f, 0x50, 0xc1}},
           {"MOVMSKPD", {0x66, 0x0f, 0x50, 0xc1}}, {"MOVHLPS", {0x0f, 0x12, 0xc1}},
           {"MOVLHPS", {0x0f, 0x16, 0xc1}}}) {
    auto input = state;
    input.gpr[0] = ~0ULL;
    ok &= compareWithNative(lifted, native, name, code, input, {0}, 0, nullptr, {0, 1});
  }

  struct MoveForm {
    const char* name;
    std::uint8_t prefix;
    std::uint8_t load;
    std::uint8_t store;
    bool registers;
    bool aligned;
  };
  const MoveForm moves[] = {
      {"MOVAPD", 0x66, 0x28, 0x29, true, true}, {"MOVUPD", 0x66, 0x10, 0x11, true, false},
      {"MOVSS", 0xf3, 0x10, 0x11, true, false}, {"MOVSD", 0xf2, 0x10, 0x11, true, false},
      {"MOVLPS", 0, 0x12, 0x13, false, false},  {"MOVHPS", 0, 0x16, 0x17, false, false},
      {"MOVLPD", 0x66, 0x12, 0x13, false, false}, {"MOVHPD", 0x66, 0x16, 0x17, false, false},
  };
  for (const auto& form : moves) {
    const auto offset = form.aligned ? 64 : 65;
    state.gpr[0] = base + offset;
    std::memcpy(image.data() + offset, state.xmm[1], 16);
    for (const bool store : {false, true}) {
      Bytes code;
      if (form.prefix != 0) {
        code.push_back(form.prefix);
      }
      code.insert(code.end(), {0x0f, store ? form.store : form.load, 0});
      ok &= compareWithNative(lifted, native, form.name, code, state, {0}, 0, &image, {0, 1});
      if (form.registers) {
        code.back() = 0xc1;
        ok &= compareWithNative(lifted, native, form.name, code, state, {0}, 0, nullptr, {0, 1});
      }
    }
  }

  struct ShiftForm {
    const char* name;
    std::uint8_t immediate;
    std::uint8_t modrm;
    std::uint8_t by_xmm;
    std::uint8_t width;
  };
  const ShiftForm shifts[] = {
      {"PSLLW", 0x71, 0xf0, 0xf1, 16}, {"PSLLD", 0x72, 0xf0, 0xf2, 32},
      {"PSLLQ", 0x73, 0xf0, 0xf3, 64}, {"PSRLW", 0x71, 0xd0, 0xd1, 16},
      {"PSRLD", 0x72, 0xd0, 0xd2, 32}, {"PSRLQ", 0x73, 0xd0, 0xd3, 64},
      {"PSRAW", 0x71, 0xe0, 0xe1, 16}, {"PSRAD", 0x72, 0xe0, 0xe2, 32},
      {"PSLLDQ", 0x73, 0xf8, 0, 16}, {"PSRLDQ", 0x73, 0xd8, 0, 16},
  };
  state.gpr[0] = base + 64;
  for (const auto& form : shifts) {
    for (const auto count : {std::uint64_t{0}, std::uint64_t{1},
                            std::uint64_t{form.width - 1u}, std::uint64_t{form.width},
                            std::uint64_t{255}}) {
      ok &= compareWithNative(lifted, native, form.name,
          {0x66, 0x0f, form.immediate, form.modrm, static_cast<std::uint8_t>(count)},
          state, {0}, 0, nullptr, {0, 1});
      if (form.by_xmm != 0) {
        std::memcpy(state.xmm[1], &count, 8);
        std::memcpy(image.data() + 64, state.xmm[1], 16);
        ok &= compareWithNative(lifted, native, form.name, {0x66, 0x0f, form.by_xmm, 0xc1},
                                state, {0}, 0, nullptr, {0, 1});
        ok &= compareWithNative(lifted, native, form.name, {0x66, 0x0f, form.by_xmm, 0},
                                state, {0}, 0, &image, {0, 1});
      }
    }
  }
  return ok;
}

#if defined(_WIN32)
const NativeRunner* g_ud2_runner = nullptr;
bool g_ud2_trapped = false;

LONG CALLBACK skipExpectedUd2(EXCEPTION_POINTERS* info) {
  if (info->ExceptionRecord->ExceptionCode != EXCEPTION_ILLEGAL_INSTRUCTION ||
      g_ud2_runner == nullptr ||
      reinterpret_cast<std::uint8_t*>(info->ContextRecord->Rip) != g_ud2_runner->code() + 5) {
    return EXCEPTION_CONTINUE_SEARCH;
  }
  g_ud2_trapped = true;
  info->ContextRecord->Rip += 2;
  return EXCEPTION_CONTINUE_EXECUTION;
}
#endif

bool testNativeAdditionalInteger(const LiftedRunner& lifted, const NativeRunner& native) {
  const auto base = reinterpret_cast<std::uint64_t>(native.data());
  Bytes image(NativeRunner::kDataSize, 0);
  std::uint64_t seed = 0x20574689a8762310ULL;
  for (auto& byte : image) {
    byte = static_cast<std::uint8_t>(nextRandom(seed));
  }
  bool ok = true;
  auto state = makeState(0, base + 64, kReservedOne | kStatusMask);
  ok &= compareWithNative(lifted, native, "ENDBR, PREFETCH and fences",
      {0xf3, 0x0f, 0x1e, 0xfa, 0xf3, 0x0f, 0x1e, 0xfb, 0x0f, 0x18, 0x00,
       0x0f, 0x18, 0x08, 0x0f, 0x18, 0x10, 0x0f, 0x18, 0x18,
       0x0f, 0x0d, 0x00, 0x0f, 0x0d, 0x08, 0x0f, 0x0d, 0x10,
       0x0f, 0x18, 0x35, 0, 0, 0, 0, 0x0f, 0x18, 0x3d, 0, 0, 0, 0,
       0x0f, 0xae, 0xe8, 0x0f, 0xae, 0xf0, 0x0f, 0xae, 0xf8}, state, {0}, 0, &image);
  for (const std::uint8_t prefix : {0xf2, 0xf3}) {
    for (const bool release : {false, true}) {
      // The callee executes the prefixed RET on the hardware. Compare the
      // final RSP, not the dead return slot (its code address differs).
      const auto ret_length = static_cast<std::uint8_t>(release ? 4 : 2);
      Bytes code{0xeb, ret_length, prefix, static_cast<std::uint8_t>(release ? 0xc2 : 0xc3)};
      if (release) {
        code.insert(code.end(), {8, 0, 0x51}); // RET 8; caller pushes one argument.
      }
      const auto displacement = -static_cast<std::uint32_t>(ret_length + 5 + (release ? 1 : 0));
      code.push_back(0xe8);
      appendImm32(code, displacement);
      auto lifted_state = state;
      lifted_state.gpr[4] = base + 2048;
      auto native_state = lifted_state;
      TestMemory memory{base, image};
      std::string error;
      const auto exit = lifted.run(code, lifted_state, error, &memory);
      ok &= expect(native.run(code, {1, 4}, native_state) && exit &&
                       *exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                       lifted_state.gpr[4] == native_state.gpr[4] &&
                       (lifted_state.rflags & kStatusMask) == (native_state.rflags & kStatusMask),
                   "prefixed RET preserves the caller's state: " + error);
    }
  }
  for (const std::uint64_t count : {0ULL, 1ULL, 0x100000000ULL}) {
    state.gpr[1] = count;
    ok &= compareWithNative(lifted, native, "JRCXZ preserves RCX and flags",
                            {0xe3, 5, 0xb8, 1, 2, 3, 4}, state, {0, 1}, 0);
  }
  {
    std::string error;
    Bytes code{0xb8, 42, 0, 0, 0, 0x0f, 0x0b};
#if defined(_WIN32)
    auto native_state = state;
    if (const PVOID handler = AddVectoredExceptionHandler(1, skipExpectedUd2)) {
      g_ud2_runner = &native;
      g_ud2_trapped = false;
      const bool ran = native.run(code, {0}, native_state);
      g_ud2_runner = nullptr;
      RemoveVectoredExceptionHandler(handler);
      ok &= expect(ran && g_ud2_trapped && native_state.gpr[0] == 42,
                   "UD2 traps after the preceding native write");
    } else {
      ok &= expect(false, "UD2 native oracle installs a vectored exception handler");
    }
#endif
    code.push_back(0x06); // Unsupported junk after a terminal instruction.
    const auto exit = lifted.run(code, state, error);
    ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::InvalidInstruction) &&
                     state.gpr[0] == 42 && state.rip == kEntryVa + 5,
                 "UD2 terminates traversal and commits preceding effects: " + error);
  }

  for (const auto width : {8, 16, 32, 64}) {
    Bytes width_prefix;
    if (width == 16 || width == 64) {
      width_prefix.push_back(width == 16 ? 0x66 : 0x48);
    }
    for (const bool backwards : {false, true}) {
      state = makeState(0, nextRandom(seed), kReservedOne | kCarry | (backwards ? 0x400 : 0));
      state.gpr[6] = base + 80;
      state.gpr[7] = base + 160;
      Bytes lods = width_prefix;
      lods.push_back(width == 8 ? 0xac : 0xad);
      ok &= compareWithNative(lifted, native, "LODS", lods, state, {0, 6}, 0, &image);
      for (const std::uint8_t prefix : {0, 0xf2, 0xf3}) {
        Bytes cmps = width_prefix;
        if (prefix != 0) {
          cmps.insert(cmps.begin(), prefix);
        }
        cmps.push_back(width == 8 ? 0xa6 : 0xa7);
        for (const auto count : {0u, 3u}) {
          state.gpr[1] = count;
          ok &= compareWithNative(lifted, native, "CMPS", cmps, state, {1, 6, 7}, 0, &image);
        }
      }
    }
    for (const auto& [name, encoded] : std::vector<std::pair<const char*, Bytes>>{
             {"LOCK ADD", {static_cast<std::uint8_t>(width == 8 ? 0x00 : 0x01), 0x08}},
             {"LOCK ADC", {static_cast<std::uint8_t>(width == 8 ? 0x10 : 0x11), 0x08}},
             {"LOCK INC", {static_cast<std::uint8_t>(width == 8 ? 0xfe : 0xff), 0x00}},
             {"LOCK DEC", {static_cast<std::uint8_t>(width == 8 ? 0xfe : 0xff), 0x08}},
             {"LOCK XADD", {0x0f, static_cast<std::uint8_t>(width == 8 ? 0xc0 : 0xc1), 0x08}}}) {
      Bytes code{0xf0};
      code.insert(code.end(), width_prefix.begin(), width_prefix.end());
      code.insert(code.end(), encoded.begin(), encoded.end());
      state = makeState(0, base + 64, kReservedOne | kCarry);
      state.gpr[1] = ~0ULL;
      ok &= compareWithNative(lifted, native, name, code, state, {0, 1}, 0, &image);
    }
    if (width != 8) {
      for (const auto opcode : {0xf0, 0xf1}) {
        Bytes code = width_prefix;
        code.insert(code.end(), {0x0f, 0x38, static_cast<std::uint8_t>(opcode), 0x08});
        ok &= compareWithNative(lifted, native, "MOVBE", code, state, {0, 1}, 0, &image);
      }
    }
  }

  for (const std::uint8_t wide : {0, 0x80}) {
    for (const auto count : {0ULL, 31ULL, 32ULL, 63ULL, 64ULL, 255ULL}) {
      state = makeState(0, base + 64, kReservedOne | kStatusMask);
      state.gpr[1] = nextRandom(seed) | (1ULL << 63);
      state.gpr[2] = count;
      for (const bool memory : {false, true}) {
        const auto rm = static_cast<std::uint8_t>(memory ? 0 : 0xc1);
        const auto* window = memory ? &image : nullptr;
        for (const std::uint8_t pp : {1, 2, 3}) {
          ok &= compareWithNative(lifted, native, "SHLX/SARX/SHRX",
                                  {0xc4, 0xe2, static_cast<std::uint8_t>(wide | 0x68 | pp),
                                   0xf7, rm}, state, {0, 1, 2}, 0, window);
        }
        ok &= compareWithNative(lifted, native, "RORX",
                                {0xc4, 0xe3, static_cast<std::uint8_t>(wide | 0x7b), 0xf0, rm,
                                 static_cast<std::uint8_t>(count)}, state, {0, 1, 2}, 0, window);
        ok &= compareWithNative(lifted, native, "MULX",
                                {0xc4, 0xe2, static_cast<std::uint8_t>(wide | 0x6b), 0xf6, rm},
                                state, {0, 1, 2}, 0, window);
      }
    }
  }
  return ok;
}

bool testNativeNewInstructionFamilies(const LiftedRunner& lifted) {
  NativeRunner native;
  if (!expect(native.available(), "extended native oracle is available")) {
    return false;
  }
  const auto base = reinterpret_cast<std::uint64_t>(native.data());
  Bytes image(NativeRunner::kDataSize, 0);
  for (std::size_t i = 0; i < image.size(); ++i) {
    image[i] = static_cast<std::uint8_t>((i * 17 + 3) & 0xff);
  }
  bool ok = testNativeAdditionalInteger(lifted, native);
  ok &= testNativeAdditionalSse2(lifted, native);

  auto state = makeState(0, base + 64, kReservedOne | kCarry);
  state.gpr[1] = 65;
  ok &= compareWithNative(lifted, native, "BTS qword across memory boundary",
                          {0x48, 0x0f, 0xab, 0x08}, state, {0, 1},
                          kStatusMask & ~kCarry, &image);
  Bytes bit_image(NativeRunner::kDataSize, 0);
  state = makeState(0, base + 64, kReservedOne | kCarry);
  ok &= compareWithNative(lifted, native, "BTS immediate 32 stays in addressed dword",
                          {0x0f, 0xba, 0x28, 0x20}, state, {0},
                          kStatusMask & ~kCarry, &bit_image);
  state = makeState(0, 3, kReservedOne | kCarry);
  state.gpr[1] = 9;
  state.gpr[2] = 0x100000005ULL;
  ok &= compareWithNative(lifted, native, "failed CMPXCHG preserves EDX upper half",
                          {0x0f, 0xb1, 0xca}, state, {0, 1, 2}, 0);
  state = makeState(0, 0, kReservedOne | kCarry);
  ok &= compareWithNative(lifted, native, "ROL byte by full width updates CF",
                          {0xb0, 0x01, 0xf8, 0xc0, 0xc0, 0x08, 0x0f, 0x92, 0xc1},
                          state, {0, 1}, kOverflow);
  state = makeState(0, 0x1234567812348000ULL, kReservedOne);
  ok &= compareWithNative(lifted, native, "ROR word by full width updates CF",
                          {0x66, 0xc1, 0xc8, 0x10, 0x0f, 0x92, 0xc1},
                          state, {0, 1}, kOverflow);
  state = makeState(0, base + 64, kReservedOne | kCarry);
  state.gpr[1] = 0x193781;
  ok &= compareWithNative(lifted, native, "XCHG qword atomic memory",
                          {0x48, 0x87, 0x08}, state, {0, 1}, 0, &image);
  ok &= compareWithNative(lifted, native, "XADD qword atomic memory",
                          {0x48, 0x0f, 0xc1, 0x08}, state, {0, 1}, 0, &image);
  ok &= compareWithNative(lifted, native, "CMPXCHG qword atomic failure",
                          {0x48, 0x0f, 0xb1, 0x08}, state, {0, 1}, 0, &image);
  for (const bool wide : {false, true}) {
    const std::uint64_t old = 5;
    std::memcpy(image.data() + 64, &old, wide ? 8 : 4);
    for (const bool equal : {true, false}) {
      state = makeState(0, (wide ? 0 : 0x1234567800000000ULL) | (equal ? 5 : 3),
                        kReservedOne | kCarry | kOverflow);
      state.gpr[1] = 9;
      state.gpr[6] = base + 60;
      state.gpr[5] = 4;
      Bytes code{0xf0};
      if (wide) {
        code.push_back(0x48);
      }
      code.insert(code.end(), {0x0f, 0xb1, 0x0c, 0x2e}); // [rsi+rbp]; RBX is the frame pointer.
      ok &= compareWithNative(lifted, native,
                              std::string("LOCK CMPXCHG ") + (wide ? "qword " : "dword ") +
                                  (equal ? "success" : "mismatch"),
                              code, state, {0, 1, 5, 6}, 0, &image);
    }
  }
  // Unsegmented moffs is safe to execute natively against owned memory.
  // GS cases use synthetic callbacks instead of the host thread's GS.
  for (const unsigned size : {1u, 2u, 4u, 8u}) {
    for (const bool store : {false, true}) {
      Bytes code;
      if (size == 2) {
        code.push_back(0x66);
      } else if (size == 8) {
        code.push_back(0x48);
      }
      code.push_back(static_cast<std::uint8_t>(
          store ? (size == 1 ? 0xa2 : 0xa3) : (size == 1 ? 0xa0 : 0xa1)));
      for (unsigned shift = 0; shift < 64; shift += 8) {
        code.push_back(static_cast<std::uint8_t>((base + 64) >> shift));
      }
      state = makeState(0, 0x123456789abcdef0ULL, kReservedOne | kCarry | kOverflow);
      ok &= compareWithNative(
          lifted, native,
          std::string("MOV moffs ") + (store ? "store " : "load ") + std::to_string(size),
          code, state, {0}, 0, &image);
    }
  }
  state = makeState(0, 0x130, kReservedOne | kCarry);
  state.gpr[1] = 7;
  ok &= compareWithNative(lifted, native, "DIV byte AX by CL",
                          {0xf6, 0xf1}, state, {0, 1}, kStatusMask);
  state.gpr[0] = 0x7f;
  state.gpr[1] = 0xfe;
  ok &= compareWithNative(lifted, native, "IMUL byte AL by CL",
                          {0xf6, 0xe9}, state, {0, 1},
                          kStatusMask & ~(kCarry | kOverflow));
  state = makeState(0, 0, kReservedOne | kCarry);
  state.gpr[4] = base + 2048;
  state.gpr[1] = 9;
  ok &= compareWithNative(lifted, native, "PUSH word and POP word",
                          {0x66, 0x51, 0x66, 0x5a}, state, {1, 2, 4}, 0, &image);
  state = makeState(0, base + 64, kReservedOne | kCarry);
  state.gpr[1] = 0x193781;
  state.gpr[4] = base + 2048;
  image[2048] = 0xd5;
  image[2049] = 0x00;
  ok &= compareWithNative(lifted, native, "POPF word",
                          {0x66, 0x9d}, state, {4}, 0, &image);

  state = makeState(0, 0x13, kReservedOne | kCarry);
  state.gpr[4] = base + 2048;
  {
    const Bytes code = {0xe8, 0x02, 0, 0, 0, 0xeb, 0x03, 0xff, 0xc0, 0xc3, 0x90};
    GuestCpuStateV1 lifted_state = state;
    GuestCpuStateV1 native_state = state;
    TestMemory memory;
    memory.base = base;
    memory.bytes = image;
    std::memcpy(native.data(), image.data(), image.size());
    std::string error;
    const auto exit = lifted.run(code, lifted_state, error, &memory);
    ok &= expect(exit && *exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending),
                 "CALL/RET guest execution: " + error);
    ok &= expect(native.run(code, {0, 4}, native_state), "CALL/RET native execution");
    ok &= expect(lifted_state.gpr[0] == native_state.gpr[0] &&
                     lifted_state.gpr[4] == native_state.gpr[4] &&
                     (lifted_state.rflags & kStatusMask) ==
                         (native_state.rflags & kStatusMask),
                 "CALL/RET register and flag results match hardware");
    std::uint64_t saved_return = 0;
    std::memcpy(&saved_return, memory.bytes.data() + 2040, sizeof(saved_return));
    ok &= expect(saved_return == kEntryVa + 5,
                 "CALL commits the guest return address to the stack");
  }

  state = makeState(0, 0x4a, kReservedOne);
  state.gpr[1] = 5;
  state.gpr[6] = base + 32;
  state.gpr[7] = base + 100;
  ok &= compareWithNative(lifted, native, "REP MOVSB",
                          {0xf3, 0xa4}, state, {1, 6, 7}, 0, &image);
  state.rflags |= 1ULL << 10;
  state.gpr[6] = base + 40;
  state.gpr[7] = base + 110;
  ok &= compareWithNative(lifted, native, "backward REP MOVSB",
                          {0xf3, 0xa4}, state, {1, 6, 7}, 0, &image);
  state.rflags = kReservedOne;
  state.gpr[0] = image[102];
  state.gpr[1] = 5;
  state.gpr[7] = base + 100;
  ok &= compareWithNative(lifted, native, "REPNE SCASB stops at match",
                          {0xf2, 0xae}, state, {0, 1, 7}, 0, &image);
  state.gpr[0] = 0x1122334455667788ULL;
  state.gpr[1] = 2;
  state.gpr[7] = base + 128;
  ok &= compareWithNative(lifted, native, "REP STOSQ",
                          {0xf3, 0x48, 0xab}, state, {0, 1, 7}, 0, &image);

  state = makeState(0, base + 256, kReservedOne);
  for (unsigned i = 0; i < 16; ++i) {
    state.xmm[0][i] = static_cast<std::uint8_t>(i * 3);
    state.xmm[1][i] = static_cast<std::uint8_t>(0xff - i);
  }
  ok &= compareWithNative(lifted, native, "MOVDQA load and PAND",
                          {0x66, 0x0f, 0x6f, 0x00, 0x66, 0x0f, 0xdb, 0xc1},
                          state, {0}, 0, &image, {0, 1});
  ok &= compareWithNative(lifted, native, "PUNPCKLQDQ and MOVDQA store",
                          {0x66, 0x0f, 0x6c, 0xc1, 0x66, 0x0f, 0x7f, 0x00},
                          state, {0}, 0, &image, {0, 1});
  ok &= compareWithNative(lifted, native, "MOVQ XMM from GPR zeroes high half",
                          {0x66, 0x48, 0x0f, 0x6e, 0xc0}, state, {0}, 0, &image, {0});
  state = makeState(0, base + 64, kReservedOne | kCarry);
  state.gpr[1] = 0x1122334455667788ULL;
  state.gpr[2] = 0xaabbccddeeff0011ULL;
  image[64] = 0x78;
  image[65] = 0x56;
  image[66] = 0x34;
  image[67] = 0x12;
  ok &= compareWithNative(
      lifted, native, "MOVD GPR and memory transfers",
      {0x66, 0x0f, 0x6e, 0xc1, 0x66, 0x0f, 0x7e, 0xc2,
       0x66, 0x0f, 0x6e, 0x08, 0x66, 0x0f, 0x7e, 0x48, 0x04},
      state, {0, 1, 2}, 0, &image, {0, 1});

  // New SSE2 integer forms; RAX is deliberately misaligned, RCX aligned.
  state = makeState(0, base + 257, kReservedOne);
  state.gpr[1] = base + 256;
  std::uint64_t seed = 0x9e3779b97f4a7c15ULL;
  for (unsigned reg = 0; reg < 4; ++reg) {
    for (unsigned i = 0; i < 16; ++i) {
      state.xmm[reg][i] = static_cast<std::uint8_t>(nextRandom(seed));
    }
  }
  ok &= compareWithNative(lifted, native, "MOVUPS/MOVAPS loads and stores",
                          {0x0f, 0x10, 0x00, 0x0f, 0x11, 0x48, 0x10, 0x0f, 0x28, 0xd1,
                           0x0f, 0x29, 0x19},
                          state, {0, 1}, 0, &image, {0, 1, 2, 3});
  ok &= compareWithNative(lifted, native, "MOVDQU unaligned load and store",
                          {0xf3, 0x0f, 0x6f, 0x40, 0x03, 0xf3, 0x0f, 0x7f, 0x49, 0x05},
                          state, {0, 1}, 0, &image, {0, 1});
  ok &= compareWithNative(lifted, native, "PADDB register and aligned memory",
                          {0x66, 0x0f, 0xfc, 0xc1, 0x66, 0x0f, 0xfc, 0x11},
                          state, {0, 1}, 0, &image, {0, 1, 2, 3});
  ok &= compareWithNative(lifted, native, "PADDD PADDQ PSUBD PSUBQ PMULUDQ PCMPGTD",
                          {0x66, 0x0f, 0xfe, 0xc1, 0x66, 0x0f, 0xd4, 0xd3,
                           0x66, 0x0f, 0xfa, 0xc1, 0x66, 0x0f, 0xfb, 0xda,
                           0x66, 0x0f, 0xf4, 0xc3, 0x66, 0x0f, 0x66, 0xd1,
                           0x66, 0x0f, 0xfe, 0x19},
                          state, {0, 1}, 0, &image, {0, 1, 2, 3});
  ok &= compareWithNative(lifted, native, "PUNPCKLBW PUNPCKLWD PUNPCKLDQ",
                          {0x66, 0x0f, 0x60, 0xc1, 0x66, 0x0f, 0x61, 0xd3,
                           0x66, 0x0f, 0x62, 0xc2},
                          state, {0, 1}, 0, &image, {0, 1, 2, 3});
  ok &= compareWithNative(lifted, native, "PSHUFD PSHUFLW register and memory",
                          {0x66, 0x0f, 0x70, 0xc1, 0x1b, 0xf2, 0x0f, 0x70, 0xd3, 0xb4,
                           0x66, 0x0f, 0x70, 0x19, 0xe8},
                          state, {0, 1}, 0, &image, {0, 1, 2, 3});
  return ok;
}

#if defined(_WIN32)
// #XM oracle: an unmasked SIMD floating-point exception in the guest code is
// recorded and execution resumes after the single faulting instruction, which
// the CPU has not retired, so its destination stays unchanged.
const NativeRunner* g_simd_trap_runner = nullptr;
std::size_t g_simd_trap_length = 0;
bool g_simd_trapped = false;

LONG CALLBACK skipSimdTrap(EXCEPTION_POINTERS* info) {
  const DWORD code = info->ExceptionRecord->ExceptionCode;
  const bool simd = code == 0xC00002B4 /* STATUS_FLOAT_MULTIPLE_FAULTS */ ||
                    code == 0xC00002B5 /* STATUS_FLOAT_MULTIPLE_TRAPS */ ||
                    (code >= STATUS_FLOAT_DENORMAL_OPERAND && code <= STATUS_FLOAT_UNDERFLOW);
  if (!simd || g_simd_trap_runner == nullptr ||
      reinterpret_cast<std::uint8_t*>(info->ContextRecord->Rip) !=
          g_simd_trap_runner->code()) {
    return EXCEPTION_CONTINUE_SEARCH;
  }
  g_simd_trapped = true;
  info->ContextRecord->Rip += g_simd_trap_length;
  return EXCEPTION_CONTINUE_EXECUTION;
}
#endif

// ADDSD, ADDSS, SUBSD, SUBSS, MULSD, MULSS, CVTTSD2SI, and CVTTSS2SI against the host CPU
// across special and random operands, every rounding mode with DAZ/FTZ, individually
// unmasked exceptions (#XM), and sticky pre-set flags.
bool testNativeScalarFloatingPoint(const LiftedRunner& lifted) {
  NativeRunner native;
  if (!expect(native.available(), "scalar floating-point native oracle is available")) {
    return false;
  }
  std::uint64_t seed = 0x2545f4914f6cdd1dULL;
  std::vector<std::uint64_t> doubles = {
      0, 0x8000000000000000ULL, 1, 0x8000000000000001ULL, 0x000fffffffffffffULL,
      0x0008000000000000ULL, 0x0010000000000000ULL, 0x8010000000000000ULL,
      0x0018000000000000ULL, 0x3fe0000000000000ULL, 0x3fe0000000000001ULL,
      0x3ff0000000000000ULL, 0xbff0000000000000ULL, 0x3ff0000000000001ULL,
      0x3ff8000000000000ULL, 0x4000000000000000ULL, 0x4008000000000000ULL,
      0x3fb999999999999aULL, 0x3ca0000000000000ULL, 0xbca0000000000000ULL,
      0x3fefffffffffffffULL,
      0x7fefffffffffffffULL, 0xffefffffffffffffULL, 0x7feffffffffffffeULL,
      0x7fe0000000000000ULL, 0x7ff0000000000000ULL, 0xfff0000000000000ULL,
      0x7ff8000000000000ULL, 0x7ff8000000000123ULL, 0xfff8000000000456ULL,
      0x7ff0000000000001ULL, 0xfff4000000000000ULL, 0x41e0000000000000ULL,
      0xc1e0000000000000ULL, 0xc1e0000000200000ULL, 0x41dfffffffc00000ULL,
      0x41e0000000100000ULL, 0xc1e0000000100000ULL, 0x43e0000000000000ULL,
      0xc3e0000000000000ULL, 0x43dfffffffffffffULL, 0x3fe0000000000000ULL};
  std::vector<std::uint64_t> floats = {
      0, 0x80000000, 1, 0x80000001, 0x007fffff, 0x00400000, 0x00800000, 0x80800000,
      0x3f800000, 0xbf800000, 0x3f7fffff, 0x3f7ffffe, 0x3fc00000, 0x3dcccccd, 0x3f000001,
      0x3fffffff, 0x7f7fffff, 0xff7fffff, 0x5f800000, 0x1f800000, 0x20000000, 0x1f000000,
      0x0c000000, 0x33800000, 0x7f800000, 0xff800000, 0x7fc00000, 0x7fc00123, 0xffc00456,
      0x7f800001, 0xffa00000, 0x4effffff, 0x4f000000, 0xcf000000,
      0x5effffff, 0x5f000000, 0xdf000000};
  for (int i = 0; i < 16; ++i) {
    // Random sign and mantissa with exponents spread across the whole range.
    const std::uint64_t r = nextRandom(seed);
    doubles.push_back((r & 0x800fffffffffffffULL) | ((nextRandom(seed) % 0x7ff) << 52));
    floats.push_back((r & 0x807fffff) | ((nextRandom(seed) % 0xff) << 23));
    // Nearly cancelling sums and products near the underflow threshold.
    doubles.push_back(doubles[doubles.size() - 1] ^ 0x8000000000000001ULL);
    floats.push_back(((r & 0x807fffff) | ((0x30 + nextRandom(seed) % 0x28) << 23)));
  }

  std::vector<std::uint32_t> modes;
  for (std::uint32_t rounding = 0; rounding < 4; ++rounding) {
    for (const std::uint32_t extra : {0U, 0x40U, 0x8000U, 0x8040U}) {
      modes.push_back(0x1f80 | (rounding << 13) | extra);
    }
  }
  modes.push_back(0x1f80 | 0x3f); // sticky flags already set
#if defined(_WIN32)
  for (std::uint32_t exception = 0; exception < 6; ++exception) {
    for (const std::uint32_t rounding : {0U, 2U}) {
      modes.push_back((0x1f80 & ~(0x80U << exception)) | (rounding << 13) | 0x40 * (exception == 1));
      modes.push_back((0x1f80 & ~(0x80U << exception)) | (rounding << 13));
    }
  }
  const PVOID handler = AddVectoredExceptionHandler(1, skipSimdTrap);
  g_simd_trap_runner = &native;
#endif

  struct Form {
    const char* name;
    Bytes code;
    bool single;
    bool unary = false;
    bool integer = false;
  };
  const std::vector<Form> forms = {
      {"CVTSI2SD r32", {0xf2, 0x0f, 0x2a, 0xc0}, false, true, true},
      {"CVTSI2SD r64", {0xf2, 0x48, 0x0f, 0x2a, 0xc0}, false, true, true},
      {"CVTSI2SS r32", {0xf3, 0x0f, 0x2a, 0xc0}, true, true, true},
      {"CVTSI2SS r64", {0xf3, 0x48, 0x0f, 0x2a, 0xc0}, false, true, true},
      {"CVTSS2SD", {0xf3, 0x0f, 0x5a, 0xc1}, true, true},
      {"CVTSD2SS", {0xf2, 0x0f, 0x5a, 0xc1}, false, true},
      {"UCOMISD", {0x66, 0x0f, 0x2e, 0xc1}, false},
      {"UCOMISS", {0x0f, 0x2e, 0xc1}, true},
      {"COMISD", {0x66, 0x0f, 0x2f, 0xc1}, false},
      {"COMISS", {0x0f, 0x2f, 0xc1}, true},
      {"DIVSD", {0xf2, 0x0f, 0x5e, 0xc1}, false},
      {"DIVSS", {0xf3, 0x0f, 0x5e, 0xc1}, true},
      {"SQRTSD", {0xf2, 0x0f, 0x51, 0xc1}, false, true},
      {"SQRTSS", {0xf3, 0x0f, 0x51, 0xc1}, true, true},
      {"MINSD", {0xf2, 0x0f, 0x5d, 0xc1}, false},
      {"MINSS", {0xf3, 0x0f, 0x5d, 0xc1}, true},
      {"MAXSD", {0xf2, 0x0f, 0x5f, 0xc1}, false},
      {"MAXSS", {0xf3, 0x0f, 0x5f, 0xc1}, true},
      {"ADDSD xmm0, xmm1", {0xf2, 0x0f, 0x58, 0xc1}, false},
      {"ADDSS xmm0, xmm1", {0xf3, 0x0f, 0x58, 0xc1}, true},
      {"SUBSD xmm0, xmm1", {0xf2, 0x0f, 0x5c, 0xc1}, false},
      {"SUBSS xmm0, xmm1", {0xf3, 0x0f, 0x5c, 0xc1}, true},
      {"MULSD xmm0, xmm1", {0xf2, 0x0f, 0x59, 0xc1}, false},
      {"MULSS xmm0, xmm1", {0xf3, 0x0f, 0x59, 0xc1}, true},
      {"CVTTSD2SI eax, xmm1", {0xf2, 0x0f, 0x2c, 0xc1}, false},
      {"CVTTSD2SI rax, xmm1", {0xf2, 0x48, 0x0f, 0x2c, 0xc1}, false},
      {"CVTTSS2SI eax, xmm1", {0xf3, 0x0f, 0x2c, 0xc1}, true},
      {"CVTTSS2SI rax, xmm1", {0xf3, 0x48, 0x0f, 0x2c, 0xc1}, true},
  };
  bool ok = true;
  for (const Form& form : forms) {
    std::string error;
    auto compiled = lifted.compile(form.code, error);
    if (!expect(compiled.has_value(), std::string(form.name) + ": " + error)) {
      ok = false;
      continue;
    }
    const std::vector<std::uint64_t>& values = form.single ? floats : doubles;
    const std::size_t lane = form.single ? 4 : 8;
    std::size_t cases = 0;
    std::size_t mismatches = 0;
    for (const std::uint32_t mode : modes) {
      for (std::size_t index = 0; index < (form.unary ? 1 : values.size()); ++index) {
        const std::uint64_t a = values[index];
        for (const std::uint64_t b : values) {
          GuestCpuStateV1 initial = makeState(
              0, form.integer ? b : 0x5555555555555555ULL, kReservedOne | kStatusMask);
          for (unsigned i = 0; i < 16; ++i) {
            initial.xmm[0][i] = static_cast<std::uint8_t>(0xa0 + i);
            initial.xmm[1][i] = static_cast<std::uint8_t>(0xc0 + i);
          }
          std::memcpy(initial.xmm[0], &a, lane);
          std::memcpy(initial.xmm[1], &b, lane);
          initial.mxcsr = mode;
          GuestCpuStateV1 lifted_state = initial;
          GuestCpuStateV1 native_state = initial;
          const auto exit = lifted.execute(*compiled, lifted_state, error);
#if defined(_WIN32)
          g_simd_trapped = false;
          g_simd_trap_length = form.code.size();
#endif
          native.run(form.code, {0}, native_state, {0, 1});
#if defined(_WIN32)
          const bool trapped = g_simd_trapped;
#else
          const bool trapped = false;
#endif
          ++cases;
          const std::uint32_t expected_exit =
              static_cast<std::uint32_t>(trapped ? LiftExitCode::SimdFloatingPointException
                                                 : LiftExitCode::ReturnPending);
          const bool same = exit && *exit == expected_exit &&
                            lifted_state.gpr[0] == native_state.gpr[0] &&
                            std::memcmp(lifted_state.xmm[0], native_state.xmm[0], 16) == 0 &&
                            (lifted_state.rflags & kStatusMask) == (native_state.rflags & kStatusMask) &&
                            lifted_state.mxcsr == native_state.mxcsr;
          if (!same && ++mismatches <= 12) {
            std::uint64_t lifted_low = 0;
            std::uint64_t native_low = 0;
            std::memcpy(&lifted_low, lifted_state.xmm[0], 8);
            std::memcpy(&native_low, native_state.xmm[0], 8);
            char message[320];
            std::snprintf(message, sizeof(message),
                          "%s a=%llx b=%llx mxcsr=%x: lifted exit=%u xmm0=%llx rax=%llx "
                          "mxcsr=%x; native trap=%d xmm0=%llx rax=%llx mxcsr=%x",
                          form.name, static_cast<unsigned long long>(a),
                          static_cast<unsigned long long>(b), mode, exit ? *exit : 0,
                          static_cast<unsigned long long>(lifted_low),
                          static_cast<unsigned long long>(lifted_state.gpr[0]),
                          lifted_state.mxcsr, trapped ? 1 : 0,
                          static_cast<unsigned long long>(native_low),
                          static_cast<unsigned long long>(native_state.gpr[0]),
                          native_state.mxcsr);
            expect(false, message);
          }
        }
      }
    }
    ok &= expect(mismatches == 0, std::string(form.name) + ": " + std::to_string(mismatches) +
                                      " of " + std::to_string(cases) +
                                      " cases differ from hardware");
  }
#if defined(_WIN32)
  g_simd_trap_runner = nullptr;
  RemoveVectoredExceptionHandler(handler);
#endif

  // Scalar memory sources: no alignment requirement.
  const auto base = reinterpret_cast<std::uint64_t>(native.data());
  Bytes image(NativeRunner::kDataSize, 0);
  const std::uint64_t addend = 0x3ff8000000000000ULL;
  const std::uint32_t factor = 0x40400000;
  std::memcpy(image.data() + 67, &addend, 8);
  GuestCpuStateV1 state = makeState(0, base + 67, kReservedOne);
  state.gpr[1] = base + 81;
  for (const auto& form : forms) {
    Bytes code = form.code;
    code.back() = 1; // [rcx], unaligned and disjoint from every destination.
    auto input = state;
    const std::uint64_t value = form.integer ? 0x0000abc000000001ULL
                              : form.single ? 0x40228c81ULL : 0x40023abc928aac01ULL;
    std::memcpy(image.data() + 81, &value, 8);
    const std::uint64_t initial = form.single ? 0x80000000ULL : 0x8000000000000000ULL;
    std::memcpy(input.xmm[0], &initial, 8);
    input.mxcsr |= 2U << 13;
    ok &= compareWithNative(lifted, native, form.name, code, input, {0, 1}, 0, &image, {0, 1});
  }
  std::memcpy(image.data() + 81, &factor, 4);
  const std::uint64_t two = 0x4000000000000000ULL;
  std::memcpy(state.xmm[0], &two, 8);
  const std::uint32_t half = 0x3f000000;
  std::memcpy(state.xmm[2], &half, 4);
  ok &= compareWithNative(lifted, native, "ADDSD MULSD MULSS CVTTSD2SI CVTTSS2SI memory sources",
                          {0xf2, 0x0f, 0x58, 0x00, 0xf2, 0x0f, 0x59, 0x00,
                           0xf3, 0x0f, 0x59, 0x11, 0xf2, 0x0f, 0x2c, 0x10,
                           0xf3, 0x0f, 0x2c, 0x01},
                          state, {0, 1, 2}, 0, &image, {0, 2});
  return ok;
}
#endif

} // namespace

int main() {
  const LiftedRunner lifted;
  bool ok = true;
  ok &= testHandVectors(lifted);
  ok &= testCarryControls(lifted);
  ok &= testGuestMemory(lifted);
  ok &= testDivide(lifted);
  ok &= testScalarWave(lifted);
  ok &= testNarrowShiftForms(lifted);
  ok &= testScalarValidation();
  ok &= testTerminalCliValidation();
  ok &= testNewDeterministicBehavior(lifted);
  ok &= testLockCmpxchg(lifted);
  ok &= testGsMoffs(lifted);
#ifdef MERGEN_V2_NATIVE_ORACLE
  ok &= testNativeScalarWave(lifted);
  ok &= testNativeControlFlow(lifted);
  ok &= testNativeDifferential(lifted);
  ok &= testNativeExtended(lifted);
  ok &= testNativeCmov(lifted);
  ok &= testNativeCarryControls(lifted);
  ok &= testNativeMemoryAndDivide(lifted);
  ok &= testNativeNewInstructionFamilies(lifted);
  ok &= testNativeLockSub(lifted);
  ok &= testNativeScalarFloatingPoint(lifted);
#endif
  return ok ? 0 : 1;
}
