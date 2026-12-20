#include "mergen/v2/CpuStateAbi.hpp"
#include "mergen/v2/LiftService.hpp"
#include "mergen/v2/PeImage.hpp"

#include "support/TestSupport.hpp"

#include <llvm/AsmParser/Parser.h>
#include <llvm/ExecutionEngine/Orc/LLJIT.h>
#include <llvm/ExecutionEngine/Orc/ThreadSafeModule.h>
#include <llvm/IR/Module.h>
#include <llvm/IR/Verifier.h>
#include <llvm/Support/Error.h>
#include <llvm/Support/SourceMgr.h>
#include <llvm/Support/TargetSelect.h>
#include <llvm/Support/raw_ostream.h>

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <intrin.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace mergen::v2;
using mergen::v2::tests::support::expect;
using Bytes = std::vector<std::uint8_t>;

constexpr std::uint64_t kImageBase = 0x140000000;
constexpr std::uint64_t kEntry = 0x1400113ca;
constexpr std::uint64_t kStackBase = 0x1000000000;
constexpr std::size_t kStackSize = 0x100000;
constexpr std::uint64_t kEntryRsp = kStackBase + 0x80000;
constexpr std::uint64_t kReturnSentinel = 0xdead0000;

struct Sample {
  const char* name;
  std::uint64_t return_rip;
};

// Exact copies from luaudeobf/samples/vmp/simple: the first two came from
// protected381/, the last from protected/. SHA256SUMS records the byte identity.
// The RET addresses and these 12 inputs were independently observed with native
// Unicorn execution; all three samples return uint32_t(RCX + RDX + R8).
constexpr std::array kSamples{
    Sample{"simple_target_one_vm.vmp38.exe", 0x14004a491},
    Sample{"simple_target.vmp.exe", 0x1400c659a},
    Sample{"simple_target_protected.vmp.exe", 0x1400f4f57},
};
constexpr std::array<std::array<std::uint64_t, 3>, 12> kInputs{{
    {0, 0, 0},
    {1, 2, 3},
    {0xffffffff, 1, 0},
    {0xffffffff, 0xffffffff, 0xffffffff},
    {0x100000001, 0x200000002, 0x300000003},
    {0x80000000, 0x80000000, 1},
    {1326294647220225644ULL, 17520054529267496159ULL, 10397045178917622202ULL},
    {16776354162141029367ULL, 5709433849457176627ULL, 7168323897329482130ULL},
    {8836057331622915045ULL, 3524467381426880514ULL, 8566616579685268678ULL},
    {17320210417734593192ULL, 13781127282089839284ULL, 17041375582843717688ULL},
    {13544017450084607588ULL, 16640722724647000982ULL, 6785816970323651228ULL},
    {6732359457620150240ULL, 6834666821392233534ULL, 12323104152068337369ULL},
}};

struct VirtualDeleter {
  void operator()(std::uint8_t* memory) const { VirtualFree(memory, 0, MEM_RELEASE); }
};
using Mapping = std::unique_ptr<std::uint8_t, VirtualDeleter>;

struct Compiled {
  std::unique_ptr<llvm::orc::LLJIT> jit;
  std::uint32_t (*function)(GuestCpuStateV1*, const GuestMemoryV1*) = nullptr;
};

std::optional<Compiled> compile(const std::string& ir, const std::string& label) {
  auto context = std::make_unique<llvm::LLVMContext>();
  llvm::SMDiagnostic diagnostic;
  auto module = llvm::parseAssemblyString(ir, diagnostic, *context);
  if (!expect(static_cast<bool>(module), label + ": IR parses")) {
    diagnostic.print("vmp", llvm::errs());
    return std::nullopt;
  }
  std::string errors;
  llvm::raw_string_ostream stream(errors);
  if (!expect(!llvm::verifyModule(*module, &stream), label + ": valid LLVM module")) {
    std::cerr << errors << '\n';
    return std::nullopt;
  }
  const auto* function = module->getFunction("lifted");
  if (!expect(function != nullptr && !function->isDeclaration(),
              label + ": lifted entry is defined")) {
    return std::nullopt;
  }
  const auto* signature = function->getFunctionType();
  if (!expect(signature->getReturnType()->isIntegerTy(32) &&
                  signature->getNumParams() == 2 && !signature->isVarArg() &&
                  signature->getParamType(0)->isPointerTy() &&
                  signature->getParamType(1)->isPointerTy(),
              label + ": CPU-state/memory ABI is preserved")) {
    return std::nullopt;
  }
  auto jit = llvm::orc::LLJITBuilder().create();
  if (!jit) {
    expect(false, label + ": JIT creation failed: " + llvm::toString(jit.takeError()));
    return std::nullopt;
  }
  if (auto error = (*jit)->addIRModule(
          llvm::orc::ThreadSafeModule(std::move(module), std::move(context)))) {
    expect(false, label + ": JIT add failed: " + llvm::toString(std::move(error)));
    return std::nullopt;
  }
  auto symbol = (*jit)->lookup("lifted");
  if (!symbol) {
    expect(false, label + ": JIT lookup failed: " + llvm::toString(symbol.takeError()));
    return std::nullopt;
  }
  Compiled result;
  result.function =
      symbol->toPtr<std::uint32_t (*)(GuestCpuStateV1*, const GuestMemoryV1*)>();
  result.jit = std::move(*jit);
  return result;
}

bool testSample(const Sample& sample) {
  const std::string label = sample.name;
  const auto path = std::filesystem::path(MERGEN_V2_VMP_FIXTURE_DIR) / sample.name;
  std::ifstream file(path, std::ios::binary | std::ios::ate);
  if (!expect(file.is_open(), label + ": fixture opens at " + path.string())) {
    return false;
  }
  const std::streamsize size = file.tellg();
  if (!expect(size > 0, label + ": fixture size is readable")) {
    return false;
  }
  Bytes bytes(static_cast<std::size_t>(size));
  file.seekg(0);
  if (!expect(static_cast<bool>(file.read(reinterpret_cast<char*>(bytes.data()), size)),
              label + ": complete fixture is read")) {
    return false;
  }
  auto parsed = PeImage::parse(bytes);
  if (!expect(static_cast<bool>(parsed), label + ": fixture PE parses")) {
    std::cerr << parsed.error().message << '\n';
    return false;
  }
  const auto& pe = parsed.value();
  if (!expect(pe.imageBase().value == kImageBase, label + ": expected guest image base")) {
    return false;
  }
  Bytes pristine(pe.imageSize(), 0);
  // Preserve headers as well as raw-backed section tails, matching the bytes
  // the lifter can read even when a section's VirtualSize is smaller.
  std::size_t headers_size = std::min(bytes.size(), pristine.size());
  for (const auto& section : pe.sections()) {
    if (section.raw_size != 0) {
      headers_size = std::min(headers_size, static_cast<std::size_t>(section.raw_offset));
    }
  }
  std::memcpy(pristine.data(), bytes.data(), headers_size);
  for (const auto& section : pe.sections()) {
    const auto mapped_size = std::max<std::uint64_t>(section.virtual_size, section.raw_size);
    if (!expect(section.virtual_address <= pristine.size() &&
                    mapped_size <= pristine.size() - section.virtual_address &&
                    section.raw_offset <= bytes.size() &&
                    section.raw_size <= bytes.size() - section.raw_offset,
                label + ": section " + section.name + " lies inside the mapped image")) {
      return false;
    }
    if (section.raw_size != 0) {
      std::memcpy(pristine.data() + section.virtual_address,
                  bytes.data() + section.raw_offset, section.raw_size);
    }
  }
  // Only generated IR is executable. Never load the protected PE as a DLL or
  // grant executable permissions to its image or the host-owned guest stack.
  Mapping image(static_cast<std::uint8_t*>(VirtualAlloc(
      reinterpret_cast<void*>(kImageBase), pristine.size(), MEM_RESERVE | MEM_COMMIT,
      PAGE_READWRITE)));
  if (!expect(image != nullptr, label + ": fixed image allocation, Win32 error " +
                                    std::to_string(GetLastError()))) {
    return false;
  }
  Mapping stack(static_cast<std::uint8_t*>(VirtualAlloc(
      reinterpret_cast<void*>(kStackBase), kStackSize, MEM_RESERVE | MEM_COMMIT,
      PAGE_READWRITE)));
  if (!expect(stack != nullptr, label + ": fixed private stack allocation, Win32 error " +
                                    std::to_string(GetLastError()))) {
    return false;
  }

  LiftRequest request{std::move(bytes), Va{kEntry}};
  const auto profile_path = std::filesystem::path(path.string() + ".targets");
  std::ifstream profile(profile_path);
  if (!expect(profile.is_open(), label + ": observed target profile opens at " +
                                                 profile_path.string())) {
    return false;
  }
  std::string line;
  std::size_t line_number = 0;
  while (std::getline(profile, line)) {
    ++line_number;
    std::istringstream fields(line);
    fields >> std::ws;
    if (fields.eof()) {
      continue;
    }
    std::uint64_t source = 0;
    std::uint64_t target = 0;
    std::string extra;
    if (!expect(static_cast<bool>(fields >> std::hex >> source >> target) &&
                    !(fields >> extra),
                label + ": two hexadecimal VAs on profile line " +
                    std::to_string(line_number))) {
      return false;
    }
    request.options.dispatch_targets[Va{source}].push_back(Va{target});
  }
  if (!expect(profile.eof() && !profile.bad() && !request.options.dispatch_targets.empty(),
              label + ": complete nonempty observed target profile is read")) {
    return false;
  }
  for (auto& [source, targets] : request.options.dispatch_targets) {
    std::sort(targets.begin(), targets.end());
    targets.erase(std::unique(targets.begin(), targets.end()), targets.end());
  }
  // Preserve the corpus budget. Native-observed profiles guide generic bodies;
  // guest inputs and RSP remain runtime values, not concrete specialization.
  request.limits = {100000, 1000000};
  request.options.mode = LiftMode::Static;
  request.options.memory = MemoryModel::Flat;
  request.options.live = LiveOutputs{
      static_cast<std::uint16_t>((1u << static_cast<unsigned>(Gpr::Rax)) |
                                 (1u << static_cast<unsigned>(Gpr::Rsp))),
      true, false, false, false};
  auto lifted = LiftService{}.lift(std::move(request));
  if (!expect(static_cast<bool>(lifted), label + ": static flat lift succeeds")) {
    const auto& error = lifted.error();
    std::cerr << "  " << codeName(error.code) << " at 0x" << std::hex
              << error.address.value << std::dec << ": " << error.message << '\n';
    return false;
  }
  bool ok = expect(lifted.value().diagnostics.empty(), label + ": diagnostic-free lift");
  for (const bool optimized : {false, true}) {
    const std::string variant = label + (optimized ? " O2" : " raw");
    auto compiled = compile(optimized ? lifted.value().optimized_ir : lifted.value().raw_ir,
                            variant);
    if (!compiled) {
      ok = false;
      continue;
    }
    for (std::size_t index = 0; index < kInputs.size(); ++index) {
      std::memcpy(image.get(), pristine.data(), pristine.size());
      std::memset(stack.get(), 0, kStackSize);
      std::memcpy(stack.get() + (kEntryRsp - kStackBase), &kReturnSentinel,
                  sizeof(kReturnSentinel));
      GuestMemoryV1 memory{};
      memory.rdtsc = +[](void*, std::uint64_t* value) -> std::uint32_t {
        *value = __rdtsc();
        return 0;
      };
      memory.stack_bytes = stack.get();
      memory.stack_base = kStackBase;
      memory.stack_size = kStackSize;
      GuestCpuStateV1 state{};
      state.gpr[static_cast<unsigned>(Gpr::Rsp)] = kEntryRsp;
      state.gpr[static_cast<unsigned>(Gpr::Rcx)] = kInputs[index][0];
      state.gpr[static_cast<unsigned>(Gpr::Rdx)] = kInputs[index][1];
      state.gpr[static_cast<unsigned>(Gpr::R8)] = kInputs[index][2];
      state.rip = kEntry;
      state.rflags = 0x202;
      state.mxcsr = 0x1f80;
      const auto expected = static_cast<std::uint32_t>(
          kInputs[index][0] + kInputs[index][1] + kInputs[index][2]);
      const std::string run = variant + " case " + std::to_string(index);
      // CTest's process TIMEOUT, not the lifting decode budget, bounds a
      // miscompiled guest loop. Flush the case before entering untrusted IR.
      std::cout << run << '\n' << std::flush;
      const auto exit = compiled->function(&state, &memory);
      std::ostringstream observed;
      observed << run << " inputs=(0x" << std::hex << kInputs[index][0] << ",0x"
               << kInputs[index][1] << ",0x" << kInputs[index][2] << ") exit="
               << std::dec << exit << std::hex << " RAX=0x"
               << state.gpr[static_cast<unsigned>(Gpr::Rax)] << " RSP=0x"
               << state.gpr[static_cast<unsigned>(Gpr::Rsp)] << " RIP=0x" << state.rip;
      const std::string actual = observed.str();
      const bool native_pre_ret =
          exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
          state.rip == sample.return_rip &&
          state.gpr[static_cast<unsigned>(Gpr::Rsp)] == kEntryRsp;
      const bool caller_handoff =
          exit == static_cast<std::uint32_t>(LiftExitCode::ReturnTargetPending) &&
          state.rip == kReturnSentinel &&
          state.gpr[static_cast<unsigned>(Gpr::Rsp)] == kEntryRsp + 8;
      ok &= expect(native_pre_ret || caller_handoff,
                   actual + ": expected native root RET or actual post-RET caller handoff");
      ok &= expect(state.gpr[static_cast<unsigned>(Gpr::Rax)] == expected,
                   actual + ": expected zero-extended uint32 sum " + std::to_string(expected));
    }
  }
  return ok;
}

} // namespace

int main() {
  if (!expect(!llvm::InitializeNativeTarget(), "native JIT target initializes") ||
      !expect(!llvm::InitializeNativeTargetAsmPrinter(), "native JIT printer initializes")) {
    return 1;
  }
  bool ok = true;
  for (const auto& sample : kSamples) {
    ok &= testSample(sample);
  }
  return ok ? 0 : 1;
}
