// Trusted fixture verification only: one lift/module per sample, never host re-lifting.
#include "mergen/v2/CpuStateAbi.hpp"
#include "mergen/v2/Decoder.hpp"
#include "mergen/v2/LiftService.hpp"
#include "mergen/v2/PeImage.hpp"
#include "support/TestJit.hpp"
#include "support/TestSupport.hpp"

#include <llvm/AsmParser/Parser.h>
#include <llvm/ExecutionEngine/Orc/LLJIT.h>
#include <llvm/ExecutionEngine/Orc/ThreadSafeModule.h>
#include <llvm/IR/Module.h>
#include <llvm/Support/Error.h>
#include <llvm/Support/SourceMgr.h>
#include <llvm/Support/TargetSelect.h>

// Compile the original standalone functions as the native oracle. The normal
// Windows linker resolves their imports; neither fixture PE is loaded/executed.
#define main cppImportLoopStandaloneMain
#include "../testcases/cpp_programs/cpp_import_loop.cpp"
#undef main
#define main cppImportStringsStandaloneMain
#include "../testcases/cpp_programs/cpp_import_strings.cpp"
#undef main

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <optional>
#include <sstream>
#include <span>
#include <string>
#include <vector>

namespace {
using namespace mergen::v2;
using mergen::v2::tests::support::expect;
namespace fs = std::filesystem;
using Bytes = std::vector<std::uint8_t>;
constexpr std::uint64_t kStackBase = 0x700000000;
constexpr std::size_t kStackSize = 64 * 1024;
constexpr std::uint64_t kEntryRsp = kStackBase + kStackSize - 264;
constexpr std::uint64_t kReturnSentinel = 0xdead0000;
constexpr std::uint64_t kUnknownTarget = 0xdead1000;
constexpr DWORD kInitialLastError = 0x12345678;
constexpr unsigned reg(Gpr value) { return static_cast<unsigned>(value); }

enum class Api { MulDiv, SetLastError, GetLastError, Length, Compare };
constexpr std::array<const char*, 5> kApiNames{
    "MulDiv", "SetLastError", "GetLastError", "lstrlenA", "lstrcmpA"};
struct Binding {
  std::uint64_t slot;
  FARPROC function;
  Api api;
};
struct Region {
  std::uint64_t begin, end;
  bool writable;
};
enum class CallMode { Execute, Decline, StopElsewhere };
struct GuestMemory {
  std::uint64_t image_base = 0;
  Bytes image;
  Bytes stack = Bytes(kStackSize);
  std::vector<Region> regions;
  std::vector<Binding> bindings;
  CallMode mode = CallMode::Execute;
  unsigned offered = 0, completed = 0;
  GuestCpuStateV1 offered_frame{};
  std::uint64_t continuation = 0;
  std::array<Api, 96> calls{};

  std::uint8_t* locate(std::uint64_t address, std::size_t size, bool write) {
    if (address >= kStackBase && size <= stack.size() &&
        address - kStackBase <= stack.size() - size) {
      return stack.data() + (address - kStackBase);
    }
    if (address < image_base || size > image.size() ||
        address - image_base > image.size() - size) {
      return nullptr;
    }
    const auto rva = address - image_base;
    if (std::none_of(regions.begin(), regions.end(), [&](const Region& region) {
          return rva >= region.begin && rva <= region.end &&
                 size <= region.end - rva && (!write || region.writable);
        })) {
      return nullptr;
    }
    return image.data() + rva;
  }

  // Validate the whole NUL-terminated string within a readable mapped region,
  // then pass its translated backing pointer, never its guest VA, to Windows.
  const char* stringAt(std::uint64_t address) {
    const auto* start = locate(address, 1, false);
    if (!start) return nullptr;
    std::size_t available = 0;
    if (address >= kStackBase && address - kStackBase < stack.size()) {
      available = stack.size() - (address - kStackBase);
    } else {
      const auto rva = address - image_base;
      for (const auto& region : regions) {
        if (rva >= region.begin && rva < region.end) {
          available = static_cast<std::size_t>(region.end - rva);
          break;
        }
      }
    }
    return std::memchr(start, 0, available) ? reinterpret_cast<const char*>(start) : nullptr;
  }
};

std::uint32_t readGuest(void* context, std::uint64_t address, std::uint32_t size,
                        std::uint64_t* value) {
  if (size != 1 && size != 2 && size != 4 && size != 8) return 1;
  const auto* bytes = static_cast<GuestMemory*>(context)->locate(address, size, false);
  if (!bytes) return 1;
  *value = 0;
  std::memcpy(value, bytes, size);
  return 0;
}
std::uint32_t writeGuest(void* context, std::uint64_t address, std::uint32_t size,
                         std::uint64_t value) {
  if (size != 1 && size != 2 && size != 4 && size != 8) return 1;
  auto* bytes = static_cast<GuestMemory*>(context)->locate(address, size, true);
  if (!bytes) return 1;
  std::memcpy(bytes, &value, size);
  return 0;
}

std::uint32_t hostCall(void* context, GuestCpuStateV1* frame) {
  auto& memory = *static_cast<GuestMemory*>(context);
  ++memory.offered;
  memory.offered_frame = *frame;
  const auto binding = std::find_if(memory.bindings.begin(), memory.bindings.end(),
      [&](const Binding& candidate) {
        return frame->rip == reinterpret_cast<std::uintptr_t>(candidate.function);
      });
  if (memory.mode == CallMode::Decline || binding == memory.bindings.end() ||
      memory.completed >= memory.calls.size() ||
      readGuest(context, frame->gpr[reg(Gpr::Rsp)], 8, &memory.continuation) != 0) {
    return static_cast<std::uint32_t>(GuestHostCallStatus::Declined);
  }
  const auto arg = [&](Gpr value) { return frame->gpr[reg(value)]; };
  std::uint32_t result = 0;
  switch (binding->api) {
  case Api::MulDiv:
    result = static_cast<std::uint32_t>(reinterpret_cast<decltype(&::MulDiv)>(binding->function)(
        static_cast<int>(arg(Gpr::Rcx)), static_cast<int>(arg(Gpr::Rdx)),
        static_cast<int>(arg(Gpr::R8))));
    break;
  case Api::SetLastError:
    reinterpret_cast<decltype(&::SetLastError)>(binding->function)(
        static_cast<DWORD>(arg(Gpr::Rcx)));
    break;
  case Api::GetLastError:
    result = reinterpret_cast<decltype(&::GetLastError)>(binding->function)();
    break;
  case Api::Length: {
    const auto* string = memory.stringAt(arg(Gpr::Rcx));
    if (!string) return static_cast<std::uint32_t>(GuestHostCallStatus::Declined);
    result = static_cast<std::uint32_t>(
        reinterpret_cast<decltype(&::lstrlenA)>(binding->function)(string));
    break;
  }
  case Api::Compare: {
    const auto* left = memory.stringAt(arg(Gpr::Rcx));
    const auto* right = memory.stringAt(arg(Gpr::Rdx));
    if (!left || !right) return static_cast<std::uint32_t>(GuestHostCallStatus::Declined);
    result = static_cast<std::uint32_t>(
        reinterpret_cast<decltype(&::lstrcmpA)>(binding->function)(left, right));
    break;
  }
  }
  memory.calls[memory.completed++] = binding->api;
  if (binding->api != Api::SetLastError) frame->gpr[reg(Gpr::Rax)] = result;
  frame->gpr[reg(Gpr::Rsp)] += 8; // Execute the trusted API's RET exactly once.
  frame->rip = memory.mode == CallMode::StopElsewhere ? kUnknownTarget : memory.continuation;
  return static_cast<std::uint32_t>(GuestHostCallStatus::Completed);
}

std::optional<Bytes> readFile(const fs::path& path) {
  std::ifstream input(path, std::ios::binary);
  if (!input) return std::nullopt;
  return Bytes(std::istreambuf_iterator<char>(input), {});
}
std::optional<std::uint64_t> findSymbolVa(const Bytes& map, const std::string& name) {
  std::istringstream lines(std::string(map.begin(), map.end()));
  for (std::string line; std::getline(lines, line);) {
    std::istringstream tokens(line);
    std::string section, symbol, address;
    if (tokens >> section >> symbol >> address && address.size() == 16 &&
        (symbol == name || symbol.starts_with("?" + name + "@@"))) {
      return std::stoull(address, nullptr, 16);
    }
  }
  return std::nullopt;
}

std::optional<GuestMemory> mapImage(const PeImage& pe, std::string& error) {
  GuestMemory memory;
  memory.image_base = pe.imageBase().value;
  memory.image.resize(pe.imageSize());
  for (const auto& section : pe.sections()) {
    const auto size = section.virtual_size == 0 ? section.raw_size : section.virtual_size;
    const auto copied = std::min(section.raw_size, size);
    if (section.virtual_address > memory.image.size() ||
        size > memory.image.size() - section.virtual_address ||
        section.raw_offset > pe.bytes().size() || copied > pe.bytes().size() - section.raw_offset) {
      error = "section outside mapped image: " + section.name;
      return std::nullopt;
    }
    std::memcpy(memory.image.data() + section.virtual_address,
                pe.bytes().data() + section.raw_offset, copied);
    if (section.characteristics & IMAGE_SCN_MEM_READ) {
      memory.regions.push_back({section.virtual_address,
          static_cast<std::uint64_t>(section.virtual_address) + size,
          (section.characteristics & IMAGE_SCN_MEM_WRITE) != 0});
    }
  }
  // PeImage already validated these headers and the regular-import directory.
  IMAGE_DOS_HEADER dos{};
  std::memcpy(&dos, pe.bytes().data(), sizeof(dos));
  IMAGE_NT_HEADERS64 nt{};
  std::memcpy(&nt, pe.bytes().data() + dos.e_lfanew, sizeof(nt));
  const auto headers = std::min<std::size_t>(nt.OptionalHeader.SizeOfHeaders, memory.image.size());
  std::memcpy(memory.image.data(), pe.bytes().data(), headers);
  memory.regions.push_back({0, headers, false});
  const auto directory = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
  const auto kernel32 = GetModuleHandleW(L"kernel32.dll");
  if (!kernel32) {
    error = "trusted kernel32 module unavailable";
    return std::nullopt;
  }
  for (std::uint64_t offset = 0; offset + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= directory.Size;
       offset += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
    auto descriptor_bytes = pe.readVa(Va{memory.image_base + directory.VirtualAddress + offset},
                                      sizeof(IMAGE_IMPORT_DESCRIPTOR));
    if (!descriptor_bytes) {
      error = "regular-import descriptor unavailable";
      return std::nullopt;
    }
    IMAGE_IMPORT_DESCRIPTOR descriptor{};
    std::memcpy(&descriptor, descriptor_bytes.value().data(), sizeof(descriptor));
    if (!descriptor.FirstThunk) break;
    for (std::uint64_t slot = memory.image_base + descriptor.FirstThunk;; slot += 8) {
      const auto* imported = pe.importAt(Va{slot});
      if (!imported) break;
      if (imported->ordinal || _stricmp(imported->dll.c_str(), "kernel32.dll") != 0) continue;
      const auto name = std::find_if(kApiNames.begin(), kApiNames.end(), [&](const char* candidate) {
        return imported->name == candidate;
      });
      if (name == kApiNames.end()) continue; // Unused CRT imports are not executable services.
      const auto function = GetProcAddress(kernel32, *name);
      auto* destination = memory.locate(slot, 8, false);
      if (!function || !destination) {
        error = "trusted API unavailable: " + imported->name;
        return std::nullopt;
      }
      const auto target = reinterpret_cast<std::uintptr_t>(function);
      std::memcpy(destination, &target, 8); // Loader binding, not a guest write.
      memory.bindings.push_back({slot, function, static_cast<Api>(name - kApiNames.begin())});
    }
  }
  return memory;
}

struct Compiled {
  std::unique_ptr<llvm::orc::LLJIT> jit;
  std::uint32_t (*function)(GuestCpuStateV1*, const GuestMemoryV1*) = nullptr;
};
std::optional<Compiled> compile(const std::string& ir, std::string& error) {
  auto context = std::make_unique<llvm::LLVMContext>();
  llvm::SMDiagnostic parse_error;
  auto module = llvm::parseAssemblyString(ir, parse_error, *context);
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
  Compiled result;
  result.function = symbol->toPtr<std::uint32_t (*)(GuestCpuStateV1*, const GuestMemoryV1*)>();
  result.jit = std::move(*jit);
  return result;
}
GuestCpuStateV1 initialState(GuestMemory& memory, std::uint32_t argument) {
  std::memcpy(memory.stack.data() + (kEntryRsp - kStackBase), &kReturnSentinel, 8);
  GuestCpuStateV1 state{};
  state.gpr[reg(Gpr::Rsp)] = kEntryRsp;
  state.gpr[reg(Gpr::Rcx)] = argument;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  return state;
}
GuestMemoryV1 callbacksFor(GuestMemory& memory) {
  GuestMemoryV1 callbacks{&memory, readGuest, writeGuest};
  callbacks.host_call = hostCall;
  return callbacks;
}

bool testSample(const fs::path& samples, bool strings) {
  const std::string stem = strings ? "cpp_import_strings" : "cpp_import_loop";
  const auto fail = [&](const std::string& message) { return expect(false, stem + ": " + message); };
  const auto file = readFile(samples / stem / (stem + ".exe"));
  const auto map = readFile(samples / stem / (stem + ".map"));
  if (!file || !map) return fail("built PE/map fixture unavailable");
  const auto entry = findSymbolVa(*map, stem);
  if (!entry) return fail("map entry unavailable");
  auto pe = PeImage::parse(*file);
  if (!pe) return fail(pe.error().message);
  std::string error;
  const auto pristine = mapImage(pe.value(), error);
  if (!pristine) return fail(error);
  const std::array<Api, 3> loop_apis{Api::MulDiv, Api::SetLastError, Api::GetLastError};
  const std::array<Api, 2> string_apis{Api::Length, Api::Compare};
  for (const auto api : strings ? std::span<const Api>(string_apis) : std::span<const Api>(loop_apis)) {
    if (std::none_of(pristine->bindings.begin(), pristine->bindings.end(),
                     [&](const Binding& binding) { return binding.api == api; })) {
      return fail("regular import missing: " + std::string(kApiNames[static_cast<unsigned>(api)]));
    }
  }
  LiftOptions options;
  options.host_calls = true;
  options.recover_dispatch = true;
  const auto lifted = LiftService{}.lift(LiftRequest{*file, Va{*entry}, LiftLimits{}, options});
  if (!lifted) return fail("host-call lift failed: " + lifted.error().message);
  bool ok = expect(lifted.value().diagnostics.empty(), stem + ": diagnostic-free lift");
  const std::array<std::uint32_t, 8> loop_inputs{
      static_cast<std::uint32_t>(-7), 0, 1, 5, 10, 32, 33, 0x7fffffff};
  const std::array<std::uint32_t, 8> string_inputs{0, 1, 2, 3, 4, 5, 7, 0xffffffff};
  // The first lstrcmpA initializes process NLS state and can clear last-error.
  // Warm that shared Windows state before either side of the paired oracle;
  // each measured native/lifted invocation still starts with the same error.
  if (strings) (void)cpp_import_strings(0);
  for (const auto optimized : {false, true}) {
    auto compiled = compile(optimized ? lifted.value().optimized_ir : lifted.value().raw_ir, error);
    if (!compiled) return fail(error);
    const std::string mode = stem + (optimized ? " O2" : " raw");
    for (const auto input : strings ? string_inputs : loop_inputs) {
      GuestMemory memory = *pristine;
      auto state = initialState(memory, input);
      const auto callbacks = callbacksFor(memory);
      SetLastError(kInitialLastError);
      const int native = strings ? cpp_import_strings(input) : cpp_import_loop(static_cast<int>(input));
      const DWORD native_error = GetLastError();
      SetLastError(kInitialLastError);
      const auto exit = static_cast<LiftExitCode>(compiled->function(&state, &callbacks));
      const DWORD lifted_error = GetLastError();
      const auto label = mode + "(" + std::to_string(input) + ")";
      std::uint64_t return_target = 0;
      const bool pending_return = exit == LiftExitCode::ReturnPending &&
          state.gpr[reg(Gpr::Rsp)] == kEntryRsp &&
          readGuest(&memory, kEntryRsp, 8, &return_target) == 0 && return_target == kReturnSentinel;
      const bool executed_return = exit == LiftExitCode::ReturnTargetPending &&
          state.rip == kReturnSentinel && state.gpr[reg(Gpr::Rsp)] == kEntryRsp + 8;
      ok &= expect(pending_return || executed_return, label + ": completed top-level return, no relifting");
      if (pending_return) {
        const auto instruction = pe.value().bytesFromVa(Va{state.rip}, Decoder::maximumInstructionLength);
        if (!instruction) {
          ok &= expect(false, label + ": unreadable pending RET");
        } else {
          const auto decoded = Decoder{}.decode(instruction.value(), Va{state.rip});
          ok &= expect(decoded && decoded.value().opcode == Opcode::Ret, label + ": pending RET opcode");
        }
      }
      ok &= expect(static_cast<std::uint32_t>(state.gpr[reg(Gpr::Rax)]) == static_cast<std::uint32_t>(native),
                   label + ": native return value");
      ok &= expect(lifted_error == native_error, label + ": native last-error ordering/state: native=" +
                   std::to_string(native_error) + " lifted=" + std::to_string(lifted_error));
      const auto trips = static_cast<int>(input) < 0 ? 0u : std::min(input, 32u);
      const auto expected_calls = strings ? 2u : 3u * trips;
      ok &= expect(memory.completed == expected_calls && memory.offered == expected_calls,
                   label + ": each import executed once");
      for (unsigned index = 0; index < std::min(memory.completed, expected_calls); ++index) {
        ok &= expect(memory.calls[index] == (strings ? string_apis[index] : loop_apis[index % 3]),
                     label + ": native API sequence");
      }
    }
    // Both fixtures reach an unresolved import immediately for input 1. A
    // declining callback and a changed actual IAT target must stop after CALL.
    for (const unsigned fallback : {0u, 1u, 2u}) {
      GuestMemory memory = *pristine;
      auto state = initialState(memory, 1);
      const auto callbacks = callbacksFor(memory);
      memory.mode = fallback == 0 ? CallMode::Decline :
                    fallback == 2 ? CallMode::StopElsewhere : CallMode::Execute;
      const auto first_api = strings ? Api::Length : Api::MulDiv;
      const auto first = std::find_if(memory.bindings.begin(), memory.bindings.end(),
          [&](const Binding& binding) { return binding.api == first_api; });
      if (fallback == 1) {
        auto* slot = memory.locate(first->slot, 8, false);
        std::memcpy(slot, &kUnknownTarget, 8);
      }
      const Bytes bound_image = memory.image;
      std::uint32_t expected_result = 0;
      DWORD expected_error = kInitialLastError;
      if (fallback == 2) {
        SetLastError(kInitialLastError);
        expected_result = static_cast<std::uint32_t>(
            strings ? ::lstrlenA(kWords[1]) : ::MulDiv(1, 17, 3));
        expected_error = GetLastError();
      }
      SetLastError(kInitialLastError);
      const auto exit = static_cast<LiftExitCode>(compiled->function(&state, &callbacks));
      const DWORD last_error = GetLastError();
      const auto label = mode + " fallback " + std::to_string(fallback);
      ok &= expect(exit == LiftExitCode::IndirectTargetPending && memory.offered == 1,
                   label + ": clean handoff without replay");
      ok &= expect(memory.image == bound_image && last_error == expected_error,
                   label + ": image unchanged and genuine API last-error effects");
      if (fallback == 2) {
        ok &= expect(memory.completed == 1 && state.rip == kUnknownTarget &&
                     state.gpr[reg(Gpr::Rsp)] == memory.offered_frame.gpr[reg(Gpr::Rsp)] + 8 &&
                     static_cast<std::uint32_t>(state.gpr[reg(Gpr::Rax)]) == expected_result,
                     label + ": completed off-continuation effects committed once");
      } else {
        ok &= expect(memory.completed == 0 &&
                     std::memcmp(&state, &memory.offered_frame, sizeof(state)) == 0,
                     label + ": declined frame unchanged");
        ok &= expect(state.rip == (fallback == 1 ? kUnknownTarget :
                     reinterpret_cast<std::uintptr_t>(first->function)), label + ": actual target authority");
      }
      std::uint64_t continuation = 0;
      ok &= expect(readGuest(&memory, memory.offered_frame.gpr[reg(Gpr::Rsp)], 8, &continuation) == 0 &&
          std::any_of(lifted.value().recovery.instructions.begin(), lifted.value().recovery.instructions.end(),
              [&](const GuestAddressMapping& instruction) {
                return instruction.flow == FlowKind::IndirectCall &&
                       instruction.address.value + instruction.length == continuation;
              }), label + ": CALL continuation pushed exactly once");
    }
  }
  return ok;
}
} // namespace

int main(int argc, char** argv) {
  if (argc != 2) {
    std::cerr << "usage: cpp_imports_tests <rewrite_smoke-binary-directory>\n";
    return 1;
  }
  llvm::InitializeNativeTarget();
  llvm::InitializeNativeTargetAsmPrinter();
  bool ok = true;
  ok &= testSample(fs::path(argv[1]), false);
  ok &= testSample(fs::path(argv[1]), true);
  if (ok) std::cout << "C++ real-import raw/O2 single-module verification passed\n";
  return ok ? 0 : 1;
}
