#include "mergen/v2/CpuStateAbi.hpp"
#include "mergen/v2/LiftService.hpp"
#include "mergen/v2/IrEmitter.hpp"

#include "support/PeFixtureBuilder.hpp"
#include "support/TestJit.hpp"
#include "support/TestSupport.hpp"
#include "../src/ir/MbaSimplification.hpp"

#include <llvm/ADT/SmallVector.h>
#include <llvm/Analysis/LoopInfo.h>
#include <llvm/AsmParser/Parser.h>
#include <llvm/ExecutionEngine/Orc/LLJIT.h>
#include <llvm/ExecutionEngine/Orc/ThreadSafeModule.h>
#include <llvm/IR/Constants.h>
#include <llvm/IR/Dominators.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/LLVMContext.h>
#include <llvm/IR/Metadata.h>
#include <llvm/IR/Module.h>
#include <llvm/IR/ModuleSlotTracker.h>
#include <llvm/IR/Verifier.h>
#include <llvm/Passes/PassBuilder.h>
#include <llvm/Support/Error.h>
#include <llvm/Support/SourceMgr.h>
#include <llvm/Support/TargetSelect.h>
#include <llvm/Support/raw_ostream.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstring>
#include <cstdint>
#include <initializer_list>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <set>
#include <tuple>
#include <utility>
#include <vector>


namespace {

using mergen::v2::DiagnosticCode;
using mergen::v2::DiagnosticStage;
using mergen::v2::GuestCpuStateV1;
using mergen::v2::GuestAtomicMemoryOperation;
using mergen::v2::GuestMemoryV1;
using mergen::v2::LiftExitCode;
using mergen::v2::LiftRequest;
using mergen::v2::LiftService;
using mergen::v2::LiftLimits;
using mergen::v2::LiftMode;
using mergen::v2::LiveOutputs;
using mergen::v2::MemoryModel;
using mergen::v2::Va;
using mergen::v2::RecoveryEvidence;
using mergen::v2::RecoveryReport;
using namespace mergen::v2::tests::support;

using Bytes = std::vector<std::uint8_t>;
struct StackSlot {
  std::uint64_t address = 0;
  std::uint64_t value = 0;
  std::uint32_t reads = 0;
  bool corrupt_writes = false;
};

std::uint32_t readStackSlot(void* context, std::uint64_t address, std::uint32_t size,
                            std::uint64_t* value) {
  auto& slot = *static_cast<StackSlot*>(context);
  ++slot.reads;
  if (size != 8 || address != slot.address) {
    return 1;
  }
  *value = slot.value;
  return 0;
}

std::uint32_t writeStackSlot(void* context, std::uint64_t address, std::uint32_t size,
                             std::uint64_t value) {
  auto& slot = *static_cast<StackSlot*>(context);
  if (size != 8 || address != slot.address) {
    return 1;
  }
  slot.value = value ^ static_cast<std::uint64_t>(slot.corrupt_writes);
  return 0;
}

struct StackMemory {
  std::uint64_t base = 0;
  std::array<std::uint64_t, 3> values{};
  std::uint32_t reads = 0;
  std::uint32_t writes = 0;
};

std::uint32_t readStackMemory(void* context, std::uint64_t address, std::uint32_t size,
                              std::uint64_t* value) {
  auto& memory = *static_cast<StackMemory*>(context);
  ++memory.reads;
  if (size != 8 || address < memory.base || address - memory.base > 16 ||
      (address - memory.base) % 8 != 0) {
    return 1;
  }
  *value = memory.values[static_cast<std::size_t>((address - memory.base) / 8)];
  return 0;
}

std::uint32_t writeStackMemory(void* context, std::uint64_t address, std::uint32_t size,
                               std::uint64_t value) {
  auto& memory = *static_cast<StackMemory*>(context);
  ++memory.writes;
  if (size != 8 || address < memory.base || address - memory.base > 16 ||
      (address - memory.base) % 8 != 0) {
    return 1;
  }
  memory.values[static_cast<std::size_t>((address - memory.base) / 8)] = value;
  return 0;
}

struct VmBytes {
  std::array<std::uint8_t, 3> bytes{};
  std::uint32_t calls = 0;
  std::uint32_t fail_on_call = 0xffffffffu;
};

std::uint32_t readVmByte(void* context, std::uint64_t address, std::uint32_t size,
                         std::uint64_t* value) {
  auto& memory = *static_cast<VmBytes*>(context);
  const std::uint32_t call = memory.calls++;
  if (size != 1 || address < 0x8000 || address >= 0x8000 + memory.bytes.size() ||
      call == memory.fail_on_call) {
    return 1;
  }
  *value = memory.bytes[static_cast<std::size_t>(address - 0x8000)];
  return 0;
}


void appendMovRax(Bytes& code, std::uint64_t value) {
  code.push_back(0x48);
  code.push_back(0xb8);
  for (unsigned index = 0; index < 8; ++index) {
    code.push_back(static_cast<std::uint8_t>(value >> (index * 8)));
  }
}

struct ImageMemory {
  Bytes image;
};

std::uint32_t readImage(void* context, std::uint64_t address, std::uint32_t size,
                        std::uint64_t* value) {
  const auto& image = static_cast<ImageMemory*>(context)->image;
  if (address < kImageBase) {
    return 1;
  }
  const std::uint64_t rva = address - kImageBase;
  if (rva < kSectionRva || size > kSectionRawSize ||
      rva - kSectionRva > kSectionRawSize - size) {
    return 1;
  }
  const std::size_t offset = kSectionRawOffset + static_cast<std::size_t>(rva - kSectionRva);
  *value = 0;
  for (std::size_t index = 0; index < size; ++index) {
    *value |= static_cast<std::uint64_t>(image[offset + index]) << (index * 8);
  }
  return 0;
}

void appendU64(Bytes& bytes, std::uint64_t value) {
  for (unsigned index = 0; index < 8; ++index) {
    bytes.push_back(static_cast<std::uint8_t>(value >> (index * 8)));
  }
}

struct Compiled {
  std::unique_ptr<llvm::orc::LLJIT> jit;
  std::uint32_t (*function)(GuestCpuStateV1*, const GuestMemoryV1*) = nullptr;
};

std::optional<Compiled> compile(const std::string& ir, std::string& error);
bool hasRecoveryEvent(const RecoveryReport& report, std::uint64_t source,
                      const char* kind, RecoveryEvidence evidence,
                      std::optional<Va> target = std::nullopt,
                      std::optional<LiftExitCode> exit = std::nullopt) {
  return std::any_of(report.events.begin(), report.events.end(),
                     [&](const mergen::v2::RecoveryEvent& event) {
    return event.source == Va{source} && event.kind == kind && event.evidence == evidence &&
           event.target == target &&
           event.exit_code == (exit ? std::optional<std::uint32_t>{static_cast<unsigned>(*exit)}
                                   : std::nullopt);
  });
}

bool expectRecoveryMappings(const mergen::v2::LiftResult& lifted,
                            bool no_import_identity = false) {
  bool ok = true;
  const auto& report = lifted.recovery;
  std::set<std::uint64_t> addresses;
  for (const auto& mapping : report.instructions) {
    ok &= expect(addresses.insert(mapping.address.value).second,
                 "guest catalog has unique addresses");
  }
  ok &= expect(std::is_sorted(report.instructions.begin(), report.instructions.end(),
                             [](const auto& left, const auto& right) {
                               return left.address < right.address;
                             }), "guest catalog is sorted by VA");
  const auto eventKey = [](const auto& event) {
    return std::tie(event.source, event.kind, event.evidence, event.target, event.exit_code);
  };
  ok &= expect(std::is_sorted(report.events.begin(), report.events.end(),
                             [&](const auto& left, const auto& right) {
                               return eventKey(left) < eventKey(right);
                             }) &&
                   std::adjacent_find(report.events.begin(), report.events.end(),
                                      [&](const auto& left, const auto& right) {
                                        return eventKey(left) == eventKey(right);
                                      }) == report.events.end(),
               "recovery events are sorted and deduplicated by complete outcome");
  for (const bool optimized : {false, true}) {
    llvm::LLVMContext context;
    llvm::SMDiagnostic diagnostic;
    auto module = llvm::parseAssemblyString(
        optimized ? lifted.optimized_ir : lifted.raw_ir, diagnostic, context);
    if (!expect(static_cast<bool>(module), "mapping evidence IR parses")) {
      return false;
    }
    std::map<std::uint64_t, std::set<std::string>> actual;
    llvm::ModuleSlotTracker slots(module.get());
    for (const auto& function : *module) {
      slots.incorporateFunction(function);
      for (const auto& block : function) {
        std::string label;
        if (block.hasName()) {
          label = block.getName().str();
        } else {
          llvm::raw_string_ostream stream(label);
          block.printAsOperand(stream, false, slots);
          stream.flush();
          label.erase(label.begin());
        }
        for (const auto& instruction : block) {
          if (no_import_identity) {
            ok &= expect(instruction.getMetadata("mergen.iat.slot") == nullptr,
                         "advisory foreign RET never invents native import identity");
          }
          const auto* metadata = instruction.getMetadata("mergen.guest");
          if (metadata == nullptr) {
            continue;
          }
          if (!expect(metadata->getNumOperands() == 3, "guest metadata is typed VA/size/flow")) {
            return false;
          }
          const auto* address = llvm::mdconst::dyn_extract<llvm::ConstantInt>(
              metadata->getOperand(0));
          const auto* length = llvm::mdconst::dyn_extract<llvm::ConstantInt>(
              metadata->getOperand(1));
          const auto* flow = llvm::mdconst::dyn_extract<llvm::ConstantInt>(
              metadata->getOperand(2));
          if (!expect(address && length && flow, "guest metadata uses integer operands")) {
            return false;
          }
          const auto mapping = std::find_if(report.instructions.begin(), report.instructions.end(),
                                           [&](const auto& item) {
                                             return item.address.value == address->getZExtValue();
                                           });
          if (!expect(mapping != report.instructions.end(),
                      "actual guest instruction has a catalog entry")) {
            return false;
          }
          ok &= expect(mapping->length == length->getZExtValue() &&
                           static_cast<unsigned>(mapping->flow) == flow->getZExtValue(),
                       "mapping size and flow match actual instruction metadata");
          actual[address->getZExtValue()].insert(label);
        }
      }
    }
    for (const auto& mapping : report.instructions) {
      const auto& blocks = optimized ? mapping.optimized_blocks : mapping.raw_blocks;
      const std::vector<std::string> expected(actual[mapping.address.value].begin(),
                                              actual[mapping.address.value].end());
      ok &= expect(blocks == expected, "report lists exactly actual surviving source blocks");
    }
  }
  return ok;
}


bool testRecoveryMetadataValidationAndSharedPublication() {
  bool ok = true;
  constexpr const char* body = "define i32 @lifted(ptr %state, ptr %memory) {\n"
                               "entry:\n  ret i32 1\n}\n";
  for (const char* metadata : {
           "!mergen.options = !{!0}\n!0 = !{i8 9}\n",
           "!mergen.instructions = !{!0}\n!0 = !{i64 4096, i8 0, i8 6}\n",
           "!mergen.instructions = !{!0}\n!0 = !{i64 4096, i8 1, !\"return\"}\n",
           "!mergen.instructions = !{!0}\n!0 = !{i64 4096, i8 1, i8 6}\n"
           "!mergen.events = !{!1}\n!1 = !{i64 4096, !\"handoff\", i8 7, i1 false,"
           " i64 0, i1 true, i32 1}\n"}) {
    auto result = mergen::v2::IrEmitter{}.optimize(std::string{body} + metadata, Va{kEntryVa});
    ok &= expect(!result && result.error().code == DiagnosticCode::IrVerificationFailed,
                 "malformed typed recovery metadata returns a diagnostic without assertions");
  }

  LiftRequest request{makePe({0x85, 0xc0, 0x74, 0x01, 0xc3, 0xc3}), Va{kEntryVa}};
  request.options.live = LiveOutputs{1, true, false, false, false};
  auto lifted = LiftService{}.lift(std::move(request));
  if (!expect(static_cast<bool>(lifted), "two root RET exits lift with shared live publication")) {
    return false;
  }
  ok &= expectRecoveryMappings(lifted.value());
  for (const auto offset : {4u, 5u}) {
    ok &= expect(hasRecoveryEvent(lifted.value().recovery, kEntryVa + offset, "handoff",
                                  RecoveryEvidence::Unknown, std::nullopt,
                                  LiftExitCode::ReturnPending),
                 "each root RET keeps its pending event through shared publication");
  }
  llvm::LLVMContext context;
  llvm::SMDiagnostic diagnostic;
  auto module = llvm::parseAssemblyString(lifted.value().raw_ir, diagnostic, context);
  if (!expect(static_cast<bool>(module), "shared publication raw IR parses")) {
    return false;
  }
  unsigned shared_exits = 0;
  for (const auto& function : *module) {
    for (const auto& block : function) {
      const auto* exit = llvm::dyn_cast_or_null<llvm::ReturnInst>(block.getTerminator());
      if (exit == nullptr || !llvm::isa<llvm::PHINode>(exit->getReturnValue())) {
        continue;
      }
      ++shared_exits;
      for (const auto& instruction : block) {
        ok &= expect(instruction.getMetadata("mergen.guest") == nullptr,
                     "shared publication never inherits last guest provenance");
      }
    }
  }
  ok &= expect(shared_exits == 1, "synthetic two-exit path exercises shared publication");
  for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
    std::string error;
    auto compiled = compile(*ir, error);
    if (!expect(compiled.has_value(), "shared publication IR compiles: " + error)) {
      return false;
    }
    for (const std::uint64_t input : {0ull, 7ull}) {
      GuestCpuStateV1 state{};
      state.gpr[0] = input;
      state.gpr[4] = 0x10000;
      state.rflags = 2;
      state.mxcsr = 0x1f80;
      const GuestMemoryV1 memory{};
      const auto exit = compiled->function(&state, &memory);
      ok &= expect(exit == static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                       state.rip == kEntryVa + (input == 0 ? 5 : 4) &&
                       state.gpr[0] == input && state.gpr[4] == 0x10000 &&
                       state.rflags == 2,
                   "guest root RET remains unexecuted and restricted state publication is unchanged");
    }
  }
  LiftRequest selected_request{
      makePe({0x31, 0xc0, 0x85, 0xc0, 0x74, 0x01, 0xc3, 0xc3}), Va{kEntryVa}};
  selected_request.options.mode = LiftMode::Static;
  auto selected = LiftService{}.lift(std::move(selected_request));
  if (!expect(static_cast<bool>(selected), "CPU-proven conditional successor specializes")) {
    return false;
  }
  ok &= expectRecoveryMappings(selected.value());
  ok &= expect(hasRecoveryEvent(selected.value().recovery, kEntryVa + 4, "conditional_branch",
                                RecoveryEvidence::Proven, Va{kEntryVa + 7}) &&
                   !hasRecoveryEvent(selected.value().recovery, kEntryVa + 4,
                                     "conditional_branch", RecoveryEvidence::Proven,
                                     Va{kEntryVa + 6}),
               "a specialized-away conditional edge is not reported as emitted");
  return ok;
}

bool testImageBackedIndirectJumpAndMismatchGuard() {
  constexpr std::uint64_t target = kEntryVa + 20;
  Bytes code{0xff, 0x25, 0x06, 0x00, 0x00, 0x00};
  code.insert(code.end(), 6, 0x90);
  appendU64(code, target);
  code.insert(code.end(), {0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3});

  LiftService service;
  auto lifted = service.lift(LiftRequest{makePe(code), Va{kEntryVa}});
  if (!expect(static_cast<bool>(lifted),
              "read-only image table resolves memory-indirect JMP" +
                  (lifted ? std::string{} : ": " + lifted.error().message))) {
    return false;
  }
  std::string error;
  auto compiled = compile(lifted.value().raw_ir, error);
  if (!expect(compiled.has_value(), "image-backed JMP compiles: " + error)) {
    return false;
  }
  LiftRequest static_request{makePe(code), Va{kEntryVa}};
  static_request.options.mode = LiftMode::Static;
  auto static_lift = service.lift(std::move(static_request));
  if (!expect(static_cast<bool>(static_lift),
              "static image-backed JMP lifts" +
                  (static_lift ? std::string{} : ": " + static_lift.error().message))) {
    return false;
  }
  if (!expect(static_lift.value().raw_ir.find("memory.read.callback") == std::string::npos,
              "static read-only image target does not emit a read callback")) {
    return false;
  }
  auto static_compiled = compile(static_lift.value().optimized_ir, error);
  if (!expect(static_compiled.has_value(), "optimized static image JMP compiles: " + error)) {
    return false;
  }

  ImageMemory image{makePe(code)};
  const GuestMemoryV1 memory{&image, &readImage, nullptr, nullptr, nullptr,
                             nullptr, nullptr, nullptr, nullptr};
  GuestCpuStateV1 state{};
  state.gpr[4] = 0x10000;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  bool ok = true;
  auto exit = compiled->function(&state, &memory);
  ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                   state.rip == target + 5 && state.gpr[0] == 42,
               "matching image bytes reach resolved handler");
  GuestMemoryV1 trusted_memory = memory;
  trusted_memory.trusted_image = 1;
  trusted_memory.read = nullptr;
  state = {};
  state.gpr[4] = 0x10000;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  exit = compiled->function(&state, &trusted_memory);
  ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                   state.rip == target + 5 && state.gpr[0] == 42,
               "opted-in immutable table resolves without a read callback");
  GuestMemoryV1 untrusted_without_read = memory;
  untrusted_without_read.read = nullptr;
  state = {};
  state.gpr[4] = 0x10000;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  exit = compiled->function(&state, &untrusted_without_read);
  ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::HostUnavailable) &&
                   state.rip == kEntryVa,
               "without image opt-in a missing read callback fails closed");
  GuestMemoryV1 static_memory{};
  state = {};
  state.gpr[4] = 0x10000;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  exit = static_compiled->function(&state, &static_memory);
  ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                   state.rip == target + 5 && state.gpr[0] == 42,
               "static image constants reach the handler without host callbacks");


  image.image[kSectionRawOffset + 12] ^= 1;
  state = {};
  state.gpr[4] = 0x10000;
  state.gpr[0] = 0xfeed;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  exit = compiled->function(&state, &memory);
  ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::SpeculationMismatch) &&
                   state.rip == kEntryVa && state.gpr[0] == 0xfeed,
               "changed image bytes exit before applying JMP effects");
  Bytes writable_pe = makePe(code);
  writeU32(writable_pe, 0x1ac, 0xe0000020);
  auto writable_lift = service.lift(LiftRequest{writable_pe, Va{kEntryVa}});
  if (!expect(static_cast<bool>(writable_lift),
              "writable image table remains guardable" +
                  (writable_lift ? std::string{} : ": " + writable_lift.error().message))) {
    return false;
  }
  auto writable_compiled = compile(writable_lift.value().raw_ir, error);
  if (!expect(writable_compiled.has_value(), "writable image JMP compiles: " + error)) {
    return false;
  }
  ImageMemory writable_memory{std::move(writable_pe)};
  const GuestMemoryV1 writable_callbacks{&writable_memory, &readImage, nullptr, nullptr,
                                         nullptr, nullptr, nullptr, nullptr, nullptr};
  GuestMemoryV1 writable_without_read = writable_callbacks;
  writable_without_read.trusted_image = 1;
  writable_without_read.read = nullptr;
  state = {};
  state.gpr[4] = 0x10000;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  exit = writable_compiled->function(&state, &writable_without_read);
  ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::HostUnavailable) &&
                   state.rip == kEntryVa,
               "writable table requires a callback despite image opt-in");
  state = {};
  state.gpr[4] = 0x10000;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  exit = writable_compiled->function(&state, &writable_callbacks);
  ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                   state.rip == target + 5 && state.gpr[0] == 42,
               "runtime-guarded writable image table reaches handler");
  Bytes execute_only_pe = makePe(code);
  writeU32(execute_only_pe, 0x1ac, 0x20000020);
  auto execute_only_lift = service.lift(LiftRequest{execute_only_pe, Va{kEntryVa}});
  if (!expect(static_cast<bool>(execute_only_lift),
              "execute-only section can still decode code" +
                  (execute_only_lift ? std::string{}
                                     : ": " + execute_only_lift.error().message))) {
    return false;
  }
  auto execute_only_compiled = compile(execute_only_lift.value().raw_ir, error);
  if (!expect(execute_only_compiled.has_value(), "execute-only JMP compiles: " + error)) {
    return false;
  }
  VmBytes denied{};
  GuestMemoryV1 execute_only_callbacks{&denied, &readVmByte, nullptr, nullptr,
                                       nullptr, nullptr, nullptr, nullptr, nullptr};
  execute_only_callbacks.trusted_image = 1;
  state = {};
  state.gpr[4] = 0x10000;
  state.gpr[0] = 0xfeed;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  exit = execute_only_compiled->function(&state, &execute_only_callbacks);
  ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                   state.rip == kEntryVa && state.gpr[0] == 0xfeed && denied.calls == 1,
               "execute-only image read retains the host fault despite image opt-in");
  Bytes short_virtual_pe = makePe(code, kAmd64Machine, 12);
  auto short_virtual_lift = service.lift(LiftRequest{short_virtual_pe, Va{kEntryVa}});
  if (!expect(static_cast<bool>(short_virtual_lift),
              "raw-backed handler table lifts past VirtualSize" +
                  (short_virtual_lift ? std::string{}
                                      : ": " + short_virtual_lift.error().message))) {
    return false;
  }
  auto short_virtual_compiled = compile(short_virtual_lift.value().raw_ir, error);
  if (!expect(short_virtual_compiled.has_value(), "raw-backed handler compiles: " + error)) {
    return false;
  }
  GuestMemoryV1 raw_backed_callbacks{};
  raw_backed_callbacks.trusted_image = 1;
  state = {};
  state.gpr[4] = 0x10000;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  exit = short_virtual_compiled->function(&state, &raw_backed_callbacks);
  ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                   state.rip == target + 5 && state.gpr[0] == 42,
               "file-backed table and handler past VirtualSize use trusted image bytes");
  return ok;
}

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
  result.function =
      symbol->toPtr<std::uint32_t (*)(GuestCpuStateV1*, const GuestMemoryV1*)>();
  result.jit = std::move(*jit);
  return result;
}

bool testStackStoreForwardingAndGuard() {
  constexpr std::uint64_t target = kEntryVa + 14;
  Bytes code;
  appendMovRax(code, target);
  code.insert(code.end(), {0x50, 0x58, 0xff, 0xe0});
  code.insert(code.end(), {0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3});

  LiftService service;
  auto lifted = service.lift(LiftRequest{makePe(code), Va{kEntryVa}});
  if (!expect(static_cast<bool>(lifted),
              "stack spill resolves indirect JMP" +
                  (lifted ? std::string{} : ": " + lifted.error().message))) {
    return false;
  }
  std::string error;
  auto compiled = compile(lifted.value().raw_ir, error);
  if (!expect(compiled.has_value(), "stack-forwarded JMP compiles: " + error)) {
    return false;
  }
  StackSlot stack{0xfff8, 0};
  const GuestMemoryV1 memory{&stack, &readStackSlot, &writeStackSlot, nullptr, nullptr,
                             nullptr, nullptr, nullptr, nullptr};
  GuestCpuStateV1 state{};
  state.gpr[4] = 0x10000;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  bool ok = true;
  auto exit = compiled->function(&state, &memory);
  ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                   state.rip == target + 5 && state.gpr[0] == 42 && stack.reads == 1,
               "push/pop forwarding still calls guest-memory read callback");

  stack.corrupt_writes = true;
  stack.reads = 0;
  state = {};
  state.gpr[4] = 0x10000;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  exit = compiled->function(&state, &memory);
  ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::SpeculationMismatch) &&
                   state.rip == kEntryVa + 11 && state.gpr[4] == 0xfff8 &&
                   state.gpr[0] == target && stack.reads == 1,
               "changed spilled value exits with pre-pop state");
  return ok;
}

bool testPushRetIndirectDispatch() {
  constexpr std::uint64_t target = kEntryVa + 12;
  Bytes code;
  appendMovRax(code, target);
  code.insert(code.end(), {0x50, 0xc3});
  code.insert(code.end(), {0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3});

  LiftService service;
  auto lifted = service.lift(LiftRequest{makePe(code), Va{kEntryVa}});
  if (!expect(static_cast<bool>(lifted),
              "PUSH; RET resolves a guarded indirect target" +
                  (lifted ? std::string{} : ": " + lifted.error().message))) {
    return false;
  }
  const bool report_ok = expectRecoveryMappings(lifted.value()) &&
      expect(hasRecoveryEvent(lifted.value().recovery, kEntryVa + 11, "return_target",
                              RecoveryEvidence::Proven, Va{target}),
             "tracked stack RET route is proven under current lift assumptions");
  std::string error;
  auto compiled = compile(lifted.value().raw_ir, error);
  if (!expect(compiled.has_value(), "PUSH; RET IR compiles: " + error)) {
    return false;
  }

  StackSlot stack{0xfff8, 0};
  const GuestMemoryV1 memory{&stack, &readStackSlot, &writeStackSlot, nullptr, nullptr,
                             nullptr, nullptr, nullptr, nullptr};
  GuestCpuStateV1 state{};
  state.gpr[4] = 0x10000;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  const auto exit = compiled->function(&state, &memory);
  return report_ok && expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                    state.rip == target + 5 && state.gpr[0] == 42 &&
                    state.gpr[4] == 0x10000 && stack.reads == 1,
                "PUSH; RET result exit=" + std::to_string(exit) + " rip=" +
                    std::to_string(state.rip) + " rax=" +
                    std::to_string(state.gpr[0]) + " rsp=" +
                    std::to_string(state.gpr[4]) + " reads=" +
                    std::to_string(stack.reads));
}


bool testNonAdjacentPushRetIndirectDispatch() {
  constexpr std::uint64_t target = kEntryVa + 17;
  Bytes code;
  appendMovRax(code, target);
  code.insert(code.end(), {0x50, 0xb9, 0x01, 0x00, 0x00, 0x00, 0xc3});
  code.insert(code.end(), {0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3});
  LiftService service;
  auto lifted = service.lift(LiftRequest{makePe(code), Va{kEntryVa}});
  if (!expect(static_cast<bool>(lifted),
              "intervening instruction before RET retains pushed target" +
                  (lifted ? std::string{} : ": " + lifted.error().message))) {
    return false;
  }
  std::string error;
  auto compiled = compile(lifted.value().raw_ir, error);
  if (!expect(compiled.has_value(), "non-adjacent PUSH; RET IR compiles: " + error)) {
    return false;
  }
  StackSlot stack{0xfff8, 0};
  const GuestMemoryV1 memory{&stack, &readStackSlot, &writeStackSlot, nullptr, nullptr,
                             nullptr, nullptr, nullptr, nullptr};
  GuestCpuStateV1 state{};
  state.gpr[4] = 0x10000;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  const auto exit = compiled->function(&state, &memory);
  return expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                    state.rip == target + 5 && state.gpr[0] == 42 &&
                    state.gpr[4] == 0x10000 && stack.reads == 1,
                "non-adjacent PUSH; RET routes to pushed handler");
}
bool testNestedPushRetPreservesCallReturn() {
  constexpr std::uint64_t target = kEntryVa + 20;
  Bytes code{0xe8, 0x03, 0x00, 0x00, 0x00, 0xc3, 0x90, 0x90};
  appendMovRax(code, target);
  code.insert(code.end(), {0x50, 0xc3});
  code.insert(code.end(), {0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3});

  LiftService service;
  auto lifted = service.lift(LiftRequest{makePe(code), Va{kEntryVa}});
  if (!expect(static_cast<bool>(lifted),
              "nested PUSH; RET resolves inside a static call" +
                  (lifted ? std::string{} : ": " + lifted.error().message))) {
    return false;
  }
  const bool report_ok = expectRecoveryMappings(lifted.value()) &&
      expect(hasRecoveryEvent(lifted.value().recovery, kEntryVa, "direct_call",
                              RecoveryEvidence::Proven, Va{kEntryVa + 8}) &&
                 hasRecoveryEvent(lifted.value().recovery, kEntryVa + 19, "return_target",
                                  RecoveryEvidence::Proven, Va{target}) &&
                 hasRecoveryEvent(lifted.value().recovery, target + 5, "return_target",
                                  RecoveryEvidence::RuntimeGuarded, Va{kEntryVa + 5}) &&
                 hasRecoveryEvent(lifted.value().recovery, target + 5, "handoff",
                                  RecoveryEvidence::Unknown, std::nullopt,
                                  LiftExitCode::ReturnTargetPending),
             "nested RET separates proven handler transfer, shadow guard and mismatching handoff");
  std::string error;
  auto compiled = compile(lifted.value().raw_ir, error);
  if (!expect(compiled.has_value(), "nested PUSH; RET IR compiles: " + error)) {
    return false;
  }

  StackMemory stack{0xfff0};
  const GuestMemoryV1 memory{&stack, &readStackMemory, &writeStackMemory, nullptr,
                             nullptr, nullptr, nullptr, nullptr, nullptr};
  GuestCpuStateV1 state{};
  state.gpr[4] = 0x10000;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  const auto exit = compiled->function(&state, &memory);
  return report_ok && expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                    state.rip == kEntryVa + 5 && state.gpr[0] == 42 &&
                    state.gpr[4] == 0x10000 && stack.reads == 2 &&
                    stack.writes == 2,
                "PUSH; RET dispatch leaves the shadow call for the handler RET");
}

bool testPushRetUnwindsToAncestorContinuation() {
  constexpr std::uint64_t target = kEntryVa + 5;
  Bytes code{0xe8, 0x07, 0x00, 0x00, 0x00,
             0x48, 0x83, 0xc4, 0x10, 0xc3, 0x90, 0x90,
             0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3};
  appendMovRax(code, target);
  code.insert(code.end(), {0x50, 0xc3});

  LiftService service;
  auto lifted = service.lift(LiftRequest{makePe(code), Va{kEntryVa}});
  if (!expect(static_cast<bool>(lifted),
              "PUSH; RET can target an ancestor call continuation" +
                  (lifted ? std::string{} : ": " + lifted.error().message))) {
    return false;
  }
  std::string error;
  auto compiled = compile(lifted.value().raw_ir, error);
  if (!expect(compiled.has_value(), "ancestor RET IR compiles: " + error)) {
    return false;
  }

  StackMemory stack{0xffe8};
  const GuestMemoryV1 memory{&stack, &readStackMemory, &writeStackMemory, nullptr,
                             nullptr, nullptr, nullptr, nullptr, nullptr};
  GuestCpuStateV1 state{};
  state.gpr[4] = 0x10000;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  const auto exit = compiled->function(&state, &memory);
  return expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                    state.rip == kEntryVa + 9 && state.gpr[0] == target &&
                    state.gpr[4] == 0x10000 && stack.reads == 1 &&
                    stack.writes == 3,
                "ancestor transfer trims shadow frames but preserves guest stack behavior");
}

bool testExternalPushRetHandoffWithPendingCall() {
  constexpr std::uint64_t external_target = 0x7ff00000;
  Bytes code{0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3};
  appendMovRax(code, external_target);
  code.insert(code.end(), {0x50, 0xc3});

  LiftService service;
  auto lifted = service.lift(LiftRequest{makePe(code), Va{kEntryVa}});
  if (!expect(static_cast<bool>(lifted),
              "external PUSH; RET becomes a pending handoff" +
                  (lifted ? std::string{} : ": " + lifted.error().message))) {
    return false;
  }
  std::string error;
  auto compiled = compile(lifted.value().raw_ir, error);
  if (!expect(compiled.has_value(), "external RET handoff IR compiles: " + error)) {
    return false;
  }

  StackMemory stack{0xfff0};
  const GuestMemoryV1 memory{&stack, &readStackMemory, &writeStackMemory, nullptr,
                             nullptr, nullptr, nullptr, nullptr, nullptr};
  GuestCpuStateV1 state{};
  state.gpr[4] = 0x10000;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  const auto exit = compiled->function(&state, &memory);
  return expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                    state.rip == kEntryVa + 17 && state.gpr[0] == external_target &&
                    state.gpr[4] == 0xfff0 && stack.writes == 2 && stack.reads == 0,
                "handoff stops before RET without reading or consuming its stack target");
}

bool testDynamicPushRetHandoffWithPendingCall() {
  constexpr std::uint64_t target = 0x7ff00000;
  Bytes code{0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0x50, 0xc3};
  LiftService service;
  auto lifted = service.lift(LiftRequest{makePe(code), Va{kEntryVa}});
  if (!expect(static_cast<bool>(lifted),
              "dynamic PUSH; RET target lifts to runtime handoff" +
                  (lifted ? std::string{} : ": " + lifted.error().message))) {
    return false;
  }
  std::string error;
  auto compiled = compile(lifted.value().raw_ir, error);
  if (!expect(compiled.has_value(), "dynamic RET handoff IR compiles: " + error)) {
    return false;
  }

  StackMemory stack{0xfff0};
  const GuestMemoryV1 memory{&stack, &readStackMemory, &writeStackMemory, nullptr,
                             nullptr, nullptr, nullptr, nullptr, nullptr};
  GuestCpuStateV1 state{};
  state.gpr[0] = target;
  state.gpr[4] = 0x10000;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  const auto mismatch_exit = compiled->function(&state, &memory);
  if (!expect(mismatch_exit ==
                      static_cast<std::uint32_t>(LiftExitCode::ReturnTargetPending) &&
                  state.rip == target && state.gpr[0] == target &&
                  state.gpr[4] == 0xfff8 && stack.reads == 1 &&
                  stack.writes == 2,
              "unmatched RET executes once and hands off with committed target and RSP")) {
    return false;
  }

  stack = StackMemory{0xfff0};
  state = GuestCpuStateV1{};
  state.gpr[0] = kEntryVa + 5;
  state.gpr[4] = 0x10000;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  // The dynamic RET matches the shadow continuation +5. The RET there reads
  // the slot the CALL wrote, which PUSH RAX below it did not overlap, so it
  // is routed back to +5 and the final RET hands off at the entry RSP.
  const auto match_exit = compiled->function(&state, &memory);
  return expect(match_exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                    state.rip == kEntryVa + 5 && state.gpr[4] == 0x10000 &&
                    stack.reads == 2 && stack.writes == 2,
                "matching runtime RET follows its continuation without handoff");
}

bool testConstantIndirectJump() {
  LiftService service;
  constexpr std::uint64_t target = kEntryVa + 12;
  Bytes code;
  appendMovRax(code, target);
  code.insert(code.end(), {0xff, 0xe0, 0xc3}); // jmp rax; ret

  auto lifted = service.lift(LiftRequest{makePe(code), Va{kEntryVa}});
  if (!expect(static_cast<bool>(lifted), "constant indirect JMP lifts")) {
    return false;
  }
  bool report_ok = expectRecoveryMappings(lifted.value());
  report_ok &= expect(hasRecoveryEvent(lifted.value().recovery, kEntryVa + 10,
                                      "indirect_target", RecoveryEvidence::Proven, Va{target}) &&
                          hasRecoveryEvent(lifted.value().recovery, target, "handoff",
                                           RecoveryEvidence::Unknown, std::nullopt,
                                           LiftExitCode::ReturnPending),
                      "bounded SSA JMP is proven while the root guest RET stays host-owned");
  std::string error;
  auto compiled = compile(lifted.value().raw_ir, error);
  if (!expect(compiled.has_value(), "constant indirect JMP compiles: " + error)) {
    return false;
  }
  GuestCpuStateV1 state{};
  state.gpr[0] = 0xdeadbeef;
  state.gpr[1] = 0x12345678;
  state.gpr[4] = 0x10000;
  state.rip = 0xfeedface;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  const GuestMemoryV1 memory{};
  const auto exit = compiled->function(&state, &memory);
  bool ok = report_ok;
  ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending),
               "constant indirect JMP reaches RET");
  ok &= expect(state.rip == target, "RET pending at resolved JMP target");
  ok &= expect(state.gpr[0] == target && state.gpr[1] == 0x12345678 &&
                   state.gpr[4] == 0x10000 && state.rflags == 2,
               "constant JMP preserves the expected guest state");
  return ok;
}

// ADR 0014: flat memory dereferences guest addresses directly (null callbacks
// would exit HostUnavailable), and exits publish only the live fields.
std::optional<std::uint32_t> runFlatRaxRcx(const char* name, const Bytes& code,
                                           GuestCpuStateV1& state) {
  LiftRequest request{makePe(code), Va{kEntryVa}};
  request.options.memory = MemoryModel::Flat;
  request.options.live = LiveOutputs{0x0003, false, false, false, false};
  auto lifted = LiftService{}.lift(std::move(request));
  if (!expect(static_cast<bool>(lifted), std::string(name) + " flat lift" +
                                             (lifted ? std::string{}
                                                     : ": " + lifted.error().message))) {
    return std::nullopt;
  }
  std::string error;
  auto compiled = compile(lifted.value().optimized_ir, error);
  if (!expect(compiled.has_value(), std::string(name) + " flat IR compiles: " + error)) {
    return std::nullopt;
  }
  const GuestMemoryV1 memory{};
  return compiled->function(&state, &memory);
}

bool testFlatMemoryPublishesOnlyLiveOutputs() {
  // mov rax,[rdi]; add rax,[rdi+8]; mov [rdi+16],rax; xadd [rdi+24],rcx;
  // movdqu xmm0,[rdi]; movdqu [rdi+32],xmm0; ret
  const Bytes direct{0x48, 0x8b, 0x07, 0x48, 0x03, 0x47, 0x08, 0x48, 0x89,
                     0x47, 0x10, 0x48, 0x0f, 0xc1, 0x4f, 0x18, 0xf3, 0x0f,
                     0x6f, 0x07, 0xf3, 0x0f, 0x7f, 0x47, 0x20, 0xc3};
  alignas(16) std::array<std::uint64_t, 6> buffer{5, 7, 0, 100, 0, 0};
  const auto buffer_address = reinterpret_cast<std::uint64_t>(buffer.data());
  GuestCpuStateV1 state{};
  state.gpr[1] = 3;
  state.gpr[2] = 0xd1d1;
  state.gpr[7] = buffer_address;
  state.rip = 0xfeedface;
  state.rflags = 0x202;
  state.mxcsr = 0x1f80;
  state.xmm[0][0] = 0xab;
  const auto exit = runFlatRaxRcx("direct", direct, state);
  bool ok = expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending),
                   "flat direct lift reaches RET without memory callbacks");
  ok &= expect(state.gpr[0] == 12 && buffer[2] == 12,
               "flat loads and store go through host memory");
  ok &= expect(buffer[3] == 103 && state.gpr[1] == 100,
               "flat XADD updates host memory and returns the old value");
  ok &= expect(buffer[4] == 5 && buffer[5] == 7, "flat MOVDQU copies host memory");
  ok &= expect(state.rip == 0xfeedface && state.rflags == 0x202 &&
                   state.gpr[2] == 0xd1d1 && state.gpr[7] == buffer_address &&
                   state.xmm[0][0] == 0xab && state.mxcsr == 0x1f80,
               "non-live fields keep their entry values");

  // mov rax,target; jmp rax; target: mov rax,[rdi]; ret (path-sensitive lift)
  constexpr std::uint64_t target = kEntryVa + 12;
  Bytes indirect;
  appendMovRax(indirect, target);
  indirect.insert(indirect.end(), {0xff, 0xe0, 0x48, 0x8b, 0x07, 0xc3});
  GuestCpuStateV1 path_state{};
  path_state.gpr[1] = 0x77;
  path_state.gpr[7] = buffer_address;
  path_state.rip = 0xfeedface;
  path_state.rflags = 0x202;
  path_state.mxcsr = 0x1f80;
  const auto path_exit = runFlatRaxRcx("path", indirect, path_state);
  ok &= expect(path_exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                   path_state.gpr[0] == 5 && path_state.gpr[1] == 0x77 &&
                   path_state.rip == 0xfeedface,
               "flat path lift loads host memory and publishes only live registers");
  return ok;
}

bool testConditionalFork() {
  LiftService service;
  // test rcx,rcx; jz second arm. Each arm computes its own RET address.
  constexpr std::uint64_t first_target = kEntryVa + 17;
  constexpr std::uint64_t second_target = kEntryVa + 30;
  Bytes code{0x48, 0x85, 0xc9, 0x74, 0x0d};
  appendMovRax(code, first_target);
  code.insert(code.end(), {0xff, 0xe0, 0xc3});
  appendMovRax(code, second_target);
  code.insert(code.end(), {0xff, 0xe0, 0xc3});

  auto lifted = service.lift(LiftRequest{makePe(code), Va{kEntryVa}});
  if (!expect(static_cast<bool>(lifted), "symbolic JZ forks into two constant targets")) {
    return false;
  }
  std::string error;
  auto compiled = compile(lifted.value().raw_ir, error);
  if (!expect(compiled.has_value(), "conditional symbolic lift compiles: " + error)) {
    return false;
  }
  bool ok = true;
  const GuestMemoryV1 memory{};
  for (const auto [input, target] : {std::pair{0ULL, second_target},
                                     std::pair{7ULL, first_target}}) {
    GuestCpuStateV1 state{};
    state.gpr[0] = 0xdeadbeef;
    state.gpr[1] = input;
    state.rip = 0xfeedface;
    state.rflags = 2;
    state.mxcsr = 0x1f80;
    const auto exit = compiled->function(&state, &memory);
    ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending),
                 "conditional arm reaches RET");
    ok &= expect(state.rip == target && state.gpr[0] == target && state.gpr[1] == input,
                 "conditional arm executes its own constant target");
    ok &= expect(((state.rflags >> 6) & 1) == (input == 0),
                 "TEST updates ZF for the selected arm");
  }
  return ok;
}

bool testBranchConstraintPrunesIndirectSelect() {
  LiftService service;
  constexpr std::uint64_t good_target = kEntryVa + 33;
  constexpr std::uint64_t bad_target = 0xdeadbeef;
  Bytes code{0x48, 0x85, 0xc9, 0x74, 0x02, 0xc3, 0x90};
  appendMovRax(code, bad_target);
  code.insert(code.end(), {0x48, 0xbb});
  for (unsigned index = 0; index < 8; ++index) {
    code.push_back(static_cast<std::uint8_t>(good_target >> (index * 8)));
  }
  code.insert(code.end(), {0x48, 0x0f, 0x44, 0xc3, 0xff, 0xe0, 0xc3});

  auto lifted = service.lift(LiftRequest{makePe(code), Va{kEntryVa}});
  if (!expect(static_cast<bool>(lifted),
              "branch constraint prunes unreachable target" +
                  (lifted ? std::string{} : ": " + lifted.error().message))) {
    return false;
  }
  std::string error;
  auto compiled = compile(lifted.value().raw_ir, error);
  if (!expect(compiled.has_value(), "constrained symbolic target compiles: " + error)) {
    return false;
  }
  GuestCpuStateV1 state{};
  state.gpr[1] = 0;
  state.gpr[4] = 0x10000;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  const GuestMemoryV1 memory{};
  const auto exit = compiled->function(&state, &memory);
  return expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                    state.rip == good_target && state.gpr[0] == good_target,
                "taken JZ selects only the CMOV target feasible under ZF");
}


bool testIndirectCallReturnsToContinuation() {
  constexpr std::uint64_t callee = kEntryVa + 13;
  Bytes code;
  appendMovRax(code, callee);
  code.insert(code.end(), {0xff, 0xd0, 0xc3, 0xc3}); // call rax; caller RET; callee RET
  LiftService service;
  auto lifted = service.lift(LiftRequest{makePe(code), Va{kEntryVa}});
  if (!expect(static_cast<bool>(lifted), "constant indirect CALL lifts")) {
    return false;
  }
  std::string error;
  auto compiled = compile(lifted.value().raw_ir, error);
  if (!expect(compiled.has_value(), "indirect CALL compiles: " + error)) {
    return false;
  }
  StackSlot stack{0xff8, 0};
  const GuestMemoryV1 memory{&stack, &readStackSlot, &writeStackSlot, nullptr, nullptr,
                             nullptr, nullptr, nullptr, nullptr};
  GuestCpuStateV1 state{};
  state.gpr[4] = 0x1000;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  const auto exit = compiled->function(&state, &memory);
  return expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                    state.rip == kEntryVa + 12 && state.gpr[4] == 0x1000 &&
                    stack.value == kEntryVa + 12,
                "indirect CALL inlines callee and restores caller continuation");
}

bool testInfiniteDirectLoopHasNoReturn() {
  LiftService service;
  auto lifted = service.lift(LiftRequest{makePe({0xeb, 0xfe}), Va{kEntryVa}});
  if (!expect(!lifted, "infinite direct loop has no reachable RET")) {
    return false;
  }
  return expectDiagnostic(lifted.error(), DiagnosticStage::LiftService,
                          DiagnosticCode::IrMissingReturn, Va{kEntryVa},
                          "infinite direct loop");
}

bool testCallbackBackedVmDispatchUnrollsAutomatically() {
  Bytes code{0xb9, 0x03, 0x00, 0x00, 0x00, 0x48, 0x8d, 0x1d,
             0x12, 0x00, 0x00, 0x00, 0x0f, 0xb6, 0x16, 0x48,
             0xff, 0xc6, 0x83, 0xe2, 0x01, 0x48, 0xc1, 0xe2,
             0x05, 0x48, 0x01, 0xda, 0xff, 0xe2, 0x49, 0x83,
             0xc2, 0x03, 0xe2, 0xe8, 0xc3};
  while (code.size() < 62) {
    code.push_back(0x90);
  }
  code.insert(code.end(), {0x49, 0x83, 0xc2, 0x07, 0xe2, 0xc8, 0xc3});
  LiftService service;
  auto lifted = service.lift(LiftRequest{makePe(code), Va{kEntryVa}});
  if (!expect(static_cast<bool>(lifted),
              "ordinary lift resolves finite VM dispatch target sets" +
                  (lifted ? std::string{} : ": " + lifted.error().message))) {
    return false;
  }
  std::string error;
  auto compiled = compile(lifted.value().raw_ir, error);
  if (!expect(compiled.has_value(), "VM dispatch IR compiles: " + error)) {
    return false;
  }
  const std::uint64_t handler0 = kEntryVa + 30;
  const std::uint64_t handler1 = handler0 + 32;
  bool ok = true;
  for (unsigned bits = 0; bits < 8; ++bits) {
    VmBytes bytes{{static_cast<std::uint8_t>(bits & 1),
                   static_cast<std::uint8_t>((bits >> 1) & 1),
                   static_cast<std::uint8_t>((bits >> 2) & 1)}};
    const GuestMemoryV1 memory{&bytes, &readVmByte, nullptr, nullptr, nullptr,
                               nullptr, nullptr, nullptr, nullptr};
    GuestCpuStateV1 state{};
    state.gpr[4] = 0x10000;
    state.gpr[6] = 0x8000;
    state.rflags = 2;
    state.mxcsr = 0x1f80;
    const auto exit = compiled->function(&state, &memory);
    const std::uint64_t total =
        9 + 4 * ((bits & 1) + ((bits >> 1) & 1) + ((bits >> 2) & 1));
    const std::uint64_t final_ret =
        ((bits >> 2) & 1) != 0 ? handler1 + 6 : handler0 + 6;
    ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                     state.rip == final_ret && state.gpr[10] == total &&
                     state.gpr[1] == 0 && state.gpr[6] == 0x8003 && bytes.calls == 3,
                 "VM result exit=" + std::to_string(exit) + " rip=" +
                     std::to_string(state.rip) + " r10=" +
                     std::to_string(state.gpr[10]) + " rcx=" +
                     std::to_string(state.gpr[1]) + " rsi=" +
                     std::to_string(state.gpr[6]) + " reads=" +
                     std::to_string(bytes.calls));
  }

  VmBytes faulting{{0, 1, 0}, 0, 1};
  const GuestMemoryV1 fault_memory{&faulting, &readVmByte, nullptr, nullptr, nullptr,
                                   nullptr, nullptr, nullptr, nullptr};
  GuestCpuStateV1 state{};
  state.gpr[4] = 0x10000;
  state.gpr[6] = 0x8000;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  const auto fault_exit = compiled->function(&state, &fault_memory);
  ok &= expect(fault_exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                   state.rip == kEntryVa + 12 && state.gpr[1] == 2 &&
                   state.gpr[6] == 0x8001 && state.gpr[10] == 3 &&
                   faulting.calls == 2,
               "callback faults preserve the prior unrolled VM state");
  return ok;
}

bool testIndirectTargetMustBeExecutable() {
  Bytes pe = makePe({0x48, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xe0});
  constexpr std::uint64_t header_target = kImageBase + 0x40;
  writeU64(pe, kSectionRawOffset + 2, header_target);
  pe[0x40] = 0xc3;
  LiftService service;
  auto lifted = service.lift(LiftRequest{std::move(pe), Va{kEntryVa}});
  return expect(!lifted &&
                    lifted.error().code == DiagnosticCode::PeVaNotExecutable,
                "indirect candidate in PE headers is rejected");
}

// VM-shaped and upstream-derived fixtures. The upstream cases port
// https://github.com/NaC-L/Mergen/tree/main/testcases; bytes are llvm-mc
// output for the listed Intel-syntax source at kEntryVa.

// Bytecode interpreter: opcode/operand bytes and an absolute handler table
// live in the image, so every fetch and dispatch is a guarded image read.
// start:
//   lea rsi, [rip+program]
// fetch:
//   movzx edx, byte ptr [rsi]
//   movzx ecx, byte ptr [rsi+1]
//   add rsi, 2
//   lea rbx, [rip+handlers]
//   jmp qword ptr [rbx+rdx*8]
// h_add:  add r8, rcx;  jmp fetch     ; +28
// h_xor:  xor r8, rcx;  jmp fetch     ; +33
// h_rol:  rol r8, cl;   jmp fetch     ; +38
// h_halt: mov rax, r8;  ret           ; +43, RET at +46
// program (+48): .byte 0,5, 2,3, 1,0x5a, 0,7, 3,0
// handlers (+64): .quad h_add, h_xor, h_rol, h_halt
const Bytes kVmInterpreter{
    0x48, 0x8d, 0x35, 0x29, 0x00, 0x00, 0x00, 0x0f, 0xb6, 0x16, 0x0f, 0xb6,
    0x4e, 0x01, 0x48, 0x83, 0xc6, 0x02, 0x48, 0x8d, 0x1d, 0x27, 0x00, 0x00,
    0x00, 0xff, 0x24, 0xd3, 0x49, 0x01, 0xc8, 0xeb, 0xe6, 0x49, 0x31, 0xc8,
    0xeb, 0xe1, 0x49, 0xd3, 0xc0, 0xeb, 0xdc, 0x4c, 0x89, 0xc0, 0xc3, 0x90,
    0x00, 0x05, 0x02, 0x03, 0x01, 0x5a, 0x00, 0x07, 0x03, 0x00, 0x66, 0x0f,
    0x1f, 0x44, 0x00, 0x00, 0x1c, 0x10, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00,
    0x21, 0x10, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00, 0x26, 0x10, 0x00, 0x40,
    0x01, 0x00, 0x00, 0x00, 0x2b, 0x10, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00};

// VMProtect-style dispatch: XOR-encrypted opcodes index a table of encrypted
// table-relative handler offsets; the handler is entered with PUSH; RET.
// start:
//   lea rsi, [rip+program]
// fetch:
//   movzx eax, byte ptr [rsi]
//   xor eax, 0xa5
//   inc rsi
//   lea rbx, [rip+table]
//   mov eax, dword ptr [rbx+rax*4]
//   xor eax, 0x5eed1337
//   movsxd rax, eax
//   add rax, rbx
//   push rax
//   ret
// h_inc:  inc r8;      jmp fetch      ; +41
// h_neg:  neg r8;      jmp fetch      ; +46
// h_shl:  shl r8, 1;   jmp fetch      ; +51
// h_halt: mov rax, r8; ret            ; +56, RET at +59
// program (+60): inc, shl, neg, inc, shl, halt, each XOR 0xa5
// table (+68): .long (handler - table) ^ 0x5eed1337
const Bytes kVmEncryptedPushRet{
    0x48, 0x8d, 0x35, 0x35, 0x00, 0x00, 0x00, 0x0f, 0xb6, 0x06, 0x35, 0xa5,
    0x00, 0x00, 0x00, 0x48, 0xff, 0xc6, 0x48, 0x8d, 0x1d, 0x2b, 0x00, 0x00,
    0x00, 0x8b, 0x04, 0x83, 0x35, 0x37, 0x13, 0xed, 0x5e, 0x48, 0x63, 0xc0,
    0x48, 0x01, 0xd8, 0x50, 0xc3, 0x49, 0xff, 0xc0, 0xeb, 0xd9, 0x49, 0xf7,
    0xd8, 0xeb, 0xd4, 0x49, 0xd1, 0xe0, 0xeb, 0xcf, 0x4c, 0x89, 0xc0, 0xc3,
    0xa5, 0xa7, 0xa4, 0xa5, 0xa7, 0xa6, 0x66, 0x90, 0xd2, 0xec, 0x12, 0xa1,
    0xdd, 0xec, 0x12, 0xa1, 0xd8, 0xec, 0x12, 0xa1, 0xc3, 0xec, 0x12, 0xa1};

// Upstream test_branches.asm: SF from PUSHFQ selects a relative jump-table
// entry, entered with PUSH; RET.
//   sub rcx, 0
//   pushfq
//   pop rsi
//   and rsi, 0x80
//   shr rsi, 7
//   lea rcx, [rip+jtable]
//   movsxd rax, dword ptr [rcx+rsi*4]
//   lea rax, [rcx+rax]
//   push rax
//   ret
// jtable (+34): .long test1 - jtable, test2 - jtable
// test1 (+42): xor rax, rax; or rax, rsi; ret             ; RET at +48
// test2 (+49): xor rax, rax; or rax, rsi; inc rax; ret    ; RET at +58
const Bytes kFlagsJumpTable{
    0x48, 0x83, 0xe9, 0x00, 0x9c, 0x5e, 0x48, 0x81, 0xe6, 0x80, 0x00, 0x00,
    0x00, 0x48, 0xc1, 0xee, 0x07, 0x48, 0x8d, 0x0d, 0x0a, 0x00, 0x00, 0x00,
    0x48, 0x63, 0x04, 0xb1, 0x48, 0x8d, 0x04, 0x01, 0x50, 0xc3, 0x08, 0x00,
    0x00, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x48, 0x31, 0xc0, 0x48, 0x09, 0xf0,
    0xc3, 0x48, 0x31, 0xc0, 0x48, 0x09, 0xf0, 0x48, 0xff, 0xc0, 0xc3};

// Upstream test_indirect_mem.asm: push rax; push rcx; and rcx, 1;
// mov rax, [rsp+rcx*8]; add rsp, 16; ret
const Bytes kIndirectMem{0x50, 0x51, 0x48, 0x83, 0xe1, 0x01, 0x48, 0x8b,
                         0x04, 0xcc, 0x48, 0x83, 0xc4, 0x10, 0xc3};
// Upstream test_indirect_mem2.asm: as above with push rcx; push rcx.
const Bytes kIndirectMem2{0x51, 0x51, 0x48, 0x83, 0xe1, 0x01, 0x48, 0x8b,
                          0x04, 0xcc, 0x48, 0x83, 0xc4, 0x10, 0xc3};
// Upstream test_reallocate.asm: sub rsp, 0x200; mov rax, rsp; and rcx, 1;
// lea rax, [rax+rcx*8]; mov [rax], rcx; add rsp, 0x200; ret
const Bytes kReallocate{0x48, 0x81, 0xec, 0x00, 0x02, 0x00, 0x00, 0x48, 0x89, 0xe0,
                        0x48, 0x83, 0xe1, 0x01, 0x48, 0x8d, 0x04, 0xc8, 0x48, 0x89,
                        0x08, 0x48, 0x81, 0xc4, 0x00, 0x02, 0x00, 0x00, 0xc3};
// Upstream test_memory.asm main3: mov rdx, 0x1122334455667788;
// mov rcx, 0x44444444; push rdx; mov dword [rsp+1], ecx; mov ecx, 0x2222;
// mov word [rsp-1], cx; mov rax, [rsp]; pop rdx; ret
const Bytes kOverlapStores{
    0x48, 0xba, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x48, 0xc7,
    0xc1, 0x44, 0x44, 0x44, 0x44, 0x52, 0x89, 0x4c, 0x24, 0x01, 0xb9, 0x22,
    0x22, 0x00, 0x00, 0x66, 0x89, 0x4c, 0x24, 0xff, 0x48, 0x8b, 0x04, 0x24,
    0x5a, 0xc3};
// Upstream test_memory.asm main4: mov rax, 0x1122334455667788; push rax;
// mov dword [rsp+4], 0x44332211; pop rax; ret
const Bytes kOverlapHighDword{0x48, 0xb8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x50,
                              0xc7, 0x44, 0x24, 0x04, 0x11, 0x22, 0x33, 0x44, 0x58, 0xc3};
// Upstream test_branch_mem.asm: cmp rax, 1; push rax; jz t; pop rax; push rcx;
// pop rax; ret (+10); t: pop rax; inc rax; ret (+15)
const Bytes kBranchMem{0x48, 0x83, 0xf8, 0x01, 0x50, 0x74, 0x04, 0x58,
                       0x51, 0x58, 0xc3, 0x58, 0x48, 0xff, 0xc0, 0xc3};
// Upstream test_branch_sf.asm: cmp rax, 0; jns n; shr rax, 63; n: ret (+10)
const Bytes kBranchSf{0x48, 0x83, 0xf8, 0x00, 0x79, 0x04, 0x48, 0xc1, 0xe8, 0x3f, 0xc3};
// Upstream test_branch_zf.asm: cmp rax, 1; jz t; ret (+6); t: inc rax; ret (+10)
const Bytes kBranchZf{0x48, 0x83, 0xf8, 0x01, 0x74, 0x01, 0xc3, 0x48, 0xff, 0xc0, 0xc3};
// Upstream CommutativeOrAssociative.asm: mov rax, 10; add rax, rcx;
// sub rax, rcx; ret (+13)
const Bytes kCommutative{0x48, 0xc7, 0xc0, 0x0a, 0x00, 0x00, 0x00,
                         0x48, 0x01, 0xc8, 0x48, 0x29, 0xc8, 0xc3};
// Upstream bench_add_mem_concretized.asm with a bound of 20 instead of 1000
// (PUSH forces path-sensitive lifting, which unrolls each iteration):
// xor rcx, rcx; push rcx; l: add [rsp], rcx; inc rcx; cmp rcx, 20; jbe l;
// pop rax; ret (+18)
const Bytes kBenchAddMemConcrete{0x48, 0x31, 0xc9, 0x51, 0x48, 0x01, 0x0c, 0x24, 0x48, 0xff,
                                 0xc1, 0x48, 0x83, 0xf9, 0x14, 0x76, 0xf3, 0x58, 0xc3};
// Upstream bench_add_mem.asm, bound 20: as above with push rax; add [rsp], rax.
const Bytes kBenchAddMem{0x48, 0x31, 0xc9, 0x50, 0x48, 0x01, 0x04, 0x24, 0x48, 0xff,
                         0xc1, 0x48, 0x83, 0xf9, 0x14, 0x76, 0xf3, 0x58, 0xc3};
// Upstream bench_add.asm: xor rcx, rcx; l: add rax, rax; inc rcx;
// cmp rcx, 1000; jbe l; ret (+18)
const Bytes kBenchAdd{0x48, 0x31, 0xc9, 0x48, 0x01, 0xc0, 0x48, 0xff, 0xc1, 0x48,
                      0x81, 0xf9, 0xe8, 0x03, 0x00, 0x00, 0x76, 0xf1, 0xc3};
// Upstream bench_add_concretized.asm: as above with add rcx, rcx.
const Bytes kBenchAddConcrete{0x48, 0x31, 0xc9, 0x48, 0x01, 0xc9, 0x48, 0xff, 0xc1, 0x48,
                              0x81, 0xf9, 0xe8, 0x03, 0x00, 0x00, 0x76, 0xf1, 0xc3};

// push rax; pop rax (with RET, forces path lifting); and ecx,0xf; add ecx,1; xor edx,edx;
// l: mov eax,6; mov r8d,2; cmp edx,ecx; cmovl eax,r8d; cmp eax,5; jne +2; jmp $;
// cmp eax,2; jne done; inc edx; jmp l; done: mov eax,edx; ret (+45)
const Bytes kBoundedTripSelectDispatch{
    0x50, 0x58, 0x83, 0xe1, 0x0f, 0x83, 0xc1, 0x01, 0x31, 0xd2, 0xb8, 0x06, 0x00, 0x00, 0x00, 0x41,
    0xb8, 0x02, 0x00, 0x00, 0x00, 0x39, 0xca, 0x41, 0x0f, 0x4c, 0xc0, 0x83, 0xf8, 0x05, 0x75, 0x02,
    0xeb, 0xfe, 0x83, 0xf8, 0x02, 0x75, 0x04, 0xff, 0xc2, 0xeb, 0xdf, 0x89, 0xd0, 0xc3};

// Upstream test_div.asm and test_idiv.asm, one function per width:
// div64/idiv64 (+0/+31): mov rdx, 0xbf01; mov rax, 0x800000007F65B9DD;
//   mov rcx, rax; mov rax, 0x11; div|idiv rcx (+27/+58); ret
// div32/idiv32 (+62/+80): mov edx, 0x12345678; mov ecx, 0x1000;
//   mov eax, 0x87654321; div|idiv ecx (+77/+95); ret
// div16/idiv16 (+98/+114): mov dx, 0x1234; mov ax, 0x5678; mov cx, 0x100;
//   div|idiv cx (+110/+126); ret
// div8/idiv8 (+130/+139): mov ax, 0x1278; mov cl, 0x10; div|idiv cl
//   (+136/+145); ret
const Bytes kDivisions{
    0x48, 0xc7, 0xc2, 0x01, 0xbf, 0x00, 0x00, 0x48, 0xb8, 0xdd, 0xb9, 0x65,
    0x7f, 0x00, 0x00, 0x00, 0x80, 0x48, 0x89, 0xc1, 0x48, 0xc7, 0xc0, 0x11,
    0x00, 0x00, 0x00, 0x48, 0xf7, 0xf1, 0xc3, 0x48, 0xc7, 0xc2, 0x01, 0xbf,
    0x00, 0x00, 0x48, 0xb8, 0xdd, 0xb9, 0x65, 0x7f, 0x00, 0x00, 0x00, 0x80,
    0x48, 0x89, 0xc1, 0x48, 0xc7, 0xc0, 0x11, 0x00, 0x00, 0x00, 0x48, 0xf7,
    0xf9, 0xc3, 0xba, 0x78, 0x56, 0x34, 0x12, 0xb9, 0x00, 0x10, 0x00, 0x00,
    0xb8, 0x21, 0x43, 0x65, 0x87, 0xf7, 0xf1, 0xc3, 0xba, 0x78, 0x56, 0x34,
    0x12, 0xb9, 0x00, 0x10, 0x00, 0x00, 0xb8, 0x21, 0x43, 0x65, 0x87, 0xf7,
    0xf9, 0xc3, 0x66, 0xba, 0x34, 0x12, 0x66, 0xb8, 0x78, 0x56, 0x66, 0xb9,
    0x00, 0x01, 0x66, 0xf7, 0xf1, 0xc3, 0x66, 0xba, 0x34, 0x12, 0x66, 0xb8,
    0x78, 0x56, 0x66, 0xb9, 0x00, 0x01, 0x66, 0xf7, 0xf9, 0xc3, 0x66, 0xb8,
    0x78, 0x12, 0xb1, 0x10, 0xf6, 0xf1, 0xc3, 0x66, 0xb8, 0x78, 0x12, 0xb1,
    0x10, 0xf6, 0xf9, 0xc3};

// Upstream teb_test.asm: mov rax, fs:[0x30]; ret
const Bytes kTebRead{0x64, 0x48, 0x8b, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00, 0xc3};
// Upstream test_invalid_mem.asm: mov rax, 10; push rax; call [rsp]; ret
const Bytes kInvalidMem{0x48, 0xc7, 0xc0, 0x0a, 0x00, 0x00, 0x00,
                        0x50, 0xff, 0x14, 0x24, 0xc3};
// Handler address assembled by a partial overwrite of a spilled qword:
// mov rax, 0x140000000; push rax; mov word [rsp], 0x1014; pop rax;
// jmp rax (+18); t (+20): mov eax, 42; ret
const Bytes kPartialForwardTarget{0x48, 0xb8, 0x00, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00,
                                  0x00, 0x50, 0x66, 0xc7, 0x04, 0x24, 0x14, 0x10, 0x58,
                                  0xff, 0xe0, 0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3};
// Bytecode at a caller-supplied RSI indexes an image handler table:
// movzx edx, byte [rsi]; lea rbx, [rip+handlers]; jmp [rbx+rdx*8] (+10);
// h0: mov eax, 1; ret; handlers (+24): .quad h0
const Bytes kRuntimeBytecode{0x0f, 0xb6, 0x16, 0x48, 0x8d, 0x1d, 0x0e, 0x00, 0x00, 0x00, 0xff,
                             0x24, 0xd3, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0x0f, 0x1f, 0x44,
                             0x00, 0x00, 0x0d, 0x10, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00};
// Rolling-key bytecode interpreter (the build/vm interp.s sample).
// rsi = encrypted bytecode, rdi = eight qword VM registers, r12d = key.
// A VM instruction is [op ^ key][register c (low 3 bits)][operand...]; after
// each decode, key = (key + op) * 0x2f + 0x11. Unknown ops halt.
const Bytes kRollingVmInterpreter{
    // dispatch (+0x00): decrypt the opcode and advance the key.
    0x0f, 0xb6, 0x06,                   // movzx eax, byte [rsi]
    0x44, 0x31, 0xe0,                   // xor eax, r12d
    0x25, 0xff, 0x00, 0x00, 0x00,       // and eax, 0xff
    0x41, 0x01, 0xc4,                   // add r12d, eax
    0x45, 0x6b, 0xe4, 0x2f,             // imul r12d, r12d, 0x2f
    0x41, 0x83, 0xc4, 0x11,             // add r12d, 0x11
    0x0f, 0xb6, 0x4e, 0x01,             // movzx ecx, byte [rsi+1]
    0x83, 0xe1, 0x07,                   // and ecx, 7       ; c
    0x0f, 0xb6, 0x56, 0x02,             // movzx edx, byte [rsi+2]
    0x83, 0xe2, 0x07,                   // and edx, 7       ; d
    0x83, 0xf8, 0x01, 0x74, 0x53,       // cmp eax, 1; je op_ldi
    0x83, 0xf8, 0x02, 0x74, 0x5f,       // cmp eax, 2; je op_add
    0x83, 0xf8, 0x03, 0x74, 0x6b,       // cmp eax, 3; je op_sub
    0x83, 0xf8, 0x04, 0x74, 0x77,       // cmp eax, 4; je op_mul
    0x83, 0xf8, 0x05, 0x0f, 0x84, 0x84, 0x00, 0x00, 0x00,  // cmp eax, 5; je op_xor
    0x83, 0xf8, 0x06, 0x0f, 0x84, 0x8c, 0x00, 0x00, 0x00,  // cmp eax, 6; je op_jnz
    0x83, 0xf8, 0x07, 0x0f, 0x84, 0x9f, 0x00, 0x00, 0x00,  // cmp eax, 7; je op_dec
    0x83, 0xf8, 0x08, 0x0f, 0x84, 0xa3, 0x00, 0x00, 0x00,  // cmp eax, 8; je op_ld
    0x83, 0xf8, 0x09, 0x0f, 0x84, 0xae, 0x00, 0x00, 0x00,  // cmp eax, 9; je op_st
    0x83, 0xf8, 0x0a, 0x0f, 0x84, 0xb9, 0x00, 0x00, 0x00,  // cmp eax, 10; je op_rol
    0x83, 0xf8, 0x0b, 0x0f, 0x84, 0xc4, 0x00, 0x00, 0x00,  // cmp eax, 11; je op_slt
    0xe9, 0xda, 0x00, 0x00, 0x00,       // jmp halt
    // op_ldi (+0x7c): r[c] = sign-extended imm32 at [rsi+2]
    0x48, 0x63, 0x46, 0x02,             // movsxd rax, dword [rsi+2]
    0x48, 0x89, 0x04, 0xcf,             // mov [rdi+rcx*8], rax
    0x48, 0x83, 0xc6, 0x06,             // add rsi, 6
    0xe9, 0x73, 0xff, 0xff, 0xff,       // jmp dispatch
    // op_add (+0x8d): r[c] += r[d]
    0x48, 0x8b, 0x04, 0xd7,             // mov rax, [rdi+rdx*8]
    0x48, 0x01, 0x04, 0xcf,             // add [rdi+rcx*8], rax
    0x48, 0x83, 0xc6, 0x03,             // add rsi, 3
    0xe9, 0x62, 0xff, 0xff, 0xff,       // jmp dispatch
    // op_sub (+0x9e): r[c] -= r[d]
    0x48, 0x8b, 0x04, 0xd7,             // mov rax, [rdi+rdx*8]
    0x48, 0x29, 0x04, 0xcf,             // sub [rdi+rcx*8], rax
    0x48, 0x83, 0xc6, 0x03,             // add rsi, 3
    0xe9, 0x51, 0xff, 0xff, 0xff,       // jmp dispatch
    // op_mul (+0xaf): r[c] *= r[d]
    0x48, 0x8b, 0x04, 0xcf,             // mov rax, [rdi+rcx*8]
    0x48, 0x0f, 0xaf, 0x04, 0xd7,       // imul rax, [rdi+rdx*8]
    0x48, 0x89, 0x04, 0xcf,             // mov [rdi+rcx*8], rax
    0x48, 0x83, 0xc6, 0x03,             // add rsi, 3
    0xe9, 0x3b, 0xff, 0xff, 0xff,       // jmp dispatch
    // op_xor (+0xc5): r[c] ^= r[d]
    0x48, 0x8b, 0x04, 0xd7,             // mov rax, [rdi+rdx*8]
    0x48, 0x31, 0x04, 0xcf,             // xor [rdi+rcx*8], rax
    0x48, 0x83, 0xc6, 0x03,             // add rsi, 3
    0xe9, 0x2a, 0xff, 0xff, 0xff,       // jmp dispatch
    // op_jnz (+0xd6): if r[c] != 0, skip the signed disp8 at [rsi+2]
    0x48, 0x0f, 0xbe, 0x56, 0x02,       // movsx rdx, byte [rsi+2]
    0x48, 0x83, 0xc6, 0x03,             // add rsi, 3
    0x48, 0x83, 0x3c, 0xcf, 0x00,       // cmp qword [rdi+rcx*8], 0
    0x0f, 0x84, 0x16, 0xff, 0xff, 0xff, // je dispatch
    0x48, 0x01, 0xd6,                   // add rsi, rdx
    0xe9, 0x0e, 0xff, 0xff, 0xff,       // jmp dispatch
    // op_dec (+0xf2): r[c] -= 1 (two-byte instruction)
    0x48, 0xff, 0x0c, 0xcf,             // dec qword [rdi+rcx*8]
    0x48, 0x83, 0xc6, 0x02,             // add rsi, 2
    0xe9, 0x01, 0xff, 0xff, 0xff,       // jmp dispatch
    // op_ld (+0xff): r[c] = [r[d]]
    0x48, 0x8b, 0x04, 0xd7,             // mov rax, [rdi+rdx*8]
    0x48, 0x8b, 0x00,                   // mov rax, [rax]
    0x48, 0x89, 0x04, 0xcf,             // mov [rdi+rcx*8], rax
    0x48, 0x83, 0xc6, 0x03,             // add rsi, 3
    0xe9, 0xed, 0xfe, 0xff, 0xff,       // jmp dispatch
    // op_st (+0x113): [r[c]] = r[d]
    0x48, 0x8b, 0x04, 0xcf,             // mov rax, [rdi+rcx*8]
    0x48, 0x8b, 0x14, 0xd7,             // mov rdx, [rdi+rdx*8]
    0x48, 0x89, 0x10,                   // mov [rax], rdx
    0x48, 0x83, 0xc6, 0x03,             // add rsi, 3
    0xe9, 0xd9, 0xfe, 0xff, 0xff,       // jmp dispatch
    // op_rol (+0x127): r[c] = rol(r[c], byte [rsi+2])
    0x49, 0x89, 0xc8,                   // mov r8, rcx
    0x0f, 0xb6, 0x4e, 0x02,             // movzx ecx, byte [rsi+2]
    0x4a, 0xd3, 0x04, 0xc7,             // rol qword [rdi+r8*8], cl
    0x48, 0x83, 0xc6, 0x03,             // add rsi, 3
    0xe9, 0xc5, 0xfe, 0xff, 0xff,       // jmp dispatch
    // op_slt (+0x13b): r[c] = (int64)r[c] < (int64)r[d]
    0x48, 0x8b, 0x04, 0xd7,             // mov rax, [rdi+rdx*8]
    0x48, 0x39, 0x04, 0xcf,             // cmp [rdi+rcx*8], rax
    0x0f, 0x9c, 0xc0,                   // setl al
    0x0f, 0xb6, 0xc0,                   // movzx eax, al
    0x48, 0x89, 0x04, 0xcf,             // mov [rdi+rcx*8], rax
    0x48, 0x83, 0xc6, 0x03,             // add rsi, 3
    0xe9, 0xaa, 0xfe, 0xff, 0xff,       // jmp dispatch
    // halt (+0x156): return r0
    0x48, 0x8b, 0x07,                   // mov rax, [rdi]
    0xc3,                               // ret
};

// VM opcodes of kRollingVmInterpreter; any other value halts.
enum VmOp : std::uint8_t {
  kVmHalt = 0, kVmLdi, kVmAdd, kVmSub, kVmMul, kVmXor,
  kVmJnz, kVmDec, kVmLd, kVmSt, kVmRol, kVmSlt,
};

// One VM instruction in execution order. `skipped` marks raw bytes that a
// taken JNZ jumps over; they are never decoded and do not advance the key.
struct VmStep {
  std::uint8_t op = kVmHalt;
  std::uint8_t c = 0;
  Bytes operand;
  bool skipped = false;
};

Bytes imm32(std::int32_t value) {
  const auto bits = static_cast<std::uint32_t>(value);
  return {static_cast<std::uint8_t>(bits), static_cast<std::uint8_t>(bits >> 8),
          static_cast<std::uint8_t>(bits >> 16), static_cast<std::uint8_t>(bits >> 24)};
}

// Encrypts `program` with the interpreter's rolling-key schedule. Steps must
// be listed in the order they execute, because each key depends on every
// previously decoded opcode.
Bytes encryptVmProgram(const std::vector<VmStep>& program, std::uint32_t key) {
  Bytes bytecode;
  for (const VmStep& step : program) {
    if (step.skipped) {
      bytecode.insert(bytecode.end(), step.operand.begin(), step.operand.end());
      continue;
    }
    bytecode.push_back(static_cast<std::uint8_t>(step.op ^ key));
    bytecode.push_back(step.c);
    bytecode.insert(bytecode.end(), step.operand.begin(), step.operand.end());
    key = (key + step.op) * 0x2f + 0x11;
  }
  return bytecode;
}

// An image containing an entry stub, kRollingVmInterpreter, and encrypted
// read-only bytecode after it. VM registers live at 0x20000000.
// Expected: rax = r0 = 954, [0x10000000] = 30.
Bytes imageResidentVm() {
  constexpr std::uint32_t key = 0x5a17c3e1;
  const std::vector<VmStep> program{
      {kVmLdi, 0, imm32(6)},           // r0 = 6
      {kVmLdi, 1, imm32(5)},           // r1 = 5
      {kVmMul, 0, {0xf9}},             // r0 *= r1 = 30 (d byte 0xf9 & 7 = 1)
      {kVmDec, 1, {}},                 // r1 = 4
      {kVmLdi, 2, imm32(0x10000000)},  // r2 = 0x10000000
      {kVmSt, 2, {0}},                 // [r2] = r0 = 30
      {kVmXor, 0, {0}},                // r0 = 0
      {kVmLd, 3, {2}},                 // r3 = [r2] = 30
      {kVmRol, 3, {4}},                // r3 = rol(r3, 4) = 480
      {kVmAdd, 0, {3}},                // r0 = 480
      {kVmLdi, 4, imm32(-5)},          // r4 = -5
      {kVmSlt, 4, {0}},                // r4 = (-5 < 480) = 1
      {kVmAdd, 0, {4}},                // r0 = 481
      {kVmSub, 0, {1}},                // r0 = 477
      {kVmLdi, 5, imm32(0)},           // r5 = 0
      {kVmJnz, 5, {9}},                // r5 == 0: not taken
      {kVmJnz, 4, {3}},                // r4 != 0: skip the next 3 bytes
      {0, 0, {0xde, 0xad, 0xbe}, true},
      {kVmAdd, 0, {0}},                // r0 = 954
      {kVmHalt, 0, {0}},               // rax = r0
  };
  constexpr std::size_t stub_size = 21;
  Bytes image{0x48, 0xbe};             // mov rsi, bytecode VA
  appendU64(image, kEntryVa + stub_size + kRollingVmInterpreter.size());
  image.insert(image.end(), {0xbf, 0x00, 0x00, 0x00, 0x20});  // mov edi, 0x20000000
  image.insert(image.end(), {0x41, 0xbc});                    // mov r12d, key
  const Bytes key_bytes = imm32(static_cast<std::int32_t>(key));
  image.insert(image.end(), key_bytes.begin(), key_bytes.end());
  image.insert(image.end(), kRollingVmInterpreter.begin(),    // falls into dispatch
               kRollingVmInterpreter.end());
  const Bytes bytecode = encryptVmProgram(program, key);
  image.insert(image.end(), bytecode.begin(), bytecode.end());
  return image;
}

// Guest memory with a small byte-addressed stack below kStackTop and
// read-only access to the file-backed section of `image.image`.
constexpr std::uint64_t kStackTop = 0x10000;
constexpr std::uint64_t kStackBase = kStackTop - 0x300;

struct FlatMemory {
  ImageMemory image;
  std::array<std::uint8_t, 0x400> stack{};
  std::uint32_t reads = 0;
  std::uint32_t writes = 0;

  [[nodiscard]] bool inStack(std::uint64_t address, std::uint32_t size) const {
    return address >= kStackBase && size <= stack.size() &&
           address - kStackBase <= stack.size() - size;
  }
  [[nodiscard]] std::uint64_t stackValue(std::uint64_t address) const {
    std::uint64_t value = 0;
    for (std::size_t index = 0; index < 8; ++index) {
      value |= static_cast<std::uint64_t>(stack[address - kStackBase + index]) << (index * 8);
    }
    return value;
  }
};

std::uint32_t readFlat(void* context, std::uint64_t address, std::uint32_t size,
                       std::uint64_t* value) {
  auto& memory = *static_cast<FlatMemory*>(context);
  ++memory.reads;
  if (!memory.inStack(address, size)) {
    return readImage(&memory.image, address, size, value);
  }
  *value = 0;
  for (std::size_t index = 0; index < size; ++index) {
    *value |= static_cast<std::uint64_t>(memory.stack[address - kStackBase + index])
              << (index * 8);
  }
  return 0;
}

std::uint32_t writeFlat(void* context, std::uint64_t address, std::uint32_t size,
                        std::uint64_t value) {
  auto& memory = *static_cast<FlatMemory*>(context);
  ++memory.writes;
  if (!memory.inStack(address, size)) {
    return 1;
  }
  for (std::size_t index = 0; index < size; ++index) {
    memory.stack[address - kStackBase + index] = static_cast<std::uint8_t>(value >> (index * 8));
  }
  return 0;
}

// Supports the XCHG form of the atomic callback on the flat stack.
std::uint32_t atomicFlat(void* context, std::uint64_t address, std::uint32_t size,
                         GuestAtomicMemoryOperation operation, std::uint64_t operand,
                         std::uint64_t, std::uint64_t* old_value) {
  if (operation != GuestAtomicMemoryOperation::Exchange ||
      readFlat(context, address, size, old_value) != 0) {
    return 1;
  }
  return writeFlat(context, address, size, operand);
}

std::optional<Compiled> liftAndCompile(const Bytes& code, std::uint64_t entry,
                                       const std::string& name) {
  LiftService service;
  auto lifted = service.lift(LiftRequest{makePe(code), Va{entry}});
  if (!expect(static_cast<bool>(lifted),
              name + " lifts" + (lifted ? std::string{} : ": " + lifted.error().message))) {
    return std::nullopt;
  }
  std::string error;
  auto compiled = compile(lifted.value().raw_ir, error);
  if (!expect(compiled.has_value(), name + " compiles: " + error)) {
    return std::nullopt;
  }
  return compiled;
}

struct Execution {
  std::uint32_t exit = 0;
  GuestCpuStateV1 state{};
};

Execution execute(const Compiled& compiled, FlatMemory& memory,
                  std::initializer_list<std::pair<unsigned, std::uint64_t>> registers) {
  const GuestMemoryV1 callbacks{&memory, &readFlat,   &writeFlat, nullptr, nullptr,
                                &atomicFlat, nullptr, nullptr,    nullptr};
  Execution run;
  run.state.gpr[4] = kStackTop;
  run.state.rflags = 2;
  run.state.mxcsr = 0x1f80;
  for (const auto& [index, value] : registers) {
    run.state.gpr[index] = value;
  }
  run.exit = compiled.function(&run.state, &callbacks);
  return run;
}

bool testDirectStackBackingAndCallbackFallback() {
  // mov r8,[rsp]; push rcx; mov rdx,[rsp]; pop rax; ret
  const Bytes code{0x4c, 0x8b, 0x04, 0x24, 0x51, 0x48, 0x8b, 0x14, 0x24, 0x58, 0xc3};
  auto compiled = liftAndCompile(code, kEntryVa, "direct stack backing");
  if (!compiled) {
    return false;
  }
  constexpr std::uint64_t initial = 0x0102030405060708ULL;
  constexpr std::uint64_t pushed = 0x8899aabbccddeeffULL;
  FlatMemory host;
  for (unsigned byte = 0; byte < 8; ++byte) {
    host.stack[kStackTop - kStackBase + byte] =
        static_cast<std::uint8_t>(initial >> (byte * 8));
  }
  GuestMemoryV1 callbacks{&host, &readFlat, &writeFlat, nullptr, nullptr,
                          nullptr, nullptr, nullptr, nullptr};
  callbacks.stack_bytes = host.stack.data();
  callbacks.stack_base = kStackBase;
  callbacks.stack_size = host.stack.size();
  GuestCpuStateV1 state{};
  state.gpr[4] = kStackTop;
  state.gpr[1] = pushed;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  auto exit = compiled->function(&state, &callbacks);
  bool ok = expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                       state.rip == kEntryVa + 10 && state.gpr[8] == initial &&
                       state.gpr[2] == pushed && state.gpr[0] == pushed &&
                       host.stackValue(kStackTop - 8) == pushed &&
                       host.reads == 0 && host.writes == 0,
                   "direct stack reads initialized bytes and commits stores without callbacks");

  // A narrower mapping must not split an out-of-range transaction.
  callbacks.stack_base = kStackTop;
  callbacks.stack_bytes = host.stack.data() + (kStackTop - kStackBase);
  callbacks.stack_size = 8;
  host.reads = host.writes = 0;
  state = {};
  state.gpr[4] = kStackTop;
  state.gpr[1] = pushed + 1;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  exit = compiled->function(&state, &callbacks);
  ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                   state.gpr[8] == initial && state.gpr[0] == pushed + 1 &&
                   host.stackValue(kStackTop - 8) == pushed + 1 &&
                   host.reads == 2 && host.writes == 1,
               "outside stack mapping retains whole callback transactions");
  // The eight-byte load straddles the direct mapping's lower bound.
  const Bytes crossing_code{0x48, 0x8b, 0x44, 0x24, 0xfc, 0xc3};
  auto crossing = liftAndCompile(crossing_code, kEntryVa, "crossing stack read");
  if (!crossing) {
    return false;
  }
  host.reads = host.writes = 0;
  state = {};
  state.gpr[4] = kStackTop;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  exit = crossing->function(&state, &callbacks);
  ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                   state.gpr[0] == ((initial & 0xffffffffULL) << 32 |
                                    ((pushed + 1) >> 32)) &&
                   host.reads == 1 && host.writes == 0,
               "straddling scalar read uses one callback transaction");

  // push rcx; mov rax,[rsp+0x1000]; ret. The later fault cannot roll back
  // the preceding direct stack store.
  const Bytes fault_code{0x51, 0x48, 0x8b, 0x84, 0x24, 0x00, 0x10, 0x00, 0x00, 0xc3};
  auto faulting = liftAndCompile(fault_code, kEntryVa, "stack store before fault");
  if (!faulting) {
    return false;
  }
  callbacks.stack_bytes = host.stack.data();
  callbacks.stack_base = kStackBase;
  callbacks.stack_size = host.stack.size();
  host.reads = host.writes = 0;
  state = {};
  state.gpr[4] = kStackTop;
  state.gpr[1] = pushed;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  exit = faulting->function(&state, &callbacks);
  ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                   state.rip == kEntryVa + 1 && state.gpr[4] == kStackTop - 8 &&
                   host.stackValue(kStackTop - 8) == pushed &&
                   host.reads == 1 && host.writes == 0,
               "direct stack store is visible on a later callback fault");
  return ok;
}

bool expectReturn(const Execution& run, std::uint64_t ret_offset, std::uint64_t rax,
                  const std::string& name) {
  return expect(run.exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                    run.state.rip == kEntryVa + ret_offset && run.state.gpr[0] == rax &&
                    run.state.gpr[4] == kStackTop,
                name + ": exit=" + std::to_string(run.exit) + " rip=+" +
                    std::to_string(run.state.rip - kEntryVa) + " rax=" +
                    std::to_string(run.state.gpr[0]) + " expected=" + std::to_string(rax) +
                    " rsp=" + std::to_string(run.state.gpr[4]));
}

bool testBytecodeInterpreterWithImageHandlerTable() {
  auto compiled = liftAndCompile(kVmInterpreter, kEntryVa, "bytecode interpreter");
  if (!compiled) {
    return false;
  }
  bool ok = true;
  for (const std::uint64_t input : {0ULL, 1ULL, 0xdeadbeefULL, ~0ULL}) {
    FlatMemory memory{{makePe(kVmInterpreter)}};
    const auto run = execute(*compiled, memory, {{8, input}});
    const std::uint64_t expected = (std::rotl(input + 5, 3) ^ 0x5a) + 7;
    ok &= expectReturn(run, 46, expected, "interpreter program add/rol/xor/add/halt");
  }

  // Alternate lift-time bytecode exercises XOR and a different bounded dispatch
  // path through the same handler table.
  Bytes alternate_program = kVmInterpreter;
  const std::array<std::uint8_t, 8> alternate_bytecode = {
      0, 1, 1, 0xff, 2, 1, 3, 0};
  std::copy(alternate_bytecode.begin(), alternate_bytecode.end(),
            alternate_program.begin() + 48);
  auto alternate = liftAndCompile(alternate_program, kEntryVa, "alternate bytecode stream");
  if (!alternate) {
    return false;
  }
  for (const std::uint64_t input : {0ULL, 0xfeULL, ~0ULL}) {
    FlatMemory memory{{makePe(alternate_program)}};
    const auto run = execute(*alternate, memory, {{8, input}});
    const std::uint64_t expected = std::rotl((input + 1) ^ 0xff, 1);
    ok &= expectReturn(run, 46, expected, "alternate VM add/xor/rol/halt stream");
  }
  // Rewriting the second opcode at run time must not execute the lifted
  // handler for the lift-time bytecode.
  FlatMemory patched{{makePe(kVmInterpreter)}};
  patched.image.image[kSectionRawOffset + 50] = 1;
  const auto run = execute(*compiled, patched, {{8, 10}});
  ok &= expect(run.exit == static_cast<std::uint32_t>(LiftExitCode::SpeculationMismatch) &&
                   run.state.rip == kEntryVa + 7 && run.state.gpr[8] == 15 &&
                   run.state.gpr[6] == kEntryVa + 50,
               "patched bytecode exits at the second fetch after the first handler");
  return ok;
}

bool testEncryptedRelativeHandlerTablePushRet() {
  auto compiled = liftAndCompile(kVmEncryptedPushRet, kEntryVa, "encrypted PUSH; RET VM");
  if (!compiled) {
    return false;
  }
  bool ok = true;
  for (const std::uint64_t input : {0ULL, 3ULL, 0x8000000000000001ULL}) {
    FlatMemory memory{{makePe(kVmEncryptedPushRet)}};
    const auto run = execute(*compiled, memory, {{8, input}});
    const std::uint64_t expected = ((0 - ((input + 1) << 1)) + 1) << 1;
    ok &= expectReturn(run, 59, expected, "encrypted program inc/shl/neg/inc/shl/halt");
  }
  FlatMemory mapped{{makePe(kVmEncryptedPushRet)}};
  GuestMemoryV1 opted_in{};
  opted_in.trusted_image = 1;
  opted_in.stack_bytes = mapped.stack.data();
  opted_in.stack_base = kStackBase;
  opted_in.stack_size = mapped.stack.size();
  GuestCpuStateV1 state{};
  state.gpr[4] = kStackTop;
  state.gpr[8] = 3;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  const auto exit = compiled->function(&state, &opted_in);
  ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                   state.rip == kEntryVa + 59 && state.gpr[0] == (0ULL - 7) * 2 &&
                   state.gpr[4] == kStackTop &&
                   mapped.stackValue(kStackTop - 8) == kEntryVa + 56,
               "encrypted PUSH; RET VM runs with trusted image and mapped stack, no callbacks");
  return ok;
}

bool testConstantIntrinsicChainRetDispatch() {
  constexpr std::size_t handler_offset = 128;
  constexpr std::uint32_t encoded = 0x12345678;
  constexpr std::uint32_t increment = 0x13579bdf;
  // CALL skips a malformed continuation. The VM's first RET must follow the
  // decrypted image value, not speculate that it returns to that continuation.
  Bytes code{0xe8, 3, 0, 0, 0, 0x27, 0x90, 0x90, 0x8b, 0x05};
  const auto append32 = [&code](std::uint32_t value) {
    for (unsigned index = 0; index < 4; ++index) {
      code.push_back(static_cast<std::uint8_t>(value >> (index * 8)));
    }
  };
  append32(static_cast<std::uint32_t>(handler_offset + 6 - 14));
  std::uint32_t decrypted = encoded;
  for (unsigned round = 0; round < 6; ++round) {
    code.insert(code.end(), {0x0f, 0xc8, 0xc1, 0xc8, 1, 0x05});
    decrypted = ((decrypted & 0xff) << 24) | ((decrypted & 0xff00) << 8) |
                ((decrypted >> 8) & 0xff00) | (decrypted >> 24);
    decrypted = std::rotr(decrypted, 1) + increment;
    append32(increment);
  }
  code.push_back(0x05);
  append32(0u - decrypted);
  code.insert(code.end(), {0x48, 0xba});
  appendU64(code, kEntryVa + handler_offset);
  code.insert(code.end(), {0x48, 0x8d, 0x04, 0x02, 0x50, 0xc3});
  const std::size_t ret_offset = code.size() - 1;
  code.resize(handler_offset, 0x90);
  code.insert(code.end(), {0xb8, 42, 0, 0, 0, 0xcc});
  append32(encoded);

  LiftService service;
  auto lifted = service.lift(LiftRequest{makePe(code), Va{kEntryVa}});
  if (!expect(static_cast<bool>(lifted), "deep constant-intrinsic RET chain lifts" +
                  (lifted ? std::string{} : ": " + lifted.error().message))) {
    return false;
  }
  bool ok = expect(
      hasRecoveryEvent(lifted.value().recovery, kEntryVa + ret_offset, "return_target",
                       RecoveryEvidence::Proven, Va{kEntryVa + handler_offset}),
      "constant intrinsic chain proves the handler rather than a shadow return");
  std::string error;
  auto compiled = compile(lifted.value().raw_ir, error);
  if (!expect(compiled.has_value(), "constant intrinsic chain compiles: " + error)) {
    return false;
  }
  FlatMemory memory{{makePe(code)}};
  const auto run = execute(*compiled, memory, {});
  ok &= expect(run.exit == static_cast<std::uint32_t>(LiftExitCode::InterruptPending) &&
                   run.state.rip == kEntryVa + handler_offset + 5 &&
                   run.state.gpr[0] == 42 && run.state.gpr[4] == kStackTop - 8,
               "constant decryption dispatch executes the real handler");

  // Substituting a runtime leaf must not authorize a guessed image target.
  code[8] = 0x89;
  code[9] = 0xc8;
  std::fill(code.begin() + 10, code.begin() + 14, 0x90);
  auto opaque = service.lift(LiftRequest{makePe(code), Va{kEntryVa}});
  if (!expect(!opaque, "runtime leaf must not inherit a concrete decryption result")) {
    return false;
  }
  ok &= expectDiagnostic(opaque.error(), DiagnosticStage::Decoder,
                         DiagnosticCode::DecodeMalformedEncoding, Va{kEntryVa + 5},
                         "runtime leaf does not inherit a concrete decryption result");
  return ok;
}


// The table index is a runtime SF bit, so the pushed target is a bounded
// select of two guarded image reads; RET routes to both handlers.
bool testFlagsDerivedRelativeJumpTable() {
  auto compiled = liftAndCompile(kFlagsJumpTable, kEntryVa, "test_branches");
  if (!compiled) {
    return false;
  }
  bool ok = true;
  for (const auto [input, ret, rax] : {std::tuple{5ULL, 48ULL, 0ULL},
                                       std::tuple{0ULL, 48ULL, 0ULL},
                                       std::tuple{~4ULL, 58ULL, 2ULL}}) {
    FlatMemory memory{{makePe(kFlagsJumpTable)}};
    const auto run = execute(*compiled, memory, {{1, input}});
    ok &= expectReturn(run, ret, rax, "SF-selected jump table entry");
  }
  // A changed table entry exits at the table read with the pushed flags popped.
  FlatMemory patched{{makePe(kFlagsJumpTable)}};
  patched.image.image[kSectionRawOffset + 34] ^= 1;
  const auto run = execute(*compiled, patched, {{1, 5}});
  ok &= expect(run.exit == static_cast<std::uint32_t>(LiftExitCode::SpeculationMismatch) &&
                   run.state.rip == kEntryVa + 24 && run.state.gpr[4] == kStackTop &&
                   run.state.gpr[1] == kEntryVa + 34 && run.state.gpr[6] == 0,
               "patched jump table entry exits before MOVSXD");
  return ok;
}

// A word store over a spilled qword keeps its upper six bytes known, so the
// reloaded handler address is a constant.
bool testPartialStoreForwardsIndirectTarget() {
  auto compiled = liftAndCompile(kPartialForwardTarget, kEntryVa, "partial overwrite");
  if (!compiled) {
    return false;
  }
  FlatMemory memory;
  const auto run = execute(*compiled, memory, {});
  return expectReturn(run, 25, 42, "partially overwritten spilled target") &&
         expect(memory.stackValue(kStackTop - 8) == kEntryVa + 20,
                "spilled slot holds the merged handler address");
}

bool testStackIndexedLoadsAndReallocation() {
  auto first = liftAndCompile(kIndirectMem, kEntryVa, "test_indirect_mem");
  auto second = liftAndCompile(kIndirectMem2, kEntryVa, "test_indirect_mem2");
  auto reallocate = liftAndCompile(kReallocate, kEntryVa, "test_reallocate");
  if (!first || !second || !reallocate) {
    return false;
  }
  bool ok = true;
  constexpr std::uint64_t pushed_rax = 0x1111222233334444;
  for (const std::uint64_t rcx : {0x10ULL, 0x11ULL}) {
    FlatMemory memory;
    auto run = execute(*first, memory, {{0, pushed_rax}, {1, rcx}});
    ok &= expectReturn(run, 14, (rcx & 1) != 0 ? pushed_rax : rcx,
                       "[rsp+rcx*8] selects a pushed slot");
    FlatMemory memory2;
    run = execute(*second, memory2, {{0, pushed_rax}, {1, rcx}});
    ok &= expectReturn(run, 14, rcx, "both pushed slots hold RCX");
    FlatMemory memory3;
    run = execute(*reallocate, memory3, {{1, rcx}});
    const std::uint64_t slot = kStackTop - 0x200 + (rcx & 1) * 8;
    ok &= expectReturn(run, 28, slot, "reallocated frame slot address") &&
          expect(memory3.stackValue(slot) == (rcx & 1), "reallocated frame slot value");
  }
  return ok;
}

bool testOverlappingStackStores() {
  auto overlap = liftAndCompile(kOverlapStores, kEntryVa, "test_memory main3");
  auto high = liftAndCompile(kOverlapHighDword, kEntryVa, "test_memory main4");
  if (!overlap || !high) {
    return false;
  }
  FlatMemory memory;
  auto run = execute(*overlap, memory, {});
  bool ok = expectReturn(run, 37, 0x1122334444444422ULL, "overlapping narrow stores") &&
            expect(run.state.gpr[2] == 0x1122334444444422ULL, "POP reloads merged bytes");
  FlatMemory memory2;
  run = execute(*high, memory2, {});
  ok &= expectReturn(run, 20, 0x4433221155667788ULL, "high dword overwrite");
  return ok;
}

bool testBranchFactsAndCancellingArithmetic() {
  auto branch_mem = liftAndCompile(kBranchMem, kEntryVa, "test_branch_mem");
  auto branch_sf = liftAndCompile(kBranchSf, kEntryVa, "test_branch_sf");
  auto branch_zf = liftAndCompile(kBranchZf, kEntryVa, "test_branch_zf");
  auto commutative = liftAndCompile(kCommutative, kEntryVa, "CommutativeOrAssociative");
  if (!branch_mem || !branch_sf || !branch_zf || !commutative) {
    return false;
  }
  bool ok = true;
  constexpr std::uint64_t rcx = 0xabcdef;
  for (const std::uint64_t rax : {0ULL, 1ULL, 2ULL, 0x8000000000000000ULL, ~0ULL}) {
    FlatMemory memory;
    auto run = execute(*branch_mem, memory, {{0, rax}, {1, rcx}});
    ok &= expectReturn(run, rax == 1 ? 15 : 10, rax == 1 ? 2 : rcx, "branch_mem");
    FlatMemory memory2;
    run = execute(*branch_sf, memory2, {{0, rax}});
    ok &= expectReturn(run, 10, (rax >> 63) != 0 ? 1 : rax, "branch_sf");
    FlatMemory memory3;
    run = execute(*branch_zf, memory3, {{0, rax}});
    ok &= expectReturn(run, rax == 1 ? 10 : 6, rax == 1 ? 2 : rax, "branch_zf");
    FlatMemory memory4;
    run = execute(*commutative, memory4, {{0, rax}, {1, rax * 7 + 3}});
    ok &= expectReturn(run, 13, 10, "add then sub of RCX cancels");
  }
  return ok;
}

// Constant loop counters must fold path-sensitive CMP/Jcc; otherwise every
// iteration forks and the lift exhausts its instruction budget.
bool testConcreteLoopsResolveInPathMode() {
  auto concrete = liftAndCompile(kBenchAddMemConcrete, kEntryVa, "bench_add_mem_concretized");
  auto symbolic = liftAndCompile(kBenchAddMem, kEntryVa, "bench_add_mem");
  auto direct = liftAndCompile(kBenchAdd, kEntryVa, "bench_add");
  auto doubling = liftAndCompile(kBenchAddConcrete, kEntryVa, "bench_add_concretized");
  if (!concrete || !symbolic || !direct || !doubling) {
    return false;
  }
  bool ok = true;
  for (const std::uint64_t rax : {0ULL, 3ULL, 0x123456789ULL}) {
    FlatMemory memory;
    auto run = execute(*concrete, memory, {{0, rax}});
    ok &= expectReturn(run, 18, 210, "sum of 0..20") &&
          expect(run.state.gpr[1] == 21, "concrete counter exits at 21");
    FlatMemory memory2;
    run = execute(*symbolic, memory2, {{0, rax}});
    ok &= expectReturn(run, 18, rax * 22, "21 additions of RAX to its spilled copy");
    FlatMemory memory3;
    run = execute(*direct, memory3, {{0, rax}});
    ok &= expectReturn(run, 18, 0, "1001 doublings clear RAX") &&
          expect(run.state.gpr[1] == 1001, "direct counter exits at 1001");
    FlatMemory memory4;
    run = execute(*doubling, memory4, {{0, rax}});
    ok &= expectReturn(run, 18, rax, "doubling counter leaves RAX") &&
          expect(run.state.gpr[1] == 1023, "doubling counter exits at 1023");
  }
  return ok;
}

// The CMOV state is compared via JNE. Per-combination evaluation must prune
// infeasible state 5 (whose arm spins forever) and close the loop at index 16.
bool testBoundedTripCountSelectDispatch() {
  auto compiled =
      liftAndCompile(kBoundedTripSelectDispatch, kEntryVa, "bounded trip select dispatch");
  if (!compiled) {
    return false;
  }
  bool ok = true;
  for (const std::uint64_t rcx : {0ULL, 1ULL, 14ULL, 15ULL, 0xffULL, 0x123456789abcdef0ULL}) {
    FlatMemory memory;
    const auto run = execute(*compiled, memory, {{1, rcx}});
    ok &= expectReturn(run, 45, (rcx & 0xf) + 1, "masked trip count");
  }
  return ok;
}

struct RecordingMemory {
  std::map<std::uint64_t, std::uint64_t> qwords;
  std::uint32_t reads = 0;
};

std::uint32_t countFailedRead(void* context, std::uint64_t, std::uint32_t, std::uint64_t*) {
  ++static_cast<RecordingMemory*>(context)->reads;
  return 1;
}

std::uint32_t recordQwordWrite(void* context, std::uint64_t address, std::uint32_t size,
                               std::uint64_t value) {
  if (size != 8) {
    return 1;
  }
  static_cast<RecordingMemory*>(context)->qwords[address] = value;
  return 0;
}

// ADR 0013: static lifting unrolls a VM whose bytecode is read-only image data
// even without indirect control flow. Every guest read callback fails, so the
// direct-graph loop (which reads bytecode at run time) would exit MemoryFault.
bool testStaticUnrollsImageResidentVm() {
  LiftRequest request{makePe(imageResidentVm()), Va{kEntryVa}};
  request.options.mode = LiftMode::Static;
  auto lifted = LiftService{}.lift(std::move(request));
  if (!expect(static_cast<bool>(lifted),
              "static image-resident VM lifts" +
                  (lifted ? std::string{} : ": " + lifted.error().message))) {
    return false;
  }
  std::string error;
  auto compiled = compile(lifted.value().optimized_ir, error);
  if (!expect(compiled.has_value(), "static image-resident VM compiles: " + error)) {
    return false;
  }
  RecordingMemory memory;
  const GuestMemoryV1 callbacks{&memory, &countFailedRead, &recordQwordWrite};
  GuestCpuStateV1 state{};
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  const auto exit = compiled->function(&state, &callbacks);
  bool ok = expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                       state.gpr[0] == 954,
                   "unrolled VM returns the bytecode result");
  ok &= expect(memory.reads == 0, "unrolled VM performs no guest reads at run time");
  ok &= expect(memory.qwords[0x10000000] == 30 && memory.qwords[0x20000000] == 954,
               "unrolled VM commits its guest stores");
  return ok;
}

// Static indirect graphs also keep an unbounded counter loop in the runtime CFG.
bool testStaticRuntimeCounterLoop() {
  // Indirect trampoline; l: dec rcx; jnz l; ret.
  auto compiled = [] {
    Bytes code;
    appendMovRax(code, kEntryVa + 12);
    code.insert(code.end(), {0xff, 0xe0, 0x48, 0xff, 0xc9, 0x75, 0xfb, 0xc3});
    LiftRequest request{makePe(code), Va{kEntryVa}, LiftLimits{12, 64}};
    request.options.mode = LiftMode::Static;
    auto lifted = LiftService{}.lift(std::move(request));
    std::string error;
    return expect(static_cast<bool>(lifted) &&
                      lifted.value().raw_ir.find("runtime.loop.") != std::string::npos,
                  "static symbolic loop lifts with a runtime header")
               ? compile(lifted.value().raw_ir, error)
               : std::nullopt;
  }();
  if (!expect(compiled.has_value(), "static symbolic loop compiles")) {
    return false;
  }
  FlatMemory memory;
  const auto run = execute(*compiled, memory, {{1, 5}});
  return expect(run.exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                    run.state.gpr[1] == 0,
                "static runtime header runs the symbolic loop to completion");
}

struct LoopMemory {
  FlatMemory backing;
  std::vector<std::uint64_t> polls;
  std::size_t next_poll = 0;
  std::uint32_t reads = 0;
  std::uint32_t writes = 0;
  std::uint32_t fail_read = 0;
  std::uint32_t fail_write = 0;
  std::uint32_t corrupt_return_read = 0;
  std::vector<char> events;
  const GuestCpuStateV1* observed_state = nullptr;
  GuestCpuStateV1 entry_state{};
  bool published_early = false;

  void observeState() {
    if (observed_state != nullptr &&
        std::memcmp(observed_state, &entry_state, sizeof(entry_state)) != 0) {
      published_early = true;
    }
  }
};

std::uint32_t readLoopMemory(void* context, std::uint64_t address, std::uint32_t size,
                             std::uint64_t* value) {
  auto& memory = *static_cast<LoopMemory*>(context);
  memory.observeState();
  memory.events.push_back('r');
  if (++memory.reads == memory.fail_read) {
    return 1;
  }
  if (address == 0x8000 && size == 8) {
    if (memory.next_poll == memory.polls.size()) {
      return 1;
    }
    *value = memory.polls[memory.next_poll++];
    return 0;
  }
  const auto status = readFlat(&memory.backing, address, size, value);
  if (status == 0 && memory.reads == memory.corrupt_return_read) {
    *value ^= 1;
  }
  return status;
}

std::uint32_t writeLoopMemory(void* context, std::uint64_t address, std::uint32_t size,
                              std::uint64_t value) {
  auto& memory = *static_cast<LoopMemory*>(context);
  memory.observeState();
  memory.events.push_back('w');
  if (++memory.writes == memory.fail_write) {
    return 1;
  }
  if (memory.backing.inStack(address, size)) {
    return writeFlat(&memory.backing, address, size, value);
  }
  auto& image = memory.backing.image.image;
  if (address < kEntryVa || size > kSectionRawSize ||
      address - kEntryVa > kSectionRawSize - size || image.empty()) {
    return 1;
  }
  const auto offset = kSectionRawOffset + static_cast<std::size_t>(address - kEntryVa);
  for (unsigned byte = 0; byte < size; ++byte) {
    image[offset + byte] = static_cast<std::uint8_t>(value >> (byte * 8));
  }
  return 0;
}

// The constant indirect entry selects path lifting without adding guest
// memory transactions. Header +12 carries every mutable CPU-state family.
Bytes runtimeStateLoop() {
  Bytes code;
  appendMovRax(code, kEntryVa + 12);
  code.insert(code.end(), {
      0xff, 0xe0,                         // jmp rax
      0x48, 0x85, 0xc9, 0x74, 0x19,       // test rcx,rcx; jz done
      0x48, 0x8b, 0x17,                   // mov rdx,[rdi]
      0x49, 0x01, 0xd0,                   // add r8,rdx
      0x48, 0xff, 0xc2,                   // inc rdx
      0x48, 0x89, 0x17,                   // mov [rdi],rdx
      0x66, 0x0f, 0xd4, 0xc1,             // paddq xmm0,xmm1
      0xf3, 0x0f, 0x58, 0xd3,             // addss xmm2,xmm3
      0x48, 0xff, 0xc9, 0xeb, 0xe2,       // dec rcx; jmp header
      0x4c, 0x89, 0xc0, 0xc3});           // done (+42): mov rax,r8; ret (+45)
  return code;
}

void writeLoopQword(std::uint8_t* bytes, std::uint64_t value) {
  std::memcpy(bytes, &value, sizeof(value));
}

GuestCpuStateV1 runtimeLoopState(std::uint64_t count, std::uint64_t address) {
  GuestCpuStateV1 state{};
  for (unsigned index = 0; index < 16; ++index) {
    state.gpr[index] = 0x11110000 + index;
    for (unsigned byte = 0; byte < 16; ++byte) {
      state.xmm[index][byte] = static_cast<std::uint8_t>(index * 16 + byte);
    }
  }
  state.gpr[1] = count;
  state.gpr[4] = kStackTop;
  state.gpr[7] = address;
  state.gpr[8] = 7;
  state.rip = 0xfeedface;
  state.rflags = 0x202;
  state.mxcsr = 0x1f80;
  state.reserved = 0x1234;
  state.gs_base = 0x1122334455667788ULL;
  std::memset(state.xmm[0], 0, 16);
  std::memset(state.xmm[1], 0, 16);
  writeLoopQword(state.xmm[0], 1);
  writeLoopQword(state.xmm[0] + 8, ~std::uint64_t{2});
  writeLoopQword(state.xmm[1], 2);
  writeLoopQword(state.xmm[1] + 8, 3);
  const std::uint32_t one = 0x3f800000;
  const std::uint32_t tiny = 0x33000000; // 2^-25: masked precision, result stays 1.0.
  std::memcpy(state.xmm[2], &one, sizeof(one));
  std::memcpy(state.xmm[3], &tiny, sizeof(tiny));
  return state;
}

struct DispatcherMemory : LoopMemory {
  const GuestCpuStateV1* state = nullptr;
  std::vector<std::tuple<char, std::uint64_t, std::uint32_t, std::uint64_t, std::uint32_t>>
      transactions;
  std::vector<GuestCpuStateV1> snapshots;
};

std::uint32_t readDispatcherMemory(void* context, std::uint64_t address, std::uint32_t size,
                                 std::uint64_t* value) {
  auto& memory = *static_cast<DispatcherMemory*>(context);
  memory.snapshots.push_back(*memory.state);
  const auto status = readLoopMemory(static_cast<LoopMemory*>(&memory), address, size, value);
  memory.transactions.emplace_back('r', address, size, status == 0 ? *value : 0, status);
  return status;
}

std::uint32_t writeDispatcherMemory(void* context, std::uint64_t address, std::uint32_t size,
                                  std::uint64_t value) {
  auto& memory = *static_cast<DispatcherMemory*>(context);
  memory.snapshots.push_back(*memory.state);
  const auto status = writeLoopMemory(static_cast<LoopMemory*>(&memory), address, size, value);
  memory.transactions.emplace_back('w', address, size, value, status);
  return status;
}

bool sameDispatcherObservations(const DispatcherMemory& left, const DispatcherMemory& right) {
  if (left.transactions != right.transactions || left.snapshots.size() != right.snapshots.size()) {
    return false;
  }
  for (std::size_t index = 0; index < left.snapshots.size(); ++index) {
    if (std::memcmp(&left.snapshots[index], &right.snapshots[index],
                    sizeof(GuestCpuStateV1)) != 0) {
      return false;
    }
  }
  return left.backing.stack == right.backing.stack && left.events == right.events &&
         left.next_poll == right.next_poll && left.reads == right.reads &&
         left.writes == right.writes;
}

// Retain the former optimizer's O2 pipeline as an independent baseline.
std::optional<std::string> dispatcherO2Baseline(const std::string& ir) {
  llvm::LLVMContext context;
  llvm::SMDiagnostic diagnostic;
  auto module = llvm::parseAssemblyString(ir, diagnostic, context);
  if (!expect(static_cast<bool>(module), "dispatcher baseline IR parses")) {
    return std::nullopt;
  }
  llvm::LoopAnalysisManager loops;
  llvm::FunctionAnalysisManager functions;
  llvm::CGSCCAnalysisManager cgscc;
  llvm::ModuleAnalysisManager modules;
  llvm::PassBuilder passes;
  passes.registerModuleAnalyses(modules);
  passes.registerCGSCCAnalyses(cgscc);
  passes.registerFunctionAnalyses(functions);
  passes.registerLoopAnalyses(loops);
  passes.crossRegisterProxies(loops, functions, cgscc, modules);
  auto pipeline = passes.buildPerModuleDefaultPipeline(llvm::OptimizationLevel::O2);
  pipeline.run(*module, modules);
  if (!expect(!llvm::verifyModule(*module, &llvm::errs()), "dispatcher O2 baseline verifies")) {
    return std::nullopt;
  }
  std::string result;
  llvm::raw_string_ostream stream(result);
  module->print(stream, nullptr);
  stream.flush();
  return result;
}

std::optional<std::array<Compiled, 3>> compileDispatcherVariants(
    const std::string& raw, std::string& optimized) {
  auto baseline = dispatcherO2Baseline(raw);
  auto result = mergen::v2::IrEmitter{}.optimize(raw, Va{kEntryVa});
  if (!expect(baseline.has_value() && static_cast<bool>(result),
              "public optimizer accepts dispatcher fixture" +
                  (result ? std::string{} : ": " + result.error().message))) {
    return std::nullopt;
  }
  optimized = result.value().ir;
  std::array<Compiled, 3> variants;
  const std::array<const std::string*, 3> sources{&raw, &*baseline, &optimized};
  for (std::size_t index = 0; index < sources.size(); ++index) {
    std::string error;
    auto compiled = compile(*sources[index], error);
    if (!expect(compiled.has_value(), "dispatcher variant " + std::to_string(index) +
                                         " compiles: " + error)) {
      return std::nullopt;
    }
    variants[index] = std::move(*compiled);
  }
  return variants;
}

enum MbaOutput : unsigned {
  MbaSum, MbaOrSum, MbaXor, MbaOr, MbaDifference, MbaComplement,
  MbaLatch, MbaNested, MbaCancellation, MbaReassociated, MbaCoefficientThree,
  MbaWrongComplement, MbaDistinct, MbaVariableShift, MbaXorComplement,
  MbaXorDemandDifference, MbaOutputCount
};

std::uint64_t mbaMask(unsigned width) {
  return width == 64 ? ~std::uint64_t{0} : (std::uint64_t{1} << width) - 1;
}

std::string mbaExpressions(unsigned width, bool wrapper) {
  const std::string type = "i" + std::to_string(width);
  const std::array<const char*, MbaOutputCount> bodies{{
      "ret $ %s",
      "%r = add $ %g, %o\n  ret $ %r",
      "%r = sub $ %o, %g\n  ret $ %r",
      "%r = add $ %g, %x\n  ret $ %r",
      "ret $ %diff",
      "%nb = xor $ %b, -1\n  %cx = xor $ %nb, %a\n"
      "  %cg = and $ %a, %nb\n  %cd = mul $ 2, %cg\n"
      "  %cs = add $ %cd, 1\n  %r = add $ %cx, %cs\n  ret $ %r",
      "%next = add $ %a, 1\n  %limit = sub $ @, %a\n"
      "  %lx = xor $ %next, %b\n  %lg = and $ %b, %limit\n"
      "  %ld = shl $ %lg, 1\n  %r = sub $ %lx, %ld\n  ret $ %r",
      "%p = mul $ %s, %diff\n  %q = add $ %x, %p\n"
      "  %r = xor $ %q, 90\n  ret $ %r",
      "%m = mul $ %a, 13\n  %n = add $ %m, %b\n"
      "  %r = sub $ %n, %m\n  ret $ %r",
      "%u = add $ %x, 37\n  %v = sub $ %d, 37\n"
      "  %r = add $ %u, %v\n  ret $ %r",
      "%triple = mul $ %g, 3\n  %r = add $ %x, %triple\n  ret $ %r",
      "%wrong = sub $ 0, %a\n  %wg = and $ %b, %wrong\n"
      "  %wd = shl $ %wg, 1\n  %r = sub $ %x, %wd\n  ret $ %r",
      "%dg = and $ %c, %b\n  %dd = shl $ %dg, 1\n"
      "  %r = add $ %x, %dd\n  ret $ %r",
      "%vg = shl $ %g, %shift\n  %r = add $ %x, %vg\n  ret $ %r",
      "%q = xor $ %b, -91\n  %qx = xor $ %a, %q\n"
      "  %qg = and $ %q, %a\n  %qd = shl $ %qg, 1\n"
      "  %qs = add $ %qx, 1\n  %r = add $ %qd, %qs\n  ret $ %r",
      "%aa = xor $ %a, 90\n  %qq = xor $ %a, #\n"
      "  %qx = xor $ %aa, %b\n  %qg = and $ %qq, %b\n"
      "  %qd = mul $ %qg, 2\n  %r = sub $ %qx, %qd\n  ret $ %r"}};
  std::string ir;
  for (unsigned index = 0; index < bodies.size(); ++index) {
    std::string body = bodies[index];
    for (auto at = body.find('$'); at != std::string::npos; at = body.find('$', at)) {
      body.replace(at, 1, type);
    }
    if (const auto at = body.find('@'); at != std::string::npos) {
      body.replace(at, 1, std::to_string((std::uint64_t{1} << (width - 1)) - 2));
    }
    if (const auto at = body.find('#'); at != std::string::npos) {
      body.replace(at, 1, std::to_string((mbaMask(width) >> 1) ^ 90));
    }
    ir += "define internal " + type + " @mba" + std::to_string(index) +
          "(" + type + " %a, " + type + " %b, " + type + " %c, " + type +
          " %shift) {\n"
          "  %x = xor " + type + " %b, %a\n"
          "  %g = and " + type + " %a, %b\n"
          "  %o = or " + type + " %b, %a\n"
          "  %d = shl " + type + " %g, 1\n"
          "  %s = add " + type + " %d, %x\n"
          "  %na = xor " + type + " -1, %a\n"
          "  %ng = and " + type + " %b, %na\n"
          "  %nd = mul " + type + " %ng, 2\n"
          "  %diff = sub " + type + " %x, %nd\n  " + body + "\n}\n";
  }
  if (!wrapper) {
    return ir;
  }
  ir += "define i32 @lifted(ptr %state, ptr %memory) {\n"
        "  %bp = getelementptr i64, ptr %state, i64 1\n"
        "  %cp = getelementptr i64, ptr %state, i64 2\n"
        "  %a64 = load i64, ptr %state\n  %b64 = load i64, ptr %bp\n"
        "  %c64 = load i64, ptr %cp\n";
  if (width != 64) {
    ir += "  %a = trunc i64 %a64 to " + type + "\n"
          "  %b = trunc i64 %b64 to " + type + "\n"
          "  %c = trunc i64 %c64 to " + type + "\n";
  }
  const std::string a = width == 64 ? "%a64" : "%a";
  const std::string b = width == 64 ? "%b64" : "%b";
  const std::string c = width == 64 ? "%c64" : "%c";
  ir += "  %shift = and " + type + " " + b + ", " + std::to_string(width - 1) + "\n";
  for (unsigned index = 0; index < MbaOutputCount; ++index) {
    const auto suffix = std::to_string(index);
    ir += "  %r" + suffix + " = call " + type + " @mba" + suffix + "(" + type +
          " " + a + ", " + type + " " + b + ", " + type + " " + c + ", " +
          type + " %shift)\n";
    if (width != 64) {
      ir += "  %wide" + suffix + " = zext " + type + " %r" + suffix + " to i64\n";
    }
    ir += "  %out" + suffix + " = getelementptr i64, ptr %state, i64 " + suffix +
          "\n  store i64 %" + (width == 64 ? "r" : "wide") + suffix +
          ", ptr %out" + suffix + "\n";
  }
  return ir + "  ret i32 1\n}\n";
}

std::array<std::uint64_t, MbaOutputCount> mbaExpected(
    unsigned width, std::uint64_t a, std::uint64_t b, std::uint64_t c) {
  const auto mask = mbaMask(width);
  a &= mask;
  b &= mask;
  c &= mask;
  const auto sum = (a + b) & mask;
  const auto difference = (a - b) & mask;
  std::array<std::uint64_t, MbaOutputCount> result{{
      sum, sum, a ^ b, a | b, difference, difference, a + 1 - b,
      (sum * difference + (a ^ b)) ^ 90, b, sum,
      (a ^ b) + 3 * (a & b), (a ^ b) - 2 * ((0 - a) & b),
      (a ^ b) + 2 * (c & b), (a ^ b) + ((a & b) << (b & (width - 1))),
      a - (b ^ 90), (a ^ 90) - b}};
  for (auto& value : result) {
    value &= mask;
  }
  return result;
}

bool mbaBinary(const llvm::Value* value, unsigned opcode,
               const llvm::Value* left, const llvm::Value* right) {
  const auto* binary = llvm::dyn_cast<llvm::BinaryOperator>(value);
  return binary && binary->getOpcode() == opcode &&
         ((binary->getOperand(0) == left && binary->getOperand(1) == right) ||
          (opcode != llvm::Instruction::Sub && binary->getOperand(0) == right &&
           binary->getOperand(1) == left));
}

bool testMbaCanonicalValues() {
  bool ok = true;
  for (const unsigned width : {8u, 16u, 32u, 64u}) {
    llvm::LLVMContext context;
    llvm::SMDiagnostic diagnostic;
    auto module = llvm::parseAssemblyString(mbaExpressions(width, false), diagnostic, context);
    if (!expect(static_cast<bool>(module), "pure MBA rule module parses")) {
      return false;
    }
    for (auto& function : *module) {
      mergen::v2::simplifyMbaExpressions(function);
    }
    const auto returned = [&](unsigned index) {
      auto* function = module->getFunction("mba" + std::to_string(index));
      return llvm::cast<llvm::ReturnInst>(function->back().getTerminator())->getReturnValue();
    };
    for (const unsigned index : {MbaSum, MbaOrSum, MbaXor, MbaOr, MbaDifference,
                                 MbaComplement, MbaReassociated}) {
      auto* function = module->getFunction("mba" + std::to_string(index));
      const auto opcode = index == MbaXor ? llvm::Instruction::Xor
                        : index == MbaOr ? llvm::Instruction::Or
                        : index == MbaDifference || index == MbaComplement
                              ? llvm::Instruction::Sub : llvm::Instruction::Add;
      ok &= expect(mbaBinary(returned(index), opcode, function->getArg(0), function->getArg(1)),
                   "MBA consumer is the independent canonical binary rule " +
                       std::to_string(index) + " at width " + std::to_string(width));
    }
    auto* cancellation = module->getFunction("mba" + std::to_string(MbaCancellation));
    ok &= expect(returned(MbaCancellation) == cancellation->getArg(1),
                 "exact modular coefficients cancel to the original SSA value");
    const auto* latch = llvm::dyn_cast<llvm::BinaryOperator>(returned(MbaLatch));
    auto* latch_function = module->getFunction("mba" + std::to_string(MbaLatch));
    const auto* one = latch ? llvm::dyn_cast<llvm::ConstantInt>(latch->getOperand(1)) : nullptr;
    ok &= expect(latch && latch->getOpcode() == llvm::Instruction::Add && one && one->isOne() &&
                     mbaBinary(latch->getOperand(0), llvm::Instruction::Sub,
                               latch_function->getArg(0), latch_function->getArg(1)),
                 "demanded-width affine complement becomes modular next-minus-limit");
    for (const unsigned index : {MbaXorComplement, MbaXorDemandDifference}) {
      auto* function = module->getFunction("mba" + std::to_string(index));
      const auto* difference = llvm::dyn_cast<llvm::BinaryOperator>(returned(index));
      const unsigned masked_side = index == MbaXorComplement ? 1 : 0;
      const auto* masked = difference
          ? llvm::dyn_cast<llvm::BinaryOperator>(difference->getOperand(masked_side)) : nullptr;
      const auto* constant = masked
          ? llvm::dyn_cast<llvm::ConstantInt>(masked->getOperand(1)) : nullptr;
      ok &= expect(difference && difference->getOpcode() == llvm::Instruction::Sub &&
                       masked && masked->getOpcode() == llvm::Instruction::Xor &&
                       masked->getOperand(0) == function->getArg(masked_side) &&
                       constant && constant->getZExtValue() == 90 &&
                       difference->getOperand(1 - masked_side) ==
                           function->getArg(1 - masked_side),
                   "complemented XOR masks retain the full-width subtraction representative");
    }
    for (const unsigned index : {MbaCoefficientThree, MbaWrongComplement,
                                 MbaDistinct, MbaVariableShift}) {
      auto* function = module->getFunction("mba" + std::to_string(index));
      ok &= expect(!mbaBinary(returned(index), llvm::Instruction::Add,
                              function->getArg(0), function->getArg(1)) &&
                       !mbaBinary(returned(index), llvm::Instruction::Sub,
                                  function->getArg(0), function->getArg(1)),
                   "near-miss algebra retains its noncanonical value");
    }
    const auto* outer = llvm::dyn_cast<llvm::BinaryOperator>(returned(MbaNested));
    const auto* nested_sum = outer
        ? llvm::dyn_cast<llvm::BinaryOperator>(outer->getOperand(0)) : nullptr;
    const llvm::BinaryOperator* product = nullptr;
    if (nested_sum) {
      for (const auto& operand : nested_sum->operands()) {
        const auto* binary = llvm::dyn_cast<llvm::BinaryOperator>(operand.get());
        if (binary && binary->getOpcode() == llvm::Instruction::Mul) {
          product = binary;
        }
      }
    }
    auto* nested_function = module->getFunction("mba" + std::to_string(MbaNested));
    ok &= expect(outer && outer->getOpcode() == llvm::Instruction::Xor &&
                     nested_sum && nested_sum->getOpcode() == llvm::Instruction::Add &&
                     product && mbaBinary(product->getOperand(0), llvm::Instruction::Add,
                                           nested_function->getArg(0), nested_function->getArg(1)) &&
                     mbaBinary(product->getOperand(1), llvm::Instruction::Sub,
                               nested_function->getArg(0), nested_function->getArg(1)),
                 "nested consumer retains the factored canonical sum-times-difference");
    ok &= expect(!llvm::verifyModule(*module, &llvm::errs()), "simplified pure rules verify");
  }
  return ok;
}

bool testMbaJitRules() {
  for (const unsigned width : {8u, 16u, 32u, 64u}) {
    std::string optimized;
    auto variants = compileDispatcherVariants(mbaExpressions(width, true), optimized);
    if (!variants) {
      return false;
    }
    const auto run = [&](std::uint64_t a, std::uint64_t b) {
      auto initial = runtimeLoopState(0, kStackBase);
      initial.gpr[0] = a;
      initial.gpr[1] = b;
      initial.gpr[2] = (a * 17) ^ (b + 0x123456789abcdef0ULL);
      auto expected = initial;
      const auto values = mbaExpected(width, a, b, initial.gpr[2]);
      std::copy(values.begin(), values.end(), expected.gpr);
      for (unsigned variant = 0; variant < variants->size(); ++variant) {
        auto actual = initial;
        if ((*variants)[variant].function(&actual, nullptr) != 1 ||
            std::memcmp(&actual, &expected, sizeof(actual)) != 0) {
          return expect(false, "raw/O2/MBA differs from independent values/full state at width " +
                                   std::to_string(width) + " a=" + std::to_string(a) +
                                   " b=" + std::to_string(b) + " variant=" +
                                   std::to_string(variant));
        }
      }
      return true;
    };
    if (width == 8) {
      for (unsigned a = 0; a < 256; ++a) {
        for (unsigned b = 0; b < 256; ++b) {
          if (!run(a, b)) {
            return false;
          }
        }
      }
    } else {
      const auto sign = std::uint64_t{1} << (width - 1);
      const std::array<std::uint64_t, 10> boundaries{{
          0, 1, 2, 8, sign / 2, sign - 1, sign, sign + 1, mbaMask(width) - 1, mbaMask(width)}};
      for (const auto a : boundaries) {
        for (const auto b : boundaries) {
          if (!run(a, b)) {
            return false;
          }
        }
      }
      std::uint64_t seed = 0x9e3779b97f4a7c15ULL;
      for (unsigned index = 0; index < 256; ++index) {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        if (!run(seed, std::rotl(seed, 29))) {
          return false;
        }
      }
    }
  }
  return true;
}

bool testMbaProofNearMisses() {
  const std::string raw = R"(
define internal i64 @wrong_coefficient(i64 %a, i64 %b) {
  %both = and i64 %a, %b
  %either = or i64 %a, %b
  %scaled = mul i64 %both, 2
  %r = sub i64 %either, %scaled
  ret i64 %r
}
define internal i64 @wrong_product(i64 %a, i64 %b) {
  %both = and i64 %b, %a
  %either = or i64 %a, %b
  %not.b = xor i64 %b, -1
  %only.a = and i64 %not.b, %a
  %p = mul i64 %either, %both
  %q = mul i64 %both, %only.a
  %r = add i64 %q, %p
  ret i64 %r
}
define internal i1 @square_with_solution(i64 %a, i64 %b) {
  %x = trunc i64 %a to i32
  %y = trunc i64 %b to i32
  %xx = mul i32 %x, %x
  %yy = mul i32 %y, %y
  %scaled = mul i32 %yy, 7
  %rhs = add i32 %scaled, 1
  %r = icmp eq i32 %xx, %rhs
  ret i1 %r
}
define internal i64 @nonuniform_masks(i64 %a) {
  %even = and i64 %a, 6148914691236517205
  %odd = and i64 %a, -6148914691236517206
  %r = sub i64 %even, %odd
  ret i64 %r
}
define internal i64 @swapped_lanes(i64 %a, i64 %b) {
  %ae = and i64 %a, 6148914691236517205
  %bo = and i64 %b, -6148914691236517206
  %be = and i64 6148914691236517205, %b
  %ao = and i64 -6148914691236517206, %a
  %first = or i64 %ae, %bo
  %second = or i64 %be, %ao
  %r = add i64 %first, %second
  ret i64 %r
}
define internal i64 @missing_lane(i64 %a) {
  %even = and i64 %a, 6148914691236517205
  %odd = and i64 %a, -6148914691236517208
  %r = add i64 %even, %odd
  ret i64 %r
}
define internal i64 @split_fields(i64 %a, i64 %b) {
  %low = and i64 %a, 85
  %mid = and i64 10, %a
  %high = and i64 %a, -96
  %u = add i64 %low, %b
  %v = add i64 %u, %mid
  %r = add i64 %v, %high
  ret i64 %r
}
define internal i64 @remove_field(i64 %a, i64 %b) {
  %part = and i64 %a, 76
  %whole = and i64 223, %a
  %u = sub i64 %b, %part
  %r = add i64 %u, %whole
  ret i64 %r
}
define i32 @lifted(ptr %state, ptr %memory) {
  %bp = getelementptr i64, ptr %state, i64 1
  %cp = getelementptr i64, ptr %state, i64 2
  %dp = getelementptr i64, ptr %state, i64 3
  %ep = getelementptr i64, ptr %state, i64 4
  %fp = getelementptr i64, ptr %state, i64 5
  %a = load i64, ptr %state
  %b = load i64, ptr %bp
  %c = call i64 @wrong_coefficient(i64 %a, i64 %b)
  %p = call i64 @wrong_product(i64 %a, i64 %b)
  %eq = call i1 @square_with_solution(i64 %a, i64 %b)
  %q = zext i1 %eq to i64
  %m = call i64 @nonuniform_masks(i64 %a)
  %sum = call i64 @swapped_lanes(i64 %a, i64 %b)
  %partial = call i64 @missing_lane(i64 %a)
  %gp = getelementptr i64, ptr %state, i64 6
  %hp = getelementptr i64, ptr %state, i64 7
  %ip = getelementptr i64, ptr %state, i64 8
  %jp = getelementptr i64, ptr %state, i64 9
  %kp = getelementptr i64, ptr %state, i64 10
  %split = call i64 @split_fields(i64 %a, i64 %b)
  %removed = call i64 @remove_field(i64 %a, i64 %b)
  %low = and i64 %a, 85
  %overlap = and i64 %a, 11
  %u = add i64 %b, %low
  %carry = add i64 %u, %overlap
  %whole = and i64 %a, 223
  %outside = and i64 %a, 108
  %v = add i64 %b, %whole
  %borrow = sub i64 %v, %outside
  %other = and i64 %b, 10
  %distinct = add i64 %u, %other
  store i64 %c, ptr %state
  store i64 %p, ptr %bp
  store i64 %q, ptr %cp
  store i64 %m, ptr %dp
  store i64 %sum, ptr %ep
  store i64 %partial, ptr %fp
  store i64 %split, ptr %gp
  store i64 %removed, ptr %hp
  store i64 %carry, ptr %ip
  store i64 %borrow, ptr %jp
  store i64 %distinct, ptr %kp
  ret i32 1
}
)";
  llvm::LLVMContext context;
  llvm::SMDiagnostic diagnostic;
  auto module = llvm::parseAssemblyString(raw, diagnostic, context);
  if (!expect(static_cast<bool>(module), "MBA near-miss module parses")) {
    return false;
  }
  const auto returned = [&](const char* name) {
    auto* function = module->getFunction(name);
    mergen::v2::simplifyMbaExpressions(*function);
    return llvm::cast<llvm::ReturnInst>(function->back().getTerminator())->getReturnValue();
  };
  const auto* affine = module->getFunction("wrong_coefficient");
  const auto* product = module->getFunction("wrong_product");
  bool ok = expect(!mbaBinary(returned("wrong_coefficient"), llvm::Instruction::Xor,
                              affine->getArg(0), affine->getArg(1)) &&
                       !mbaBinary(returned("wrong_product"), llvm::Instruction::Mul,
                                  product->getArg(0), product->getArg(1)) &&
                       !llvm::isa<llvm::ConstantInt>(returned("square_with_solution")) &&
                       !llvm::isa<llvm::ConstantInt>(returned("nonuniform_masks")),
                   "near misses are not replaced by the claimed identities");
  const auto* swapped = module->getFunction("swapped_lanes");
  ok &= expect(mbaBinary(returned("swapped_lanes"), llvm::Instruction::Add,
                         swapped->getArg(0), swapped->getArg(1)),
               "swapping complementary lanes preserves the sum");
  ok &= expect(returned("missing_lane") != module->getFunction("missing_lane")->getArg(0),
               "masks missing bit 1 do not reconstruct the input");
  const auto* split = module->getFunction("split_fields");
  ok &= expect(mbaBinary(returned("split_fields"), llvm::Instruction::Add,
                         split->getArg(0), split->getArg(1)),
               "three disjoint fields reunite across an unrelated addend");
  const auto* remove = module->getFunction("remove_field");
  const auto* sum = llvm::dyn_cast<llvm::BinaryOperator>(returned("remove_field"));
  const unsigned field_index = sum && sum->getOperand(0) == remove->getArg(1) ? 1 : 0;
  const auto* remaining = sum ? sum->getOperand(field_index) : nullptr;
  ok &= expect(sum && mbaBinary(sum, llvm::Instruction::Add, remove->getArg(1), remaining) &&
                   mbaBinary(remaining, llvm::Instruction::And, remove->getArg(0),
                             llvm::ConstantInt::get(remove->getArg(0)->getType(), 147)),
               "subtracting a subset leaves one mask even when the negative term comes first");

  std::string optimized;
  auto variants = compileDispatcherVariants(raw, optimized);
  if (!variants) {
    return false;
  }
  const auto run = [&](std::uint64_t a, std::uint64_t b) {
    auto initial = runtimeLoopState(0, kStackBase);
    initial.gpr[0] = a;
    initial.gpr[1] = b;
    const std::uint64_t x = static_cast<std::uint32_t>(a);
    const std::uint64_t y = static_cast<std::uint32_t>(b);
    const auto both = a & b;
    auto expected = initial;
    expected.gpr[0] = (a ^ b) - both;
    expected.gpr[1] = both * ((a | b) + (a & ~b));
    expected.gpr[2] = static_cast<std::uint32_t>(x * x - 7 * y * y) == 1;
    expected.gpr[3] = (a & 0x5555555555555555ULL) - (a & 0xaaaaaaaaaaaaaaaaULL);
    expected.gpr[4] = a + b;
    expected.gpr[5] = a & ~std::uint64_t{2};
    expected.gpr[6] = a + b;
    expected.gpr[7] = b + (a & 147);
    expected.gpr[8] = b + (a & 85) + (a & 11);
    expected.gpr[9] = b + (a & 223) - (a & 108);
    expected.gpr[10] = b + (a & 85) + (b & 10);
    for (unsigned index = 0; index < variants->size(); ++index) {
      auto actual = initial;
      if ((*variants)[index].function(&actual, nullptr) != 1 ||
          std::memcmp(&actual, &expected, sizeof(actual)) != 0) {
        return expect(false, "MBA near miss differs from independent result at a=" +
                                 std::to_string(a) + " b=" + std::to_string(b) +
                                 " variant=" + std::to_string(index));
      }
    }
    return true;
  };
  constexpr std::array<std::uint64_t, 11> boundaries{{
      0, 1, 2, 7, 8, 32, 0x7fffffff, 0x80000000, 0xffffffff, 0x8000000000000000ULL, ~0ULL}};
  for (const auto a : boundaries) {
    for (const auto b : boundaries) {
      if (!run(a, b)) {
        return false;
      }
    }
  }
  std::uint64_t seed = 0x9e3779b97f4a7c15ULL;
  for (unsigned index = 0; index < 256; ++index) {
    seed ^= seed << 13;
    seed ^= seed >> 7;
    seed ^= seed << 17;
    if (!run(seed, std::rotl(seed, 29))) {
      return false;
    }
  }
  return ok;
}

std::string mbaLowBitFixture() {
  std::string ir = R"(
define i32 @lifted(ptr %state, ptr %memory) {
  %bp = getelementptr i64, ptr %state, i64 1
  %a = load i64, ptr %state
  %b = load i64, ptr %bp
  %not.a = xor i64 %a, -1
  %wide.a = zext i64 %a to i128
  %wide.not = zext i64 %not.a to i128
  %full = mul i128 %wide.a, %wide.not
  %p0 = and i128 %full, 1
  %v0 = trunc i128 %p0 to i64
  %a32 = trunc i64 %a to i32
  %b32 = trunc i64 %b to i32
  %a33 = zext i32 %a32 to i33
  %b33 = zext i32 %b32 to i33
  %t = add i33 %a33, %b33
  %t32 = trunc i33 %t to i32
  %not.t = xor i32 %t32, -1
  %znot = zext i32 %not.t to i64
  %zt = zext i33 %t to i64
  %product1 = mul i64 %znot, %zt
  %v1 = and i64 %product1, 1
  %snot = sext i32 %not.t to i64
  %st = sext i33 %t to i64
  %product2 = mul i64 %st, %snot
  %v2 = and i64 %product2, 1
  %sum = add i64 %a, %b
  %xor = xor i64 %b, %a
  %equal.low = sub i64 %sum, %xor
  %v3 = and i64 %equal.low, 1
  %tautology = or i64 %not.a, %a
  %v4 = and i64 %tautology, 1
  %shifted = shl i33 %t, 17
  %shifted.wide = zext i33 %shifted to i64
  %v5 = and i64 %shifted.wide, 1
  %near.product = mul i64 %a, %b
  %v6 = and i64 %near.product, 1
  %next.t = add i33 %t, 1
  %next.wide = zext i33 %next.t to i64
  %near.next = mul i64 %next.wide, %znot
  %v7 = and i64 %near.next, 1
  %right = lshr i64 %a, 1
  %v8 = and i64 %right, 1
  %v9 = trunc i128 %full to i64
  %latch.next = add i64 %a, 1
  %latch.d = sub i64 9223372036854775806, %a
  %latch.x = xor i64 %latch.next, %b
  %latch.g = and i64 %latch.d, %b
  %v10 = sub i64 %latch.x, %latch.g
  %latch.triple = mul i64 %latch.g, 3
  %v11 = sub i64 %latch.x, %latch.triple
)";
  for (unsigned index = 0; index < 12; ++index) {
    const auto suffix = std::to_string(index);
    ir += "  %out" + suffix + " = getelementptr i64, ptr %state, i64 " + suffix +
          "\n  store i64 %v" + suffix + ", ptr %out" + suffix + "\n";
  }
  return ir + "  ret i32 1\n}\n";
}

bool testMbaLowBitProof() {
  const auto raw = mbaLowBitFixture();
  llvm::LLVMContext context;
  llvm::SMDiagnostic diagnostic;
  auto module = llvm::parseAssemblyString(raw, diagnostic, context);
  if (!expect(static_cast<bool>(module), "widened low-bit fixture parses")) {
    return false;
  }
  std::array<const llvm::Value*, 2> demanded_near_misses{};
  unsigned original_output = 0;
  for (const auto& instruction : module->getFunction("lifted")->front()) {
    if (const auto* store = llvm::dyn_cast<llvm::StoreInst>(&instruction)) {
      if (original_output >= 10) {
        demanded_near_misses[original_output - 10] = store->getValueOperand();
      }
      ++original_output;
    }
  }
  mergen::v2::simplifyMbaExpressions(*module->getFunction("lifted"));
  bool ok = true;
  unsigned output = 0;
  for (const auto& block : *module->getFunction("lifted")) {
    for (const auto& instruction : block) {
      const auto* store = llvm::dyn_cast<llvm::StoreInst>(&instruction);
      if (!store) {
        continue;
      }
      const auto* value = store->getValueOperand();
      while (const auto* cast = llvm::dyn_cast<llvm::CastInst>(value)) {
        value = cast->getOperand(0);
      }
      const auto* constant = llvm::dyn_cast<llvm::ConstantInt>(value);
      if (output < 6) {
        ok &= expect(constant && constant->getZExtValue() == (output == 4 ? 1 : 0),
                     "exact i33/i64/i128 low-bit consumer folds to its proven constant");
      } else {
        ok &= expect(!constant, "near-miss predicates and the full product stay nonconstant");
      }
      if (output >= 10) {
        ok &= expect(store->getValueOperand() == demanded_near_misses[output - 10],
                     "W-1-only complements with coefficient -1/-3 stay unchanged");
      }
      ++output;
    }
  }
  ok &= expect(output == 12 && !llvm::verifyModule(*module, &llvm::errs()),
               "all low-bit and full-product consumers remain valid");
  std::string optimized;
  auto variants = compileDispatcherVariants(raw, optimized);
  if (!variants) {
    return false;
  }
  const std::array<std::uint64_t, 10> values{{
      0, 1, 2, 3, 0xffffffff, 0x100000000ULL, 0x7fffffffffffffffULL,
      0x8000000000000000ULL, 0xfffffffffffffffeULL, ~std::uint64_t{0}}};
  for (const auto a : values) {
    for (const auto b : values) {
      auto initial = runtimeLoopState(0, kStackBase);
      initial.gpr[0] = a;
      initial.gpr[1] = b;
      auto expected = initial;
      const auto masked = (0x7ffffffffffffffeULL - a) & b;
      const auto mixed = (a + 1) ^ b;
      const std::array<std::uint64_t, 12> result{{
          0, 0, 0, 0, 1, 0, (a & b) & 1, (~(a + b)) & 1, (a >> 1) & 1, a * ~a,
          mixed - masked, mixed - 3 * masked}};
      std::copy(result.begin(), result.end(), expected.gpr);
      for (const auto& variant : *variants) {
        auto actual = initial;
        ok &= expect(variant.function(&actual, nullptr) == 1 &&
                         std::memcmp(&actual, &expected, sizeof(actual)) == 0,
                     "raw/O2/new widened parity and nonzero full product match independent values");
      }
    }
  }
  return ok;
}


bool testMbaSharedValuesAndMetadata() {
  const std::string raw = R"(
define i64 @shared(i64 %a, i64 %b, ptr %out) {
  %x = xor i64 %a, %b
  %g = and i64 %b, %a
  %d = shl nuw i64 %g, 1
  store i64 %d, ptr %out, !mergen.guest !0
  %r = add nuw nsw i64 %x, %d, !mergen.guest !0
  ret i64 %r
}
define i64 @scaled(i64 %a, i64 %b) {
  %x = xor i64 %a, %b
  %g = and i64 %a, %b
  %d = shl i64 %g, 1
  %s = add i64 %x, %d
  %r = mul i64 %s, 1099511628211
  ret i64 %r
}
define i128 @affine128(i128 %a) {
  %m = mul i128 %a, 3
  %encoded = add i128 %m, 5
  %decoded = sub i128 %encoded, 5
  %r = mul i128 %decoded, 226854911280625642308916404954512140971
  ret i128 %r
}
!0 = !{i64 4096}
)";
  llvm::LLVMContext context;
  llvm::SMDiagnostic diagnostic;
  auto module = llvm::parseAssemblyString(raw, diagnostic, context);
  if (!expect(static_cast<bool>(module), "shared/metadata MBA fixture parses")) {
    return false;
  }
  auto& function = *module->getFunction("shared");
  auto* returned = llvm::cast<llvm::Instruction>(
      llvm::cast<llvm::ReturnInst>(function.back().getTerminator())->getReturnValue());
  const auto* metadata = returned->getMetadata("mergen.guest");
  llvm::StoreInst* shared_store = nullptr;
  for (auto& instruction : function.front()) {
    if (auto* store = llvm::dyn_cast<llvm::StoreInst>(&instruction)) {
      shared_store = store;
    }
  }
  if (!expect(shared_store != nullptr, "shared fixture contains its observable store")) {
    return false;
  }
  const auto* shared_value = shared_store->getValueOperand();
  mergen::v2::simplifyMbaExpressions(function);
  const auto* replacement = llvm::dyn_cast<llvm::BinaryOperator>(
      llvm::cast<llvm::ReturnInst>(function.back().getTerminator())->getReturnValue());
  bool ok = expect(replacement &&
                    mbaBinary(replacement, llvm::Instruction::Add,
                              function.getArg(0), function.getArg(1)) &&
                    !replacement->hasNoUnsignedWrap() && !replacement->hasNoSignedWrap() &&
                    replacement->getMetadata("mergen.guest") == metadata &&
                    shared_store->getValueOperand() == shared_value &&
                    shared_store->getMetadata("mergen.guest") == metadata &&
                    !llvm::verifyModule(*module, &llvm::errs()),
                "new values retain guest metadata but not overflow flags; shared stores stay exact");
  auto& scaled = *module->getFunction("scaled");
  mergen::v2::simplifyMbaExpressions(scaled);
  const auto* product = llvm::dyn_cast<llvm::BinaryOperator>(
      llvm::cast<llvm::ReturnInst>(scaled.back().getTerminator())->getReturnValue());
  const auto* factor = product
      ? llvm::dyn_cast<llvm::ConstantInt>(product->getOperand(1)) : nullptr;
  ok &= expect(product && product->getOpcode() == llvm::Instruction::Mul && factor &&
                   factor->getZExtValue() == 1099511628211 &&
                   mbaBinary(product->getOperand(0), llvm::Instruction::Add,
                             scaled.getArg(0), scaled.getArg(1)),
               "an enclosing constant product stays factored after MBA removal");
  auto& affine = *module->getFunction("affine128");
  mergen::v2::simplifyMbaExpressions(affine);
  ok &= expect(llvm::cast<llvm::ReturnInst>(affine.back().getTerminator())
                       ->getReturnValue() == affine.getArg(0) &&
                   !llvm::verifyModule(*module, &llvm::errs()),
               "APInt i128 inverse coefficients cancel without narrowing to host integers");
  return ok;
}

std::uint64_t mbaAddFlags(std::uint64_t initial, std::uint64_t left,
                          std::uint64_t right, unsigned width) {
  const auto mask = mbaMask(width);
  const auto sign = std::uint64_t{1} << (width - 1);
  left &= mask;
  right &= mask;
  const auto result = (left + right) & mask;
  return (initial & ~std::uint64_t{0x8d5}) |
         (left > mask - right ? 1 : 0) |
         (std::popcount(static_cast<std::uint8_t>(result)) % 2 == 0 ? 4 : 0) |
         (((left ^ right ^ result) & 0x10) != 0 ? 0x10 : 0) |
         (result == 0 ? 0x40 : 0) | ((result & sign) != 0 ? 0x80 : 0) |
         ((~(left ^ right) & (left ^ result) & sign) != 0 ? 0x800 : 0);
}

bool testMbaArchitecturalFlags() {
  bool ok = true;
  for (const unsigned width : {8u, 16u, 32u, 64u}) {
    // MOVs copy complete inputs, then the guest's individual XOR/AND/SHL/ADD
    // instructions operate at the selected width. Their flags are not ADD(a,b).
    Bytes code{0x48, 0x89, 0xc8, 0x49, 0x89, 0xc8};
    const auto instruction = [&](std::uint8_t rex, std::uint8_t byte_opcode,
                                 std::uint8_t wide_opcode, std::uint8_t modrm) {
      if (width == 16) {
        code.push_back(0x66);
      }
      if (rex != 0 || width == 64) {
        code.push_back(static_cast<std::uint8_t>(0x40 | rex | (width == 64 ? 8 : 0)));
      }
      code.insert(code.end(), {width == 8 ? byte_opcode : wide_opcode, modrm});
    };
    instruction(0, 0x30, 0x31, 0xd0); // xor al/ax/eax/rax,dl/dx/edx/rdx
    instruction(1, 0x20, 0x21, 0xd0); // and r8b/r8w/r8d/r8,dl/dx/edx/rdx
    instruction(1, 0xd0, 0xd1, 0xe0); // shl r8*,1
    instruction(4, 0x00, 0x01, 0xc0); // add al/ax/eax/rax,r8*
    code.push_back(0xc3);
    auto lifted = LiftService{}.lift(LiftRequest{makePe(code), Va{kEntryVa}});
    if (!expect(static_cast<bool>(lifted), "MBA architectural flag sequence lifts")) {
      return false;
    }
    std::string optimized;
    auto variants = compileDispatcherVariants(lifted.value().raw_ir, optimized);
    if (!variants) {
      return false;
    }
    const auto sign = std::uint64_t{1} << (width - 1);
    const std::array<std::uint64_t, 9> values{{
        0, 1, 8, sign / 2, sign - 1, sign, sign + 1, mbaMask(width) - 1, mbaMask(width)}};
    for (const auto a : values) {
      for (const auto b : values) {
        auto initial = runtimeLoopState(0, kStackBase);
        initial.gpr[1] = a | (0x9876543210fedcbaULL & ~mbaMask(width));
        initial.gpr[2] = b | (0x123456789abcdef0ULL & ~mbaMask(width));
        initial.rflags = 0xad7;
        auto expected = initial;
        const auto mask = mbaMask(width);
        const auto doubled = (2 * (a & b)) & mask;
        const auto result = (a + b) & mask;
        expected.gpr[0] = width == 32 ? result : (initial.gpr[1] & ~mask) | result;
        expected.gpr[8] = width == 32 ? doubled : (initial.gpr[1] & ~mask) | doubled;
        expected.rflags = mbaAddFlags(initial.rflags, a ^ b, doubled, width);
        expected.rip = kEntryVa + code.size() - 1;
        for (const auto& variant : *variants) {
          auto actual = initial;
          ok &= expect(variant.function(&actual, nullptr) ==
                           static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                           std::memcmp(&actual, &expected, sizeof(actual)) == 0,
                       "raw/O2/new preserve complete guest state and independent encoded-ADD flags");
        }
        if (a == b && (a == sign || a == sign / 2 || a == 8)) {
          const auto bit = a == sign ? 1 : a == sign / 2 ? 0x800 : 0x10;
          ok &= expect((expected.rflags & bit) == 0 &&
                           (mbaAddFlags(initial.rflags, a, b, width) & bit) != 0,
                       "CF/OF/AF counterexample distinguishes value rewriting from guest ADD replacement");
        }
      }
    }
  }
  return ok;
}

bool testMbaCallbackObservations() {
  const Bytes code{
      0x48, 0x8b, 0x07,       // mov rax,[rdi]
      0x48, 0x31, 0xd0,       // xor rax,rdx
      0x4c, 0x8b, 0x07,       // mov r8,[rdi] (callback can return a different value)
      0x49, 0x21, 0xd0,       // and r8,rdx
      0x49, 0xd1, 0xe0,       // shl r8,1
      0x4c, 0x01, 0xc0,       // add rax,r8
      0x48, 0x89, 0x06,       // mov [rsi],rax
      0xc3};
  auto lifted = LiftService{}.lift(LiftRequest{makePe(code), Va{kEntryVa}});
  if (!expect(static_cast<bool>(lifted), "observable callback MBA sequence lifts")) {
    return false;
  }
  std::string optimized;
  auto variants = compileDispatcherVariants(lifted.value().raw_ir, optimized);
  if (!variants) {
    return false;
  }
  bool ok = true;
  for (const auto a : {0ULL, 8ULL, 0x8000000000000000ULL, ~0ULL}) {
    for (unsigned fault = 0; fault < 4; ++fault) {
      GuestCpuStateV1 baseline_state{};
      DispatcherMemory baseline_memory;
      std::uint32_t baseline_exit = 0;
      for (unsigned index = 0; index < variants->size(); ++index) {
        auto initial = runtimeLoopState(0, 0x8000);
        initial.gpr[2] = 0x800000000000000fULL;
        initial.gpr[6] = kStackBase;
        initial.rflags = 0xad7;
        auto state = initial;
        DispatcherMemory memory;
        memory.state = &state;
        memory.polls = {a, a ^ ~std::uint64_t{0}};
        memory.fail_read = fault == 1 ? 1 : fault == 2 ? 2 : 0;
        memory.fail_write = fault == 3 ? 1 : 0;
        const GuestMemoryV1 callbacks{&memory, &readDispatcherMemory, &writeDispatcherMemory};
        const auto exit = (*variants)[index].function(&state, &callbacks);
        auto first_snapshot = initial;
        first_snapshot.rip = kEntryVa;
        auto second_snapshot = initial;
        const auto x = a ^ initial.gpr[2];
        second_snapshot.gpr[0] = x;
        second_snapshot.rip = kEntryVa + 6;
        // ADR 0005 explicitly clears the otherwise undefined logical AF.
        second_snapshot.rflags = (initial.rflags & ~std::uint64_t{0x8d5}) |
            (std::popcount(static_cast<std::uint8_t>(x)) % 2 == 0 ? 4 : 0) |
            (x == 0 ? 0x40 : 0) | ((x >> 63) != 0 ? 0x80 : 0);
        auto write_snapshot = second_snapshot;
        const auto doubled = 2 * ((~a) & initial.gpr[2]);
        write_snapshot.gpr[8] = doubled;
        write_snapshot.gpr[0] = x + doubled;
        write_snapshot.rflags = mbaAddFlags(initial.rflags, x, doubled, 64);
        write_snapshot.rip = kEntryVa + 18;
        auto expected = fault == 1 ? first_snapshot
                      : fault == 2 ? second_snapshot : write_snapshot;
        if (fault == 0) {
          expected.rip = kEntryVa + 21;
        }
        const auto expected_exit = static_cast<unsigned>(
            fault == 0 ? LiftExitCode::ReturnPending : LiftExitCode::MemoryFault);
        using Transaction = std::tuple<char, std::uint64_t, std::uint32_t,
                                       std::uint64_t, std::uint32_t>;
        std::vector<Transaction> transactions{
            {'r', 0x8000, 8, fault == 1 ? 0 : a, fault == 1 ? 1u : 0u}};
        if (fault != 1) {
          transactions.emplace_back('r', 0x8000, 8, fault == 2 ? 0 : ~a,
                                    fault == 2 ? 1 : 0);
        }
        if (fault == 0 || fault == 3) {
          transactions.emplace_back('w', kStackBase, 8, write_snapshot.gpr[0],
                                    fault == 3 ? 1 : 0);
        }
        const bool correct = exit == expected_exit &&
                         std::memcmp(&state, &expected, sizeof(state)) == 0 &&
                         memory.transactions == transactions &&
                         memory.events == (fault == 1 ? std::vector<char>{'r'}
                                         : fault == 2 ? std::vector<char>{'r', 'r'}
                                                      : std::vector<char>{'r', 'r', 'w'}) &&
                         memory.backing.stackValue(kStackBase) ==
                             (fault == 0 ? write_snapshot.gpr[0] : 0);
        if (!expect(correct, "callback values, transaction order and fault exits match independent execution")) {
          ok = false;
          std::cerr << "a=" << a << " fault=" << fault << " variant=" << index
                    << " final=" << (std::memcmp(&state, &expected, sizeof(state)) == 0)
                    << " exit=" << exit << "/" << expected_exit
                    << " transactions=" << (memory.transactions == transactions)
                    << " rflags=" << state.rflags << "/" << expected.rflags
                    << " memory=" << memory.backing.stackValue(kStackBase)
                    << "/" << (fault == 0 ? write_snapshot.gpr[0] : 0) << '\n';
        }
        if (index == 0) {
          baseline_state = state;
          baseline_exit = exit;
          baseline_memory = std::move(memory);
        } else {
          ok &= expect(exit == baseline_exit &&
                           std::memcmp(&state, &baseline_state, sizeof(state)) == 0 &&
                           sameDispatcherObservations(memory, baseline_memory),
                       "raw/O2/new retain exact callback transaction values and complete fault state");
        }
      }
    }
  }
  return ok;
}

bool isCyclicDispatcherLabel(const llvm::PHINode& root, const llvm::LoopInfo& loops) {
  const auto* loop = loops.getLoopFor(root.getParent());
  if (!root.getType()->isIntegerTy() || loop == nullptr ||
      loop->getHeader() != root.getParent()) {
    return false;
  }
  bool loop_incoming = false;
  for (unsigned index = 0; index < root.getNumIncomingValues(); ++index) {
    loop_incoming |= loop->contains(root.getIncomingBlock(index));
  }
  if (!loop_incoming) {
    return false;
  }
  const auto width = root.getType()->getIntegerBitWidth();
  std::vector<llvm::APInt> seeds;
  std::set<const llvm::Value*> visited;
  const auto visit = [&](auto&& self, const llvm::Value* value) -> bool {
    if (const auto* constant = llvm::dyn_cast<llvm::ConstantInt>(value)) {
      const auto seed = constant->getValue().zextOrTrunc(width);
      if (std::find(seeds.begin(), seeds.end(), seed) == seeds.end()) {
        seeds.push_back(seed);
      }
      return true;
    }
    if (!visited.insert(value).second) {
      return true;
    }
    bool supported = false;
    if (const auto* phi = llvm::dyn_cast<llvm::PHINode>(value)) {
      supported = true;
      for (unsigned index = 0; index < phi->getNumIncomingValues(); ++index) {
        if (!self(self, phi->getIncomingValue(index))) {
          supported = false;
          break;
        }
      }
    } else if (const auto* select = llvm::dyn_cast<llvm::SelectInst>(value)) {
      supported = self(self, select->getTrueValue()) && self(self, select->getFalseValue());
    } else if (const auto* cast = llvm::dyn_cast<llvm::CastInst>(value)) {
      supported = (cast->getOpcode() == llvm::Instruction::Trunc ||
                   cast->getOpcode() == llvm::Instruction::ZExt ||
                   cast->getOpcode() == llvm::Instruction::SExt) &&
                  self(self, cast->getOperand(0));
    }
    return supported;
  };
  return visit(visit, &root) && seeds.size() >= 2;
}

bool expectRecoveredDispatcherStructure(const std::string& ir) {
  llvm::LLVMContext context;
  llvm::SMDiagnostic diagnostic;
  auto module = llvm::parseAssemblyString(ir, diagnostic, context);
  if (!expect(module && !llvm::verifyModule(*module, &llvm::errs()),
              "recovered dispatcher has valid SSA and dominance")) {
    return false;
  }
  auto* function = module->getFunction("lifted");
  if (!expect(function != nullptr, "recovered dispatcher retains public entry")) {
    return false;
  }
  llvm::DominatorTree dominators(*function);
  llvm::LoopInfo loops(dominators);
  // All switches here are synthetic. Recognize closed constant-label families
  // at cyclic CFG headers, even when the SSA inputs assign fresh literals.
  // Inspect operand graphs rather than types, names, bytes or switch-count deltas.
  bool ok = true;
  for (const auto& block : *function) {
    const auto* terminator = block.getTerminator();
    ok &= expect(!llvm::isa<llvm::SwitchInst>(terminator),
                 "no synthetic dispatch switch survives");
    std::vector<const llvm::Value*> pending;
    if (const auto* branch = llvm::dyn_cast<llvm::BranchInst>(terminator);
        branch != nullptr && branch->isConditional()) {
      pending.push_back(branch->getCondition());
    } else if (const auto* dispatch = llvm::dyn_cast<llvm::SwitchInst>(terminator)) {
      pending.push_back(dispatch->getCondition());
    }
    std::set<const llvm::Value*> visited;
    while (!pending.empty()) {
      const auto* value = pending.back();
      pending.pop_back();
      if (!visited.insert(value).second) {
        continue;
      }
      const auto* instruction = llvm::dyn_cast<llvm::Instruction>(value);
      if (instruction == nullptr) {
        continue;
      }
      if (const auto* phi = llvm::dyn_cast<llvm::PHINode>(instruction)) {
        ok &= expect(!isCyclicDispatcherLabel(*phi, loops),
                     "no finite loop-carried label PHI drives a dispatch decision");
      }
      // Callback results are real runtime control, not dependencies on the
      // callback arguments or the memory addressed by a load.
      if (llvm::isa<llvm::CallBase>(instruction) || llvm::isa<llvm::LoadInst>(instruction)) {
        continue;
      }
      for (const auto& operand : instruction->operands()) {
        pending.push_back(operand.get());
      }
    }
  }
  bool algorithm_loop = false;
  for (auto* loop : loops.getLoopsInPreorder()) {
    bool callback = false;
    bool counter_update = false;
    for (const auto* block : loop->blocks()) {
      for (const auto& instruction : *block) {
        const auto* call = llvm::dyn_cast<llvm::CallBase>(&instruction);
        callback |= call != nullptr && call->getCalledFunction() == nullptr;
        counter_update |= instruction.getOpcode() == llvm::Instruction::Add &&
                          instruction.getType()->isIntegerTy(64);
      }
    }
    llvm::SmallVector<llvm::BasicBlock*, 4> exits;
    loop->getExitBlocks(exits);
    algorithm_loop |= callback && counter_update && !exits.empty();
  }
  return expect(algorithm_loop,
                "genuine runtime algorithm loop retains callback and counter update") && ok;
}

// A value encoded and decoded once per round. A bit of a rolling key picks how
// it is encoded, which slot holds it, and the next key. `wrong` breaks one
// decoder.
std::string rollingKeyRounds(unsigned rounds, bool wrong) {
  std::string ir = "declare i32 @llvm.fshl.i32(i32, i32, i32)\n"
                   "define i32 @lifted(ptr %state, ptr %memory) {\n"
                   "entry:\n"
                   "  %bp = getelementptr i64, ptr %state, i64 1\n"
                   "  %a64 = load i64, ptr %state\n"
                   "  %b64 = load i64, ptr %bp\n"
                   "  %v0 = trunc i64 %a64 to i32\n"
                   "  %k0 = trunc i64 %b64 to i32\n"
                   "  br label %r0\n";
  for (unsigned round = 0; round < rounds; ++round) {
    const std::string n = std::to_string(round);
    const std::string next = std::to_string(round + 1);
    const std::string bit = std::to_string((round * 7 + 3) % 32);
    const std::string undo = std::to_string(wrong && round == rounds / 2 ? 12 : 11);
    ir += "r" + n + ":\n"
          "  %masked" + n + " = and i32 %k" + n + ", " +
              std::to_string(1U << ((round * 7 + 3) % 32)) + "\n"
          "  %zero" + n + " = icmp eq i32 %masked" + n + ", 0\n"
          "  br i1 %zero" + n + ", label %xor" + n + ", label %sub" + n + "\n"
          "xor" + n + ":\n"
          "  %ex" + n + " = xor i32 %v" + n + ", %k" + n + "\n"
          "  %kx0" + n + " = call i32 @llvm.fshl.i32(i32 %k" + n + ", i32 %k" + n + ", i32 5)\n"
          "  %kx" + n + " = add i32 %kx0" + n + ", 1251513834\n"
          "  br label %encoded" + n + "\n"
          "sub" + n + ":\n"
          "  %es0" + n + " = sub i32 %v" + n + ", %k" + n + "\n"
          "  %es" + n + " = call i32 @llvm.fshl.i32(i32 %es0" + n + ", i32 %es0" + n +
              ", i32 11)\n"
          "  %ks" + n + " = xor i32 %k" + n + ", 403137983\n"
          "  br label %encoded" + n + "\n"
          "encoded" + n + ":\n"
          "  %slot0" + n + " = phi i32 [ %ex" + n + ", %xor" + n + " ], [ %k" + n + ", %sub" + n +
              " ]\n"
          "  %slot8" + n + " = phi i32 [ 77, %xor" + n + " ], [ %es" + n + ", %sub" + n + " ]\n"
          "  %index" + n + " = phi i32 [ 0, %xor" + n + " ], [ 8, %sub" + n + " ]\n"
          "  %k" + next + " = phi i32 [ %kx" + n + ", %xor" + n + " ], [ %ks" + n + ", %sub" + n +
              " ]\n"
          "  %low" + n + " = icmp eq i32 %index" + n + ", 0\n"
          "  %read" + n + " = select i1 %low" + n + ", i32 %slot0" + n + ", i32 %slot8" + n + "\n"
          "  %shifted" + n + " = lshr i32 %k" + n + ", " + bit + "\n"
          "  %rotated" + n + " = trunc i32 %shifted" + n + " to i1\n"
          "  %dx" + n + " = xor i32 %read" + n + ", %k" + n + "\n"
          "  %ds0" + n + " = call i32 @llvm.fshl.i32(i32 %read" + n + ", i32 %read" + n +
              ", i32 " + std::to_string(32 - std::stoi(undo)) + ")\n"
          "  %ds" + n + " = add i32 %ds0" + n + ", %k" + n + "\n"
          "  %v" + next + " = select i1 %rotated" + n + ", i32 %ds" + n + ", i32 %dx" + n + "\n"
          "  br label %r" + next + "\n";
  }
  const std::string last = std::to_string(rounds);
  return ir + "r" + last + ":\n"
              "  %r = add i32 %v" + last + ", 1\n"
              "  %wide = zext i32 %r to i64\n"
              "  store i64 %wide, ptr %state\n"
              "  ret i32 1\n}\n";
}

bool testStaticProvenEqualValues() {
  constexpr const char* static_mode =
      "!mergen.options = !{!0}\n"
      "!0 = !{i8 1, i8 0, i16 -1, i1 true, i1 true, i1 true, i1 true, i1 false, i1 false}\n";
  // 2a + c, XORed with a constant and decoded with arithmetic. Off by one bit in
  // the mask, bit 1 of the result depends on `a` in another way.
  const auto masked = [](const std::string& mask) {
    return "define i32 @lifted(ptr %state, ptr %memory) {\n"
           "  %a = load i64, ptr %state\n"
           "  %a2 = shl i64 %a, 1\n"
           "  %s = add i64 %a2, -1557362173\n"
           "  %x = xor i64 %s, -121619667\n"
           "  %x2 = shl i64 %x, 1\n"
           "  %m = and i64 %x2, " + mask + "\n"
           "  %d = sub i64 %x, %m\n"
           "  %r = add i64 %d, 1435742506\n"
           "  store i64 %r, ptr %state\n"
           "  ret i32 1\n}\n";
  };
  // The low half of a & b, XORed with a doubled key in two ways. Only the bits
  // below 32 cancel, and a & b is there with 32 and with 64 bits.
  const std::string low_half = [] {
    return "declare i32 @llvm.fshl.i32(i32, i32, i32)\n"
           "define i32 @lifted(ptr %state, ptr %memory) {\n"
           "  %bp = getelementptr i64, ptr %state, i64 1\n"
           "  %a = load i64, ptr %state\n"
           "  %b = load i64, ptr %bp\n"
           "  %x = and i64 %a, %b\n"
           "  %low = and i64 %x, 4294967295\n"
           "  %narrow = trunc i64 %x to i32\n"
           "  %turned = call i32 @llvm.fshl.i32(i32 %narrow, i32 %narrow, i32 5)\n"
           "  %k = zext i32 %turned to i64\n"
           "  %kk = mul i64 %k, 4294967297\n"
           "  %both = and i64 %k, %x\n"
           "  %sum = add i64 %low, %kk\n"
           "  %twice = shl i64 %both, 1\n"
           "  %mixed = sub i64 %sum, %twice\n"
           "  %y = xor i64 %mixed, %kk\n"
           "  %r = and i64 %y, 4294967295\n"
           "  store i64 %r, ptr %state\n"
           "  store i64 %low, ptr %bp\n"
           "  ret i32 1\n}\n";
  }();
  // The same rounds on the low half of a sum that keeps its carry.
  const std::string wide_sum = [] {
    std::string ir = rollingKeyRounds(12, false);
    const auto replace = [&](const std::string& from, const std::string& to) {
      ir.replace(ir.find(from), from.size(), to);
    };
    replace("  %v0 = trunc i64 %a64 to i32\n",
            "  %wide_a = zext i64 %a64 to i65\n"
            "  %wide_b = zext i64 %b64 to i65\n"
            "  %sum65 = add i65 %wide_a, %wide_b\n"
            "  %carry65 = lshr i65 %sum65, 64\n"
            "  %carry = trunc i65 %carry65 to i64\n"
            "  %v0 = trunc i65 %sum65 to i32\n");
    replace("  store i64 %wide, ptr %state\n",
            "  store i64 %wide, ptr %state\n  store i64 %carry, ptr %bp\n");
    return ir;
  }();
  // Only the complement of the difference fits in few bits, while the lowest
  // bit is the same for both.
  const std::string lowest_bit =
      "declare i32 @llvm.fshl.i32(i32, i32, i32)\n"
      "define i32 @lifted(ptr %state, ptr %memory) {\n"
      "entry:\n"
      "  %bp = getelementptr i64, ptr %state, i64 1\n"
      "  %a64 = load i64, ptr %state\n"
      "  %b64 = load i64, ptr %bp\n"
      "  %a = trunc i64 %a64 to i32\n"
      "  %b = trunc i64 %b64 to i32\n"
      "  %difference = sub i32 %a, %b\n"
      "  %x = add i32 %difference, -1902069150\n"
      "  %wide = and i32 %x, 6898255\n"
      "  %narrow = and i32 %x, 168352\n"
      "  %rest = sub i32 %wide, %narrow\n"
      "  %y = add i32 %rest, -6898255\n"
      "  %t = call i32 @llvm.fshl.i32(i32 %y, i32 %y, i32 7)\n"
      "  %bit = and i32 %t, 128\n"
      "  %y64 = zext i32 %y to i64\n"
      "  %bit64 = zext i32 %bit to i64\n"
      "  store i64 %y64, ptr %state\n"
      "  store i64 %bit64, ptr %bp\n"
      "  ret i32 1\n"
      "}\n";
  // Two rounds of a key that starts as one of two constants and mixes in a few
  // low bits. Their carries never get to the bit that picks the next round.
  const auto small_operand = [](const std::string& mask) {
    return "declare i32 @llvm.fshl.i32(i32, i32, i32)\n"
           "define i32 @lifted(ptr %state, ptr %memory) {\n"
           "entry:\n"
           "  %bp = getelementptr i64, ptr %state, i64 1\n"
           "  %a = load i64, ptr %state\n"
           "  %b = load i64, ptr %bp\n"
           "  %bit = and i64 %a, 8\n"
           "  %low = icmp eq i64 %bit, 0\n"
           "  %k = select i1 %low, i32 511593825, i32 -1927935857\n"
           "  %x64 = and i64 %b, " + mask + "\n"
           "  %x = trunc i64 %x64 to i32\n"
           "  %mixed = xor i32 %k, %x\n"
           "  %tested = and i32 %mixed, 8\n"
           "  %zero = icmp eq i32 %tested, 0\n"
           "  br i1 %zero, label %turn, label %add\n"
           "add:\n"
           "  %sum = add i32 %k, %x\n"
           "  %undone = xor i32 %sum, %x\n"
           "  %turned = call i32 @llvm.fshl.i32(i32 %undone, i32 %undone, i32 21)\n"
           "  %next0 = xor i32 %turned, 825913007\n"
           "  br label %join\n"
           "turn:\n"
           "  %other = call i32 @llvm.fshl.i32(i32 %k, i32 %k, i32 7)\n"
           "  %next1 = add i32 %other, -625304208\n"
           "  br label %join\n"
           "join:\n"
           "  %next = phi i32 [ %next0, %add ], [ %next1, %turn ]\n"
           "  %again = xor i32 %next, %x\n"
           "  %picked = and i32 %again, 8\n"
           "  %r = zext i32 %picked to i64\n"
           "  store i64 %r, ptr %state\n"
           "  ret i32 1\n}\n";
  };
  struct Case {
    const char* name;
    std::string ir;
    bool proven;
    unsigned size; // What is left when everything cancels.
  };
  const std::array cases{
      Case{"rolling key", rollingKeyRounds(12, false), true, 6},
      Case{"rolling key with a wrong decoder", rollingKeyRounds(12, true), false, 6},
      Case{"masked XOR", masked("-243239336"), true, 4},
      Case{"masked XOR with a wrong mask", masked("-243239340"), false, 4},
      Case{"low half", low_half, true, 8},
      Case{"rolling key on a 65-bit sum", wide_sum, true, 14},
      Case{"key with a small operand", small_operand("31"), true, 2},
      Case{"key with a wide operand", small_operand("65535"), false, 2},
      Case{"lowest bit of a masked difference", lowest_bit, true, 18}};
  bool ok = true;
  for (const Case& test : cases) {
    auto optimized = mergen::v2::IrEmitter{}.optimize(test.ir + static_mode, Va{kEntryVa});
    if (!expect(static_cast<bool>(optimized), std::string(test.name) + " optimizes")) {
      return false;
    }
    ok &= expect((optimized.value().instruction_count <= test.size) == test.proven,
                 std::string(test.name) + " leaves " +
                     std::to_string(optimized.value().instruction_count) + " instructions");
    std::string error;
    auto before = compile(test.ir, error);
    auto after = compile(optimized.value().ir, error);
    if (!expect(before && after, std::string(test.name) + " compiles: " + error)) {
      return false;
    }
    std::uint64_t seed = 0x9e3779b97f4a7c15ULL;
    for (unsigned index = 0; index < 2048; ++index) {
      GuestCpuStateV1 expected{};
      for (unsigned gpr = 0; gpr < 2; ++gpr) {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        expected.gpr[gpr] = index % 4 == 0 ? seed % 9 : seed;
      }
      GuestCpuStateV1 actual = expected;
      if (!expect(before->function(&expected, nullptr) == after->function(&actual, nullptr) &&
                      std::memcmp(&actual, &expected, sizeof(actual)) == 0,
                  std::string(test.name) + " keeps its result")) {
        return false;
      }
    }
  }
  return ok;
}

bool testFiniteDispatcherThreading() {
  // Distributed decisions, a PHI-only latch, cast-of-select transitions,
  // self-carried data and simultaneous x/y copies exercise SSA edge repair.
  const std::string raw = R"(
declare i64 @llvm.ctpop.i64(i64)
define i32 @lifted(ptr %state, ptr %memory) {
entry:
  %count.ptr = getelementptr i64, ptr %state, i64 1
  %limit = load i64, ptr %count.ptr
  %x.initial = load i64, ptr %state
  %y.ptr = getelementptr i64, ptr %state, i64 2
  %y.initial = load i64, ptr %y.ptr
  %held.ptr = getelementptr i64, ptr %state, i64 8
  %held.initial = load i64, ptr %held.ptr
  %flags.ptr = getelementptr i8, ptr %state, i64 136
  %rip.ptr = getelementptr i8, ptr %state, i64 128
  %context = load ptr, ptr %memory
  %read.ptr = getelementptr i8, ptr %memory, i64 8
  %read = load ptr, ptr %read.ptr
  %write.ptr = getelementptr i8, ptr %memory, i64 16
  %write = load ptr, ptr %write.ptr
  %scratch = alloca i64
  br label %header
header:
  %selector = phi i32 [11, %entry], [%selector.be, %latch]
  %mirror = phi i33 [4294967307, %entry], [%mirror.be, %latch]
  %counter = phi i64 [0, %entry], [%counter.be, %latch]
  %x = phi i64 [%x.initial, %entry], [%x.be, %latch]
  %y = phi i64 [%y.initial, %entry], [%y.be, %latch]
  %held = phi i64 [%held.initial, %entry], [%held.be, %latch]
  %last = phi i64 [0, %entry], [%last.be, %latch]
  %wide = zext i33 %mirror to i64
  %parity = call i64 @llvm.ctpop.i64(i64 %wide)
  %mixed = xor i64 %wide, %x
  %mixed.y = xor i64 %mixed, %y
  %mixed.counter = xor i64 %mixed.y, %counter
  %flags = xor i64 %mixed.counter, %parity
  %low = icmp ult i32 %selector, 47
  br i1 %low, label %low.tree, label %high.tree
low.tree:
  %is.test = icmp eq i32 %selector, 11
  br i1 %is.test, label %test, label %low.switch
low.switch:
  switch i32 %selector, label %invalid [i32 29, label %body]
high.tree:
  switch i32 %selector, label %invalid [
    i32 47, label %left
    i32 83, label %done
    i32 101, label %right
  ]
test:
  %more = icmp ult i64 %counter, %limit
  %test.wide = select i1 %more, i64 29, i64 83
  %test.state = trunc i64 %test.wide to i32
  %test.mirror = select i1 %more, i64 4294967325, i64 4294967379
  %test.mirror.narrow = trunc i64 %test.mirror to i33
  br label %latch
body:
  store i64 %x, ptr %state
  store i64 %y, ptr %y.ptr
  store i64 %held, ptr %held.ptr
  store i64 %flags, ptr %flags.ptr
  store i64 4096, ptr %rip.ptr
  %read.status = call i32 %read(ptr %context, i64 32768, i32 8, ptr %scratch)
  %read.ok = icmp eq i32 %read.status, 0
  br i1 %read.ok, label %write.body, label %fault
write.body:
  %observed = load i64, ptr %scratch
  %written = xor i64 %observed, %x
  %write.status = call i32 %write(ptr %context, i64 64768, i32 8, i64 %written)
  %write.ok = icmp eq i32 %write.status, 0
  br i1 %write.ok, label %route, label %fault
route:
  %bit = and i64 %observed, 1
  %choose = icmp eq i64 %bit, 0
  %route.wide = select i1 %choose, i64 47, i64 101
  %route.state = trunc i64 %route.wide to i32
  %route.mirror = select i1 %choose, i64 4294967343, i64 101
  %route.mirror.narrow = trunc i64 %route.mirror to i33
  br label %latch
left:
  %left.x = add i64 %y, %last
  %left.counter = add i64 %counter, 1
  br label %latch
right:
  %shifted = shl i64 %x, 1
  %right.x = xor i64 %shifted, %last
  %right.counter = add i64 %counter, 1
  br label %latch
latch:
  %selector.be = phi i32 [%test.state, %test], [%route.state, %route], [11, %left], [11, %right]
  %mirror.be = phi i33 [%test.mirror.narrow, %test], [%route.mirror.narrow, %route], [4294967307, %left], [11, %right]
  %counter.be = phi i64 [%counter, %test], [%counter, %route], [%left.counter, %left], [%right.counter, %right]
  %x.be = phi i64 [%x, %test], [%x, %route], [%left.x, %left], [%right.x, %right]
  %y.be = phi i64 [%y, %test], [%y, %route], [%x, %left], [%y, %right]
  %held.be = phi i64 [%held, %test], [%held, %route], [%held, %left], [%y, %right]
  %last.be = phi i64 [%last, %test], [%observed, %route], [%last, %left], [%last, %right]
  br label %header
done:
  store i64 %x, ptr %state
  store i64 %y, ptr %y.ptr
  store i64 %counter, ptr %count.ptr
  store i64 %held, ptr %held.ptr
  store i64 %flags, ptr %flags.ptr
  store i64 8192, ptr %rip.ptr
  ret i32 1
fault:
  ret i32 2
invalid:
  store i64 12288, ptr %rip.ptr
  ret i32 11
}
)";
  std::string optimized;
  auto variants = compileDispatcherVariants(raw, optimized);
  if (!variants) {
    return false;
  }
  bool ok = expectRecoveredDispatcherStructure(optimized);
  // Every runtime input reuses the same three compiled modules.
  for (const std::uint64_t count : {0ULL, 1ULL, 2ULL, 7ULL, 4097ULL}) {
    for (const std::uint64_t seed : {0ULL, 0x8000000000000001ULL}) {
      for (const unsigned fault : {0u, 1u, 2u, 3u, 4u}) {
        if (fault != 0 && count < 2) {
          continue;
        }
        GuestCpuStateV1 baseline_state{};
        DispatcherMemory baseline_memory;
        std::uint32_t baseline_exit = 0;
        for (std::size_t index = 0; index < variants->size(); ++index) {
          auto state = runtimeLoopState(count, kStackBase);
          state.gpr[0] = seed;
          DispatcherMemory memory;
          memory.state = &state;
          for (std::uint64_t iteration = 0; iteration < count; ++iteration) {
            memory.polls.push_back((iteration * 13 + seed) ^ (iteration >> 1));
          }
          memory.fail_read = fault == 1 ? 1 : fault == 3 ? 2 : 0;
          memory.fail_write = fault == 2 ? 1 : fault == 4 ? 2 : 0;
          const GuestMemoryV1 callbacks{&memory, &readDispatcherMemory, &writeDispatcherMemory};
          const auto exit = (*variants)[index].function(&state, &callbacks);
          const auto context = " [variant=" + std::to_string(index) +
                               ", count=" + std::to_string(count) +
                               ", seed=" + std::to_string(seed) +
                               ", fault=" + std::to_string(fault) + "]";
          const auto completed = fault == 0 ? count : fault <= 2 ? 0 : 1;
          std::vector<char> events;
          for (std::uint64_t iteration = 0; iteration < completed; ++iteration) {
            events.insert(events.end(), {'r', 'w'});
          }
          if (fault != 0) {
            events.push_back('r');
            if (fault % 2 == 0) {
              events.push_back('w');
            }
          }
          ok &= expect(exit == static_cast<unsigned>(fault == 0 ? LiftExitCode::ReturnPending
                                                               : LiftExitCode::MemoryFault) &&
                           state.rip == (fault == 0 ? 8192 : 4096) &&
                           memory.events == events &&
                           (fault != 0 || state.gpr[1] == count),
                       "routing retains runtime loop count and once-only ordered callbacks" + context);
          if (index == 0) {
            baseline_state = state;
            baseline_memory = std::move(memory);
            baseline_exit = exit;
          } else {
            ok &= expect(exit == baseline_exit &&
                             std::memcmp(&state, &baseline_state, sizeof(state)) == 0 &&
                             sameDispatcherObservations(memory, baseline_memory),
                         "raw/O2/recovered full state, flags, memory and fault prefix agree" + context);
          }
        }
      }
    }
  }
  return ok;
}

bool testDispatcherPhiOnlyLatchNormalization() {
  // A pure known-state decision reaches an unconditional PHI-only latch.
  // Normalizing that latch must not leave a route pointing at a deleted block.
  const std::string raw = R"(
define i32 @lifted(ptr %state, ptr %memory) {
entry:
  %initial = load i64, ptr %state
  %count.ptr = getelementptr i64, ptr %state, i64 1
  %limit = load i64, ptr %count.ptr
  %selector.ptr = getelementptr i64, ptr %state, i64 2
  %flags.ptr = getelementptr i8, ptr %state, i64 136
  %rip.ptr = getelementptr i8, ptr %state, i64 128
  br label %header
header:
  %selector = phi i32 [11, %entry], [%next.selector, %latch]
  %counter = phi i64 [0, %entry], [%next.counter, %latch]
  %value = phi i64 [%initial, %entry], [%next.value, %latch]
  %wide = zext i32 %selector to i64
  %counter.flags = xor i64 %wide, %counter
  %flags = xor i64 %counter.flags, %value
  switch i32 %selector, label %invalid [
    i32 11, label %test
    i32 22, label %update
    i32 33, label %done
  ]
test:
  %more = icmp ult i64 %counter, %limit
  br i1 %more, label %continue, label %finish
continue:
  br label %latch
finish:
  br label %latch
update:
  %shift.left = shl i64 %value, 7
  %shift.right = lshr i64 %value, 57
  %rotated = or i64 %shift.left, %shift.right
  %salt = add i64 %counter, 2654435769
  %updated = xor i64 %rotated, %salt
  %increment = add i64 %counter, 1
  %known.update = icmp eq i32 %selector, 22
  br i1 %known.update, label %latch, label %invalid
latch:
  %next.selector = phi i32 [22, %continue], [33, %finish], [11, %update]
  %next.counter = phi i64 [%counter, %continue], [%counter, %finish], [%increment, %update]
  %next.value = phi i64 [%value, %continue], [%value, %finish], [%updated, %update]
  br label %header, !llvm.loop !0
done:
  store i64 %value, ptr %state
  store i64 %counter, ptr %count.ptr
  store i64 %wide, ptr %selector.ptr
  store i64 %flags, ptr %flags.ptr
  store i64 28672, ptr %rip.ptr
  ret i32 1
invalid:
  ret i32 11
}
!0 = distinct !{!0, !1}
!1 = !{!"llvm.loop.unroll.disable"}
)";
  std::string optimized;
  auto variants = compileDispatcherVariants(raw, optimized);
  if (!variants) {
    return false;
  }
  bool ok = true;
  for (const std::uint64_t count : {0ULL, 1ULL, 3ULL, 257ULL, 4097ULL}) {
    for (const std::uint64_t input : {0ULL, ~0ULL, 0x8000000000000001ULL}) {
      auto initial = runtimeLoopState(count, kStackBase);
      initial.gpr[0] = input;
      auto expected = initial;
      auto value = input;
      for (std::uint64_t counter = 0; counter < count; ++counter) {
        value = std::rotl(value, 7) ^ (counter + 2654435769ULL);
      }
      expected.gpr[0] = value;
      expected.gpr[1] = count;
      expected.gpr[2] = 33;
      expected.rflags = 33 ^ count ^ value;
      expected.rip = 28672;
      for (std::size_t index = 0; index < variants->size(); ++index) {
        auto state = initial;
        const GuestMemoryV1 memory{};
        const auto exit = (*variants)[index].function(&state, &memory);
        ok &= expect(exit == static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                         std::memcmp(&state, &expected, sizeof(state)) == 0,
                     "PHI-only latch normalization preserves raw/O2/recovered full state"
                     " [variant=" + std::to_string(index) +
                         ", count=" + std::to_string(count) +
                         ", input=" + std::to_string(input) + "]");
      }
    }
  }
  return ok;
}

bool testDispatcherLaterBlockSimultaneousPhis() {
  // H -> A -> B reaches a second PHI batch, not H's entry batch. B's
  // a<-b,b<-a swap must resolve both operands before publishing either map.
  // Callback-driven H iterations and disabled loop unrolling retain the
  // nested-loop workload without relying on an incidental optimized layout.
  const std::string raw = R"(
define i32 @lifted(ptr %state, ptr %memory) {
entry:
  %x.initial = load i64, ptr %state
  %y.ptr = getelementptr i64, ptr %state, i64 2
  %y.initial = load i64, ptr %y.ptr
  %flags.ptr = getelementptr i8, ptr %state, i64 136
  %rip.ptr = getelementptr i8, ptr %state, i64 128
  %context = load ptr, ptr %memory
  %read.ptr = getelementptr i8, ptr %memory, i64 8
  %read = load ptr, ptr %read.ptr
  %scratch = alloca i64
  br label %B
B:
  %a = phi i64 [%x.initial, %entry], [%b, %A]
  %b = phi i64 [%y.initial, %entry], [%a, %A]
  %phase = phi i32 [0, %entry], [1, %A]
  %first = icmp eq i32 %phase, 0
  br i1 %first, label %H, label %done
H:
  %selector = phi i32 [22, %B], [%next.selector, %route]
  %counter = phi i64 [0, %B], [%increment, %route]
  switch i32 %selector, label %invalid [
    i32 11, label %A
    i32 22, label %D
    i32 33, label %A
  ]
A:
  %return.to.B = icmp eq i32 %selector, 11
  br i1 %return.to.B, label %B, label %D, !llvm.loop !0
D:
  store i64 %a, ptr %state
  store i64 %b, ptr %y.ptr
  store i64 %counter, ptr %flags.ptr
  store i64 20480, ptr %rip.ptr
  %status = call i32 %read(ptr %context, i64 32768, i32 8, ptr %scratch)
  %success = icmp eq i32 %status, 0
  br i1 %success, label %route, label %fault
route:
  %observed = load i64, ptr %scratch
  %stop = icmp eq i64 %observed, 0
  %bit = and i64 %observed, 1
  %odd = icmp ne i64 %bit, 0
  %continuing = select i1 %odd, i32 22, i32 33
  %next.selector = select i1 %stop, i32 11, i32 %continuing
  %increment = add i64 %counter, 1
  br label %H, !llvm.loop !1
done:
  store i64 %a, ptr %state
  store i64 %b, ptr %y.ptr
  store i64 24576, ptr %rip.ptr
  ret i32 1
fault:
  ret i32 2
invalid:
  ret i32 11
}
!0 = distinct !{!0, !2}
!1 = distinct !{!1, !2}
!2 = !{!"llvm.loop.unroll.disable"}
)";
  std::string optimized;
  auto variants = compileDispatcherVariants(raw, optimized);
  if (!variants) {
    return false;
  }
  bool ok = true;
  for (const auto [left, right] : {
           std::pair{0ULL, 1ULL},
           std::pair{0x1122334455667788ULL, 0x8877665544332211ULL},
           std::pair{~0ULL, 0x8000000000000000ULL}}) {
    for (const std::uint64_t count : {1ULL, 2ULL, 5ULL, 33ULL}) {
      GuestCpuStateV1 baseline_state{};
      DispatcherMemory baseline_memory;
      std::uint32_t baseline_exit = 0;
      for (std::size_t index = 0; index < variants->size(); ++index) {
        auto state = runtimeLoopState(count, kStackBase);
        state.gpr[0] = left;
        state.gpr[2] = right;
        auto expected = state;
        expected.gpr[0] = right;
        expected.gpr[2] = left;
        expected.rflags = count - 1;
        expected.rip = 24576;
        DispatcherMemory memory;
        memory.state = &state;
        for (std::uint64_t iteration = 1; iteration < count; ++iteration) {
          memory.polls.push_back((iteration & 1) == 0 ? 1 : 2);
        }
        memory.polls.push_back(0);
        const GuestMemoryV1 callbacks{&memory, &readDispatcherMemory, &writeDispatcherMemory};
        const auto exit = (*variants)[index].function(&state, &callbacks);
        const auto context = " [variant=" + std::to_string(index) +
                             ", left=" + std::to_string(left) +
                             ", right=" + std::to_string(right) +
                             ", count=" + std::to_string(count) + "]";
        ok &= expect(exit == static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                         state.gpr[0] == right && state.gpr[2] == left &&
                         std::memcmp(&state, &expected, sizeof(state)) == 0 &&
                         memory.events == std::vector<char>(count, 'r') &&
                         memory.reads == count && memory.writes == 0,
                     "later routing-block PHIs swap simultaneously and preserve full state" + context);
        if (index == 0) {
          baseline_state = state;
          baseline_memory = std::move(memory);
          baseline_exit = exit;
        } else {
          ok &= expect(exit == baseline_exit &&
                           std::memcmp(&state, &baseline_state, sizeof(state)) == 0 &&
                           sameDispatcherObservations(memory, baseline_memory),
                       "later-PHI raw/O2/public optimizer callbacks and outputs agree" + context);
        }
      }
    }
  }
  return ok;
}

bool testUnsupportedDispatcherStateSources() {
  bool ok = true;
  for (unsigned source = 0; source < 3; ++source) {
    // The noinline consumer keeps the runtime argument visible to analysis.
    // Other variants have a volatile-load backedge or an arithmetic recurrence.
    const std::string initial = source == 0 ? "%argument" : "0";
    const std::string next = source == 0 ? "%selector" :
                             source == 1 ? "%loaded" : "%advanced";
    const std::string update = source == 1
        ? "  %loaded = load volatile i32, ptr %state\n"
        : source == 2 ? "  %advanced = add i32 %selector, 1\n" : "";
    const std::string raw = R"(
define i32 @lifted(ptr %state, ptr %memory) {
entry:
  %input = load i32, ptr %state
  %result = call i32 @runtime_dispatch(ptr %state, ptr %memory, i32 %input)
  ret i32 %result
}
define internal i32 @runtime_dispatch(ptr %state, ptr %memory, i32 %argument) noinline {
entry:
  %count.ptr = getelementptr i64, ptr %state, i64 1
  %limit = load i64, ptr %count.ptr
  %result.ptr = getelementptr i64, ptr %state, i64 2
  %flags.ptr = getelementptr i8, ptr %state, i64 136
  %rip.ptr = getelementptr i8, ptr %state, i64 128
  %context = load ptr, ptr %memory
  %write.ptr = getelementptr i8, ptr %memory, i64 16
  %write = load ptr, ptr %write.ptr
  br label %header
header:
  %counter = phi i64 [0, %entry], [%increment, %latch]
  %value = phi i64 [0, %entry], [%new.value, %latch]
  %selector = phi i32 [)" + initial + R"(, %entry], [)" + next + R"(, %latch]
  %more = icmp ult i64 %counter, %limit
  br i1 %more, label %dispatch, label %done
dispatch:
  switch i32 %selector, label %other [
    i32 0, label %zero
    i32 1, label %one
    i32 2, label %two
  ]
zero:
  br label %body
one:
  br label %body
two:
  br label %body
other:
  br label %body
body:
  %tag = phi i64 [13, %zero], [29, %one], [47, %two], [101, %other]
  %new.value = add i64 %value, %tag
  %written = add i64 %tag, %counter
  %wide = zext i32 %selector to i64
  %flags = xor i64 %wide, %counter
  store i64 %new.value, ptr %result.ptr
  store i64 %flags, ptr %flags.ptr
  store i64 12288, ptr %rip.ptr
  %status = call i32 %write(ptr %context, i64 64768, i32 8, i64 %written)
  %success = icmp eq i32 %status, 0
  br i1 %success, label %latch, label %fault
latch:
  %increment = add i64 %counter, 1
)" + update + R"(  br label %header
done:
  store i64 %value, ptr %result.ptr
  store i64 16384, ptr %rip.ptr
  ret i32 1
fault:
  ret i32 2
}
)";
    std::string optimized;
    auto variants = compileDispatcherVariants(raw, optimized);
    if (!variants) {
      return false;
    }
    for (const std::uint64_t input : {0ULL, 1ULL, 2ULL, 9ULL, 0xffffffffULL}) {
      for (const std::uint64_t count : {1ULL, 5ULL, 33ULL}) {
        for (const unsigned failure : {0u, 1u, 3u}) {
          if (failure > count) {
            continue;
          }
          GuestCpuStateV1 baseline_state{};
          DispatcherMemory baseline_memory;
          std::uint32_t baseline_exit = 0;
          for (std::size_t index = 0; index < variants->size(); ++index) {
            auto state = runtimeLoopState(count, kStackBase);
            state.gpr[0] = input;
            DispatcherMemory memory;
            memory.state = &state;
            memory.fail_write = failure;
            const GuestMemoryV1 callbacks{&memory, &readDispatcherMemory, &writeDispatcherMemory};
            const auto exit = (*variants)[index].function(&state, &callbacks);
            const auto attempted = failure == 0 ? count : failure;
            std::uint64_t expected_value = 0;
            std::uint64_t expected_flags = 0;
            for (std::uint64_t iteration = 0; iteration < attempted; ++iteration) {
              const auto selector = source == 0 ? input :
                                    source == 1 ? (iteration == 0 ? 0 : input) : iteration;
              const auto tag = selector == 0 ? 13 : selector == 1 ? 29 :
                               selector == 2 ? 47 : 101;
              expected_value += tag;
              expected_flags = selector ^ iteration;
              if (iteration < memory.transactions.size()) {
                ok &= expect(std::get<3>(memory.transactions[iteration]) == tag + iteration,
                             "unsupported selector keeps every case/default write value");
              }
            }
            const auto context = " [source=" + std::to_string(source) +
                                 ", input=" + std::to_string(input) +
                                 ", count=" + std::to_string(count) +
                                 ", failure=" + std::to_string(failure) +
                                 ", variant=" + std::to_string(index) + "]";
            ok &= expect(exit == static_cast<unsigned>(failure == 0 ? LiftExitCode::ReturnPending
                                                                   : LiftExitCode::MemoryFault) &&
                             state.gpr[2] == expected_value && state.rflags == expected_flags &&
                             state.rip == (failure == 0 ? 16384 : 12288) &&
                             memory.transactions.size() == attempted &&
                             memory.events == std::vector<char>(attempted, 'w'),
                         "unproved state retains all arms/default and ordered fault exit" + context);
            if (index == 0) {
              baseline_state = state;
              baseline_memory = std::move(memory);
              baseline_exit = exit;
            } else {
              ok &= expect(exit == baseline_exit &&
                               std::memcmp(&state, &baseline_state, sizeof(state)) == 0 &&
                               sameDispatcherObservations(memory, baseline_memory),
                           "unsupported raw/O2/public optimizer observations agree" + context);
            }
          }
        }
      }
    }
  }
  return ok;
}

bool testRuntimeLoopCarriesCompleteState() {
  const Bytes code = runtimeStateLoop();
  bool ok = true;
  for (unsigned mode = 0; mode < 3; ++mode) {
    LiftRequest request{makePe(code), Va{kEntryVa}, LiftLimits{80, 1000}};
    if (mode != 0) {
      request.options.live = LiveOutputs{1, false, false, false, false};
    }
    if (mode == 2) {
      request.options.memory = MemoryModel::Flat;
    }
    auto lifted = LiftService{}.lift(std::move(request));
    if (!expect(static_cast<bool>(lifted) &&
                    lifted.value().raw_ir.find("runtime.loop.") != std::string::npos,
                "runtime state loop lifts within a fixed budget" +
                    (lifted ? std::string{} : ": " + lifted.error().message))) {
      return false;
    }
    for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
      std::string error;
      auto compiled = compile(*ir, error);
      if (!expect(compiled.has_value(), "runtime state loop compiles: " + error)) {
        return false;
      }
      for (const std::uint64_t count : {0ULL, 1ULL, 5ULL, 100ULL}) {
        LoopMemory memory;
        writeLoopQword(memory.backing.stack.data(), 3);
        const auto address = mode == 2
                                 ? reinterpret_cast<std::uint64_t>(memory.backing.stack.data())
                                 : kStackBase;
        GuestCpuStateV1 state = runtimeLoopState(count, address);
        GuestCpuStateV1 expected = state;
        const GuestMemoryV1 callbacks{&memory, &readLoopMemory, &writeLoopMemory};
        if (mode == 1) {
          memory.observed_state = &state;
          memory.entry_state = state;
        }
        const auto exit = compiled->function(&state, &callbacks);
        const auto sum = 7 + count * 3 + (count == 0 ? 0 : count * (count - 1) / 2);
        expected.gpr[0] = sum;
        if (mode == 0) {
          expected.gpr[1] = 0;
          if (count != 0) {
            expected.gpr[2] = 3 + count;
          }
          expected.gpr[8] = sum;
          expected.rip = kEntryVa + 45;
          expected.rflags = 0x246;
          expected.mxcsr |= count == 0 ? 0 : 0x20;
          writeLoopQword(expected.xmm[0], 1 + count * 2);
          writeLoopQword(expected.xmm[0] + 8, ~std::uint64_t{2} + count * 3);
        }
        ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                         std::memcmp(&state, &expected, sizeof(state)) == 0 &&
                         memory.backing.stackValue(kStackBase) == 3 + count,
                     "loop-carried registers, flags, vectors, MXCSR, memory and immutable fields");
        ok &= expect(!memory.published_early &&
                         memory.reads == (mode == 2 ? 0 : count) &&
                         memory.writes == (mode == 2 ? 0 : count),
                     "private joins preserve non-live entry fields and exact callback effects");
      }
    }
  }
  return ok;
}

bool testRuntimeLoopOrderedMemoryFaults() {
  const Bytes code = runtimeStateLoop();
  auto lifted = LiftService{}.lift(
      LiftRequest{makePe(code), Va{kEntryVa}, LiftLimits{80, 1000}});
  if (!expect(static_cast<bool>(lifted), "faulting runtime loop lifts" +
                                           (lifted ? std::string{} : ": " + lifted.error().message))) {
    return false;
  }
  bool ok = true;
  for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
    std::string error;
    auto compiled = compile(*ir, error);
    if (!expect(compiled.has_value(), "faulting runtime loop compiles: " + error)) {
      return false;
    }
    for (const bool write_fault : {false, true}) {
      LoopMemory memory;
      writeLoopQword(memory.backing.stack.data(), 3);
      memory.fail_read = write_fault ? 0 : 3;
      memory.fail_write = write_fault ? 3 : 0;
      GuestCpuStateV1 state = runtimeLoopState(5, kStackBase);
      GuestCpuStateV1 expected = state;
      expected.gpr[0] = kEntryVa + 12;
      expected.gpr[1] = 3;
      expected.gpr[2] = write_fault ? 6 : 5;
      expected.gpr[8] = write_fault ? 19 : 14;
      expected.rip = kEntryVa + (write_fault ? 26 : 17);
      expected.rflags = 0x206;
      expected.mxcsr |= 0x20;
      writeLoopQword(expected.xmm[0], 5);
      writeLoopQword(expected.xmm[0] + 8, 3);
      const GuestMemoryV1 callbacks{&memory, &readLoopMemory, &writeLoopMemory};
      const auto exit = compiled->function(&state, &callbacks);
      ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                       std::memcmp(&state, &expected, sizeof(state)) == 0 &&
                       memory.backing.stackValue(kStackBase) == 5 &&
                       memory.reads == 3 && memory.writes == (write_fault ? 3 : 2) &&
                       memory.events == (write_fault ? std::vector<char>{'r', 'w', 'r', 'w', 'r', 'w'}
                                                     : std::vector<char>{'r', 'w', 'r', 'w', 'r'}),
                   "joined read/write faults retain exact earlier CPU/vector/memory effects "
                   "and execute no later access");
    }
  }
  return ok;
}

bool testRuntimePollingBranchesAndFaults() {
  Bytes code;
  appendMovRax(code, kEntryVa + 12);
  code.insert(code.end(), {
      0xff, 0xe0,                         // jmp rax
      0x48, 0x8b, 0x16,                   // header (+12): mov rdx,[rsi]
      0x48, 0x39, 0xca, 0x74, 0x0c,       // cmp rdx,rcx; jz equal
      0x48, 0x39, 0xfd, 0x74, 0x0d,       // cmp rbp,rdi; jz cancelled
      0xf3, 0x90, 0x49, 0xff, 0xc0,       // pause; inc r8
      0xeb, 0xec,                         // jmp header
      0xb8, 1, 0, 0, 0, 0xc3,            // equal (+32): mov eax,1; ret
      0xb8, 2, 0, 0, 0, 0xc3});           // cancelled (+38): mov eax,2; ret
  LiftRequest request{makePe(code), Va{kEntryVa}, LiftLimits{60, 1000}};
  auto lifted = LiftService{}.lift(std::move(request));
  if (!expect(static_cast<bool>(lifted), "callback-changing polling loop lifts" +
                                           (lifted ? std::string{} : ": " + lifted.error().message))) {
    return false;
  }
  bool ok = true;
  for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
    std::string error;
    auto compiled = compile(*ir, error);
    if (!expect(compiled.has_value(), "polling loop compiles: " + error)) {
      return false;
    }
    for (unsigned scenario = 0; scenario < 4; ++scenario) {
      LoopMemory memory;
      memory.polls = scenario == 0 ? std::vector<std::uint64_t>{0x55}
                                  : std::vector<std::uint64_t>{0, 3, 0x55};
      memory.fail_read = scenario == 3 ? 3 : 0;
      GuestCpuStateV1 state{};
      state.gpr[1] = 0x55;
      state.gpr[4] = kStackTop;
      state.gpr[5] = 1;
      state.gpr[6] = 0x8000;
      state.gpr[7] = scenario == 2 ? 1 : 2;
      state.rflags = 2;
      state.mxcsr = 0x1f80;
      const GuestMemoryV1 callbacks{&memory, &readLoopMemory, &writeLoopMemory};
      const auto exit = compiled->function(&state, &callbacks);
      if (scenario == 3) {
        ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                         state.rip == kEntryVa + 12 && state.gpr[2] == 3 &&
                         state.gpr[8] == 2 && memory.reads == 3 && memory.next_poll == 2,
                     "joined polling read faults with prior iteration effects, without re-reading");
      } else {
        const auto retries = scenario == 1 ? 2u : 0u;
        ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                         state.rip == kEntryVa + (scenario == 2 ? 43 : 37) &&
                         state.gpr[0] == (scenario == 2 ? 2 : 1) &&
                         state.gpr[8] == retries && memory.reads == retries + 1,
                     "initial/repeated equality and cancellation execute their own branch");
      }
      ok &= expect(memory.writes == 0 && state.gpr[4] == kStackTop,
                   "polling join adds no guest transactions or stack effects");
    }
  }
  return ok;
}

bool testRuntimeLoopCallContextsAndOrderedFaults() {
  Bytes code;
  appendMovRax(code, kEntryVa + 12);
  code.insert(code.end(), {
      0xff, 0xe0,                         // jmp rax
      0x48, 0x8b, 0x0e, 0xe8, 9, 0, 0, 0, // mov rcx,[rsi]; call f
      0x48, 0x8b, 0x0e, 0xe8, 1, 0, 0, 0, // mov rcx,[rsi]; call f
      0xc3,                              // caller RET (+28)
      0x48, 0x85, 0xc9, 0x74, 0x0a,       // f (+29): test rcx,rcx; jz f_ret
      0xe8, 6, 0, 0, 0,                  // call g (+34)
      0x48, 0xff, 0xc9, 0xeb, 0xf1,       // dec rcx; jmp f
      0xc3,                              // f_ret (+44)
      0x49, 0xff, 0xc0, 0xc3});           // g (+45): inc r8; ret (+48)
  LiftRequest request{makePe(code), Va{kEntryVa}, LiftLimits{120, 1000}};
  auto lifted = LiftService{}.lift(std::move(request));
  if (!expect(static_cast<bool>(lifted), "loops within distinct call contexts lift" +
                                           (lifted ? std::string{} : ": " + lifted.error().message))) {
    return false;
  }
  bool ok = true;
  for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
    std::string error;
    auto compiled = compile(*ir, error);
    if (!expect(compiled.has_value(), "call-context loop compiles: " + error)) {
      return false;
    }
    for (unsigned scenario = 0; scenario < 4; ++scenario) {
      LoopMemory memory;
      memory.polls = {3, 2};
      memory.fail_read = scenario == 1 ? 3 : 0;
      memory.fail_write = scenario == 2 ? 3 : 0;
      memory.corrupt_return_read = scenario == 3 ? 5 : 0;
      GuestCpuStateV1 state{};
      state.gpr[4] = kStackTop;
      state.gpr[6] = 0x8000;
      state.rflags = 2;
      state.mxcsr = 0x1f80;
      const GuestMemoryV1 callbacks{&memory, &readLoopMemory, &writeLoopMemory};
      const auto exit = compiled->function(&state, &callbacks);
      if (scenario == 0) {
        ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                         state.rip == kEntryVa + 28 && state.gpr[4] == kStackTop &&
                         state.gpr[1] == 0 && state.gpr[8] == 5 &&
                         memory.reads == 9 && memory.writes == 7,
                     "joined callee loops restore both distinct caller continuations");
      } else if (scenario == 1) {
        ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                         state.rip == kEntryVa + 48 && state.gpr[4] == kStackTop - 16 &&
                         state.gpr[1] == 2 && state.gpr[8] == 2 &&
                         memory.reads == 3 && memory.writes == 3 &&
                         memory.events == std::vector<char>{'r', 'w', 'w', 'r', 'w', 'r'},
                     "joined RET read faults after its callee effects without popping");
      } else if (scenario == 2) {
        ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                         state.rip == kEntryVa + 34 && state.gpr[4] == kStackTop - 8 &&
                         state.gpr[1] == 2 && state.gpr[8] == 1 &&
                         memory.reads == 2 && memory.writes == 3 &&
                         memory.events == std::vector<char>{'r', 'w', 'w', 'r', 'w'},
                     "joined CALL push faults before shadow-frame or callee effects");
      } else {
        ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnTargetPending) &&
                         state.rip == ((kEntryVa + 20) ^ 1) &&
                         state.gpr[4] == kStackTop && state.gpr[8] == 3 &&
                         memory.reads == 5 && memory.writes == 4,
                     "runtime nested RET mismatch consumes exactly one return and hands off");
      }
    }
  }
  return ok;
}

bool testRuntimeRetryAvoidsDuplicatingConcreteInnerLoop() {
  Bytes code;
  appendMovRax(code, kEntryVa + 12);
  code.insert(code.end(), {
      0xff, 0xe0,                         // jmp rax
      0xb9, 64, 0, 0, 0,                  // outer (+12): mov ecx,64
      0x49, 0xff, 0xc0, 0xff, 0xc9,       // inner (+17): inc r8; dec ecx
      0x75, 0xf9,                         // jnz inner
      0x48, 0x8b, 0x16,                   // mov rdx,[rsi]
      0x48, 0x85, 0xd2, 0x74, 0xec,       // test rdx,rdx; jz outer
      0x4c, 0x89, 0xc0, 0xc3});           // mov rax,r8; ret (+35)
  LiftRequest request{makePe(code), Va{kEntryVa}, LiftLimits{420, 3000}};
  auto lifted = LiftService{}.lift(std::move(request));
  if (!expect(static_cast<bool>(lifted), "runtime retries share a concrete inner loop" +
                                           (lifted ? std::string{} : ": " + lifted.error().message))) {
    return false;
  }
  bool ok = true;
  for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
    std::string error;
    auto compiled = compile(*ir, error);
    if (!expect(compiled.has_value(), "nested retry loop compiles: " + error)) {
      return false;
    }
    LoopMemory memory;
    memory.polls = {0, 0, 1};
    GuestCpuStateV1 state{};
    state.gpr[4] = kStackTop;
    state.gpr[6] = 0x8000;
    state.rflags = 2;
    state.mxcsr = 0x1f80;
    const GuestMemoryV1 callbacks{&memory, &readLoopMemory, &writeLoopMemory};
    const auto exit = compiled->function(&state, &callbacks);
    ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                     state.rip == kEntryVa + 35 && state.gpr[0] == 192 &&
                     state.gpr[8] == 192 && state.gpr[1] == 0 && memory.reads == 3,
                 "every runtime retry applies all 64 inner iterations");
  }
  LiftRequest limited{makePe(code), Va{kEntryVa}, LiftLimits{30, 3000}};
  auto exhausted = LiftService{}.lift(std::move(limited));
  ok &= expect(!exhausted &&
                   exhausted.error().code == DiagnosticCode::LiftInstructionLimitExceeded,
               "concrete unrolling still fails closed at its instruction budget");
  Bytes infinite;
  appendMovRax(infinite, kEntryVa + 12);
  infinite.insert(infinite.end(), {0xff, 0xe0, 0xeb, 0xfe});
  auto spinning = LiftService{}.lift(
      LiftRequest{makePe(infinite), Va{kEntryVa}, LiftLimits{8, 100}});
  ok &= expect(!spinning &&
                   spinning.error().code == DiagnosticCode::LiftInstructionLimitExceeded,
               "a pure concrete cycle is not reinterpreted as a successful runtime exit");
  return ok;
}

bool testCountedInnerLoopUnderRuntimeParent() {
  constexpr std::uint32_t count = 4099;
  Bytes code;
  appendMovRax(code, kEntryVa + 12);
  code.insert(code.end(), {
      0xff, 0xe0,
      0x48, 0x8b, 0x16, 0x48, 0x85, 0xd2, // outer (+12): mov rdx,[rsi]; test rdx,rdx
      0x75, 0x17, 0xb9});                 // jnz done; mov ecx,count
  code.insert(code.end(), {
      static_cast<std::uint8_t>(count), static_cast<std::uint8_t>(count >> 8),
      static_cast<std::uint8_t>(count >> 16), static_cast<std::uint8_t>(count >> 24)});
  code.insert(code.end(), {
      0x48, 0x8b, 0x17,                   // inner (+25): mov rdx,[rdi]
      0x49, 0x01, 0xd0, 0x48, 0xff, 0xc2, // add r8,rdx; inc rdx
      0x48, 0x89, 0x17,                   // mov [rdi],rdx (+34)
      0xff, 0xc9, 0x75, 0xf0,             // dec ecx; jnz inner
      0xeb, 0xe1,                         // jmp outer
      0x4c, 0x89, 0xc0, 0xc3});           // done (+43): mov rax,r8; ret (+46)
  bool ok = true;
  for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
    LiftRequest request{makePe(code), Va{kEntryVa}, LiftLimits{100, 2000}};
    request.options.mode = mode;
    auto lifted = LiftService{}.lift(std::move(request));
    if (!expect(static_cast<bool>(lifted) &&
                    lifted.value().raw_ir.find("runtime.loop.") != std::string::npos,
                "counted inner loop joins before reaching runtime outer backedge" +
                    (lifted ? std::string{} : ": " + lifted.error().message))) {
      return false;
    }
    for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
      std::string error;
      auto compiled = compile(*ir, error);
      if (!expect(compiled.has_value(), "counted/runtime nested loops compile: " + error)) {
        return false;
      }
      for (unsigned scenario = 0; scenario < 3; ++scenario) {
        LoopMemory memory;
        memory.polls = {0, 0, 1};
        writeLoopQword(memory.backing.stack.data(), 3);
        memory.fail_read = scenario == 1 ? 4 : 0;
        memory.fail_write = scenario == 2 ? 3 : 0;
        GuestCpuStateV1 state{};
        state.gpr[4] = kStackTop;
        state.gpr[6] = 0x8000;
        state.gpr[7] = kStackBase;
        state.gpr[8] = 7;
        state.rflags = 2;
        state.mxcsr = 0x1f80;
        const GuestMemoryV1 callbacks{&memory, &readLoopMemory, &writeLoopMemory};
        const auto exit = compiled->function(&state, &callbacks);
        if (scenario == 0) {
          constexpr std::uint64_t iterations = 2ULL * count;
          constexpr std::uint64_t sum = 7 + iterations * 3 + iterations * (iterations - 1) / 2;
          ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                           state.rip == kEntryVa + 46 && state.gpr[0] == sum &&
                           state.gpr[1] == 0 && state.gpr[2] == 1 && state.gpr[8] == sum &&
                           state.gpr[4] == kStackTop &&
                           memory.backing.stackValue(kStackBase) == 3 + iterations &&
                           memory.reads == iterations + 3 && memory.writes == iterations &&
                           memory.next_poll == 3,
                       "two runtime retries execute every fixed-count inner iteration "
                       "with exact carried memory/register values");
        } else {
          const bool write_fault = scenario == 2;
          ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                           state.rip == kEntryVa + (write_fault ? 34 : 25) &&
                           state.gpr[1] == count - 2 && state.gpr[2] == (write_fault ? 6 : 5) &&
                           state.gpr[8] == (write_fault ? 19 : 14) &&
                           state.gpr[4] == kStackTop &&
                           memory.backing.stackValue(kStackBase) == 5 &&
                           memory.reads == 4 && memory.writes == (write_fault ? 3 : 2) &&
                           memory.next_poll == 1 &&
                           memory.events == (write_fault
                               ? std::vector<char>{'r', 'r', 'w', 'r', 'w', 'r', 'w'}
                               : std::vector<char>{'r', 'r', 'w', 'r', 'w', 'r'}),
                       "counted inner-loop joins preserve earlier effects and exact fault order");
        }
      }
    }
  }
  return ok;
}

// Writable relative targets and the bytecode pointer are witnesses, not facts:
// the runtime polling/header and relocation loop must still perform every access.
struct RecoveryFixture {
  static constexpr std::size_t table = 0x180;
  static constexpr unsigned count = 16;
  static constexpr unsigned index = 3;
  static constexpr std::size_t pointer = 0x160;
  static constexpr std::size_t bytecode = 0x170;
  static constexpr std::size_t next_table = 0x150;
  static constexpr std::uint64_t external = 0x7ff012345678ULL;
  Bytes pe;
  std::uint64_t entry = kEntryVa;
  std::size_t poll = 0, loop = 0, add_base = 0, transfer = 0, continuation = 0;

  explicit RecoveryFixture(std::uint64_t address = kEntryVa,
                           bool call = false, bool unknown_store = false)
      : entry(address) {
    Bytes code;
    const auto relative = [&](std::initializer_list<std::uint8_t> opcode,
                              std::size_t destination) {
      code.insert(code.end(), opcode);
      const auto end = code.size() + 4;
      code.resize(end);
      writeU32(code, end - 4, static_cast<std::uint32_t>(destination - end));
    };
    appendMovRax(code, entry + 12);
    code.insert(code.end(), {0xff, 0xe0,
                            0x48, 0xc7, 0x44, 0x24, 0xf8, index, 0, 0, 0});
    appendMovRax(code, entry - kSectionRva);
    code.insert(code.end(), {0x48, 0x89, 0x44, 0x24, 0xf0});
    appendMovRax(code, entry + bytecode);
    relative({0x48, 0x89, 0x05}, pointer); // Guest store; original pointer bytes are zero.
    poll = code.size();
    code.insert(code.end(), {0x48, 0x8b, 0x16, 0x48, 0x85, 0xd2, 0x74});
    code.push_back(static_cast<std::uint8_t>(poll - (code.size() + 1)));
    code.insert(code.end(), {0x48, 0x8b, 0x4c, 0x24, 0xf0}); // rcx=[rsp-16]
    relative({0x48, 0x8d, 0x1d}, table);
    code.insert(code.end(), {0xba, count, 0, 0, 0});
    loop = code.size();
    code.insert(code.end(), {0x48, 0x81, 0x03, 0x34, 0x12, 0, 0}); // [rbx]+=magic
    add_base = code.size();
    code.insert(code.end(), {0x48, 0x01, 0x0b,                   // [rbx]+=rcx
                            0x48, 0x81, 0x2b, 0x34, 0x12, 0, 0,
                            0x48, 0x83, 0xc3, 8, 0xff, 0xca, 0x75});
    code.push_back(static_cast<std::uint8_t>(loop - (code.size() + 1)));
    relative({0x48, 0x8d, 0x1d}, table);
    code.insert(code.end(), {0x48, 0x8b, 0x44, 0x24, 0xf8});
    if (unknown_store) {
      code.insert(code.end(), {0x4c, 0x89, 0x07}); // [rdi]=r8, possibly aliases table.
    }
    transfer = code.size();
    code.insert(code.end(), {0xff, static_cast<std::uint8_t>(call ? 0x14 : 0x24), 0xc3});
    continuation = code.size();
    if (call) {
      code.insert(code.end(), {0x83, 0xc0, 5, 0xc3});
    }
    for (const std::size_t handler : {0xc0u, 0xe0u}) {
      code.resize(handler, 0x90);
      code.insert(code.end(), {0x41, 0xb9,
                              static_cast<std::uint8_t>(handler == 0xc0 ? 11 : 22),
                              0, 0, 0}); // Distinguishes which actual handler ran.
      relative({0x48, 0x8b, 0x35}, pointer);
      code.insert(code.end(), {0x0f, 0xb7, 0x06}); // word fetched through guest-stored pointer
      relative({0x48, 0x8d, 0x1d}, next_table);
      code.insert(code.end(), {0xff, 0x24, 0xc3}); // Recursive dispatch, not a direct RET.
    }
    code.resize(0x140, 0x90);
    code.insert(code.end(), {0xb8, 42, 0, 0, 0, 0xc3});
    code.resize(kSectionRawSize, 0);
    writeU64(code, next_table, entry + 0x140);
    writeU64(code, next_table + 8, external);
    writeU16(code, bytecode + 2, 1);
    for (unsigned slot = 0; slot < count; ++slot) {
      writeU64(code, table + slot * 8, kSectionRva + (slot % 2 == 0 ? 0xc0 : 0xe0));
    }
    pe = makePe(code);
    writeU64(pe, kOptionalHeaderOffset + 24, entry - kSectionRva);
    writeU32(pe, 0x1ac, 0xe0000020);
  }
};

struct RecoveryMemory {
  LoopMemory memory;
  const RecoveryFixture* fixture = nullptr;
  unsigned mutation = 0;
  std::uint64_t top = kStackTop;
  std::uint32_t target_reads = 0, calls = 0, pushes = 0;
  bool fail_target = false, decline = false, valid_frame = true;
  std::vector<std::pair<char, std::uint64_t>> accesses;

  void store(std::uint64_t address, std::uint64_t value) {
    if (memory.backing.inStack(address, 8)) {
      writeLoopQword(memory.backing.stack.data() + address - kStackBase, value);
    } else {
      writeU64(memory.backing.image.image,
               kSectionRawOffset + static_cast<std::size_t>(address - fixture->entry), value);
    }
  }

  std::uint64_t qword(std::uint64_t address) {
    std::uint64_t value = 0;
    readFlat(&memory.backing, address, 8, &value);
    return value;
  }
};

std::uint32_t readRecovery(void* context, std::uint64_t address, std::uint32_t size,
                           std::uint64_t* value) {
  auto& memory = *static_cast<RecoveryMemory*>(context);
  const auto& fixture = *memory.fixture;
  memory.accesses.emplace_back('r', address);
  if (memory.memory.writes >= 3 + RecoveryFixture::count * 3 &&
      address >= fixture.entry + RecoveryFixture::table &&
      address < fixture.entry + RecoveryFixture::table + RecoveryFixture::count * 8) {
    ++memory.target_reads;
    if (memory.fail_target) {
      ++memory.memory.reads;
      memory.memory.events.push_back('r');
      return 1;
    }
  }
  const auto status = readLoopMemory(&memory.memory, address, size, value);
  if (status == 0 && address == 0x8000 && *value != 0) {
    const auto selected = fixture.entry + RecoveryFixture::table + RecoveryFixture::index * 8;
    const auto base = fixture.entry - kSectionRva;
    switch (memory.mutation) {
    case 1: memory.store(selected, memory.qword(selected) + 1); break;
    case 2: memory.store(selected, memory.qword(selected) + base); break;
    case 3: memory.store(selected, memory.qword(selected) + 2 * base); break;
    case 4: memory.store(memory.top - 16, base + 16); break;
    case 5: memory.store(memory.top - 8, 2); break;
    case 6:
      memory.store(fixture.entry + RecoveryFixture::pointer,
                   fixture.entry + RecoveryFixture::bytecode + 2);
      break;
    case 7: memory.store(selected, RecoveryFixture::external - base); break;
    default: break;
    }
  }
  return status;
}

std::uint32_t writeRecovery(void* context, std::uint64_t address, std::uint32_t size,
                            std::uint64_t value) {
  auto& memory = *static_cast<RecoveryMemory*>(context);
  memory.accesses.emplace_back('w', address);
  if (address == memory.top - 8 && value == memory.fixture->entry + memory.fixture->continuation) {
    ++memory.pushes;
  }
  return writeLoopMemory(&memory.memory, address, size, value);
}

std::uint32_t hostRecovery(void* context, GuestCpuStateV1* frame) {
  auto& memory = *static_cast<RecoveryMemory*>(context);
  ++memory.calls;
  memory.valid_frame &= frame->rip == RecoveryFixture::external &&
                        frame->gpr[4] == memory.top - 8 &&
                        memory.qword(frame->gpr[4]) ==
                            memory.fixture->entry + memory.fixture->continuation;
  frame->gpr[0] = 70;
  frame->gpr[4] += 8;
  frame->rip = memory.fixture->entry + memory.fixture->continuation;
  return memory.decline ? 7 : static_cast<std::uint32_t>(mergen::v2::GuestHostCallStatus::Completed);
}

bool testRecoveredRelocatedDispatch() {
  const RecoveryFixture fixture;
  bool ok = true;
  for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
    for (const bool recover : {false, true}) {
      LiftRequest request{fixture.pe, Va{fixture.entry}, LiftLimits{100, 2000}};
      request.options.mode = mode;
      request.options.retry_recovery = false;
      request.options.recover_dispatch = recover;
      auto lifted = LiftService{}.lift(std::move(request));
      if (!expect(static_cast<bool>(lifted), "relocated dispatch lifts" +
                      (lifted ? std::string{} : ": " + lifted.error().message))) {
        return false;
      }
      ok &= expectRecoveryMappings(lifted.value());
      const auto& report = lifted.value().recovery;
      ok &= expect(hasRecoveryEvent(report, fixture.entry + fixture.transfer, "handoff",
                                    RecoveryEvidence::Unknown, std::nullopt,
                                    LiftExitCode::IndirectTargetPending),
                   "advisory recovery retains its unknown runtime target fallback");
      const bool guarded_route = std::any_of(
          report.events.begin(), report.events.end(), [&](const auto& event) {
            return event.source == Va{fixture.entry + fixture.transfer} &&
                   event.kind == "indirect_target" && event.target.has_value() &&
                   event.evidence == RecoveryEvidence::RuntimeGuarded;
          });
      ok &= expect(guarded_route == recover,
                   "historical target witnesses are guarded routes, never bounded proof");
      for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
        std::string error;
        auto compiled = compile(*ir, error);
        if (!expect(compiled.has_value(), "relocated dispatch compiles: " + error)) {
          return false;
        }
        for (unsigned scenario = 0; scenario < (recover ? 10u : 2u); ++scenario) {
          RecoveryMemory memory;
          memory.fixture = &fixture;
          memory.memory.backing.image.image = fixture.pe;
          memory.memory.polls = scenario == 1 ? std::vector<std::uint64_t>{0, 0, 1}
                                             : std::vector<std::uint64_t>{1};
          memory.mutation = scenario >= 2 && scenario <= 7 ? scenario - 1 : 0;
          memory.fail_target = scenario == 8;
          memory.memory.fail_write = scenario == 9 ? 5 : 0;
          GuestCpuStateV1 state{};
          state.gpr[4] = memory.top;
          state.gpr[6] = 0x8000;
          state.rflags = 2;
          state.mxcsr = 0x1f80;
          const GuestMemoryV1 callbacks{&memory, &readRecovery, &writeRecovery};
          const auto exit = compiled->function(&state, &callbacks);
          const auto selected = fixture.entry + RecoveryFixture::table +
                                (memory.mutation == 5 ? 2 : RecoveryFixture::index) * 8;
          const auto actual = memory.qword(selected);
          const auto retries = scenario == 1 ? 2u : 0u;
          // Static forwarding of each fresh guest store eliminates the next
          // two reads within a slot; runtime-header facts remain forgotten.
          const auto relocation_reads = RecoveryFixture::count *
                                        (mode == LiftMode::Static ? 1u : 3u);
          const auto context = " [mode=" + std::string(mode == LiftMode::Static ? "static" : "guarded") +
                               ", recover=" + std::to_string(recover) +
                               ", optimized=" + std::to_string(ir == &lifted.value().optimized_ir) +
                               ", scenario=" + std::to_string(scenario) +
                               ", exit=" + std::to_string(exit) +
                               ", reads=" + std::to_string(memory.memory.reads) +
                               ", writes=" + std::to_string(memory.memory.writes) + "]";
          if (scenario == 9) {
            std::vector<std::pair<char, std::uint64_t>> prefix{
                {'w', memory.top - 8}, {'w', memory.top - 16},
                {'w', fixture.entry + RecoveryFixture::pointer},
                {'r', 0x8000}, {'r', memory.top - 16},
                {'r', fixture.entry + RecoveryFixture::table},
                {'w', fixture.entry + RecoveryFixture::table}};
            if (mode == LiftMode::Guarded) {
              prefix.emplace_back('r', fixture.entry + RecoveryFixture::table);
            }
            prefix.emplace_back('w', fixture.entry + RecoveryFixture::table);
            ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                             state.rip == fixture.entry + fixture.add_base &&
                             memory.memory.reads == (mode == LiftMode::Static ? 3u : 4u) &&
                             memory.memory.writes == 5 &&
                             memory.target_reads == 0 &&
                             memory.qword(fixture.entry + RecoveryFixture::table) ==
                                 kSectionRva + 0xc0 + 0x1234 &&
                             memory.accesses == prefix,
                         "relocation store fault preserves earlier ordered effects before comparison" + context);
          } else if (scenario == 8) {
            ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                             state.rip == fixture.entry + fixture.transfer &&
                             memory.target_reads == 1 && memory.memory.reads == relocation_reads + 4 &&
                             memory.memory.writes == 51 && memory.accesses.back().first == 'r',
                         "dispatch target faults once without a compare, reread, or later store" + context);
          } else {
            const bool ordinary = scenario < 2;
            const bool returned = exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending);
            if (ordinary && recover) {
              ok &= expect(returned && state.rip == fixture.entry + 0x145 &&
                               state.gpr[0] == 42 && state.gpr[9] == 22,
                           "opt-in joins recover relocation and historical zero-file pointer lineage "
                           "through recursive dispatch to guest RET");
            } else if (ordinary || memory.mutation != 5) {
              const auto target = memory.mutation == 6 ? RecoveryFixture::external : actual;
              ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::IndirectTargetPending) &&
                               state.rip == target,
                           "default-off or stale candidate commits actual unmatched target, never old handler");
            } else {
              ok &= expect((returned && state.gpr[0] == 42 && state.gpr[9] == 11) ||
                               (exit == static_cast<std::uint32_t>(LiftExitCode::IndirectTargetPending) &&
                                state.rip == actual),
                           "changed stack index either matches its actual handler or hands off");
            }
            const bool second_dispatch = returned || memory.mutation == 6;
            ok &= expect(memory.target_reads == 1 && memory.memory.writes == 51 &&
                             memory.memory.reads == relocation_reads + 4 + retries +
                                                        (second_dispatch ? 3 : 0) &&
                             memory.memory.next_poll == retries + 1,
                         "candidate routing adds no callback reads, stores, or poll iterations" + context);
            for (unsigned slot = 0; slot < RecoveryFixture::count; ++slot) {
              const auto expected = kSectionRva + (slot % 2 == 0 ? 0xc0 : 0xe0) +
                                    (fixture.entry - kSectionRva) +
                                    (memory.mutation == 4 ? 16 : 0) +
                                    (slot == RecoveryFixture::index
                                         ? memory.mutation == 1 ? 1
                                           : memory.mutation == 2 ? fixture.entry - kSectionRva
                                           : memory.mutation == 3 ? 2 * (fixture.entry - kSectionRva)
                                                                 : 0
                                         : 0);
              ok &= expect(memory.qword(fixture.entry + RecoveryFixture::table + slot * 8) == expected,
                           "each differing qword is relocated once, not replaced by a common target");
            }
          }
          ok &= expect(state.gpr[4] == memory.top && memory.calls == 0 && memory.pushes == 0,
                       "JMP recovery never pushes or invokes host_calls");
        }
      }
    }
  }
  return ok;
}

bool testRecoveredDispatchAliasAndHostCall() {
  bool ok = true;
  for (unsigned variant = 0; variant < 3; ++variant) {
    const bool call = variant == 2;
    const RecoveryFixture fixture{kEntryVa, call, variant == 1};
    LiftRequest request{fixture.pe, Va{fixture.entry}, LiftLimits{100, 2000}};
    request.options.recover_dispatch = true;
    request.options.host_calls = call;
    auto lifted = LiftService{}.lift(std::move(request));
    if (!expect(static_cast<bool>(lifted), "alias/host recovery fixture lifts" +
                    (lifted ? std::string{} : ": " + lifted.error().message))) {
      return false;
    }
    for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
      std::string error;
      auto compiled = compile(*ir, error);
      if (!expect(compiled.has_value(), "alias/host recovery compiles: " + error)) {
        return false;
      }
      for (unsigned scenario = 0; scenario < (call ? 3u : 1u); ++scenario) {
        const bool decline = scenario == 2;
        RecoveryMemory memory;
        memory.fixture = &fixture;
        memory.memory.backing.image.image = fixture.pe;
        memory.memory.polls = {0, 0, 1};
        memory.decline = decline;
        if (variant == 0) {
          memory.top = fixture.entry + RecoveryFixture::table + 40; // Base spill aliases selected slot.
        }
        GuestCpuStateV1 state{};
        state.gpr[4] = memory.top;
        state.gpr[6] = 0x8000;
        state.gpr[7] = fixture.entry + RecoveryFixture::table + RecoveryFixture::index * 8;
        state.gpr[8] = RecoveryFixture::external;
        state.rflags = 2;
        state.mxcsr = 0x1f80;
        if (call && scenario != 0) {
          memory.mutation = 7; // Host changes writable target bytes at the runtime poll.
        }
        GuestMemoryV1 callbacks{&memory, &readRecovery, &writeRecovery};
        callbacks.host_call = &hostRecovery;
        const auto exit = compiled->function(&state, &callbacks);
        if (!call) {
          const auto actual = memory.qword(state.gpr[7]);
          if (variant == 0) {
            // The base/index spills alias slots 3/4. Relocation therefore
            // changes the index to image_base+3 before the actual target load.
            const auto relocated_index = fixture.entry - kSectionRva + RecoveryFixture::index;
            const auto expected_address = fixture.entry + RecoveryFixture::table + relocated_index * 8;
            const auto diagnostic =
                " [optimized=" + std::to_string(ir == &lifted.value().optimized_ir) +
                ", exit=" + std::to_string(exit) +
                "/" + std::to_string(static_cast<std::uint32_t>(LiftExitCode::MemoryFault)) +
                ", rip=" + std::to_string(state.rip) +
                "/" + std::to_string(fixture.entry + fixture.transfer) +
                ", rax=" + std::to_string(state.gpr[0]) + "/" + std::to_string(relocated_index) +
                ", rsp=" + std::to_string(state.gpr[4]) + "/" + std::to_string(memory.top) +
                ", word=" + std::to_string(actual) +
                "/" + std::to_string(2 * (fixture.entry - kSectionRva)) +
                ", reads=" + std::to_string(memory.memory.reads) + "/54" +
                ", writes=" + std::to_string(memory.memory.writes) + "/51" +
                ", target_reads=" + std::to_string(memory.target_reads) + "/1" +
                ", calls=" + std::to_string(memory.calls) + "/0" +
                ", last_address=" +
                    (memory.accesses.empty() ? "none" : std::to_string(memory.accesses.back().second)) +
                "/" + std::to_string(expected_address) +
                ", last_kind=" + (memory.accesses.empty() ? "none" : std::string(1, memory.accesses.back().first)) +
                "/r]";
            ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                             state.rip == fixture.entry + fixture.transfer &&
                             state.gpr[0] == relocated_index && state.gpr[4] == memory.top &&
                             actual == 2 * (fixture.entry - kSectionRva) &&
                             memory.memory.reads == 54 && memory.memory.writes == 51 &&
                             memory.target_reads == 1 && memory.calls == 0 &&
                             memory.accesses.back() == std::pair<char, std::uint64_t>{
                                 'r', fixture.entry + RecoveryFixture::table + relocated_index * 8},
                         "stack/table alias corrupts runtime index and faults its actual target "
                         "address once, without routing a stale handler" + diagnostic);
          } else {
            ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::IndirectTargetPending) &&
                             state.rip == actual && state.gpr[4] == memory.top &&
                             memory.target_reads == 1 && memory.calls == 0 &&
                             memory.memory.writes == 52,
                         "unknown intervening store hands off its actual target, not stale handler");
          }
        } else if (scenario == 0) {
          ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                           state.rip == fixture.entry + fixture.continuation + 3 &&
                           state.gpr[0] == 47 && state.gpr[9] == 22 &&
                           state.gpr[4] == memory.top && memory.calls == 0 &&
                           memory.target_reads == 1 && memory.pushes == 1 &&
                           memory.memory.reads == 58 && memory.memory.writes == 52,
                       "matching CALL hint routes guest handler and reads its return once, bypassing host");
        } else {
          ok &= expect(memory.calls == 1 && memory.valid_frame && memory.pushes == 1 &&
                           memory.target_reads == 1 && memory.memory.writes == 52 &&
                           state.gpr[4] == memory.top - (decline ? 8 : 0) &&
                           state.rip == (decline ? RecoveryFixture::external
                                                : fixture.entry + fixture.continuation + 3) &&
                           exit == static_cast<std::uint32_t>(
                                       decline ? LiftExitCode::IndirectTargetPending
                                               : LiftExitCode::ReturnPending) &&
                           state.gpr[0] == (decline ? RecoveryFixture::index : 75),
                       "unmatched CALL hint pushes and calls host once; decline retains committed "
                       "transfer and completion resumes real continuation");
        }
      }
    }
  }
  return ok;
}

struct RepeatedDispatchFixture {
  static constexpr unsigned repeats = 24;
  static constexpr std::size_t handler = 0xa0, finish = 0xe0, host = 0xf0;
  static constexpr std::size_t undiscovered = 0x130, cursor = 0x160;
  static constexpr std::size_t final_body = 0x140;
  static constexpr std::size_t wrapper = 0x150;
  static constexpr std::size_t table = 0x190, program = 0x1c0;
  static constexpr std::uint64_t host_pointer = 0x9000;
  Bytes pe;
  bool host_opcode = false;
  unsigned fetches = 0;

  explicit RepeatedDispatchFixture(bool with_host) : host_opcode(with_host) {
    Bytes code;
    const auto relative = [&](std::initializer_list<std::uint8_t> opcode,
                              std::size_t destination) {
      code.insert(code.end(), opcode);
      const auto end = code.size() + 4;
      code.resize(end);
      writeU32(code, end - 4, static_cast<std::uint32_t>(destination - end));
    };
    appendMovRax(code, kEntryVa + 12);
    code.insert(code.end(), {0xff, 0xe0, 0x48, 0xc7, 0x44, 0x24, 0xf8, 0, 0, 0, 0});
    appendMovRax(code, kImageBase);
    code.insert(code.end(), {0x48, 0x89, 0x44, 0x24, 0xf0});
    appendMovRax(code, kEntryVa + program);
    relative({0x48, 0x89, 0x05}, cursor);
    const auto poll = code.size();
    code.insert(code.end(), {0x48, 0x8b, 0x16, 0x48, 0x85, 0xd2, 0x74});
    code.push_back(static_cast<std::uint8_t>(poll - (code.size() + 1)));
    code.insert(code.end(), {0x48, 0x8b, 0x4c, 0x24, 0xf0});
    relative({0x48, 0x8d, 0x1d}, table);
    code.insert(code.end(), {
        0xba, 3, 0, 0, 0,
        0x48, 0x81, 0x03, 0x34, 0x12, 0, 0,
        0x48, 0x01, 0x0b,
        0x48, 0x81, 0x2b, 0x34, 0x12, 0, 0,
        0x48, 0x83, 0xc3, 8, 0xff, 0xca, 0x75, 0xe7});
    relative({0x48, 0x8d, 0x1d}, table);
    code.insert(code.end(), {0x48, 0x8b, 0x44, 0x24, 0xf8, 0xff, 0x24, 0xc3});
    code.resize(handler, 0x90);
    relative({0x48, 0x8b, 0x1d}, cursor);       // RBX is the full-width virtual cursor.
    code.insert(code.end(), {
        0x0f, 0xb6, 0x03,                     // movzx eax,byte [rbx]
        0x41, 0x89, 0xc0,                     // mov r8d,eax: retain the opcode
        0xba, 0x34, 0x12, 0, 0,               // mov edx,0x1234
        0x83, 0xf8, 3,                        // cmp eax,3: known ZF, unknown other entry bits
        0x48, 0x0f, 0x44, 0xda,               // cmove rbx,rdx: false preserves the full cursor
        0x0f, 0xb1, 0xd3,                     // cmpxchg ebx,edx: failed comparison does not write RBX
        0x44, 0x89, 0xc0,                     // mov eax,r8d: restore opcode after accumulator update
        0x48, 0xff, 0xc3});                   // inc rbx
    relative({0x48, 0x89, 0x1d}, cursor);
    relative({0x48, 0x8d, 0x35}, table);        // RSI holds table, leaving cursor intact.
    code.insert(code.end(), {0xff, 0x24, 0xc6});
    code.resize(finish, 0x90);
    code.insert(code.end(), {0x49, 0xbb});      // movabs r11,final_body
    appendU64(code, kEntryVa + final_body);
    code.insert(code.end(), {0x41, 0x53, 0xc3}); // push r11; ret: historical guest-code target
    code.resize(host, 0x90);
    code.insert(code.end(), {0xff, 0x17});       // CALL [rdi], serviced outside the image.
    relative({0xe9}, handler);                 // Completed host resumes the same VM handler.
    code.resize(undiscovered, 0x90);
    code.insert(code.end(), {0xb8, 99, 0, 0, 0, 0xc3});
    code.resize(final_body, 0x90);
    code.insert(code.end(), {
        0xb0, 42,                            // mov al,42: opcode MOVZX left upper RAX zero
        0x83, 0xca, 1,                       // or edx,1: CF=0 for any input
        0x72, 0x16,                          // jb +0x15d: impossible architectural carry edge
        0xc1, 0xe2, 8,                       // shl edx,8: low byte zero, hence PF=1
        0x7b, 0x11,                          // jnp +0x15d: impossible architectural parity edge
        0xc3});                             // Ordinary final RET has no target hint.
    code.resize(wrapper, 0x90);
    relative({0xe8}, 0);                      // Optional ancestor CALL around the same VM.
    code.push_back(0xc3);
    code.resize(0x15d, 0x90);
    code.insert(code.end(), {0x0f, 0x0b});      // Neither architectural branch may reach this UD2.
    code.resize(kSectionRawSize, 0);
    writeU64(code, table, kSectionRva + handler);
    writeU64(code, table + 8, kSectionRva + finish);
    writeU64(code, table + 16, kSectionRva + host);
    fetches = repeats + 1 + (with_host ? 1 : 0);
    if (with_host) {
      code[program + 20] = 2;
    }
    code[program + fetches - 1] = 1;
    pe = makePe(code);
    writeU32(pe, 0x1ac, 0xe0000020);
  }
};

struct RepeatedDispatchMemory {
  LoopMemory memory;
  const RepeatedDispatchFixture* fixture = nullptr;
  std::uint32_t cursor_reads = 0, opcode_reads = 0, target_reads = 0;
  std::uint32_t cursor_writes = 0, pointer_reads = 0, pushes = 0, calls = 0;
  std::uint32_t rop_pushes = 0, ret_reads = 0;
  std::uint32_t wrapper_pushes = 0, wrapper_reads = 0;
  std::uint64_t callee_top = kStackTop;
  bool nested = false;
  bool mutate_ret = false;
  bool mutate_final = false, decline = false, valid_frame = true;

  std::uint64_t cursorValue() const {
    std::uint64_t value = 0;
    std::memcpy(&value, memory.backing.image.image.data() + kSectionRawOffset +
                           RepeatedDispatchFixture::cursor, 8);
    return value;
  }
};

std::uint32_t readRepeatedDispatch(void* context, std::uint64_t address,
                                   std::uint32_t size, std::uint64_t* value) {
  auto& memory = *static_cast<RepeatedDispatchMemory*>(context);
  if (address == RepeatedDispatchFixture::host_pointer && size == 8) {
    ++memory.pointer_reads;
    ++memory.memory.reads;
    memory.memory.events.push_back('r');
    *value = RecoveryFixture::external;
    return 0;
  }
  if (memory.rop_pushes != 0 && address == memory.callee_top - 8 && size == 8) {
    ++memory.ret_reads; // Excludes the initial saved-index read at the same address.
  }
  if (memory.nested && memory.rop_pushes != 0 && address == memory.callee_top && size == 8) {
    ++memory.wrapper_reads;
  }
  if (address == kEntryVa + RepeatedDispatchFixture::cursor && size == 8) {
    ++memory.cursor_reads;
  }
  if (address >= kEntryVa + RepeatedDispatchFixture::program &&
      address < kEntryVa + RepeatedDispatchFixture::program + memory.fixture->fetches && size == 1) {
    ++memory.opcode_reads;
  }
  if (memory.memory.writes >= 12 + (memory.nested ? 1u : 0u) &&
      address >= kEntryVa + RepeatedDispatchFixture::table &&
      address < kEntryVa + RepeatedDispatchFixture::table + 24 && size == 8) {
    ++memory.target_reads;
  }
  return readLoopMemory(&memory.memory, address, size, value);
}

std::uint32_t writeRepeatedDispatch(void* context, std::uint64_t address,
                                    std::uint32_t size, std::uint64_t value) {
  auto& memory = *static_cast<RepeatedDispatchMemory*>(context);
  const auto status = writeLoopMemory(&memory.memory, address, size, value);
  if (status == 0 && address == kEntryVa + RepeatedDispatchFixture::cursor &&
      value > kEntryVa + RepeatedDispatchFixture::program) {
    ++memory.cursor_writes;
    if (memory.mutate_final && memory.cursor_writes == memory.fixture->fetches) {
      writeU64(memory.memory.backing.image.image,
               kSectionRawOffset + RepeatedDispatchFixture::table + 8,
               kEntryVa + RepeatedDispatchFixture::undiscovered);
    }
  }
  if (address == memory.callee_top - 8 && value == kEntryVa + RepeatedDispatchFixture::host + 2) {
    ++memory.pushes;
  }
  if (status == 0 && address == memory.callee_top - 8 && size == 8 &&
      value == kEntryVa + RepeatedDispatchFixture::final_body) {
    ++memory.rop_pushes;
    if (memory.mutate_ret) {
      writeLoopQword(memory.memory.backing.stack.data() + memory.callee_top - 8 - kStackBase,
                     kEntryVa + RepeatedDispatchFixture::undiscovered);
    }
  }
  if (status == 0 && memory.nested && address == memory.callee_top && size == 8 &&
      value == kEntryVa + RepeatedDispatchFixture::wrapper + 5) {
    ++memory.wrapper_pushes;
  }
  return status;
}

std::uint32_t hostRepeatedDispatch(void* context, GuestCpuStateV1* frame) {
  auto& memory = *static_cast<RepeatedDispatchMemory*>(context);
  ++memory.calls;
  memory.valid_frame &= frame->rip == RecoveryFixture::external &&
                        frame->gpr[4] == memory.callee_top - 8 &&
                        memory.memory.backing.stackValue(memory.callee_top - 8) ==
                            kEntryVa + RepeatedDispatchFixture::host + 2 &&
                        memory.cursorValue() == kEntryVa + RepeatedDispatchFixture::program + 21;
  frame->gpr[0] = 70;
  frame->gpr[4] += 8;
  frame->rip = kEntryVa + RepeatedDispatchFixture::host + 2;
  return memory.decline ? 7 : static_cast<std::uint32_t>(mergen::v2::GuestHostCallStatus::Completed);
}

bool testRecoveredRepeatedHandlerLateDispatch() {
  bool ok = true;
  for (const unsigned variant : {0u, 1u, 2u}) {
    const bool with_host = variant == 1;
    const bool nested = variant == 2;
    const RepeatedDispatchFixture fixture{with_host};
    for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
      // The physical guest program fits this budget; 24 CPU handler copies do not.
      LiftRequest request{fixture.pe,
                          Va{kEntryVa + (nested ? RepeatedDispatchFixture::wrapper : 0)},
                          LiftLimits{140, 2000}};
      request.options.mode = mode;
      request.options.recover_dispatch = true;
      request.options.host_calls = with_host;
      auto lifted = LiftService{}.lift(std::move(request));
      if (!expect(static_cast<bool>(lifted), "repeated physical handler and late candidate lift" +
                      (lifted ? std::string{} : ": " + lifted.error().message))) {
        return false;
      }
      ok &= expectRecoveryMappings(lifted.value());
      ok &= expect(std::any_of(lifted.value().recovery.events.begin(),
                              lifted.value().recovery.events.end(), [&](const auto& event) {
                       const auto source = std::find_if(
                           lifted.value().recovery.instructions.begin(),
                           lifted.value().recovery.instructions.end(), [&](const auto& mapping) {
                             return mapping.address == event.source &&
                                    mapping.flow == mergen::v2::FlowKind::Return &&
                                    !mapping.raw_blocks.empty();
                           });
                       return event.kind == "return_target" &&
                              event.evidence == RecoveryEvidence::RuntimeGuarded &&
                              event.target == Va{kEntryVa + RepeatedDispatchFixture::final_body} &&
                              source != lifted.value().recovery.instructions.end();
                     }),
                   "late generic RET switch arm retains its own guest source and guarded witness");
      for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
        std::string error;
        auto compiled = compile(*ir, error);
        if (!expect(compiled.has_value(), "repeated-handler dispatch compiles: " + error)) {
          return false;
        }
        for (const unsigned scenario : {0u, 1u, 2u}) {
          RepeatedDispatchMemory memory;
          memory.fixture = &fixture;
          memory.nested = nested;
          memory.callee_top = kStackTop - (nested ? 8 : 0);
          memory.memory.backing.image.image = fixture.pe;
          memory.memory.polls = {0, 0, 1};
          memory.mutate_final = !with_host && scenario == 1;
          memory.decline = with_host && scenario == 1;
          memory.mutate_ret = scenario == 2;
          GuestCpuStateV1 state{};
          state.gpr[4] = kStackTop;
          state.gpr[6] = 0x8000;
          state.gpr[7] = RepeatedDispatchFixture::host_pointer;
          state.rflags = 2;
          state.mxcsr = 0x1f80;
          GuestMemoryV1 callbacks{&memory, &readRepeatedDispatch, &writeRepeatedDispatch};
          callbacks.host_call = &hostRepeatedDispatch;
          const auto exit = compiled->function(&state, &callbacks);
          const unsigned fetched = memory.decline ? 21 : fixture.fetches;
          const unsigned relocation_reads = mode == LiftMode::Static ? 3 : 9;
          const unsigned rop_transfers = memory.decline || memory.mutate_final ? 0 : 1;
          const unsigned wrapper_returns = nested && scenario == 0 ? 1 : 0;
          const auto expected_rsp = memory.decline ? memory.callee_top - 8
                                    : nested && scenario != 0 ? memory.callee_top : kStackTop;
          const auto context = " [host=" + std::to_string(with_host) +
                               ", nested=" + std::to_string(nested) +
                               ", static=" + std::to_string(mode == LiftMode::Static) +
                               ", optimized=" + std::to_string(ir == &lifted.value().optimized_ir) +
                               ", scenario=" + std::to_string(scenario) +
                               ", exit=" + std::to_string(exit) +
                               ", reads=" + std::to_string(memory.memory.reads) +
                               ", writes=" + std::to_string(memory.memory.writes) +
                               ", cursor_reads=" + std::to_string(memory.cursor_reads) +
                               ", opcode_reads=" + std::to_string(memory.opcode_reads) +
                               ", target_reads=" + std::to_string(memory.target_reads) +
                               ", rop_pushes=" + std::to_string(memory.rop_pushes) +
                               ", ret_reads=" + std::to_string(memory.ret_reads) +
                               ", wrapper_pushes=" + std::to_string(memory.wrapper_pushes) +
                               ", wrapper_reads=" + std::to_string(memory.wrapper_reads) + "]";
          if (memory.decline || memory.mutate_final) {
            ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::IndirectTargetPending) &&
                             state.rip == (memory.decline ? RecoveryFixture::external
                                                        : kEntryVa + RepeatedDispatchFixture::undiscovered) &&
                             state.gpr[0] == (memory.decline ? 2 : 1),
                         "declined host or undiscovered late actual target commits exactly one real handoff" + context);
          } else if (memory.mutate_ret) {
            ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnTargetPending) &&
                             state.rip == kEntryVa + RepeatedDispatchFixture::undiscovered &&
                             state.gpr[0] == 1 &&
                             memory.memory.backing.stackValue(memory.callee_top - 8) ==
                                 kEntryVa + RepeatedDispatchFixture::undiscovered,
                         "historical RET target mismatch pops once and commits actual RIP without running guessed body" + context);
          } else {
            ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                             state.gpr[0] == 42 &&
                             state.rip == kEntryVa + (nested ? RepeatedDispatchFixture::wrapper + 5
                                                            : RepeatedDispatchFixture::final_body + 12),
                         "24 virtual repeats reuse the physical handler and discover late RET after host continuation" + context);
          }
          ok &= expect(state.gpr[4] == expected_rsp &&
                           memory.cursorValue() == kEntryVa + RepeatedDispatchFixture::program + fetched &&
                           state.gpr[3] == kEntryVa + RepeatedDispatchFixture::program + fetched &&
                           memory.cursor_reads == fetched && memory.opcode_reads == fetched &&
                           memory.target_reads == fetched + 1 && memory.cursor_writes == fetched &&
                           memory.pointer_reads == (with_host ? 1u : 0u) &&
                           memory.pushes == (with_host ? 1u : 0u) &&
                           memory.rop_pushes == rop_transfers && memory.ret_reads == rop_transfers &&
                           memory.wrapper_pushes == (nested ? 1u : 0u) &&
                           memory.wrapper_reads == wrapper_returns &&
                           (!nested || memory.memory.backing.stackValue(memory.callee_top) ==
                                           kEntryVa + RepeatedDispatchFixture::wrapper + 5) &&
                           memory.calls == (with_host ? 1u : 0u) && memory.valid_frame &&
                           memory.memory.next_poll == 3 &&
                           memory.memory.reads == 6 + relocation_reads + 3 * fetched +
                                                      (with_host ? 1 : 0) + rop_transfers + wrapper_returns &&
                           memory.memory.writes == 12 + fetched + (with_host ? 1 : 0) +
                                                       rop_transfers + (nested ? 1 : 0),
                       "repeated handler preserves cursor lineage, real per-opcode accesses, and exactly-once host transfer" + context);
        }
      }
    }
  }
  return ok;
}

struct CachedStackAliasMemory {
  LoopMemory memory;
  std::uint32_t rop_pushes = 0, ret_reads = 0;
  bool mutate_ret = false;
};

std::uint32_t readCachedStackAlias(void* context, std::uint64_t address,
                                   std::uint32_t size, std::uint64_t* value) {
  auto& memory = *static_cast<CachedStackAliasMemory*>(context);
  if (memory.rop_pushes != 0 && address == kStackTop - 8 && size == 8) {
    ++memory.ret_reads;
  }
  return readLoopMemory(&memory.memory, address, size, value);
}

std::uint32_t writeCachedStackAlias(void* context, std::uint64_t address,
                                    std::uint32_t size, std::uint64_t value) {
  auto& memory = *static_cast<CachedStackAliasMemory*>(context);
  const auto status = writeLoopMemory(&memory.memory, address, size, value);
  if (status == 0 && address == kStackTop - 8 && size == 8 && value == kEntryVa + 0xa0) {
    ++memory.rop_pushes;
    if (memory.mutate_ret) {
      writeLoopQword(memory.memory.backing.stack.data() + kStackTop - 8 - kStackBase,
                     kEntryVa + 0xb0);
    }
  }
  return status;
}

bool testRecoveredCachedStackAlias() {
  Bytes code;
  appendMovRax(code, kEntryVa + 30);
  code.insert(code.end(), {
      0x48, 0x89, 0x44, 0x24, 0xe8,         // save body VA in [rsp-24], outside body scratch
      0x48, 0x8b, 0x17,                     // poll: mov rdx,[rdi]
      0x48, 0x85, 0xd2, 0x74, 0xf8,         // test rdx,rdx; jz poll: runtime join
      0x48, 0x8b, 0x44, 0x24, 0xe8,         // reload actual historical body target
      0xff, 0xe0});                         // jmp rax, guarded by historical candidate
  code.insert(code.end(), {
      0x48, 0x83, 0xec, 8,                   // sub rsp,8: P=S-8
      0x4c, 0x8b, 0x14, 0x24,               // mov r10,[rsp]: unknown X
      0x48, 0x89, 0xe3,                     // mov rbx,rsp: save P
      0x48, 0x83, 0xc4, 8,                  // add rsp,8: Y=S
      0x4d, 0x89, 0xd3,                     // mov r11,r10
      0x49, 0x31, 0xe3,                     // xor r11,rsp: X xor Y
      0x48, 0x89, 0xdc,                     // mov rsp,rbx: P
      0xbb, 0, 0, 0, 0,                     // mov ebx,0: kill the other cached P binding
      0x41, 0x53,                           // push r11: RSP=Sub(P,8)
      0x4d, 0x31, 0xda,                     // xor r10,r11: X xor (X xor Y)=Y
      0x58,                                 // pop rax: Add(Sub(P,8),8)=P
      0x4c, 0x89, 0x14, 0x24, 0x5c,         // mov [rsp],r10; pop rsp: restore S
      0x49, 0xbb});
  appendU64(code, kEntryVa + 0xa0);
  code.insert(code.end(), {0x41, 0x53, 0xc3});
  code.resize(0xa0, 0x90);
  code.insert(code.end(), {0xb8, 42, 0, 0, 0, 0xc3});
  code.resize(0xb0, 0x90);
  code.insert(code.end(), {0xb8, 99, 0, 0, 0, 0xc3});
  bool ok = true;
  constexpr std::uint64_t seed = 0x1122334455667788ULL;
  for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
    LiftRequest request{makePe(code), Va{kEntryVa}, LiftLimits{100, 1000}};
    request.options.mode = mode;
    request.options.recover_dispatch = true;
    auto lifted = LiftService{}.lift(std::move(request));
    if (!expect(static_cast<bool>(lifted), "cached symbolic stack aliases lift" +
                    (lifted ? std::string{} : ": " + lifted.error().message))) {
      return false;
    }
    for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
      std::string error;
      auto compiled = compile(*ir, error);
      if (!expect(compiled.has_value(), "cached stack alias IR compiles: " + error)) {
        return false;
      }
      for (const bool mutate : {false, true}) {
        CachedStackAliasMemory memory;
        memory.mutate_ret = mutate;
        memory.memory.polls = {0, 0, 1};
        writeLoopQword(memory.memory.backing.stack.data() + kStackTop - 8 - kStackBase, seed);
        auto state = runtimeLoopState(3, 0x8000);
        const GuestMemoryV1 callbacks{&memory, &readCachedStackAlias, &writeCachedStackAlias};
        const auto exit = compiled->function(&state, &callbacks);
        const auto context = " [static=" + std::to_string(mode == LiftMode::Static) +
                             ", optimized=" + std::to_string(ir == &lifted.value().optimized_ir) +
                             ", mutate=" + std::to_string(mutate) +
                             ", exit=" + std::to_string(exit) +
                             ", rax=" + std::to_string(state.gpr[0]) +
                             ", rsp=" + std::to_string(state.gpr[4]) +
                             ", reads=" + std::to_string(memory.memory.reads) +
                             ", writes=" + std::to_string(memory.memory.writes) +
                             ", ret_reads=" + std::to_string(memory.ret_reads) + "]";
        ok &= expect(exit == static_cast<std::uint32_t>(
                                mutate ? LiftExitCode::ReturnTargetPending : LiftExitCode::ReturnPending) &&
                         state.rip == kEntryVa + (mutate ? 0xb0 : 0xa5) &&
                         state.gpr[0] == (mutate ? seed ^ kStackTop : 42) &&
                         state.gpr[4] == kStackTop && state.gpr[10] == kStackTop &&
                         state.gpr[3] == 0 && memory.rop_pushes == 1 && memory.ret_reads == 1 &&
                         memory.memory.writes == 4 && memory.memory.next_poll == 3 &&
                         (mode != LiftMode::Guarded || memory.memory.reads == 8),
                     "unknown XOR cancellation and simplified PUSH/POP aliases preserve actual stack "
                     "and guarded historical RET, without guessing or rereading target" + context);
      }
    }
  }
  return ok;
}

struct ForeignReturnMemory {
  LoopMemory memory;
  GuestCpuStateV1 incoming{};
  const GuestCpuStateV1* caller = nullptr;
  std::uint32_t target_reads = 0, vm_ret_reads = 0, api_ret_reads = 0;
  std::uint32_t extra_return_reads = 0, pushes = 0, calls = 0;
  bool in_host = false, decline = false, mutate_return = false, valid_frame = true;
};

std::uint32_t readForeignReturn(void* context, std::uint64_t address,
                                std::uint32_t size, std::uint64_t* value) {
  auto& memory = *static_cast<ForeignReturnMemory*>(context);
  if (address == 0x8008 && size == 8) {
    ++memory.target_reads;
    *value = RecoveryFixture::external;
    return 0;
  }
  if (address == kStackTop - 16 && size == 8) {
    ++memory.vm_ret_reads;
  }
  if (address == kStackTop - 8 && size == 8) {
    ++(memory.in_host ? memory.api_ret_reads : memory.extra_return_reads);
  }
  return readLoopMemory(&memory.memory, address, size, value);
}

std::uint32_t writeForeignReturn(void* context, std::uint64_t address,
                                 std::uint32_t size, std::uint64_t value) {
  auto& memory = *static_cast<ForeignReturnMemory*>(context);
  const auto status = writeLoopMemory(&memory.memory, address, size, value);
  if (status == 0 && size == 8 &&
      (address == kStackTop - 8 || address == kStackTop - 16)) {
    ++memory.pushes;
  }
  return status;
}

void applyForeignReturnResult(GuestCpuStateV1& state) {
  state.gpr[0] = 70;
  state.gpr[9] = 0x9988776655443322ULL;
  state.rflags = 0x246;
  state.mxcsr = 0x3f80;
  std::memset(state.xmm[4], 0xb4, sizeof(state.xmm[4]));
}

std::uint32_t hostForeignReturn(void* context, GuestCpuStateV1* frame) {
  auto& memory = *static_cast<ForeignReturnMemory*>(context);
  ++memory.calls;
  memory.valid_frame &= frame != memory.caller &&
                        reinterpret_cast<std::uintptr_t>(frame) % alignof(GuestCpuStateV1) == 0 &&
                        std::memcmp(frame, &memory.incoming, sizeof(*frame)) == 0 &&
                        memory.memory.backing.stackValue(frame->gpr[4]) == kEntryVa + 0x80;
  if (!memory.valid_frame) {
    return 7;
  }
  applyForeignReturnResult(*frame);
  frame->gs_base = 0xdeadbeef;
  frame->reserved = 0xbad;
  if (memory.decline) {
    frame->rip = kEntryVa + 0x90;
    frame->gpr[4] = kStackBase;
    return 7;
  }
  if (memory.mutate_return) {
    writeLoopQword(memory.memory.backing.stack.data() + frame->gpr[4] - kStackBase,
                   kEntryVa + 0x90);
  }
  std::uint64_t target = 0;
  memory.in_host = true;
  const auto status = readForeignReturn(context, frame->gpr[4], 8, &target);
  memory.in_host = false;
  if (status != 0) {
    return 7;
  }
  frame->gpr[4] += 8;
  frame->rip = target;
  return static_cast<std::uint32_t>(mergen::v2::GuestHostCallStatus::Completed);
}

bool testRecoveredForeignReturnHostBridge(bool joined) {
  Bytes code;
  if (joined) {
    appendMovRax(code, kEntryVa + 30);
    code.insert(code.end(), {
        0x48, 0x89, 0x44, 0x24, 0xe8,       // historical body target [rsp-24]
        0x48, 0x8b, 0x17,                   // callback poll forces runtime join
        0x48, 0x85, 0xd2, 0x74, 0xf8,
        0x48, 0x8b, 0x44, 0x24, 0xe8, 0xff, 0xe0});
  }
  code.insert(code.end(), {0xf9, 0x49, 0xbb}); // stc; movabs r11,resume
  appendU64(code, kEntryVa + 0x80);
  code.insert(code.end(), {
      0x41, 0x53,                           // push actual API return slot
      0x48, 0x8b, 0x47, 8,                  // mov rax,[rdi+8]: opaque foreign target
      0x50, 0xc3});                         // push rax; ret: no guest CALL
  code.resize(0x80, 0x90);
  code.insert(code.end(), {0xb8, 42, 0, 0, 0, 0xc3});
  code.resize(0x90, 0x90);
  code.insert(code.end(), {0xb8, 99, 0, 0, 0, 0xc3});
  bool ok = true;
  for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
    LiftRequest request{makePe(code), Va{kEntryVa}, LiftLimits{100, 1000}};
    request.options.mode = mode;
    request.options.recover_dispatch = true;
    request.options.host_calls = true;
    auto lifted = LiftService{}.lift(std::move(request));
    if (!expect(static_cast<bool>(lifted), "historical foreign RET bridge lifts" +
                    (lifted ? std::string{} : ": " + lifted.error().message))) {
      return false;
    }
    const auto ret_source = kEntryVa + (joined ? 30 : 0) + 18;
    ok &= expectRecoveryMappings(lifted.value(), true);
    ok &= expect(hasRecoveryEvent(lifted.value().recovery, ret_source, "host_call",
                                  RecoveryEvidence::Unknown) &&
                     hasRecoveryEvent(lifted.value().recovery, ret_source, "host_continuation",
                                      RecoveryEvidence::RuntimeGuarded, Va{kEntryVa + 0x80}) &&
                     hasRecoveryEvent(lifted.value().recovery, ret_source, "handoff",
                                      RecoveryEvidence::Unknown, std::nullopt,
                                      LiftExitCode::ReturnTargetPending),
                 "foreign RET report distinguishes unknown callee/fallback from guarded completed RIP");
    for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
      std::string error;
      auto compiled = compile(*ir, error);
      if (!expect(compiled.has_value(), "foreign RET bridge IR compiles: " + error)) {
        return false;
      }
      for (const unsigned scenario : {0u, 1u, 2u, 3u}) {
        const bool completed = scenario == 0 || scenario == 3;
        ForeignReturnMemory memory;
        if (joined) {
          memory.memory.polls = {0, 0, 1};
        }
        memory.decline = scenario == 2;
        memory.mutate_return = scenario == 3;
        auto state = runtimeLoopState(3, 0x8000);
        memory.caller = &state;
        memory.incoming = state;
        memory.incoming.gpr[0] = RecoveryFixture::external;
        if (joined) {
          memory.incoming.gpr[2] = 1;
        }
        memory.incoming.gpr[4] = kStackTop - 8;
        memory.incoming.gpr[11] = kEntryVa + 0x80;
        memory.incoming.rip = RecoveryFixture::external;
        memory.incoming.rflags = 0x203;
        GuestMemoryV1 callbacks{&memory, &readForeignReturn, &writeForeignReturn};
        callbacks.host_call = scenario == 1 ? nullptr : &hostForeignReturn;
        const auto exit = compiled->function(&state, &callbacks);
        auto expected = memory.incoming;
        if (completed) {
          applyForeignReturnResult(expected);
          expected.gpr[4] = kStackTop;
          expected.rip = kEntryVa + (scenario == 3 ? 0x90 : 0x85);
          if (scenario == 0) {
            expected.gpr[0] = 42;
          }
        }
        const auto context = " [joined=" + std::to_string(joined) +
                             ", static=" + std::to_string(mode == LiftMode::Static) +
                             ", optimized=" + std::to_string(ir == &lifted.value().optimized_ir) +
                             ", scenario=" + std::to_string(scenario) +
                             ", exit=" + std::to_string(exit) +
                             ", rip=" + std::to_string(state.rip) +
                             ", rsp=" + std::to_string(state.gpr[4]) +
                             ", vm_reads=" + std::to_string(memory.vm_ret_reads) +
                             ", api_reads=" + std::to_string(memory.api_ret_reads) +
                             ", calls=" + std::to_string(memory.calls) + "]";
        ok &= expect(exit == static_cast<std::uint32_t>(
                                scenario == 0 ? LiftExitCode::ReturnPending
                                              : LiftExitCode::ReturnTargetPending) &&
                         std::memcmp(&state, &expected, sizeof(state)) == 0 &&
                         memory.valid_frame && memory.memory.next_poll == (joined ? 3u : 0u) &&
                         memory.pushes == 2 && memory.memory.writes == (joined ? 3u : 2u) &&
                         memory.target_reads == 1 && memory.vm_ret_reads == 1 &&
                         memory.api_ret_reads == (completed ? 1u : 0u) &&
                         memory.extra_return_reads == 0 &&
                         memory.calls == (scenario == 1 ? 0u : 1u) &&
                         memory.memory.backing.stackValue(kStackTop - 16) ==
                             RecoveryFixture::external &&
                         memory.memory.backing.stackValue(kStackTop - 8) ==
                             kEntryVa + (scenario == 3 ? 0x90 : 0x80),
                     "foreign RET delegates actual callee return without CALL push, duplicate reads, "
                     "guessed continuation, declined scratch publication, or GS/reserved edits" + context);
      }
    }
  }
  return ok;
}

bool testRecoveredOpaqueLoadXorCancellation() {
  struct CancellationMemory {
    LoopMemory memory;
    unsigned mutation = 0, second_polls = 0, cell_reads = 0, demand_reads = 0;
  };
  const auto read = +[](void* context, std::uint64_t address, std::uint32_t size,
                       std::uint64_t* value) -> std::uint32_t {
    auto& memory = *static_cast<CancellationMemory*>(context);
    if (address == 0x8010 && size == 8) {
      if (memory.second_polls == 3) {
        return 1;
      }
      ++memory.memory.reads;
      memory.memory.events.push_back('r');
      *value = ++memory.second_polls == 3 ? 1 : 0;
      if (memory.second_polls == 3 && memory.mutation == 3) {
        writeLoopQword(memory.memory.backing.stack.data() + kStackTop - 8 - kStackBase,
                       (kEntryVa + 0x1ec) ^ 0x12345678ULL);
      }
      return 0;
    }
    if (address == kEntryVa + 0x1e0 && size == 8) {
      ++memory.cell_reads;
    }
    if ((address == kEntryVa + 0x1e8 || address == kEntryVa + 0x1ec) && size == 4) {
      ++memory.demand_reads;
    }
    const auto status = readLoopMemory(&memory.memory, address, size, value);
    if (status == 0 && address == 0x8000 && memory.memory.next_poll == 3) {
      if (memory.mutation == 1) {
        writeU64(memory.memory.backing.image.image, kSectionRawOffset + 0x1e0,
                 kEntryVa + 0x1ec);
      } else if (memory.mutation == 2) {
        writeU32(memory.memory.backing.image.image, kSectionRawOffset + 0x1e8, 0x1d6);
      }
    }
    return status;
  };
  const auto write = +[](void* context, std::uint64_t address, std::uint32_t size,
                        std::uint64_t value) -> std::uint32_t {
    return writeLoopMemory(&static_cast<CancellationMemory*>(context)->memory,
                           address, size, value);
  };
  bool ok = true;
  for (const unsigned variant : {0u, 1u, 2u}) {
    const bool barrier = variant == 1;
    const bool churn = variant == 2;
    Bytes code{0x48, 0xbd};                  // preheader: movabs rbp,file-backed pointer cell
    appendU64(code, kEntryVa + 0x1e0);
    appendMovRax(code, kEntryVa + 40);
    code.insert(code.end(), {
        0x48, 0x89, 0x44, 0x24, 0xe8,       // historical body target
        0x48, 0x8b, 0x17, 0x48, 0x85, 0xd2, 0x74, 0xf8,
        0x48, 0x8b, 0x44, 0x24, 0xe8, 0xff, 0xe0});
    if (churn) {
      // Independent unknown-input ALU results and flags outlive the bounded annotation cache.
      for (unsigned index = 0; index < 90; ++index) {
        code.insert(code.end(), {0x49, 0x83, 0xc2, 1}); // add r10,1
      }
    }
    code.insert(code.end(), {
        0xff, 0x75, 0,                     // body: push qword [rbp] (opaque LOAD64 root L)
        0x48, 0x81, 0x34, 0x24, 0x78, 0x56, 0x34, 0x12}); // xor qword [rsp],K
    if (barrier) {
      code.insert(code.end(), {
          0x48, 0x8b, 0x57, 0x10,           // second poll crosses a runtime header
          0x48, 0x85, 0xd2, 0x74, 0xf7});
    }
    code.insert(code.end(), {
        0xff, 0x34, 0x24,                   // push [rsp]: same stored XOR SSA if acyclic
        0x41, 0x5d,                         // pop r13
        0x48, 0x83, 0xc4, 8,                // release first slot
        0x49, 0x81, 0xf5, 0x78, 0x56, 0x34, 0x12, // xor r13,K: recovers opaque root L
        0x49, 0x83, 0xc5, 0,                // add r13,0: 65-bit ALU wrapper
        0x45, 0x8b, 0x5d, 0,                // mov r11d,[r13]: demand LOAD32 RVA
        0x48, 0xba});
    appendU64(code, kEntryVa);
    code.insert(code.end(), {0x49, 0x01, 0xd3, 0x41, 0xff, 0xe3});
    code.resize(0x1d0, 0x90);
    code.insert(code.end(), {0xb8, 42, 0, 0, 0, 0xc3});
    code.insert(code.end(), {0xb8, 99, 0, 0, 0, 0xc3});
    code.resize(0x1f0);
    writeU64(code, 0x1e0, kEntryVa + 0x1e8);
    writeU32(code, 0x1e8, 0x1d0);
    writeU32(code, 0x1ec, 0x1d6);
    Bytes pe = makePe(code);
    writeU32(pe, 0x1ac, 0xe0000020);
    LiftRequest request{pe, Va{kEntryVa}, LiftLimits{churn ? 500u : 140u, 2000}};
    request.options.mode = LiftMode::Static;
    request.options.recover_dispatch = true;
    auto lifted = LiftService{}.lift(std::move(request));
    if (!expect(static_cast<bool>(lifted), "opaque file load cancellation dispatch lifts" +
                    (lifted ? std::string{} : ": " + lifted.error().message))) {
      return false;
    }
    for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
      std::string error;
      auto compiled = compile(*ir, error);
      if (!expect(compiled.has_value(), "opaque load cancellation IR compiles: " + error)) {
        return false;
      }
      for (const unsigned scenario : {0u, 1u, 2u, 3u}) {
        if ((barrier && scenario != 0 && scenario != 3) || (!barrier && scenario == 3)) {
          continue;
        }
        CancellationMemory memory;
        memory.memory.backing.image.image = pe;
        memory.memory.polls = {0, 0, 1};
        memory.mutation = scenario;
        auto state = runtimeLoopState(3, 0x8000);
        const auto expected_r10 = state.gpr[10] + (churn ? 90 : 0);
        const GuestMemoryV1 callbacks{&memory, read, write};
        const auto exit = compiled->function(&state, &callbacks);
        const auto context = " [barrier=" + std::to_string(barrier) +
                             ", churn=" + std::to_string(churn) +
                             ", optimized=" + std::to_string(ir == &lifted.value().optimized_ir) +
                             ", mutation=" + std::to_string(scenario) +
                             ", exit=" + std::to_string(exit) +
                             ", rip=" + std::to_string(state.rip) +
                             ", r13=" + std::to_string(state.gpr[13]) +
                             ", demand_reads=" + std::to_string(memory.demand_reads) + "]";
        ok &= expect(exit == static_cast<std::uint32_t>(
                                scenario == 0 ? LiftExitCode::ReturnPending
                                              : LiftExitCode::IndirectTargetPending) &&
                         state.rip == kEntryVa + (scenario == 0 ? 0x1d5 : 0x1d6) &&
                         state.gpr[0] == (scenario == 0 ? 42 : kEntryVa + 40) &&
                         state.gpr[4] == kStackTop &&
                         state.gpr[10] == expected_r10 &&
                         state.gpr[13] == kEntryVa + (scenario == 1 || scenario == 3 ? 0x1ec : 0x1e8) &&
                         state.gpr[11] == kEntryVa + (scenario == 0 ? 0x1d0 : 0x1d6) &&
                         memory.cell_reads == 1 && memory.demand_reads == 1 &&
                         memory.memory.writes == 4 && memory.memory.next_poll == 3 &&
                         memory.second_polls == (barrier ? 3u : 0u),
                     "acyclic opaque LOAD XOR cancellation recovers file-backed demand target, "
                     "while real image/header-stack mutations retain the actual guarded handoff" + context);
      }
    }
  }
  return ok;
}

bool testRecoveredDispatchFlatMemory() {
  bool ok = true;
  for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
    // Keep the backing allocation stable while constructing its rebased PE.
    Bytes mapped = makePe({});
    const auto entry = reinterpret_cast<std::uint64_t>(mapped.data()) + kSectionRawOffset;
    const RecoveryFixture fixture{entry};
    std::array<std::uint8_t, 0x400> stack{};
    std::uint64_t poll = 1;
    LiftRequest request{fixture.pe, Va{entry}, LiftLimits{100, 2000}};
    request.options.mode = mode;
    request.options.memory = MemoryModel::Flat;
    request.options.recover_dispatch = true;
    auto lifted = LiftService{}.lift(std::move(request));
    if (!expect(static_cast<bool>(lifted), "flat relocated recovery lifts" +
                    (lifted ? std::string{} : ": " + lifted.error().message))) {
      return false;
    }
    for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
      std::string error;
      auto compiled = compile(*ir, error);
      if (!expect(compiled.has_value(), "flat relocated recovery compiles: " + error)) {
        return false;
      }
      std::memcpy(mapped.data(), fixture.pe.data(), mapped.size());
      GuestCpuStateV1 state{};
      state.gpr[4] = reinterpret_cast<std::uint64_t>(stack.data() + 0x300);
      state.gpr[6] = reinterpret_cast<std::uint64_t>(&poll);
      state.rflags = 2;
      state.mxcsr = 0x1f80;
      const GuestMemoryV1 callbacks{};
      const auto exit = compiled->function(&state, &callbacks);
      ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                       state.rip == entry + 0x145 && state.gpr[0] == 42 && state.gpr[9] == 22,
                   "flat runtime joins route only the actual relocated target to recursive RET");
      for (unsigned slot = 0; slot < RecoveryFixture::count; ++slot) {
        std::uint64_t actual = 0;
        std::memcpy(&actual, mapped.data() + kSectionRawOffset + RecoveryFixture::table + slot * 8, 8);
        ok &= expect(actual == entry + (slot % 2 == 0 ? 0xc0 : 0xe0),
                     "flat relocation preserves every slot's own initial offset");
      }
    }
  }
  return ok;
}

std::size_t specializedHeaderCount(const std::string& ir, std::uint64_t address) {
  llvm::LLVMContext context;
  llvm::SMDiagnostic diagnostic;
  auto module = llvm::parseAssemblyString(ir, diagnostic, context);
  if (!expect(static_cast<bool>(module), "header-key regression IR parses")) {
    return 0;
  }
  const std::string prefix = "runtime.loop." + std::to_string(address) + ".specialized.";
  std::size_t count = 0;
  for (const auto& function : *module) {
    for (const auto& block : function) {
      count += block.getName().starts_with(prefix);
    }
  }
  return count;
}

// Two literal control phases share a dispatcher while both data and repetition
// counts remain architectural inputs. No handler address comes from image bytes.
struct HeaderPcFixture {
  static constexpr std::size_t dispatch = 0x40, first = 0x80;
  static constexpr std::size_t second = 0xc0, done = 0x100;
  Bytes pe;

  explicit HeaderPcFixture(bool stack_pc, bool unknown_next = false) {
    Bytes code;
    const auto relative = [&](std::initializer_list<std::uint8_t> opcode,
                              std::size_t destination) {
      code.insert(code.end(), opcode);
      const auto end = code.size() + 4;
      code.resize(end);
      writeU32(code, end - 4, static_cast<std::uint32_t>(destination - end));
    };
    const auto pc = [&](std::uint8_t value) {
      if (stack_pc) {
        code.insert(code.end(), {0xc7, 0x44, 0x24, 0x20, value, 0, 0, 0});
      } else {
        code.insert(code.end(), {0x41, 0xbb, value, 0, 0, 0});
      }
    };
    appendMovRax(code, kEntryVa + 12);
    code.insert(code.end(), {0xff, 0xe0});
    pc(0);
    if (stack_pc) {
      code.insert(code.end(), {0x4c, 0x89, 0x44, 0x24, 0x28}); // [rsp+40]=r8
    }
    relative({0xe9}, dispatch);
    code.resize(dispatch, 0x90);
    if (stack_pc) {
      code.insert(code.end(), {0x83, 0x7c, 0x24, 0x20, 0});
    } else {
      code.insert(code.end(), {0x41, 0x83, 0xfb, 0});
    }
    relative({0x0f, 0x84}, first);
    if (stack_pc) {
      code.insert(code.end(), {0x83, 0x7c, 0x24, 0x20, 1});
    } else {
      code.insert(code.end(), {0x41, 0x83, 0xfb, 1});
    }
    relative({0x0f, 0x84}, second);
    code.insert(code.end(), {0x41, 0xff, 0xe3}); // unknown pc: hand off, never guess
    code.resize(first, 0x90);
    code.insert(code.end(), {0x48, 0x85, 0xc9});
    const auto transition = code.size();
    relative({0x0f, 0x84}, 0); // patched after the first phase's data loop
    if (stack_pc) {
      code.insert(code.end(), {0x48, 0x8b, 0x44, 0x24, 0x28, 0x48, 0x01, 0xd0,
                               0x48, 0x89, 0x44, 0x24, 0x28});
    } else {
      code.insert(code.end(), {0x49, 0x01, 0xd0}); // add r8,rdx
    }
    code.insert(code.end(), {0x48, 0xff, 0xc9});
    relative({0xe9}, dispatch);
    writeU32(code, transition + 2,
             static_cast<std::uint32_t>(code.size() - (transition + 6)));
    if (unknown_next) {
      code.insert(code.end(), {0x49, 0x89, 0xdb}); // mov r11,rbx: not a literal
    } else {
      pc(1);
    }
    relative({0xe9}, dispatch);
    code.resize(second, 0x90);
    code.insert(code.end(), {0x4d, 0x85, 0xc9}); // test r9,r9
    relative({0x0f, 0x84}, done);
    if (stack_pc) {
      code.insert(code.end(), {0x48, 0x8b, 0x44, 0x24, 0x28, 0x4c, 0x01, 0xd0,
                               0x48, 0x89, 0x44, 0x24, 0x28});
    } else {
      code.insert(code.end(), {0x4d, 0x01, 0xd0}); // add r8,r10
    }
    code.insert(code.end(), {0x49, 0xff, 0xc9});
    relative({0xe9}, dispatch);
    code.resize(done, 0x90);
    if (stack_pc) {
      code.insert(code.end(), {0x48, 0x8b, 0x44, 0x24, 0x28});
    } else {
      code.insert(code.end(), {0x4c, 0x89, 0xc0});
    }
    code.push_back(0xc3);
    pe = makePe(code);
  }
};

bool testRuntimeHeaderLiteralPc(bool stack_pc) {
  const HeaderPcFixture fixture{stack_pc};
  bool ok = true;
  for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
    for (const MemoryModel model : {MemoryModel::Callback, MemoryModel::Flat}) {
      for (const bool rax_only : {false, true}) {
        LiftRequest request{fixture.pe, Va{kEntryVa}, LiftLimits{240, 3000}};
        request.options.mode = mode;
        request.options.memory = model;
        if (rax_only) {
          request.options.live = LiveOutputs{1, false, false, false, false};
        }
        auto lifted = LiftService{}.lift(std::move(request));
        if (!expect(static_cast<bool>(lifted), "literal register/stack pc loop lifts" +
                        (lifted ? std::string{} : ": " + lifted.error().message))) {
          return false;
        }
        ok &= expect(specializedHeaderCount(lifted.value().raw_ir,
                                            kEntryVa + HeaderPcFixture::dispatch) >= 2,
                     "different literal pc phases have distinct certified headers");
        for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
          std::string error;
          auto compiled = compile(*ir, error);
          if (!expect(compiled.has_value(), "literal pc loop compiles: " + error)) {
            return false;
          }
          for (const std::uint64_t seed : {7ULL, 0x123456789ULL}) {
            LoopMemory memory;
            const auto top = model == MemoryModel::Flat
                ? reinterpret_cast<std::uintptr_t>(memory.backing.stack.data() + 0x300)
                : kStackTop;
            auto state = runtimeLoopState(37, 0);
            state.gpr[4] = top;
            state.gpr[2] = 5;
            state.gpr[8] = seed;
            state.gpr[9] = 73;
            state.gpr[10] = 11;
            const auto initial = state;
            GuestMemoryV1 callbacks{&memory, &readLoopMemory, &writeLoopMemory};
            const auto exit = compiled->function(&state, &callbacks);
            const auto result = seed + 37 * 5 + 73 * 11;
            ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                             state.gpr[0] == result,
                         "same pc reuses runtime data for repetitions beyond the emitted prefix");
            if (rax_only) {
              auto expected = initial;
              expected.gpr[0] = result;
              ok &= expect(std::memcmp(&state, &expected, sizeof(state)) == 0,
                           "certified headers never publish unselected host fields");
            } else {
              ok &= expect(state.gpr[1] == 0 && state.gpr[9] == 0 &&
                               state.gpr[4] == top &&
                               state.rip == kEntryVa + HeaderPcFixture::done +
                                                (stack_pc ? 5 : 3),
                           "both pc phases preserve complete internal loop-carried state");
            }
            if (stack_pc) {
              std::uint64_t stored = 0;
              std::memcpy(&stored, memory.backing.stack.data() + 0x300 + 40, 8);
              ok &= expect(stored == result,
                           "stack data is runtime-carried, never seeded from the first visit");
            }
            if (model == MemoryModel::Flat) {
              ok &= expect(memory.reads == 0 && memory.writes == 0,
                           "header stack seeding performs no callback transaction");
            }
          }
        }
      }
    }
  }
  return ok;
}

bool testRuntimeHeaderMissingPc() {
  const HeaderPcFixture fixture{false, true};
  bool ok = true;
  for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
    LiftRequest request{fixture.pe, Va{kEntryVa}, LiftLimits{300, 4000}};
    request.options.mode = mode;
    auto lifted = LiftService{}.lift(std::move(request));
    if (!expect(static_cast<bool>(lifted), "unknown pc after literal cycle lifts")) {
      return false;
    }
    ok &= expect(specializedHeaderCount(lifted.value().raw_ir,
                                        kEntryVa + HeaderPcFixture::dispatch) != 0,
                 "missing-pc regression first establishes a literal-pc header");
    for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
      std::string error;
      auto compiled = compile(*ir, error);
      if (!expect(compiled.has_value(), "unknown-pc loop compiles: " + error)) {
        return false;
      }
      for (const std::uint64_t next_pc : {1ULL, 0x9000ULL}) {
        LoopMemory memory;
        auto state = runtimeLoopState(37, 0);
        state.gpr[2] = 5;
        state.gpr[3] = next_pc;
        state.gpr[9] = 41;
        state.gpr[10] = 3;
        const GuestMemoryV1 callbacks{&memory, &readLoopMemory, &writeLoopMemory};
        const auto exit = compiled->function(&state, &callbacks);
        const bool external = next_pc != 1;
        ok &= expect(exit == static_cast<std::uint32_t>(
                                external ? LiftExitCode::IndirectTargetPending
                                         : LiftExitCode::ReturnPending) &&
                         state.gpr[8] == 7 + 37 * 5 + (external ? 0 : 41 * 3) &&
                         state.gpr[11] == next_pc && state.gpr[4] == kStackTop &&
                         state.rip == (external ? next_pc
                                               : kEntryVa + HeaderPcFixture::done + 3),
                     "a missing literal cannot enter a differently certified pc header");
      }
    }
  }
  return ok;
}

bool testRuntimeHeaderCallRetProjection() {
  bool ok = true;
  for (const unsigned variant : {0u, 1u, 2u}) {
    const bool immediate = variant == 1;
    const bool ancestor = variant == 2;
    constexpr std::size_t dispatch = 0x40, done = 0x90;
    Bytes code;
    const auto relative = [&](std::initializer_list<std::uint8_t> opcode,
                              std::size_t destination) {
      code.insert(code.end(), opcode);
      const auto end = code.size() + 4;
      code.resize(end);
      writeU32(code, end - 4, static_cast<std::uint32_t>(destination - end));
    };
    appendMovRax(code, kEntryVa + 12);
    code.insert(code.end(), {0xff, 0xe0});
    appendMovRax(code, kEntryVa + 0x100);
    code.insert(code.end(), {0x48, 0x89, 0x44, 0x24, 0x20});
    relative({0xe9}, dispatch);
    code.resize(dispatch, 0x90);
    code.insert(code.end(), {0x48, 0x85, 0xc9});
    relative({0x0f, 0x84}, done);
    if (immediate) {
      code.insert(code.end(), {0x48, 0x83, 0xec, 0x10});
    }
    code.insert(code.end(), {0x48, 0x8b, 0x44, 0x24,
                             static_cast<std::uint8_t>(immediate ? 0x30 : 0x20),
                             0xff, 0xd0});
    const auto continuation = code.size();
    relative({0xe9}, dispatch);
    code.resize(done, 0x90);
    code.insert(code.end(), {0x4c, 0x89, 0xc0, 0xc3});
    for (const unsigned phase : {0u, 1u}) {
      code.resize(0x100 + phase * 0x40, 0x90);
      if (ancestor) {
        relative({0xe8}, 0x180 + phase * 0x40);
        code.push_back(0xc3); // its inner RET deliberately skips this continuation
      }
      if (!ancestor) {
        appendMovRax(code, kEntryVa + (phase == 0 ? 0x140 : 0x100));
        code.insert(code.end(), {0x48, 0x89, 0x44, 0x24,
                                 static_cast<std::uint8_t>(immediate ? 0x38 : 0x28),
                                 static_cast<std::uint8_t>(phase == 0 ? 0x49 : 0x4d),
                                 0x01, 0xd0, 0x48, 0xff, 0xc9, 0x31, 0xc0});
        if (immediate) {
          code.insert(code.end(), {0xc2, 0x10, 0});
        } else {
          code.push_back(0xc3);
        }
      }
    }
    if (ancestor) {
      for (const unsigned phase : {0u, 1u}) {
        code.resize(0x180 + phase * 0x40, 0x90);
        appendMovRax(code, kEntryVa + (phase == 0 ? 0x140 : 0x100));
        code.insert(code.end(), {0x48, 0x89, 0x44, 0x24, 0x30,
                                 static_cast<std::uint8_t>(phase == 0 ? 0x49 : 0x4d),
                                 0x01, 0xd0, 0x48, 0xff, 0xc9});
        appendMovRax(code, kEntryVa + continuation);
        code.insert(code.end(), {0x48, 0x89, 0x04, 0x24, 0x31, 0xc0, 0xc2, 8, 0});
      }
    }
    const auto pe = makePe(code);
    for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
      LiftRequest request{pe, Va{kEntryVa}, LiftLimits{500, 6000}};
      request.options.mode = mode;
      auto lifted = LiftService{}.lift(std::move(request));
      if (!expect(static_cast<bool>(lifted), "CALL/RET destination-state projection lifts" +
                      (lifted ? std::string{} : ": " + lifted.error().message))) {
        return false;
      }
      for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
        std::string error;
        auto compiled = compile(*ir, error);
        if (!expect(compiled.has_value(), "projected CALL/RET loop compiles: " + error)) {
          return false;
        }
        LoopMemory memory;
        auto state = runtimeLoopState(41, 0);
        state.gpr[2] = 5;
        state.gpr[10] = 11;
        const GuestMemoryV1 callbacks{&memory, &readLoopMemory, &writeLoopMemory};
        const auto exit = compiled->function(&state, &callbacks);
        ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                         state.gpr[0] == 7 + 21 * 5 + 20 * 11 &&
                         state.gpr[1] == 0 && state.gpr[4] == kStackTop &&
                         state.rip == kEntryVa + done + 3 &&
                         memory.writes == 1 + 41 * (ancestor ? 4 : 2) &&
                         memory.reads == (mode == LiftMode::Guarded ? 82 : 0),
                     "RET/RET imm16/ancestor returns rebase stack pc once and transact once");
      }
    }
  }
  return ok;
}

bool testRuntimeHeaderUncertifiedStackBytes() {
  bool ok = true;
  // Alias invalidation, partial unknown overwrite, partial initialization,
  // guarded read corruption/failure, and an absolute RSP (not a stack root).
  for (const unsigned variant : {0u, 1u, 2u, 3u, 4u}) {
    Bytes code;
    appendMovRax(code, kEntryVa + 12);
    code.insert(code.end(), {0xff, 0xe0, 0x41, 0xbb, 0, 0, 0, 0});
    if (variant == 4) {
      code.insert(code.end(), {0x48, 0xbc});
      appendU64(code, kStackTop);
    }
    appendMovRax(code, kEntryVa + 0xc0);
    if (variant == 2) {
      code.insert(code.end(), {0x89, 0x44, 0x24, 0x20});
    } else {
      code.insert(code.end(), {0x48, 0x89, 0x44, 0x24, 0x20});
    }
    code.resize(0x50, 0x90);
    code.insert(code.end(), {0x48, 0x85, 0xc9, 0x74, 0x2b}); // done at +0x80
    if (variant == 0) {
      code.insert(code.end(), {0x48, 0x89, 0x1f}); // unknown alias [rdi]=rbx
    } else if (variant == 1) {
      code.insert(code.end(), {0x66, 0x89, 0x5c, 0x24, 0x22}); // unknown middle word
    }
    code.insert(code.end(), {0x48, 0xff, 0xc9, 0xeb});
    code.push_back(static_cast<std::uint8_t>(0x50 - (code.size() + 1)));
    code.resize(0x80, 0x90);
    code.insert(code.end(), {0x48, 0x8b, 0x44, 0x24, 0x20, 0xff, 0xe0});
    code.resize(0xc0, 0x90);
    code.insert(code.end(), {0xb8, 42, 0, 0, 0, 0xc3});
    for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
      LiftRequest request{makePe(code), Va{kEntryVa}, LiftLimits{150, 2000}};
      request.options.mode = mode;
      request.options.retry_recovery = false;
      auto lifted = LiftService{}.lift(std::move(request));
      if (!expect(static_cast<bool>(lifted), "uncertified stack-byte regression lifts")) {
        return false;
      }
      ok &= expect(lifted.value().raw_ir.find("runtime.loop.") != std::string::npos,
                   "stack-byte rejection is exercised after a real runtime header");
      for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
        std::string error;
        auto compiled = compile(*ir, error);
        if (!expect(compiled.has_value(), "uncertified stack bytes compile: " + error)) {
          return false;
        }
        for (const unsigned scenario : {0u, 1u}) {
          LoopMemory memory;
          writeLoopQword(memory.backing.stack.data() + 0x320, kEntryVa + 0xc0);
          auto state = runtimeLoopState(37, 0);
          state.gpr[3] = variant == 0 ? 0x9000 : 0x6000;
          state.gpr[7] = kStackTop + 32;
          if (variant == 3) {
            memory.corrupt_return_read = scenario == 0 ? 1 : 0;
            memory.fail_read = scenario == 1 ? 1 : 0;
          }
          const GuestMemoryV1 callbacks{&memory, &readLoopMemory, &writeLoopMemory};
          const auto exit = compiled->function(&state, &callbacks);
          if (variant == 3) {
            const bool guarded = mode == LiftMode::Guarded;
            const auto expected_exit = !guarded ? LiftExitCode::ReturnPending
                : scenario == 0 ? LiftExitCode::SpeculationMismatch : LiftExitCode::MemoryFault;
            ok &= expect(exit == static_cast<std::uint32_t>(expected_exit) &&
                             state.rip == kEntryVa + (guarded ? 0x80 : 0xc5) &&
                             memory.reads == (guarded ? 1 : 0) && memory.writes == 1,
                         "certified stack bytes retain Guarded mismatch/fault transactions");
          } else {
            const auto target = memory.backing.stackValue(kStackTop + 32);
            ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::IndirectTargetPending) &&
                             state.rip == target && state.gpr[0] == target &&
                             state.gpr[1] == 0 && state.gpr[4] == kStackTop &&
                             memory.reads == 1 &&
                             memory.writes == 1 + (variant < 2 ? 37 : 0),
                         "invalidated, partly unknown, or absolute facts never certify a full stack target");
          }
        }
      }
    }
  }
  return ok;
}

bool testRuntimeHeaderKeySaturation(bool retry_recovery) {
  bool ok = true;
  for (const bool invariant : {true, false}) {
    Bytes code;
    appendMovRax(code, kEntryVa + 12);
    code.insert(code.end(), {0xff, 0xe0, 0x48, 0xbb});
    appendU64(code, kEntryVa + 0x100);
    if (invariant) {
      code.insert(code.end(), {0x41, 0xbb, 0, 0, 0, 0});
    }
    code.resize(0x40, 0x90);
    code.insert(code.end(), {
        0x48, 0x85, 0xc9, 0x74, 0,          // jz finish
        0x48, 0x85, 0xd2, 0x74, 3,          // fixed sibling skips inc r11
        0x49, 0xff, 0xc3});
    if (!invariant) {
      code.insert(code.end(), {0x48, 0xff, 0xc0, 0x48, 0x83, 0xf3, 8}); // inc rax; xor rbx,8
    }
    code.insert(code.end(), {
        0x49, 0xff, 0xc0, 0x48, 0xff, 0xc9, // inc r8; dec rcx
        0xeb, 0});
    code.back() = static_cast<std::uint8_t>(0x40 - code.size());
    code[0x44] = static_cast<std::uint8_t>(code.size() - 0x45);
    code.insert(code.end(), {0xff, 0xe3});    // finish: jmp rbx
    code.resize(0x100, 0x90);
    // Every concretely reached prefix target is a valid instruction boundary.
    // After the empty meet, the runtime target remains an honest handoff.
    for (unsigned target = 0; target < 2; ++target) {
      code.insert(code.end(), {0xb8, 42, 0, 0, 0, 0xc3, 0x90, 0x90});
    }
    for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
      LiftRequest request{makePe(code), Va{kEntryVa}, LiftLimits{1200, 16000}};
      request.options.mode = mode;
      request.options.retry_recovery = retry_recovery;
      const bool recovers = retry_recovery && mode == LiftMode::Guarded && !invariant;
      auto lifted = LiftService{}.lift(std::move(request));
      if (!expect(static_cast<bool>(lifted), "changing concrete keys saturate without raising limits" +
                      (lifted ? std::string{} : ": " + lifted.error().message))) {
        return false;
      }
      for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
        std::string error;
        auto compiled = compile(*ir, error);
        if (!expect(compiled.has_value(), "saturated header keys compile: " + error)) {
          return false;
        }
        for (const std::uint64_t growing : {0ULL, 1ULL}) {
          LoopMemory memory;
          auto state = runtimeLoopState(37, 0);
          state.gpr[2] = growing;
          state.gpr[11] = 0;
          const GuestMemoryV1 callbacks{&memory, &readLoopMemory, &writeLoopMemory};
          const auto exit = compiled->function(&state, &callbacks);
          ok &= expect(exit == static_cast<std::uint32_t>(
                                  invariant || recovers ? LiftExitCode::ReturnPending
                                                        : LiftExitCode::IndirectTargetPending) &&
                           state.rip == kEntryVa + (invariant ? 0x105 : recovers ? 0x10d : 0x108) &&
                           state.gpr[0] == (invariant || recovers ? 42 : kEntryVa + 12 + 37) &&
                           state.gpr[8] == 44 && state.gpr[1] == 0 &&
                           state.gpr[11] == (growing ? 37 : 0) &&
                           state.gpr[4] == kStackTop && memory.reads == 0 && memory.writes == 0,
                       "saturation retains certified invariants or commits a truthful empty-meet handoff");
        }
      }
    }
  }
  return ok;
}

bool expectNoFiniteDispatcherControl(const std::string& ir) {
  llvm::LLVMContext context;
  llvm::SMDiagnostic diagnostic;
  auto module = llvm::parseAssemblyString(ir, diagnostic, context);
  if (!expect(module != nullptr, "runtime-loop structural regression parses")) {
    return false;
  }
  auto* function = module->getFunction("lifted");
  if (!expect(function != nullptr, "runtime-loop structural regression has an entry")) {
    return false;
  }
  llvm::DominatorTree dominators(*function);
  llvm::LoopInfo loops(dominators);
  bool ok = true;
  for (const auto& block : *function) {
    std::vector<const llvm::Value*> pending;
    if (const auto* branch = llvm::dyn_cast<llvm::BranchInst>(block.getTerminator());
        branch && branch->isConditional()) {
      pending.push_back(branch->getCondition());
    } else if (const auto* dispatch = llvm::dyn_cast<llvm::SwitchInst>(block.getTerminator())) {
      pending.push_back(dispatch->getCondition());
    }
    std::set<const llvm::Value*> visited;
    while (!pending.empty()) {
      const auto* value = pending.back();
      pending.pop_back();
      const auto* instruction = llvm::dyn_cast<llvm::Instruction>(value);
      if (!visited.insert(value).second || instruction == nullptr) {
        continue;
      }
      if (const auto* phi = llvm::dyn_cast<llvm::PHINode>(instruction)) {
        ok &= expect(!isCyclicDispatcherLabel(*phi, loops),
                     "no finite-label runtime header drives control");
      }
      if (!llvm::isa<llvm::CallBase>(instruction) && !llvm::isa<llvm::LoadInst>(instruction)) {
        for (const auto& operand : instruction->operands()) {
          pending.push_back(operand.get());
        }
      }
    }
  }
  return ok;
}

bool testDispatcherEffectfulConditionalLatch() {
  const std::string raw = R"(
define i32 @lifted(ptr %state, ptr %memory) {
entry:
  %initial = load i64, ptr %state
  %count.ptr = getelementptr i64, ptr %state, i64 1
  %limit = load i64, ptr %count.ptr
  %phase.ptr = getelementptr i64, ptr %state, i64 2
  %rip.ptr = getelementptr i8, ptr %state, i64 128
  br label %header
header:
  %phase = phi i32 [11, %entry], [%next.phase, %latch]
  %value = phi i64 [%initial, %entry], [%next.value, %latch]
  %counter = phi i64 [0, %entry], [%increment, %latch]
  switch i32 %phase, label %done [
    i32 11, label %left
    i32 22, label %right
  ]
left:
  %left.shift = shl i64 %value, 1
  %left.value = add i64 %left.shift, %counter
  %left.bit = and i64 %left.value, 1
  %left.condition = icmp eq i64 %left.bit, 0
  %left.phase = select i1 %left.condition, i32 22, i32 11
  br label %latch
right:
  %right.value = xor i64 %value, 4660
  %right.bit = and i64 %counter, 1
  %right.condition = icmp eq i64 %right.bit, 0
  %right.phase = select i1 %right.condition, i32 11, i32 33
  br label %latch
latch:
  %next.phase = phi i32 [%left.phase, %left], [%right.phase, %right]
  %next.value = phi i64 [%left.value, %left], [%right.value, %right]
  %trace.ptr = getelementptr i64, ptr %memory, i64 %counter
  store i64 %next.value, ptr %trace.ptr, align 8
  %increment = add i64 %counter, 1
  %more = icmp ult i64 %increment, %limit
  br i1 %more, label %header, label %done, !llvm.loop !0
done:
  %result = phi i64 [%value, %header], [%next.value, %latch]
  %steps = phi i64 [%counter, %header], [%increment, %latch]
  %last.phase = phi i32 [%phase, %header], [%next.phase, %latch]
  %last.phase.wide = zext i32 %last.phase to i64
  store i64 %result, ptr %state
  store i64 %steps, ptr %count.ptr
  store i64 %last.phase.wide, ptr %phase.ptr
  store i64 32768, ptr %rip.ptr
  ret i32 1
}
!0 = distinct !{!0, !1}
!1 = !{!"llvm.loop.unroll.disable"}
)";
  std::string optimized;
  auto variants = compileDispatcherVariants(raw, optimized);
  if (!variants) {
    return false;
  }
  bool ok = expectNoFiniteDispatcherControl(optimized);
  for (const std::uint64_t limit : {1ULL, 2ULL, 5ULL, 31ULL}) {
    for (const std::uint64_t seed : {0ULL, 1ULL, 0x8000000000000001ULL, ~0ULL}) {
      auto initial = runtimeLoopState(limit, 0);
      initial.gpr[0] = seed;
      auto expected = initial;
      std::array<std::uint64_t, 32> expected_trace;
      expected_trace.fill(0xfeedface);
      std::uint64_t value = seed, steps = 0, phase = 11;
      do {
        if (phase == 11) {
          value = (value << 1) + steps;
          phase = (value & 1) == 0 ? 22 : 11;
        } else if (phase == 22) {
          value ^= 4660;
          phase = (steps & 1) == 0 ? 11 : 33;
        } else {
          break;
        }
        expected_trace[steps++] = value;
      } while (steps < limit);
      expected.gpr[0] = value;
      expected.gpr[1] = steps;
      expected.gpr[2] = phase;
      expected.rip = 32768;
      for (auto& compiled : *variants) {
        auto state = initial;
        std::array<std::uint64_t, 32> trace;
        trace.fill(0xfeedface);
        const auto exit = compiled.function(
            &state, reinterpret_cast<const GuestMemoryV1*>(trace.data()));
        ok &= expect(exit == static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                         std::memcmp(&state, &expected, sizeof(state)) == 0 &&
                         trace == expected_trace,
                     "conditional-latch threading preserves every ordered write and both real exits");
      }
    }
  }
  return ok;
}

bool testDispatcherNonControlCarryPhi() {
  // The independent carry-width PHI is observable through RFLAGS only. It
  // must not split the real finite dispatcher into mutually recursive loops.
  const std::string raw = R"(
define i32 @lifted(ptr %state, ptr %memory) {
entry:
  %initial = load i64, ptr %state
  %count.ptr = getelementptr i64, ptr %state, i64 1
  %limit = load i64, ptr %count.ptr
  %phase.ptr = getelementptr i64, ptr %state, i64 2
  %flags.ptr = getelementptr i8, ptr %state, i64 136
  %rip.ptr = getelementptr i8, ptr %state, i64 128
  br label %header
header:
  %carry.state = phi i33 [11, %entry], [%next.carry, %latch]
  %phase = phi i32 [11, %entry], [%next.phase, %latch]
  %value = phi i64 [%initial, %entry], [%next.value, %latch]
  %counter = phi i64 [0, %entry], [%increment, %latch]
  %difference = sub i33 %carry.state, 22
  %carry.bit = lshr i33 %difference, 32
  %carry = zext i33 %carry.bit to i64
  %flags = or i64 %carry, 2
  store i64 %flags, ptr %flags.ptr
  %low = icmp ult i32 %phase, 22
  br i1 %low, label %low.tree, label %high.tree
low.tree:
  %is.left = icmp eq i32 %phase, 11
  br i1 %is.left, label %left, label %invalid
high.tree:
  switch i32 %phase, label %invalid [
    i32 22, label %right
    i32 33, label %done
  ]
left:
  %left.shift = shl i64 %value, 1
  %left.value = add i64 %left.shift, %counter
  %left.bit = and i64 %left.value, 1
  %left.condition = icmp eq i64 %left.bit, 0
  %left.phase = select i1 %left.condition, i32 22, i32 11
  %left.carry = select i1 %left.condition, i33 4294967318, i33 11
  br label %latch
right:
  %right.value = xor i64 %value, 4660
  %right.bit = and i64 %counter, 1
  %right.condition = icmp eq i64 %right.bit, 0
  %right.phase = select i1 %right.condition, i32 11, i32 33
  %right.carry = select i1 %right.condition, i33 11, i33 4294967329
  br label %latch
latch:
  %next.carry = phi i33 [%left.carry, %left], [%right.carry, %right]
  %next.phase = phi i32 [%left.phase, %left], [%right.phase, %right]
  %next.value = phi i64 [%left.value, %left], [%right.value, %right]
  %trace.ptr = getelementptr i64, ptr %memory, i64 %counter
  store i64 %next.value, ptr %trace.ptr, align 8
  %increment = add i64 %counter, 1
  %more = icmp ult i64 %increment, %limit
  br i1 %more, label %header, label %done, !llvm.loop !0
done:
  %result = phi i64 [%value, %high.tree], [%next.value, %latch]
  %steps = phi i64 [%counter, %high.tree], [%increment, %latch]
  %last.phase = phi i32 [%phase, %high.tree], [%next.phase, %latch]
  %last.phase.wide = zext i32 %last.phase to i64
  store i64 %result, ptr %state
  store i64 %steps, ptr %count.ptr
  store i64 %last.phase.wide, ptr %phase.ptr
  store i64 36864, ptr %rip.ptr
  ret i32 1
invalid:
  ret i32 11
}
!0 = distinct !{!0, !1}
!1 = !{!"llvm.loop.unroll.disable"}
)";
  std::string optimized;
  auto variants = compileDispatcherVariants(raw, optimized);
  if (!variants) {
    return false;
  }
  bool ok = expectNoFiniteDispatcherControl(optimized);
  for (const std::uint64_t limit : {1ULL, 2ULL, 5ULL, 31ULL}) {
    for (const std::uint64_t seed : {0ULL, 1ULL, 0x8000000000000001ULL, ~0ULL}) {
      auto initial = runtimeLoopState(limit, 0);
      initial.gpr[0] = seed;
      auto expected = initial;
      std::array<std::uint64_t, 32> expected_trace;
      expected_trace.fill(0xfeedface);
      std::uint64_t value = seed, steps = 0, phase = 11, carry_state = 11;
      for (;;) {
        expected.rflags = 2 | (((carry_state - 22) >> 32) & 1);
        if (phase == 11) {
          value = (value << 1) + steps;
          const bool choose = (value & 1) == 0;
          phase = choose ? 22 : 11;
          carry_state = choose ? 4294967318ULL : 11;
        } else if (phase == 22) {
          value ^= 4660;
          const bool choose = (steps & 1) == 0;
          phase = choose ? 11 : 33;
          carry_state = choose ? 11 : 4294967329ULL;
        } else {
          break;
        }
        expected_trace[steps++] = value;
        if (steps == limit) {
          break;
        }
      }
      expected.gpr[0] = value;
      expected.gpr[1] = steps;
      expected.gpr[2] = phase;
      expected.rip = 36864;
      for (auto& compiled : *variants) {
        auto state = initial;
        std::array<std::uint64_t, 32> trace;
        trace.fill(0xfeedface);
        const auto exit = compiled.function(
            &state, reinterpret_cast<const GuestMemoryV1*>(trace.data()));
        ok &= expect(exit == static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                         std::memcmp(&state, &expected, sizeof(state)) == 0 &&
                         trace == expected_trace,
                     "carry-only finite state preserves flags, ordered latch writes and real exits");
      }
    }
  }
  return ok;
}

bool testSaturatedRuntimeTableInvariant() {
  Bytes code;
  const auto relative = [&](std::initializer_list<std::uint8_t> opcode,
                            std::size_t destination) {
    code.insert(code.end(), opcode);
    const auto end = code.size() + 4;
    code.resize(end);
    writeU32(code, end - 4, static_cast<std::uint32_t>(destination - end));
  };
  appendMovRax(code, kEntryVa + 12);
  code.insert(code.end(), {0xff, 0xe0, 0x49, 0xb8}); // hoisted table base
  appendU64(code, kEntryVa + 0x100);
  code.insert(code.end(), {0xba, 0x37, 0x9e, 0, 0, 0x45, 0x31, 0xdb,
                           0x45, 0x31, 0xd2});
  relative({0xe9}, 0x60);
  code.resize(0x60, 0x90);
  code.insert(code.end(), {0x41, 0x83, 0xe2, 1, 0x43, 0xff, 0x24, 0xd0});
  code.resize(0x80, 0x90);
  code.insert(code.end(), {0x85, 0xc9});
  relative({0x0f, 0x84}, 0xc0);
  code.insert(code.end(), {0xd1, 0xc2, 0x8d, 0x41, 0xff, 0x21, 0xc1,
                           0x49, 0xff, 0xc3, 0x41, 0xba, 1, 0, 0, 0});
  relative({0xe9}, 0x60);
  code.resize(0xa0, 0x90);
  code.insert(code.end(), {0x83, 0xc2, 3, 0x45, 0x31, 0xd2});
  relative({0xe9}, 0x60);
  code.resize(0xc0, 0x90);
  code.insert(code.end(), {0x89, 0xd0, 0xc3});
  code.resize(0x100, 0x90);
  appendU64(code, kEntryVa + 0x80);
  appendU64(code, kEntryVa + 0xa0);
  LiftRequest request{makePe(code), Va{kEntryVa}, LiftLimits{1200, 16000}};
  request.options.mode = LiftMode::Static;
  auto lifted = LiftService{}.lift(std::move(request));
  if (!expect(static_cast<bool>(lifted), "saturated CFF table retains its hoisted base" +
                  (lifted ? std::string{} : ": " + lifted.error().message))) {
    return false;
  }
  bool ok = expectNoFiniteDispatcherControl(lifted.value().optimized_ir);
  for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
    std::string error;
    auto compiled = compile(*ir, error);
    if (!expect(compiled.has_value(), "saturated CFF table compiles: " + error)) {
      return false;
    }
    for (const std::uint32_t input : {0u, 1u, 5u, 31u, 255u, ~0u}) {
      LoopMemory memory;
      memory.backing.image.image = makePe(code);
      auto state = runtimeLoopState(input, 0);
      std::uint32_t result = 0x9e37;
      for (auto bits = input; bits != 0; bits &= bits - 1) {
        result = std::rotl(result, 1) + 3;
      }
      const GuestMemoryV1 callbacks{&memory, &readLoopMemory, &writeLoopMemory};
      const auto exit = compiled->function(&state, &callbacks);
      ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                       state.gpr[0] == result && state.gpr[2] == result &&
                       state.gpr[1] == 0 && state.gpr[11] == std::popcount(input) &&
                       state.gpr[8] == kEntryVa + 0x100 && state.gpr[4] == kStackTop &&
                       state.rip == kEntryVa + 0xc2 && memory.reads == 0 && memory.writes == 0,
                   "raw/O2 CFF executes every data phase beyond the exact-key cap without a handoff");
    }
  }
  return ok;
}

bool testSaturatedRuntimeKeyWeakening() {
  bool ok = true;
  for (const bool stack : {false, true}) {
    for (const unsigned change : {0u, 1u, 2u}) {
      Bytes code;
      const auto relative = [&](std::initializer_list<std::uint8_t> opcode,
                                std::size_t destination) {
        code.insert(code.end(), opcode);
        const auto end = code.size() + 4;
        code.resize(end);
        writeU32(code, end - 4, static_cast<std::uint32_t>(destination - end));
      };
      appendMovRax(code, kEntryVa + 12);
      code.insert(code.end(), {0xff, 0xe0, 0x49, 0xb8});
      appendU64(code, kEntryVa + 0x100);
      code.insert(code.end(), {0x4c, 0x89, 0x44, 0x24, 0x20,
                               0x45, 0x31, 0xc9, 0x45, 0x31, 0xdb});
      relative({0xe9}, 0x60);
      code.resize(0x60, 0x90);
      code.insert(code.end(), {0x48, 0x85, 0xc9});
      relative({0x0f, 0x84}, 0x90);
      code.insert(code.end(), {0x49, 0xff, 0xc3, 0x48, 0xff, 0xc9});
      relative({0xe9}, 0x60);
      code.resize(0x90, 0x90);
      code.insert(code.end(), {0x4d, 0x85, 0xc9});
      relative({0x0f, 0x85}, 0xd0);
      if (stack) {
        if (change == 1) {
          code.insert(code.end(), {0xc6, 0x44, 0x24, 0x20, 0x10});
        } else if (change == 2) {
          code.insert(code.end(), {0x48, 0x89, 0x5c, 0x24, 0x20});
        }
      } else if (change == 1) {
        code.insert(code.end(), {0x49, 0xb8});
        appendU64(code, kEntryVa + 0x110);
      } else if (change == 2) {
        code.insert(code.end(), {0x49, 0x89, 0xd8}); // runtime RBX is not a literal
      }
      code.insert(code.end(), {0x41, 0xb9, 1, 0, 0, 0, 0xb9, 37, 0, 0, 0});
      relative({0xe9}, 0x60);
      code.resize(0xd0, 0x90);
      if (stack) {
        code.insert(code.end(), {0x48, 0x8b, 0x44, 0x24, 0x20, 0xff, 0xe0});
      } else {
        code.insert(code.end(), {0x41, 0xff, 0xe0});
      }
      code.resize(0x100, 0x90);
      code.insert(code.end(), {0xb8, 42, 0, 0, 0, 0xc3});
      code.resize(0x110, 0x90);
      code.insert(code.end(), {0xb8, 99, 0, 0, 0, 0xc3});
      for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
        LiftRequest request{makePe(code), Va{kEntryVa}, LiftLimits{1600, 20000}};
        request.options.retry_recovery = false;
        request.options.mode = mode;
        auto lifted = LiftService{}.lift(std::move(request));
        if (!expect(static_cast<bool>(lifted), "saturated key can weaken on future edges" +
                        (lifted ? std::string{} : ": " + lifted.error().message))) {
          return false;
        }
        for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
          std::string error;
          auto compiled = compile(*ir, error);
          if (!expect(compiled.has_value(), "weakened saturated keys compile: " + error)) {
            return false;
          }
          LoopMemory memory;
          auto state = runtimeLoopState(37, 0);
          state.gpr[3] = kEntryVa + 0x110;
          const GuestMemoryV1 callbacks{&memory, &readLoopMemory, &writeLoopMemory};
          const auto exit = compiled->function(&state, &callbacks);
          const auto target = kEntryVa + (change == 0 ? 0x100 : 0x110);
          ok &= expect(exit == static_cast<std::uint32_t>(change == 0
                                  ? LiftExitCode::ReturnPending : LiftExitCode::IndirectTargetPending) &&
                           state.rip == (change == 0 ? kEntryVa + 0x105 : target) &&
                           state.gpr[1] == 0 && state.gpr[11] == 74 &&
                           state.gpr[4] == kStackTop &&
                           memory.backing.stackValue(kStackTop + 32) ==
                               (stack ? target : kEntryVa + 0x100),
                       "changed/missing register or stack literals never enter an older seeded header "
                       "[stack=" + std::to_string(stack) + ",change=" + std::to_string(change) +
                       ",exit=" + std::to_string(exit) + ",rip=" + std::to_string(state.rip) + "]");
        }
      }
    }
  }
  return ok;
}

bool testRuntimeHeaderStackByteCap() {
  bool ok = true;
  for (const unsigned slots : {8u, 9u}) {
    Bytes code;
    appendMovRax(code, kEntryVa + 12);
    code.insert(code.end(), {0xff, 0xe0, 0x48, 0xbb});
    appendU64(code, kEntryVa + 0xc0);
    for (unsigned slot = 0; slot < slots; ++slot) {
      code.insert(code.end(), {0x48, 0xc7, 0x44, 0x24,
                               static_cast<std::uint8_t>(32 + slot * 8), 7, 0, 0, 0});
    }
    code.resize(0x80, 0x90);
    code.insert(code.end(), {0x48, 0x85, 0xc9, 0x74, 5,
                             0x48, 0xff, 0xc9, 0xeb, 0xf6, 0xff, 0xe3});
    code.resize(0xc0, 0x90);
    code.insert(code.end(), {0xb8, 42, 0, 0, 0, 0xc3});
    LiftRequest request{makePe(code), Va{kEntryVa}, LiftLimits{150, 2000}};
    request.options.mode = LiftMode::Static;
    auto lifted = LiftService{}.lift(std::move(request));
    if (!expect(static_cast<bool>(lifted), "64-byte header stack cap lifts")) {
      return false;
    }
    for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
      std::string error;
      auto compiled = compile(*ir, error);
      if (!expect(compiled.has_value(), "bounded stack key compiles: " + error)) {
        return false;
      }
      LoopMemory memory;
      auto state = runtimeLoopState(37, 0);
      const GuestMemoryV1 callbacks{&memory, &readLoopMemory, &writeLoopMemory};
      const auto exit = compiled->function(&state, &callbacks);
      ok &= expect(exit == static_cast<std::uint32_t>(slots == 8
                              ? LiftExitCode::ReturnPending : LiftExitCode::IndirectTargetPending) &&
                       state.rip == kEntryVa + (slots == 8 ? 0xc5 : 0xc0) &&
                       state.gpr[1] == 0 && state.gpr[4] == kStackTop &&
                       memory.reads == 0 && memory.writes == slots,
                   "64 certified bytes specialize; 72 bytes use an empty generic header without truncation");
    }
  }
  return ok;
}

bool testRuntimeHeaderDoesNotSeedCmovPc() {
  Bytes code;
  appendMovRax(code, kEntryVa + 12);
  code.insert(code.end(), {0xff, 0xe0, 0x49, 0xbb});
  appendU64(code, kEntryVa + 0x80);
  code.insert(code.end(), {0x48, 0xbb});
  appendU64(code, kEntryVa + 0x90);
  code.resize(0x40, 0x90);
  code.insert(code.end(), {
      0x48, 0x85, 0xc9, 0x74, 0x0c,       // jz dispatch (+0x51)
      0x48, 0x85, 0xd2, 0x4c, 0x0f, 0x45, 0xdb, // test rdx; cmovnz r11,rbx
      0x48, 0xff, 0xc9, 0xeb, 0xef,
      0x41, 0xff, 0xe3});
  code.resize(0x80, 0x90);
  code.insert(code.end(), {0xb8, 42, 0, 0, 0, 0xc3});
  code.resize(0x90, 0x90);
  code.insert(code.end(), {0xb8, 99, 0, 0, 0, 0xc3});
  bool ok = true;
  for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
    LiftRequest request{makePe(code), Va{kEntryVa}, LiftLimits{150, 2000}};
    request.options.mode = mode;
    request.options.retry_recovery = false;
    auto lifted = LiftService{}.lift(std::move(request));
    if (!expect(static_cast<bool>(lifted), "select-valued pc loop lifts")) {
      return false;
    }
    ok &= expect(specializedHeaderCount(lifted.value().raw_ir, kEntryVa + 0x40) != 0,
                 "CMOV safety is exercised in a key-certified header");
    for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
      std::string error;
      auto compiled = compile(*ir, error);
      if (!expect(compiled.has_value(), "CMOV pc loop compiles: " + error)) {
        return false;
      }
      for (const std::uint64_t selected : {0ULL, 1ULL}) {
        LoopMemory memory;
        auto state = runtimeLoopState(37, 0);
        state.gpr[2] = selected;
        const GuestMemoryV1 callbacks{&memory, &readLoopMemory, &writeLoopMemory};
        const auto exit = compiled->function(&state, &callbacks);
        ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::IndirectTargetPending) &&
                         state.rip == kEntryVa + (selected ? 0x90 : 0x80) &&
                         state.gpr[11] == state.rip && state.gpr[1] == 0 &&
                         state.gpr[0] == kEntryVa + 12 && state.gpr[4] == kStackTop,
                     "a select-valued pc is not seeded as either literal arm without a path split");
      }
    }
  }
  return ok;
}

bool testRuntimeJoinMemoryProvenance() {
  bool ok = true;
  for (unsigned variant = 0; variant < 3; ++variant) {
    const bool fresh = variant == 1;
    const bool trusted = variant == 2;
    Bytes code;
    appendMovRax(code, kEntryVa + 12);
    code.insert(code.end(), {
        0xff, 0xe0,
        0x48, 0x85, 0xc9, 0x74, 0x0e,     // header: test rcx,rcx; jz done
        0x48, 0x8b, 0x17, 0x48, 0xff, 0xc2, // mov rdx,[rdi]; inc rdx
        0x48, 0x89, 0x16,                 // mov [rsi],rdx (runtime aliases [rdi])
        0x48, 0xff, 0xc9, 0xeb, 0xed});    // dec rcx; jmp header
    if (fresh) {
      code.insert(code.end(), {
          0x48, 0xc7, 0x05, 0x16, 0, 0, 0, 9, 0, 0, 0}); // mov qword [rip+data],9
    }
    code.insert(code.end(), {
        0x48, 0x8b, 0x05, static_cast<std::uint8_t>(fresh ? 0x0f : 0x1a), 0, 0, 0,
        0xc3});                           // done: mov rax,[rip+data]; ret
    code.resize(64, 0x90);
    appendU64(code, 32);
    Bytes pe = makePe(code);
    if (!trusted) {
      writeU32(pe, 0x1ac, 0xe0000020); // Runtime writes target a writable image.
    }
    for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
      LiftRequest request{pe, Va{kEntryVa}, LiftLimits{70, 1000}};
      request.options.mode = mode;
      auto lifted = LiftService{}.lift(std::move(request));
      if (!expect(static_cast<bool>(lifted), "joined image/alias provenance lifts" +
                                               (lifted ? std::string{} : ": " + lifted.error().message))) {
        return false;
      }
      for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
        std::string error;
        auto compiled = compile(*ir, error);
        if (!expect(compiled.has_value(), "joined memory provenance compiles: " + error)) {
          return false;
        }
        for (const std::uint64_t count : {0ULL, 1ULL, 3ULL}) {
          LoopMemory memory;
          memory.backing.image.image = pe;
          writeLoopQword(memory.backing.stack.data(), 32);
          GuestCpuStateV1 state{};
          state.gpr[1] = count;
          state.gpr[4] = kStackTop;
          state.gpr[6] = state.gpr[7] = trusted ? kStackBase : kEntryVa + 64;
          state.rflags = 2;
          state.mxcsr = 0x1f80;
          GuestMemoryV1 callbacks{&memory, &readLoopMemory, &writeLoopMemory};
          callbacks.trusted_image = trusted ? 1 : 0;
          const auto exit = compiled->function(&state, &callbacks);
          const auto expected = fresh ? 9 : trusted ? 32 : 32 + count;
          const bool forwarded = fresh && mode == LiftMode::Static;
          const bool original = trusted && (count == 0 || mode == LiftMode::Static);
          ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                           state.gpr[0] == expected &&
                           memory.reads == count + (forwarded || original ? 0 : 1) &&
                           memory.writes == count + (fresh ? 1 : 0),
                       "joins discard alias facts while Static retains immutable read-only "
                       "image trust; fresh stores can establish new exact bytes");
          if (trusted) {
            ok &= expect(memory.backing.stackValue(kStackBase) == 32 + count,
                         "trusted immutable image remains unchanged while runtime aliases update");
            for (const bool missing_read : {false, true}) {
              LoopMemory mapped;
              mapped.backing.image.image = pe;
              mapped.fail_read = 1;
              writeLoopQword(mapped.backing.stack.data(), 32);
              GuestCpuStateV1 mapped_state{};
              mapped_state.gpr[1] = count;
              mapped_state.gpr[4] = kStackTop;
              mapped_state.gpr[6] = mapped_state.gpr[7] = kStackBase;
              mapped_state.rflags = 2;
              mapped_state.mxcsr = 0x1f80;
              GuestMemoryV1 mapped_callbacks{
                  &mapped, missing_read ? nullptr : &readLoopMemory, &writeLoopMemory};
              mapped_callbacks.trusted_image = 1;
              mapped_callbacks.stack_bytes = mapped.backing.stack.data();
              mapped_callbacks.stack_base = kStackBase;
              mapped_callbacks.stack_size = mapped.backing.stack.size();
              const auto mapped_exit = compiled->function(&mapped_state, &mapped_callbacks);
              const bool immutable = count == 0 || mode == LiftMode::Static;
              const auto expected_exit = immutable ? LiftExitCode::ReturnPending
                                                  : missing_read ? LiftExitCode::HostUnavailable
                                                                 : LiftExitCode::MemoryFault;
              ok &= expect(mapped_exit == static_cast<std::uint32_t>(expected_exit) &&
                               mapped_state.rip == kEntryVa + (immutable ? 38 : 31) &&
                               mapped.backing.stackValue(kStackBase) == 32 + count &&
                               mapped.reads == (!immutable && !missing_read ? 1 : 0) &&
                               mapped.writes == 0,
                           "Static immutable image reads survive joins without callbacks; "
                           "Guarded trusted-image reads retain unavailable/fault exits");
            }
          }
        }
      }
    }
  }
  return ok;
}

bool testStaticRuntimeHeaderHostBarrier() {
  constexpr std::size_t data_offset = 0x100;
  constexpr std::uint8_t file_value = 7, host_value = 29;
  constexpr std::uint64_t host_target = 0x7ff012345678ULL;
  Bytes code;
  const auto relative = [&](std::initializer_list<std::uint8_t> opcode,
                            std::size_t destination) {
    code.insert(code.end(), opcode);
    const auto end = code.size() + 4;
    code.resize(end);
    writeU32(code, end - 4, static_cast<std::uint32_t>(destination - end));
  };
  relative({0x0f, 0xb6, 0x05}, data_offset); // X: movzx eax,byte [rip+read-only data]
  code.insert(code.end(), {
      0x49, 0x01, 0xc0,                     // add r8,rax
      0x4c, 0x89, 0xc0,                     // mov rax,r8: remove the image literal
      0x48, 0xff, 0xc9});                   // dec rcx
  relative({0x0f, 0x84}, 0x40);             // jz done
  code.insert(code.end(), {0x48, 0xff, 0xca}); // dec rdx
  relative({0x0f, 0x85}, 0);                // jnz X: explored first, creates trusted header
  code.insert(code.end(), {0x41, 0xff, 0xd3}); // call r11: unresolved architectural input
  const auto continuation = kEntryVa + code.size();
  relative({0xe9}, 0);                      // completed host edge returns to the same X
  code.resize(0x40, 0x90);
  code.insert(code.end(), {0x4c, 0x89, 0xc0, 0xc3}); // done: mov rax,r8; ret
  code.resize(data_offset + 1);
  code[data_offset] = file_value;
  const Bytes pe = makePe(code);            // readable, executable, non-writable section
  // Every GPR is dynamic at X and its backedges; no stack bytes are known on
  // the no-host edge, and host completion clears the CALL's push fact. Both
  // arrivals therefore use key 0 without saturation or recovery heuristics.
  LiftRequest request{pe, Va{kEntryVa}, LiftLimits{160, 2000}};
  request.options.mode = LiftMode::Static;
  request.options.host_calls = true;
  auto lifted = LiftService{}.lift(std::move(request));
  if (!expect(static_cast<bool>(lifted), "Static mixed-provenance runtime loop lifts" +
                  (lifted ? std::string{} : ": " + lifted.error().message))) {
    return false;
  }
  struct HeaderHostMemory {
    FlatMemory backing;
    std::uint64_t continuation = 0;
    std::uint32_t calls = 0, image_reads = 0, pushes = 0;
    bool fail_image = false, valid_frame = true;
    std::vector<char> events;
  };
  const auto read = +[](void* context, std::uint64_t address, std::uint32_t size,
                       std::uint64_t* value) -> std::uint32_t {
    auto& memory = *static_cast<HeaderHostMemory*>(context);
    if (address != kEntryVa + data_offset || size != 1) {
      return 1;
    }
    memory.events.push_back('r');
    ++memory.image_reads;
    memory.valid_frame &= memory.calls == 1;
    return memory.fail_image ? 1 : readFlat(&memory.backing, address, size, value);
  };
  const auto write = +[](void* context, std::uint64_t address, std::uint32_t size,
                        std::uint64_t value) -> std::uint32_t {
    auto& memory = *static_cast<HeaderHostMemory*>(context);
    memory.events.push_back('w');
    ++memory.pushes;
    memory.valid_frame &= address == kStackTop - 8 && size == 8 &&
                          value == memory.continuation && memory.calls == 0;
    return writeFlat(&memory.backing, address, size, value);
  };
  const auto host = +[](void* context, GuestCpuStateV1* frame) -> std::uint32_t {
    auto& memory = *static_cast<HeaderHostMemory*>(context);
    memory.events.push_back('h');
    ++memory.calls;
    memory.valid_frame &= frame->rip == host_target && frame->gpr[4] == kStackTop - 8 &&
                          memory.backing.stackValue(frame->gpr[4]) == memory.continuation &&
                          frame->gpr[0] == frame->gpr[8];
    memory.backing.image.image[kSectionRawOffset + data_offset] = host_value;
    frame->gpr[2] = frame->gpr[1] + 1;       // no further host call before RCX reaches zero
    frame->gpr[4] += 8;                      // emulate exactly one guest return
    frame->rip = memory.continuation;
    return static_cast<std::uint32_t>(mergen::v2::GuestHostCallStatus::Completed);
  };
  bool ok = true;
  for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
    std::string error;
    auto compiled = compile(*ir, error);
    if (!expect(compiled.has_value(), "Static header host-barrier IR compiles: " + error)) {
      return false;
    }
    // RDX=1 reaches the pre-header sibling's map-reuse path; RDX=2 reaches
    // the host path inside the trusted header's region chain. RDX=4 never
    // calls the host and must keep the existing read-only image exemption.
    for (const std::uint64_t first_host : {1ULL, 2ULL, 4ULL}) {
      for (const bool fault : {false, true}) {
        HeaderHostMemory memory;
        memory.backing.image.image = pe;
        memory.continuation = continuation;
        memory.fail_image = fault;
        auto state = runtimeLoopState(3, 0);
        state.gpr[2] = first_host;
        state.gpr[11] = host_target;
        GuestMemoryV1 callbacks{&memory, read, write};
        callbacks.host_call = host;
        callbacks.trusted_image = 1;         // ABI image trust cannot undo a host barrier
        const auto exit = compiled->function(&state, &callbacks);
        const bool called = first_host != 4;
        const bool failed = called && fault;
        const auto expected = failed ? 7 + file_value * first_host
                                    : called ? 7 + file_value * first_host +
                                                       host_value * (3 - first_host)
                                             : 7 + file_value * 3;
        std::vector<char> events;
        if (called) {
          events = {'w', 'h'};
          events.insert(events.end(), failed ? 1 : 3 - first_host, 'r');
        }
        const auto context = " [optimized=" +
                             std::to_string(ir == &lifted.value().optimized_ir) +
                             ",first_host=" + std::to_string(first_host) +
                             ",fault=" + std::to_string(fault) +
                             ",exit=" + std::to_string(exit) +
                             ",rax=" + std::to_string(state.gpr[0]) + "]";
        ok &= expect(exit == static_cast<std::uint32_t>(
                                  failed ? LiftExitCode::MemoryFault : LiftExitCode::ReturnPending) &&
                         state.rip == kEntryVa + (failed ? 0 : 0x43) &&
                         state.gpr[0] == expected && state.gpr[8] == expected &&
                         state.gpr[1] == (failed ? 3 - first_host : 0) &&
                         state.gpr[4] == kStackTop && state.gpr[11] == host_target &&
                         memory.valid_frame && memory.calls == (called ? 1u : 0u) &&
                         memory.pushes == (called ? 1u : 0u) &&
                         memory.image_reads == (called ? failed ? 1 : 3 - first_host : 0) &&
                         memory.events == events,
                     "completed host edges cannot reuse trusted headers: actual image reads "
                     "and faults follow the once-push host callback, while no-host trust survives" + context);
      }
    }
  }
  return ok;
}

bool testRuntimeJoinPreservesRepProvenance() {
  Bytes code;
  appendMovRax(code, kEntryVa + 12);
  code.insert(code.end(), {
      0xff, 0xe0,
      0x4d, 0x85, 0xc9, 0x74, 0x0e,       // header: test r9,r9; jz done
      0xb9, 1, 0, 0, 0, 0xb0, 0x5a,      // mov ecx,1; mov al,5a
      0xf3, 0xaa,                         // rep stosb
      0x49, 0xff, 0xc9, 0xeb, 0xed,       // dec r9; jmp header
      0x0f, 0xb6, 0x05, 0x1a, 0, 0, 0, 0xc3}); // done: movzx eax,byte [rip+data]; ret
  code.resize(64, 0x90);
  appendU64(code, 0);
  Bytes pe = makePe(code);
  writeU32(pe, 0x1ac, 0xe0000020);
  bool ok = true;
  for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
    LiftRequest request{pe, Va{kEntryVa}, LiftLimits{60, 1000}};
    request.options.mode = mode;
    auto lifted = LiftService{}.lift(std::move(request));
    if (!expect(static_cast<bool>(lifted), "REP inside a joined loop lifts" +
                                             (lifted ? std::string{} : ": " + lifted.error().message))) {
      return false;
    }
    for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
      std::string error;
      auto compiled = compile(*ir, error);
      if (!expect(compiled.has_value(), "joined REP provenance compiles: " + error)) {
        return false;
      }
      LoopMemory memory;
      memory.backing.image.image = pe;
      GuestCpuStateV1 state{};
      state.gpr[4] = kStackTop;
      state.gpr[7] = kEntryVa + 64;
      state.gpr[9] = 3;
      state.rflags = 2;
      state.mxcsr = 0x1f80;
      const GuestMemoryV1 callbacks{&memory, &readLoopMemory, &writeLoopMemory};
      const auto exit = compiled->function(&state, &callbacks);
      ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                       state.gpr[0] == 0x5a && state.rip == kEntryVa + 38 &&
                       state.gpr[1] == 0 && state.gpr[7] == kEntryVa + 67 &&
                       state.gpr[9] == 0 && memory.reads == 1 && memory.writes == 3,
                   "REP check/done reloads cannot resurrect pre-loop image bytes");
    }
  }
  return ok;
}

bool testMaskedRuntimePollingLoop() {
  Bytes code;
  appendMovRax(code, kEntryVa + 12);
  code.insert(code.end(), {
      0xff, 0xe0,
      0x48, 0x8b, 0x16, 0x83, 0xe2, 1,   // header: mov rdx,[rsi]; and edx,1
      0x85, 0xd2, 0x74, 0xf6,            // test edx,edx; jz header
      0xb8, 42, 0, 0, 0, 0xc3});
  auto lifted = LiftService{}.lift(
      LiftRequest{makePe(code), Va{kEntryVa}, LiftLimits{30, 500}});
  if (!expect(static_cast<bool>(lifted), "finite-domain runtime polling joins" +
                                           (lifted ? std::string{} : ": " + lifted.error().message))) {
    return false;
  }
  bool ok = true;
  for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
    std::string error;
    auto compiled = compile(*ir, error);
    if (!expect(compiled.has_value(), "finite-domain polling compiles: " + error)) {
      return false;
    }
    LoopMemory memory;
    memory.polls = {0, 2, 3};
    GuestCpuStateV1 state{};
    state.gpr[4] = kStackTop;
    state.gpr[6] = 0x8000;
    state.rflags = 2;
    state.mxcsr = 0x1f80;
    const GuestMemoryV1 callbacks{&memory, &readLoopMemory, &writeLoopMemory};
    const auto exit = compiled->function(&state, &callbacks);
    ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                     state.gpr[0] == 42 && state.gpr[2] == 1 &&
                     state.rip == kEntryVa + 27 && memory.reads == 3 && memory.writes == 0,
                 "masked callback-changing polling exits without repeated specialization");
  }
  return ok;
}

// A single masked input permits one or two image-byte reads. The first JNE
// supplies the correlation needed to rule out a third iteration. A runtime
// join or direct-graph fallback loses the image fact and hits countFailedRead.
bool testStaticUnrollsConstraintBoundedImageLoop() {
  bool ok = true;
  for (const bool indirect : {false, true}) {
    Bytes code;
    if (indirect) {
      appendMovRax(code, kEntryVa + 12);
      code.insert(code.end(), {0xff, 0xe0});
    }
    const auto body = kEntryVa + code.size();
    code.insert(code.end(), {0x48, 0xbe});
    appendU64(code, body + 35);                // mov rsi,data
    code.insert(code.end(), {
        0x89, 0xc8,                          // +10: mov eax,ecx
        0x83, 0xe0, 1,                       // and eax,1
        0x83, 0xc0, 1,                       // add eax,1
        0x31, 0xd2,                          // xor edx,edx
        0x44, 0x0f, 0xb6, 0x06,              // +20: movzx r8d,byte [rsi]
        0x44, 0x01, 0xc2,                    // add edx,r8d
        0x83, 0xc0, 0xff,                    // add eax,-1
        0x75, 0xf4,                          // jne +20
        0x89, 0xd0, 0xc3,                    // mov eax,edx; ret (+34)
        3});                                 // data (+35)
    LiftRequest request{makePe(code), Va{kEntryVa}, LiftLimits{96, 512}};
    request.options.mode = LiftMode::Static;
    auto lifted = LiftService{}.lift(std::move(request));
    const std::string label = indirect ? "indirect bounded image loop"
                                       : "direct bounded image loop";
    if (!expect(static_cast<bool>(lifted), label + " lifts" +
                    (lifted ? std::string{} : ": " + lifted.error().message))) {
      return false;
    }
    for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
      std::string error;
      auto compiled = compile(*ir, error);
      if (!expect(compiled.has_value(), label + " compiles: " + error)) {
        return false;
      }
      for (const std::uint64_t input : {0ULL, 1ULL, 2ULL, 5ULL, 255ULL, 256ULL,
                                        257ULL, 0x300ULL, 0x301ULL, 0xf00ULL,
                                        0xf01ULL, ~0ULL}) {
        RecordingMemory memory;
        const GuestMemoryV1 callbacks{&memory, &countFailedRead, &recordQwordWrite};
        GuestCpuStateV1 state{};
        state.gpr[1] = input;
        state.rflags = 2;
        state.mxcsr = 0x1f80;
        const auto exit = compiled->function(&state, &callbacks);
        ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                         state.gpr[0] == 3 * ((input & 1) + 1) &&
                         state.rip == body + 34,
                     label + " returns 3/6 in raw and optimized IR");
        ok &= expect(memory.reads == 0 && memory.qwords.empty(),
                     label + " removes image reads without guest transactions");
      }
    }
  }
  return ok;
}

// The two masks have the same syntax and callback address, but different load
// and masked-instruction SSA identities. The first path outcome cannot bind
// the second read. Different predicate shapes also bypass identical-tree reuse.
bool testPredicateConstraintsKeepDistinctPollingInputs() {
  Bytes code;
  appendMovRax(code, kEntryVa + 12);
  code.insert(code.end(), {
      0xff, 0xe0,                            // jmp rax
      0x48, 0x8b, 0x06,                      // +12: mov rax,[rsi]
      0x83, 0xe0, 1,                         // and eax,1
      0x85, 0xc0,                            // test eax,eax
      0x74, 8,                               // jz first_even (+30)
      0x41, 0xb8, 2, 0, 0, 0,               // mov r8d,2
      0xeb, 3,                               // jmp second (+33)
      0x45, 0x31, 0xc0,                      // +30: xor r8d,r8d
      0x48, 0x8b, 0x06,                      // +33: mov rax,[rsi]
      0x83, 0xe0, 1,                         // and eax,1
      0x83, 0xc0, 1,                         // add eax,1
      0x83, 0xf8, 1,                         // cmp eax,1
      0x74, 3,                               // jz done (+50)
      0x41, 0xff, 0xc0,                      // inc r8d
      0x44, 0x89, 0xc0, 0xc3});              // +50: mov eax,r8d; ret (+53)
  LiftRequest request{makePe(code), Va{kEntryVa}, LiftLimits{128, 1024}};
  request.options.mode = LiftMode::Static;
  auto lifted = LiftService{}.lift(std::move(request));
  if (!expect(static_cast<bool>(lifted), "distinct polling inputs lift" +
                  (lifted ? std::string{} : ": " + lifted.error().message))) {
    return false;
  }
  bool ok = true;
  for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
    std::string error;
    auto compiled = compile(*ir, error);
    if (!expect(compiled.has_value(), "distinct polling inputs compile: " + error)) {
      return false;
    }
    for (const std::uint64_t first : {0ULL, 1ULL, 2ULL, ~0ULL}) {
      for (const std::uint64_t second : {0ULL, 1ULL, 2ULL, 3ULL}) {
        LoopMemory memory;
        memory.polls = {first, second};
        GuestCpuStateV1 state{};
        state.gpr[4] = kStackTop;
        state.gpr[6] = 0x8000;
        state.rflags = 2;
        state.mxcsr = 0x1f80;
        const GuestMemoryV1 callbacks{&memory, &readLoopMemory, &writeLoopMemory};
        const auto exit = compiled->function(&state, &callbacks);
        ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                         state.gpr[0] == 2 * (first & 1) + (second & 1) &&
                         state.rip == kEntryVa + 53 && memory.reads == 2 &&
                         memory.next_poll == 2 && memory.writes == 0,
                     "independent masked callback reads retain all four outcomes");
      }
    }
    LoopMemory memory;
    memory.polls = {1, 0};
    memory.fail_read = 2;
    GuestCpuStateV1 state{};
    state.gpr[4] = kStackTop;
    state.gpr[6] = 0x8000;
    state.rflags = 2;
    state.mxcsr = 0x1f80;
    const GuestMemoryV1 callbacks{&memory, &readLoopMemory, &writeLoopMemory};
    const auto exit = compiled->function(&state, &callbacks);
    ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                     state.rip == kEntryVa + 33 && state.gpr[8] == 2 &&
                     memory.reads == 2 && memory.next_poll == 1 && memory.writes == 0,
                 "the distinct second polling read retains its own fault boundary");
  }
  return ok;
}

// Three pairwise inequalities on one-bit inputs are jointly inconsistent.
// Each earlier compare omits one input, so no earlier compare can use either
// predecessor constraint. Only the final sum contains all three input SSAs.
// Its zero surviving assignments must remain undecided, not fold vacuously.
bool testPredicateConstraintsWithNoSurvivorsStayUndecided() {
  Bytes code;
  appendMovRax(code, kEntryVa + 12);
  code.insert(code.end(), {
      0xff, 0xe0,                            // jmp rax
      0x41, 0x89, 0xc8,                      // +12: mov r8d,ecx
      0x41, 0x83, 0xe0, 1,                   // and r8d,1
      0x41, 0x89, 0xd1,                      // mov r9d,edx
      0x41, 0x83, 0xe1, 1,                   // and r9d,1
      0x41, 0x89, 0xda,                      // mov r10d,ebx
      0x41, 0x83, 0xe2, 1,                   // and r10d,1
      0x45, 0x39, 0xc8, 0x74, 0x24,         // +33: cmp r8d,r9d; je +74
      0x45, 0x39, 0xd1, 0x74, 0x1f,         // cmp r9d,r10d; je +74
      0x45, 0x39, 0xc2, 0x74, 0x1a,         // cmp r10d,r8d; je +74
      0x44, 0x89, 0xc0,                      // +48: mov eax,r8d
      0x44, 0x01, 0xc8,                      // add eax,r9d
      0x44, 0x01, 0xd0,                      // add eax,r10d
      0x83, 0xf8, 1, 0x74, 6,               // +57: cmp eax,1; je +68
      0xb8, 0x22, 0, 0, 0, 0xc3,            // +62: mov eax,34; ret
      0xb8, 0x11, 0, 0, 0, 0xc3,            // +68: mov eax,17; ret
      0x31, 0xc0, 0xc3});                    // +74: xor eax,eax; ret (+76)
  LiftRequest request{makePe(code), Va{kEntryVa}, LiftLimits{256, 2048}};
  request.options.mode = LiftMode::Static;
  auto lifted = LiftService{}.lift(std::move(request));
  if (!expect(static_cast<bool>(lifted), "inconsistent constraint path lifts" +
                  (lifted ? std::string{} : ": " + lifted.error().message))) {
    return false;
  }
  bool ok = expect(
      hasRecoveryEvent(lifted.value().recovery, kEntryVa + 60, "conditional_branch",
                       RecoveryEvidence::Proven, Va{kEntryVa + 62}) &&
          hasRecoveryEvent(lifted.value().recovery, kEntryVa + 60, "conditional_branch",
                           RecoveryEvidence::Proven, Va{kEntryVa + 68}),
      "zero-survivor filtering emits both final conditional successors");
  for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
    std::string error;
    auto compiled = compile(*ir, error);
    if (!expect(compiled.has_value(), "inconsistent constraint path compiles: " + error)) {
      return false;
    }
    for (std::uint64_t input = 0; input < 8; ++input) {
      RecordingMemory memory;
      const GuestMemoryV1 callbacks{&memory, &countFailedRead, &recordQwordWrite};
      GuestCpuStateV1 state{};
      state.gpr[1] = input & 1;
      state.gpr[2] = (input >> 1) & 1;
      state.gpr[3] = (input >> 2) & 1;
      state.rflags = 2;
      state.mxcsr = 0x1f80;
      const auto exit = compiled->function(&state, &callbacks);
      ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                       state.gpr[0] == 0 && state.rip == kEntryVa + 76 &&
                       memory.reads == 0 && memory.qwords.empty(),
                   "all concrete inputs avoid the inconsistent path in raw and optimized IR");
    }
  }
  return ok;
}

bool testCmovRuntimePollingLoop() {
  Bytes code;
  appendMovRax(code, kEntryVa + 12);
  code.insert(code.end(), {0xff, 0xe0, 0x48, 0x8b, 0x16, 0x48, 0x85, 0xd2});
  appendMovRax(code, kEntryVa + 12);
  code.insert(code.end(), {0x48, 0xbb});
  appendU64(code, kEntryVa + 44);
  code.insert(code.end(), {
      0x48, 0x0f, 0x45, 0xc3, 0xff, 0xe0, // cmovnz rax,rbx; jmp rax
      0xb8, 42, 0, 0, 0, 0xc3});          // done (+44)
  auto lifted = LiftService{}.lift(
      LiftRequest{makePe(code), Va{kEntryVa}, LiftLimits{60, 1000}});
  if (!expect(static_cast<bool>(lifted) &&
                  lifted.value().raw_ir.find("runtime.loop.") != std::string::npos,
              "CMOV selector polling creates a runtime header")) {
    return false;
  }
  bool ok = true;
  for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
    std::string error;
    auto compiled = compile(*ir, error);
    if (!expect(compiled.has_value(), "CMOV polling compiles: " + error)) {
      return false;
    }
    for (const unsigned scenario : {0u, 1u, 2u}) {
      LoopMemory memory;
      memory.polls = scenario == 0 ? std::vector<std::uint64_t>{1}
                                  : std::vector<std::uint64_t>{0, 0, 1};
      memory.fail_read = scenario == 2 ? 3 : 0;
      GuestCpuStateV1 state{};
      state.gpr[4] = kStackTop;
      state.gpr[6] = 0x8000;
      state.rflags = 2;
      state.mxcsr = 0x1f80;
      const GuestMemoryV1 callbacks{&memory, &readLoopMemory, &writeLoopMemory};
      const auto exit = compiled->function(&state, &callbacks);
      const bool fault = scenario == 2;
      ok &= expect(exit == static_cast<std::uint32_t>(
                              fault ? LiftExitCode::MemoryFault : LiftExitCode::ReturnPending) &&
                       state.gpr[0] == (fault ? kEntryVa + 12 : 42) &&
                       state.gpr[2] == (fault ? 0 : 1) &&
                       state.rip == kEntryVa + (fault ? 12 : 49) &&
                       state.gpr[4] == kStackTop && state.gpr[3] == kEntryVa + 44 &&
                       memory.reads == (scenario == 0 ? 1 : 3) && memory.writes == 0,
                   "CMOV polling preserves both exits, callback changes, and fault ordering");
    }
  }
  return ok;
}

bool testInputDependentForwardVmBranchStaysSpecialized() {
  Bytes code{0x48, 0xbe};               // mov rsi,program
  appendU64(code, kEntryVa + 128);
  code.insert(code.end(), {0x48, 0xbf}); // mov rdi,table
  appendU64(code, kEntryVa + 144);
  code.insert(code.end(), {
      0x0f, 0xb6, 0x16, 0x48, 0xff, 0xc6, 0xff, 0x24, 0xd7, // dispatcher (+20)
      0x48, 0x85, 0xc9, 0x75, 6,           // handler 0 (+29): input-dependent forward JNZ
      0x49, 0x83, 0xc0, 1, 0xeb, 0xec,     // false: add r8,1; jmp dispatcher
      0x48, 0xff, 0xc6, 0x49, 0x83, 0xc0, 2, 0xeb, 0xe3, // true (+40): skip opcode; add 2
      0x49, 0x83, 0xc0, 4, 0xeb, 0xdd,     // handler 1 (+49): add r8,4; jmp dispatcher
      0x4c, 0x89, 0xc0, 0xc3});            // handler 2 (+55): mov rax,r8; ret
  code.resize(128, 0x90);
  code.insert(code.end(), {0, 1, 1, 2});
  code.resize(144, 0x90);
  appendU64(code, kEntryVa + 29);
  appendU64(code, kEntryVa + 49);
  appendU64(code, kEntryVa + 55);
  bool ok = true;
  for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
    LiftRequest request{makePe(code), Va{kEntryVa}, LiftLimits{250, 2500}};
    request.options.mode = mode;
    auto lifted = LiftService{}.lift(std::move(request));
    if (!expect(static_cast<bool>(lifted) &&
                    lifted.value().raw_ir.find("runtime.loop.") == std::string::npos,
                "finite VM with a forward input branch retains specialization" +
                    (lifted ? std::string{} : ": " + lifted.error().message))) {
      return false;
    }
    for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
      std::string error;
      auto compiled = compile(*ir, error);
      if (!expect(compiled.has_value(), "input-dependent forward VM compiles: " + error)) {
        return false;
      }
      for (const std::uint64_t input : {0ULL, 1ULL, ~0ULL}) {
        FlatMemory memory{{makePe(code)}};
        const auto run = execute(*compiled, memory, {{1, input}, {8, 3}});
        ok &= expectReturn(run, 58, input == 0 ? 12 : 9,
                           "both forward VM branches complete without target handoffs");
      }
    }
  }
  return ok;
}

bool testConcreteVmBeforeRuntimePollingStaysSpecialized() {
  Bytes code{0x48, 0xbe};
  appendU64(code, kEntryVa + 128);
  code.insert(code.end(), {0x48, 0xbf});
  appendU64(code, kEntryVa + 144);
  code.insert(code.end(), {
      0x48, 0x85, 0xc9, 0x74, 3, 0x48, 0xff, 0xc6, // argument fork outside VM
      0x0f, 0xb6, 0x16, 0x48, 0xff, 0xc6, 0xff, 0x24, 0xd7, // dispatcher (+28)
      0x49, 0xff, 0xc0, 0xeb, 0xf2,                 // handler 1 (+37)
      0x48, 0x8b, 0x55, 0, 0x48, 0x85, 0xd2, 0x74, 0xf7, // polling (+42)
      0x4c, 0x89, 0xc0, 0xc3});                    // return (+54)
  code.resize(128, 0x90);
  code.insert(code.end(), {1, 1, 2});
  code.resize(144, 0x90);
  appendU64(code, kEntryVa + 37);
  appendU64(code, kEntryVa + 37);
  appendU64(code, kEntryVa + 42);
  const Bytes pe = makePe(code);
  bool ok = true;
  for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
    LiftRequest request{pe, Va{kEntryVa}, LiftLimits{90, 1000}};
    request.options.mode = mode;
    auto lifted = LiftService{}.lift(std::move(request));
    if (!expect(static_cast<bool>(lifted) &&
                    lifted.value().raw_ir.find("runtime.loop." +
                                               std::to_string(kEntryVa + 42)) != std::string::npos &&
                    lifted.value().raw_ir.find("runtime.loop." +
                                               std::to_string(kEntryVa + 28)) == std::string::npos,
                "cycle-local retry joins polling without generalizing the concrete VM")) {
      return false;
    }
    for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
      std::string error;
      auto compiled = compile(*ir, error);
      if (!expect(compiled.has_value(), "concrete VM then polling compiles: " + error)) {
        return false;
      }
      for (const std::uint64_t input : {0ULL, 1ULL}) {
        LoopMemory memory;
        memory.backing.image.image = pe;
        memory.polls = {0, 0, 1};
        GuestCpuStateV1 state{};
        state.gpr[1] = input;
        state.gpr[4] = kStackTop;
        state.gpr[5] = 0x8000;
        state.rflags = 2;
        state.mxcsr = 0x1f80;
        const GuestMemoryV1 callbacks{&memory, &readLoopMemory, &writeLoopMemory};
        const auto exit = compiled->function(&state, &callbacks);
        ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                         state.gpr[0] == (input == 0 ? 2 : 1) &&
                         state.gpr[8] == state.gpr[0] && state.gpr[2] == 1 &&
                         state.rip == kEntryVa + 54 && state.gpr[4] == kStackTop &&
                         memory.reads == (mode == LiftMode::Static ? 3 : input == 0 ? 9 : 7) &&
                         memory.writes == 0,
                     "concrete VM dispatch completes before callback-changing polling");
      }
    }
  }
  return ok;
}

bool testStaticDirectWrapperRuntimeLoops() {
  bool ok = true;
  for (const unsigned depth : {1u, 2u}) {
    for (const bool bounded : {false, true}) {
      Bytes code{0x4c, 0x89, 0xe1};         // mov rcx,r12
      const auto relative = [&](std::initializer_list<std::uint8_t> opcode,
                                std::size_t destination) {
        code.insert(code.end(), opcode);
        const auto end = code.size() + 4;
        code.resize(end);
        writeU32(code, end - 4, static_cast<std::uint32_t>(destination - end));
      };
      relative({0xe8}, 0x40);
      code.insert(code.end(), {0x4c, 0x89, 0xe9}); // mov rcx,r13
      relative({0xe8}, 0x40);
      code.insert(code.end(), {0x4c, 0x89, 0xc0, 0xc3});
      const auto outer_ret = code.size() - 1;
      code.resize(0x40, 0x90);
      if (depth == 2) {
        relative({0xe8}, 0x80);
        code.insert(code.end(), {0x4d, 0x8d, 0x40, 3, 0xc3}); // lea r8,[r8+3]; ret
        code.resize(0x80, 0x90);
      }
      if (bounded) {
        code.insert(code.end(), {0x83, 0xe1, 31});
      }
      const auto header = code.size();
      code.insert(code.end(), {0x48, 0x85, 0xc9, 0x74, 8,
                               0x49, 0xff, 0xc0, 0x48, 0xff, 0xc9, 0xeb, 0xf3, 0xc3});
      for (const MemoryModel model : {MemoryModel::Callback, MemoryModel::Flat}) {
        LiftRequest request{makePe(code), Va{kEntryVa}, LiftLimits{240, 3000}};
        request.options.mode = LiftMode::Static;
        request.options.memory = model;
        auto lifted = LiftService{}.lift(std::move(request));
        if (!expect(static_cast<bool>(lifted) &&
                        lifted.value().raw_ir.find("runtime.loop." +
                            std::to_string(kEntryVa + header)) != std::string::npos,
                    "completed direct CALL graph joins its inner runtime loop")) {
          return false;
        }
        ok &= expectNoFiniteDispatcherControl(lifted.value().optimized_ir);
        for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
          std::string error;
          auto compiled = compile(*ir, error);
          if (!expect(compiled.has_value(), "direct wrapper loops compile: " + error)) {
            return false;
          }
          for (const std::uint64_t count : {0ULL, 1ULL, 37ULL, 255ULL}) {
            LoopMemory memory;
            auto state = runtimeLoopState(0, 0);
            const auto top = model == MemoryModel::Flat
                ? reinterpret_cast<std::uintptr_t>(memory.backing.stack.data() + 0x300)
                : kStackTop;
            state.gpr[4] = top;
            state.gpr[12] = count;
            state.gpr[13] = count + 2;
            auto expected = state;
            const auto first = bounded ? count & 31 : count;
            const auto second = bounded ? (count + 2) & 31 : count + 2;
            expected.gpr[0] = expected.gpr[8] += first + second + (depth == 2 ? 6 : 0);
            expected.gpr[1] = 0;
            expected.rip = kEntryVa + outer_ret;
            expected.rflags = 0x246; // final TEST of zero RCX; wrapper LEA keeps flags
            const GuestMemoryV1 callbacks{&memory, &readLoopMemory, &writeLoopMemory};
            const auto exit = compiled->function(&state, &callbacks);
            std::uint64_t outer_slot = 0, inner_slot = 0;
            std::memcpy(&outer_slot, memory.backing.stack.data() + 0x2f8, 8);
            std::memcpy(&inner_slot, memory.backing.stack.data() + 0x2f0, 8);
            ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                             std::memcmp(&state, &expected, sizeof(state)) == 0 &&
                             outer_slot == kEntryVa + 16 &&
                             (depth == 1 || inner_slot == kEntryVa + 0x45),
                         "raw/O2 one-/two-level wrappers preserve exact returns, full CPU state and stack");
          }
        }
      }
    }
  }
  return ok;
}

bool testStaticDirectCallLimitFallback() {
  const Bytes code{0xe8, 1, 0, 0, 0, 0xc3, // call f; root ret
                   0xb9, 100, 0, 0, 0, 0xff, 0xc9, 0x75, 0xfc, 0xc3};
  LiftRequest request{makePe(code), Va{kEntryVa}, LiftLimits{8, 64}};
  request.options.mode = LiftMode::Static;
  auto lifted = LiftService{}.lift(std::move(request));
  if (!expect(static_cast<bool>(lifted) &&
                  lifted.value().raw_ir.find("runtime.loop.") == std::string::npos &&
                  lifted.value().raw_ir.find("speculation.mismatch") == std::string::npos,
              "direct CALL path exhaustion retains the complete guard-free fallback")) {
    return false;
  }
  bool ok = true;
  for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
    std::string error;
    auto compiled = compile(*ir, error);
    if (!expect(compiled.has_value(), "direct CALL limit fallback compiles: " + error)) {
      return false;
    }
    LoopMemory memory;
    auto state = runtimeLoopState(0, 0);
    auto expected = state;
    expected.gpr[1] = 0;
    expected.rip = kEntryVa + 5;
    expected.rflags = 0x246;
    const GuestMemoryV1 callbacks{&memory, &readLoopMemory, &writeLoopMemory};
    const auto exit = compiled->function(&state, &callbacks);
    ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                     std::memcmp(&state, &expected, sizeof(state)) == 0 &&
                     memory.backing.stackValue(kStackTop - 8) == kEntryVa + 5,
                 "low-limit direct CALL fallback executes all 100 concrete iterations");
  }
  return ok;
}

bool testStaticDirectFallbackHasNoWritableImageGuard() {
  Bytes code{
      0x48, 0x8b, 0x05, 57, 0, 0, 0,     // mov rax,[rip+data]
      0x48, 0x85, 0xc9, 0x74, 8,         // header (+7): test rcx,rcx; jz done
      0x48, 0xff, 0xc0, 0x48, 0xff, 0xc9, 0xeb, 0xf3, // inc rax; dec rcx; jmp header
      0xc3};                             // done (+20)
  code.resize(64, 0x90);
  appendU64(code, 32);
  Bytes pe = makePe(code);
  writeU32(pe, 0x1ac, 0xe0000020);
  LiftRequest request{pe, Va{kEntryVa}, LiftLimits{12, 128}};
  request.options.mode = LiftMode::Static;
  auto lifted = LiftService{}.lift(std::move(request));
  if (!expect(static_cast<bool>(lifted) &&
                  lifted.value().raw_ir.find("speculation.mismatch") == std::string::npos &&
                  lifted.value().raw_ir.find("runtime.loop.") == std::string::npos,
              "complete static direct graph retains its guard-free fallback")) {
    return false;
  }
  bool ok = true;
  for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
    std::string error;
    auto compiled = compile(*ir, error);
    if (!expect(compiled.has_value(), "static writable-image fallback compiles: " + error)) {
      return false;
    }
    for (const std::uint64_t count : {0ULL, 3ULL, 9ULL}) {
      LoopMemory memory;
      memory.backing.image.image = pe;
      writeU64(memory.backing.image.image, 0x240, 33);
      GuestCpuStateV1 state{};
      state.gpr[1] = count;
      state.gpr[4] = kStackTop;
      state.rflags = 2;
      state.mxcsr = 0x1f80;
      const GuestMemoryV1 callbacks{&memory, &readLoopMemory, &writeLoopMemory};
      const auto exit = compiled->function(&state, &callbacks);
      ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                       state.gpr[0] == 33 + count && state.gpr[1] == 0 &&
                       state.rip == kEntryVa + 20 && state.gpr[4] == kStackTop &&
                       memory.reads == 1 && memory.writes == 0,
                   "static direct fallback reads changed writable bytes without mismatch exits");
    }
  }
  return ok;
}

bool testStaticConcreteLimitFallback() {
  const Bytes code{0xb9, 100, 0, 0, 0, 0xff, 0xc9, 0x75, 0xfc, 0xc3};
  LiftRequest request{makePe(code), Va{kEntryVa}, LiftLimits{8, 64}};
  request.options.mode = LiftMode::Static;
  auto lifted = LiftService{}.lift(std::move(request));
  if (!expect(static_cast<bool>(lifted), "static complete direct graph survives concrete path limit" +
                                           (lifted ? std::string{} : ": " + lifted.error().message))) {
    return false;
  }
  bool ok = true;
  for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
    std::string error;
    auto compiled = compile(*ir, error);
    if (!expect(compiled.has_value(), "static concrete fallback compiles: " + error)) {
      return false;
    }
    FlatMemory memory;
    const auto run = execute(*compiled, memory, {});
    ok &= expect(expectReturn(run, 9, 0, "complete direct fallback executes concrete loop") &&
                     run.state.gpr[1] == 0,
                 "concrete path exhaustion is not a fabricated loop exit");
  }
  return ok;
}

bool testJoinedRegionKeepsSpecializedSibling(bool runtime_on_zero) {
  Bytes code;
  appendMovRax(code, kEntryVa + 12);
  code.insert(code.end(), {0xff, 0xe0, 0x49, 0xbb}); // jmp rax; mov r11,target
  appendU64(code, kEntryVa + 54);
  code.insert(code.end(), {
      0x48, 0x85, 0xc9, static_cast<std::uint8_t>(runtime_on_zero ? 0x74 : 0x75), 8,
      0x41, 0xb9, 3, 0, 0, 0, 0xeb, 3,    // specialized sibling: mov r9d,3; jmp header
      0x4c, 0x8b, 0x0e,                   // runtime (+35): mov r9,[rsi]
      0x4d, 0x85, 0xc9, 0x74, 8,           // header (+38): test r9,r9; jz dispatch
      0x49, 0xff, 0xc0, 0x49, 0xff, 0xc9, // inc r8; dec r9
      0xeb, 0xf3,
      0x41, 0xff, 0xe3,                   // dispatch (+51): jmp r11
      0xb8, 42, 0, 0, 0, 0xc3});           // target (+54)
  auto lifted = LiftService{}.lift(
      LiftRequest{makePe(code), Va{kEntryVa}, LiftLimits{120, 1500}});
  if (!expect(static_cast<bool>(lifted), "runtime region and concrete sibling both lift" +
                                           (lifted ? std::string{} : ": " + lifted.error().message))) {
    return false;
  }
  bool ok = true;
  for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
    std::string error;
    auto compiled = compile(*ir, error);
    if (!expect(compiled.has_value(), "runtime region/sibling compiles: " + error)) {
      return false;
    }
    for (const std::uint64_t input : {0ULL, 1ULL}) {
      LoopMemory memory;
      memory.polls = {3};
      GuestCpuStateV1 state{};
      state.gpr[1] = input;
      state.gpr[4] = kStackTop;
      state.gpr[6] = 0x8000;
      state.rflags = 2;
      state.mxcsr = 0x1f80;
      const GuestMemoryV1 callbacks{&memory, &readLoopMemory, &writeLoopMemory};
      const auto exit = compiled->function(&state, &callbacks);
      const bool runtime = (input == 0) == runtime_on_zero;
      ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                       state.gpr[0] == 42 && state.rip == kEntryVa + 59 &&
                       state.gpr[4] == kStackTop && state.gpr[8] == 3 &&
                       state.gpr[9] == 0 && memory.reads == (runtime ? 1 : 0) &&
                       memory.writes == 0,
                   "key-certified R11 survives the runtime join while unrelated concrete "
                   "siblings retain finite target routing regardless of LIFO order");
    }
  }
  return ok;
}

bool testRepeatedCompareCorrelation() {
  Bytes code;
  appendMovRax(code, kEntryVa + 12);
  code.insert(code.end(), {
      0xff, 0xe0,
      0x48, 0x39, 0xd1, 0x74, 6,          // cmp rcx,rdx; jz equal
      0xb8, 2, 0, 0, 0, 0xc3,            // unequal: mov eax,2; ret
      0x48, 0x39, 0xd1, 0x74, 2,          // equal: cmp rcx,rdx; jz good
      0x0f, 0x0b,                         // infeasible UD2 must never decode
      0xb8, 1, 0, 0, 0, 0xc3});           // good (+30): mov eax,1; ret
  auto compiled = liftAndCompile(code, kEntryVa, "repeated identical CMP");
  if (!compiled) {
    return false;
  }
  bool ok = true;
  for (const auto [left, right] : {std::pair{7ULL, 7ULL}, std::pair{7ULL, 8ULL},
                                   std::pair{~0ULL, ~0ULL}}) {
    FlatMemory memory;
    const auto run = execute(*compiled, memory, {{1, left}, {2, right}});
    ok &= expectReturn(run, left == right ? 35 : 22, left == right ? 1 : 2,
                       "unchanged comparison preserves its earlier equality constraint");
  }
  return ok;
}

bool testConstantDivisions() {
  struct Case {
    const char* name;
    std::uint64_t entry;
    std::uint64_t instruction;
    bool divide_error;
    std::uint64_t rax;
    std::uint64_t rdx;
  };
  const std::array<Case, 8> cases{{
      {"div64", 0, 27, false, 0x17e01, 0x7fff41e5b5428034ULL},
      {"idiv64", 31, 58, false, 0xfffffffffffe81feULL, 0xbe1aca2339cbULL},
      {"div32", 62, 77, true, 0x87654321, 0x12345678},
      {"idiv32", 80, 95, true, 0x87654321, 0x12345678},
      {"div16", 98, 110, true, 0x5678, 0x1234},
      {"idiv16", 114, 126, true, 0x5678, 0x1234},
      {"div8", 130, 136, true, 0x1278, 0},
      {"idiv8", 139, 145, true, 0x1278, 0},
  }};
  bool ok = true;
  for (const auto& test : cases) {
    auto compiled = liftAndCompile(kDivisions, kEntryVa + test.entry, test.name);
    if (!compiled) {
      ok = false;
      continue;
    }
    FlatMemory memory;
    const auto run = execute(*compiled, memory, {});
    const auto exit = test.divide_error ? LiftExitCode::DivideError : LiftExitCode::ReturnPending;
    const std::uint64_t rip = kEntryVa + test.instruction + (test.divide_error ? 0 : 3);
    ok &= expect(run.exit == static_cast<std::uint32_t>(exit) && run.state.rip == rip &&
                     run.state.gpr[0] == test.rax && run.state.gpr[2] == test.rdx,
                 std::string{test.name} + ": exit=" + std::to_string(run.exit) + " rax=" +
                     std::to_string(run.state.gpr[0]) + " rdx=" +
                     std::to_string(run.state.gpr[2]));
  }
  return ok;
}

// Unsupported corpus inputs must be rejected, never partially lifted.
bool testUnsupportedCorpusFailsClosed() {
  LiftService service;
  bool ok = true;
  auto teb = service.lift(LiftRequest{makePe(kTebRead), Va{kEntryVa}});
  ok &= expect(!teb, "teb_test FS read is rejected") &&
        expectDiagnostic(teb.error(), DiagnosticStage::Decoder,
                         DiagnosticCode::DecodeUnsupportedPrefix, Va{kEntryVa}, "teb_test");
  auto invalid = service.lift(LiftRequest{makePe(kInvalidMem), Va{kEntryVa}});
  ok &= expect(!invalid, "test_invalid_mem CALL [rsp] to 10 is rejected") &&
        expectDiagnostic(invalid.error(), DiagnosticStage::PeLoader,
                         DiagnosticCode::PeVaBelowImageBase, Va{10}, "test_invalid_mem");
  return ok;
}

bool testImportTargetsHandOff() {
  bool ok = true;
  for (const bool ordinal : {false, true}) {
    for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
      // Also exercise a generic IAT load followed by register-indirect CALL.
      for (unsigned transfer = 0; transfer < 3; ++transfer) {
        const bool call = transfer != 1;
        const bool register_call = transfer == 2;
        Bytes code = register_call ? Bytes{0x48, 0x8b, 0x05} :
                                     Bytes{0xff, static_cast<std::uint8_t>(call ? 0x15 : 0x25)};
        const auto load_length = static_cast<std::uint32_t>(code.size() + 4);
        const auto displacement = kImportIatRva - kSectionRva - load_length;
        for (unsigned index = 0; index < 4; ++index) {
          code.push_back(static_cast<std::uint8_t>(displacement >> (index * 8)));
        }
        if (register_call) {
          code.insert(code.end(), {0xff, 0xd0});
        }
        const std::uint64_t continuation = kEntryVa + code.size();
        code.insert(code.end(), {0xb8, 42, 0, 0, 0, 0xc3});
        auto pe = makeImportPe(code, ordinal);
        if (ordinal) {
          // FirstThunk alone must identify the range without directory 12.
          writeU32(pe, kOptionalHeaderOffset + 208, 0);
          writeU32(pe, kOptionalHeaderOffset + 212, 0);
        }
        LiftRequest request{pe, Va{kEntryVa}};
        request.options.mode = mode;
        auto lifted = LiftService{}.lift(std::move(request));
        if (!expect(static_cast<bool>(lifted),
                    "named/ordinal import transfer lifts without interpreting file thunks" +
                        (lifted ? std::string{} : ": " + lifted.error().message))) {
          ok = false;
          continue;
        }
        std::string error;
        auto compiled = compile(lifted.value().optimized_ir, error);
        if (!expect(compiled.has_value(), "import handoff compiles: " + error)) {
          ok = false;
          continue;
        }
        constexpr std::uint64_t target = 0x7ff012345678ULL;
        FlatMemory memory{{std::move(pe)}};
        writeU64(memory.image.image, kSectionRawOffset + 0xc0, target);
        GuestMemoryV1 callbacks{&memory, &readFlat, &writeFlat};
        callbacks.trusted_image = 1;
        const auto initialState = [] {
          GuestCpuStateV1 state{};
          state.gpr[0] = 0xbeef;
          state.gpr[4] = kStackTop;
          state.rflags = 0x202;
          state.mxcsr = 0x1f80;
          return state;
        };
        auto state = initialState();
        const auto exit = compiled->function(&state, &callbacks);
        ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::IndirectTargetPending) &&
                         state.rip == target &&
                         state.gpr[0] == (register_call ? target : 0xbeef) &&
                         state.gpr[4] == kStackTop - (call ? 8 : 0) &&
                         state.rflags == 0x202 && memory.reads == 1 &&
                         memory.writes == (call ? 1u : 0u) &&
                         (!call || memory.stackValue(kStackTop - 8) == continuation),
                     "bound runtime import is read once; transfer commits before handoff");
        state = initialState();
        memory.reads = memory.writes = 0;
        callbacks.read = nullptr;
        const auto unavailable = compiled->function(&state, &callbacks);
        ok &= expect(unavailable == static_cast<std::uint32_t>(LiftExitCode::HostUnavailable) &&
                         state.rip == kEntryVa && state.gpr[0] == 0xbeef &&
                         state.gpr[4] == kStackTop && memory.reads == 0 && memory.writes == 0,
                     "trusted image never substitutes file IAT bytes for a missing read callback");
        callbacks.read = &readFlat;
        if (call) {
          state = initialState();
          state.gpr[4] = 0x20000;
          const auto fault = compiled->function(&state, &callbacks);
          ok &= expect(fault == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                           state.rip == kEntryVa + (register_call ? load_length : 0) &&
                           state.gpr[0] == (register_call ? target : 0xbeef) &&
                           state.gpr[4] == 0x20000 && memory.reads == 1 && memory.writes == 1,
                       "import CALL push fault retains exactly the pre-CALL state");
        }
        memory.reads = memory.writes = 0;
        callbacks.read = [](void* context, std::uint64_t, std::uint32_t,
                            std::uint64_t*) -> std::uint32_t {
          ++static_cast<FlatMemory*>(context)->reads;
          return 1;
        };
        state = initialState();
        const auto read_fault = compiled->function(&state, &callbacks);
        ok &= expect(read_fault == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                         state.rip == kEntryVa && state.gpr[0] == 0xbeef &&
                         state.gpr[4] == kStackTop && memory.reads == 1 && memory.writes == 0,
                     "unreadable IAT faults without publishing transfer effects");
      }
    }
  }
  return ok;
}

bool testFlatImportTargetsHandOff() {
  bool ok = true;
  for (const bool ordinal : {false, true}) {
    for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
      Bytes image = makeImportPe({0xff, 0x15, 0xba, 0, 0, 0, 0xc3}, ordinal);
      // Map the synthetic section's IAT onto this live backing. No external
      // function is invoked: the generated transfer terminates in a handoff.
      const auto base = reinterpret_cast<std::uint64_t>(image.data()) +
                        kSectionRawOffset - kSectionRva;
      const auto entry = base + kSectionRva;
      writeU64(image, kOptionalHeaderOffset + 24, base);
      LiftRequest request{image, Va{entry}};
      request.options.mode = mode;
      request.options.memory = MemoryModel::Flat;
      auto lifted = LiftService{}.lift(std::move(request));
      if (!expect(static_cast<bool>(lifted), "flat named/ordinal import transfer lifts")) {
        ok = false;
        continue;
      }
      std::string error;
      auto compiled = compile(lifted.value().optimized_ir, error);
      if (!expect(compiled.has_value(), "flat import handoff compiles: " + error)) {
        ok = false;
        continue;
      }
      const GuestMemoryV1 callbacks{};
      for (const std::uint64_t target : {0x7ff012345678ULL, 0x7ff087654321ULL}) {
        writeU64(image, kSectionRawOffset + 0xc0, target);
        std::array<std::uint64_t, 4> stack{};
        const auto top = reinterpret_cast<std::uint64_t>(stack.data() + stack.size());
        GuestCpuStateV1 state{};
        state.gpr[0] = 0xbeef;
        state.gpr[4] = top;
        state.rflags = 0x202;
        state.mxcsr = 0x1f80;
        const auto exit = compiled->function(&state, &callbacks);
        ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::IndirectTargetPending) &&
                         state.rip == target && state.gpr[4] == top - 8 &&
                         state.gpr[0] == 0xbeef && state.rflags == 0x202 &&
                         stack.back() == entry + 6,
                     "flat imports use rebound runtime slots with no file-byte substitution");
      }
    }
  }
  return ok;
}

bool testGsMoffsNeverFoldsImageBytes() {
  // Both GS offsets are file-backed VAs. The low image base also fits signed
  // disp32, so either encoding would incorrectly fold/guard file bytes if
  // the immutable guest GS input were ignored.
  constexpr std::uint64_t image_base = 0x400000;
  constexpr std::uint64_t entry = image_base + kSectionRva;
  constexpr std::uint64_t image_at_30 = 0x1122334455667788ULL;
  constexpr std::uint64_t image_at_188 = 0x8877665544332211ULL;
  bool ok = true;
  for (const bool modrm : {false, true}) {
    const unsigned reg = modrm ? 11 : 0;
    // A known indirect transfer selects emitPaths in guarded and static modes.
    Bytes code{0x48, 0xb8};
    appendU64(code, entry + 12);
    code.insert(code.end(), {0xff, 0xe0, 0x48, 0x85, 0xc9, 0x74, 0x00});
    const auto appendLoad = [&](std::uint64_t offset) {
      if (modrm) {
        code.insert(code.end(), {0x65, 0x4c, 0x8b, 0x1c, 0x25});
        for (unsigned shift = 0; shift < 32; shift += 8) {
          code.push_back(static_cast<std::uint8_t>(offset >> shift));
        }
      } else {
        code.insert(code.end(), {0x65, 0x48, 0xa1});
        appendU64(code, offset);
      }
    };
    appendLoad(entry + 0x188);
    const std::uint64_t nonzero_return = entry + code.size();
    code.push_back(0xc3);
    code[16] = static_cast<std::uint8_t>(code.size() - 17);
    appendLoad(entry + 0x30);
    const std::uint64_t zero_return = entry + code.size();
    code.push_back(0xc3);
    code.resize(0x30);
    appendU64(code, image_at_30);
    code.resize(0x188);
    appendU64(code, image_at_188);
    auto image = makePe(code);
    writeU64(image, kOptionalHeaderOffset + 24, image_base);
    for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
      for (const bool trusted : {false, true}) {
        for (const bool restricted : {false, true}) {
          LiftRequest request{image, Va{entry}};
          request.options.mode = mode;
          if (restricted) {
            request.options.live = LiveOutputs{
                static_cast<std::uint16_t>(1u << reg), false, false, false, false};
          }
          auto lifted = LiftService{}.lift(std::move(request));
          if (!expect(static_cast<bool>(lifted), "GS branches lift in guarded/static mode")) {
            ok = false;
            continue;
          }
          std::string error;
          auto compiled = compile(lifted.value().optimized_ir, error);
          if (!expect(compiled.has_value(), "GS branch IR compiles: " + error)) {
            ok = false;
            continue;
          }
          for (const bool zero : {false, true}) {
            StackSlot slot{entry + (zero ? 0x30 : 0x188) + 0x5000,
                           0xfedcba9876543210ULL + static_cast<unsigned>(zero)};
            GuestMemoryV1 callbacks{&slot, &readStackSlot, nullptr};
            callbacks.trusted_image = trusted ? 1 : 0;
            GuestCpuStateV1 state{};
            state.gpr[0] = 0xbeef;
            state.gpr[1] = zero ? 0 : 1;
            state.gpr[11] = 0x123456789abcdef0ULL;
            state.rip = 0xfeedface;
            state.rflags = 0x202;
            state.mxcsr = 0x1f80;
            state.gs_base = 0x5000;
            auto expected = state;
            expected.gpr[reg] = slot.value;
            if (!restricted) {
              if (modrm) {
                expected.gpr[0] = entry + 12;
              }
              expected.rip = zero ? zero_return : nonzero_return;
              expected.rflags = 0x202 | (zero ? 0x44 : 0);
            }
            const auto exit = compiled->function(&state, &callbacks);
            ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                             std::memcmp(&state, &expected, sizeof(state)) == 0 && slot.reads == 1 &&
                             state.gpr[reg] != (zero ? image_at_30 : image_at_188),
                         "both GS paths read runtime data, not differing file bytes, exactly once");
          }
        }
      }
    }
  }
  return ok;
}

bool testFlatGsMoffs() {
  bool ok = true;
  constexpr std::uint64_t offset = 0x188;
  constexpr std::uint64_t old = 0xfedcba9876543210ULL;
  for (const bool modrm : {false, true}) {
    const unsigned reg = modrm ? 11 : 0;
    for (const unsigned size : {1u, 2u, 4u, 8u}) {
      for (const bool store : {false, true}) {
        Bytes code{0x65};
        if (size == 2) {
          code.push_back(0x66);
        }
        if (modrm) {
          code.push_back(size == 8 ? 0x4c : 0x44);
          code.push_back(static_cast<std::uint8_t>(
              store ? (size == 1 ? 0x88 : 0x89) : (size == 1 ? 0x8a : 0x8b)));
          code.insert(code.end(), {0x1c, 0x25});
          for (unsigned shift = 0; shift < 32; shift += 8) {
            code.push_back(static_cast<std::uint8_t>(offset >> shift));
          }
        } else {
          if (size == 8) {
            code.push_back(0x48);
          }
          code.push_back(static_cast<std::uint8_t>(
              store ? (size == 1 ? 0xa2 : 0xa3) : (size == 1 ? 0xa0 : 0xa1)));
          appendU64(code, offset);
        }
        code.push_back(0xc3);
        LiftRequest request{makePe(code), Va{kEntryVa}};
        request.options.memory = MemoryModel::Flat;
        request.options.live = LiveOutputs{
            static_cast<std::uint16_t>(1u << reg), false, false, false, false};
        auto lifted = LiftService{}.lift(std::move(request));
        if (!expect(static_cast<bool>(lifted), "flat GS MOV lifts each encoding/width/direction")) {
          ok = false;
          continue;
        }
        std::string error;
        auto compiled = compile(lifted.value().optimized_ir, error);
        if (!expect(compiled.has_value(), "flat GS MOV compiles: " + error)) {
          ok = false;
          continue;
        }
        alignas(8) std::array<std::uint8_t, 16> bytes{};
        bytes.fill(0xaa);
        std::memcpy(bytes.data(), &old, size);
        auto expected_bytes = bytes;
        GuestCpuStateV1 state{};
        state.gpr[reg] = 0x123456789abcdef0ULL;
        state.rip = 0xfeedface;
        state.rflags = 0x202;
        state.mxcsr = 0x1f80;
        state.gs_base = reinterpret_cast<std::uint64_t>(bytes.data()) - offset;
        auto expected = state;
        if (store) {
          std::memcpy(expected_bytes.data(), &state.gpr[reg], size);
        } else {
          const std::uint64_t mask = size == 8 ? ~0ULL : (1ULL << (size * 8)) - 1;
          expected.gpr[reg] = size == 4 ? old & mask : (state.gpr[reg] & ~mask) | (old & mask);
        }
        const GuestMemoryV1 callbacks{};
        const auto exit = compiled->function(&state, &callbacks);
        ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                         std::memcmp(&state, &expected, sizeof(state)) == 0 &&
                         bytes == expected_bytes,
                     "flat GS MOV uses explicit guest base through the sizeof-sized private copy");
      }
    }
  }
  return ok;
}

bool testFlatLockCmpxchg() {
  bool ok = true;
  for (const bool wide : {false, true}) {
    Bytes code{0xf0};
    if (wide) {
      code.push_back(0x48);
    }
    code.insert(code.end(), {0x0f, 0xb1, 0x0c, 0x2b, 0xc3});
    LiftRequest request{makePe(code), Va{kEntryVa}};
    request.options.memory = MemoryModel::Flat;
    auto lifted = LiftService{}.lift(std::move(request));
    if (!expect(static_cast<bool>(lifted), "flat LOCK CMPXCHG lifts")) {
      ok = false;
      continue;
    }
    ok &= expect(lifted.value().raw_ir.find("cmpxchg") != std::string::npos &&
                     lifted.value().raw_ir.find("seq_cst seq_cst") != std::string::npos &&
                     lifted.value().raw_ir.find("memory.atomic") == std::string::npos,
                 "flat LOCK CMPXCHG emits one real sequentially consistent atomic");
    std::string error;
    auto compiled = compile(lifted.value().optimized_ir, error);
    if (!expect(compiled.has_value(), "flat LOCK CMPXCHG compiles: " + error)) {
      ok = false;
      continue;
    }
    const GuestMemoryV1 callbacks{};
    for (const bool equal : {true, false}) {
      alignas(8) std::uint64_t destination = 5;
      const std::uint64_t high = wide ? 0 : 0x7654321000000000ULL;
      GuestCpuStateV1 state{};
      state.gpr[0] = high | (equal ? 5 : 3);
      state.gpr[1] = 9;
      state.gpr[3] = reinterpret_cast<std::uint64_t>(&destination);
      state.rflags = 0x202;
      state.mxcsr = 0x1f80;
      const auto exit = compiled->function(&state, &callbacks);
      ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                       state.rip == kEntryVa + code.size() - 1 &&
                       destination == (equal ? 9 : 5) &&
                       state.gpr[0] == (equal ? high | 5 : 5) &&
                       state.rflags == (0x202 | (equal ? 0x44 : 0x91)),
                   "flat LOCK CMPXCHG publishes success/mismatch memory, accumulator and flags");
    }
  }
  return ok;
}

// All host targets below are inert guest addresses. The test service performs
// one guest return; neither the JIT nor the service calls the target natively.
struct HostBridgeMemory {
  FlatMemory backing;
  bool flat = false;
  std::uint64_t entry = kEntryVa;
  std::uint64_t top = kStackTop;
  std::uint64_t target = 0x7ff012345678ULL;
  std::uint64_t continuation = 0;
  GuestCpuStateV1 incoming{};
  GuestCpuStateV1* caller = nullptr;
  std::uint32_t calls = 0;
  std::uint32_t target_reads = 0;
  std::uint32_t pushes = 0;
  std::uint32_t return_reads = 0;
  bool valid_frame = true;
  bool fail_target = false;
  bool fail_push = false;
  bool decline = false;
  bool unexpected_rip = false;
  bool corrupt_outer_return = false;
  bool change_memory = true;
  std::uint64_t cleanup = 0;

  std::uint8_t* bytes(std::uint64_t address, std::uint32_t size) {
    const auto stack_base = flat
                                ? reinterpret_cast<std::uint64_t>(backing.stack.data())
                                : kStackBase;
    if (size <= backing.stack.size() && address >= stack_base &&
        address - stack_base <= backing.stack.size() - size) {
      return backing.stack.data() + (address - stack_base);
    }
    if (size <= kSectionRawSize && address >= entry &&
        address - entry <= kSectionRawSize - size) {
      return backing.image.image.data() + kSectionRawOffset + (address - entry);
    }
    return nullptr;
  }

  std::uint64_t qword(std::uint64_t address) {
    std::uint64_t value = 0;
    if (auto* data = bytes(address, 8)) {
      std::memcpy(&value, data, 8);
    }
    return value;
  }

  void store(std::uint64_t address, std::uint64_t value) {
    if (auto* data = bytes(address, 8)) {
      std::memcpy(data, &value, 8);
    }
  }
};

std::uint32_t readHostBridge(void* context, std::uint64_t address,
                             std::uint32_t size, std::uint64_t* value) {
  auto& memory = *static_cast<HostBridgeMemory*>(context);
  if (address == memory.entry + 0xc0) {
    ++memory.target_reads;
    if (memory.fail_target) {
      return 1;
    }
  }
  if (address == memory.incoming.gpr[4] + 8) {
    ++memory.return_reads;
  }
  auto* data = memory.bytes(address, size);
  if (!data || size > 8) {
    return 1;
  }
  *value = 0;
  std::memcpy(value, data, size);
  return 0;
}

std::uint32_t writeHostBridge(void* context, std::uint64_t address,
                              std::uint32_t size, std::uint64_t value) {
  auto& memory = *static_cast<HostBridgeMemory*>(context);
  if (address == memory.incoming.gpr[4]) {
    ++memory.pushes;
    if (memory.fail_push) {
      return 1;
    }
  }
  auto* data = memory.bytes(address, size);
  if (!data || size > 8) {
    return 1;
  }
  std::memcpy(data, &value, size);
  return 0;
}

GuestCpuStateV1 hostBridgeResult(const HostBridgeMemory& memory) {
  auto state = memory.incoming;
  for (unsigned index = 0; index < 16; ++index) {
    state.gpr[index] = 0x22220000 + index;
    for (unsigned byte = 0; byte < 16; ++byte) {
      state.xmm[index][byte] = static_cast<std::uint8_t>(0x80 + index + byte);
    }
  }
  state.gpr[0] = 23;
  state.gpr[1] = 31;
  state.gpr[2] = 37;
  state.gpr[4] = memory.incoming.gpr[4] + 8 + memory.cleanup;
  state.gpr[7] = memory.incoming.gpr[7];
  writeLoopQword(state.xmm[0], 41);
  state.rflags = 0x202;
  state.mxcsr = 0x3f80;
  state.rip = memory.unexpected_rip ? memory.target + 0x20 : memory.continuation;
  // Deliberately hostile scratch edit: this mapped address contains 97, not 43.
  state.gs_base = memory.top - 56;
  state.reserved = 0xbad;
  return state;
}

std::uint32_t returnFromHostBridge(void* context, GuestCpuStateV1* frame) {
  auto& memory = *static_cast<HostBridgeMemory*>(context);
  ++memory.calls;
  memory.valid_frame &= frame != memory.caller &&
                        reinterpret_cast<std::uintptr_t>(frame) %
                                alignof(GuestCpuStateV1) == 0 &&
                        std::memcmp(frame, &memory.incoming, sizeof(*frame)) == 0 &&
                        memory.qword(frame->gpr[4]) == memory.continuation;
  *frame = hostBridgeResult(memory);
  if (memory.decline) {
    // A declined service deliberately scribbles only scratch CPU state.
    // No guest bytes are changed, so the decline remains memory-effect-free.
    return 7;
  }
  if (memory.change_memory) {
    memory.store(frame->gpr[4] - 16, 11);
    memory.store(memory.entry + 0x180, 17);
  }
  if (memory.corrupt_outer_return) {
    memory.store(memory.incoming.gpr[4] + 8, memory.target + 0x40);
  }
  return static_cast<std::uint32_t>(mergen::v2::GuestHostCallStatus::Completed);
}

GuestCpuStateV1 hostBridgeEntry(const HostBridgeMemory& memory) {
  auto state = runtimeLoopState(3, memory.top - 80);
  state.gpr[4] = memory.top;
  state.reserved = 0;
  state.gs_base = memory.top - 64;
  return state;
}

// .text+0xc0 is the IAT, +0x180 is mutable image data. The pre-CALL
// store at [rsp-16] and image load must not survive as facts across the host.
Bytes hostBridgeCode(bool register_call, std::size_t& call_offset,
                     std::size_t& continuation_offset, std::size_t& ret_offset) {
  Bytes code{0x48, 0xc7, 0x44, 0x24, 0xf0, 5, 0, 0, 0,
             0x4c, 0x8b, 0x15, 0x70, 1, 0, 0, // mov r10,[rip+0x170] -> +0x180
             0xf9};                            // stc: host clears this flag
  const auto appendRelative = [&](std::initializer_list<std::uint8_t> opcode,
                                  std::uint32_t destination) {
    code.insert(code.end(), opcode);
    const auto displacement = destination - static_cast<std::uint32_t>(code.size() + 4);
    for (unsigned byte = 0; byte < 4; ++byte) {
      code.push_back(static_cast<std::uint8_t>(displacement >> (byte * 8)));
    }
  };
  if (register_call) {
    appendRelative({0x4c, 0x8b, 0x1d}, 0xc0); // mov r11,[IAT]
    call_offset = code.size();
    code.insert(code.end(), {0x41, 0xff, 0xd3});
  } else {
    call_offset = code.size();
    appendRelative({0xff, 0x15}, 0xc0);
  }
  continuation_offset = code.size();
  code.insert(code.end(), {0x48, 0x11, 0xc8,       // adc rax,rcx
                           0x48, 0x03, 0x44, 0x24, 0xf0}); // add rax,[rsp-16]
  appendRelative({0x48, 0x03, 0x05}, 0x180);      // add rax,[image data]
  code.insert(code.end(), {
      0x48, 0x01, 0xd0,                          // add rax,rdx
      0x66, 0x49, 0x0f, 0x7e, 0xc0,              // movq r8,xmm0
      0x4c, 0x01, 0xc0,                          // add rax,r8
      0x48, 0x89, 0xc2,                          // mov rdx,rax
      0x65, 0x48, 0xa1});                        // mov rax,gs:[0]
  appendU64(code, 0);
  code.insert(code.end(), {0x48, 0x01, 0xd0});     // add rax,rdx
  ret_offset = code.size();
  code.push_back(0xc3);
  code.resize(0x188);
  writeU64(code, 0x180, 7);
  return code;
}

// Runtime loader state is never an image assumption, even in a read-only
// section or static/trusted mode. A guest write on this path remains a fact.
bool testRuntimeSecurityCookieAndForwarding() {
  bool ok = true;
  constexpr std::uint32_t config_offset = 0x100;
  constexpr std::uint32_t cookie_offset = 0x1c0;
  constexpr std::uint64_t file_cookie = 0x2b992ddfa232ULL;
  constexpr std::uint64_t runtime_cookie = 0x6f34125789abULL;
  for (const bool forward : {false, true}) {
    Bytes code;
    const auto relative = [&](std::initializer_list<std::uint8_t> opcode,
                              std::uint32_t destination, unsigned trailing = 0) {
      code.insert(code.end(), opcode);
      const auto displacement = destination -
          static_cast<std::uint32_t>(code.size() + 4 + trailing);
      for (unsigned byte = 0; byte < 4; ++byte) {
        code.push_back(static_cast<std::uint8_t>(displacement >> (byte * 8)));
      }
    };
    if (forward) {
      relative({0x48, 0xc7, 0x05}, cookie_offset, 4); // mov qword [cookie],9
      code.insert(code.end(), {9, 0, 0, 0});
    }
    relative({0x48, 0x8b, 0x05}, cookie_offset); // mov rax,[cookie]
    code.insert(code.end(), {0x50, 0x59});       // push rax; pop rcx
    relative({0x48, 0x8d, 0x15}, static_cast<std::uint32_t>(code.size() + 9));
    code.insert(code.end(), {0xff, 0xe2, 0x48, 0x01, 0xc8, 0xc3}); // jmp rdx; add; ret
    const auto ret_offset = code.size() - 1;
    for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
      for (unsigned variant = 0; variant < 3; ++variant) {
        HostBridgeMemory memory;
        memory.backing.image.image = makePe(code);
        memory.flat = variant == 2;
        if (memory.flat) {
          memory.entry = reinterpret_cast<std::uint64_t>(memory.backing.image.image.data()) +
                         kSectionRawOffset;
          memory.top = reinterpret_cast<std::uint64_t>(memory.backing.stack.data() + 0x300);
          writeU64(memory.backing.image.image, kOptionalHeaderOffset + 24,
                   memory.entry - kSectionRva);
        }
        auto& pe = memory.backing.image.image;
        writeU32(pe, kOptionalHeaderOffset + 192, kSectionRva + config_offset);
        writeU32(pe, kOptionalHeaderOffset + 196, 96);
        writeU32(pe, kSectionRawOffset + config_offset, 96);
        writeU64(pe, kSectionRawOffset + config_offset + 88, memory.entry + cookie_offset);
        writeU64(pe, kSectionRawOffset + cookie_offset, file_cookie);
        LiftRequest request{pe, Va{memory.entry}};
        request.options.mode = mode;
        request.options.memory = memory.flat ? MemoryModel::Flat : MemoryModel::Callback;
        request.options.recover_dispatch = true;
        auto lifted = LiftService{}.lift(std::move(request));
        if (!expect(static_cast<bool>(lifted), "runtime cookie fixture lifts" +
                        (lifted ? std::string{} : ": " + lifted.error().message))) {
          return false;
        }
        for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
          std::string error;
          auto compiled = compile(*ir, error);
          if (!expect(compiled.has_value(), "runtime cookie JIT compiles: " + error)) {
            return false;
          }
          memory.store(memory.entry + cookie_offset, runtime_cookie);
          memory.store(memory.top - 8, 0);
          memory.backing.reads = memory.backing.writes = 0;
          GuestCpuStateV1 state{};
          state.gpr[4] = memory.top;
          state.rflags = 2;
          state.mxcsr = 0x1f80;
          GuestMemoryV1 callbacks{
              &memory,
              [](void* context, std::uint64_t address, std::uint32_t size,
                 std::uint64_t* value) -> std::uint32_t {
                ++static_cast<HostBridgeMemory*>(context)->backing.reads;
                return readHostBridge(context, address, size, value);
              },
              [](void* context, std::uint64_t address, std::uint32_t size,
                 std::uint64_t value) -> std::uint32_t {
                ++static_cast<HostBridgeMemory*>(context)->backing.writes;
                return writeHostBridge(context, address, size, value);
              }};
          callbacks.trusted_image = variant == 1 ? 1 : 0;
          const auto exit = compiled->function(&state, &callbacks);
          const auto expected = forward ? 9 : runtime_cookie;
          const unsigned reads = memory.flat ? 0 :
              mode == LiftMode::Static ? (forward ? 0 : 1) : 2;
          const unsigned writes = memory.flat ? 0 : (forward ? 2 : 1);
          ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                           state.rip == memory.entry + ret_offset &&
                           state.gpr[0] == expected * 2 && state.gpr[1] == expected &&
                           state.gpr[4] == memory.top &&
                           memory.qword(memory.entry + cookie_offset) == expected &&
                           memory.qword(memory.top - 8) == expected &&
                           memory.backing.reads == reads && memory.backing.writes == writes,
                       "changed loader cookie and same-path stores reach consumers in "
                       "guarded/static/trusted/flat memory without a file-cookie guard");
        }
      }
    }
  }
  return ok;
}

bool expectIatMetadata(const std::string& ir, std::uint64_t slot, bool ordinal,
                       unsigned expected) {
  llvm::LLVMContext context;
  llvm::SMDiagnostic error;
  auto module = llvm::parseAssemblyString(ir, error, context);
  if (!expect(module != nullptr && !llvm::verifyModule(*module),
              "import metadata module parses and verifies")) {
    return false;
  }
  bool ok = true;
  unsigned count = 0;
  for (const auto& function : *module) {
    for (const auto& block : function) {
      for (const auto& instruction : block) {
        const auto* metadata = instruction.getMetadata("mergen.iat.slot");
        if (metadata == nullptr) {
          continue;
        }
        ++count;
        const auto* call = llvm::dyn_cast<llvm::CallInst>(&instruction);
        if (!expect(call && call->getCalledFunction() == nullptr && call->arg_size() == 2 &&
                        call->getArgOperand(0)->getType()->isPointerTy() &&
                        call->getArgOperand(1)->getType()->isPointerTy() &&
                        metadata->getNumOperands() == 3,
                    "IAT descriptor annotates only a host call")) {
          ok = false;
          continue;
        }
        const auto* address = llvm::mdconst::dyn_extract<llvm::ConstantInt>(
            metadata->getOperand(0));
        const auto* dll = llvm::dyn_cast<llvm::MDString>(metadata->getOperand(1));
        ok &= expect(address && address->getBitWidth() == 64 &&
                         address->getZExtValue() == slot && dll && dll->getString() == "test.dll",
                     "IAT descriptor retains exact runtime slot and DLL");
        if (ordinal) {
          const auto* identity = llvm::mdconst::dyn_extract<llvm::ConstantInt>(
              metadata->getOperand(2));
          ok &= expect(identity && identity->getZExtValue() == 0x67,
                       "ordinal provenance stays an integer, not a guessed API name");
        } else {
          const auto* identity = llvm::dyn_cast<llvm::MDString>(metadata->getOperand(2));
          ok &= expect(identity && identity->getString() == "Imported",
                       "named provenance retains only the import symbol");
        }
      }
    }
  }
  return expect(count == expected, "only exact full-width target SSA loads retain IAT provenance") &&
         ok;
}

std::uint32_t returnFromProvenanceCall(void* context, GuestCpuStateV1* frame) {
  auto& memory = *static_cast<HostBridgeMemory*>(context);
  ++memory.calls;
  const auto expected_target = memory.calls == 1 ? memory.target : memory.target + 0x100;
  memory.valid_frame &= frame->rip == expected_target && frame->gpr[4] == memory.top - 8;
  frame->rip = memory.qword(frame->gpr[4]);
  frame->gpr[4] += 8;
  frame->gpr[0] *= 3;
  frame->gpr[11] = memory.target + 0x100;
  memory.store(memory.entry + 0x180, memory.qword(memory.entry + 0x180) + 4);
  return static_cast<std::uint32_t>(mergen::v2::GuestHostCallStatus::Completed);
}

bool testHostCallImportProvenance() {
  bool ok = true;
  for (const bool ordinal : {false, true}) {
    for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
      for (unsigned variant = 0; variant < 7; ++variant) {
        Bytes code;
        const auto relative = [&](std::initializer_list<std::uint8_t> opcode,
                                  std::uint32_t destination) {
          code.insert(code.end(), opcode);
          const auto displacement = destination - static_cast<std::uint32_t>(code.size() + 4);
          for (unsigned byte = 0; byte < 4; ++byte) {
            code.push_back(static_cast<std::uint8_t>(displacement >> (byte * 8)));
          }
        };
        if (variant == 0) {
          relative({0xff, 0x15}, 0xc0); // call [IAT]
        } else {
          relative(variant == 2 ? std::initializer_list<std::uint8_t>{0x44, 0x8b, 0x1d}
                                : std::initializer_list<std::uint8_t>{0x4c, 0x8b, 0x1d},
                   variant == 3 ? 0xc1 : variant == 4 ? 0xc8 : 0xc0);
          if (variant == 1) {
            code.insert(code.end(), {0x4d, 0x89, 0xda}); // mov r10,r11: same SSA
          } else if (variant == 5) {
            code.insert(code.end(), {0x49, 0x83, 0xc3, 1}); // add r11,1: no identity
          }
          code.insert(code.end(), {0x41, 0xff, static_cast<std::uint8_t>(
                                                variant == 1 ? 0xd2 : 0xd3)});
          if (variant == 6) {
            code.insert(code.end(), {0x41, 0xff, 0xd3}); // callback replaced r11
          }
        }
        relative({0x48, 0x03, 0x05}, 0x180); // add rax,[observable host memory]
        const auto ret_offset = code.size();
        code.push_back(0xc3);
        for (const bool flat : {false, true}) {
          HostBridgeMemory memory;
          memory.flat = flat;
          memory.backing.image.image = makeImportPe(code, ordinal);
          if (flat) {
            memory.entry = reinterpret_cast<std::uint64_t>(memory.backing.image.image.data()) +
                           kSectionRawOffset;
            memory.top = reinterpret_cast<std::uint64_t>(memory.backing.stack.data() + 0x300);
            writeU64(memory.backing.image.image, kOptionalHeaderOffset + 24,
                     memory.entry - kSectionRva);
          }
          LiftRequest request{memory.backing.image.image, Va{memory.entry}};
          request.options.mode = mode;
          request.options.memory = flat ? MemoryModel::Flat : MemoryModel::Callback;
          request.options.host_calls = true;
          request.options.recover_dispatch = true;
          auto lifted = LiftService{}.lift(std::move(request));
          if (!expect(static_cast<bool>(lifted), "import provenance fixture lifts" +
                          (lifted ? std::string{} : ": " + lifted.error().message))) {
            return false;
          }
          for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
            ok &= expectIatMetadata(*ir, memory.entry + 0xc0, ordinal,
                                    variant == 0 || variant == 1 || variant == 6 ? 1 : 0);
            std::string error;
            auto compiled = compile(*ir, error);
            if (!expect(compiled.has_value(), "import provenance JIT compiles: " + error)) {
              return false;
            }
            constexpr std::uint64_t loaded_target = 0x7ff012345678ULL;
            memory.target = variant == 2 ? static_cast<std::uint32_t>(loaded_target)
                                        : loaded_target + (variant == 5 ? 1 : 0);
            memory.store(memory.entry + (variant == 3 ? 0xc1 : variant == 4 ? 0xc8 : 0xc0),
                         loaded_target);
            memory.store(memory.entry + 0x180, 0);
            memory.store(memory.top - 8, 0);
            memory.calls = memory.target_reads = memory.pushes = 0;
            memory.valid_frame = true;
            memory.incoming.gpr[4] = memory.top - 8;
            GuestCpuStateV1 state{};
            state.gpr[0] = 5;
            state.gpr[4] = memory.top;
            state.rflags = 2;
            state.mxcsr = 0x1f80;
            GuestMemoryV1 callbacks{&memory, &readHostBridge, &writeHostBridge};
            callbacks.trusted_image = 1;
            callbacks.host_call = &returnFromProvenanceCall;
            const auto exit = compiled->function(&state, &callbacks);
            const unsigned calls = variant == 6 ? 2 : 1;
            ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                             state.gpr[0] == (calls == 2 ? 53u : 19u) &&
                             state.gpr[4] == memory.top &&
                             state.rip == memory.entry + ret_offset &&
                             memory.valid_frame &&
                             memory.target_reads == (flat || variant == 3 || variant == 4 ? 0u : 1u) &&
                             memory.pushes == (flat ? 0u : calls) &&
                             memory.qword(memory.entry + 0x180) == calls * 4 &&
                             memory.qword(memory.top - 8) == memory.entry + ret_offset - 7,
                         "runtime full/partial/offset/transformed targets and callback overwrite "
                         "use actual SSA targets with one read and one push per CALL");
          }
        }
      }
    }
  }
  return ok;
}

bool testHostCallBridge() {
  bool ok = true;
  // Guarded/static IAT and flat register IAT, plus restricted flat publication.
  // Reuse each compiled entry for rejection and fault boundaries.
  for (unsigned variant = 0; variant < 4; ++variant) {
    const bool flat = variant == 1 || variant == 2;
    const bool restricted = variant == 2;
    std::size_t call_offset = 0, continuation_offset = 0, ret_offset = 0;
    const auto code = hostBridgeCode(flat, call_offset, continuation_offset, ret_offset);
    HostBridgeMemory memory;
    memory.flat = flat;
    memory.backing.image.image = makeImportPe(code, false);
    writeU32(memory.backing.image.image, 0x1ac, 0xe0000020);
    if (flat) {
      memory.entry = reinterpret_cast<std::uint64_t>(memory.backing.image.image.data()) +
                     kSectionRawOffset;
      memory.top = reinterpret_cast<std::uint64_t>(memory.backing.stack.data() + 0x300);
      writeU64(memory.backing.image.image, kOptionalHeaderOffset + 24,
               memory.entry - kSectionRva);
    }
    memory.continuation = memory.entry + continuation_offset;
    LiftRequest request{memory.backing.image.image, Va{memory.entry}};
    request.options.host_calls = true;
    request.options.memory = flat ? MemoryModel::Flat : MemoryModel::Callback;
    if (variant == 3) {
      request.options.mode = LiftMode::Static;
    }
    if (restricted) {
      request.options.live = LiveOutputs{0x0001, false, false, false, false};
    }
    auto lifted = LiftService{}.lift(std::move(request));
    if (!expect(static_cast<bool>(lifted), "host bridge fixture lifts" +
                    (lifted ? std::string{} : ": " + lifted.error().message))) {
      return false;
    }
    for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
      std::string error;
      auto compiled = compile(*ir, error);
      if (!expect(compiled.has_value(), "host bridge JIT compiles: " + error)) {
        return false;
      }
      GuestMemoryV1 callbacks{&memory, &readHostBridge, &writeHostBridge};
      callbacks.host_call = &returnFromHostBridge;
      const auto reset = [&] {
        memory.calls = memory.target_reads = memory.pushes = memory.return_reads = 0;
        memory.valid_frame = true;
        memory.fail_target = memory.fail_push = memory.decline = memory.unexpected_rip = false;
        memory.cleanup = 0;
        memory.store(memory.entry + 0xc0, memory.target);
        memory.store(memory.entry + 0x180, 7);
        memory.store(memory.top - 64, 43);
        memory.store(memory.top - 56, 97);
        memory.store(memory.top - 8, 0);
        auto state = hostBridgeEntry(memory);
        memory.incoming = state;
        memory.incoming.gpr[4] -= 8;
        memory.incoming.gpr[10] = 7;
        if (flat) {
          memory.incoming.gpr[11] = memory.target;
        }
        memory.incoming.rflags |= 1;
        memory.incoming.rip = memory.target;
        return state;
      };
      for (const std::uint64_t cleanup : {0ULL, 8ULL}) {
        auto state = reset();
        const auto entry_state = state;
        memory.cleanup = cleanup;
        memory.caller = &state;
        auto expected = hostBridgeResult(memory);
        expected.gs_base = entry_state.gs_base;
        expected.reserved = entry_state.reserved;
        expected.gpr[0] = 203; // 23+31+11+17+37+41+43
        expected.gpr[2] = 160;
        expected.gpr[8] = 41;
        expected.rflags = 0x202;
        expected.rip = memory.entry + ret_offset;
        if (restricted) {
          const auto result = expected.gpr[0];
          expected = entry_state;
          expected.gpr[0] = result;
        }
        const auto exit = compiled->function(&state, &callbacks);
        ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                         std::memcmp(&state, &expected, sizeof(state)) == 0 &&
                         memory.calls == 1 && memory.valid_frame &&
                         memory.target_reads == (flat ? 0u : 1u) &&
                         memory.pushes == (flat ? 0u : 1u) &&
                         memory.qword(memory.entry + 0x180) == 17 &&
                         memory.qword(memory.top + cleanup - 16) == 11,
                     "completed host return reloads CPU, memory facts, image provenance and "
                     "immutable GS; host RET cleanup and live outputs are respected");
      }
      for (unsigned boundary = 0; boundary < (flat ? 3u : 5u); ++boundary) {
        auto state = reset();
        memory.caller = &state;
        memory.decline = boundary == 0;
        memory.unexpected_rip = boundary == 1;
        callbacks.host_call = boundary == 2 ? nullptr : &returnFromHostBridge;
        memory.fail_target = boundary == 3;
        memory.fail_push = boundary == 4;
        auto expected = memory.incoming;
        expected.gs_base = state.gs_base;
        if (boundary == 1) {
          expected = hostBridgeResult(memory);
          expected.gs_base = state.gs_base;
          expected.reserved = state.reserved;
        } else if (boundary >= 3) {
          expected.gpr[4] = memory.top;
          expected.rip = memory.entry + call_offset;
        }
        if (restricted) {
          const auto result = expected.gpr[0];
          expected = state;
          expected.gpr[0] = result;
        }
        const auto exit = compiled->function(&state, &callbacks);
        ok &= expect(exit == static_cast<std::uint32_t>(
                                boundary >= 3 ? LiftExitCode::MemoryFault
                                              : LiftExitCode::IndirectTargetPending) &&
                         std::memcmp(&state, &expected, sizeof(state)) == 0 &&
                         memory.calls == (boundary < 2 ? 1u : 0u) &&
                         memory.valid_frame && memory.target_reads == (flat ? 0u : 1u) &&
                         memory.pushes == (flat || boundary == 3 ? 0u : 1u) &&
                         memory.qword(memory.entry + 0x180) == (boundary == 1 ? 17u : 7u) &&
                         memory.qword(memory.top - 16) == (boundary == 1 ? 11u : 5u) &&
                         memory.qword(memory.top - 8) ==
                             (boundary < 3 ? memory.continuation : 0u),
                     "decline/null/faults retain committed or pre-CALL state; unexpected "
                     "completed RIP retains host state and memory without stale spills");
      }
    }
  }
  return ok;
}

bool testHostCallBridgeShadowAndBypasses() {
  bool ok = true;
  // Outer CALL +0 -> callee +10; host CALL +10, continuation +13;
  // nested RET +17, outer RET +9.
  const Bytes nested{0xe8, 5, 0, 0, 0, 0x48, 0x83, 0xc0, 3, 0xc3,
                     0x41, 0xff, 0xd3, 0x48, 0x83, 0xc0, 2, 0xc3};
  Bytes bounded;
  appendMovRax(bounded, kEntryVa + 17);
  bounded.insert(bounded.end(), {0xff, 0xd0, 0x48, 0x83, 0xc0, 3, 0xc3,
                                 0xb8, 7, 0, 0, 0, 0xc3});
  const std::array<Bytes, 4> fixtures{
      nested, Bytes{0xff, 0xe3, 0xf4}, bounded,
      Bytes{0xff, 0x15, 0xba, 0, 0, 0, 0x48, 0x83, 0xc0, 3, 0xc3}};
  for (unsigned fixture = 0; fixture < fixtures.size(); ++fixture) {
    HostBridgeMemory memory;
    memory.backing.image.image = fixture == 3 ? makeImportPe(fixtures[fixture], false)
                                             : makePe(fixtures[fixture]);
    memory.change_memory = false;
    memory.continuation = kEntryVa + (fixture == 0 ? 13 : 6);
    LiftRequest request{memory.backing.image.image, Va{kEntryVa}};
    request.options.host_calls = fixture != 3;
    auto lifted = LiftService{}.lift(std::move(request));
    if (!expect(static_cast<bool>(lifted), "shadow/bypass fixture lifts" +
                    (lifted ? std::string{} : ": " + lifted.error().message))) {
      return false;
    }
    for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
      std::string error;
      auto compiled = compile(*ir, error);
      if (!expect(compiled.has_value(), "shadow/bypass JIT compiles: " + error)) {
        return false;
      }
      for (const bool corrupt : {false, true}) {
        if (fixture != 0 && corrupt) {
          continue;
        }
        auto state = hostBridgeEntry(memory);
        state.gpr[3] = state.gpr[11] = memory.target;
        memory.incoming = state;
        memory.incoming.gpr[4] -= fixture == 0 ? 16 : 8;
        memory.incoming.rip = memory.target;
        memory.calls = memory.target_reads = memory.pushes = memory.return_reads = 0;
        memory.valid_frame = true;
        memory.corrupt_outer_return = corrupt;
        memory.caller = &state;
        memory.store(kEntryVa + 0xc0, memory.target);
        GuestMemoryV1 callbacks{&memory, &readHostBridge, &writeHostBridge};
        callbacks.host_call = &returnFromHostBridge;
        const auto exit = compiled->function(&state, &callbacks);
        if (fixture == 0) {
          ok &= expect(exit == static_cast<std::uint32_t>(
                                  corrupt ? LiftExitCode::ReturnTargetPending
                                          : LiftExitCode::ReturnPending) &&
                           memory.calls == 1 && memory.valid_frame &&
                           memory.pushes == 1 && memory.return_reads == 1 &&
                           state.gpr[0] == (corrupt ? 25u : 28u) &&
                           state.gpr[4] == kStackTop &&
                           state.rip == (corrupt ? memory.target + 0x40 : kEntryVa + 9) &&
                           state.gs_base == kStackTop - 64,
                       "host return preserves outer shadow CALL; changed nested RET "
                       "performs one runtime return handoff");
        } else {
          ok &= expect(memory.calls == 0 &&
                           exit == static_cast<std::uint32_t>(
                                       fixture == 2 ? LiftExitCode::ReturnPending
                                                    : LiftExitCode::IndirectTargetPending) &&
                           state.rip == (fixture == 2 ? kEntryVa + 16 : memory.target) &&
                           state.gpr[4] == kStackTop - (fixture == 3 ? 8 : 0) &&
                           (fixture != 2 || state.gpr[0] == 10) &&
                           (fixture != 3 || (memory.target_reads == 1 &&
                                            memory.pushes == 1 &&
                                            memory.qword(kStackTop - 8) == kEntryVa + 6)),
                       "unknown JMP, bounded internal CALL and default-disabled host "
                       "bridge bypass the installed service");
        }
      }
    }
  }
  return ok;
}

bool testTerminalCliState() {
  bool ok = true;
  for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
    Bytes bypass;
    appendMovRax(bypass, kEntryVa + 12);
    bypass.insert(bypass.end(), {0xff, 0xe0, 0x74, 0x02, 0xfa, 0x51, 0x8f, 0xd8});
    LiftRequest invalid{makePe(bypass), Va{kEntryVa}};
    invalid.options.mode = mode;
    auto rejected = LiftService{}.lift(std::move(invalid));
    ok &= expect(!rejected, "indirect path with independent CLI bypass rejects invalid bytes");
    if (!rejected) {
      ok &= expectDiagnostic(rejected.error(), DiagnosticStage::Decoder,
                             DiagnosticCode::DecodeUnsupportedOpcode, Va{kEntryVa + 16},
                             "independent invalid path bypassing CLI");
    }
    for (const MemoryModel model : {MemoryModel::Callback, MemoryModel::Flat}) {
      for (unsigned fixture = 0; fixture < 3; ++fixture) {
        Bytes code = fixture == 0 ? Bytes{0xfa, 0x51, 0x8f, 0xd8}
                                 : Bytes{0xeb, 0, 0xfa, 0x51, 0x8f, 0xd8};
        const unsigned cli_offset = fixture == 0 ? 0 : fixture == 1 ? 2 : 12;
        if (fixture == 2) {
          code.clear();
          appendMovRax(code, kEntryVa + cli_offset);
          code.insert(code.end(), {0xff, 0xe0, 0xfa, 0x51, 0x8f, 0xd8});
        }
        LiftRequest request{makePe(code), Va{kEntryVa}};
        request.options.mode = mode;
        request.options.memory = model;
        auto lifted = LiftService{}.lift(std::move(request));
        if (!expect(static_cast<bool>(lifted), "terminal direct/indirect CLI fixture lifts" +
                        (lifted ? std::string{} : ": " + lifted.error().message))) {
          return false;
        }
        for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
          std::string error;
          auto compiled = compile(*ir, error);
          if (!expect(compiled.has_value(), "terminal CLI JIT compiles: " + error)) {
            return false;
          }
          for (const bool interrupt_enabled : {false, true}) {
            auto state = runtimeLoopState(7, 0x8000);
            state.gpr[0] = kEntryVa + cli_offset;
            state.rflags = interrupt_enabled ? 0x202 : 2;
            auto expected = state;
            expected.rip = kEntryVa + cli_offset;
            const auto exit = compiled->function(&state, nullptr);
            ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::PrivilegedInstruction) &&
                             std::memcmp(&state, &expected, sizeof(state)) == 0,
                         "CLI faults at its own RIP preserving every CPU field, including IF; "
                         "neither PUSH nor invalid 8F /3 executes");
          }
        }
      }
    }
  }
  return ok;
}

bool testRecoveredGenericTerminalCli() {
  // A runtime polling join forgets the stack fact. Recovery retains only a
  // witness to the historical target, so its guarded destination is generic.
  Bytes code;
  appendMovRax(code, kEntryVa + 40);
  code.insert(code.end(), {
      0x48, 0x89, 0x44, 0x24, 0xe8,       // mov [rsp-24],rax
      0x48, 0x8b, 0x17,                   // poll: mov rdx,[rdi]
      0x48, 0x85, 0xd2, 0x74, 0xf8,       // test rdx,rdx; jz poll
      0x48, 0x8b, 0x44, 0x24, 0xe8,       // mov rax,[rsp-24]
      0xff, 0xe0});                       // jmp rax
  code.resize(40, 0x90);
  code.insert(code.end(), {0xfa, 0x51, 0x8f, 0xd8});
  bool ok = true;
  for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
    LiftRequest request{makePe(code), Va{kEntryVa}, LiftLimits{100, 2000}};
    request.options.mode = mode;
    request.options.recover_dispatch = true;
    auto lifted = LiftService{}.lift(std::move(request));
    if (!expect(static_cast<bool>(lifted), "recovered generic CLI fixture lifts" +
                    (lifted ? std::string{} : ": " + lifted.error().message))) {
      return false;
    }
    ok &= expect(std::any_of(lifted.value().recovery.events.begin(),
                            lifted.value().recovery.events.end(), [](const auto& event) {
                     return event.source == Va{kEntryVa + 28} &&
                            event.kind == "indirect_target" &&
                            event.evidence == RecoveryEvidence::RuntimeGuarded &&
                            event.target == Va{kEntryVa + 40};
                   }),
                 "historical target enters a generic CLI body through a runtime guard");
    for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
      std::string error;
      auto compiled = compile(*ir, error);
      if (!expect(compiled.has_value(), "generic terminal CLI JIT compiles: " + error)) {
        return false;
      }
      LoopMemory memory;
      memory.backing.image.image = makePe(code);
      memory.polls = {0, 1};
      auto state = runtimeLoopState(7, 0x8000);
      auto expected = state;
      expected.gpr[0] = kEntryVa + 40;
      expected.gpr[2] = 1;
      expected.rip = kEntryVa + 40;
      const GuestMemoryV1 callbacks{&memory, &readLoopMemory, &writeLoopMemory};
      const auto exit = compiled->function(&state, &callbacks);
      ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::PrivilegedInstruction) &&
                       std::memcmp(&state, &expected, sizeof(state)) == 0 &&
                       memory.next_poll == 2 && memory.reads == 3 && memory.writes == 1 &&
                       memory.backing.stackValue(kStackTop - 24) == kEntryVa + 40,
                   "generic CLI finalizes the body and preserves its complete incoming state "
                   "without enqueuing the invalid continuation or adding memory effects");
    }
  }
  return ok;
}

bool testTerminalInterruptHandoff() {
  bool ok = true;
  for (unsigned fixture = 0; fixture < 4; ++fixture) {
    // HLT after the interrupt is intentionally unsupported: decoding this
    // unreachable byte would reject the lift instead of producing a handoff.
    Bytes code = fixture == 0 ? Bytes{0xcc, 0xf4}
                              : fixture == 1 ? Bytes{0xcd, 0x29, 0xf4}
                                             : Bytes{0xb8, 42, 0, 0, 0, 0x51,
                                                     0xcd, 0x29, 0xf4};
    if (fixture == 3) {
      code.clear();
      appendMovRax(code, kEntryVa + 12);
      code.insert(code.end(), {0xff, 0xe0, 0xb8, 42, 0, 0, 0, 0x51, 0xcc, 0xf4});
    }
    LiftRequest request{makePe(code), Va{kEntryVa}};
    request.options.host_calls = true;
    auto lifted = LiftService{}.lift(std::move(request));
    if (!expect(static_cast<bool>(lifted), "terminal INT3/INT 29 fixture lifts" +
                    (lifted ? std::string{} : ": " + lifted.error().message))) {
      return false;
    }
    for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
      std::string error;
      auto compiled = compile(*ir, error);
      if (!expect(compiled.has_value(), "terminal interrupt JIT compiles: " + error)) {
        return false;
      }
      HostBridgeMemory memory;
      memory.backing.image.image = makePe(code);
      auto state = hostBridgeEntry(memory);
      auto expected = state;
      expected.rip = kEntryVa + (fixture == 3 ? 18 : fixture == 2 ? 6 : 0);
      if (fixture >= 2) {
        expected.gpr[0] = 42;
        expected.gpr[4] -= 8;
      }
      memory.incoming = expected;
      GuestMemoryV1 callbacks{&memory, &readHostBridge, &writeHostBridge};
      callbacks.host_call = &returnFromHostBridge;
      const auto exit = compiled->function(&state, &callbacks);
      ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::InterruptPending) &&
                       std::memcmp(&state, &expected, sizeof(state)) == 0 &&
                       memory.calls == 0 && memory.target_reads == 0 &&
                       memory.pushes == (fixture >= 2 ? 1u : 0u) &&
                       (fixture < 2 || memory.qword(kStackTop - 8) == state.gpr[1]),
                   "interrupt stops before opcode with all prior state/stack effects; "
                   "no unsupported fallthrough or host target is executed");
    }
  }
  return ok;
}

struct BoundedTableMemory {
  FlatMemory backing;
  std::vector<std::uint64_t> polls;
  std::size_t next_poll = 0;
  std::uint64_t table = kEntryVa + 0x100;
  unsigned table_reads = 0;
  unsigned override_after = ~0u;
  std::uint64_t override_target = 0x7ff01234;
  bool fail_poll = false;
  bool fail_table = false;
};

std::uint32_t readBoundedTable(void* context, std::uint64_t address, std::uint32_t size,
                               std::uint64_t* value) {
  auto& memory = *static_cast<BoundedTableMemory*>(context);
  if (address == 0x8000) {
    if (memory.fail_poll || (size != 1 && size != 8) ||
        memory.next_poll == memory.polls.size()) {
      return 1;
    }
    *value = memory.polls[memory.next_poll++];
    return 0;
  }
  if (address >= memory.table && address - memory.table < 0x100) {
    const auto read = memory.table_reads++;
    if (memory.fail_table) {
      return 1;
    }
    if (read >= memory.override_after) {
      *value = memory.override_target;
      return 0;
    }
    if (memory.table == kImageBase + 0x2000 && size <= 8 &&
        address - memory.table <= 0x200 - size) {
      *value = 0;
      for (unsigned index = 0; index < size; ++index) {
        *value |= static_cast<std::uint64_t>(
                      memory.backing.image.image[0x400 + address - memory.table + index])
                  << (index * 8);
      }
      return 0;
    }
  }
  return readFlat(&memory.backing, address, size, value);
}

std::uint32_t writeBoundedTable(void* context, std::uint64_t address,
                                std::uint32_t size, std::uint64_t value) {
  return writeFlat(&static_cast<BoundedTableMemory*>(context)->backing, address, size, value);
}

GuestCpuStateV1 boundedTableState() {
  GuestCpuStateV1 state{};
  state.gpr[4] = kStackTop;
  state.gpr[6] = 0x8000;
  state.gpr[8] = 5;
  state.rflags = 2;
  state.mxcsr = 0x1f80;
  return state;
}

// The callback PHI is not enumerable, but LLVM proves x-x is exactly zero.
bool testFiniteSimplificationFallback() {
  bool ok = true;
  for (unsigned fixture = 0; fixture < 3; ++fixture) {
    const bool image_address = fixture == 1;
    const auto base = fixture == 2 ? kImageBase + 0x40
                                 : kEntryVa + (image_address ? 0x100 : 0x40);
    Bytes code{
        0x48, 0x8b, 0x0e,                   // mov rcx,[rsi]
        0x48, 0x89, 0xc8,                   // mov rax,rcx
        0x48, 0x29, 0xc8,                   // sub rax,rcx
        0x48, 0x8d, 0x15, 0, 0, 0, 0,      // lea rdx,base
        0x48, 0x01, 0xd0};                  // add rax,rdx
    writeU32(code, 12, static_cast<std::uint32_t>(base - (kEntryVa + 16)));
    if (image_address) {
      code.insert(code.end(), {0x48, 0x8b, 0x00}); // mov rax,[rax]
    }
    code.insert(code.end(), {0xff, 0xe0});
    code.resize(0x40, 0x90);
    code.insert(code.end(), {0xb8, 42, 0, 0, 0, 0xc3});
    code.resize(0x100, 0);
    appendU64(code, kEntryVa + 0x40);
    const Bytes pe = makePe(code);
    for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
      LiftRequest request{pe, Va{kEntryVa}};
      request.options.mode = mode;
      auto lifted = LiftService{}.lift(std::move(request));
      if (fixture == 2) {
        ok &= expect(!lifted && lifted.error().code == DiagnosticCode::PeVaNotExecutable &&
                         lifted.error().address == Va{base},
                     "a simplified finite target in non-executable PE headers stays diagnostic");
        continue;
      }
      if (!expect(static_cast<bool>(lifted), "x-x finite target/image address lifts" +
                      (lifted ? std::string{} : ": " + lifted.error().message))) {
        return false;
      }
      for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
        std::string error;
        auto compiled = compile(*ir, error);
        if (!expect(compiled.has_value(), "finite simplification compiles: " + error)) {
          return false;
        }
        for (const std::uint64_t input : {0ULL, 0x100000003ULL, ~0ULL}) {
          BoundedTableMemory memory;
          memory.backing.image.image = pe;
          memory.polls = {input};
          const GuestMemoryV1 callbacks{&memory, &readBoundedTable, &writeBoundedTable};
          auto state = boundedTableState();
          const auto exit = compiled->function(&state, &callbacks);
          ok &= expect(exit == static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                           state.rip == kEntryVa + 0x45 && state.gpr[0] == 42 &&
                           state.gpr[1] == input && state.gpr[4] == kStackTop &&
                           memory.next_poll == 1 && memory.backing.writes == 0 &&
                           memory.table_reads ==
                               (image_address && mode == LiftMode::Guarded ? 1u : 0u),
                       "complete x-x simplification routes directly and retains image-read policy");
        }
      }
    }
  }
  return ok;
}

// Distinct entries prevent KnownBits from hiding select-chain depth failures.
bool testSixteenDistinctTableHandlers() {
  bool ok = true;
  for (const bool relative : {false, true}) {
    Bytes code{
        0x48, 0x8d, 0x1d, 0xf9, 0, 0, 0, // lea rbx,table (+100)
        0x48, 0x8b, 0x06,                // mov rax,[rsi]
        0x48, 0x83, 0xf8, 15,            // cmp rax,15
        0x0f, 0x87, 0x8c, 0, 0, 0};     // ja default (+a0)
    if (relative) {
      code.insert(code.end(), {
          0x48, 0x63, 0x14, 0x83, // movsxd rdx,[rbx+rax*4]
          0x48, 0x01, 0xda,       // add rdx,rbx
          0xff, 0xe2});           // jmp rdx
    } else {
      code.insert(code.end(), {0xff, 0x24, 0xc3}); // jmp [rbx+rax*8]
    }
    code.resize(0x40, 0x90);
    for (unsigned index = 0; index < 16; ++index) {
      code.insert(code.end(), {0xb8, static_cast<std::uint8_t>(100 + index), 0, 0, 0, 0xc3});
    }
    code.insert(code.end(), {0xb8, 0xad, 0xde, 0, 0, 0xc3}); // +a0: default
    code.resize(0x100, 0);
    if (relative) {
      code.resize(0x140, 0);
      for (unsigned index = 0; index < 16; ++index) {
        writeU32(code, 0x100 + index * 4,
                 static_cast<std::uint32_t>(0x40 + index * 6 - 0x100));
      }
    } else {
      for (unsigned index = 0; index < 16; ++index) {
        appendU64(code, kEntryVa + 0x40 + index * 6);
      }
    }
    const Bytes pe = makePe(code);
    for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
      LiftRequest request{pe, Va{kEntryVa}};
      request.options.mode = mode;
      auto lifted = LiftService{}.lift(std::move(request));
      if (!expect(static_cast<bool>(lifted), "sixteen distinct absolute/relative handlers lift" +
                      (lifted ? std::string{} : ": " + lifted.error().message))) {
        return false;
      }
      for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
        std::string error;
        auto compiled = compile(*ir, error);
        if (!expect(compiled.has_value(), "sixteen distinct table handlers compile: " + error)) {
          return false;
        }
        for (unsigned sample = 0; sample < 18; ++sample) {
          const std::uint64_t input = sample == 17 ? ~0ULL : sample;
          const bool in_range = input < 16;
          BoundedTableMemory memory;
          memory.backing.image.image = pe;
          memory.polls = {input};
          const GuestMemoryV1 callbacks{&memory, &readBoundedTable, &writeBoundedTable};
          auto state = boundedTableState();
          const auto exit = compiled->function(&state, &callbacks);
          ok &= expect(exit == static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                           state.rip == kEntryVa + (in_range ? 0x45 + input * 6 : 0xa5) &&
                           state.gpr[0] == (in_range ? 100 + input : 0xdead) &&
                           state.gpr[4] == kStackTop && memory.next_poll == 1 &&
                           memory.backing.writes == 0 &&
                           memory.table_reads == (in_range && mode == LiftMode::Guarded ? 1u : 0u),
                       "all sixteen slots route to distinct handlers; out-of-range inputs do not read");
        }
      }
    }
  }
  return ok;
}

// A fresh CMP/JA bounds the index at each visit. Static retains immutable
// table bytes after a join; Guarded still reads and hands off after a header.
bool testRangeCheckedQwordTableJoins() {
  bool ok = true;
  for (const bool hoisted : {false, true}) {
    Bytes code;
    if (hoisted) {
      code = {0x48, 0x8d, 0x1d, 0xf9, 0, 0, 0}; // lea rbx,table (+100)
    }
    appendMovRax(code, kEntryVa + 0x20);
    code.insert(code.end(), {0xff, 0xe0});
    code.resize(0x20, 0x90);
    code.insert(code.end(), {
        0x48, 0x8b, 0x06,                   // +20: mov rax,[rsi]
        0x48, 0x83, 0xf8, 7,                // cmp rax,7
        0x77, 0x37});                       // ja default (+60)
    if (!hoisted) {
      code.insert(code.end(), {0x48, 0x8d, 0x1d, 0xd0, 0, 0, 0});
    }
    const auto dispatch = code.size();
    code.insert(code.end(), {0xff, 0x24, 0xc3}); // jmp [rbx+rax*8]
    code.resize(0x40, 0x90);
    code.insert(code.end(), {0x49, 0xff, 0xc0, 0xeb, 0xdb}); // inc r8; jmp +20
    code.resize(0x50, 0x90);
    code.insert(code.end(), {0x4c, 0x89, 0xc0, 0xc3}); // mov rax,r8; ret
    code.resize(0x60, 0x90);
    code.insert(code.end(), {0xb8, 0xad, 0xde, 0, 0, 0xc3});
    code.resize(0x100, 0);
    for (unsigned index = 0; index < 8; ++index) {
      appendU64(code, kEntryVa + (index == 7 ? 0x50 : 0x40));
    }
    const Bytes pe = makePe(code);
    for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
      LiftRequest request{pe, Va{kEntryVa}, LiftLimits{128, 2048}};
      request.options.retry_recovery = false;
      request.options.mode = mode;
      auto lifted = LiftService{}.lift(std::move(request));
      if (!expect(static_cast<bool>(lifted), "range-checked qword loop lifts" +
                      (lifted ? std::string{} : ": " + lifted.error().message))) {
        return false;
      }
      ok &= expect(lifted.value().raw_ir.find("runtime.loop.") != std::string::npos,
                   "qword table regression actually crosses a runtime header");
      for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
        std::string error;
        auto compiled = compile(*ir, error);
        if (!expect(compiled.has_value(), "range-checked qword loop compiles: " + error)) {
          return false;
        }
        BoundedTableMemory memory;
        memory.backing.image.image = pe;
        memory.polls = {0, 3, 6, 7};
        GuestMemoryV1 callbacks{&memory, &readBoundedTable, &writeBoundedTable};
        auto state = boundedTableState();
        auto exit = compiled->function(&state, &callbacks);
        if (mode == LiftMode::Static) {
          ok &= expect(exit == static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                           state.rip == kEntryVa + 0x53 && state.gpr[0] == 8 &&
                           memory.next_poll == 4 && memory.table_reads == 0,
                       "fresh range bounds and immutable table bytes close the Static loop");
        } else {
          ok &= expect(exit == static_cast<unsigned>(LiftExitCode::IndirectTargetPending) &&
                           state.rip == kEntryVa + 0x40 && memory.next_poll >= 2 &&
                           memory.next_poll <= 3 && memory.table_reads == memory.next_poll &&
                           state.gpr[8] == 4 + memory.next_poll,
                       "Guarded post-header table load stays real and hands off truthfully");
          // The first unguarded read is reached after the runtime header;
          // exact-key specialization may retain an extra pre-header visit.
          const unsigned post_header_read = memory.table_reads;
          memory = {};
          memory.backing.image.image = pe;
          memory.polls = {0, 3, 6, 7};
          memory.override_after = post_header_read - 1;
          state = boundedTableState();
          exit = compiled->function(&state, &callbacks);
          ok &= expect(exit == static_cast<unsigned>(LiftExitCode::IndirectTargetPending) &&
                           state.rip == memory.override_target &&
                           memory.table_reads == post_header_read &&
                           memory.next_poll == post_header_read &&
                           state.gpr[4] == kStackTop && state.gpr[8] == 4 + post_header_read,
                       "unmatched post-header target preserves the actual-target handoff");
          memory = {};
          memory.backing.image.image = pe;
          memory.polls = {3};
          memory.fail_table = true;
          state = boundedTableState();
          exit = compiled->function(&state, &callbacks);
          ok &= expect(exit == static_cast<unsigned>(LiftExitCode::MemoryFault) &&
                           state.rip == kEntryVa + dispatch && state.gpr[0] == 3 &&
                           state.gpr[4] == kStackTop && memory.table_reads == 1,
                       "faulted bounded target read retains pre-JMP state");
        }
        for (const std::uint64_t input : {8ULL, ~0ULL}) {
          memory = {};
          memory.backing.image.image = pe;
          memory.polls = {input};
          state = boundedTableState();
          exit = compiled->function(&state, &callbacks);
          ok &= expect(exit == static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                           state.rip == kEntryVa + 0x65 && state.gpr[0] == 0xdead &&
                           memory.next_poll == 1 && memory.table_reads == 0,
                       "out-of-range indices take default without a table transaction");
        }
        memory = {};
        memory.fail_poll = true;
        state = boundedTableState();
        exit = compiled->function(&state, &callbacks);
        ok &= expect(exit == static_cast<unsigned>(LiftExitCode::MemoryFault) &&
                         state.rip == kEntryVa + 0x20 && state.gpr[8] == 5 &&
                         memory.table_reads == 0,
                     "faulted index read cannot execute the range check or dispatch");
        callbacks.read = nullptr;
        state = boundedTableState();
        exit = compiled->function(&state, &callbacks);
        ok &= expect(exit == static_cast<unsigned>(LiftExitCode::HostUnavailable) &&
                         state.rip == kEntryVa + 0x20 && memory.table_reads == 0,
                     "missing index callback retains the unavailable-host boundary");
      }
    }
  }
  return ok;
}

bool testUnsignedBoundsAndSparseMasks() {
  bool ok = true;
  for (unsigned variant = 0; variant < 7; ++variant) {
    const bool sparse_mask = variant == 6;
    const bool equality = variant == 4 || variant == 5;
    Bytes code{0x48, 0x8d, 0x1d, 0xf9, 0, 0, 0, 0x48, 0x8b, 0x06};
    if (sparse_mask) {
      code.insert(code.end(), {0x25, 0x0f, 0x0f, 0, 0}); // and eax,0f0fh
      code.insert(code.end(), {0x3d, 0xff, 0, 0, 0});   // cmp eax,ffh
    } else {
      code.insert(code.end(), {
          0x48, 0x83, 0xf8,
          static_cast<std::uint8_t>(equality ? 3 : variant == 2 || variant == 3 ? 8 : 7)});
    }
    const std::array<std::uint8_t, 7> branches{0x77, 0x76, 0x73, 0x72, 0x75, 0x74, 0x77};
    const auto branch = code.size();
    const bool taken_dispatch = variant == 1 || variant == 3 || variant == 5;
    code.insert(code.end(), {
        branches[variant],
        static_cast<std::uint8_t>(taken_dispatch ? 2 : 0x70 - (branch + 2))});
    if (taken_dispatch) {
      const auto jump = code.size();
      code.insert(code.end(), {0xeb, static_cast<std::uint8_t>(0x70 - (jump + 2))});
    }
    code.insert(code.end(), {0xff, 0x24, 0xc3}); // jmp [rbx+rax*8]
    code.resize(0x40, 0x90);
    code.insert(code.end(), {0xb8, 42, 0, 0, 0, 0xc3});
    code.resize(0x70, 0x90);
    code.insert(code.end(), {0xb8, 0xad, 0xde, 0, 0, 0xc3});
    code.resize(0x100, 0);
    for (unsigned index = 0; index < (sparse_mask ? 16u : 8u); ++index) {
      appendU64(code, kEntryVa + 0x40);
    }
    const Bytes pe = makePe(code);
    for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
      LiftRequest request{pe, Va{kEntryVa}};
      request.options.mode = mode;
      auto lifted = LiftService{}.lift(std::move(request));
      if (!expect(static_cast<bool>(lifted), "selected unsigned/equality range lifts" +
                      (lifted ? std::string{} : ": " + lifted.error().message))) {
        return false;
      }
      for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
        std::string error;
        auto compiled = compile(*ir, error);
        if (!expect(compiled.has_value(), "selected range forms compile: " + error)) {
          return false;
        }
        for (const std::uint64_t input : {0ULL, 1ULL, 3ULL, 7ULL, 8ULL, 15ULL,
                                          0xffULL, 0x10fULL, 0x100000003ULL, ~0ULL}) {
          BoundedTableMemory memory;
          memory.backing.image.image = pe;
          memory.polls = {input};
          const GuestMemoryV1 callbacks{&memory, &readBoundedTable, &writeBoundedTable};
          auto state = boundedTableState();
          const auto exit = compiled->function(&state, &callbacks);
          const auto index = sparse_mask ? input & 0xf0f : input;
          const bool in_range = sparse_mask ? index <= 0xff : equality ? index == 3 : index < 8;
          ok &= expect(exit == static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                           state.rip == kEntryVa + (in_range ? 0x45 : 0x75) &&
                           state.gpr[0] == (in_range ? 42 : 0xdead) &&
                           memory.next_poll == 1 &&
                           memory.table_reads == (in_range && mode == LiftMode::Guarded ? 1u : 0u),
                       "JA/JBE/JAE/JB/JE/JNE and sparse-mask intersection bound only selected slots");
        }
      }
    }
  }
  return ok;
}

// The subtraction is modular i32, while the address and signed relative
// target additions are widened by the lifter. All table displacements are negative.
bool testRangeCheckedRelativeDwordTables() {
  bool ok = true;
  for (const bool call : {false, true}) {
    Bytes code{
        0x48, 0x8d, 0x1d, 0xf9, 0, 0, 0, // lea rbx,table
        0x0f, 0xb6, 0x06,                // movzx eax,byte [rsi]
        0x83, 0xe8, 0x20,                // sub eax,20h
        0x83, 0xf8, 7,                   // cmp eax,7
        0x77, 0x5e,                     // ja default (+70)
        0x48, 0x63, 0x14, 0x83,          // movsxd rdx,[rbx+rax*4]
        0x48, 0x01, 0xda,                // add rdx,rbx
        0xff, static_cast<std::uint8_t>(call ? 0xd2 : 0xe2), 0xc3};
    code.resize(0x40, 0x90);
    for (unsigned index = 0; index < 8; ++index) {
      code.insert(code.end(), {0xb8, static_cast<std::uint8_t>(100 + index), 0, 0, 0, 0xc3});
    }
    code.insert(code.end(), {0xb8, 0xad, 0xde, 0, 0, 0xc3}); // +70: default
    code.resize(0x120, 0);
    for (unsigned index = 0; index < 8; ++index) {
      writeU32(code, 0x100 + index * 4, static_cast<std::uint32_t>(0x40 + index * 6 - 0x100));
    }
    const Bytes pe = makePe(code);
    for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
      LiftRequest request{pe, Va{kEntryVa}};
      request.options.mode = mode;
      auto lifted = LiftService{}.lift(std::move(request));
      if (!expect(static_cast<bool>(lifted), "normalized signed-relative table lifts" +
                      (lifted ? std::string{} : ": " + lifted.error().message))) {
        return false;
      }
      for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
        std::string error;
        auto compiled = compile(*ir, error);
        if (!expect(compiled.has_value(), "normalized relative table compiles: " + error)) {
          return false;
        }
        for (const unsigned input : {0x1fu, 0x20u, 0x21u, 0x22u, 0x23u, 0x24u,
                                     0x25u, 0x26u, 0x27u, 0x28u, 0xffu}) {
          BoundedTableMemory memory;
          memory.backing.image.image = pe;
          memory.polls = {input};
          GuestMemoryV1 callbacks{&memory, &readBoundedTable, &writeBoundedTable};
          auto state = boundedTableState();
          const auto exit = compiled->function(&state, &callbacks);
          const bool in_range = input >= 0x20 && input <= 0x27;
          const auto ret = in_range ? (call ? 0x1b : 0x45 + 6 * (input - 0x20)) : 0x75;
          ok &= expect(exit == static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                           state.rip == kEntryVa + ret &&
                           state.gpr[0] == (in_range ? 100 + input - 0x20 : 0xdead) &&
                           state.gpr[4] == kStackTop && memory.next_poll == 1 &&
                           memory.table_reads == (in_range && mode == LiftMode::Guarded ? 1u : 0u) &&
                           memory.backing.writes == (in_range && call ? 1u : 0u),
                       "negative dword offset and SUB normalization reach only the selected handler");
        }
        if (call) {
          BoundedTableMemory memory;
          memory.backing.image.image = pe;
          memory.polls = {0x20};
          const GuestMemoryV1 callbacks{&memory, &readBoundedTable, &writeBoundedTable};
          auto state = boundedTableState();
          state.gpr[4] = 0x20000;
          const auto exit = compiled->function(&state, &callbacks);
          ok &= expect(exit == static_cast<unsigned>(LiftExitCode::MemoryFault) &&
                           state.rip == kEntryVa + 0x19 && state.gpr[4] == 0x20000 &&
                           state.gpr[2] == kEntryVa + 0x40 && memory.backing.writes == 1 &&
                           memory.table_reads == (mode == LiftMode::Guarded ? 1u : 0u),
                       "bounded CALL push fault retains pre-CALL target and RSP");
        }
      }
    }
  }
  return ok;
}

bool testRangePrunesNonExecutableRelativeEntry(bool cancelling_term) {
  constexpr std::uint64_t table = kImageBase + 0x2000;
  Bytes code{
      0xb8, 3, 0, 0, 0, 0xb9, 23, 0, 0, 0, // eax=3; ecx=23
      0x85, 0xd2, 0x0f, 0x45, 0xc1,           // test edx,edx; cmovne eax,ecx
      0x83, 0xf8, 7, 0x77, 0x5c,             // cmp eax,7; ja default (+70)
      0x48, 0x8d, 0x1d, 0, 0, 0, 0};         // +14: lea rbx,table
  if (cancelling_term) {
    // Keep the bounded select and an unrelated callback SSA in the same address.
    code.insert(code.end(), {
        0x4c, 0x8b, 0x06, // mov r8,[rsi]
        0x4d, 0x89, 0xc1, // mov r9,r8
        0x4d, 0x29, 0xc1, // sub r9,r8 (same SSA x-x)
        0x4c, 0x01, 0xc8}); // add rax,r9
  }
  code.insert(code.end(), {
      0x48, 0x63, 0x14, 0x83, 0x48, 0x01, 0xda, 0xff, 0xe2});
  writeU32(code, 23, static_cast<std::uint32_t>(table - (kEntryVa + 27)));
  code.resize(0x40, 0x90);
  code.insert(code.end(), {0xb8, 103, 0, 0, 0, 0xc3});
  code.resize(0x70, 0x90);
  code.insert(code.end(), {0xb8, 0xad, 0xde, 0, 0, 0xc3});
  Bytes pe = makePe(code);
  // Extend the shared PE fixture rather than duplicating its construction.
  pe.resize(0x600, 0);
  writeU16(pe, 0x86, 2);
  writeU32(pe, kOptionalHeaderOffset + 8, 0x200);
  writeU32(pe, kOptionalHeaderOffset + 56, 0x3000);
  std::copy_n(".rdata", 6, pe.begin() + 0x1b0);
  writeU32(pe, 0x1b8, 0x200);
  writeU32(pe, 0x1bc, 0x2000);
  writeU32(pe, 0x1c0, 0x200);
  writeU32(pe, 0x1c4, 0x400);
  writeU32(pe, 0x1d4, 0x40000040);
  writeU32(pe, 0x400 + 3 * 4, static_cast<std::uint32_t>(kEntryVa + 0x40 - table));
  // Slot 23 remains zero: routing it would decode the non-executable table itself.
  bool ok = true;
  for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
    LiftRequest request{pe, Va{kEntryVa}};
    request.options.mode = mode;
    auto lifted = LiftService{}.lift(std::move(request));
    if (!expect(static_cast<bool>(lifted), "{3,23} range pruning excludes non-code entry 23" +
                    (lifted ? std::string{} : ": " + lifted.error().message))) {
      return false;
    }
    ok &= expect(std::none_of(lifted.value().recovery.instructions.begin(),
                             lifted.value().recovery.instructions.end(),
                             [](const auto& instruction) {
                               return instruction.address.value >= table;
                             }),
                 "no non-executable table address is queued as guest code");
    Bytes unbounded_pe = pe;
    unbounded_pe[kSectionRawOffset + 18] = 0x90;
    unbounded_pe[kSectionRawOffset + 19] = 0x90;
    LiftRequest unbounded_request{std::move(unbounded_pe), Va{kEntryVa}};
    unbounded_request.options.mode = mode;
    auto rejected = LiftService{}.lift(std::move(unbounded_request));
    ok &= expect(!rejected && rejected.error().code == DiagnosticCode::PeVaNotExecutable &&
                     rejected.error().address == Va{table},
                 "without the selected range, finite non-code candidate 23 remains fatal");
    for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
      std::string error;
      auto compiled = compile(*ir, error);
      if (!expect(compiled.has_value(), "pruned relative table compiles: " + error)) {
        return false;
      }
      for (const std::uint64_t poll : {0ULL, 0x100000003ULL, ~0ULL}) {
        if (!cancelling_term && poll != 0) {
          continue;
        }
        for (const unsigned input : {0u, 1u}) {
          BoundedTableMemory memory;
          memory.backing.image.image = pe;
          memory.table = table;
          memory.polls = {poll};
          const GuestMemoryV1 callbacks{&memory, &readBoundedTable, &writeBoundedTable};
          auto state = boundedTableState();
          state.gpr[2] = input;
          const auto exit = compiled->function(&state, &callbacks);
          const bool read_poll = cancelling_term && input == 0;
          ok &= expect(exit == static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                           state.rip == kEntryVa + (input == 0 ? 0x45 : 0x75) &&
                           state.gpr[0] == (input == 0 ? 103 : 0xdead) &&
                           state.gpr[4] == kStackTop &&
                           memory.next_poll == (read_poll ? 1u : 0u) &&
                           (!read_poll || (state.gpr[8] == poll && state.gpr[9] == 0)) &&
                           memory.table_reads ==
                               (input == 0 && mode == LiftMode::Guarded ? 1u : 0u),
                       "same-SSA cancellation preserves index-3 routing and excludes slot 23");
        }
      }
    }
  }
  return ok;
}

// No table length is inferred from plausible entries. A different callback
// SSA and a fresh runtime header must not inherit a preceding selected bound.
bool testJumpTableBoundsRequireCurrentSsa() {
  bool ok = true;
  for (unsigned variant = 0; variant < 3; ++variant) {
    for (const bool call : {false, true}) {
      Bytes code;
      if (variant == 1) {
        code = {0x0f, 0xb6, 0x06, 0x83, 0xf8, 7, 0x77, 0x68};
      } else if (variant == 2) {
        code = {0x48, 0x8b, 0x06, 0x48, 0x83, 0xf8, 7, 0x77, 0x67};
      }
      const auto lea = code.size();
      code.insert(code.end(), {0x48, 0x8d, 0x1d, 0, 0, 0, 0});
      writeU32(code, lea + 3, static_cast<std::uint32_t>(0x100 - code.size()));
      if (variant != 2) {
        code.insert(code.end(), {0x0f, 0xb6, 0x06});
      } else {
        code.insert(code.end(), {0x48, 0xff, 0xc9, 0x75, 0xfb}); // dec rcx; jnz loop
      }
      const auto dispatch = code.size();
      code.insert(code.end(), {0xff, static_cast<std::uint8_t>(call ? 0x14 : 0x24), 0xc3, 0xc3});
      code.resize(0x40, 0x90);
      code.insert(code.end(), {0xb8, 103, 0, 0, 0, 0xc3});
      code.resize(0x70, 0x90);
      code.insert(code.end(), {0xb8, 0xad, 0xde, 0, 0, 0xc3});
      code.resize(0x100, 0);
      for (unsigned index = 0; index < 10; ++index) {
        appendU64(code, index == 9 ? 0x7ff01234 : kEntryVa + 0x40);
      }
      const Bytes pe = makePe(code);
      for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
        LiftRequest request{pe, Va{kEntryVa}, LiftLimits{96, 1536}};
        request.options.retry_recovery = false;
        request.options.mode = mode;
        auto lifted = LiftService{}.lift(std::move(request));
        if (!expect(static_cast<bool>(lifted), "unbounded/current-SSA table lifts with handoff" +
                        (lifted ? std::string{} : ": " + lifted.error().message))) {
          return false;
        }
        if (variant != 2) {
          ok &= expect(std::none_of(lifted.value().recovery.events.begin(),
                                   lifted.value().recovery.events.end(),
                                   [dispatch](const auto& event) {
                                     return event.source == Va{kEntryVa + dispatch} &&
                                            event.kind == "indirect_target" &&
                                            event.target.has_value();
                                   }),
                       "unbounded or separately re-read index never scans plausible table entries");
        } else {
          ok &= expect(lifted.value().raw_ir.find("runtime.loop.") != std::string::npos,
                       "pre-header bound invalidation fixture really enters a runtime header");
        }
        for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
          std::string error;
          auto compiled = compile(*ir, error);
          if (!expect(compiled.has_value(), "unbounded table compiles: " + error)) {
            return false;
          }
          BoundedTableMemory memory;
          memory.backing.image.image = pe;
          memory.polls = variant == 1 ? std::vector<std::uint64_t>{0, 9}
                                     : std::vector<std::uint64_t>{variant == 2 ? 3u : 9u};
          GuestMemoryV1 callbacks{&memory, &readBoundedTable, &writeBoundedTable};
          auto state = boundedTableState();
          state.gpr[1] = 1000;
          const auto exit = compiled->function(&state, &callbacks);
          const auto target = variant == 2 ? kEntryVa + 0x40 : 0x7ff01234;
          ok &= expect(exit == static_cast<unsigned>(LiftExitCode::IndirectTargetPending) &&
                           state.rip == target && state.gpr[4] == kStackTop - (call ? 8 : 0) &&
                           memory.next_poll == (variant == 1 ? 2u : 1u) &&
                           memory.table_reads == 1 && memory.backing.writes == (call ? 1u : 0u) &&
                           (!call || memory.backing.stackValue(kStackTop - 8) ==
                                         kEntryVa + dispatch + 3),
                       "unknown target is read once and JMP/CALL hand off with the exact transfer");
          memory.next_poll = memory.table_reads = memory.backing.writes = 0;
          memory.fail_table = true;
          state = boundedTableState();
          state.gpr[1] = 1000;
          const auto failed = compiled->function(&state, &callbacks);
          ok &= expect(failed == static_cast<unsigned>(LiftExitCode::MemoryFault) &&
                           state.rip == kEntryVa + dispatch && state.gpr[4] == kStackTop &&
                           memory.backing.writes == 0,
                       "unknown target read faults before any CALL push");
        }
      }
    }
  }
  return ok;
}

// ADR 0011: a JMP through an unknown register executes and exits with the
// runtime target instead of failing the lift.
bool testUnboundedIndirectJumpHandsOff() {
  auto compiled = liftAndCompile({0xff, 0xe0, 0xc3}, kEntryVa, "unknown JMP RAX");
  if (!compiled) {
    return false;
  }
  FlatMemory memory;
  const auto run = execute(*compiled, memory, {{0, 0x7ff00000}, {1, 5}});
  return expect(run.exit == static_cast<std::uint32_t>(LiftExitCode::IndirectTargetPending) &&
                    run.state.rip == 0x7ff00000 && run.state.gpr[4] == kStackTop &&
                    run.state.gpr[1] == 5 && memory.reads == 0 && memory.writes == 0,
                "unknown JMP hands off at its runtime target");
}

// CALL [rcx] through caller-owned memory commits the read and the push once;
// a fault in either leaves the pre-CALL state.
bool testUnboundedIndirectCallHandsOff() {
  auto compiled = liftAndCompile({0xff, 0x11, 0xc3}, kEntryVa, "unknown CALL [RCX]");
  if (!compiled) {
    return false;
  }
  constexpr std::uint64_t target = 0x7ff01234;
  const auto seeded = [&] {
    FlatMemory memory;
    for (std::size_t index = 0; index < 8; ++index) {
      memory.stack[index] = static_cast<std::uint8_t>(target >> (index * 8));
    }
    return memory;
  };
  FlatMemory memory = seeded();
  auto run = execute(*compiled, memory, {{1, kStackBase}});
  bool ok = expect(
      run.exit == static_cast<std::uint32_t>(LiftExitCode::IndirectTargetPending) &&
          run.state.rip == target && run.state.gpr[4] == kStackTop - 8 &&
          memory.stackValue(kStackTop - 8) == kEntryVa + 2 && memory.reads == 1 &&
          memory.writes == 1,
      "unknown CALL pushes its continuation and hands off");

  FlatMemory unreadable;
  run = execute(*compiled, unreadable, {{1, 0x5000}});
  ok &= expect(run.exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                   run.state.rip == kEntryVa && run.state.gpr[4] == kStackTop &&
                   unreadable.writes == 0,
               "unreadable CALL target faults before the push");

  FlatMemory unwritable = seeded();
  run = execute(*compiled, unwritable, {{1, kStackBase}, {4, 0x20000}});
  ok &= expect(run.exit == static_cast<std::uint32_t>(LiftExitCode::MemoryFault) &&
                   run.state.rip == kEntryVa && run.state.gpr[4] == 0x20000,
               "failed CALL push faults with pre-CALL state");
  return ok;
}

// Caller-supplied bytecode indexes a handler table the lift cannot bound; the
// dispatch JMP reads the entry and hands off to the selected handler.
bool testRuntimeBytecodeDispatchHandsOff() {
  auto compiled = liftAndCompile(kRuntimeBytecode, kEntryVa, "runtime bytecode dispatch");
  if (!compiled) {
    return false;
  }
  FlatMemory memory{{makePe(kRuntimeBytecode)}};
  const auto run = execute(*compiled, memory, {{6, kStackBase}});
  return expect(run.exit == static_cast<std::uint32_t>(LiftExitCode::IndirectTargetPending) &&
                    run.state.rip == kEntryVa + 13 && run.state.gpr[2] == 0 &&
                    run.state.gpr[3] == kEntryVa + 24 && memory.reads == 2,
                "bytecode 0 hands off to its handler: exit=" + std::to_string(run.exit) +
                    " rip=+" + std::to_string(run.state.rip - kEntryVa));
}

// Rolling-key VM: each opcode byte is XORed with BL, then BL += the decoded
// opcode, so every dispatch depends on 8-bit partial-register merges.
// start:
//   lea rsi, [rip+program]
//   mov bl, 0x5a
// fetch (+9):
//   movzx eax, byte ptr [rsi]
//   inc rsi
//   xor al, bl
//   add bl, al
//   movzx eax, al
//   lea rdx, [rip+table]
//   jmp qword ptr [rdx+rax*8]
// h_inc (+32):  inc r8;       jmp fetch
// h_dbl (+37):  add r8, r8;   jmp fetch
// h_halt (+42): mov rax, r8;  ret          ; RET at +45
// program (+46): inc, dbl, inc, halt under the rolling key
// table (+56): .quad h_inc, h_dbl, h_halt
const Bytes kRollingKeyVm{
    0x48, 0x8d, 0x35, 0x27, 0x00, 0x00, 0x00, 0xb3, 0x5a, 0x0f, 0xb6, 0x06,
    0x48, 0xff, 0xc6, 0x30, 0xd8, 0x00, 0xc3, 0x0f, 0xb6, 0xc0, 0x48, 0x8d,
    0x15, 0x1b, 0x00, 0x00, 0x00, 0xff, 0x24, 0xc2, 0x49, 0xff, 0xc0, 0xeb,
    0xe4, 0x4d, 0x01, 0xc0, 0xeb, 0xdf, 0x4c, 0x89, 0xc0, 0xc3, 0x5a, 0x5b,
    0x5b, 0x59, 0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00, 0x20, 0x10, 0x00, 0x40,
    0x01, 0x00, 0x00, 0x00, 0x25, 0x10, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00,
    0x2a, 0x10, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00};

// push rax; lea rax, [rip+t]; xchg [rsp], rax; ret; t (+13): mov ecx, 1; ret
const Bytes kXchgRet{0x50, 0x48, 0x8d, 0x05, 0x05, 0x00, 0x00, 0x00, 0x48, 0x87,
                     0x04, 0x24, 0xc3, 0xb9, 0x01, 0x00, 0x00, 0x00, 0xc3};

// lea rax, [rip+t]; push rax; sub rsp, 8; add rsp, 8; ret (+16);
// t (+17): mov ecx, 1; ret (+22)
const Bytes kAdjustedRspRet{0x48, 0x8d, 0x05, 0x0a, 0x00, 0x00, 0x00, 0x50,
                            0x48, 0x83, 0xec, 0x08, 0x48, 0x83, 0xc4, 0x08,
                            0xc3, 0xb9, 0x01, 0x00, 0x00, 0x00, 0xc3};

// lea rax, [rip+t]; push rax; xor rsp, rcx; xor rsp, rcx; ret (+14);
// t (+15): mov ecx, 1; ret (+20)
const Bytes kXorRestoredRspRet{0x48, 0x8d, 0x05, 0x08, 0x00, 0x00, 0x00, 0x50,
                               0x48, 0x31, 0xcc, 0x48, 0x31, 0xcc, 0xc3, 0xb9,
                               0x01, 0x00, 0x00, 0x00, 0xc3};

// lea rax, [rip+t]; push rax; ret 8; t (+11): mov eax, 1; ret (+16)
const Bytes kPushRetImm{0x48, 0x8d, 0x05, 0x04, 0x00, 0x00, 0x00, 0x50, 0xc2,
                        0x08, 0x00, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3};

// call f; ret (+5); f (+6): mov eax, 3; ret 0x10
const Bytes kCallRetImm{0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0xb8,
                        0x03, 0x00, 0x00, 0x00, 0xc2, 0x10, 0x00};

bool testRollingKeyVm() {
  auto compiled = liftAndCompile(kRollingKeyVm, kEntryVa, "rolling-key VM");
  if (!compiled) {
    return false;
  }
  bool ok = true;
  for (const std::uint64_t input : {0ULL, 7ULL, ~0ULL}) {
    FlatMemory memory{{makePe(kRollingKeyVm)}};
    const auto run = execute(*compiled, memory, {{8, input}});
    ok &= expectReturn(run, 45, (input + 1) * 2 + 1, "rolling-key program inc/dbl/inc/halt");
  }
  return ok;
}

// XCHG with memory leaves its register operand in the slot, so the RET that
// consumes it is routed like PUSH; RET.
bool testXchgRetDispatch() {
  auto compiled = liftAndCompile(kXchgRet, kEntryVa, "XCHG [rsp]; RET");
  if (!compiled) {
    return false;
  }
  FlatMemory memory;
  const auto run = execute(*compiled, memory, {{0, 0xabcdef}});
  return expectReturn(run, 18, 0xabcdef, "XCHG swaps in the handler") &&
         expect(run.state.gpr[1] == 1, "XCHG-dispatched handler ran");
}

bool testStaticConditionalMemoryWriteKeepsDispatchFact() {
  constexpr std::uint64_t original = 0x1122334455667780ULL;
  constexpr std::uint64_t sentinel = 0x8899aabbccddeeffULL;
  bool ok = true;
  for (const bool dynamic_count : {false, true}) {
    Bytes code;
    appendMovRax(code, original);
    // Seed a QWORD fact, then conditionally change only its low byte.
    code.insert(code.end(), {0x48, 0x89, 0x44, 0x24, 0xf0,
                             0x48, 0x8d, 0x05, 0, 0, 0, 0,
                             0x48, 0x89, 0x44, 0x24, 0xf8});
    if (dynamic_count) {
      code.insert(code.end(), {0xd2, 0x7c, 0x24, 0xf0});  // sar byte [rsp-16],cl
    } else {
      code.insert(code.end(), {0xc0, 0x7c, 0x24, 0xf0, 7});  // sar byte [rsp-16],7
    }
    // Reading the surviving bytes of the original fact after the conditional
    // write also exercises dominance of facts retained across the runtime merge.
    code.insert(code.end(), {0x8b, 0x5c, 0x24, 0xf1,
                             0x48, 0x8b, 0x54, 0x24, 0xf8, 0xff, 0xe2});
    const auto handler_offset = static_cast<std::uint32_t>(code.size());
    writeU32(code, 18, handler_offset - 22);
    code.insert(code.end(), {0xb9, 0x78, 0x56, 0x34, 0x12, 0xc3});
    for (const MemoryModel model : {MemoryModel::Callback, MemoryModel::Flat}) {
      LiftRequest request{makePe(code), Va{kEntryVa}};
      request.options.mode = LiftMode::Static;
      request.options.memory = model;
      auto lifted = LiftService{}.lift(std::move(request));
      if (!expect(static_cast<bool>(lifted),
                  "conditional memory write preserves dispatch facts" +
                      (lifted ? std::string{} : ": " + lifted.error().message))) {
        ok = false;
        continue;
      }
      for (const bool optimized : {false, true}) {
        const std::string name = std::string{dynamic_count ? "dynamic CL" : "immediate 7"} +
            (model == MemoryModel::Flat ? " flat" : " callbacks") +
            (optimized ? " optimized" : " raw") + " conditional SAR";
        std::string error;
        auto compiled = compile(optimized ? lifted.value().optimized_ir
                                          : lifted.value().raw_ir, error);
        if (!expect(compiled.has_value(), name + " compiles: " + error)) {
          ok = false;
          continue;
        }
        for (const std::uint64_t count : {0ULL, 1ULL, 3ULL, 7ULL, 32ULL, 33ULL}) {
          if (!dynamic_count && count != 7) {
            continue;
          }
          FlatMemory memory;
          for (unsigned byte = 0; byte < 8; ++byte) {
            memory.stack[kStackTop - kStackBase + byte] =
                static_cast<std::uint8_t>(sentinel >> (byte * 8));
          }
          const GuestMemoryV1 callbacks{&memory, readFlat, writeFlat};
          alignas(8) std::array<std::uint64_t, 3> backing{0, 0, sentinel};
          GuestCpuStateV1 state{};
          state.gpr[1] = count;
          state.gpr[4] = model == MemoryModel::Flat
                             ? reinterpret_cast<std::uint64_t>(backing.data() + 2)
                             : kStackTop;
          const auto incoming_rsp = state.gpr[4];
          state.rip = kEntryVa;
          state.rflags = 0x203;
          state.mxcsr = 0x1f80;
          const auto exit = compiled->function(&state, &callbacks);
          const auto handler = kEntryVa + handler_offset;
          const auto effective_count = count & 31;
          const auto shifted_byte = effective_count == 0 ? 0x80ULL
              : effective_count >= 7 ? 0xffULL : 0x100ULL - (0x80ULL >> effective_count);
          const auto expected_slot = (original & ~0xffULL) | shifted_byte;
          const std::string outcome = name + " count " + std::to_string(count);
          ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                           state.rip == handler + 5 && state.gpr[0] == handler &&
                           state.gpr[1] == 0x12345678 && state.gpr[2] == handler &&
                           state.gpr[3] == ((original >> 8) & 0xffffffffULL) &&
                           state.gpr[4] == incoming_rsp &&
                           (effective_count != 0 || state.rflags == 0x203),
                       outcome + " executes the handler and retains untouched fact bytes");
          if (model == MemoryModel::Flat) {
            ok &= expect(backing[0] == expected_slot && backing[1] == handler &&
                             backing[2] == sentinel && memory.reads == 0 && memory.writes == 0,
                         outcome + " changes only the selected live byte without callbacks");
          } else {
            ok &= expect(memory.stackValue(kStackTop - 16) == expected_slot &&
                             memory.stackValue(kStackTop - 8) == handler &&
                             memory.stackValue(kStackTop) == sentinel &&
                             memory.writes == (effective_count == 0 ? 2u : 3u),
                         outcome + " skips zero-count writes and preserves adjacent slots");
          }
        }
      }
    }
  }
  return ok;
}

bool testRecoveredAlignedStackHistoricalDispatch() {
  constexpr std::uint64_t changed_target = 0xdead1000ULL;
  struct AlignmentMemory {
    FlatMemory backing;
    std::uint64_t handler = 0;
    std::uint32_t pushes = 0, target_reads = 0;
    bool mutate = false;
  };
  const auto read = +[](void* context, std::uint64_t address, std::uint32_t size,
                       std::uint64_t* value) -> std::uint32_t {
    auto& memory = *static_cast<AlignmentMemory*>(context);
    if (address == kStackTop - 8 && size == 8) {
      ++memory.target_reads;
    }
    return readFlat(&memory.backing, address, size, value);
  };
  const auto write = +[](void* context, std::uint64_t address, std::uint32_t size,
                        std::uint64_t value) -> std::uint32_t {
    auto& memory = *static_cast<AlignmentMemory*>(context);
    const auto status = writeFlat(&memory.backing, address, size, value);
    if (status == 0 && address == kStackTop - 8 && size == 8 &&
        value == memory.handler) {
      ++memory.pushes;
      if (memory.mutate) {
        writeLoopQword(memory.backing.stack.data() + kStackTop - 8 - kStackBase,
                       0xdead1000ULL);
      }
    }
    return status;
  };
  bool ok = true;
  for (unsigned alignment = 0; alignment < 3; ++alignment) {
    // lea rax,handler; r8=rsp; lea rsi,[r11+r8*1] with r11=0; align RSI.
    // Historical memory must retain one consistent stack root through the
    // scale-one address expression and the partial-register alignment.
    Bytes code{0x48, 0x8d, 0x05, 0, 0, 0, 0,
               0x49, 0x89, 0xe0, 0x45, 0x31, 0xdb,
               0x4b, 0x8d, 0x34, 0x03};
    if (alignment == 0) {
      code.insert(code.end(), {0x40, 0x80, 0xe6, 0xf0});  // and sil,0xf0
    } else if (alignment == 1) {
      code.insert(code.end(), {0x66, 0x83, 0xe6, 0xf0});  // and si,0xfff0
    } else {
      code.insert(code.end(), {0x48, 0x83, 0xe6, 0xf0});  // and rsi,-16
    }
    code.insert(code.end(), {0x48, 0x89, 0xf4, 0x50,
                             0xb8, 0, 0, 0, 0,
                             0xff, 0xc0, 0x48, 0x85, 0xd2, 0x74, 0xf9,
                             0x48, 0x8b, 0x14, 0x24});
    const auto jump_offset = static_cast<std::uint32_t>(code.size());
    code.insert(code.end(), {0xff, 0xe2});
    const auto handler_offset = static_cast<std::uint32_t>(code.size());
    writeU32(code, 3, handler_offset - 7);
    code.insert(code.end(), {0xb8, 42, 0, 0, 0, 0xcc});
    // The changing concrete EAX counter prevents a cycle-local join. The
    // runtime-parent retry clears architectural store facts before the load,
    // so only a guarded historical witness can lead to the marker.
    for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
      for (const MemoryModel model : {MemoryModel::Callback, MemoryModel::Flat}) {
        LiftRequest request{makePe(code), Va{kEntryVa}, LiftLimits{160, 2000}};
        request.options.mode = mode;
        request.options.memory = model;
        request.options.recover_dispatch = true;
        auto lifted = LiftService{}.lift(std::move(request));
        if (!expect(static_cast<bool>(lifted),
                    "aligned stack historical dispatch lifts" +
                        (lifted ? std::string{} : ": " + lifted.error().message))) {
          ok = false;
          continue;
        }
        for (const bool optimized : {false, true}) {
          const std::string name = std::string{alignment == 0 ? "SIL" : alignment == 1 ? "SI" : "RSI"} +
              (mode == LiftMode::Static ? " static" : " guarded") +
              (model == MemoryModel::Flat ? " flat" : " callbacks") +
              (optimized ? " optimized" : " raw") + " aligned recovery";
          std::string error;
          auto compiled = compile(optimized ? lifted.value().optimized_ir
                                            : lifted.value().raw_ir, error);
          if (!expect(compiled.has_value(), name + " compiles: " + error)) {
            ok = false;
            continue;
          }
          for (unsigned residue = 0; residue < 16; ++residue) {
            for (const bool mutate : {false, true}) {
              if (mutate && (mode != LiftMode::Guarded || model != MemoryModel::Callback)) {
                continue;
              }
              AlignmentMemory memory;
              memory.handler = kEntryVa + handler_offset;
              memory.mutate = mutate;
              memory.backing.stack.fill(0xa5);
              alignas(16) std::array<std::uint8_t, 0x400> backing;
              backing.fill(0xa5);
              const auto aligned_rsp = model == MemoryModel::Flat
                  ? reinterpret_cast<std::uint64_t>(backing.data() + 0x300) : kStackTop;
              GuestCpuStateV1 state{};
              state.gpr[0] = 0xfeed;
              state.gpr[2] = 1;
              state.gpr[4] = aligned_rsp + residue;
              state.rip = kEntryVa;
              state.rflags = 0x203;
              state.mxcsr = 0x1f80;
              const GuestMemoryV1 callbacks{&memory, read, write};
              const auto exit = compiled->function(&state, &callbacks);
              const std::string outcome = name + " residue " + std::to_string(residue) +
                  (mutate ? " changed actual target" : " matching target");
              // Guarded lowering may validate the stored value at the load or
              // guard its target at the jump. Both exits must publish their
              // exact architectural boundary, never execute the guessed arm.
              const bool expectation_miss = mutate &&
                  exit == static_cast<std::uint32_t>(LiftExitCode::SpeculationMismatch);
              ok &= expect(exit == static_cast<std::uint32_t>(
                                       !mutate ? LiftExitCode::InterruptPending
                                       : expectation_miss ? LiftExitCode::SpeculationMismatch
                                                          : LiftExitCode::IndirectTargetPending
                                   ) &&
                               state.rip == (!mutate ? memory.handler + 5
                                   : expectation_miss ? kEntryVa + jump_offset - 4
                                                      : changed_target) &&
                               state.gpr[0] == (mutate ? 1ULL : 42ULL) &&
                               state.gpr[2] == (!mutate ? memory.handler
                                   : expectation_miss ? 1ULL : changed_target) &&
                               state.gpr[4] == aligned_rsp - 8 &&
                               state.gpr[6] == aligned_rsp,
                           outcome + " uses the actual aligned stack and only its guarded target" +
                               " exit=" + std::to_string(exit) +
                               " rip=" + std::to_string(state.rip) +
                               " rax=" + std::to_string(state.gpr[0]) +
                               " rdx=" + std::to_string(state.gpr[2]));
              const auto* bytes = model == MemoryModel::Flat
                  ? backing.data() : memory.backing.stack.data();
              std::uint64_t stored = 0;
              std::memcpy(&stored, bytes + 0x2f8, sizeof(stored));
              ok &= expect(stored == (mutate ? changed_target : memory.handler),
                           outcome + " preserves the actual pushed target");
              bool untouched = true;
              for (std::size_t byte = 0; byte < backing.size(); ++byte) {
                if (byte < 0x2f8 || byte >= 0x300) {
                  untouched &= bytes[byte] == 0xa5;
                }
              }
              ok &= expect(untouched, outcome + " changes no bytes outside the single push");
              ok &= expect(model == MemoryModel::Flat
                               ? memory.pushes == 0 && memory.target_reads == 0 &&
                                     memory.backing.reads == 0 && memory.backing.writes == 0
                               : memory.pushes == 1 &&
                                     (mode == LiftMode::Static ? memory.target_reads <= 1
                                                              : memory.target_reads == 1) &&
                                     memory.backing.reads == memory.target_reads &&
                                     memory.backing.writes == 1,
                           outcome + " never replays a push or target read" +
                               " pushes=" + std::to_string(memory.pushes) +
                               " reads=" + std::to_string(memory.target_reads));
            }
          }
        }
      }
    }
  }
  return ok;
}

bool testStaticCallEntryConstantBindingsKeepDispatchFacts() {
  constexpr std::uint64_t sentinel = 0x8899aabbccddeeffULL;
  bool ok = true;
  for (const bool pop_thunk : {false, true}) {
    // Force path lifting, then exhaust join-free and cycle-local expansion:
    // EAX changes concretely on every symbolic polling iteration. At runtime
    // incoming RDX=1 exits on the first iteration.
    Bytes code{0xb8, 0, 0, 0, 0,
               0x4c, 0x8d, 0x1d, 3, 0, 0, 0, 0x41, 0xff, 0xe3,
               0xff, 0xc0, 0x48, 0x85, 0xd2, 0x74, 0xf9,
               0x48, 0x85, 0xc9, 0x0f, 0x84};
    const auto choose_b = static_cast<std::uint32_t>(code.size());
    code.insert(code.end(), {0, 0, 0, 0, 0xba, 0x10, 0, 0, 0,
                             0x4c, 0x8d, 0x0d});
    const auto target_a = static_cast<std::uint32_t>(code.size());
    code.insert(code.end(), {0, 0, 0, 0, 0xe9});
    const auto join_call = static_cast<std::uint32_t>(code.size());
    code.insert(code.end(), {0, 0, 0, 0});
    const auto binding_b = static_cast<std::uint32_t>(code.size());
    code.insert(code.end(), {0xba, 0x18, 0, 0, 0, 0x4c, 0x8d, 0x0d});
    const auto target_b = static_cast<std::uint32_t>(code.size());
    code.insert(code.end(), {0, 0, 0, 0});
    const auto call_site = static_cast<std::uint32_t>(code.size());
    code.insert(code.end(), {0xe8, 0, 0, 0, 0});
    const auto continuation = static_cast<std::uint32_t>(code.size());
    code.insert(code.end(), {0xb9, 0x22, 0, 0, 0, 0xcc});
    const auto handler_a = static_cast<std::uint32_t>(code.size());
    code.insert(code.end(), {0xb9, 0x11, 0, 0, 0, 0xcc});
    const auto handler_b = static_cast<std::uint32_t>(code.size());
    code.insert(code.end(), {0xb9, 0xd2, 0xba, 0, 0, 0xcc});
    const auto callee = static_cast<std::uint32_t>(code.size());
    if (pop_thunk) {
      // Both bindings are disjoint from the pushed return: store at RSP+8
      // or RSP+16, then consume the known continuation as thunk data.
      code.insert(code.end(), {0x4c, 0x89, 0x4c, 0x14, 0xf8,
                               0x5b, 0x48, 0x81, 0xc3});
      const auto thunk_delta = static_cast<std::uint32_t>(code.size());
      code.insert(code.end(), {0, 0, 0, 0, 0xff, 0xe3});
      writeU32(code, thunk_delta, handler_a - continuation);
    } else {
      // Binding A overwrites the return at RSP; binding B writes RSP+8.
      // Sharing the two constant environments would choose the wrong exit
      // or corrupt a different slot even though the CALL site is identical.
      code.insert(code.end(), {0x4c, 0x89, 0x4c, 0x14, 0xf0, 0xc3});
    }
    writeU32(code, choose_b, binding_b - (choose_b + 4));
    writeU32(code, target_a, handler_a - (target_a + 4));
    writeU32(code, target_b, handler_b - (target_b + 4));
    writeU32(code, join_call, call_site - (join_call + 4));
    writeU32(code, call_site + 1, callee - (call_site + 5));
    for (const MemoryModel model : {MemoryModel::Callback, MemoryModel::Flat}) {
      LiftRequest request{makePe(code), Va{kEntryVa}, LiftLimits{160, 2000}};
      request.options.mode = LiftMode::Static;
      request.options.memory = model;
      request.options.recover_dispatch = true;
      auto lifted = LiftService{}.lift(std::move(request));
      if (!expect(static_cast<bool>(lifted),
                  "static runtime-parent CALL constant bindings lift" +
                      (lifted ? std::string{} : ": " + lifted.error().message))) {
        ok = false;
        continue;
      }
      for (const bool optimized : {false, true}) {
        const std::string name = std::string{pop_thunk ? "POP/add/JMP" : "indexed RET"} +
            (model == MemoryModel::Flat ? " flat" : " callbacks") +
            (optimized ? " optimized" : " raw") + " static CALL bindings";
        std::string error;
        auto compiled = compile(optimized ? lifted.value().optimized_ir
                                          : lifted.value().raw_ir, error);
        if (!expect(compiled.has_value(), name + " compiles: " + error)) {
          ok = false;
          continue;
        }
        for (const bool binding_a : {false, true}) {
          FlatMemory memory;
          alignas(8) std::array<std::uint64_t, 4> backing{0, sentinel, sentinel, sentinel};
          for (unsigned slot = 1; slot < backing.size(); ++slot) {
            for (unsigned byte = 0; byte < 8; ++byte) {
              memory.stack[kStackTop - 8 - kStackBase + slot * 8 + byte] =
                  static_cast<std::uint8_t>(sentinel >> (byte * 8));
            }
          }
          const GuestMemoryV1 callbacks{&memory, readFlat, writeFlat};
          GuestCpuStateV1 state{};
          state.gpr[1] = binding_a ? 1 : 0;
          state.gpr[2] = 1;
          state.gpr[4] = model == MemoryModel::Flat
                             ? reinterpret_cast<std::uint64_t>(backing.data() + 1)
                             : kStackTop;
          const auto incoming_rsp = state.gpr[4];
          state.rip = kEntryVa;
          state.rflags = 0x202;
          state.mxcsr = 0x1f80;
          const auto exit = compiled->function(&state, &callbacks);
          const auto target = kEntryVa + (binding_a ? handler_a : handler_b);
          const auto final_handler = pop_thunk || binding_a ? handler_a : continuation;
          const auto marker = pop_thunk || binding_a ? 0x11ULL : 0x22ULL;
          std::array<std::uint64_t, 4> expected{
              kEntryVa + continuation, sentinel, sentinel, sentinel};
          const unsigned written_slot = pop_thunk ? (binding_a ? 1 : 2)
                                                  : (binding_a ? 0 : 1);
          expected[written_slot] = target;
          const std::string outcome = name + (binding_a ? " binding A" : " binding B");
          ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::InterruptPending) &&
                           state.rip == kEntryVa + final_handler + 5 &&
                           state.gpr[0] == 1 && state.gpr[1] == marker &&
                           state.gpr[2] == (binding_a ? 0x10ULL : 0x18ULL) &&
                           state.gpr[9] == target && state.gpr[4] == incoming_rsp &&
                           (!pop_thunk || state.gpr[3] == kEntryVa + handler_a),
                       outcome + " reaches the exact marker without an early return or indirect handoff");
          for (unsigned slot = 0; slot < expected.size(); ++slot) {
            const auto actual = model == MemoryModel::Flat
                ? backing[slot] : memory.stackValue(kStackTop - 8 + slot * 8);
            ok &= expect(actual == expected[slot],
                         outcome + " commits the correct stack slot " + std::to_string(slot));
          }
          ok &= expect(model == MemoryModel::Flat
                           ? memory.reads == 0 && memory.writes == 0
                           : memory.writes == 2,
                       outcome + " performs only the CALL push and indexed write");
        }
      }
    }
  }
  return ok;
}

bool testStaticCommutedStackAddressKeepsDispatchFact() {
  bool ok = true;
  for (const bool widened_add : {false, true}) {
    // Store the handler at RSP-8, then write an unrelated slot through
    // [constant-zero R11 + stack-relative RCX * 1].
    Bytes code{0x48, 0x8d, 0x05, 0, 0, 0, 0,
               0x48, 0x89, 0x44, 0x24, 0xf8,
               0x41, 0xbb, 0, 0, 0, 0};
    if (widened_add) {
      // mov r10d,0x78; add r10,rsp; lea rcx,[r10-0x88].
      code.insert(code.end(), {0x41, 0xba, 0x78, 0, 0, 0,
                               0x49, 0x01, 0xe2,
                               0x49, 0x8d, 0x8a, 0x78, 0xff, 0xff, 0xff});
    } else {
      code.insert(code.end(), {0x48, 0x8d, 0x4c, 0x24, 0xf0});
    }
    code.insert(code.end(), {0x49, 0x89, 0x14, 0x0b,
                             0x48, 0x8b, 0x54, 0x24, 0xf8, 0xff, 0xe2});
    const auto handler_offset = static_cast<std::uint32_t>(code.size());
    writeU32(code, 3, handler_offset - 7);
    code.insert(code.end(), {0xb9, 0x78, 0x56, 0x34, 0x12, 0xc3});
    for (const MemoryModel model : {MemoryModel::Callback, MemoryModel::Flat}) {
      LiftRequest request{makePe(code), Va{kEntryVa}};
      request.options.mode = LiftMode::Static;
      request.options.memory = model;
      auto lifted = LiftService{}.lift(std::move(request));
      if (!expect(static_cast<bool>(lifted),
                  "commuted stack alias dispatch lifts" +
                      (lifted ? std::string{} : ": " + lifted.error().message))) {
        ok = false;
        continue;
      }
      for (const bool optimized : {false, true}) {
        const std::string name = std::string{widened_add ? "widened" : "indexed"} +
            (model == MemoryModel::Flat ? " flat" : " callbacks") +
            (optimized ? " optimized" : " raw") + " stack alias";
        std::string error;
        auto compiled = compile(optimized ? lifted.value().optimized_ir
                                          : lifted.value().raw_ir, error);
        if (!expect(compiled.has_value(), name + " compiles: " + error)) {
          ok = false;
          continue;
        }
        constexpr std::uint64_t unrelated = 0x8899aabbccddeeffULL;
        constexpr std::uint64_t sentinel = 0x5555666677778888ULL;
        StackMemory memory{kStackTop - 16};
        memory.values[2] = sentinel;
        const GuestMemoryV1 callbacks{&memory, readStackMemory, writeStackMemory};
        alignas(8) std::array<std::uint64_t, 3> backing{0, 0, sentinel};
        GuestCpuStateV1 state{};
        state.gpr[2] = unrelated;
        state.gpr[4] = model == MemoryModel::Flat
                           ? reinterpret_cast<std::uint64_t>(backing.data() + 2)
                           : kStackTop;
        const auto incoming_rsp = state.gpr[4];
        state.rip = kEntryVa;
        state.rflags = 0x202;
        state.mxcsr = 0x1f80;
        const auto exit = compiled->function(&state, &callbacks);
        const auto handler = kEntryVa + handler_offset;
        ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                         state.rip == handler + 5 && state.gpr[1] == 0x12345678 &&
                         state.gpr[0] == handler && state.gpr[2] == handler &&
                         state.gpr[4] == incoming_rsp,
                     name + " retains the distinct handler slot and executes its marker");
        if (model == MemoryModel::Flat) {
          ok &= expect(backing[0] == unrelated && backing[1] == handler &&
                           backing[2] == sentinel && memory.reads == 0 && memory.writes == 0,
                       name + " writes exactly the two live stack slots without callbacks");
        } else {
          ok &= expect(memory.values[0] == unrelated && memory.values[1] == handler &&
                           memory.values[2] == sentinel && memory.writes == 2,
                       name + " keeps both callback writes at their exact stack offsets");
        }
      }
    }
  }
  return ok;
}

bool testConstantRotateFlagsPruneUnknownDispatch() {
  bool ok = true;
  for (const bool malformed_arm : {false, true}) {
    // Enter path lifting before the branch: lea rdx,[rip+body]; jmp rdx.
    // body: mov eax,0x83962820; ror rax,0x29; jae known;
    //       jmp rcx (or unreachable UD2); known: mov eax,6; ret.
    Bytes code{0x48, 0x8d, 0x15, 2, 0, 0, 0, 0xff, 0xe2,
               0xb8, 0x20, 0x28, 0x96, 0x83, 0x48, 0xc1, 0xc8, 0x29,
               0x73, 2};
    const Bytes unknown_arm = malformed_arm ? Bytes{0x0f, 0x0b} : Bytes{0xff, 0xe1};
    code.insert(code.end(), unknown_arm.begin(), unknown_arm.end());
    code.insert(code.end(), {0xb8, 6, 0, 0, 0, 0xc3});
    for (const MemoryModel model : {MemoryModel::Callback, MemoryModel::Flat}) {
      LiftRequest request{makePe(code), Va{kEntryVa}};
      request.options.mode = LiftMode::Static;
      request.options.memory = model;
      request.options.recover_dispatch = false;
      auto lifted = LiftService{}.lift(std::move(request));
      if (!expect(static_cast<bool>(lifted),
                  "constant rotate flags prune the unreachable arm without recovery" +
                      (lifted ? std::string{} : ": " + lifted.error().message))) {
        ok = false;
        continue;
      }
      for (const bool optimized : {false, true}) {
        const std::string name = std::string{malformed_arm ? "unreachable UD2" : "unknown JMP"} +
            (model == MemoryModel::Flat ? " flat" : " callbacks") +
            (optimized ? " optimized" : " raw") + " rotate flags";
        std::string error;
        auto compiled = compile(optimized ? lifted.value().optimized_ir
                                          : lifted.value().raw_ir, error);
        if (!expect(compiled.has_value(), name + " compiles: " + error)) {
          ok = false;
          continue;
        }
        const GuestMemoryV1 callbacks{};
        for (const std::uint64_t incoming_flags : {0x202ULL, 0xad7ULL}) {
          GuestCpuStateV1 state{};
          state.gpr[1] = 0x7ff012345678ULL;
          state.gpr[4] = kStackTop;
          state.rip = kEntryVa;
          state.rflags = incoming_flags;
          state.mxcsr = 0x1f80;
          const auto exit = compiled->function(&state, &callbacks);
          ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                           state.rip == kEntryVa + 27 && state.gpr[0] == 6 &&
                           state.gpr[1] == 0x7ff012345678ULL && (state.rflags & 1) == 0,
                       name + " takes the known JAE arm regardless of incoming carry");
        }
      }
    }
  }
  return ok;
}

bool testReplayedConditionalStoreInvalidatesOnlyItsRange() {
  constexpr std::uint64_t sentinel = 0xa5a5a5a5a5a5a5a5ULL;
  bool ok = true;
  for (const bool aliases_target : {false, true}) {
    // Save a historical target and a disjoint word, then force RuntimeParent
    // with a changing concrete EAX polling counter. The generic CPU body is
    // compiled before queued historical witnesses are replayed through it.
    Bytes code{0x48, 0x8d, 0x05, 0, 0, 0, 0,
               0x48, 0x89, 0x44, 0x24, 0xf8,
               0x66, 0xc7, 0x44, 0x24, 0xf0, 0, 0x80,
               0xb8, 0, 0, 0, 0,
               0xff, 0xc0, 0x48, 0x85, 0xd2, 0x74, 0xf9,
               0x66, 0xd3, 0x6c, 0x24,
               static_cast<std::uint8_t>(aliases_target ? 0xf8 : 0xf0),
               0x48, 0x8b, 0x54, 0x24, 0xf8, 0xff, 0xe2};
    const auto handler_offset = static_cast<std::uint32_t>(code.size());
    writeU32(code, 3, handler_offset - 7);
    code.insert(code.end(), {0xb8, 42, 0, 0, 0, 0xcc});
    const auto handler = kEntryVa + handler_offset;
    for (const LiftMode mode : {LiftMode::Guarded, LiftMode::Static}) {
      for (const MemoryModel model : {MemoryModel::Callback, MemoryModel::Flat}) {
        LiftRequest request{makePe(code), Va{kEntryVa}, LiftLimits{160, 2000}};
        request.options.mode = mode;
        request.options.memory = model;
        request.options.recover_dispatch = true;
        auto lifted = LiftService{}.lift(std::move(request));
        if (!expect(static_cast<bool>(lifted),
                    "replayed conditional memory write lifts" +
                        (lifted ? std::string{} : ": " + lifted.error().message))) {
          ok = false;
          continue;
        }
        for (const bool optimized : {false, true}) {
          const std::string name = std::string{aliases_target ? "overlapping" : "disjoint"} +
              (mode == LiftMode::Static ? " static" : " guarded") +
              (model == MemoryModel::Flat ? " flat" : " callbacks") +
              (optimized ? " optimized" : " raw") + " replayed SHR";
          std::string error;
          auto compiled = compile(optimized ? lifted.value().optimized_ir
                                            : lifted.value().raw_ir, error);
          if (!expect(compiled.has_value(), name + " compiles: " + error)) {
            ok = false;
            continue;
          }
          for (const std::uint64_t count : {0ULL, 1ULL, 7ULL}) {
            if (aliases_target && count == 0) {
              continue;
            }
            FlatMemory memory;
            memory.stack.fill(0xa5);
            alignas(8) std::array<std::uint64_t, 3> backing{
                sentinel, sentinel, sentinel};
            GuestCpuStateV1 state{};
            state.gpr[1] = count;
            state.gpr[2] = 1;
            state.gpr[4] = model == MemoryModel::Flat
                               ? reinterpret_cast<std::uint64_t>(backing.data() + 2)
                               : kStackTop;
            const auto incoming_rsp = state.gpr[4];
            state.rip = kEntryVa;
            state.rflags = 0x202;
            state.mxcsr = 0x1f80;
            const GuestMemoryV1 callbacks{&memory, readFlat, writeFlat};
            const auto exit = compiled->function(&state, &callbacks);
            const auto actual_target = aliases_target
                ? (handler & ~0xffffULL) | ((handler & 0xffffULL) >> count)
                : handler;
            const auto expected_scratch = (sentinel & ~0xffffULL) |
                (aliases_target ? 0x8000ULL : 0x8000ULL >> count);
            const std::string outcome = name + " count " + std::to_string(count);
            ok &= expect(exit == static_cast<std::uint32_t>(
                                     aliases_target ? LiftExitCode::IndirectTargetPending
                                                    : LiftExitCode::InterruptPending) &&
                             state.rip == (aliases_target ? actual_target : handler + 5) &&
                             state.gpr[0] == (aliases_target ? 1ULL : 42ULL) &&
                             state.gpr[1] == count && state.gpr[2] == actual_target &&
                             state.gpr[4] == incoming_rsp,
                         outcome + " retains only targets outside the possibly written range");
            if (model == MemoryModel::Flat) {
              ok &= expect(backing[0] == expected_scratch && backing[1] == actual_target &&
                               backing[2] == sentinel && memory.reads == 0 && memory.writes == 0,
                           outcome + " commits only actual live-memory effects without callbacks");
            } else {
              ok &= expect(memory.stackValue(kStackTop - 16) == expected_scratch &&
                               memory.stackValue(kStackTop - 8) == actual_target &&
                               memory.stackValue(kStackTop) == sentinel &&
                               (mode == LiftMode::Static ? memory.reads <= 2
                                                        : memory.reads == 2) &&
                               memory.writes == (count == 0 ? 2u : 3u),
                           outcome + " never replays an operand and writes only for a nonzero count");
            }
          }
        }
      }
    }
  }
  return ok;
}


bool testRecoveredGuardedAtomicOldDispatch() {
  // mov qword [rsp-8],-1; mov ecx,1; xadd [rsp-8],rcx;
  // lea r9,[rip+handler+1]; lea rax,[r9+rcx]; jmp rax;
  // handler (+33): mov eax,42; int3.
  // Guarded mode must use the actual 64-bit atomic result, not substitute
  // the historical old value or reduce this target to a carry-bit choice.
  const Bytes code{
      0x48, 0xc7, 0x44, 0x24, 0xf8, 0xff, 0xff, 0xff, 0xff,
      0xb9, 1, 0, 0, 0,
      0x48, 0x0f, 0xc1, 0x4c, 0x24, 0xf8,
      0x4c, 0x8d, 0x0d, 7, 0, 0, 0,
      0x49, 0x8d, 0x04, 0x09, 0xff, 0xe0,
      0xb8, 42, 0, 0, 0, 0xcc};
  constexpr std::uint64_t handler = kEntryVa + 33;
  constexpr std::uint64_t sentinel = 0x8899aabbccddeeffULL;
  struct AtomicOldMemory {
    StackMemory stack{kStackTop - 8};
    std::uint32_t atomics = 0;
    bool mutate = false;
  };
  const auto read = +[](void* context, std::uint64_t address, std::uint32_t size,
                       std::uint64_t* value) -> std::uint32_t {
    return readStackMemory(&static_cast<AtomicOldMemory*>(context)->stack,
                           address, size, value);
  };
  const auto write = +[](void* context, std::uint64_t address, std::uint32_t size,
                        std::uint64_t value) -> std::uint32_t {
    return writeStackMemory(&static_cast<AtomicOldMemory*>(context)->stack,
                            address, size, value);
  };
  const auto atomic = +[](void* context, std::uint64_t address, std::uint32_t size,
                         GuestAtomicMemoryOperation operation, std::uint64_t value,
                         std::uint64_t, std::uint64_t* old_value) -> std::uint32_t {
    auto& memory = *static_cast<AtomicOldMemory*>(context);
    ++memory.atomics;
    if (operation != GuestAtomicMemoryOperation::Add || size != 8 ||
        address != memory.stack.base || value != 1) {
      return 1;
    }
    if (memory.mutate) {
      memory.stack.values[0] = 0;
    }
    *old_value = memory.stack.values[0];
    memory.stack.values[0] += value;
    return 0;
  };
  bool ok = true;
  for (const MemoryModel model : {MemoryModel::Callback, MemoryModel::Flat}) {
    LiftRequest request{makePe(code), Va{kEntryVa}};
    request.options.mode = LiftMode::Guarded;
    request.options.memory = model;
    request.options.recover_dispatch = true;
    auto lifted = LiftService{}.lift(std::move(request));
    if (!expect(static_cast<bool>(lifted),
                "guarded atomic-old historical dispatch lifts" +
                    (lifted ? std::string{} : ": " + lifted.error().message))) {
      ok = false;
      continue;
    }
    for (const bool optimized : {false, true}) {
      const std::string name = std::string{model == MemoryModel::Flat ? "flat" : "callbacks"} +
          (optimized ? " optimized" : " raw") + " guarded atomic old";
      std::string error;
      auto compiled = compile(optimized ? lifted.value().optimized_ir
                                        : lifted.value().raw_ir, error);
      if (!expect(compiled.has_value(), name + " compiles: " + error)) {
        ok = false;
        continue;
      }
      for (const bool mutate : {false, true}) {
        if (mutate && model == MemoryModel::Flat) {
          continue;
        }
        AtomicOldMemory memory;
        memory.mutate = mutate;
        memory.stack.values[1] = sentinel;
        alignas(8) std::array<std::uint64_t, 2> backing{0, sentinel};
        GuestCpuStateV1 state{};
        state.gpr[0] = 0xfeed;
        state.gpr[4] = model == MemoryModel::Flat
                           ? reinterpret_cast<std::uint64_t>(backing.data() + 1)
                           : kStackTop;
        const auto incoming_rsp = state.gpr[4];
        state.rip = kEntryVa;
        state.rflags = 0x202;
        state.mxcsr = 0x1f80;
        const GuestMemoryV1 callbacks{&memory, read, write, nullptr, nullptr, atomic};
        const auto exit = compiled->function(&state, &callbacks);
        const std::string outcome = name + (mutate ? " changed old" : " matching old");
        ok &= expect(exit == static_cast<std::uint32_t>(
                                 mutate ? LiftExitCode::IndirectTargetPending
                                        : LiftExitCode::InterruptPending) &&
                         state.rip == handler + (mutate ? 1 : 5) &&
                         state.gpr[0] == (mutate ? handler + 1 : 42) &&
                         state.gpr[1] == (mutate ? 0 : ~std::uint64_t{0}) &&
                         state.gpr[9] == handler + 1 && state.gpr[4] == incoming_rsp &&
                         (state.rflags & 1) == (mutate ? 0u : 1u),
                     outcome + " retains actual old-value, carry, and guarded target semantics");
        if (model == MemoryModel::Flat) {
          ok &= expect(backing[0] == 0 && backing[1] == sentinel &&
                           memory.atomics == 0 && memory.stack.reads == 0 &&
                           memory.stack.writes == 0,
                       outcome + " updates aligned live memory without callbacks");
        } else {
          ok &= expect(memory.stack.values[0] == (mutate ? 1u : 0u) &&
                           memory.stack.values[1] == sentinel && memory.atomics == 1 &&
                           memory.stack.writes == 1 && memory.stack.reads == 0,
                       outcome + " performs one seed write and atomic transaction with no plain read");
        }
      }
    }
  }
  return ok;
}

bool testStaticXaddUpdatedDispatchAndBoundaries() {
  // lea rax,[rip+handler-8]; mov [rsp-8],rax; mov edx,8;
  // xadd [rsp-8],rdx; mov rbx,rdx; mov rdx,[rsp-8]; jmp rdx;
  // handler (+33): mov ecx,0x12345678; ret.
  const Bytes code{
      0x48, 0x8d, 0x05, 0x12, 0, 0, 0,
      0x48, 0x89, 0x44, 0x24, 0xf8,
      0xba, 8, 0, 0, 0,
      0x48, 0x0f, 0xc1, 0x54, 0x24, 0xf8,
      0x48, 0x89, 0xd3,
      0x48, 0x8b, 0x54, 0x24, 0xf8, 0xff, 0xe2,
      0xb9, 0x78, 0x56, 0x34, 0x12, 0xc3};
  constexpr std::uint64_t handler = kEntryVa + 33;
  constexpr std::uint64_t seed = handler - 8;
  constexpr std::uint64_t changed_old = 0x7ff012345678ULL;
  constexpr std::uint64_t sentinel = 0x5555666677778888ULL;
  struct AddMemory {
    StackMemory stack{kStackTop - 8};
    std::uint32_t atomics = 0;
    bool fail_atomic = false;
    std::optional<std::uint64_t> old_override;
  };
  const auto read = +[](void* context, std::uint64_t address, std::uint32_t size,
                       std::uint64_t* value) -> std::uint32_t {
    return readStackMemory(&static_cast<AddMemory*>(context)->stack, address, size, value);
  };
  const auto write = +[](void* context, std::uint64_t address, std::uint32_t size,
                        std::uint64_t value) -> std::uint32_t {
    return writeStackMemory(&static_cast<AddMemory*>(context)->stack, address, size, value);
  };
  const auto atomic = +[](void* context, std::uint64_t address, std::uint32_t size,
                         GuestAtomicMemoryOperation operation, std::uint64_t value,
                         std::uint64_t, std::uint64_t* old_value) -> std::uint32_t {
    auto& memory = *static_cast<AddMemory*>(context);
    ++memory.atomics;
    if (operation != GuestAtomicMemoryOperation::Add || size != 8 ||
        address != memory.stack.base || value != 8 || memory.fail_atomic) {
      return 1;
    }
    if (memory.old_override) {
      memory.stack.values[0] = *memory.old_override;
    }
    *old_value = memory.stack.values[0];
    memory.stack.values[0] += value;
    return 0;
  };
  enum class Scenario { Normal, ChangedOld, MissingAtomic, FaultAtomic };
  bool ok = true;
  for (const LiftMode mode : {LiftMode::Static, LiftMode::Guarded}) {
    for (const MemoryModel model : {MemoryModel::Callback, MemoryModel::Flat}) {
      LiftRequest request{makePe(code), Va{kEntryVa}};
      request.options.mode = mode;
      request.options.memory = model;
      auto lifted = LiftService{}.lift(std::move(request));
      if (!expect(static_cast<bool>(lifted),
                  "XADD updated-slot dispatch lifts" +
                      (lifted ? std::string{} : ": " + lifted.error().message))) {
        ok = false;
        continue;
      }
      for (const bool optimized : {false, true}) {
        const std::string name = std::string{mode == LiftMode::Static ? "static" : "guarded"} +
            (model == MemoryModel::Flat ? " flat" : " callbacks") +
            (optimized ? " optimized" : " raw") + " XADD dispatch";
        std::string error;
        auto compiled = compile(optimized ? lifted.value().optimized_ir
                                          : lifted.value().raw_ir, error);
        if (!expect(compiled.has_value(), name + " compiles: " + error)) {
          ok = false;
          continue;
        }
        for (const Scenario scenario : {Scenario::Normal, Scenario::ChangedOld,
                                        Scenario::MissingAtomic, Scenario::FaultAtomic}) {
          if ((model == MemoryModel::Flat && scenario != Scenario::Normal) ||
              (mode == LiftMode::Static && scenario == Scenario::ChangedOld)) {
            continue;
          }
          AddMemory memory;
          memory.fail_atomic = scenario == Scenario::FaultAtomic;
          memory.stack.values[1] = sentinel;
          if (scenario == Scenario::ChangedOld) {
            memory.old_override = changed_old;
          }
          GuestMemoryV1 callbacks{&memory, read, write, nullptr, nullptr, atomic};
          if (scenario == Scenario::MissingAtomic) {
            callbacks.atomic_rmw = nullptr;
          }
          alignas(8) std::array<std::uint64_t, 2> backing{0, sentinel};
          GuestCpuStateV1 state{};
          state.gpr[1] = 0xfeed;
          state.gpr[3] = 0xbeef;
          state.gpr[4] = model == MemoryModel::Flat
                             ? reinterpret_cast<std::uint64_t>(backing.data() + 1)
                             : kStackTop;
          state.rip = kEntryVa;
          state.rflags = 0x202;
          state.mxcsr = 0x1f80;
          const auto incoming_rsp = state.gpr[4];
          const bool fault = scenario == Scenario::MissingAtomic ||
                             scenario == Scenario::FaultAtomic;
          const auto old_value = scenario == Scenario::ChangedOld ? changed_old : seed;
          const bool reaches_handler = mode == LiftMode::Static && !fault;
          const auto expected_exit = fault
              ? (scenario == Scenario::MissingAtomic ? LiftExitCode::HostUnavailable
                                                     : LiftExitCode::MemoryFault)
              : (reaches_handler ? LiftExitCode::ReturnPending
                                 : LiftExitCode::IndirectTargetPending);
          const auto expected_rip = fault ? kEntryVa + 17
              : reaches_handler ? handler + 5 : old_value + 8;
          const auto exit = compiled->function(&state, &callbacks);
          const std::string outcome = name +
              (scenario == Scenario::MissingAtomic ? " missing atomic" :
               scenario == Scenario::FaultAtomic ? " failing atomic" :
               scenario == Scenario::ChangedOld ? " changed runtime old" : " normal");
          ok &= expect(exit == static_cast<std::uint32_t>(expected_exit) &&
                           state.rip == expected_rip && state.gpr[0] == seed &&
                           state.gpr[1] == (reaches_handler ? 0x12345678ULL : 0xfeedULL) &&
                           state.gpr[2] == (fault ? 8 : old_value + 8) &&
                           state.gpr[3] == (fault ? 0xbeef : old_value) &&
                           state.gpr[4] == incoming_rsp &&
                           (!fault || state.rflags == 0x202),
                       outcome + " preserves old-value semantics, updated dispatch, and fault ordering");
          if (model == MemoryModel::Flat) {
            ok &= expect(backing[0] == handler && backing[1] == sentinel &&
                             memory.atomics == 0 && memory.stack.reads == 0 &&
                             memory.stack.writes == 0,
                         outcome + " commits one addition to live memory without callbacks");
          } else {
            ok &= expect(memory.stack.values[0] == (fault ? seed : old_value + 8) &&
                             memory.stack.values[1] == sentinel && memory.stack.writes == 1 &&
                             memory.stack.reads ==
                                 (fault || mode == LiftMode::Static ? 0u : 1u) &&
                             memory.atomics ==
                                 (scenario == Scenario::MissingAtomic ? 0u : 1u),
                         outcome + " performs exactly one transaction and no ordinary old-value read");
          }
        }
      }
    }
  }
  return ok;
}

bool testStaticExchangeOldDispatchAndBoundaries() {
  // +0: lea rax,[rip+handler]; +7: mov [rsp-8],rax;
  // +12: xchg [rsp-8],rdx; +17: jmp rdx;
  // handler (+19): mov ecx,0x12345678; +24: ret.
  // The slot is below RSP, so the final top-level RET does not consume it.
  const Bytes code{
      0x48, 0x8d, 0x05, 0x0c, 0x00, 0x00, 0x00,
      0x48, 0x89, 0x44, 0x24, 0xf8,
      0x48, 0x87, 0x54, 0x24, 0xf8,
      0xff, 0xe2,
      0xb9, 0x78, 0x56, 0x34, 0x12, 0xc3};
  constexpr std::uint64_t handler = kEntryVa + 19;
  constexpr std::uint64_t operand = 0x8899aabbccddeeffULL;
  constexpr std::uint64_t changed_old = 0x7ff012345678ULL;
  struct ExchangeMemory {
    StackMemory stack{kStackTop - 8};
    std::uint32_t atomics = 0;
    bool fail_atomic = false;
    std::optional<std::uint64_t> old_override;
  };
  const auto read = +[](void* context, std::uint64_t address, std::uint32_t size,
                       std::uint64_t* value) -> std::uint32_t {
    return readStackMemory(&static_cast<ExchangeMemory*>(context)->stack,
                           address, size, value);
  };
  const auto write = +[](void* context, std::uint64_t address, std::uint32_t size,
                        std::uint64_t value) -> std::uint32_t {
    auto& stack = static_cast<ExchangeMemory*>(context)->stack;
    if (size == 4 && address == stack.base) {
      ++stack.writes;
      stack.values[0] = (stack.values[0] & 0xffffffff00000000ULL) |
                        (value & 0xffffffffULL);
      return 0;
    }
    return writeStackMemory(&stack, address, size, value);
  };
  const auto atomic = +[](void* context, std::uint64_t address, std::uint32_t size,
                         GuestAtomicMemoryOperation operation, std::uint64_t value,
                         std::uint64_t, std::uint64_t* old_value) -> std::uint32_t {
    auto& memory = *static_cast<ExchangeMemory*>(context);
    ++memory.atomics;
    if (operation != GuestAtomicMemoryOperation::Exchange || size != 8 ||
        address != memory.stack.base || memory.fail_atomic) {
      return 1;
    }
    // Guarded-only mutation occurs inside the transaction, with no concurrency
    // or extra read callback. It changes real memory, not just the output.
    if (memory.old_override) {
      memory.stack.values[0] = *memory.old_override;
    }
    *old_value = memory.stack.values[0];
    memory.stack.values[0] = value;
    return 0;
  };
  enum class Scenario { Normal, ChangedOld, MissingAtomic, FaultAtomic };
  bool ok = true;
  for (const LiftMode mode : {LiftMode::Static, LiftMode::Guarded}) {
    for (const MemoryModel model : {MemoryModel::Callback, MemoryModel::Flat}) {
      LiftRequest request{makePe(code), Va{kEntryVa}};
      request.options.mode = mode;
      request.options.memory = model;
      request.options.retry_recovery = false;
      auto lifted = LiftService{}.lift(std::move(request));
      if (!expect(static_cast<bool>(lifted),
                  "Exchange-old dispatch lifts" +
                      (lifted ? std::string{} : ": " + lifted.error().message))) {
        ok = false;
        continue;
      }
      for (const bool optimized : {false, true}) {
        const std::string name =
            std::string{mode == LiftMode::Static ? "static" : "guarded"} +
            (model == MemoryModel::Flat ? " flat" : " callbacks") +
            (optimized ? " optimized" : " raw") + " Exchange-old";
        std::string error;
        auto compiled = compile(optimized ? lifted.value().optimized_ir
                                          : lifted.value().raw_ir, error);
        if (!expect(compiled.has_value(), name + " compiles: " + error)) {
          ok = false;
          continue;
        }
        for (const Scenario scenario : {Scenario::Normal, Scenario::ChangedOld,
                                        Scenario::MissingAtomic, Scenario::FaultAtomic}) {
          if ((model == MemoryModel::Flat && scenario != Scenario::Normal) ||
              (mode == LiftMode::Static && scenario == Scenario::ChangedOld)) {
            continue;
          }
          ExchangeMemory memory;
          memory.stack.values[0] = 0x1111222233334444ULL;
          memory.fail_atomic = scenario == Scenario::FaultAtomic;
          if (scenario == Scenario::ChangedOld) {
            memory.old_override = changed_old;
          }
          GuestMemoryV1 callbacks{&memory, read, write, nullptr, nullptr, atomic};
          if (scenario == Scenario::MissingAtomic) {
            callbacks.atomic_rmw = nullptr;
          }
          alignas(8) std::array<std::uint64_t, 2> backing{
              0x1111222233334444ULL, 0x5555666677778888ULL};
          GuestCpuStateV1 state{};
          state.gpr[0] = 0xbeef;
          state.gpr[1] = 0xfeed;
          state.gpr[2] = operand;
          state.gpr[4] = model == MemoryModel::Flat
                             ? reinterpret_cast<std::uint64_t>(backing.data() + 1)
                             : kStackTop;
          state.rip = kEntryVa;
          state.rflags = 0x202;
          state.mxcsr = 0x1f80;
          GuestCpuStateV1 expected = state;
          expected.gpr[0] = handler;
          const bool fault = scenario == Scenario::MissingAtomic ||
                             scenario == Scenario::FaultAtomic;
          LiftExitCode expected_exit;
          if (fault) {
            expected.rip = kEntryVa + 12;
            expected_exit = scenario == Scenario::MissingAtomic
                                ? LiftExitCode::HostUnavailable : LiftExitCode::MemoryFault;
          } else {
            expected.gpr[2] = scenario == Scenario::ChangedOld ? changed_old : handler;
            if (mode == LiftMode::Static) {
              expected.gpr[1] = 0x12345678;
              expected.rip = kEntryVa + 24;
              expected_exit = LiftExitCode::ReturnPending;
            } else {
              expected.rip = expected.gpr[2];
              expected_exit = LiftExitCode::IndirectTargetPending;
            }
          }
          const auto exit = compiled->function(&state, &callbacks);
          const std::string outcome = name +
              (scenario == Scenario::MissingAtomic ? " missing atomic" :
               scenario == Scenario::FaultAtomic ? " failing atomic" :
               scenario == Scenario::ChangedOld ? " changed runtime old" : " normal");
          ok &= expect(exit == static_cast<std::uint32_t>(expected_exit) &&
                           std::memcmp(&state, &expected, sizeof(state)) == 0,
                       outcome + " publishes the exact handler, runtime handoff, or fault state");
          if (model == MemoryModel::Flat) {
            ok &= expect(backing[0] == operand && backing[1] == 0x5555666677778888ULL &&
                             memory.atomics == 0 && memory.stack.reads == 0 &&
                             memory.stack.writes == 0,
                         outcome + " commits the exchange to aligned live memory without callbacks");
          } else {
            ok &= expect(memory.stack.values[0] == (fault ? handler : operand) &&
                             memory.stack.writes == 1 && memory.stack.reads == 0 &&
                             memory.atomics ==
                                 (scenario == Scenario::MissingAtomic ? 0u : 1u),
                         outcome + " retains the prior store and performs only the single atomic");
          }
        }
      }
    }
  }
  // A DWORD store does not prove the old QWORD. Starting at +12 omits the
  // store entirely. Neither case may substitute an expected handler in Static.
  for (const bool partial_store : {false, true}) {
    Bytes runtime_code = code;
    if (partial_store) {
      runtime_code[7] = 0x90;  // +7: nop; +8: mov dword [rsp-8],eax; still ends at +12.
    }
    const std::uint64_t entry = kEntryVa + (partial_store ? 0 : 12);
    const std::uint64_t runtime_old = partial_store
        ? (changed_old & 0xffffffff00000000ULL) | (handler & 0xffffffffULL)
        : changed_old;
    for (const MemoryModel model : {MemoryModel::Callback, MemoryModel::Flat}) {
      LiftRequest request{makePe(runtime_code), Va{entry}};
      request.options.mode = LiftMode::Static;
      request.options.memory = model;
      auto lifted = LiftService{}.lift(std::move(request));
      if (!expect(static_cast<bool>(lifted),
                  "static unknown/partial Exchange-old lifts" +
                      (lifted ? std::string{} : ": " + lifted.error().message))) {
        ok = false;
        continue;
      }
      for (const bool optimized : {false, true}) {
        const std::string name =
            std::string{partial_store ? "partial-store" : "unknown"} +
            (model == MemoryModel::Flat ? " flat" : " callbacks") +
            (optimized ? " optimized" : " raw") + " static Exchange-old";
        std::string error;
        auto compiled = compile(optimized ? lifted.value().optimized_ir
                                          : lifted.value().raw_ir, error);
        if (!expect(compiled.has_value(), name + " compiles: " + error)) {
          ok = false;
          continue;
        }
        ExchangeMemory memory;
        memory.stack.values[0] = changed_old;
        const GuestMemoryV1 callbacks{&memory, read, write, nullptr, nullptr, atomic};
        alignas(8) std::array<std::uint64_t, 2> backing{
            changed_old, 0x5555666677778888ULL};
        GuestCpuStateV1 state{};
        state.gpr[0] = 0xbeef;
        state.gpr[1] = 0xfeed;
        state.gpr[2] = operand;
        state.gpr[4] = model == MemoryModel::Flat
                           ? reinterpret_cast<std::uint64_t>(backing.data() + 1)
                           : kStackTop;
        state.rip = entry;
        state.rflags = 0x202;
        state.mxcsr = 0x1f80;
        GuestCpuStateV1 expected = state;
        expected.gpr[0] = partial_store ? handler : 0xbeef;
        expected.gpr[2] = runtime_old;
        expected.rip = runtime_old;
        const auto exit = compiled->function(&state, &callbacks);
        ok &= expect(exit == static_cast<std::uint32_t>(LiftExitCode::IndirectTargetPending) &&
                         std::memcmp(&state, &expected, sizeof(state)) == 0,
                     name + " hands off using the complete runtime old value");
        if (model == MemoryModel::Flat) {
          ok &= expect(backing[0] == operand && backing[1] == 0x5555666677778888ULL &&
                           memory.atomics == 0 && memory.stack.reads == 0 &&
                           memory.stack.writes == 0,
                       name + " commits only to aligned live memory");
        } else {
          ok &= expect(memory.stack.values[0] == operand && memory.atomics == 1 &&
                           memory.stack.reads == 0 &&
                           memory.stack.writes == (partial_store ? 1u : 0u),
                       name + " exchanges once without a pre-read");
        }
      }
    }
  }
  return ok;
}

bool testRecoveredStaticExchangeStackAlias() {
  Bytes code;
  appendMovRax(code, kEntryVa + 30);
  code.insert(code.end(), {
      0x48, 0x89, 0x44, 0x24, 0xe8,         // historical wrapper target [rsp-24]
      0x48, 0x8b, 0x17, 0x48, 0x85, 0xd2, 0x74, 0xf8,
      0x48, 0x8b, 0x44, 0x24, 0xe8, 0xff, 0xe0,
      0xe8, 0x1d, 0, 0, 0, 0xc3});         // wrapper (+30): call body (+64); ret (+35)
  code.resize(0x40, 0x90);
  code.insert(code.end(), {
      0x4c, 0x8d, 0x74, 0x24, 0xf8,         // lea r14,[rsp-8]: saved slot B-8
      0x41, 0x56,                           // push r14
      0x49, 0x89, 0xe6,                     // mov r14,rsp
      0x49, 0x83, 0xc6, 8, 0x49, 0x83, 0xc6, 8,
      0x4c, 0x87, 0x34, 0x24,               // xchg [rsp],r14: OLD=B-8, NEW=B+8
      0x5c, 0x49, 0xbb});                   // pop rsp; movabs r11,handler
  appendU64(code, kEntryVa + 0x80);
  code.insert(code.end(), {
      0x4d, 0x89, 0x1e,                     // mov [r14],r11 BEFORE restoring RSP alias
      0x48, 0x83, 0xec, 16, 0xc3});         // sub rsp,16; ret from B-8
  code.resize(0x80, 0x90);
  code.insert(code.end(), {0xb8, 42, 0, 0, 0, 0xc3});
  code.resize(0x90, 0x90);
  code.insert(code.end(), {0xb8, 99, 0, 0, 0, 0xc3});
  struct ExchangeAliasMemory {
    LoopMemory memory;
    std::uint32_t atomics = 0, ret_reads = 0, wrapper_reads = 0;
    std::uint32_t ordinary_old_reads = 0;
    std::uint64_t old_value = 0, operand = 0;
    bool mutate_old = false, mutate_target = false, code_stored = false;
  };
  const auto read = +[](void* context, std::uint64_t address, std::uint32_t size,
                       std::uint64_t* value) -> std::uint32_t {
    auto& memory = *static_cast<ExchangeAliasMemory*>(context);
    if (address == kStackTop - 16 && size == 8 && memory.atomics == 0) {
      ++memory.ordinary_old_reads;
    }
    if (memory.code_stored && size == 8) {
      if (address == kStackTop - 16) {
        ++memory.ret_reads;
      }
      if (address == kStackTop - 8) {
        ++memory.wrapper_reads;
      }
    }
    return readLoopMemory(&memory.memory, address, size, value);
  };
  const auto write = +[](void* context, std::uint64_t address, std::uint32_t size,
                        std::uint64_t value) -> std::uint32_t {
    auto& memory = *static_cast<ExchangeAliasMemory*>(context);
    const auto status = writeLoopMemory(&memory.memory, address, size, value);
    if (status == 0 && size == 8 && value == kEntryVa + 0x80) {
      memory.code_stored = true;
      if (memory.mutate_target) {
        writeLoopQword(memory.memory.backing.stack.data() + address - kStackBase,
                       kEntryVa + 0x90);
      }
    }
    return status;
  };
  const auto atomic = +[](void* context, std::uint64_t address, std::uint32_t size,
                         GuestAtomicMemoryOperation operation, std::uint64_t value,
                         std::uint64_t, std::uint64_t* old_value) -> std::uint32_t {
    auto& memory = *static_cast<ExchangeAliasMemory*>(context);
    ++memory.atomics;
    if (operation != GuestAtomicMemoryOperation::Exchange || size != 8 ||
        address != kStackTop - 16) {
      return 1;
    }
    auto* slot = memory.memory.backing.stack.data() + address - kStackBase;
    if (memory.mutate_old) {
      writeLoopQword(slot, kStackTop - 24);
    }
    std::memcpy(old_value, slot, 8);
    memory.old_value = *old_value;
    memory.operand = value;
    writeLoopQword(slot, value);
    return 0;
  };
  bool ok = true;
  for (const LiftMode mode : {LiftMode::Static, LiftMode::Guarded}) {
    LiftRequest request{makePe(code), Va{kEntryVa}, LiftLimits{100, 1000}};
    request.options.mode = mode;
    request.options.recover_dispatch = true;
    auto lifted = LiftService{}.lift(std::move(request));
    if (!expect(static_cast<bool>(lifted), "nested exchange stack alias lifts" +
                    (lifted ? std::string{} : ": " + lifted.error().message))) {
      return false;
    }
    for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
      std::string error;
      auto compiled = compile(*ir, error);
      if (!expect(compiled.has_value(), "exchange stack alias IR compiles: " + error)) {
        return false;
      }
      for (const bool mutate : {false, true}) {
        const bool static_mode = mode == LiftMode::Static;
        // Guarded matching-path coverage is not an ABI guarantee. The changed
        // OLD case below verifies that the runtime value remains authoritative.
        if (!static_mode && !mutate) {
          continue;
        }
        const bool completed = static_mode && !mutate;
        ExchangeAliasMemory memory;
        memory.memory.polls = {0, 0, 1};
        memory.mutate_target = static_mode && mutate;
        memory.mutate_old = !static_mode && mutate;
        auto state = runtimeLoopState(3, 0x8000);
        auto expected = state;
        expected.gpr[0] = completed ? 42 : kEntryVa + 30;
        expected.gpr[2] = 1;
        expected.gpr[4] = completed ? kStackTop : kStackTop - 8;
        expected.gpr[11] = kEntryVa + 0x80;
        expected.gpr[14] = kStackTop - (memory.mutate_old ? 24 : 16);
        expected.rflags = 0x206;
        expected.rip = completed ? kEntryVa + 35
                       : memory.mutate_target ? kEntryVa + 0x90
                       : memory.mutate_old ? kStackTop
                                           : kEntryVa + 0x80;
        const GuestMemoryV1 callbacks{&memory, read, write, nullptr, nullptr, atomic};
        const auto exit = compiled->function(&state, &callbacks);
        const auto context = " [static=" + std::to_string(static_mode) +
                             ", optimized=" + std::to_string(ir == &lifted.value().optimized_ir) +
                             ", mutate=" + std::to_string(mutate) +
                             ", exit=" + std::to_string(exit) +
                             ", rip=" + std::to_string(state.rip) +
                             ", r14=" + std::to_string(state.gpr[14]) +
                             ", ret_reads=" + std::to_string(memory.ret_reads) + "]";
        ok &= expect(exit == static_cast<std::uint32_t>(
                                completed ? LiftExitCode::ReturnPending
                                          : LiftExitCode::ReturnTargetPending) &&
                         std::memcmp(&state, &expected, sizeof(state)) == 0 &&
                         memory.atomics == 1 && memory.ordinary_old_reads == 0 &&
                         memory.operand == kStackTop &&
                         memory.old_value == expected.gpr[14] &&
                         memory.ret_reads == 1 && memory.wrapper_reads == (completed ? 1u : 0u) &&
                         memory.memory.writes == 4 && memory.memory.next_poll == 3 &&
                         memory.memory.backing.stackValue(kStackTop - 8) == kEntryVa + 35 &&
                         memory.memory.backing.stackValue(expected.gpr[14]) ==
                             kEntryVa + (memory.mutate_target ? 0x90 : 0x80) &&
                         (!memory.mutate_old ||
                          memory.memory.backing.stackValue(kStackTop - 16) == kStackTop),
                     "XCHG keeps actual OLD, one exchange, and once-read real RET" + context);
      }
    }
  }
  return ok;
}

// RSP rebuilt by flag-computing ADD/SUB or by a cancelling XOR pair still
// addresses the pushed slot, so the RET is routed to the pushed handler.
bool testRestoredRspKeepsStackFacts() {
  bool ok = true;
  const struct {
    const Bytes& code;
    std::uint64_t handler;
    std::uint64_t ret;
    const char* name;
  } cases[] = {{kAdjustedRspRet, 17, 22, "SUB/ADD RSP; RET"},
               {kXorRestoredRspRet, 15, 20, "XOR RSP pair; RET"}};
  for (const auto& test : cases) {
    auto compiled = liftAndCompile(test.code, kEntryVa, test.name);
    if (!compiled) {
      ok = false;
      continue;
    }
    FlatMemory memory;
    const auto run = execute(*compiled, memory, {{1, 0x5555}});
    ok &= expectReturn(run, test.ret, kEntryVa + test.handler, test.name) &&
          expect(run.state.gpr[1] == 1, std::string{test.name} + " routed to handler");
  }
  return ok;
}

// RET imm16 releases its extra bytes when routed, when returning to a shadow
// continuation, and leaves the host-owned top-level RET untouched.
bool testRetImmediateReleasesStack() {
  auto push_ret = liftAndCompile(kPushRetImm, kEntryVa, "PUSH; RET 8");
  auto call_ret = liftAndCompile(kCallRetImm, kEntryVa, "CALL; RET 0x10");
  if (!push_ret || !call_ret) {
    return false;
  }
  FlatMemory memory;
  auto run = execute(*push_ret, memory, {});
  bool ok = expect(run.exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                       run.state.rip == kEntryVa + 16 && run.state.gpr[0] == 1 &&
                       run.state.gpr[4] == kStackTop + 8,
                   "routed RET 8 pops the target and releases 8 bytes");
  FlatMemory memory2;
  run = execute(*call_ret, memory2, {});
  ok &= expect(run.exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                   run.state.rip == kEntryVa + 5 && run.state.gpr[0] == 3 &&
                   run.state.gpr[4] == kStackTop + 0x10,
               "nested RET 0x10 returns to the call continuation and releases 16 bytes");
  return ok;
}

} // namespace


int main() {
  llvm::InitializeNativeTarget();
  llvm::InitializeNativeTargetAsmPrinter();
  bool ok = true;
  ok &= testMbaCanonicalValues();
  ok &= testMbaJitRules();
  ok &= testMbaProofNearMisses();
  ok &= testMbaLowBitProof();
  ok &= testMbaSharedValuesAndMetadata();
  ok &= testMbaArchitecturalFlags();
  ok &= testMbaCallbackObservations();
  ok &= testStaticProvenEqualValues();
  ok &= testFiniteDispatcherThreading();
  ok &= testDispatcherLaterBlockSimultaneousPhis();
  ok &= testDispatcherPhiOnlyLatchNormalization();
  ok &= testDispatcherEffectfulConditionalLatch();
  ok &= testDispatcherNonControlCarryPhi();
  ok &= testUnsupportedDispatcherStateSources();
  ok &= testRecoveryMetadataValidationAndSharedPublication();
  ok &= testImageBackedIndirectJumpAndMismatchGuard();
  ok &= testStackStoreForwardingAndGuard();
  ok &= testDirectStackBackingAndCallbackFallback();
  ok &= testPushRetIndirectDispatch();
  ok &= testNonAdjacentPushRetIndirectDispatch();
  ok &= testNestedPushRetPreservesCallReturn();
  ok &= testPushRetUnwindsToAncestorContinuation();
  ok &= testExternalPushRetHandoffWithPendingCall();
  ok &= testDynamicPushRetHandoffWithPendingCall();
  ok &= testConstantIndirectJump();
  ok &= testFlatMemoryPublishesOnlyLiveOutputs();
  ok &= testConditionalFork();
  ok &= testBranchConstraintPrunesIndirectSelect();
  ok &= testIndirectCallReturnsToContinuation();
  ok &= testInfiniteDirectLoopHasNoReturn();
  ok &= testIndirectTargetMustBeExecutable();
  ok &= testCallbackBackedVmDispatchUnrollsAutomatically();
  ok &= testBytecodeInterpreterWithImageHandlerTable();
  ok &= testEncryptedRelativeHandlerTablePushRet();
  ok &= testConstantIntrinsicChainRetDispatch();
  ok &= testFlagsDerivedRelativeJumpTable();
  ok &= testPartialStoreForwardsIndirectTarget();
  ok &= testStackIndexedLoadsAndReallocation();
  ok &= testOverlappingStackStores();
  ok &= testBranchFactsAndCancellingArithmetic();
  ok &= testConcreteLoopsResolveInPathMode();
  ok &= testBoundedTripCountSelectDispatch();
  ok &= testStaticUnrollsImageResidentVm();
  ok &= testStaticUnrollsConstraintBoundedImageLoop();
  ok &= testStaticRuntimeCounterLoop();
  ok &= testRuntimeLoopCarriesCompleteState();
  ok &= testRuntimeLoopOrderedMemoryFaults();
  ok &= testRuntimePollingBranchesAndFaults();
  ok &= testRuntimeLoopCallContextsAndOrderedFaults();
  ok &= testRuntimeRetryAvoidsDuplicatingConcreteInnerLoop();
  ok &= testCountedInnerLoopUnderRuntimeParent();
  ok &= testRecoveredRelocatedDispatch();
  ok &= testRecoveredDispatchAliasAndHostCall();
  ok &= testRecoveredDispatchFlatMemory();
  ok &= testRecoveredRepeatedHandlerLateDispatch();
  ok &= testRecoveredCachedStackAlias();
  ok &= testRecoveredForeignReturnHostBridge(true);
  ok &= testRecoveredForeignReturnHostBridge(false);
  ok &= testRecoveredOpaqueLoadXorCancellation();
  ok &= testRuntimeHeaderLiteralPc(false);
  ok &= testRuntimeHeaderLiteralPc(true);
  ok &= testRuntimeHeaderMissingPc();
  ok &= testRuntimeHeaderCallRetProjection();
  ok &= testRuntimeHeaderUncertifiedStackBytes();
  ok &= testRuntimeHeaderKeySaturation(false);
  ok &= testRuntimeHeaderKeySaturation(true);
  ok &= testSaturatedRuntimeTableInvariant();
  ok &= testSaturatedRuntimeKeyWeakening();
  ok &= testRuntimeHeaderStackByteCap();
  ok &= testRuntimeHeaderDoesNotSeedCmovPc();
  ok &= testRuntimeJoinMemoryProvenance();
  ok &= testStaticRuntimeHeaderHostBarrier();
  ok &= testRuntimeJoinPreservesRepProvenance();
  ok &= testMaskedRuntimePollingLoop();
  ok &= testPredicateConstraintsKeepDistinctPollingInputs();
  ok &= testPredicateConstraintsWithNoSurvivorsStayUndecided();
  ok &= testCmovRuntimePollingLoop();
  ok &= testInputDependentForwardVmBranchStaysSpecialized();
  ok &= testConcreteVmBeforeRuntimePollingStaysSpecialized();
  ok &= testStaticDirectFallbackHasNoWritableImageGuard();
  ok &= testStaticConcreteLimitFallback();
  ok &= testStaticDirectWrapperRuntimeLoops();
  ok &= testStaticDirectCallLimitFallback();
  ok &= testJoinedRegionKeepsSpecializedSibling(true);
  ok &= testJoinedRegionKeepsSpecializedSibling(false);
  ok &= testRepeatedCompareCorrelation();
  ok &= testFiniteSimplificationFallback();
  ok &= testSixteenDistinctTableHandlers();
  ok &= testRangeCheckedQwordTableJoins();
  ok &= testUnsignedBoundsAndSparseMasks();
  ok &= testRangeCheckedRelativeDwordTables();
  ok &= testRangePrunesNonExecutableRelativeEntry(false);
  ok &= testRangePrunesNonExecutableRelativeEntry(true);
  ok &= testJumpTableBoundsRequireCurrentSsa();
  ok &= testUnboundedIndirectJumpHandsOff();
  ok &= testUnboundedIndirectCallHandsOff();
  ok &= testHostCallBridge();
  ok &= testHostCallBridgeShadowAndBypasses();
  ok &= testRuntimeSecurityCookieAndForwarding();
  ok &= testHostCallImportProvenance();
  ok &= testTerminalInterruptHandoff();
  ok &= testTerminalCliState();
  ok &= testRecoveredGenericTerminalCli();
  ok &= testRuntimeBytecodeDispatchHandsOff();
  ok &= testImportTargetsHandOff();
  ok &= testFlatImportTargetsHandOff();
  ok &= testFlatLockCmpxchg();
  ok &= testGsMoffsNeverFoldsImageBytes();
  ok &= testFlatGsMoffs();
  ok &= testRollingKeyVm();
  ok &= testXchgRetDispatch();
  ok &= testStaticExchangeOldDispatchAndBoundaries();
  ok &= testStaticCommutedStackAddressKeepsDispatchFact();
  ok &= testStaticConditionalMemoryWriteKeepsDispatchFact();
  ok &= testStaticCallEntryConstantBindingsKeepDispatchFacts();
  ok &= testRecoveredAlignedStackHistoricalDispatch();
  ok &= testConstantRotateFlagsPruneUnknownDispatch();
  ok &= testStaticXaddUpdatedDispatchAndBoundaries();
  ok &= testRecoveredGuardedAtomicOldDispatch();
  ok &= testReplayedConditionalStoreInvalidatesOnlyItsRange();
  ok &= testRecoveredStaticExchangeStackAlias();
  ok &= testRestoredRspKeepsStackFacts();
  ok &= testRetImmediateReleasesStack();
  ok &= testConstantDivisions();
  ok &= testUnsupportedCorpusFailsClosed();
  return ok ? 0 : 1;
}
