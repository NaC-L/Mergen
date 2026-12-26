// C/C++ sample corpora: each sample is built by
// CMake with clang-cl, its `Lift target:` function is lifted from the real PE,
// and the JIT-executed lift is compared with the native function on the same
// inputs. An optional plain-samples directory first checks native equivalence
// against the same source's un-obfuscated build.

#include "mergen/v2/CpuStateAbi.hpp"
#include "mergen/v2/Decoder.hpp"
#include "mergen/v2/Diagnostics.hpp"
#include "mergen/v2/LiftService.hpp"
#include "mergen/v2/PeImage.hpp"

#include "support/TestJit.hpp"
#include "support/TestSupport.hpp"

#include <llvm/AsmParser/Parser.h>
#include <llvm/ADT/SCCIterator.h>
#include <llvm/ADT/SmallPtrSet.h>
#include <llvm/Analysis/LoopInfo.h>
#include <llvm/Analysis/ValueTracking.h>
#include <llvm/IR/CFG.h>
#include <llvm/ExecutionEngine/Orc/LLJIT.h>
#include <llvm/ExecutionEngine/Orc/ThreadSafeModule.h>
#include <cctype>
#include <charconv>
#include <type_traits>
#include <llvm/IR/Module.h>
#include <llvm/IR/Dominators.h>
#include <llvm/IR/Instructions.h>
#include <llvm/Support/Error.h>
#include <llvm/Support/SourceMgr.h>
#include <llvm/Support/TargetSelect.h>

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

namespace fs = std::filesystem;

using mergen::v2::codeName;
using mergen::v2::Gpr;
using mergen::v2::GuestCpuStateV1;
using mergen::v2::GuestMemoryV1;
using mergen::v2::LiftExitCode;
using mergen::v2::LiftRequest;
using mergen::v2::LiftLimits;
using mergen::v2::LiftMode;
using mergen::v2::LiftOptions;
using mergen::v2::LiftService;
using mergen::v2::PeImage;
using mergen::v2::Va;
using mergen::v2::MemoryModel;
using namespace mergen::v2::tests::support;

using Bytes = std::vector<std::uint8_t>;

// Keep native samples terminating: collatz(0), for example, loops forever.
constexpr std::array<std::uint64_t, 5> kInputs{1, 2, 5, 10, 31};
// This fixed-round workload safely covers every low-four-bit branch pattern
// plus high-bit arithmetic boundaries without expanding other corpora's inputs.
constexpr std::array<std::uint64_t, 20> kBranchMixInputs{
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    31, 0x8000000000000000ULL, 0xfedcba9876543210ULL, ~std::uint64_t{0}};

bool isMbaSample(std::string_view stem) {
  return stem == "cpp_mba_identities" || stem == "cpp_mba_nested" ||
         stem == "cpp_mba_opaque_loop" || stem == "obf_opaque_mba_while";
}

bool isBytecodeSample(std::string_view stem) {
  return stem == "vm_stack_bytecode_bounded" || stem == "vm_register_bytecode_bounded" ||
         stem == "vm_encoded_bytecode_bounded" || stem == "vm_handler_bytecode_bounded" ||
         stem == "vm_nested_bytecode_bounded" || stem == "vm_patch_bytecode_bounded";
}

// Flattened or PC-state interpreters whose trip count is input dependent: the
// lift must keep a runtime loop, but no finite-label dispatcher may drive it.
bool isFlattenedLoopSample(std::string_view stem) {
  return stem.starts_with("obf_cff_") || stem == "cpp_state_machine_loop" ||
         (stem.starts_with("vm_") &&
          (stem.ends_with("_loop") || stem.find("_bytecode_unbounded") != std::string_view::npos));
}

// Only the explicitly bounded workloads above use zero/high-bit inputs. Cover
// every patched immediate with both loop parities, plus arithmetic boundaries.
constexpr auto kDeobfuscationInputs = [] {
  std::array<std::uint64_t, 106> values{};
  constexpr std::array<std::uint64_t, 10> edges{
      0, 1, 2, 5, 10, 31, 0xffffffffULL, 0x100000000ULL,
      0x8000000000000000ULL, ~std::uint64_t{0}};
  std::copy(edges.begin(), edges.end(), values.begin());
  for (unsigned index = 0; index < 32; ++index) {
    values[edges.size() + index] = (std::uint64_t{index / 2} << 8) | (index & 1);
  }
  std::uint64_t seed = 0x123456789abcdef0ULL;
  for (std::size_t index = edges.size() + 32; index < values.size(); ++index) {
    seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
    values[index] = seed;
  }
  return values;
}();

// Guest stack below kStackBase + kStackSize. The entry RSP is 8 mod 16, as
// after a CALL, and leaves the caller's 32-byte home area and more above it.
constexpr std::uint64_t kStackBase = 0x10000000;
constexpr std::uint64_t kStackSize = 0x10000;
constexpr std::uint64_t kEntryRsp = kStackBase + kStackSize - 0x108;
constexpr std::uint64_t kReturnSentinel = 0xdead0000;
// Minimal guest thread environment: the whole synthetic stack is committed.
constexpr std::uint64_t kThreadBase = 0x20000000;
constexpr std::uint64_t kStackLimitOffset = 0x10;
// Bound host-side continuation, independently of each lift's decode limits.
constexpr unsigned kMaximumHandoffs = 64;
constexpr std::uint32_t kScnMemWrite = 0x80000000;

struct Target {
  std::string name;
  unsigned arguments = 0;
  unsigned return_bits = 0;
};

std::optional<Bytes> readBytes(const fs::path& path) {
  std::ifstream stream(path, std::ios::binary);
  if (!stream) {
    return std::nullopt;
  }
  return Bytes(std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>());
}

std::optional<std::string> readText(const fs::path& path) {
  auto bytes = readBytes(path);
  if (!bytes) {
    return std::nullopt;
  }
  return std::string(bytes->begin(), bytes->end());
}

std::string_view trim(std::string_view text) {
  const auto begin = text.find_first_not_of(" \t\r\n");
  if (begin == std::string_view::npos) {
    return {};
  }
  return text.substr(begin, text.find_last_not_of(" \t\r\n") - begin + 1);
}

// Reads `Lift target: NAME` and NAME's unindented definition line, for example
// `uint64_t NAME(uint64_t x) {`.
std::optional<Target> parseTarget(const std::string& source, std::string& error) {
  constexpr std::string_view marker = "Lift target:";
  const auto marker_at = source.find(marker);
  if (marker_at == std::string::npos) {
    error = "no `Lift target:` comment";
    return std::nullopt;
  }
  std::size_t name_begin = marker_at + marker.size();
  while (name_begin < source.size() && source[name_begin] == ' ') {
    ++name_begin;
  }
  std::size_t name_end = name_begin;
  while (name_end < source.size() &&
         (std::isalnum(static_cast<unsigned char>(source[name_end])) || source[name_end] == '_')) {
    ++name_end;
  }
  Target target;
  target.name = source.substr(name_begin, name_end - name_begin);
  if (target.name.empty()) {
    error = "empty `Lift target:` name";
    return std::nullopt;
  }

  std::istringstream lines(source);
  for (std::string line; std::getline(lines, line);) {
    const auto call = line.find(target.name + "(");
    if (line.empty() || line[0] == ' ' || line[0] == '\t' || call == std::string::npos ||
        !trim(line).ends_with('{')) {
      continue;
    }
    const auto raw_return = std::string_view(line).substr(0, call);
    const auto return_type = trim(raw_return);
    if (raw_return.empty() || raw_return.back() != ' ') {
      continue;
    }
    const auto open = call + target.name.size();
    const auto close = line.find(')', open);
    if (close == std::string::npos) {
      break;
    }
    const auto parameters = trim(std::string_view(line).substr(open + 1, close - open - 1));
    if (return_type == "int" || return_type == "unsigned" || return_type == "unsigned int") {
      target.return_bits = 32;
    } else if (return_type == "uint64_t" || return_type == "int64_t") {
      target.return_bits = 64;
    } else {
      error = "unsupported return type `" + std::string(return_type) + "`";
      return std::nullopt;
    }
    if (!parameters.empty() && parameters != "void") {
      target.arguments = static_cast<unsigned>(std::count(parameters.begin(), parameters.end(), ',')) + 1;
    }
    if (target.arguments > 4) {
      error = "more than four register arguments";
      return std::nullopt;
    }
    return target;
  }
  error = "no definition line for " + target.name;
  return std::nullopt;
}

// Finds NAME (C) or ?NAME@@... (C++) in an MSVC-style map's public symbols:
// `0001:00000000  name  0000000140001000 f  object.obj`.
std::optional<std::uint64_t> findSymbolVa(const std::string& map, const std::string& name) {
  const std::string mangled_prefix = "?" + name + "@@";
  std::istringstream lines(map);
  for (std::string line; std::getline(lines, line);) {
    std::istringstream tokens(line);
    std::string section;
    std::string symbol;
    std::string address;
    if (!(tokens >> section >> symbol >> address) || address.size() != 16 ||
        (symbol != name && !symbol.starts_with(mangled_prefix))) {
      continue;
    }
    std::uint64_t value = 0;
    const auto parsed = std::from_chars(address.data(), address.data() + address.size(), value, 16);
    if (parsed.ec != std::errc{} || parsed.ptr != address.data() + address.size()) {
      return std::nullopt;
    }
    return value;
  }
  return std::nullopt;
}

// The sample image, fully committed guest stack, and read-only StackLimit slot.
// This is explicit guest memory, not a host-TEB lookup or helper interception.
struct GuestMemory {
  std::uint64_t image_base = 0;
  Bytes image;
  std::vector<std::pair<std::uint64_t, std::uint64_t>> writable;
  Bytes stack = Bytes(kStackSize);
  std::uint64_t stack_limit = kStackBase;
  bool reject_reads = false;

  std::uint8_t* locate(std::uint64_t address, std::uint64_t size, bool write) {
    if (address >= kStackBase && size <= kStackSize && address - kStackBase <= kStackSize - size) {
      return stack.data() + (address - kStackBase);
    }
    constexpr std::uint64_t slot = kThreadBase + kStackLimitOffset;
    if (!write && address >= slot && size <= sizeof(stack_limit) &&
        address - slot <= sizeof(stack_limit) - size) {
      return reinterpret_cast<std::uint8_t*>(&stack_limit) + (address - slot);
    }
    if (address < image_base || size > image.size() || address - image_base > image.size() - size) {
      return nullptr;
    }
    const std::uint64_t rva = address - image_base;
    if (write && std::none_of(writable.begin(), writable.end(), [&](const auto& range) {
          return rva >= range.first && rva + size <= range.second;
        })) {
      return nullptr;
    }
    return image.data() + rva;
  }
};

std::uint32_t readGuest(void* context, std::uint64_t address, std::uint32_t size,
                        std::uint64_t* value) {
  auto& memory = *static_cast<GuestMemory*>(context);
  if (memory.reject_reads) {
    return 1;
  }
  const auto* bytes = memory.locate(address, size, false);
  if (bytes == nullptr) {
    return 1;
  }
  *value = 0;
  std::memcpy(value, bytes, size);
  return 0;
}

std::uint32_t writeGuest(void* context, std::uint64_t address, std::uint32_t size,
                         std::uint64_t value) {
  auto* bytes = static_cast<GuestMemory*>(context)->locate(address, size, true);
  if (bytes == nullptr) {
    return 1;
  }
  std::memcpy(bytes, &value, size);
  return 0;
}

std::uint32_t read128Guest(void* context, std::uint64_t address, std::uint8_t* value) {
  auto& memory = *static_cast<GuestMemory*>(context);
  if (memory.reject_reads) {
    return 1;
  }
  const auto* bytes = memory.locate(address, 16, false);
  if (bytes == nullptr) {
    return 1;
  }
  std::memcpy(value, bytes, 16);
  return 0;
}

std::uint32_t write128Guest(void* context, std::uint64_t address, const std::uint8_t* value) {
  auto* bytes = static_cast<GuestMemory*>(context)->locate(address, 16, true);
  if (bytes == nullptr) {
    return 1;
  }
  std::memcpy(bytes, value, 16);
  return 0;
}

std::optional<GuestMemory> mapImage(const Bytes& file, std::string& error) {
  auto parsed = PeImage::parse(file);
  if (!parsed) {
    error = "PE parse failed: " + parsed.error().message;
    return std::nullopt;
  }
  const PeImage& pe = parsed.value();
  GuestMemory memory;
  memory.image_base = pe.imageBase().value;
  memory.image.assign(pe.imageSize(), 0);
  for (const auto& section : pe.sections()) {
    const std::uint64_t mapped_size =
        section.virtual_size == 0 ? section.raw_size : section.virtual_size;
    const std::uint64_t copied = std::min<std::uint64_t>(section.raw_size, mapped_size);
    if (section.virtual_address + mapped_size > memory.image.size() ||
        section.raw_offset + copied > file.size()) {
      error = "section " + section.name + " lies outside the image";
      return std::nullopt;
    }
    std::memcpy(memory.image.data() + section.virtual_address, file.data() + section.raw_offset,
                copied);
    if ((section.characteristics & kScnMemWrite) != 0) {
      memory.writable.emplace_back(section.virtual_address, section.virtual_address + mapped_size);
    }
  }
  return memory;
}

// Flat guest VAs must name real host allocations. Snapshot the loader-relocated
// repository fixture, including absolute handler pointers, rather than assuming
// its preferred address is free in this test process. No disk image is changed.
std::optional<Bytes> snapshotLoadedFixture(const Bytes& file, HMODULE module,
                                         std::uint64_t& entry, std::string& error) {
  auto parsed = PeImage::parse(file);
  if (!parsed) {
    error = "cannot snapshot fixture: " + parsed.error().message;
    return std::nullopt;
  }
  const PeImage& pe = parsed.value();
  if (entry < pe.imageBase().value || entry - pe.imageBase().value >= pe.imageSize()) {
    error = "fixture entry lies outside the loaded image";
    return std::nullopt;
  }
  Bytes snapshot = file;
  const auto* loaded = reinterpret_cast<const std::uint8_t*>(module);
  for (const auto& section : pe.sections()) {
    if ((section.characteristics & IMAGE_SCN_MEM_DISCARDABLE) != 0) {
      continue; // The loader may discard relocation metadata after applying it.
    }
    const std::uint64_t mapped =
        section.virtual_size == 0 ? section.raw_size : section.virtual_size;
    const std::uint64_t copied = std::min<std::uint64_t>(section.raw_size, mapped);
    if (section.virtual_address + copied > pe.imageSize() ||
        section.raw_offset + copied > snapshot.size()) {
      error = "fixture section lies outside its loaded/file bounds";
      return std::nullopt;
    }
    std::memcpy(snapshot.data() + section.raw_offset, loaded + section.virtual_address, copied);
  }
  std::uint32_t nt_offset = 0;
  std::memcpy(&nt_offset, snapshot.data() + 0x3c, sizeof(nt_offset));
  const std::size_t base_offset =
      std::size_t{nt_offset} + sizeof(std::uint32_t) + sizeof(IMAGE_FILE_HEADER) +
      offsetof(IMAGE_OPTIONAL_HEADER64, ImageBase);
  if (base_offset > snapshot.size() || snapshot.size() - base_offset < sizeof(std::uint64_t)) {
    error = "fixture image base lies outside its headers";
    return std::nullopt;
  }
  const auto loaded_base = reinterpret_cast<std::uintptr_t>(module);
  const std::uint64_t rebased = loaded_base;
  std::memcpy(snapshot.data() + base_offset, &rebased, sizeof(rebased));
  entry = loaded_base + (entry - pe.imageBase().value);
  return snapshot;
}

struct Compiled {
  std::unique_ptr<llvm::orc::LLJIT> jit;
  std::uint32_t (*function)(GuestCpuStateV1*, const GuestMemoryV1*) = nullptr;
};

// branch_mix has arithmetic/data-dependent branches, not a finite-label
// dispatch loop. Inspect control dependencies, not IR size or switch spelling:
// lowering a dispatcher switch to comparisons is not deobfuscation.
bool hasClosedLabelSources(const llvm::Value* value,
                           llvm::SmallPtrSetImpl<const llvm::Value*>& visited,
                           llvm::SmallPtrSetImpl<const llvm::Value*>& constants) {
  if (llvm::isa<llvm::ConstantInt>(value)) {
    constants.insert(value);
    return true;
  }
  if (!visited.insert(value).second) {
    return true;
  }
  if (visited.size() > 512) {
    return false;
  }
  bool closed = true;
  if (const auto* phi = llvm::dyn_cast<llvm::PHINode>(value)) {
    for (const auto& incoming : phi->incoming_values()) {
      closed &= hasClosedLabelSources(incoming, visited, constants);
    }
  } else if (const auto* select = llvm::dyn_cast<llvm::SelectInst>(value)) {
    closed = hasClosedLabelSources(select->getTrueValue(), visited, constants) &&
             hasClosedLabelSources(select->getFalseValue(), visited, constants);
  } else if (const auto* cast = llvm::dyn_cast<llvm::CastInst>(value);
             cast && (cast->getOpcode() == llvm::Instruction::Trunc ||
                      cast->getOpcode() == llvm::Instruction::ZExt ||
                      cast->getOpcode() == llvm::Instruction::SExt)) {
    closed = hasClosedLabelSources(cast->getOperand(0), visited, constants);
  } else {
    closed = false;
  }
  return closed;
}

bool dependsOnLabels(const llvm::Value* value,
                     const llvm::SmallPtrSetImpl<const llvm::Value*>& labels,
                     llvm::SmallPtrSetImpl<const llvm::Value*>& visited) {
  if (labels.contains(value)) {
    return true;
  }
  if (!visited.insert(value).second) {
    return false;
  }
  if (const auto* instruction = llvm::dyn_cast<llvm::Instruction>(value)) {
    for (const llvm::Use& operand : instruction->operands()) {
      if (dependsOnLabels(operand.get(), labels, visited)) {
        return true;
      }
    }
  }
  return false;
}

// A loop-header PHI closed over two or more constants is a finite-label
// dispatcher state; no branch or switch may still depend on one.
bool expectNoFiniteLabelControl(llvm::Function& function, std::string& error) {
  llvm::DominatorTree dominators(function);
  llvm::LoopInfo loops(dominators);
  llvm::SmallPtrSet<const llvm::Value*, 16> labels;
  for (const llvm::BasicBlock& block : function) {
    if (!loops.isLoopHeader(&block)) {
      continue;
    }
    for (const llvm::PHINode& phi : block.phis()) {
      llvm::SmallPtrSet<const llvm::Value*, 16> visited, constants;
      if (hasClosedLabelSources(&phi, visited, constants) && constants.size() > 1) {
        labels.insert(&phi);
      }
    }
  }
  for (const llvm::BasicBlock& block : function) {
    const auto* terminator = block.getTerminator();
    const llvm::Value* condition = nullptr;
    if (const auto* branch = llvm::dyn_cast<llvm::BranchInst>(terminator);
        branch && branch->isConditional()) {
      condition = branch->getCondition();
    } else if (const auto* dispatch = llvm::dyn_cast<llvm::SwitchInst>(terminator)) {
      condition = dispatch->getCondition();
    }
    llvm::SmallPtrSet<const llvm::Value*, 32> visited;
    if (condition && dependsOnLabels(condition, labels, visited)) {
      error = "finite-label dispatcher still controls the lifted CFG";
      return false;
    }
  }
  return true;
}

bool expectRecoveredBranchMix(llvm::Module& module, std::string& error) {
  llvm::Function* function = module.getFunction("lifted");
  if (!function) {
    error = "deobfuscation output has no lifted function";
    return false;
  }
  llvm::DominatorTree dominators(*function);
  llvm::LoopInfo loops(dominators);
  if (loops.empty()) {
    error = "deobfuscation lost the genuine runtime arithmetic loop";
    return false;
  }
  return expectNoFiniteLabelControl(*function, error);
}

const llvm::Value* stripIntegerCasts(const llvm::Value* value) {
  while (const auto* cast = llvm::dyn_cast<llvm::CastInst>(value)) {
    if (cast->getOpcode() != llvm::Instruction::Trunc &&
        cast->getOpcode() != llvm::Instruction::ZExt &&
        cast->getOpcode() != llvm::Instruction::SExt) {
      break;
    }
    value = cast->getOperand(0);
  }
  return value;
}

bool isDoubledAnd(const llvm::Value* value) {
  const auto* binary = llvm::dyn_cast<llvm::BinaryOperator>(stripIntegerCasts(value));
  if (!binary) {
    return false;
  }
  const llvm::Value* term = nullptr;
  if (binary->getOpcode() == llvm::Instruction::Shl) {
    const auto* amount = llvm::dyn_cast<llvm::ConstantInt>(binary->getOperand(1));
    if (amount && amount->equalsInt(1)) {
      term = binary->getOperand(0);
    }
  } else if (binary->getOpcode() == llvm::Instruction::Mul) {
    for (unsigned index = 0; index < 2; ++index) {
      const auto* factor = llvm::dyn_cast<llvm::ConstantInt>(binary->getOperand(index));
      if (factor && factor->equalsInt(2)) {
        term = binary->getOperand(1 - index);
      }
    }
  }
  const auto* bits = term
      ? llvm::dyn_cast<llvm::BinaryOperator>(stripIntegerCasts(term)) : nullptr;
  return bits && bits->getOpcode() == llvm::Instruction::And;
}

bool dependsOnOpcode(const llvm::Value* value, unsigned opcode,
                     llvm::SmallPtrSetImpl<const llvm::Value*>& visited) {
  if (!visited.insert(value).second) {
    return false;
  }
  const auto* instruction = llvm::dyn_cast<llvm::Instruction>(value);
  if (!instruction) {
    return false;
  }
  if (instruction->getOpcode() == opcode) {
    return true;
  }
  for (const llvm::Use& operand : instruction->operands()) {
    if (dependsOnOpcode(operand.get(), opcode, visited)) {
      return true;
    }
  }
  return false;
}

bool expectSimplifiedMba(llvm::Function& function, std::string_view sample,
                         std::string& error) {
  bool rax_uses_subtraction = false;
  for (const llvm::BasicBlock& block : function) {
    for (const llvm::Instruction& instruction : block) {
      if (isDoubledAnd(&instruction)) {
        error = "doubled-AND MBA carry term survives";
        return false;
      }
      if (const auto* store = llvm::dyn_cast<llvm::StoreInst>(&instruction);
          store && store->getPointerOperand()->stripPointerCasts() == function.getArg(0)) {
        llvm::SmallPtrSet<const llvm::Value*, 32> visited;
        rax_uses_subtraction |=
            dependsOnOpcode(store->getValueOperand(), llvm::Instruction::Sub, visited);
      }
    }
    if (const auto* branch = llvm::dyn_cast<llvm::BranchInst>(block.getTerminator());
        branch && branch->isConditional()) {
      llvm::SmallPtrSet<const llvm::Value*, 32> visited;
      if (dependsOnOpcode(branch->getCondition(), llvm::Instruction::Mul, visited)) {
        error = "nonlinear opaque predicate still controls an alternate arm";
        return false;
      }
    }
  }
  if ((sample == "cpp_mba_identities" || sample == "cpp_mba_nested") &&
      !rax_uses_subtraction) {
    error = "encoded difference has not recovered arithmetic subtraction in RAX";
    return false;
  }
  return true;
}

bool permittedVmExit(const llvm::Value* value, MemoryModel memory,
                     llvm::SmallPtrSetImpl<const llvm::Value*>& visited,
                     bool& saw_success) {
  if (!visited.insert(value).second) {
    return true;
  }
  // Architectural fault exits are not unresolved transfers; handoffs are.
  if (const auto* code = llvm::dyn_cast<llvm::ConstantInt>(value)) {
    if (code->equalsInt(static_cast<unsigned>(LiftExitCode::ReturnPending))) {
      saw_success = true;
      return true;
    }
    return code->equalsInt(static_cast<unsigned>(LiftExitCode::DivideError)) ||
           (memory == MemoryModel::Callback &&
            (code->equalsInt(static_cast<unsigned>(LiftExitCode::MemoryFault)) ||
             code->equalsInt(static_cast<unsigned>(LiftExitCode::HostUnavailable))));
  }
  if (const auto* phi = llvm::dyn_cast<llvm::PHINode>(value)) {
    for (const llvm::Value* incoming : phi->incoming_values()) {
      if (!permittedVmExit(incoming, memory, visited, saw_success)) {
        return false;
      }
    }
    return true;
  }
  if (const auto* choice = llvm::dyn_cast<llvm::SelectInst>(value)) {
    return permittedVmExit(choice->getTrueValue(), memory, visited, saw_success) &&
           permittedVmExit(choice->getFalseValue(), memory, visited, saw_success);
  }
  if (const auto* cast = llvm::dyn_cast<llvm::CastInst>(value)) {
    return permittedVmExit(cast->getOperand(0), memory, visited, saw_success);
  }
  return false;
}

bool expectOnlyCompletionExits(llvm::Function& function, MemoryModel memory,
                               std::string& error) {
  bool saw_success = false;
  for (const llvm::BasicBlock& block : function) {
    if (const auto* returned = llvm::dyn_cast<llvm::ReturnInst>(block.getTerminator())) {
      llvm::SmallPtrSet<const llvm::Value*, 16> visited;
      if (!returned->getReturnValue() ||
          !permittedVmExit(returned->getReturnValue(), memory, visited, saw_success)) {
        error = "lift still has an unresolved or speculative handoff exit";
        return false;
      }
    }
  }
  if (!saw_success) {
    error = "lift has no complete return";
    return false;
  }
  return true;
}

bool expectDevirtualized(llvm::Function& function, MemoryModel memory, std::string& error) {
  for (auto component = llvm::scc_begin(&function); !component.isAtEnd(); ++component) {
    if (component.hasCycle()) {
      error = "bounded VM still has a runtime interpreter cycle";
      return false;
    }
  }
  const auto& layout = function.getParent()->getDataLayout();
  bool saw_success = false;
  for (const llvm::BasicBlock& block : function) {
    for (const llvm::Instruction& instruction : block) {
      if (const auto* load = llvm::dyn_cast<llvm::LoadInst>(&instruction)) {
        std::int64_t offset = 0;
        const llvm::Value* base = llvm::GetPointerBaseWithConstantOffset(
            load->getPointerOperand(), offset, layout);
        base = base->stripPointerCasts();
        const auto bytes = layout.getTypeStoreSize(load->getType());
        const auto record_size = base == function.getArg(0) ? sizeof(GuestCpuStateV1)
                               : base == function.getArg(1) ? sizeof(GuestMemoryV1) : 0;
        const bool record = offset >= 0 && !bytes.isScalable() &&
                            static_cast<std::uint64_t>(offset) <= record_size &&
                            bytes.getFixedValue() <= record_size - static_cast<std::uint64_t>(offset);
        if (!record && !llvm::isa<llvm::AllocaInst>(llvm::getUnderlyingObject(base))) {
          error = "runtime guest PC/opcode/operand/table read survives";
          return false;
        }
        if (base == function.getArg(1) &&
            (offset == offsetof(GuestMemoryV1, read) || offset == offsetof(GuestMemoryV1, read128))) {
          error = "VM still depends on a guest-read callback";
          return false;
        }
      }
      if (const auto* returned = llvm::dyn_cast<llvm::ReturnInst>(&instruction)) {
        llvm::SmallPtrSet<const llvm::Value*, 16> visited;
        if (!returned->getReturnValue() ||
            !permittedVmExit(returned->getReturnValue(), memory, visited, saw_success)) {
          error = "VM still has an unresolved or speculative return path";
          return false;
        }
      }
    }
  }
  if (!saw_success) {
    error = "devirtualized VM has no complete return";
    return false;
  }
  return true;
}

std::optional<Compiled> compile(const std::string& ir, std::string& error,
                                bool require_deobfuscation = false,
                                std::string_view core_sample = {},
                                MemoryModel memory = MemoryModel::Callback) {
  auto context = std::make_unique<llvm::LLVMContext>();
  llvm::SMDiagnostic parse_error;
  auto module = llvm::parseAssemblyString(ir, parse_error, *context);
  if (!module) {
    error = "IR parse failed: " + parse_error.getMessage().str();
    return std::nullopt;
  }
  if (require_deobfuscation && !expectRecoveredBranchMix(*module, error)) {
    return std::nullopt;
  }
  if (!core_sample.empty()) {
    auto* function = module->getFunction("lifted");
    if (!function ||
        (isMbaSample(core_sample) && !expectSimplifiedMba(*function, core_sample, error)) ||
        (isBytecodeSample(core_sample) && !expectDevirtualized(*function, memory, error)) ||
        (isFlattenedLoopSample(core_sample) &&
         (!expectOnlyCompletionExits(*function, memory, error) ||
          !expectNoFiniteLabelControl(*function, error)))) {
      if (!function) error = "deobfuscation output has no lifted function";
      return std::nullopt;
    }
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

using NativeFunction = std::uint64_t (*)(std::uint64_t, std::uint64_t, std::uint64_t,
                                         std::uint64_t);

// Returns the structured exception code, or 0 after storing the result.
DWORD callNative(NativeFunction function, const std::uint64_t* arguments,
                 std::uint64_t* result) {
  __try {
    *result = function(arguments[0], arguments[1], arguments[2], arguments[3]);
    return 0;
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    return GetExceptionCode();
  }
}

struct ModuleDeleter {
  void operator()(HMODULE module) const { FreeLibrary(module); }
};
using ModuleHandle = std::unique_ptr<std::remove_pointer_t<HMODULE>, ModuleDeleter>;

std::string hex(std::uint64_t value) {
  char buffer[19];
  std::snprintf(buffer, sizeof(buffer), "0x%llx", static_cast<unsigned long long>(value));
  return buffer;
}

enum class Outcome { Equivalent, Failed };

Outcome runSample(const fs::path& source, const fs::path& samples,
                  LiftOptions options = {}, bool single_lift = false,
                  const fs::path& plain_samples = {}) {
  const std::string stem = source.stem().string();
  const auto fail = [&](const std::string& message) {
    expect(false, stem + ": " + message);
    return Outcome::Failed;
  };

  const auto text = readText(source);
  if (!text) {
    return fail("cannot read source");
  }
  std::string error;
  const auto target = parseTarget(*text, error);
  if (!target) {
    return fail(error);
  }
  const fs::path exe = samples / stem / (stem + ".exe");
  const auto map = readText(samples / stem / (stem + ".map"));
  const auto file = readBytes(exe);
  if (!map || !file) {
    return fail("missing built sample under " + (samples / stem).string());
  }
  const auto entry = findSymbolVa(*map, target->name);
  if (!entry) {
    return fail("map has no symbol " + target->name);
  }

  ModuleHandle plain_module;
  NativeFunction plain_native = nullptr;
  if (!plain_samples.empty()) {
    const fs::path plain_exe = plain_samples / stem / (stem + ".exe");
    const fs::path plain_map_path = plain_samples / stem / (stem + ".map");
    const auto plain_map = readText(plain_map_path);
    if (!plain_map) {
      return fail("cannot read plain reference map " + plain_map_path.string());
    }
    auto plain_file = readBytes(plain_exe);
    if (!plain_file) {
      return fail("cannot read plain reference binary " + plain_exe.string());
    }
    const auto plain_entry = findSymbolVa(*plain_map, target->name);
    if (!plain_entry) {
      return fail("plain reference map has no valid symbol " + target->name + ": " +
                  plain_map_path.string());
    }
    auto plain_image = PeImage::parse(std::move(*plain_file));
    if (!plain_image) {
      return fail("invalid plain reference binary " + plain_exe.string() + ": " +
                  plain_image.error().message);
    }
    const auto plain_code = plain_image.value().readCodeVa(Va{*plain_entry}, 1);
    if (!plain_code) {
      return fail("plain reference symbol " + target->name + " is not image-backed code: " +
                  plain_code.error().message);
    }
    plain_module.reset(LoadLibraryExW(plain_exe.c_str(), nullptr, DONT_RESOLVE_DLL_REFERENCES));
    if (!plain_module) {
      return fail("plain reference LoadLibraryExW failed for " + plain_exe.string() + " with " +
                  std::to_string(GetLastError()));
    }
    plain_native = reinterpret_cast<NativeFunction>(
        reinterpret_cast<std::uintptr_t>(plain_module.get()) +
        (*plain_entry - plain_image.value().imageBase().value));
  }

  const ModuleHandle module{LoadLibraryExW(exe.c_str(), nullptr, DONT_RESOLVE_DLL_REFERENCES)};
  if (!module) {
    return fail("LoadLibraryExW failed with " + std::to_string(GetLastError()));
  }
  std::uint64_t lifted_entry = *entry;
  std::optional<Bytes> flat_file;
  if (options.memory == MemoryModel::Flat) {
    flat_file = snapshotLoadedFixture(*file, module.get(), lifted_entry, error);
    if (!flat_file) {
      return fail(error);
    }
  }
  const Bytes& lift_bytes = flat_file ? *flat_file : *file;
  LiftService service;
  LiftRequest request{lift_bytes, Va{lifted_entry}};
  request.options = options;
  auto lifted = service.lift(std::move(request));
  if (!lifted) {
    const auto& diagnostic = lifted.error();
    return fail("lift failed: " + std::string(codeName(diagnostic.code)) + " at " +
                hex(diagnostic.address.value) + ": " + diagnostic.message);
  }
  const bool require_deobfuscation = !plain_samples.empty() && stem == "branch_mix" &&
                                     samples.filename() == "obfuscation_fla";
  const bool flat_loop = options.memory == MemoryModel::Flat && isFlattenedLoopSample(stem);
  const std::string_view core_sample =
      single_lift && options.mode == LiftMode::Static &&
              (isMbaSample(stem) || isBytecodeSample(stem) || flat_loop)
          ? std::string_view{stem} : std::string_view{};
  auto compiled = compile(lifted.value().optimized_ir, error, require_deobfuscation,
                          core_sample, options.memory);
  if (!compiled) {
    return fail(error);
  }
  const auto pristine = mapImage(lift_bytes, error);
  if (!pristine) {
    return fail(error);
  }

  const auto native = reinterpret_cast<NativeFunction>(
      reinterpret_cast<std::uintptr_t>(module.get()) + (lifted_entry - pristine->image_base));
  const std::uint64_t mask =
      target->return_bits == 64 ? ~std::uint64_t{0} : (std::uint64_t{1} << target->return_bits) - 1;

  bool ok = true;
  const std::span<const std::uint64_t> inputs =
      isMbaSample(stem) || isBytecodeSample(stem)
          ? std::span<const std::uint64_t>{kDeobfuscationInputs}
          : !plain_samples.empty() && stem == "branch_mix"
                ? std::span<const std::uint64_t>{kBranchMixInputs}
                : std::span<const std::uint64_t>{kInputs};
  for (std::size_t run = 0; run < inputs.size(); ++run) {
    std::array<std::uint64_t, 4> arguments{};
    std::string call = target->name + "(";
    for (unsigned index = 0; index < target->arguments; ++index) {
      arguments[index] = inputs[(run + 5 * index) % inputs.size()];
      call += (index == 0 ? "" : ", ") + hex(arguments[index]);
    }
    call += ")";

    std::uint64_t native_result = 0;
    const DWORD exception = callNative(native, arguments.data(), &native_result);
    if (plain_native != nullptr) {
      std::uint64_t plain_result = 0;
      const DWORD plain_exception = callNative(plain_native, arguments.data(), &plain_result);
      if (exception != plain_exception) {
        return fail(call + " native exception " + hex(exception) +
                    " differs from plain reference exception " + hex(plain_exception));
      }
      if (exception == 0 && (native_result & mask) != (plain_result & mask)) {
        return fail(call + " native " + hex(native_result & mask) + " differs from plain reference " +
                    hex(plain_result & mask));
      }
    }

    GuestMemory memory = *pristine;
    memory.reject_reads = single_lift && options.mode == LiftMode::Static &&
                          isBytecodeSample(stem);
    std::memcpy(memory.stack.data() + (kEntryRsp - kStackBase), &kReturnSentinel, 8);
    const std::uint64_t entry_rsp = options.memory == MemoryModel::Flat
        ? reinterpret_cast<std::uintptr_t>(memory.stack.data()) + (kEntryRsp - kStackBase)
        : kEntryRsp;
    const GuestMemoryV1 callbacks{&memory,  &readGuest, &writeGuest, &read128Guest,
                                  &write128Guest, nullptr, nullptr, nullptr, nullptr};
    GuestCpuStateV1 state{};
    state.gpr[static_cast<unsigned>(Gpr::Rsp)] = entry_rsp;
    state.gpr[static_cast<unsigned>(Gpr::Rcx)] = arguments[0];
    state.gpr[static_cast<unsigned>(Gpr::Rdx)] = arguments[1];
    state.gpr[static_cast<unsigned>(Gpr::R8)] = arguments[2];
    state.gpr[static_cast<unsigned>(Gpr::R9)] = arguments[3];
    state.rflags = 2;
    state.mxcsr = 0x1f80;
    state.gs_base = kThreadBase;
    LiftExitCode exit = static_cast<LiftExitCode>(compiled->function(&state, &callbacks));
    for (unsigned handoff = 0; !single_lift; ++handoff) {
      if (exit != LiftExitCode::ReturnPending &&
          exit != LiftExitCode::IndirectTargetPending &&
          exit != LiftExitCode::ReturnTargetPending) {
        break;
      }
      std::uint64_t return_target = 0;
      if (exit == LiftExitCode::ReturnPending) {
        const auto rsp = state.gpr[static_cast<unsigned>(Gpr::Rsp)];
        if (readGuest(&memory, rsp, 8, &return_target) != 0) {
          return fail(call + " pending RET has an unreadable stack slot at " + hex(rsp));
        }
        // A fresh lift has no caller shadow stack: its callee RET is also a
        // pre-RET stop. Only the original caller's sentinel ends this run.
        if (return_target == kReturnSentinel) {
          break;
        }
      }
      if (handoff == kMaximumHandoffs) {
        return fail(call + " exceeded the host handoff limit at " + hex(state.rip));
      }
      if (exit == LiftExitCode::ReturnPending) {
        if (state.rip < memory.image_base ||
            state.rip - memory.image_base >= memory.image.size()) {
          return fail(call + " pending RET lies outside the image at " + hex(state.rip));
        }
        const auto offset = static_cast<std::size_t>(state.rip - memory.image_base);
        const auto bytes = std::span<const std::uint8_t>(memory.image).subspan(
            offset, std::min(mergen::v2::Decoder::maximumInstructionLength,
                             memory.image.size() - offset));
        const auto decoded = mergen::v2::Decoder{}.decode(bytes, Va{state.rip});
        if (!decoded || decoded.value().opcode != mergen::v2::Opcode::Ret) {
          return fail(call + " ReturnPending does not identify a supported RET");
        }
        const auto& operands = decoded.value().operands;
        const std::uint64_t adjustment = operands.empty()
            ? 0 : std::get<mergen::v2::ImmediateOperand>(operands.front()).value;
        state.gpr[static_cast<unsigned>(Gpr::Rsp)] += 8 + adjustment;
        state.rip = return_target; // Execute the pending RET exactly once.
      }
      LiftRequest resumed_request{lift_bytes, Va{state.rip}, LiftLimits{2500, 30000}};
      resumed_request.options = options;
      auto resumed_lift = service.lift(std::move(resumed_request));
      if (!resumed_lift) {
        return fail(call + " handoff at " + hex(state.rip) + " cannot be resumed: " +
                    resumed_lift.error().message);
      }
      auto resumed = compile(resumed_lift.value().optimized_ir, error);
      if (!resumed) {
        return fail(call + " handoff at " + hex(state.rip) + " failed to compile: " + error);
      }
      exit = static_cast<LiftExitCode>(resumed->function(&state, &callbacks));
    }

    if (exception == EXCEPTION_INT_DIVIDE_BY_ZERO || exception == EXCEPTION_INT_OVERFLOW) {
      ok &= expect(exit == LiftExitCode::DivideError,
                   stem + ": " + call + " raised #DE natively but lifted exit is " +
                       std::to_string(static_cast<unsigned>(exit)));
      continue;
    }
    if (exception != 0) {
      ok &= expect(false, stem + ": " + call + " raised native exception " + hex(exception));
      continue;
    }
    if (!expect(exit == LiftExitCode::ReturnPending,
                stem + ": " + call + " lifted exit " + std::to_string(static_cast<unsigned>(exit)) +
                    " at " + hex(state.rip))) {
      ok = false;
      continue;
    }
    ok &= expect(state.gpr[static_cast<unsigned>(Gpr::Rsp)] == entry_rsp,
                 stem + ": " + call + " lifted RSP not restored");
    const std::uint64_t lifted_result = state.gpr[static_cast<unsigned>(Gpr::Rax)] & mask;
    ok &= expect(lifted_result == (native_result & mask),
                 stem + ": " + call + " native " + hex(native_result & mask) + " lifted " +
                     hex(lifted_result));
  }
  if (single_lift && options.mode == LiftMode::Guarded &&
      stem == "cpp_function_table") {
    const auto table = findSymbolVa(*map, "kOps");
    const auto call = std::find_if(lifted.value().recovery.instructions.begin(),
                                  lifted.value().recovery.instructions.end(),
                                  [](const auto& instruction) {
      return instruction.flow == mergen::v2::FlowKind::IndirectCall;
    });
    if (!table || call == lifted.value().recovery.instructions.end()) {
      return fail("cannot locate the table and indirect-call continuation");
    }
    struct ChangingTable {
      GuestMemory memory;
      std::uint64_t table, continuation;
      std::uint64_t external = 0xdead1000;
      unsigned pushes = 0;
    };
    ChangingTable changing{*pristine, *table, call->address.value + call->length};
    const auto read = +[](void* context, std::uint64_t address, std::uint32_t size,
                          std::uint64_t* value) {
      return readGuest(&static_cast<ChangingTable*>(context)->memory, address, size, value);
    };
    const auto write = +[](void* context, std::uint64_t address, std::uint32_t size,
                           std::uint64_t value) {
      auto& changing = *static_cast<ChangingTable*>(context);
      const auto status = writeGuest(&changing.memory, address, size, value);
      if (status == 0 && size == 8 && value == changing.continuation) {
        if (++changing.pushes == 1) {
          // Guarded memory may change after the first actual target read.
          // The next loop iteration must read it, not resurrect image facts.
          for (unsigned index = 0; index < 4; ++index) {
            auto* slot = changing.memory.locate(changing.table + index * 8, 8, false);
            if (slot == nullptr) {
              return std::uint32_t{1};
            }
            std::memcpy(slot, &changing.external, 8);
          }
        }
      }
      return status;
    };
    const GuestMemoryV1 callbacks{&changing, read, write};
    GuestCpuStateV1 state{};
    state.gpr[static_cast<unsigned>(Gpr::Rsp)] = kEntryRsp;
    state.gpr[static_cast<unsigned>(Gpr::Rcx)] = 5;
    state.rflags = 2;
    state.mxcsr = 0x1f80;
    state.gs_base = kThreadBase;
    const auto exit = static_cast<LiftExitCode>(compiled->function(&state, &callbacks));
    std::uint64_t continuation = 0;
    const auto rsp = state.gpr[static_cast<unsigned>(Gpr::Rsp)];
    ok &= expect(exit == LiftExitCode::IndirectTargetPending &&
                     state.rip == changing.external && changing.pushes == 2 &&
                     readGuest(&changing.memory, rsp, 8, &continuation) == 0 &&
                     continuation == changing.continuation,
                 "changed post-loop target retains once-pushed runtime handoff: exit=" +
                     std::to_string(static_cast<unsigned>(exit)) + " rip=" +
                     hex(state.rip) + " pushes=" + std::to_string(changing.pushes) +
                     " rsp=" + hex(rsp) + " continuation=" + hex(continuation));
  }
  return ok ? Outcome::Equivalent : Outcome::Failed;
}

} // namespace

int main(int argc, char** argv) {
  // A trailing --sample=<stem> restricts the run to one corpus source.
  constexpr std::string_view kSamplePrefix = "--sample=";
  std::string_view only_sample;
  if (argc > 3 && std::string_view{argv[argc - 1]}.starts_with(kSamplePrefix)) {
    only_sample = std::string_view{argv[--argc]}.substr(kSamplePrefix.size());
    if (only_sample.empty()) {
      std::cerr << "--sample needs a name\n";
      return 2;
    }
  }
  if (argc != 3 && argc != 4) {
    std::cerr << "usage: " << argv[0]
              << " <corpus-source-dir> <built-samples-dir> "
                 "[<plain-samples-dir>|--deobfuscate|--prefer-loops] [--sample=<name>]\n";
    return 2;
  }
  llvm::InitializeNativeTarget();
  llvm::InitializeNativeTargetAsmPrinter();

  const fs::path corpus_dir = argv[1];
  // --prefer-loops is the --deobfuscate run with LiftOptions::prefer_loops.
  const bool prefer_loops = argc == 4 && std::string_view{argv[3]} == "--prefer-loops";
  const bool deobfuscate =
      prefer_loops || (argc == 4 && std::string_view{argv[3]} == "--deobfuscate");
  const fs::path plain_samples = argc == 4 && !deobfuscate ? fs::path(argv[3]) : fs::path{};
  if (argc == 4 && !deobfuscate && plain_samples.empty()) {
    std::cerr << "plain-samples-dir must not be empty\n";
    return 2;
  }
  std::vector<fs::path> sources;
  for (const auto& entry : fs::directory_iterator(corpus_dir)) {
    const auto extension = entry.path().extension();
    if (entry.is_regular_file() && (extension == ".c" || extension == ".cpp")) {
      sources.push_back(entry.path());
    }
  }
  std::sort(sources.begin(), sources.end());

  bool ok = expect(!sources.empty(), corpus_dir.string() + " corpus has no C/C++ samples");
  std::size_t equivalent = 0;
  std::size_t selected = 0;
  for (const auto& source : sources) {
    const std::string stem = source.stem().string();
    if (!only_sample.empty() && stem != only_sample) {
      continue;
    }
    ++selected;
    if (deobfuscate) {
      LiftOptions options;
      options.mode = LiftMode::Static;
      options.prefer_loops = prefer_loops;
      bool passed = true;
      if (isBytecodeSample(stem)) {
        passed = runSample(source, argv[2], options, true) == Outcome::Equivalent;
      }
      options.memory = MemoryModel::Flat;
      options.live = {1, false, false, false, false};
      // The vtable target is runtime data: without recovery a single lift
      // correctly stops at an IndirectTargetPending handoff.
      options.recover_dispatch = stem == "cpp_virtual_dispatch";
      passed &= runSample(source, argv[2], options, true) == Outcome::Equivalent;
      if (passed) {
        ++equivalent;
      } else {
        ok = false;
      }
      continue;
    }
    switch (runSample(source, argv[2], {}, false, plain_samples)) {
    case Outcome::Equivalent:
      ++equivalent;
      break;
    case Outcome::Failed:
      ok = false;
      break;
    }
    if (source.stem() == "cpp_function_table" ||
        source.stem() == "cpp_virtual_dispatch" ||
        source.stem() == "cpp_state_machine_loop" ||
        source.stem() == "cpp_struct_array") {
      for (const auto mode : {LiftMode::Guarded, LiftMode::Static}) {
        LiftOptions options;
        options.mode = mode;
        options.recover_dispatch = true;
        ok &= expect(runSample(source, argv[2], options, true, plain_samples) == Outcome::Equivalent,
                     "C++ computation completes in one lift: " + source.stem().string());
      }
    }
  }
  ok &= expect(selected != 0, "no selected samples in " + corpus_dir.string());
  std::cout << corpus_dir.string() << (deobfuscate ? " [static/flat/RAX]" : "")
            << (prefer_loops ? " [prefer-loops]" : "")
            << ": " << selected << " samples, " << equivalent
            << " equivalent to native\n";
  return ok ? 0 : 1;
}
