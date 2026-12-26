#pragma once

#include "mergen/v2/CpuStateAbi.hpp"

#include "TestJit.hpp"
#include "TestSupport.hpp"

#include <llvm/AsmParser/Parser.h>
#include <llvm/ExecutionEngine/Orc/LLJIT.h>
#include <llvm/ExecutionEngine/Orc/ThreadSafeModule.h>
#include <llvm/IR/LLVMContext.h>
#include <llvm/IR/Module.h>
#include <llvm/Support/Error.h>
#include <llvm/Support/SourceMgr.h>

#include <cstdint>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>

namespace mergen::v2::tests::support {

struct Compiled {
  std::unique_ptr<llvm::orc::LLJIT> jit;
  std::uint32_t (*function)(GuestCpuStateV1*, const GuestMemoryV1*) = nullptr;
};

// JIT-compiles textual lifted IR and resolves its `lifted` entry point. The
// caller initializes the native target and its assembly printer first.
inline std::optional<Compiled> compile(const std::string& ir) {
  auto context = std::make_unique<llvm::LLVMContext>();
  llvm::SMDiagnostic error;
  auto module = llvm::parseAssemblyString(ir, error, *context);
  if (!expect(module != nullptr, "lifted IR parses: " + error.getMessage().str())) {
    return std::nullopt;
  }
  auto jit = mergen::v2::test::createTestJit();
  if (!jit) {
    expect(false, "lifted IR JIT creation: " + llvm::toString(jit.takeError()));
    return std::nullopt;
  }
  if (auto added = (*jit)->addIRModule(
          llvm::orc::ThreadSafeModule(std::move(module), std::move(context)))) {
    expect(false, "lifted IR JIT module: " + llvm::toString(std::move(added)));
    return std::nullopt;
  }
  auto symbol = (*jit)->lookup("lifted");
  if (!symbol) {
    expect(false, "lifted IR JIT lookup: " + llvm::toString(symbol.takeError()));
    return std::nullopt;
  }
  Compiled result;
  result.function = symbol->toPtr<std::uint32_t (*)(GuestCpuStateV1*, const GuestMemoryV1*)>();
  result.jit = std::move(*jit);
  return result;
}

// Sparse callback guest memory: reading a byte nobody stored is a fault.
struct Memory {
  std::map<std::uint64_t, std::uint8_t> bytes;
  unsigned reads = 0;
  unsigned writes = 0;
  unsigned fail_read = std::numeric_limits<unsigned>::max();
  unsigned fail_write = std::numeric_limits<unsigned>::max();

  void put(std::uint64_t address, std::uint64_t value, unsigned size) {
    for (unsigned index = 0; index < size; ++index) {
      bytes[address + index] = static_cast<std::uint8_t>(value >> (index * 8));
    }
  }
};

inline std::uint32_t readMemory(void* context, std::uint64_t address, std::uint32_t size,
                                std::uint64_t* value) {
  auto& memory = *static_cast<Memory*>(context);
  if (memory.reads++ == memory.fail_read) {
    return 1;
  }
  *value = 0;
  for (unsigned index = 0; index < size; ++index) {
    const auto byte = memory.bytes.find(address + index);
    if (byte == memory.bytes.end()) {
      return 1;
    }
    *value |= static_cast<std::uint64_t>(byte->second) << (index * 8);
  }
  return 0;
}

inline std::uint32_t writeMemory(void* context, std::uint64_t address, std::uint32_t size,
                                 std::uint64_t value) {
  auto& memory = *static_cast<Memory*>(context);
  if (memory.writes++ == memory.fail_write) {
    return 1;
  }
  memory.put(address, value, size);
  return 0;
}

} // namespace mergen::v2::tests::support
