#pragma once

#include <llvm/ExecutionEngine/Orc/JITTargetMachineBuilder.h>
#include <llvm/ExecutionEngine/Orc/LLJIT.h>

#include <memory>
#include <utility>

namespace mergen::v2::test {

// Tests run each lift a handful of times, so optimizing its machine code costs
// far more than it saves.
inline llvm::Expected<std::unique_ptr<llvm::orc::LLJIT>> createTestJit() {
  auto target = llvm::orc::JITTargetMachineBuilder::detectHost();
  if (!target) {
    return target.takeError();
  }
  target->setCodeGenOptLevel(llvm::CodeGenOptLevel::None);
  return llvm::orc::LLJITBuilder().setJITTargetMachineBuilder(std::move(*target)).create();
}

} // namespace mergen::v2::test
