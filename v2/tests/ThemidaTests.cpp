#include "mergen/v2/CpuStateAbi.hpp"
#include "mergen/v2/LiftService.hpp"

#include "support/TestSupport.hpp"

#include <llvm/ADT/SmallPtrSet.h>
#include <llvm/ADT/SmallVector.h>
#include <llvm/AsmParser/Parser.h>
#include <llvm/IR/Constants.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/LLVMContext.h>
#include <llvm/IR/Module.h>
#include <llvm/IR/Verifier.h>
#include <llvm/Support/SourceMgr.h>
#include <llvm/Support/raw_ostream.h>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using namespace mergen::v2;
using mergen::v2::tests::support::expect;

// Inspect the ABI exit without running any code from the protected images.
bool hasIndirectHandoff(const llvm::Function& function) {
  llvm::SmallVector<const llvm::Value*, 16> pending;
  llvm::SmallPtrSet<const llvm::Value*, 32> visited;
  const auto enqueue = [&](const llvm::Value* value) {
    if (value != nullptr && visited.insert(value).second) {
      pending.push_back(value);
    }
  };
  for (const auto& block : function) {
    const auto* returned = llvm::dyn_cast<llvm::ReturnInst>(block.getTerminator());
    if (returned == nullptr) {
      continue;
    }
    enqueue(returned->getReturnValue());
    while (!pending.empty()) {
      const auto* value = pending.pop_back_val();
      if (const auto* constant = llvm::dyn_cast<llvm::ConstantInt>(value)) {
        if (constant->getZExtValue() ==
            static_cast<std::uint32_t>(LiftExitCode::IndirectTargetPending)) {
          return true;
        }
      } else if (const auto* phi = llvm::dyn_cast<llvm::PHINode>(value)) {
        for (const auto& incoming : phi->incoming_values()) {
          enqueue(incoming.get());
        }
      } else if (const auto* select = llvm::dyn_cast<llvm::SelectInst>(value)) {
        enqueue(select->getTrueValue());
        enqueue(select->getFalseValue());
      }
    }
  }
  return false;
}

bool checkModule(std::string_view ir, const std::string& label) {
  llvm::LLVMContext context;
  llvm::SMDiagnostic diagnostic;
  auto module = llvm::parseAssemblyString(llvm::StringRef(ir.data(), ir.size()),
                                           diagnostic, context);
  if (!expect(static_cast<bool>(module), label + ": IR parses")) {
    diagnostic.print("themida", llvm::errs());
    return false;
  }
  std::string errors;
  llvm::raw_string_ostream stream(errors);
  if (!expect(!llvm::verifyModule(*module, &stream), label + ": valid LLVM module")) {
    std::cerr << errors << '\n';
    return false;
  }
  const auto* function = module->getFunction("lifted");
  if (!expect(function != nullptr && !function->isDeclaration(),
              label + ": lifted entry is defined")) {
    return false;
  }
  const auto* signature = function->getFunctionType();
  const bool valid_abi = signature->getReturnType()->isIntegerTy(32) &&
                         signature->getNumParams() == 2 && !signature->isVarArg() &&
                         signature->getParamType(0)->isPointerTy() &&
                         signature->getParamType(1)->isPointerTy();
  bool ok = expect(valid_abi, label + ": CPU-state/memory ABI is preserved");
  ok &= expect(hasIndirectHandoff(*function),
               label + ": unresolved runtime targets retain the host handoff");
  return ok;
}

bool testSample(const char* name, LiftMode mode) {
  const auto path = std::filesystem::path(MERGEN_V2_THEMIDA_FIXTURE_DIR) / name;
  const std::string label = std::string(name) +
                            (mode == LiftMode::Static ? " static" : " guarded");
  std::ifstream file(path, std::ios::binary | std::ios::ate);
  if (!expect(file.is_open(), label + ": fixture opens at " + path.string())) {
    return false;
  }
  const std::streamsize size = file.tellg();
  if (!expect(size > 0, label + ": fixture size is readable")) {
    return false;
  }
  std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
  file.seekg(0);
  if (!expect(static_cast<bool>(file.read(reinterpret_cast<char*>(bytes.data()), size)),
              label + ": complete fixture is read")) {
    return false;
  }
  LiftRequest request{std::move(bytes), Va{0x140001000}};
  request.options.mode = mode;
  auto lifted = LiftService{}.lift(std::move(request));
  if (!expect(static_cast<bool>(lifted), label + ": lifts within default limits")) {
    const auto& error = lifted.error();
    std::cerr << "  " << codeName(error.code) << " at 0x" << std::hex
              << error.address.value << std::dec << ": " << error.message << '\n';
    return false;
  }
  bool ok = expect(lifted.value().diagnostics.empty(), label + ": no diagnostics");
  ok &= checkModule(lifted.value().raw_ir, label + " raw");
  ok &= checkModule(lifted.value().optimized_ir, label + " O2");
  return ok;
}

} // namespace

int main() {
  bool ok = true;
  for (const auto mode : {LiftMode::Guarded, LiftMode::Static}) {
    ok &= testSample("example2.bin_do_not_touch", mode);
    ok &= testSample("example2-virt.bin", mode);
  }
  return ok ? 0 : 1;
}
