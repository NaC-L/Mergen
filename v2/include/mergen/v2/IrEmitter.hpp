#pragma once

#include "mergen/v2/Model.hpp"
#include "mergen/v2/RecoveryReport.hpp"
#include "mergen/v2/Result.hpp"

#include <map>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace llvm {
class LLVMContext;
class Module;
} // namespace llvm

namespace mergen::v2 {

class PeImage;

// An emitted module with the context that owns its types, plus its printed
// form. Handing the module itself to IrEmitter::optimize avoids parsing `text`.
struct EmittedIr {
  EmittedIr();
  EmittedIr(EmittedIr&&) noexcept;
  EmittedIr& operator=(EmittedIr&&) noexcept;
  ~EmittedIr();

  std::string text;
  // Some guest reads were replaced by, or guarded against, image bytes.
  bool used_image_bytes = false;
  // The module must be destroyed before its context.
  std::unique_ptr<llvm::LLVMContext> context;
  std::unique_ptr<llvm::Module> module;
};

// Targets of indirect JMPs, by JMP address.
using JumpTargets = std::map<Va, std::vector<Va>>;

class IrEmitter {
public:
  // `known_jumps` are extra candidates for recover_dispatch. Lifted code still
  // compares each with the actual target, so they need not be complete or right.
  // `start_joined` skips the attempt to follow every path separately.
  explicit IrEmitter(JumpTargets known_jumps = {}, bool start_joined = false)
      : known_jumps_(std::move(known_jumps)), start_joined_(start_joined) {}
  Result<EmittedIr> emit(std::span<const DecodedInstruction> instructions, Va entry,
                         const LiftOptions& options = {}) const;
  Result<EmittedIr> emitPaths(const PeImage& image, Va entry, LiftLimits limits,
                              const LiftOptions& options, bool allow_runtime_joins) const;
  Result<OptimizedIr> optimize(EmittedIr emitted, Va entry) const;
  Result<OptimizedIr> optimize(std::string_view raw_ir, Va entry) const;

private:
  JumpTargets known_jumps_;
  bool start_joined_ = false;
};

} // namespace mergen::v2
