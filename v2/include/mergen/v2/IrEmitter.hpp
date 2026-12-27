#pragma once

#include "mergen/v2/Model.hpp"
#include "mergen/v2/RecoveryReport.hpp"
#include "mergen/v2/Result.hpp"

#include <cstdint>
#include <functional>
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

// What LiftOptions::private_stack and private_sections let the optimizer drop.
struct PrivateMemory {
  bool stack = false; // Below the entry RSP.
  std::vector<std::pair<std::uint64_t, std::uint64_t>> sections; // As [begin, end).
};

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
  // An indirect jump had no known target, or code that uses indirect jumps
  // reached a RET that does not return to the caller.
  bool unresolved_exit = false;
  // Set by the caller of emit or emitPaths; no sections means none are private.
  PrivateMemory private_memory;
  // The module must be destroyed before its context.
  std::unique_ptr<llvm::LLVMContext> context;
  std::unique_ptr<llvm::Module> module;
};

// Called while a module is optimized, with its report and a low estimate of the
// final instruction count, 0 while that is unknown. Returning true abandons the
// module: optimize then succeeds without IR.
using OptimizePreview = std::function<bool(const RecoveryReport&, std::uint64_t instructions)>;

// Targets of indirect JMPs, by JMP address.
using JumpTargets = std::map<Va, std::vector<Va>>;

class IrEmitter {
public:
  // `known_jumps` are extra candidates for recover_dispatch. Lifted code still
  // compares each with the actual target, so they need not be complete or right.
  // `automatic_retry` skips the attempt to follow every path separately. It also
  // leaves root RETs at their code-1 boundary and never calls the host at a RET:
  // callers have to ask for that with recover_dispatch.
  explicit IrEmitter(JumpTargets known_jumps = {}, bool automatic_retry = false)
      : known_jumps_(std::move(known_jumps)), automatic_retry_(automatic_retry) {}
  Result<EmittedIr> emit(std::span<const DecodedInstruction> instructions, Va entry,
                         const LiftOptions& options = {}) const;
  Result<EmittedIr> emitPaths(const PeImage& image, Va entry, LiftLimits limits,
                              const LiftOptions& options, bool allow_runtime_joins) const;
  Result<OptimizedIr> optimize(EmittedIr emitted, Va entry,
                               const OptimizePreview& abandon = {}) const;
  Result<OptimizedIr> optimize(std::string_view raw_ir, Va entry) const;

private:
  JumpTargets known_jumps_;
  bool automatic_retry_ = false;
};

} // namespace mergen::v2
