#pragma once

#include "mergen/v2/Model.hpp"
#include "mergen/v2/RecoveryReport.hpp"
#include "mergen/v2/Result.hpp"

#include <span>
#include <string>
#include <string_view>

namespace mergen::v2 {

class PeImage;

class IrEmitter {
public:
  Result<std::string> emit(std::span<const DecodedInstruction> instructions, Va entry,
                           const LiftOptions& options = {}) const;
  Result<std::string> emitPaths(const PeImage& image, Va entry, LiftLimits limits,
                                const LiftOptions& options, bool allow_runtime_joins) const;
  Result<OptimizedIr> optimize(std::string_view raw_ir, Va entry) const;
};

} // namespace mergen::v2
