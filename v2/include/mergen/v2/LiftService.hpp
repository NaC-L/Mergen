#pragma once

#include "mergen/v2/RecoveryReport.hpp"
#include "mergen/v2/Result.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace mergen::v2 {

struct LiftRequest {
  std::vector<std::uint8_t> image;
  Va entry;
  LiftLimits limits;
  LiftOptions options;
};

struct LiftResult {
  std::string raw_ir;
  // raw_ir after the LLVM O2 module pipeline; same ABI and exit codes.
  std::string optimized_ir;
  std::uint64_t optimized_instructions = 0;
  RecoveryReport recovery;
  std::vector<Diagnostic> diagnostics;
  LiftStatus status = LiftStatus::Complete;
  LiftTermination termination = LiftTermination::Return;
};

class LiftService {
public:
  Result<LiftResult> lift(LiftRequest request) const;
};

} // namespace mergen::v2
