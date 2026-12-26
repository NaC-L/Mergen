#pragma once

#include "mergen/v2/Model.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace mergen::v2 {

// Evidence about an emitted path, not a claim that the path executed or that
// all runtime inputs select it. Proven facts still depend on LiftOptions.
enum class RecoveryEvidence : std::uint8_t {
  Proven,
  RuntimeGuarded,
  Unknown,
};

struct GuestAddressMapping {
  Va address;
  std::uint8_t length = 0;
  FlowKind flow = FlowKind::Fallthrough;
  std::vector<std::string> raw_blocks;
  // Only surviving instruction metadata: O2 may merge or drop provenance.
  // Empty does not imply the guest instruction was not decoded or emitted.
  std::vector<std::string> optimized_blocks;
};

struct RecoveryEvent {
  Va source;
  // Stable descriptive categories; see the recovery-report contract in docs.
  std::string kind;
  RecoveryEvidence evidence = RecoveryEvidence::Unknown;
  std::optional<Va> target;
  std::optional<std::uint32_t> exit_code;
};

struct RecoveryReport {
  Va entry;
  LiftOptions options;
  // With LiftOptions::private_sections: writes to private memory were dropped.
  // False when some access could not be told apart from private memory.
  bool private_memory_removed = false;
  std::vector<GuestAddressMapping> instructions;
  std::vector<RecoveryEvent> events;
};

struct OptimizedIr {
  std::string ir;
  RecoveryReport recovery;
  std::uint64_t instruction_count = 0;
};

} // namespace mergen::v2
