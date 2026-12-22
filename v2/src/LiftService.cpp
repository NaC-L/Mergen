#include "mergen/v2/LiftService.hpp"

#include "mergen/v2/CpuStateAbi.hpp"
#include "mergen/v2/Decoder.hpp"
#include "mergen/v2/IrEmitter.hpp"
#include "mergen/v2/PeImage.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <limits>
#include <span>
#include <unordered_set>
#include <utility>
#include <vector>

namespace mergen::v2 {
namespace {

// A handoff other than the ordinary pending RET: the lift stops before the
// guest function has finished.
bool hasUnresolvedExit(const RecoveryReport& report) {
  return std::any_of(report.events.begin(), report.events.end(), [](const auto& event) {
    return event.kind == "handoff" &&
           event.exit_code != static_cast<std::uint32_t>(LiftExitCode::ReturnPending);
  });
}

} // namespace

Result<LiftResult> LiftService::lift(LiftRequest request) const {
  const Va entry = request.entry;
  const LiftLimits limits = request.limits;
  const LiftOptions& options = request.options;
  auto parsed_image = PeImage::parse(std::move(request.image));
  if (!parsed_image) {
    return Result<LiftResult>::failure(std::move(parsed_image).error());
  }
  PeImage image = std::move(parsed_image).value();
  IrEmitter emitter;
  const auto complete = [&](Result<EmittedIr> emitted) {
    if (!emitted) {
      return Result<LiftResult>::failure(std::move(emitted).error());
    }
    LiftResult result;
    result.raw_ir = std::move(emitted.value().text);
    auto optimized = emitter.optimize(std::move(emitted).value(), entry);
    if (!optimized) {
      return Result<LiftResult>::failure(std::move(optimized).error());
    }
    auto optimized_ir = std::move(optimized).value();
    result.optimized_ir = std::move(optimized_ir.ir);
    result.optimized_instructions = optimized_ir.instruction_count;
    result.recovery = std::move(optimized_ir.recovery);
    // Chosen here, not by the emitter, so the module metadata omits it.
    result.recovery.options.prefer_loops = options.prefer_loops;
    result.status = LiftStatus::Complete;
    result.termination = LiftTermination::Return;
    return Result<LiftResult>::success(std::move(result));
  };
  if (!options.dispatch_targets.empty()) {
    return complete(emitter.emitPaths(image, entry, limits, options, false));
  }

  Decoder decoder;
  std::vector<DecodedInstruction> instructions;
  std::vector<Va> pending{entry};
  std::unordered_set<std::uint64_t> visited;
  std::uint64_t decoded_bytes = 0;
  bool has_exit = false;

  while (!pending.empty()) {
    const Va current = pending.back();
    pending.pop_back();
    if (!visited.insert(current.value).second) {
      continue;
    }
    if (instructions.size() >= limits.max_instructions) {
      return Result<LiftResult>::failure(makeError(
          DiagnosticStage::LiftService, DiagnosticCode::LiftInstructionLimitExceeded, current,
          "reachable traversal reached the configured instruction limit"));
    }
    if (decoded_bytes >= limits.max_bytes) {
      return Result<LiftResult>::failure(makeError(
          DiagnosticStage::LiftService, DiagnosticCode::LiftByteLimitExceeded, current,
          "reachable traversal reached the configured byte limit"));
    }

    std::array<std::uint8_t, Decoder::maximumInstructionLength> decode_window{};
    std::size_t decode_window_size = 0;
    for (; decode_window_size < decode_window.size(); ++decode_window_size) {
      if (decode_window_size >
          std::numeric_limits<std::uint64_t>::max() - current.value) {
        break;
      }
      const Va byte_address{current.value + decode_window_size};
      auto checked_byte = image.readCodeVa(byte_address, 1);
      if (!checked_byte) {
        if (decode_window_size == 0) {
          return Result<LiftResult>::failure(std::move(checked_byte).error());
        }
        break;
      }
      decode_window[decode_window_size] = checked_byte.value().front();
    }

    auto decoded = decoder.decode(
        std::span<const std::uint8_t>(decode_window.data(), decode_window_size), current);
    if (!decoded) {
      if (std::none_of(instructions.begin(), instructions.end(),
                       [](const auto& previous) {
                         return previous.flow == FlowKind::Call;
                       })) {
        return Result<LiftResult>::failure(std::move(decoded).error());
      }
      // The direct graph assumes every CALL returns to its continuation;
      // obfuscated code often uses CALL as push+jump over undecodable bytes.
      // Path-sensitive lifting decodes only bytes its shadow-stack model
      // reaches, so any instruction it actually needs still fails closed.
      const LiftLimits remaining_limits{limits.max_instructions - instructions.size(),
                                        limits.max_bytes - decoded_bytes};
      return complete(emitter.emitPaths(image, entry, remaining_limits, options, true));
    }

    DecodedInstruction instruction = std::move(decoded).value();
    bool pushed_return = false;
    if (instruction.flow == FlowKind::Return) {
      pushed_return = std::any_of(
          instructions.begin(), instructions.end(), [](const auto& previous) {
            return previous.opcode == Opcode::Push;
          });
    } else if (instruction.opcode == Opcode::Push) {
      pushed_return = std::any_of(
          instructions.begin(), instructions.end(), [](const auto& previous) {
            return previous.flow == FlowKind::Return;
          });
    }
    if (instruction.flow == FlowKind::IndirectBranch ||
        instruction.flow == FlowKind::IndirectCall || pushed_return) {
      const std::uint64_t consumed_instructions = instructions.size() + 1;
      if (instruction.length > limits.max_bytes - decoded_bytes) {
        return Result<LiftResult>::failure(makeError(
            DiagnosticStage::LiftService, DiagnosticCode::LiftByteLimitExceeded, current,
            "reachable traversal reached the configured byte limit"));
      }
      const LiftLimits remaining_limits{
          limits.max_instructions - consumed_instructions,
          limits.max_bytes - decoded_bytes - instruction.length};
      return complete(emitter.emitPaths(image, entry, remaining_limits, options, true));
    }
    const std::uint8_t length = instruction.length;
    if (length > limits.max_bytes - decoded_bytes) {
      return Result<LiftResult>::failure(
          makeError(DiagnosticStage::LiftService, DiagnosticCode::LiftByteLimitExceeded, current,
                    "decoded instruction exceeds the configured byte limit"));
    }
    decoded_bytes += length;
    if (instruction.flow == FlowKind::Return ||
        instruction.flow == FlowKind::Interrupt || instruction.opcode == Opcode::Cli) {
      has_exit = true;
    } else {
      if (length == 0 ||
          current.value > std::numeric_limits<std::uint64_t>::max() - length) {
        return Result<LiftResult>::failure(makeError(
            DiagnosticStage::LiftService, DiagnosticCode::LiftAddressOverflow, current,
            "decoded instruction does not have a valid end address"));
      }
      if (instruction.flow == FlowKind::DirectBranch ||
          instruction.flow == FlowKind::ConditionalBranch ||
          instruction.flow == FlowKind::Call) {
        if (!instruction.target) {
          return Result<LiftResult>::failure(makeError(
              DiagnosticStage::LiftService, DiagnosticCode::IrInvalidInstruction, current,
              "relative branch has no decoded destination"));
        }
        pending.push_back(*instruction.target);
      }
      if (instruction.flow != FlowKind::DirectBranch) {
        pending.push_back(Va{current.value + length});
      }
    }
    instructions.push_back(std::move(instruction));
  }
  if (!has_exit) {
    return Result<LiftResult>::failure(makeError(
        DiagnosticStage::LiftService, DiagnosticCode::IrMissingReturn, entry,
        "reachable instruction graph contains no RET, interrupt, or privilege exit"));
  }

  // ADR 0013: specialize concrete loops first. Direct CALL graphs also permit
  // runtime joins so inner loops retain exact shadow-return contexts. Any path
  // failure still falls back to the already-complete guard-free direct graph.
  if (options.mode == LiftMode::Static) {
    const bool has_call = std::any_of(instructions.begin(), instructions.end(),
                                      [](const auto& instruction) {
                                        return instruction.flow == FlowKind::Call;
                                      });
    if (auto unrolled = emitter.emitPaths(image, entry, limits, options, has_call)) {
      const bool used_image_bytes = unrolled.value().used_image_bytes;
      auto specialized = complete(std::move(unrolled));
      // The direct graph is emitted without the image, so constant data that
      // specialization resolved, such as VM bytecode, would be read at runtime
      // and its interpreter would survive.
      if (!options.prefer_loops || !specialized || used_image_bytes) {
        return specialized;
      }
      auto looping = complete(emitter.emit(instructions, entry, options));
      if (looping && !hasUnresolvedExit(looping.value().recovery) &&
          looping.value().optimized_instructions <=
              specialized.value().optimized_instructions) {
        return looping;
      }
      return specialized;
    }
  }
  return complete(emitter.emit(instructions, entry, options));
}

} // namespace mergen::v2
