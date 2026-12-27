#include "mergen/v2/LiftService.hpp"

#include "mergen/v2/CpuStateAbi.hpp"
#include "mergen/v2/Decoder.hpp"
#include "mergen/v2/IrEmitter.hpp"
#include "mergen/v2/PeImage.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <limits>
#include <optional>
#include <span>
#include <unordered_set>
#include <utility>
#include <variant>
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

bool comesFrom(const RecoveryReport& report, const RecoveryEvent& event, FlowKind flow) {
  return std::any_of(report.instructions.begin(), report.instructions.end(),
                     [&](const auto& instruction) {
                       return instruction.address == event.source && instruction.flow == flow;
                     });
}

bool isUnresolvedJump(const RecoveryReport& report, const RecoveryEvent& event) {
  return event.kind == "handoff" &&
         event.exit_code == static_cast<std::uint32_t>(LiftExitCode::IndirectTargetPending) &&
         comesFrom(report, event, FlowKind::IndirectBranch);
}

bool hasUnresolvedJump(const RecoveryReport& report) {
  return std::any_of(report.events.begin(), report.events.end(), [&](const auto& event) {
    return isUnresolvedJump(report, event);
  });
}

JumpTargets jumpTargets(const RecoveryReport& report) {
  JumpTargets targets;
  for (const auto& event : report.events) {
    if (event.kind == "indirect_target" && event.target &&
        comesFrom(report, event, FlowKind::IndirectBranch)) {
      targets[event.source].push_back(*event.target);
    }
  }
  return targets;
}

// Following every path separately multiplies code. A result this many times the
// size of the guest code is worth a second lift that joins paths.
constexpr std::uint64_t kOversizedFactor = 32;

bool isOversized(std::uint64_t instructions, const RecoveryReport& report) {
  return instructions / kOversizedFactor > report.instructions.size();
}

// Recovery always keeps its exit for unmatched targets, so progress means a
// checked target at a jump that had stopped, not the absence of that exit, or
// much smaller code. It also trades exact target proofs for witnesses, so it
// must not lose a target. `instructions` is the size of the original lift.
bool improves(const LiftResult& retried, const RecoveryReport& original,
              std::uint64_t instructions) {
  const RecoveryReport& recovered = retried.recovery;
  const bool keeps_targets = std::all_of(
      original.events.begin(), original.events.end(), [&](const auto& known) {
        return known.kind != "indirect_target" || !known.target ||
               std::any_of(recovered.events.begin(), recovered.events.end(),
                           [&](const auto& event) {
                             return event.source == known.source &&
                                    event.kind == known.kind && event.target == known.target;
                           });
      });
  if (!keeps_targets) {
    return false;
  }
  if (isOversized(instructions, original) &&
      retried.optimized_instructions < instructions / 2) {
    return true;
  }
  return std::any_of(
      original.events.begin(), original.events.end(), [&](const auto& stopped) {
        return isUnresolvedJump(original, stopped) &&
               std::any_of(recovered.events.begin(), recovered.events.end(),
                           [&](const auto& event) {
                             return event.source == stopped.source &&
                                    event.kind == "indirect_target" && event.target &&
                                    event.evidence == RecoveryEvidence::RuntimeGuarded;
                           });
      });
}

bool exhausted(const Diagnostic& error) {
  return error.code == DiagnosticCode::LiftInstructionLimitExceeded ||
         error.code == DiagnosticCode::LiftByteLimitExceeded;
}

// The constant address an instruction writes, when it has one. The direct
// graph is decoded from file bytes and cannot follow writes to its own code.
std::optional<std::pair<std::uint64_t, unsigned>>
absoluteWrite(const DecodedInstruction& instruction) {
  switch (instruction.opcode) {
  case Opcode::Cmp:
  case Opcode::Test:
  case Opcode::Push:
  case Opcode::Bt:
  case Opcode::Mul:
  case Opcode::ImulWide:
  case Opcode::Div:
  case Opcode::Idiv:
  case Opcode::IndirectCall:
  case Opcode::IndirectJmp:
    return std::nullopt;
  default:
    break;
  }
  const auto* const memory = instruction.operands.empty()
                                 ? nullptr
                                 : std::get_if<MemoryOperand>(&instruction.operands[0]);
  if (memory == nullptr || memory->base || memory->index || memory->gs_relative) {
    return std::nullopt;
  }
  const std::uint64_t base =
      memory->rip_relative ? instruction.address.value + instruction.length : 0;
  return std::pair{base + static_cast<std::uint64_t>(memory->displacement),
                   static_cast<unsigned>(memory->width) / 8};
}

bool writesOwnCode(const std::vector<DecodedInstruction>& instructions) {
  std::vector<std::pair<std::uint64_t, unsigned>> writes;
  for (const auto& instruction : instructions) {
    if (const auto write = absoluteWrite(instruction)) {
      writes.push_back(*write);
    }
  }
  return !writes.empty() &&
         std::any_of(instructions.begin(), instructions.end(), [&](const auto& instruction) {
           return std::any_of(writes.begin(), writes.end(), [&](const auto& write) {
             return write.first - instruction.address.value < instruction.length ||
                    instruction.address.value - write.first < write.second;
           });
         });
}

PrivateMemory privateMemory(const PeImage& image, const LiftOptions& options) {
  const std::uint64_t base = image.imageBase().value;
  PrivateMemory memory;
  memory.stack = options.private_stack;
  for (const PeSection& section : image.sections()) {
    if (std::find(options.private_sections.begin(), options.private_sections.end(),
                  section.name) != options.private_sections.end()) {
      const std::uint64_t begin = base + section.virtual_address;
      memory.sections.emplace_back(
          begin, begin + (section.virtual_size != 0 ? section.virtual_size : section.raw_size));
    }
  }
  return memory;
}

// The reason private memory cannot be used, or empty.
std::string invalidPrivateMemory(const PeImage& image, const LiftOptions& options) {
  if (options.mode != LiftMode::Static || options.memory != MemoryModel::Flat ||
      options.host_calls) {
    return "private memory needs static mode and flat memory without host calls";
  }
  constexpr std::uint32_t kSectionWritable = 0x80000000u;
  for (const std::string& name : options.private_sections) {
    if (std::none_of(image.sections().begin(), image.sections().end(),
                     [&](const PeSection& section) {
                       return section.name == name &&
                              (section.characteristics & kSectionWritable) != 0;
                     })) {
      return "no writable section is named '" + name + "'";
    }
  }
  return {};
}

Result<LiftResult> liftImage(const PeImage& image, Va entry, const LiftLimits& limits,
                             const LiftOptions& options, const IrEmitter& emitter,
                             const OptimizePreview& abandon = {}) {
  const auto complete = [&](Result<EmittedIr> emitted) {
    if (!emitted) {
      return Result<LiftResult>::failure(std::move(emitted).error());
    }
    LiftResult result;
    result.raw_ir = std::move(emitted.value().text);
    emitted.value().private_memory = privateMemory(image, options);
    auto optimized = emitter.optimize(std::move(emitted).value(), entry, abandon);
    if (!optimized) {
      return Result<LiftResult>::failure(std::move(optimized).error());
    }
    auto optimized_ir = std::move(optimized).value();
    result.optimized_ir = std::move(optimized_ir.ir);
    result.optimized_instructions = optimized_ir.instruction_count;
    result.recovery = std::move(optimized_ir.recovery);
    // Not part of the module metadata, so set here for the report.
    result.recovery.options.prefer_loops = options.prefer_loops;
    result.recovery.options.stack_outside_image = options.stack_outside_image;
    result.recovery.options.private_sections = options.private_sections;
    result.recovery.options.private_stack = options.private_stack;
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
  // Set when path-sensitive lifting should come first, usually because the
  // graph holds both a PUSH and a RET: the RET may transfer to a pushed target.
  std::optional<LiftLimits> pushed_return_limits;
  const auto reaches = [&instructions](auto&& matches) {
    return std::any_of(instructions.begin(), instructions.end(), matches);
  };
  // The direct graph assumes that every CALL returns, that both branch
  // directions are possible and that DIV can succeed. Obfuscated code puts
  // junk where that is false. Path-sensitive lifting decodes only what it
  // reaches, so any instruction it actually needs still fails closed.
  const auto unreadable = [&](Diagnostic error) {
    if (pushed_return_limits) {
      return complete(emitter.emitPaths(image, entry, *pushed_return_limits, options, true));
    }
    const LiftLimits remaining{limits.max_instructions - instructions.size(),
                               limits.max_bytes - decoded_bytes};
    if (reaches([](const auto& previous) { return previous.flow == FlowKind::Call; })) {
      return complete(emitter.emitPaths(image, entry, remaining, options, true));
    }
    if (reaches([](const auto& previous) {
          return previous.flow == FlowKind::ConditionalBranch ||
                 previous.opcode == Opcode::Div || previous.opcode == Opcode::Idiv;
        })) {
      return complete(emitter.emitPaths(image, entry, remaining, options, true));
    }
    return Result<LiftResult>::failure(std::move(error));
  };

  while (!pending.empty()) {
    const Va current = pending.back();
    pending.pop_back();
    if (!visited.insert(current.value).second) {
      continue;
    }
    if (pushed_return_limits && (instructions.size() >= limits.max_instructions ||
                                 decoded_bytes >= limits.max_bytes)) {
      return complete(emitter.emitPaths(image, entry, *pushed_return_limits, options, true));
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
          return unreadable(std::move(checked_byte).error());
        }
        break;
      }
      decode_window[decode_window_size] = checked_byte.value().front();
    }

    auto decoded = decoder.decode(
        std::span<const std::uint8_t>(decode_window.data(), decode_window_size), current);
    if (!decoded) {
      return unreadable(std::move(decoded).error());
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
    const bool indirect = instruction.flow == FlowKind::IndirectBranch ||
                          instruction.flow == FlowKind::IndirectCall;
    if (indirect && pushed_return_limits) {
      return complete(emitter.emitPaths(image, entry, *pushed_return_limits, options, true));
    }
    if (indirect || (pushed_return && !pushed_return_limits)) {
      const std::uint64_t consumed_instructions = instructions.size() + 1;
      if (instruction.length > limits.max_bytes - decoded_bytes) {
        return Result<LiftResult>::failure(makeError(
            DiagnosticStage::LiftService, DiagnosticCode::LiftByteLimitExceeded, current,
            "reachable traversal reached the configured byte limit"));
      }
      const LiftLimits remaining_limits{
          limits.max_instructions - consumed_instructions,
          limits.max_bytes - decoded_bytes - instruction.length};
      if (indirect || options.recover_dispatch) {
        return complete(emitter.emitPaths(image, entry, remaining_limits, options, true));
      }
      pushed_return_limits = remaining_limits;
    }
    const std::uint8_t length = instruction.length;
    if (length > limits.max_bytes - decoded_bytes && pushed_return_limits) {
      return complete(emitter.emitPaths(image, entry, *pushed_return_limits, options, true));
    }
    if (length > limits.max_bytes - decoded_bytes) {
      return Result<LiftResult>::failure(
          makeError(DiagnosticStage::LiftService, DiagnosticCode::LiftByteLimitExceeded, current,
                    "decoded instruction exceeds the configured byte limit"));
    }
    decoded_bytes += length;
    if (instruction.flow == FlowKind::Return ||
        instruction.flow == FlowKind::Interrupt || instruction.opcode == Opcode::Cli ||
        instruction.opcode == Opcode::Ud2) {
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
  if (!pushed_return_limits &&
      reaches([&](const auto& call) {
        return call.flow == FlowKind::Call && reaches([&](const auto& next) {
                 return next.opcode == Opcode::Ud2 &&
                        next.address.value == call.address.value + call.length;
               });
      })) {
    // UD2 after a CALL marks a callee that never returns there: a noreturn
    // function, or CALL used as push+jump. Follow what the callee does.
    pushed_return_limits = limits;
  }
  if (writesOwnCode(instructions)) {
    return complete(emitter.emitPaths(image, entry, pushed_return_limits.value_or(limits),
                                      options, true));
  }
  if (pushed_return_limits) {
    auto paths = emitter.emitPaths(image, entry, *pushed_return_limits, options, true);
    if (paths || !exhausted(paths.error()) || !has_exit) {
      return complete(std::move(paths));
    }
    // Too many paths, typically an ordinary function that saves a register.
    // The complete direct graph stays exact: each RET either returns to its
    // caller's continuation or stops for the host before executing.
    if (auto direct = emitter.emit(instructions, entry, options)) {
      return complete(std::move(direct));
    }
    return complete(std::move(paths));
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
  auto direct = emitter.emit(instructions, entry, options);
  if (!direct && options.mode == LiftMode::Guarded &&
      direct.error().code == DiagnosticCode::IrInvalidInstruction) {
    // Overlapping instructions: one of them may be junk no path executes.
    return unreadable(std::move(direct).error());
  }
  return complete(std::move(direct));
}

} // namespace

Result<LiftResult> LiftService::lift(LiftRequest request) const {
  const auto image = PeImage::parse(std::move(request.image));
  if (!image) {
    return Result<LiftResult>::failure(image.error());
  }
  request.options.private_stack |= !request.options.private_sections.empty();
  if (request.options.private_stack) {
    if (std::string reason = invalidPrivateMemory(image.value(), request.options);
        !reason.empty()) {
      return Result<LiftResult>::failure(
          makeError(DiagnosticStage::LiftService, DiagnosticCode::LiftInvalidOptions,
                    request.entry, std::move(reason)));
    }
    request.options.stack_outside_image = true;
  }
  const LiftOptions& options = request.options;
  if (options.mode != LiftMode::Guarded || options.recover_dispatch ||
      !options.retry_recovery || !options.dispatch_targets.empty()) {
    return liftImage(image.value(), request.entry, request.limits, options, IrEmitter{});
  }
  LiftOptions recovering = options;
  recovering.recover_dispatch = true;
  // ADR 0009: a jump table behind a runtime join, or paths that multiplied. A
  // wrong candidate can fail the retry, so the first lift stands unless recovery
  // gets further or produces much less code. The retry runs as soon as either
  // reason is certain, so a superseded lift is not optimized to the end.
  std::optional<Result<LiftResult>> retried;
  const auto superseded = [&](const RecoveryReport& first, std::uint64_t instructions) {
    const bool unresolved = hasUnresolvedJump(first);
    if (!unresolved && !isOversized(instructions, first)) {
      return false;
    }
    if (!retried) {
      LiftLimits limits = request.limits;
      if (!unresolved) {
        // Only size is at stake, and a larger budget would allow the same growth.
        limits.max_instructions = std::min<std::uint64_t>(
            limits.max_instructions, kOversizedFactor * first.instructions.size());
      }
      retried = liftImage(image.value(), request.entry, limits, recovering,
                          IrEmitter{jumpTargets(first), true});
    }
    return *retried && improves(retried->value(), first, instructions);
  };
  bool abandoned = false;
  auto result = liftImage(image.value(), request.entry, request.limits, options, IrEmitter{},
                          [&](const RecoveryReport& first, std::uint64_t instructions) {
                            abandoned = superseded(first, instructions);
                            return abandoned;
                          });
  if (abandoned) {
    return std::move(*retried);
  }
  if (!result) {
    if (!exhausted(result.error())) {
      return result;
    }
    // No lift to compare with: any complete one is better than the refusal.
    auto recovered = liftImage(image.value(), request.entry, request.limits, recovering,
                               IrEmitter{{}, true});
    return recovered ? std::move(recovered) : std::move(result);
  }
  if (superseded(result.value().recovery, result.value().optimized_instructions)) {
    return std::move(*retried);
  }
  return result;
}

} // namespace mergen::v2
