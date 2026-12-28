#include "mergen/v2/CpuStateAbi.hpp"
#include "mergen/v2/LiftService.hpp"

#include "support/PeFixtureBuilder.hpp"
#include "support/TestSupport.hpp"

#include <algorithm>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace {

using mergen::v2::DiagnosticCode;
using mergen::v2::DiagnosticStage;
using mergen::v2::LiftRequest;
using mergen::v2::LiftService;
using mergen::v2::LiftStatus;
using mergen::v2::LiftTermination;
using mergen::v2::Va;
using namespace mergen::v2::tests::support;

bool testValidLift() {
  const std::vector<std::uint8_t> code = {
      0xb8, 0x07, 0x00, 0x00, 0x00, // mov eax, 7
      0x05, 0x05, 0x00, 0x00, 0x00, // add eax, 5
      0xc3,                         // ret
  };

  LiftService service;
  auto lifted = service.lift(LiftRequest{makePe(code), Va{kEntryVa}});
  if (!expect(static_cast<bool>(lifted), "supported linear function lifts")) {
    return false;
  }

  bool ok = true;
  ok &= expect(lifted.value().diagnostics.empty(),
               "successful lift has no diagnostics");
  ok &= expect(lifted.value().raw_ir.find("define i32 @lifted(ptr %state, ptr %memory)") !=
                   std::string::npos,
               "lifted IR uses the versioned CPU-state ABI");
  ok &= expect(lifted.value().status == LiftStatus::Complete,
               "successful lift reports complete status");
  ok &= expect(lifted.value().termination == LiftTermination::Return,
               "successful lift reports RET termination");
  return ok;
}

bool testRejectedImagesAndVirtualOnlyEntry() {
  LiftService service;
  bool ok = true;

  auto malformed = service.lift(
      LiftRequest{std::vector<std::uint8_t>{0x4d, 0x5a}, Va{kEntryVa}});
  ok &= expect(!malformed, "truncated PE image is rejected");
  if (!malformed) {
    ok &= expectDiagnostic(malformed.error(), DiagnosticStage::PeLoader,
                           DiagnosticCode::PeDosHeaderTruncated, Va{},
                           "truncated PE image");
  }

  auto wrong_machine =
      service.lift(LiftRequest{makePe({0xc3}, 0x014c), Va{kEntryVa}});
  ok &= expect(!wrong_machine, "non-AMD64 PE image is rejected");
  if (!wrong_machine) {
    ok &= expectDiagnostic(wrong_machine.error(), DiagnosticStage::PeLoader,
                           DiagnosticCode::PeUnsupportedMachine, Va{},
                           "non-AMD64 PE image");
  }

  constexpr std::uint64_t virtual_only_va = kEntryVa + kSectionRawSize;
  auto virtual_only = service.lift(
      LiftRequest{makePe({0xc3}, kAmd64Machine, kSectionRawSize + 0x100),
                  Va{virtual_only_va}});
  ok &= expect(!virtual_only, "virtual-only section entry is rejected");
  if (!virtual_only) {
    ok &= expectDiagnostic(virtual_only.error(), DiagnosticStage::PeLoader,
                           DiagnosticCode::PeVaNotFileBacked, Va{virtual_only_va},
                           "virtual-only section entry");
  }

  return ok;
}

bool testUnsupportedOpcodeDiagnostic() {
  LiftService service;
  auto lifted = service.lift(LiftRequest{makePe({0xf4}), Va{kEntryVa}});
  if (!expect(!lifted, "unsupported opcode fails closed")) {
    return false;
  }

  bool ok = expectDiagnostic(lifted.error(), DiagnosticStage::Decoder,
                             DiagnosticCode::DecodeUnsupportedOpcode, Va{kEntryVa},
                             "unsupported opcode");
  ok &= expect(mergen::v2::stageName(lifted.error().stage) == "decode",
               "unsupported opcode diagnostic has a typed stage name");
  ok &= expect(mergen::v2::codeName(lifted.error().code) ==
                   "decode.unsupported_opcode",
               "unsupported opcode diagnostic has a typed code name");
  return ok;
}

bool testConfiguredLimitsFailClosed() {
  LiftService service;
  bool ok = true;

  LiftRequest instruction_limited{makePe({0x90, 0xc3}), Va{kEntryVa}};
  instruction_limited.limits.max_instructions = 1;
  auto instruction_result = service.lift(std::move(instruction_limited));
  ok &= expect(!instruction_result, "instruction limit fails closed");
  if (!instruction_result) {
    ok &= expectDiagnostic(instruction_result.error(),
                           DiagnosticStage::LiftService,
                           DiagnosticCode::LiftInstructionLimitExceeded,
                           Va{kEntryVa + 1}, "instruction limit");
  }

  LiftRequest byte_limited{
      makePe({0xb8, 0x07, 0x00, 0x00, 0x00, 0xc3}), Va{kEntryVa}};
  byte_limited.limits.max_bytes = 4;
  auto byte_result = service.lift(std::move(byte_limited));
  ok &= expect(!byte_result, "byte limit fails closed");
  if (!byte_result) {
    ok &= expectDiagnostic(byte_result.error(), DiagnosticStage::LiftService,
                           DiagnosticCode::LiftByteLimitExceeded, Va{kEntryVa},
                           "byte limit");
  }

  return ok;
}

bool testReachableControlFlow() {
  LiftService service;
  bool ok = true;

  // A direct branch skips an unsupported byte; unreachable code is not decoded.
  auto skipped = service.lift(LiftRequest{makePe({0xeb, 0x01, 0xf4, 0xc3}), Va{kEntryVa}});
  ok &= expect(static_cast<bool>(skipped), "unreachable invalid byte does not block a lift");
  // The return at the direct callee is not the outer function terminator.
  auto called = service.lift(LiftRequest{
      makePe({0xe8, 0x02, 0, 0, 0, 0xeb, 0x03, 0x90, 0xc3, 0xf4, 0xc3}),
      Va{kEntryVa}});
  ok &= expect(static_cast<bool>(called),
               "reachable direct callee and its continuation both lift");

  // Both sides of a conditional branch must be valid before publishing IR.
  auto reachable = service.lift(LiftRequest{makePe({0x74, 0x01, 0xc3, 0xf4}), Va{kEntryVa}});
  ok &= expect(!reachable, "unsupported reachable branch target fails closed");
  if (!reachable) {
    ok &= expectDiagnostic(reachable.error(), DiagnosticStage::Decoder,
                           DiagnosticCode::DecodeUnsupportedOpcode, Va{kEntryVa + 3},
                           "reachable invalid opcode");
  }

  auto no_return = service.lift(LiftRequest{makePe({0xeb, 0xfe}), Va{kEntryVa}});
  ok &= expect(!no_return, "non-returning reachable cycle fails closed");
  if (!no_return) {
    ok &= expectDiagnostic(no_return.error(), DiagnosticStage::LiftService,
                           DiagnosticCode::IrMissingReturn, Va{kEntryVa},
                           "graph without RET");
  }
  return ok;
}

bool testCallContinuationReachability() {
  LiftService service;
  bool ok = true;
  for (const auto mode : {mergen::v2::LiftMode::Guarded,
                          mergen::v2::LiftMode::Static}) {
    // CALL pushes +5; POP discards that continuation, then INT3 hands off.
    // The unsupported byte at +5 is never executed.
    LiftRequest skipped{makePe({0xe8, 0x01, 0, 0, 0, 0xf4, 0x58, 0xcc}),
                        Va{kEntryVa}};
    skipped.options.mode = mode;
    auto lifted = service.lift(std::move(skipped));
    ok &= expect(static_cast<bool>(lifted),
                 "discarded CALL continuation does not block path lifting");

    // A normal callee RET really reaches the unsupported continuation.
    LiftRequest returned{makePe({0xe8, 0x01, 0, 0, 0, 0xf4, 0xc3}),
                         Va{kEntryVa}};
    returned.options.mode = mode;
    auto rejected = service.lift(std::move(returned));
    ok &= expect(!rejected, "executed CALL continuation still fails closed");
    if (!rejected) {
      ok &= expectDiagnostic(rejected.error(), DiagnosticStage::Decoder,
                             DiagnosticCode::DecodeUnsupportedOpcode,
                             Va{kEntryVa + 5}, "executed CALL continuation");
    }

    LiftRequest limited{makePe({0xe8, 0x01, 0, 0, 0, 0xf4, 0x58, 0xcc}),
                        Va{kEntryVa}};
    limited.options.mode = mode;
    // The direct CALL consumes one visit before the three-visit path retry.
    limited.limits.max_instructions = 3;
    auto exhausted = service.lift(std::move(limited));
    ok &= expect(!exhausted, "CALL fallback preserves the instruction budget");
    if (!exhausted) {
      ok &= expect(exhausted.error().code ==
                       DiagnosticCode::LiftInstructionLimitExceeded,
                   "CALL fallback fails for budget exhaustion, not decoding");
    }

    LiftRequest enough{makePe({0xe8, 0x01, 0, 0, 0, 0xf4, 0x58, 0xcc}),
                       Va{kEntryVa}};
    enough.options.mode = mode;
    enough.limits.max_instructions = 4;
    ok &= expect(static_cast<bool>(service.lift(std::move(enough))),
                 "CALL fallback succeeds at its exact instruction budget");
  }
  return ok;
}

bool testTerminalCli() {
  LiftService service;
  bool ok = true;
  for (const auto mode : {mergen::v2::LiftMode::Guarded,
                          mergen::v2::LiftMode::Static}) {
    for (const bool branch : {false, true}) {
      // CLI faults before PUSH RCX and invalid 8F /3 can be reached.
      const std::vector<std::uint8_t> code =
          branch ? std::vector<std::uint8_t>{0xeb, 0, 0xfa, 0x51, 0x8f, 0xd8}
                 : std::vector<std::uint8_t>{0xfa, 0x51, 0x8f, 0xd8};
      LiftRequest request{makePe(code), Va{kEntryVa}};
      request.options.mode = mode;
      request.limits.max_instructions = branch ? 2 : 1;
      request.limits.max_bytes = branch ? 3 : 1;
      auto lifted = service.lift(std::move(request));
      ok &= expect(static_cast<bool>(lifted),
                   "CLI terminates linear and direct graphs within exact budgets");
      if (lifted) {
        ok &= expect(lifted.value().status == LiftStatus::Complete &&
                         lifted.value().diagnostics.empty(),
                     "terminal CLI completes without decoding its invalid tail");
      }
    }

    LiftRequest bypass{makePe({0x74, 0x02, 0xfa, 0x51, 0x8f, 0xd8}),
                       Va{kEntryVa}};
    bypass.options.mode = mode;
    auto rejected = service.lift(std::move(bypass));
    ok &= expect(!rejected, "independent branch bypassing CLI still fails closed");
    if (!rejected) {
      ok &= expectDiagnostic(rejected.error(), DiagnosticStage::Decoder,
                             DiagnosticCode::DecodeUnsupportedOpcode, Va{kEntryVa + 4},
                             "reachable invalid 8F /3 after CLI");
    }
  }
  return ok;
}

bool testTerminalInterruptHandoffs() {
  LiftService service;
  bool ok = true;
  for (const auto mode : {mergen::v2::LiftMode::Guarded,
                          mergen::v2::LiftMode::Static}) {
    for (const auto& interrupt : std::vector<std::vector<std::uint8_t>>{
             {0xcc}, {0xcd, 0x29}}) {
      std::vector<std::uint8_t> code = {0xb8, 0x2a, 0, 0, 0};
      code.insert(code.end(), interrupt.begin(), interrupt.end());
      code.push_back(0xf4); // Unreachable unsupported tail must not be decoded.
      LiftRequest request{makePe(code), Va{kEntryVa}};
      request.options.mode = mode;
      request.limits.max_instructions = 2;
      request.limits.max_bytes = 5 + interrupt.size();
      auto lifted = service.lift(std::move(request));
      if (!expect(static_cast<bool>(lifted),
                  "interrupt terminates without RET or successor exploration")) {
        ok = false;
        continue;
      }
      ok &= expect(lifted.value().status == LiftStatus::Complete &&
                       lifted.value().diagnostics.empty(),
                   "terminal interrupt completes within exact traversal budgets");

      // Put the entire interrupt at the last file-backed bytes: no RET or
      // fallthrough byte exists for either supported encoding.
      std::vector<std::uint8_t> ending(kSectionRawSize - interrupt.size(), 0xf4);
      const Va interrupt_va{kEntryVa + ending.size()};
      ending.insert(ending.end(), interrupt.begin(), interrupt.end());
      LiftRequest at_end{makePe(ending), interrupt_va};
      at_end.options.mode = mode;
      at_end.limits.max_instructions = 1;
      at_end.limits.max_bytes = interrupt.size();
      auto terminal = service.lift(std::move(at_end));
      ok &= expect(static_cast<bool>(terminal),
                   "image ending exactly at an interrupt lifts without RET");
      if (terminal) {
        ok &= expect(terminal.value().status == LiftStatus::Complete &&
                         terminal.value().diagnostics.empty(),
                     "file-boundary interrupt completes within one instruction");
      }
    }
  }

  LiftRequest branch_request{
      makePe({0x74, 0x01, 0xcc, 0xcd, 0x29, 0xf4}), Va{kEntryVa}};
  branch_request.limits.max_instructions = 3;
  branch_request.limits.max_bytes = 5;
  auto branched = service.lift(std::move(branch_request));
  ok &= expect(static_cast<bool>(branched),
               "both conditional successors may terminate at interrupt handoffs");
  if (branched) {
    ok &= expect(branched.value().status == LiftStatus::Complete &&
                     branched.value().diagnostics.empty(),
                 "conditional interrupt exits complete within exact traversal budgets");
  }
  return ok;
}

bool testRecoveryReportContract() {
  LiftService service;
  bool ok = true;
  for (const auto mode : {mergen::v2::LiftMode::Guarded,
                          mergen::v2::LiftMode::Static}) {
    LiftRequest request{makePe({0x90, 0xb8, 0x2a, 0, 0, 0, 0xc3}), Va{kEntryVa}};
    request.options.mode = mode;
    request.options.memory = mergen::v2::MemoryModel::Flat;
    request.options.host_calls = true;
    request.options.recover_dispatch = true;
    request.options.live = {1, true, false, false, false};
    const auto options = request.options;
    auto lifted = service.lift(std::move(request));
    if (!expect(static_cast<bool>(lifted), "report fixture lifts in both modes")) {
      ok = false;
      continue;
    }
    const auto& report = lifted.value().recovery;
    ok &= expect(report.entry == Va{kEntryVa} &&
                     report.options.mode == options.mode &&
                     report.options.memory == options.memory &&
                     report.options.host_calls == options.host_calls &&
                     report.options.recover_dispatch == options.recover_dispatch &&
                     report.options.live.gprs == options.live.gprs &&
                     report.options.live.rip == options.live.rip &&
                     report.options.live.rflags == options.live.rflags &&
                     report.options.live.xmm == options.live.xmm &&
                     report.options.live.mxcsr == options.live.mxcsr,
                 "typed recovery retains entry and actual lift options");
    if (!expect(report.instructions.size() == 3,
                "guest catalogue includes the emitted NOP, MOV, and RET")) {
      ok = false;
      continue;
    }
    ok &= expect(report.instructions[0].address == Va{kEntryVa} &&
                     report.instructions[0].length == 1 &&
                     report.instructions[0].flow == mergen::v2::FlowKind::Fallthrough &&
                     report.instructions[1].address == Va{kEntryVa + 1} &&
                     report.instructions[1].length == 5 &&
                     report.instructions[1].flow == mergen::v2::FlowKind::Fallthrough &&
                     report.instructions[2].address == Va{kEntryVa + 6} &&
                     report.instructions[2].length == 1 &&
                     report.instructions[2].flow == mergen::v2::FlowKind::Return,
                 "guest catalogue preserves decoded boundaries in address order");
    for (const auto& instruction : report.instructions) {
      const auto sorted_unique = [](const std::vector<std::string>& blocks) {
        return std::is_sorted(blocks.begin(), blocks.end()) &&
               std::adjacent_find(blocks.begin(), blocks.end()) == blocks.end();
      };
      ok &= expect(sorted_unique(instruction.raw_blocks) &&
                       sorted_unique(instruction.optimized_blocks),
                   "raw and surviving O2 block attribution is sorted and unique");
    }
    ok &= expect(std::any_of(report.events.begin(), report.events.end(),
                            [](const mergen::v2::RecoveryEvent& event) {
                              return event.source == Va{kEntryVa + 6} &&
                                     event.kind == "handoff" &&
                                     event.evidence == mergen::v2::RecoveryEvidence::Unknown &&
                                     !event.target && event.exit_code == 1;
                            }),
                 "root RET report describes an unknown pending handoff, not execution");
  }
  return ok;
}

// A store that may overwrite a saved jump target makes Guarded retry with
// recovery. A recovery that fails must leave the first result in place.
bool testGuardedRecoveryRetry() {
  std::vector<std::uint8_t> code = {
      0x48, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, // mov rax, handler
      0x50,                               // push rax
      0x48, 0x89, 0x0a,                   // mov [rdx], rcx
      0x58,                               // pop rax
      0xff, 0xe0,                         // jmp rax
      0xb8, 0x2a, 0, 0, 0,                // handler: mov eax, 42
      0xc3,                               // ret
  };
  constexpr std::size_t handler = 17;
  for (unsigned byte = 0; byte < 8; ++byte) {
    code[2 + byte] = static_cast<std::uint8_t>((kEntryVa + handler) >> (8 * byte));
  }
  LiftService service;
  const auto lift = [&](bool recover_dispatch) {
    LiftRequest request{makePe(code), Va{kEntryVa}};
    request.options.recover_dispatch = recover_dispatch;
    return service.lift(request);
  };
  const auto automatic = lift(false);
  const auto explicit_recovery = lift(true);
  bool ok = expect(automatic && explicit_recovery &&
                       automatic.value().recovery.options.recover_dispatch &&
                       automatic.value().optimized_ir == explicit_recovery.value().optimized_ir,
                   "guarded lift retries an unresolved jump with recovery");
  code[handler] = 0x06; // not an instruction in 64-bit mode
  const auto original = lift(false);
  ok &= expect(!lift(true), "recovery fails on a junk jump target");
  ok &= expect(original && !original.value().recovery.options.recover_dispatch,
               "a failed recovery retry keeps the original lift");
  return ok;
}

// Requested recovery may execute a root RET whose target it has seen and exit
// with code 10. The automatic retry has to stop before it, with code 1.
bool testGuardedRetryKeepsRootReturn() {
  using mergen::v2::LiftExitCode;
  constexpr std::size_t handler = 17;
  constexpr std::size_t root_ret = handler + 14;
  std::vector<std::uint8_t> code;
  const auto push = [&](std::size_t offset) {
    code.insert(code.end(), {0x48, 0xb8}); // mov rax, target
    for (unsigned byte = 0; byte < 8; ++byte) {
      code.push_back(static_cast<std::uint8_t>((kEntryVa + offset) >> (8 * byte)));
    }
    code.insert(code.end(), {0x50, 0x48, 0x89, 0x0a}); // push rax; mov [rdx], rcx
  };
  push(handler);
  code.insert(code.end(), {0x58, 0xff, 0xe0}); // pop rax; jmp rax
  push(root_ret + 1);
  code.push_back(0xc3);                                 // ret
  code.insert(code.end(), {0xb8, 0x2a, 0, 0, 0, 0xc3}); // mov eax, 42; ret
  bool ok = true;
  for (const bool host_calls : {false, true}) {
    for (const bool recover_dispatch : {false, true}) {
      LiftRequest request{makePe(code), Va{kEntryVa}};
      request.options.recover_dispatch = recover_dispatch;
      request.options.host_calls = host_calls;
      const auto lifted = LiftService{}.lift(std::move(request));
      if (!expect(lifted && lifted.value().recovery.options.recover_dispatch,
                  "recovery resolves the jump before the root RET")) {
        return false;
      }
      bool stops = false;
      bool routed = false;
      for (const auto& event : lifted.value().recovery.events) {
        if (event.source == Va{kEntryVa + root_ret}) {
          stops |= event.exit_code == static_cast<std::uint32_t>(LiftExitCode::ReturnPending);
          routed |= event.kind == "host_call" || event.kind == "return_target" ||
                    event.exit_code ==
                        static_cast<std::uint32_t>(LiftExitCode::ReturnTargetPending);
        }
      }
      ok &= expect(routed == recover_dispatch && stops != recover_dispatch,
                   "only requested recovery executes a root RET");
    }
  }
  return ok;
}

// stack_outside_image keeps known stack values across image stores and the
// reverse, but not across stores to addresses it says nothing about.
bool testStackOutsideImage() {
  using mergen::v2::LiftExitCode;
  constexpr std::size_t handler = 0x80;
  constexpr std::uint32_t slot = 0x100;
  const auto code = [](std::vector<std::uint8_t> middle) {
    std::vector<std::uint8_t> bytes = {0x48, 0xb8}; // mov rax, handler
    for (unsigned byte = 0; byte < 8; ++byte) {
      bytes.push_back(static_cast<std::uint8_t>((kEntryVa + handler) >> (8 * byte)));
    }
    bytes.insert(bytes.end(), middle.begin(), middle.end());
    bytes.insert(bytes.end(), {0xff, 0xe0}); // jmp rax
    bytes.resize(handler, 0xcc);
    bytes.insert(bytes.end(), {0xb8, 0x2a, 0, 0, 0, 0xc3}); // mov eax, 42; ret
    return bytes;
  };
  // RIP-relative displacement from the end of an instruction at `end`.
  const auto rel = [](std::size_t end) { return static_cast<std::uint8_t>(slot - end); };
  struct Case {
    const char* name;
    std::vector<std::uint8_t> code;
    bool resolved;
  };
  const Case cases[] = {
      // push rax; mov [rip+slot], ecx; pop rax
      {"stack value survives an image store",
       code({0x50, 0x89, 0x0d, rel(17), 0, 0, 0, 0x58}), true},
      // mov [rip+slot], rax; push rcx; mov rax, [rip+slot]; pop rcx
      {"image value survives a stack store",
       code({0x48, 0x89, 0x05, rel(17), 0, 0, 0, 0x51,
             0x48, 0x8b, 0x05, rel(25), 0, 0, 0, 0x59}), true},
      // push rax; mov [rdx], ecx; pop rax
      {"store through an unknown pointer", code({0x50, 0x89, 0x0a, 0x58}), false},
      // push rax; mov [0x1000], ecx; pop rax
      {"absolute store outside the image",
       code({0x50, 0x89, 0x0c, 0x25, 0, 0x10, 0, 0, 0x58}), false},
      // lea rcx, [rsp-0x218]; and rcx, -16; add rcx, 0x140; lea rdx, [rsp-8];
      // cmp rdx, rcx; ja next; jmp rcx; next:
      {"check against an aligned stack address",
       code({0x48, 0x8d, 0x8c, 0x24, 0xe8, 0xfd, 0xff, 0xff, 0x48, 0x83, 0xe1, 0xf0,
             0x48, 0x81, 0xc1, 0x40, 0x01, 0, 0, 0x48, 0x8d, 0x54, 0x24, 0xf8,
             0x48, 0x39, 0xca, 0x77, 0x02, 0xff, 0xe1}), true},
      // The same with 0x210 added: equal when the entry RSP is aligned.
      {"check that depends on the alignment",
       code({0x48, 0x8d, 0x8c, 0x24, 0xe8, 0xfd, 0xff, 0xff, 0x48, 0x83, 0xe1, 0xf0,
             0x48, 0x81, 0xc1, 0x10, 0x02, 0, 0, 0x48, 0x8d, 0x54, 0x24, 0xf8,
             0x48, 0x39, 0xca, 0x77, 0x02, 0xff, 0xe1}), false},
      // lea rcx, [rsp-0x20000]; lea rdx, [rsp-8]; cmp rdx, rcx; ja next; jmp rcx; next:
      {"check against an address that could wrap",
       code({0x48, 0x8d, 0x8c, 0x24, 0, 0, 0xfe, 0xff, 0x48, 0x8d, 0x54, 0x24, 0xf8,
             0x48, 0x39, 0xca, 0x77, 0x02, 0xff, 0xe1}), false},
  };
  bool ok = true;
  for (const Case& test : cases) {
    for (const bool enabled : {false, true}) {
      LiftRequest request{makePe(test.code), Va{kEntryVa}};
      request.options.mode = mergen::v2::LiftMode::Static;
      request.options.stack_outside_image = enabled;
      const auto lifted = LiftService{}.lift(std::move(request));
      if (!expect(static_cast<bool>(lifted), test.name)) {
        return false;
      }
      const auto& recovery = lifted.value().recovery;
      const bool unresolved = std::any_of(
          recovery.events.begin(), recovery.events.end(), [](const auto& event) {
            return event.exit_code ==
                   static_cast<std::uint32_t>(LiftExitCode::IndirectTargetPending);
          });
      ok &= expect(unresolved != (enabled && test.resolved),
                   std::string(test.name) + (enabled ? " with" : " without") +
                       " stack_outside_image");
      ok &= expect(recovery.options.stack_outside_image == enabled,
                   "the recovery report records stack_outside_image");
    }
  }
  return ok;
}

// Handler addresses that a protector hides behind flags, masks and junk.
bool testHiddenJumpTargets() {
  using mergen::v2::LiftExitCode;
  constexpr std::size_t handler = 0x80;
  // mov rax, handler; `middle`; jmp rax. Both handlers are mov eax, 42; ret.
  const auto code = [](const std::vector<std::uint8_t>& middle) {
    std::vector<std::uint8_t> bytes = {0x48, 0xb8};
    for (unsigned byte = 0; byte < 8; ++byte) {
      bytes.push_back(static_cast<std::uint8_t>((kEntryVa + handler) >> (8 * byte)));
    }
    bytes.insert(bytes.end(), middle.begin(), middle.end());
    bytes.insert(bytes.end(), {0xff, 0xe0});
    for (const std::size_t start : {handler, handler + 0x40}) {
      bytes.resize(start, 0xcc);
      bytes.insert(bytes.end(), {0xb8, 0x2a, 0, 0, 0, 0xc3});
    }
    return bytes;
  };
  // Adds rcx & `mask` to the handler, through more NOTs than value sets follow.
  const auto masked = [&](std::uint8_t mask) {
    std::vector<std::uint8_t> middle = {0x83, 0xe1, mask}; // and ecx, mask
    for (unsigned count = 0; count < 20; ++count) {
      middle.insert(middle.end(), {0x48, 0xf7, 0xd1}); // not rcx
    }
    middle.insert(middle.end(), {0x48, 0x01, 0xc8}); // add rax, rcx
    return code(middle);
  };
  struct Case {
    const char* name;
    std::vector<std::uint8_t> code;
    std::vector<std::uint64_t> targets; // Empty if the jump stays unresolved.
  };
  const Case cases[] = {
      // stc; cmovae rax, rdx
      {"move whose condition is known", code({0xf9, 0x48, 0x0f, 0x43, 0xc2}),
       {kEntryVa + handler}},
      // push rax; mov rcx, rsp; xor rcx, 0; xor eax, eax; mov rax, [rcx]; pop rdx
      {"stack address changed by XOR 0",
       code({0x50, 0x48, 0x89, 0xe1, 0x48, 0x83, 0xf1, 0x00, 0x31, 0xc0, 0x48, 0x8b, 0x01,
             0x5a}),
       {kEntryVa + handler}},
      {"one bit chooses the target", masked(0x40), {kEntryVa + handler, kEntryVa + handler + 0x40}},
      {"two bits choose the target", masked(0x60), {}},
  };
  bool ok = true;
  for (const Case& test : cases) {
    LiftRequest request{makePe(test.code), Va{kEntryVa}};
    request.options.mode = mergen::v2::LiftMode::Static;
    request.options.stack_outside_image = true;
    const auto lifted = LiftService{}.lift(std::move(request));
    if (!expect(static_cast<bool>(lifted), test.name)) {
      return false;
    }
    std::vector<std::uint64_t> targets;
    bool unresolved = false;
    for (const auto& event : lifted.value().recovery.events) {
      if (event.kind == "indirect_target" && event.target) {
        targets.push_back(event.target->value);
      }
      unresolved |= event.exit_code ==
                    static_cast<std::uint32_t>(LiftExitCode::IndirectTargetPending);
    }
    std::sort(targets.begin(), targets.end());
    ok &= expect(unresolved == test.targets.empty() && targets == test.targets, test.name);
  }

  // mov ebx, 1500; again: call next; next: lea rsp, [rsp+8]; dec ebx; jnz again; ret
  const std::vector<std::uint8_t> calls = {0xbb, 0xdc, 0x05, 0,    0,    0xe8, 0,    0, 0,
                                           0,    0x48, 0x8d, 0x64, 0x24, 0x08, 0xff, 0xcb,
                                           0x75, 0xf2, 0xc3};
  for (const bool enabled : {false, true}) {
    LiftRequest request{makePe(calls), Va{kEntryVa}};
    request.options.mode = mergen::v2::LiftMode::Static;
    request.options.memory = mergen::v2::MemoryModel::Flat;
    request.options.stack_outside_image = enabled;
    const auto lifted = LiftService{}.lift(std::move(request));
    if (!expect(static_cast<bool>(lifted), "calls used as jumps lift")) {
      return false;
    }
    const bool returns = lifted.value().optimized_ir.find("ret i32 1") != std::string::npos;
    ok &= expect(returns == enabled,
                 "calls that cannot return anymore do not count toward the depth limit");
  }
  return ok;
}

// A loop whose end depends on the input is kept, however high the limit is.
bool testInputDependentLoop() {
  // xor eax,eax; again: lea edx,[rcx-1]; inc eax; and ecx,edx; jnz again; ret
  const std::vector<std::uint8_t> code = {0x31, 0xc0, 0x8d, 0x51, 0xff, 0xff, 0xc0,
                                          0x21, 0xd1, 0x75, 0xf7, 0xc3};
  LiftRequest request{makePe(code), Va{kEntryVa}};
  request.options.mode = mergen::v2::LiftMode::Static;
  request.options.memory = mergen::v2::MemoryModel::Flat;
  request.limits = {1'000'000, 10'000'000};
  const auto lifted = LiftService{}.lift(std::move(request));
  return expect(static_cast<bool>(lifted) &&
                    lifted.value().optimized_ir.find("phi i32") != std::string::npos,
                "an input-dependent loop does not use up the limit");
}

// Static mode unrolls a bounded loop; prefer_loops returns the smaller loop.
bool testPreferLoops() {
  const std::vector<std::uint8_t> code = {
      0x89, 0xc8,       // mov eax, ecx
      0x83, 0xe1, 0x0f, // and ecx, 15
      0x74, 0x0a,       // je ret
      0x6b, 0xc0, 0x0d, // loop: imul eax, eax, 13
      0x83, 0xc0, 0x05, // add eax, 5
      0xff, 0xc9,       // dec ecx
      0x75, 0xf6,       // jne loop
      0xc3,             // ret
  };
  LiftService service;
  LiftRequest request{makePe(code), Va{kEntryVa}};
  request.options.mode = mergen::v2::LiftMode::Static;
  request.options.live = {1, false, false, false, false};
  const auto unrolled = service.lift(request);
  request.options.prefer_loops = true;
  const auto looping = service.lift(request);
  if (!expect(unrolled && looping, "bounded loop lifts with and without prefer_loops")) {
    return false;
  }
  bool ok = expect(looping.value().optimized_instructions <
                       unrolled.value().optimized_instructions,
                   "prefer_loops keeps the loop instead of its unrolled copies: " +
                       std::to_string(looping.value().optimized_instructions) + " vs " +
                       std::to_string(unrolled.value().optimized_instructions));
  ok &= expect(looping.value().recovery.options.prefer_loops &&
                   !unrolled.value().recovery.options.prefer_loops,
               "the recovery report records prefer_loops");
  return ok;
}

} // namespace

int main() {
  bool ok = true;
  ok &= testValidLift();
  ok &= testStackOutsideImage();
  ok &= testHiddenJumpTargets();
  ok &= testInputDependentLoop();
  ok &= testRejectedImagesAndVirtualOnlyEntry();
  ok &= testUnsupportedOpcodeDiagnostic();
  ok &= testConfiguredLimitsFailClosed();
  ok &= testReachableControlFlow();
  ok &= testCallContinuationReachability();
  ok &= testTerminalInterruptHandoffs();
  ok &= testGuardedRecoveryRetry();
  ok &= testGuardedRetryKeepsRootReturn();
  ok &= testTerminalCli();
  ok &= testRecoveryReportContract();
  ok &= testPreferLoops();
  return ok ? 0 : 1;
}
