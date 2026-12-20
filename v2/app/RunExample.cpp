#include "mergen/v2/CpuStateAbi.hpp"
#include "mergen/v2/LiftService.hpp"

#include "../tests/support/PeFixtureBuilder.hpp"

#include <llvm/AsmParser/Parser.h>
#include <llvm/ExecutionEngine/Orc/LLJIT.h>
#include <llvm/ExecutionEngine/Orc/ThreadSafeModule.h>
#include <llvm/IR/LLVMContext.h>
#include <llvm/IR/Module.h>
#include <llvm/Support/Error.h>
#include <llvm/Support/SourceMgr.h>
#include <llvm/Support/TargetSelect.h>

#include <array>
#include <cstdint>
#include <iostream>
#include <memory>
#include <string_view>
#include <utility>

namespace {

std::uint64_t triple(std::uint64_t value) { return value * 3; }

struct ExampleHost {
  alignas(8) std::array<std::uint64_t, 2> stack{};
  unsigned calls = 0;
};

std::uint32_t hostCall(void* context, mergen::v2::GuestCpuStateV1* frame) {
  using namespace mergen::v2;
  auto& host = *static_cast<ExampleHost*>(context);
  // Only this known native function is eligible; never invoke arbitrary RIP.
  if (frame->rip != reinterpret_cast<std::uint64_t>(&triple) ||
      frame->gpr[4] != reinterpret_cast<std::uint64_t>(&host.stack[1])) {
    return static_cast<std::uint32_t>(GuestHostCallStatus::Declined);
  }
  ++host.calls;
  frame->gpr[0] = triple(frame->gpr[1]);
  frame->rip = host.stack[1];
  frame->gpr[4] += 8; // Execute the callee's RET, not another CALL.
  return static_cast<std::uint32_t>(GuestHostCallStatus::Completed);
}

} // namespace

int main(int argc, char** argv) {
  using namespace mergen::v2;
  using namespace mergen::v2::tests::support;

  const bool host_calls = argc == 2 && std::string_view{argv[1]} == "--host-calls";
  if (argc != 1 && !host_calls) {
    std::cerr << "usage: mergen_v2_run_example [--host-calls]\n";
    return 1;
  }
  // Fixed terminating fixtures only. Never JIT untrusted code without an
  // execution bound; LiftLimits bound decoding, not runtime loops.
  // Host mode: call rax; add eax, 1; ret, with a known native triple(14).
  LiftRequest request{
      host_calls ? makePe({0xff, 0xd0, 0x83, 0xc0, 0x01, 0xc3})
                 : makePe({0xb8, 42, 0, 0, 0, 0xc3}), Va{kEntryVa}};
  request.options.host_calls = host_calls;
  request.options.memory = host_calls ? MemoryModel::Flat : MemoryModel::Callback;
  LiftService service;
  auto lifted = service.lift(std::move(request));
  if (!lifted) {
    std::cerr << "lift failed: " << lifted.error().message << '\n';
    return 1;
  }

  llvm::InitializeNativeTarget();
  llvm::InitializeNativeTargetAsmPrinter();
  auto context = std::make_unique<llvm::LLVMContext>();
  llvm::SMDiagnostic parse_error;
  auto module = llvm::parseAssemblyString(lifted.value().raw_ir, parse_error, *context);
  if (!module) {
    std::cerr << "IR parse failed: " << parse_error.getMessage().str() << '\n';
    return 1;
  }
  auto jit = llvm::orc::LLJITBuilder().create();
  if (!jit) {
    std::cerr << "JIT creation failed: " << llvm::toString(jit.takeError()) << '\n';
    return 1;
  }
  if (auto error = (*jit)->addIRModule(
          llvm::orc::ThreadSafeModule(std::move(module), std::move(context)))) {
    std::cerr << "JIT add failed: " << llvm::toString(std::move(error)) << '\n';
    return 1;
  }
  auto symbol = (*jit)->lookup("lifted");
  if (!symbol) {
    std::cerr << "JIT lookup failed: " << llvm::toString(symbol.takeError()) << '\n';
    return 1;
  }

  GuestCpuStateV1 state{};
  state.rip = kEntryVa;
  state.mxcsr = 0x1f80; // architectural default: exceptions masked, round to nearest
  ExampleHost host;
  GuestMemoryV1 memory{};
  if (host_calls) {
    state.gpr[0] = reinterpret_cast<std::uint64_t>(&triple);
    state.gpr[1] = 14;
    state.gpr[4] = reinterpret_cast<std::uint64_t>(host.stack.data() + host.stack.size());
    memory.context = &host;
    memory.host_call = hostCall;
  }
  auto* function = symbol->toPtr<std::uint32_t (*)(GuestCpuStateV1*, const GuestMemoryV1*)>();
  const auto exit = function(&state, &memory);
  const bool exit_ok =
      exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending);
  const bool rax_ok = state.gpr[0] == (host_calls ? 43 : 42);
  const bool rip_ok = state.rip == kEntryVa + 5;
  const bool host_ok = !host_calls ||
      (host.calls == 1 && host.stack[1] == kEntryVa + 2 &&
       state.gpr[4] == reinterpret_cast<std::uint64_t>(host.stack.data() + host.stack.size()));
  std::cout << "exit=" << exit << " rax=" << state.gpr[0] << " rip=" << state.rip
            << " expected_exit="
            << static_cast<std::uint32_t>(LiftExitCode::ReturnPending)
            << " expected_rip=" << (kEntryVa + 5)
            << " checks=" << exit_ok << ',' << rax_ok << ',' << rip_ok
            << " host_calls=" << host.calls << " host_ok=" << host_ok << '\n';
  return (exit_ok && rax_ok && rip_ok && host_ok) ? 0 : 1;
}
