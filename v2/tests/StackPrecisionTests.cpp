#include "mergen/v2/CpuStateAbi.hpp"
#include "mergen/v2/LiftService.hpp"

#include "support/LiftedExecution.hpp"
#include "support/PeFixtureBuilder.hpp"
#include "support/TestSupport.hpp"

#include <llvm/Support/TargetSelect.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace mergen::v2;
using namespace mergen::v2::tests::support;
using Bytes = std::vector<std::uint8_t>;
constexpr std::size_t kHandler = 128;

void immediate64(Bytes& code, std::uint64_t value) {
  for (unsigned index = 0; index < 8; ++index) {
    code.push_back(static_cast<std::uint8_t>(value >> (index * 8)));
  }
}

void handler(Bytes& code) {
  code.push_back(0x27); // An unproved route must not decode a guessed continuation.
  code.resize(kHandler, 0x90);
  code.insert(code.end(), {0xb8, 42, 0, 0, 0, 0xc3});
}

std::optional<LiftResult> lift(const Bytes& code, LiftMode mode,
                               LiftLimits limits = {}, MemoryModel memory = MemoryModel::Callback,
                               bool retry_recovery = true) {
  LiftRequest request{makePe(code), Va{kEntryVa}, limits};
  request.options.mode = mode;
  request.options.retry_recovery = retry_recovery;
  request.options.memory = memory;
  auto result = LiftService{}.lift(std::move(request));
  if (!expect(static_cast<bool>(result), "stack precision fixture lifts" +
                  (result ? std::string{} : ": " + result.error().message))) {
    return std::nullopt;
  }
  return std::move(result).value();
}

void appendAlignment(Bytes& code, unsigned field, bool di = false) {
  code.insert(code.end(), {
      static_cast<std::uint8_t>(field == 8 ? 0x40 : field == 16 ? 0x66 : 0x48),
      static_cast<std::uint8_t>(field == 8 ? 0x80 : 0x83),
      static_cast<std::uint8_t>(di ? 0xe7 : 0xe6), 0xf0});
}

bool testAlignedDisjointSavedSlot() {
  bool ok = true;
  for (const unsigned field : {64u, 8u, 16u}) {
    // Preserve entry RSP, push a target, then write ((entryRSP-218)&-16)-8.
    Bytes code{0x48, 0x89, 0xe6, 0x48, 0xb8}; // mov rsi,rsp; mov rax,target
    immediate64(code, kEntryVa + kHandler);
    code.insert(code.end(), {0x50, 0x48, 0x81, 0xee, 0x18, 2, 0, 0});
    appendAlignment(code, field); // AND RSI,-16 / SIL,f0 / SI,fff0
    code.insert(code.end(), {0x48, 0x89, 0x4e, 0xf8, 0x58, 0xff, 0xe0});
    handler(code);
    for (const auto mode : {LiftMode::Guarded, LiftMode::Static}) {
      for (const auto model : {MemoryModel::Callback, MemoryModel::Flat}) {
        auto lifted = lift(code, mode, {}, model);
        if (!lifted) {
          return false;
        }
        for (const auto* ir : {&lifted->raw_ir, &lifted->optimized_ir}) {
          auto compiled = compile(*ir);
          if (!compiled) {
            return false;
          }
          for (const std::uint64_t base : {0x10000ULL, 0x10ULL, 0xffffffffffffffe0ULL}) {
            if (model == MemoryModel::Flat && base != 0x10000) {
              continue;
            }
            for (unsigned residue = 0; residue < (model == MemoryModel::Flat ? 1u : 16u);
                 ++residue) {
              alignas(16) std::array<std::uint8_t, 1024> stack{};
              const std::uint64_t entry_rsp =
                  model == MemoryModel::Flat
                      ? reinterpret_cast<std::uintptr_t>(stack.data() + 768) : base + residue;
              Memory backing;
              GuestMemoryV1 memory{&backing, &readMemory, &writeMemory};
              GuestCpuStateV1 state{};
              state.gpr[4] = entry_rsp;
              state.gpr[1] = 0xfeedface12345678ULL;
              state.rflags = 2;
              const auto exit = compiled->function(&state, &memory);
              ok &= expect(exit == static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                               state.rip == kEntryVa + kHandler + 5 && state.gpr[0] == 42 &&
                               state.gpr[4] == entry_rsp &&
                               backing.writes == (model == MemoryModel::Flat ? 0u : 2u),
                           "full/low-byte/low-word aligned disjoint stack write preserves saved route");
            }
          }
        }
      }
    }
  }
  return ok;
}

bool testUnprovedAliasesInvalidate(bool retry_recovery) {
  bool ok = true;
  for (const bool independent : {false, true}) {
    Bytes code{0x48, 0x89, 0xe3, 0x48, 0xb8};
    immediate64(code, kEntryVa + kHandler);
    code.push_back(0x50);
    if (independent) {
      code.insert(code.end(), {0x48, 0x89, 0xd3}); // mov rbx,rdx: unrelated SSA root
    } else {
      code.insert(code.end(), {0x48, 0x83, 0xe3, 0xf0}); // and rbx,-16: may overlap
    }
    code.insert(code.end(), {0x48, 0x89, 0x0b, 0x58, 0xff, 0xe0}); // store rcx; pop; jmp
    handler(code);
    for (const auto mode : {LiftMode::Guarded, LiftMode::Static}) {
      auto lifted = lift(code, mode, {}, MemoryModel::Callback, retry_recovery);
      if (!lifted) {
        return false;
      }
      for (const auto* ir : {&lifted->raw_ir, &lifted->optimized_ir}) {
        auto compiled = compile(*ir);
        if (!compiled) {
          return false;
        }
        for (const bool aliases : {false, true}) {
          Memory backing;
          GuestMemoryV1 memory{&backing, &readMemory, &writeMemory};
          GuestCpuStateV1 state{};
          state.gpr[4] = aliases ? 0x10008 : 0x10010;
          state.gpr[2] = aliases ? state.gpr[4] - 8 : 0x20000;
          state.gpr[1] = kEntryVa + kHandler + 1;
          state.rflags = 2;
          const auto exit = compiled->function(&state, &memory);
          if (retry_recovery && mode == LiftMode::Guarded && !aliases) {
            ok &= expect(exit == static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                             state.rip == kEntryVa + kHandler + 5 && state.gpr[0] == 42,
                         "retried recovery runs the handler when the runtime target matches");
            continue;
          }
          ok &= expect(exit == static_cast<unsigned>(LiftExitCode::IndirectTargetPending) &&
                           state.rip == kEntryVa + kHandler + (aliases ? 1 : 0) &&
                           state.gpr[0] == state.rip,
                       "potential overlap and independent bases retain actual runtime target, never stale facts");
        }
      }
    }
  }
  return ok;
}

bool testCorrelatedAlignedCopy() {
  bool ok = true;
  for (const unsigned field : {64u, 8u, 16u}) {
    // B=((RSP-218)&-16), D=((RSP-178)&-16)-100 = B-60.
    // Independently formed full/partial alignments must share exact facts.
    Bytes code{0x48, 0xb8};
    immediate64(code, kEntryVa + kHandler);
    code.insert(code.end(), {0x48, 0x8d, 0xb4, 0x24, 0xe8, 0xfd, 0xff, 0xff});
    appendAlignment(code, field);
    code.insert(code.end(), {0x48, 0x8d, 0xbc, 0x24, 0x88, 0xfe, 0xff, 0xff});
    appendAlignment(code, field, true);
    code.insert(code.end(), {
        0x48, 0x81, 0xef, 0, 1, 0, 0,        // sub rdi,100
        0x48, 0x89, 0x47, 0x60,              // mov [rdi+60],rax
        0xb9, 8, 0, 0, 0, 0xfc, 0xf3, 0xa4, // mov ecx,8; cld; rep movsb
        0x48, 0x8b, 0x47, 0xf8, 0xff, 0xe0});
    handler(code);
    for (const auto mode : {LiftMode::Guarded, LiftMode::Static}) {
      for (const auto model : {MemoryModel::Callback, MemoryModel::Flat}) {
        auto lifted = lift(code, mode, {}, model);
        if (!lifted) {
          return false;
        }
        for (const auto* ir : {&lifted->raw_ir, &lifted->optimized_ir}) {
          auto compiled = compile(*ir);
          if (!compiled) {
            return false;
          }
          for (unsigned residue = 0; residue < (model == MemoryModel::Flat ? 1u : 16u);
               ++residue) {
            alignas(16) std::array<std::uint8_t, 1024> stack{};
            Memory backing;
            GuestMemoryV1 memory{&backing, &readMemory, &writeMemory};
            GuestCpuStateV1 state{};
            state.gpr[4] =
                model == MemoryModel::Flat
                    ? reinterpret_cast<std::uintptr_t>(stack.data() + 768) : 0x10000 + residue;
            state.rflags = 2;
            const auto exit = compiled->function(&state, &memory);
            ok &= expect(exit == static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                             state.rip == kEntryVa + kHandler + 5 && state.gpr[0] == 42 &&
                             backing.writes == (model == MemoryModel::Flat ? 0u : 9u),
                         "congruent full/partial aligned bases retain exact REP byte facts");
          }
        }
      }
    }
  }
  return ok;
}

bool testLongWidenedStackSpine() {
  constexpr std::size_t target = 448;
  Bytes code{0x48, 0xb8};
  immediate64(code, kEntryVa + target);
  code.insert(code.end(), {
      0x48, 0x89, 0x84, 0x24, 0x08, 0xff, 0xff, 0xff, // mov [rsp-f8],rax
      0x48, 0x89, 0xe3});                             // mov rbx,rsp
  // These 80 flag-producing instructions form well over 64 low-64-bit
  // trunc/arithmetic/zext nodes before the first lookup through RBX.
  for (unsigned index = 0; index < 40; ++index) {
    code.insert(code.end(), {0x48, 0x83, 0xeb, 1, 0x48, 0x83, 0xc3, 1});
  }
  code.insert(code.end(), {
      0x48, 0x8b, 0x83, 0x08, 0xff, 0xff, 0xff, // mov rax,[rbx-f8]
      0xff, 0xe0, 0x27});                       // jmp rax; malformed continuation
  code.resize(target, 0x90);
  code.insert(code.end(), {0xb8, 42, 0, 0, 0, 0xc3});
  bool ok = true;
  for (const auto mode : {LiftMode::Guarded, LiftMode::Static}) {
    auto lifted = lift(code, mode);
    if (!lifted) {
      return false;
    }
    for (const auto* ir : {&lifted->raw_ir, &lifted->optimized_ir}) {
      auto compiled = compile(*ir);
      if (!compiled) {
        return false;
      }
      for (const std::uint64_t rsp : {0x10000ULL, 0x10ULL, 0xfffffffffffffff0ULL}) {
        Memory backing;
        GuestMemoryV1 memory{&backing, &readMemory, &writeMemory};
        GuestCpuStateV1 state{};
        state.gpr[4] = rsp;
        state.rflags = 2;
        const auto exit = compiled->function(&state, &memory);
        ok &= expect(exit == static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                         state.rip == kEntryVa + target + 5 && state.gpr[0] == 42 &&
                         state.gpr[3] == rsp,
                     "long widened stack arithmetic retains its original exact SSA root");
      }
    }
  }
  return ok;
}

bool testComplementAffineAndIdempotence() {
  // Store through RSP-f8 and load through ~(~(RSP-10)+e8), with
  // independently emitted equal NOT operands inside AND and OR wrappers.
  Bytes code{0x48, 0xb8};
  immediate64(code, kEntryVa + kHandler);
  code.insert(code.end(), {
      0x48, 0x89, 0x84, 0x24, 0x08, 0xff, 0xff, 0xff, // mov [rsp-f8],rax
      0x48, 0x8d, 0x5c, 0x24, 0xf0,                  // lea rbx,[rsp-10]
      0x48, 0x8d, 0x54, 0x24, 0xf0,                  // lea rdx,[rsp-10]
      0x48, 0xf7, 0xd3, 0x48, 0xf7, 0xd2,            // not rbx; not rdx
      0x48, 0x21, 0xd3,                              // and rbx,rdx
      0x48, 0x81, 0xc3, 0xe8, 0, 0, 0,              // add rbx,e8
      0x48, 0x89, 0xda, 0x48, 0xf7, 0xd3,            // mov rdx,rbx; not rbx
      0x48, 0xf7, 0xd2, 0x48, 0x09, 0xd3,            // not rdx; or rbx,rdx
      0x48, 0x8b, 0x03, 0xff, 0xe0});                // mov rax,[rbx]; jmp rax
  handler(code);
  bool ok = true;
  for (const auto mode : {LiftMode::Guarded, LiftMode::Static}) {
    auto lifted = lift(code, mode);
    if (!lifted) {
      return false;
    }
    for (const auto* ir : {&lifted->raw_ir, &lifted->optimized_ir}) {
      auto compiled = compile(*ir);
      if (!compiled) {
        return false;
      }
      for (const std::uint64_t rsp : {0x10000ULL, 0x10ULL, 0xfffffffffffffff0ULL}) {
        Memory backing;
        GuestMemoryV1 memory{&backing, &readMemory, &writeMemory};
        GuestCpuStateV1 state{};
        state.gpr[4] = rsp;
        state.rflags = 2;
        const auto exit = compiled->function(&state, &memory);
        ok &= expect(exit == static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                         state.rip == kEntryVa + kHandler + 5 && state.gpr[0] == 42 &&
                         state.gpr[3] == rsp - 0xf8,
                     "NOT/Add/NOT and independently equal AND/OR wrappers route exact modular stack load");
      }
    }
  }
  return ok;
}

bool testRepSequentialAndFaultPrefixes() {
  bool ok = true;
  for (const bool stos : {false, true}) {
    for (const bool backwards : {false, true}) {
      Bytes code{0x49, 0xbb}; // mov r11,target
      immediate64(code, kEntryVa + kHandler);
      code.insert(code.end(), {0xb9, 4, 0, 0, 0, static_cast<std::uint8_t>(backwards ? 0xfd : 0xfc)});
      const auto rep_offset = code.size();
      code.insert(code.end(), {0xf3, static_cast<std::uint8_t>(stos ? 0xaa : 0xa4),
                               0x41, 0xff, 0xe3}); // REP STOSB/MOVSB; jmp r11
      handler(code);
      for (const auto mode : {LiftMode::Guarded, LiftMode::Static}) {
        auto lifted = lift(code, mode);
        if (!lifted) {
          return false;
        }
        for (const auto* ir : {&lifted->raw_ir, &lifted->optimized_ir}) {
          auto compiled = compile(*ir);
          if (!compiled) {
            return false;
          }
          for (const unsigned fault : {0u, 1u, 2u}) {
            if (stos && fault == 1) {
              continue;
            }
            Memory backing;
            for (unsigned index = 0; index < 8; ++index) {
              backing.put(0x8000 + index, 0x40 + index, 1);
            }
            if (fault == 1) {
              backing.fail_read = 2;
            } else if (fault == 2) {
              backing.fail_write = 2;
            }
            auto expected_bytes = backing.bytes;
            GuestCpuStateV1 state{};
            for (unsigned index = 0; index < 16; ++index) {
              state.gpr[index] = 0x12340000 + index;
            }
            state.gpr[0] = 0x5a;
            state.gpr[6] = backwards ? 0x8005 : 0x8001;
            state.gpr[7] = backwards ? 0x8004 : 0x8002;
            state.rflags = 0x8d7;
            state.mxcsr = 0x1f80;
            std::memset(state.xmm, 0x9b, sizeof(state.xmm));
            auto expected = state;
            const unsigned completed = fault == 0 ? 4 : 2;
            for (unsigned iteration = 0; iteration < completed; ++iteration) {
              expected_bytes[expected.gpr[7]] = stos ? 0x5a : expected_bytes[expected.gpr[6]];
              if (!stos) {
                expected.gpr[6] += backwards ? 0 - std::uint64_t{1} : 1;
              }
              expected.gpr[7] += backwards ? 0 - std::uint64_t{1} : 1;
            }
            expected.gpr[1] = 4 - completed;
            expected.gpr[11] = kEntryVa + kHandler;
            expected.rflags = (expected.rflags & ~0x400ULL) | (backwards ? 0x400 : 0);
            expected.rip = kEntryVa + (fault == 0 ? kHandler + 5 : rep_offset);
            if (fault == 0) {
              expected.gpr[0] = 42;
            }
            GuestMemoryV1 memory{&backing, &readMemory, &writeMemory};
            const auto exit = compiled->function(&state, &memory);
            ok &= expect(exit == static_cast<unsigned>(fault == 0 ? LiftExitCode::ReturnPending
                                                                 : LiftExitCode::MemoryFault) &&
                             std::memcmp(state.gpr, expected.gpr, sizeof(state.gpr)) == 0 &&
                             state.rip == expected.rip && state.rflags == expected.rflags &&
                             state.mxcsr == expected.mxcsr &&
                             std::memcmp(state.xmm, expected.xmm, sizeof(state.xmm)) == 0 &&
                             backing.bytes == expected_bytes,
                         "bounded REP keeps sequential overlap, untouched state, routing, and exact callback-fault prefix");
          }
        }
      }
    }
  }
  return ok;
}

bool testRepZeroAndBudgetFallbacks() {
  constexpr unsigned count = 8;
  bool ok = true;
  for (const unsigned variant : {0u, 1u, 2u, 3u}) {
    const bool zero = variant == 0;
    const bool unknown = variant == 1;
    Bytes code{0x49, 0xbb};
    immediate64(code, kEntryVa + kHandler);
    if (!unknown) {
      code.insert(code.end(), {0xb9, static_cast<std::uint8_t>(zero ? 0 : count), 0, 0, 0});
    }
    code.insert(code.end(), {0xfc, 0xf3, 0xa4, 0x41, 0xff, 0xe3});
    handler(code);
    // The service spends five instructions / 21 bytes before restarting
    // path lifting at the indirect JMP. The paths need seven instructions /
    // 27 bytes; expanding the REP would need seven more visits / 14 bytes.
    const LiftLimits limits = variant == 2 ? LiftLimits{13, 1000}
                              : variant == 3 ? LiftLimits{64, 49} : LiftLimits{};
    for (const auto mode : {LiftMode::Guarded, LiftMode::Static}) {
      auto lifted = lift(code, mode, limits);
      if (!lifted) {
        return false;
      }
      for (const auto* ir : {&lifted->raw_ir, &lifted->optimized_ir}) {
        auto compiled = compile(*ir);
        if (!compiled) {
          return false;
        }
        Memory backing;
        for (unsigned index = 0; index < count + 1; ++index) {
          backing.put(0x8000 + index, 0x70 + index, 1);
        }
        GuestCpuStateV1 state{};
        state.gpr[1] = count;
        state.gpr[6] = 0x8000;
        state.gpr[7] = 0x8001;
        state.gpr[8] = 0x123456789abcdef0ULL;
        state.rflags = 2;
        GuestMemoryV1 memory{&backing, &readMemory, &writeMemory};
        const auto exit = compiled->function(&state, &memory);
        const unsigned copied = zero ? 0 : count;
        ok &= expect(exit == static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                         state.rip == kEntryVa + kHandler + 5 && state.gpr[0] == 42 &&
                         state.gpr[1] == 0 && state.gpr[6] == 0x8000 + copied &&
                         state.gpr[7] == 0x8001 + copied &&
                         state.gpr[8] == 0x123456789abcdef0ULL &&
                         backing.reads == copied && backing.writes == copied,
                     "zero, unknown and unaffordable REP counts keep registers the loop does not change");
      }
    }
  }
  return ok;
}

bool testRootStackBoundaryAndWrittenTargets() {
  bool ok = true;
  for (const bool written_target : {false, true}) {
    // CALL's continuation is unsupported. The VM body discards its CALL
    // frame and reaches the original entry slot with stale shadow context.
    Bytes code{0xe8, 11, 0, 0, 0, 0x0f, 0x0b}; // call +16; ud2
    code.resize(16, 0x90);
    code.insert(code.end(), {0x48, 0x83, 0xc4, 8}); // add rsp,8
    if (written_target) {
      code.insert(code.end(), {0x48, 0xb8}); // mov rax,handler
      immediate64(code, kEntryVa + kHandler);
      code.insert(code.end(), {0x48, 0x89, 0x04, 0x24}); // mov [rsp],rax
    } else {
      code.insert(code.end(), {0xb8, 42, 0, 0, 0}); // mov eax,42
    }
    const std::size_t ret_offset = code.size();
    code.push_back(0xc3);
    if (written_target) {
      code.resize(kHandler, 0x90);
      code.insert(code.end(), {0x41, 0xb9, 0x78, 0x56, 0x34, 0x12, 0xcc});
    }
    for (const auto mode : {LiftMode::Guarded, LiftMode::Static}) {
      for (const auto model : {MemoryModel::Callback, MemoryModel::Flat}) {
        auto lifted = lift(code, mode, {}, model);
        if (!lifted) {
          return false;
        }
        for (const auto* ir : {&lifted->raw_ir, &lifted->optimized_ir}) {
          auto compiled = compile(*ir);
          if (!compiled) {
            return false;
          }
          constexpr std::uint64_t sentinel = 0x777788889999aaaaULL;
          alignas(16) std::array<std::uint64_t, 4> stack{};
          stack[2] = sentinel;
          const std::uint64_t entry_rsp =
              model == MemoryModel::Flat
                  ? reinterpret_cast<std::uintptr_t>(&stack[2]) : 0x10000;
          Memory backing;
          backing.put(entry_rsp, sentinel, 8);
          GuestMemoryV1 memory{&backing, &readMemory, &writeMemory};
          GuestCpuStateV1 state{};
          state.gpr[4] = entry_rsp;
          state.rflags = 2;
          const auto exit = compiled->function(&state, &memory);
          std::uint64_t root_value = stack[2];
          if (model == MemoryModel::Callback) {
            root_value = 0;
            for (unsigned byte = 0; byte < 8; ++byte) {
              root_value |= static_cast<std::uint64_t>(backing.bytes.at(entry_rsp + byte))
                            << (byte * 8);
            }
          }
          const unsigned expected_reads =
              written_target && model == MemoryModel::Callback && mode == LiftMode::Guarded ? 1 : 0;
          const unsigned expected_writes =
              model == MemoryModel::Callback ? (written_target ? 2 : 1) : 0;
          ok &= expect(exit == static_cast<unsigned>(written_target ? LiftExitCode::InterruptPending
                                                                   : LiftExitCode::ReturnPending) &&
                           state.rip == kEntryVa + (written_target ? kHandler + 6 : ret_offset) &&
                           state.gpr[4] == entry_rsp + (written_target ? 8 : 0) &&
                           state.gpr[0] == (written_target ? kEntryVa + kHandler : 42) &&
                           (!written_target || state.gpr[9] == 0x12345678) &&
                           root_value == (written_target ? kEntryVa + kHandler : sentinel) &&
                           backing.reads == expected_reads && backing.writes == expected_writes,
                       written_target
                           ? "guest-written root target still executes its internal marker after stale CALL"
                           : "restored entry stack stops before root RET without reading the host return slot");
        }
      }
    }
  }
  return ok;
}

bool testNonAlignmentPartialMaskStaysOpaque() {
  // EF clears bit 4, not a contiguous low-bit suffix. At an input ending
  // in 10 it addresses a different qword from the genuine -16 alignment.
  Bytes code{0x48, 0x89, 0xe6, 0x40, 0x80, 0xe6, 0xef, 0x48, 0xb8};
  immediate64(code, kEntryVa + kHandler);
  code.insert(code.end(), {
      0x48, 0x89, 0x06,                   // mov [rsi],rax
      0x48, 0x89, 0xe2,                   // mov rdx,rsp
      0x48, 0x83, 0xe2, 0xf0,             // and rdx,-16
      0x48, 0x8b, 0x02, 0xff, 0xe0});     // mov rax,[rdx]; jmp rax
  handler(code);
  bool ok = true;
  for (const auto mode : {LiftMode::Guarded, LiftMode::Static}) {
    for (const auto model : {MemoryModel::Callback, MemoryModel::Flat}) {
      auto lifted = lift(code, mode, {}, model);
      if (!lifted) {
        return false;
      }
      for (const auto* ir : {&lifted->raw_ir, &lifted->optimized_ir}) {
        auto compiled = compile(*ir);
        if (!compiled) {
          return false;
        }
        alignas(32) std::array<std::uint8_t, 1024> stack{};
        const std::uint64_t entry_rsp =
            model == MemoryModel::Flat
                ? reinterpret_cast<std::uintptr_t>(stack.data() + 784) : 0x10010;
        constexpr std::uint64_t actual_target = kEntryVa + kHandler + 16;
        if (model == MemoryModel::Flat) {
          std::memcpy(stack.data() + 784, &actual_target, sizeof(actual_target));
        }
        Memory backing;
        backing.put(entry_rsp, actual_target, 8);
        GuestMemoryV1 memory{&backing, &readMemory, &writeMemory};
        GuestCpuStateV1 state{};
        state.gpr[4] = entry_rsp;
        state.rflags = 2;
        const auto exit = compiled->function(&state, &memory);
        ok &= expect(exit == static_cast<unsigned>(LiftExitCode::IndirectTargetPending) &&
                         state.rip == actual_target && state.gpr[0] == actual_target &&
                         state.gpr[6] == entry_rsp - 16 &&
                         backing.reads == (model == MemoryModel::Callback ? 1u : 0u) &&
                         backing.writes == (model == MemoryModel::Callback ? 1u : 0u),
                     "non-alignment low-byte mask never merges distinct runtime stack addresses");
      }
    }
  }
  return ok;
}

bool testRuntimePollingKeepsDispatcherPhases() {
  // The unresolved polling edge cannot finish join-free within this budget.
  // Its unrelated runtime fork must not merge handler1's and handler2's
  // different known R10 targets at the shared indirect dispatcher.
  Bytes code{
      0x4c, 0x8d, 0x15, 9, 0, 0, 0,       // +0: lea r10,[rip+handler1]
      0xeb, 3, 0x90, 0x90, 0x90,          // +7: jmp dispatcher
      0x41, 0xff, 0xe2, 0x90,             // +12: dispatcher: jmp r10
      0x48, 0x85, 0xd2, 0x74, 5,          // +16: handler1: test rdx,rdx; jz next
      0x4d, 0x85, 0xc0, 0x74, 0xfb,       // +21: poll: test r8,r8; jz poll
      0x4c, 0x8d, 0x15, 7, 0, 0, 0,       // +26: next: lea r10,[rip+handler2]
      0xeb, 0xe9,                         // +33: jmp dispatcher
      0x90, 0x90, 0x90, 0x90, 0x90,
      0xb8, 42, 0, 0, 0, 0xc3};           // +40: handler2: mov eax,42; ret
  bool ok = true;
  for (const auto mode : {LiftMode::Guarded, LiftMode::Static}) {
    for (const auto model : {MemoryModel::Callback, MemoryModel::Flat}) {
      auto lifted = lift(code, mode, LiftLimits{64, 512}, model);
      if (!lifted) {
        return false;
      }
      for (const auto* ir : {&lifted->raw_ir, &lifted->optimized_ir}) {
        auto compiled = compile(*ir);
        if (!compiled) {
          return false;
        }
        for (const std::uint64_t choose_poll : {0ULL, 1ULL}) {
          alignas(16) std::array<std::uint64_t, 4> stack{};
          const std::uint64_t entry_rsp =
              model == MemoryModel::Flat
                  ? reinterpret_cast<std::uintptr_t>(&stack[2]) : 0x10000;
          Memory backing;
          GuestMemoryV1 memory{&backing, &readMemory, &writeMemory};
          GuestCpuStateV1 state{};
          state.gpr[2] = choose_poll;
          state.gpr[4] = entry_rsp;
          state.gpr[8] = 1; // Both actual paths terminate; the IR must retain polling.
          state.rflags = 2;
          const auto exit = compiled->function(&state, &memory);
          ok &= expect(exit == static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                           state.rip == kEntryVa + 45 && state.gpr[0] == 42 &&
                           state.gpr[2] == choose_poll && state.gpr[4] == entry_rsp &&
                           state.gpr[8] == 1 && state.gpr[10] == kEntryVa + 40 &&
                           backing.reads == 0 && backing.writes == 0,
                       "bounded runtime polling joins without erasing a changed constant dispatcher phase");
        }
      }
    }
  }
  return ok;
}

bool testSharedCallContinuationFactsStayScoped() {
  constexpr std::size_t thunk = 128;
  constexpr std::size_t delta = 128;
  constexpr std::size_t first_call = 64;
  constexpr std::size_t second_call = 80;
  constexpr std::size_t first_handler = first_call + 5 + delta;
  constexpr std::size_t second_handler = second_call + 5 + delta;
  // EAX changes on every symbolic retry, exhausting both join-free and
  // constant-phase-local attempts. RDX=1 terminates every actual test run.
  Bytes code{
      0x31, 0xc0,                         // xor eax,eax
      0xff, 0xc0, 0x48, 0x85, 0xd2,       // poll: inc eax; test rdx,rdx
      0x74, 0xf9,                         // jz poll
      0x83, 0xf9, 2, 0x74, 0x72,          // cmp ecx,2; je thunk (non-CALL entrance)
      0x48, 0x85, 0xc9, 0x74, 0x2d,       // test rcx,rcx; jz first_call
      0xeb, 0x3b};                        // jmp second_call
  code.resize(first_call, 0x90);
  code.insert(code.end(), {0xe8, 59, 0, 0, 0, 0x27});
  code.resize(second_call, 0x90);
  code.insert(code.end(), {0xe8, 43, 0, 0, 0, 0x27});
  code.resize(thunk, 0x90);
  code.insert(code.end(), {
      0x5b,                               // pop rbx
      0x48, 0x81, 0xc3, 0x80, 0, 0, 0,    // add rbx,delta
      0xff, 0xe3});                        // jmp rbx
  code.resize(first_handler, 0x90);
  code.insert(code.end(), {0xb8, 42, 0, 0, 0, 0xcc});
  code.resize(second_handler, 0x90);
  code.insert(code.end(), {0xb8, 84, 0, 0, 0, 0xcc});
  bool ok = true;
  for (const auto mode : {LiftMode::Static, LiftMode::Guarded}) {
    for (const auto model : {MemoryModel::Callback, MemoryModel::Flat}) {
      if (mode == LiftMode::Guarded && model == MemoryModel::Flat) {
        continue;
      }
      LiftRequest request{makePe(code), Va{kEntryVa}, LiftLimits{128, 2048}};
      request.options.mode = mode;
      request.options.memory = model;
      request.options.recover_dispatch = true;
      auto lifted = LiftService{}.lift(std::move(request));
      if (!expect(static_cast<bool>(lifted), "shared CALL continuation fixture lifts" +
                      (lifted ? std::string{} : ": " + lifted.error().message))) {
        return false;
      }
      for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
        auto compiled = compile(*ir);
        if (!compiled) {
          return false;
        }
        for (const unsigned entrance : {0u, 1u, 2u}) {
          const bool called = entrance != 2;
          const std::size_t call_site = entrance == 0 ? first_call : second_call;
          const std::size_t handler_offset = entrance == 0 ? first_handler : second_handler;
          for (const unsigned fault : {0u, 1u, 2u}) {
            if ((model == MemoryModel::Flat && fault != 0) ||
                (mode == LiftMode::Guarded && (fault == 0 || !called)) ||
                (!called && fault == 1)) {
              continue;
            }
            alignas(16) std::array<std::uint64_t, 4> stack{};
            constexpr std::uint64_t dynamic_target = 0x70001234;
            stack[2] = dynamic_target - delta;
            const std::uint64_t entry_rsp =
                model == MemoryModel::Flat
                    ? reinterpret_cast<std::uintptr_t>(&stack[2]) : 0x10000;
            Memory backing;
            backing.put(entry_rsp, dynamic_target - delta, 8);
            backing.fail_write = fault == 1 ? 0 : std::numeric_limits<unsigned>::max();
            backing.fail_read = fault == 2 ? 0 : std::numeric_limits<unsigned>::max();
            GuestMemoryV1 memory{&backing, &readMemory, &writeMemory};
            GuestCpuStateV1 state{};
            state.gpr[1] = entrance;
            state.gpr[2] = 1;
            state.gpr[3] = 0x55556666;
            state.gpr[4] = entry_rsp;
            state.rflags = 2;
            const auto exit = compiled->function(&state, &memory);
            const bool write_fault = called && fault == 1;
            const bool read_fault =
                fault == 2 && (!called || mode == LiftMode::Guarded);
            const bool failed = write_fault || read_fault;
            const std::uint64_t target = called ? kEntryVa + handler_offset : dynamic_target;
            const LiftExitCode expected_exit =
                failed ? LiftExitCode::MemoryFault
                       : called ? LiftExitCode::InterruptPending : LiftExitCode::IndirectTargetPending;
            const std::uint64_t expected_rip =
                write_fault ? kEntryVa + call_site
                            : read_fault ? kEntryVa + thunk
                                         : called ? target + 5 : target;
            const std::uint64_t expected_rsp =
                write_fault ? entry_rsp
                            : read_fault ? entry_rsp - (called ? 8 : 0)
                                         : entry_rsp + (called ? 0 : 8);
            const unsigned expected_reads =
                model == MemoryModel::Callback &&
                        !write_fault && (!called || mode == LiftMode::Guarded) ? 1 : 0;
            ok &= expect(exit == static_cast<unsigned>(expected_exit) &&
                             state.rip == expected_rip && state.gpr[4] == expected_rsp &&
                             state.gpr[0] == (!failed && called ? (entrance == 0 ? 42 : 84) : 1) &&
                             state.gpr[3] == (failed ? 0x55556666 : target) &&
                             state.gpr[1] == entrance && state.gpr[2] == 1 &&
                             backing.reads == expected_reads &&
                             backing.writes == (model == MemoryModel::Callback && called ? 1u : 0u),
                         "shared CALL slots remain call-site-specific; non-CALL slots and callback faults stay authoritative");
          }
        }
      }
    }
  }
  return ok;
}

bool testProfileCallDataAndActualRootReturn() {
  // CALL's malformed continuation is data, not a decoded fallthrough. The
  // thunk reads it, overwrites the guest slot, and dispatches the popped target.
  Bytes code{0xe8, 27, 0, 0, 0, 0x27};
  code.resize(32, 0x90);
  code.insert(code.end(), {
      0x48, 0x8b, 0x1c, 0x24,             // mov rbx,[rsp]
      0x0f, 0xb6, 0x03,                   // movzx eax,byte [rbx]
      0x48, 0x89, 0x0c, 0x24,             // mov [rsp],rcx
      0x5a});                             // pop rdx
  const std::size_t dispatch = code.size();
  code.insert(code.end(), {0xff, 0xe2});   // jmp rdx
  code.resize(kHandler, 0x90);
  code.insert(code.end(), {
      0x41, 0xfe, 0x00,                   // inc byte [r8]
      0x4c, 0x01, 0xc8,                   // add rax,r9
      0xc3});                             // ret: actual root pop, unlisted
  constexpr std::size_t unlisted_handler = kHandler + 32;
  code.resize(unlisted_handler, 0x90);
  code.insert(code.end(), {0x41, 0xfe, 0x00, 0xb8, 99, 0, 0, 0, 0xc3});
  struct ProfileMemory {
    Memory memory;
    std::uint64_t root_slot = 0;
    unsigned root_reads = 0;
  };
  bool ok = true;
  for (const auto mode : {LiftMode::Guarded, LiftMode::Static}) {
    for (const auto model : {MemoryModel::Callback, MemoryModel::Flat}) {
      // Flat memory uses the host-owned, non-executable byte buffer as its
      // guest image so the continuation-data read is a real memory operation.
      const std::uint64_t entry =
          model == MemoryModel::Flat
              ? reinterpret_cast<std::uintptr_t>(code.data()) : kEntryVa;
      auto image = makePe(code);
      writeU64(image, kOptionalHeaderOffset + 24, entry - kSectionRva);
      LiftRequest request{std::move(image), Va{entry}};
      request.options.mode = mode;
      request.options.memory = model;
      request.options.dispatch_targets[Va{entry + dispatch}] = {Va{entry + kHandler}};
      auto lifted = LiftService{}.lift(std::move(request));
      if (!expect(static_cast<bool>(lifted), "profile CALL-data fixture lifts" +
                      (lifted ? std::string{} : ": " + lifted.error().message))) {
        return false;
      }
      for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
        auto compiled = compile(*ir);
        if (!compiled) {
          return false;
        }
        for (const unsigned location : {4u, 7u, 10u}) {
          for (const bool matched : {false, true}) {
            alignas(16) std::array<std::uint64_t, 16> stack{};
            constexpr std::uint64_t sentinel = 0x777788889999aaaaULL;
            constexpr std::array<std::uint64_t, 3> stack_locations{
                0x10000, 0x20018, 0xffffffffffffffe0ULL};
            const std::uint64_t entry_rsp =
                model == MemoryModel::Flat
                    ? reinterpret_cast<std::uintptr_t>(&stack[location])
                    : stack_locations[(location - 4) / 3];
            const std::uint64_t counter_address =
                model == MemoryModel::Flat
                    ? reinterpret_cast<std::uintptr_t>(&stack[14]) : 0x50000;
            const std::uint64_t actual_target =
                entry + (matched ? kHandler : unlisted_handler);
            const std::uint64_t addend = 0x123456789abcdef0ULL + location;
            stack[location] = sentinel;
            stack[14] = 0x40;
            ProfileMemory profile_memory;
            profile_memory.root_slot = entry_rsp;
            Memory& backing = profile_memory.memory;
            backing.put(entry_rsp, sentinel, 8);
            backing.put(entry + 5, 0x27, 1);
            backing.put(counter_address, 0x40, 1);
            GuestMemoryV1 memory{
                &profile_memory,
                +[](void* context, std::uint64_t address, std::uint32_t size,
                    std::uint64_t* value) -> std::uint32_t {
                  auto& memory = *static_cast<ProfileMemory*>(context);
                  if (address == memory.root_slot && size == 8) {
                    ++memory.root_reads;
                  }
                  return readMemory(&memory.memory, address, size, value);
                },
                +[](void* context, std::uint64_t address, std::uint32_t size,
                    std::uint64_t value) -> std::uint32_t {
                  return writeMemory(&static_cast<ProfileMemory*>(context)->memory,
                                     address, size, value);
                }};
            GuestCpuStateV1 state{};
            state.gpr[0] = 0xaaaaaaaa55555555ULL;
            state.gpr[1] = actual_target;
            state.gpr[4] = entry_rsp;
            state.gpr[8] = counter_address;
            state.gpr[9] = addend;
            state.rflags = 2;
            const auto exit = compiled->function(&state, &memory);
            const auto expected_exit = matched ? LiftExitCode::ReturnTargetPending
                                               : LiftExitCode::IndirectTargetPending;
            const auto counter =
                model == MemoryModel::Flat
                    ? static_cast<std::uint8_t>(stack[14]) : backing.bytes.at(counter_address);
            ok &= expect(exit == static_cast<unsigned>(expected_exit) &&
                             state.rip == (matched ? sentinel : actual_target) &&
                             state.gpr[0] == (matched ? 0x27 + addend : 0x27) &&
                             state.gpr[1] == actual_target && state.gpr[2] == actual_target &&
                             state.gpr[3] == entry + 5 &&
                             state.gpr[4] == entry_rsp + (matched ? 8 : 0) &&
                             state.gpr[9] == addend &&
                             counter == (matched ? 0x41 : 0x40) &&
                             profile_memory.root_reads ==
                                 (model == MemoryModel::Callback && matched ? 1u : 0u) &&
                             backing.writes ==
                                 (model == MemoryModel::Callback ? (matched ? 3u : 2u) : 0u),
                         "profile follows only the actual target; continuation data, side effect, and root pop execute once");
            for (unsigned byte = 0; byte < 8; ++byte) {
              const auto slot_byte =
                  model == MemoryModel::Flat
                      ? reinterpret_cast<const std::uint8_t*>(&stack[location - 1])[byte]
                      : backing.bytes.at(entry_rsp - 8 + byte);
              ok &= expect(slot_byte == static_cast<std::uint8_t>(actual_target >> (byte * 8)),
                           "profile CALL slot contains the actual guest overwrite, not a shadow continuation");
            }
          }
        }
      }
    }
  }
  return ok;
}

bool testProfileNestedGuestReturns() {
  Bytes code{
      0xe8, 11, 0, 0, 0,                  // call outer (+16), continuation +5
      0x4c, 0x01, 0xc8, 0xc3};            // add rax,r9; root ret
  code.resize(16, 0x90);
  code.insert(code.end(), {
      0xe8, 11, 0, 0, 0,                  // call inner (+32), continuation +21
      0x4c, 0x01, 0xd0, 0xc3});           // add rax,r10; outer ret (+24)
  code.resize(32, 0x90);
  code.insert(code.end(), {
      0xb8, 7, 0, 0, 0,                   // mov eax,7
      0x41, 0xfe, 0x00, 0xc3});           // inc byte [r8]; inner ret (+40)
  bool ok = true;
  for (const auto mode : {LiftMode::Guarded, LiftMode::Static}) {
    for (const auto model : {MemoryModel::Callback, MemoryModel::Flat}) {
      LiftRequest request{makePe(code), Va{kEntryVa}};
      request.options.mode = mode;
      request.options.memory = model;
      request.options.dispatch_targets = {
          {Va{kEntryVa + 24}, {Va{kEntryVa + 5}}},
          {Va{kEntryVa + 40}, {Va{kEntryVa + 21}}}};
      auto lifted = LiftService{}.lift(std::move(request));
      if (!expect(static_cast<bool>(lifted), "profile nested CALL fixture lifts" +
                      (lifted ? std::string{} : ": " + lifted.error().message))) {
        return false;
      }
      for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
        auto compiled = compile(*ir);
        if (!compiled) {
          return false;
        }
        for (const unsigned location : {4u, 7u, 10u}) {
          alignas(16) std::array<std::uint64_t, 16> stack{};
          constexpr std::uint64_t sentinel = 0x777788889999aaaaULL;
          const std::uint64_t entry_rsp =
              model == MemoryModel::Flat
                  ? reinterpret_cast<std::uintptr_t>(&stack[location])
                  : 0x10000 + location * 0x1008;
          const std::uint64_t counter_address =
              model == MemoryModel::Flat
                  ? reinterpret_cast<std::uintptr_t>(&stack[14]) : 0x50000;
          stack[location] = sentinel;
          stack[14] = 0x40;
          Memory backing;
          backing.put(entry_rsp, sentinel, 8);
          backing.put(counter_address, 0x40, 1);
          GuestMemoryV1 memory{&backing, &readMemory, &writeMemory};
          const std::uint64_t outer_addend = 0x123456789abcdef0ULL + location;
          const std::uint64_t inner_addend = 0x1122334455667788ULL - location;
          GuestCpuStateV1 state{};
          state.gpr[4] = entry_rsp;
          state.gpr[8] = counter_address;
          state.gpr[9] = outer_addend;
          state.gpr[10] = inner_addend;
          state.rflags = 2;
          const auto exit = compiled->function(&state, &memory);
          const auto counter =
              model == MemoryModel::Flat
                  ? static_cast<std::uint8_t>(stack[14]) : backing.bytes.at(counter_address);
          ok &= expect(exit == static_cast<unsigned>(LiftExitCode::ReturnTargetPending) &&
                           state.rip == sentinel && state.gpr[4] == entry_rsp + 8 &&
                           state.gpr[0] == 7 + outer_addend + inner_addend &&
                           state.gpr[9] == outer_addend && state.gpr[10] == inner_addend &&
                           counter == 0x41 &&
                           backing.reads == (model == MemoryModel::Callback ? 4u : 0u) &&
                           backing.writes == (model == MemoryModel::Callback ? 3u : 0u),
                       "profile nested RETs route actual guest continuations and pop the unlisted caller once");
        }
      }
    }
  }
  return ok;
}

bool testProfileConditionalSuccessors() {
  bool ok = true;
  for (const bool loop : {false, true}) {
    for (const bool listed_taken : {false, true}) {
      const std::size_t branch = loop ? 0 : 3;
      const std::size_t fallthrough = loop ? 2 : 5;
      const std::size_t observed = listed_taken ? kHandler : fallthrough;
      Bytes code = loop ? Bytes{0xe2, 126} // loop +128
                        : Bytes{0x48, 0x85, 0xc9, 0x74, 123}; // test rcx,rcx; jz +128
      if (listed_taken) {
        code.push_back(0x27); // Unlisted fallthrough is malformed, not eager code.
      } else {
        code.insert(code.end(), {0xb8, 42, 0, 0, 0, 0xcc});
      }
      code.resize(64, 0x90);
      code.insert(code.end(), {0xff, 0xe0}); // Separate, unentered profiled dispatcher.
      code.resize(kHandler, 0x90);
      if (listed_taken) {
        code.insert(code.end(), {0xb8, 42, 0, 0, 0, 0xcc});
      } else {
        code.push_back(0x27); // Unlisted taken successor is equally opaque.
      }
      for (const bool source_present : {false, true}) {
        for (const auto mode : {LiftMode::Guarded, LiftMode::Static}) {
          for (const auto model : {MemoryModel::Callback, MemoryModel::Flat}) {
            LiftRequest request{makePe(code), Va{kEntryVa}};
            request.options.mode = mode;
            request.options.memory = model;
            request.options.host_calls = true;
            // Keep profile mode active even when this branch has no listed arms.
            request.options.dispatch_targets[Va{kEntryVa + 64}] = {Va{kEntryVa + observed}};
            if (source_present) {
              request.options.dispatch_targets[Va{kEntryVa + branch}] =
                  {Va{kEntryVa + observed}};
            }
            auto lifted = LiftService{}.lift(std::move(request));
            if (!expect(static_cast<bool>(lifted), "profile conditional fixture lifts" +
                            (lifted ? std::string{} : ": " + lifted.error().message))) {
              return false;
            }
            for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
              auto compiled = compile(*ir);
              if (!compiled) {
                return false;
              }
              for (const std::uint64_t count : {0ULL, 1ULL, 2ULL}) {
                unsigned host_calls = 0;
                GuestMemoryV1 memory{};
                memory.context = &host_calls;
                memory.host_call = [](void* context, GuestCpuStateV1*) -> std::uint32_t {
                  ++*static_cast<unsigned*>(context);
                  return static_cast<std::uint32_t>(GuestHostCallStatus::Declined);
                };
                constexpr std::uint64_t incoming_rax = 0xaaaaaaaa55555555ULL;
                const std::uint64_t entry_rsp = 0x10000 + count * 8;
                GuestCpuStateV1 state{};
                state.gpr[0] = incoming_rax;
                state.gpr[1] = count;
                state.gpr[4] = entry_rsp;
                state.rflags = 0x202;
                const bool taken = loop ? count - 1 != 0 : count == 0;
                const bool matched = source_present && taken == listed_taken;
                const std::size_t successor = taken ? kHandler : fallthrough;
                const auto exit = compiled->function(&state, &memory);
                ok &= expect(
                    exit == static_cast<unsigned>(matched ? LiftExitCode::InterruptPending
                                                          : LiftExitCode::IndirectTargetPending) &&
                        state.rip == kEntryVa + successor + (matched ? 5 : 0) &&
                        state.gpr[0] == (matched ? 42 : incoming_rax) &&
                        state.gpr[1] == (loop ? count - 1 : count) &&
                        state.gpr[4] == entry_rsp && (!loop || state.rflags == 0x202) &&
                        host_calls == 0,
                    "profile conditional follows only listed actual successors; misses commit LOOP count and never call the host");
              }
            }
          }
        }
      }
    }
  }
  return ok;
}

bool testProfileKnownConditionalAndInvalidSuccessor() {
  // A known predicate is guest semantics, not a profile prediction. Its
  // unselected (listed) continuation is malformed and must not be decoded.
  Bytes code{0x31, 0xc0, 0x85, 0xc0, 0x74, 122, 0x27}; // xor/test eax; jz +128
  code.resize(kHandler, 0x90);
  code.insert(code.end(), {0xb8, 42, 0, 0, 0, 0xcc});
  bool ok = true;
  for (const auto mode : {LiftMode::Guarded, LiftMode::Static}) {
    for (const auto model : {MemoryModel::Callback, MemoryModel::Flat}) {
      LiftRequest request{makePe(code), Va{kEntryVa}};
      request.options.mode = mode;
      request.options.memory = model;
      request.options.dispatch_targets[Va{kEntryVa + 4}] = {Va{kEntryVa + 6}};
      auto lifted = LiftService{}.lift(std::move(request));
      if (!expect(static_cast<bool>(lifted), "known profile conditional fixture lifts" +
                      (lifted ? std::string{} : ": " + lifted.error().message))) {
        return false;
      }
      for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
        auto compiled = compile(*ir);
        if (!compiled) {
          return false;
        }
        GuestCpuStateV1 state{};
        state.gpr[0] = 0x123456789abcdef0ULL;
        state.gpr[1] = 0xfeedface;
        state.gpr[4] = 0x20018;
        state.rflags = 0x202;
        GuestMemoryV1 memory{};
        const auto exit = compiled->function(&state, &memory);
        ok &= expect(exit == static_cast<unsigned>(LiftExitCode::InterruptPending) &&
                         state.rip == kEntryVa + kHandler + 5 && state.gpr[0] == 42 &&
                         state.gpr[1] == 0xfeedface && state.gpr[4] == 0x20018,
                     "known conditional executes its actual arm even when the profile omits it");
      }

      LiftRequest invalid{makePe({0x48, 0x85, 0xc9, 0x74, 2, 0xcc, 0x90, 0xcc}),
                          Va{kEntryVa}};
      invalid.options.mode = mode;
      invalid.options.memory = model;
      // +6 is valid NOP data but neither the Jcc's target (+7) nor fallthrough (+5).
      invalid.options.dispatch_targets[Va{kEntryVa + 3}] = {Va{kEntryVa + 6}};
      auto rejected = LiftService{}.lift(std::move(invalid));
      ok &= expect(!rejected, "profile rejects a conditional destination outside its two real successors");
    }
  }
  return ok;
}

} // namespace

namespace {

// The branch is decided by bit 0, but only through more operations than
// llvm::computeKnownBits follows. Its other side is not decodable.
bool testDeepKnownPredicate() {
  Bytes code{0x83, 0xc9, 0x01}; // or ecx,1
  for (unsigned index = 0; index < 8; ++index) {
    code.insert(code.end(), {0x83, 0xf1, 0x02, 0x83, 0xc1, 0x02}); // xor ecx,2; add ecx,2
  }
  code.insert(code.end(), {0xf6, 0xc1, 0x01, 0x75, 0x01, 0x27}); // test cl,1; jne +1; junk
  code.insert(code.end(), {0xb8, 42, 0, 0, 0, 0xc3});
  return lift(code, LiftMode::Static).has_value();
}

std::uint32_t compareExchange(void* context, std::uint64_t address, std::uint32_t size,
                              GuestAtomicMemoryOperation operation, std::uint64_t operand,
                              std::uint64_t expected, std::uint64_t* old_value) {
  if (operation != GuestAtomicMemoryOperation::CompareExchange ||
      readMemory(context, address, size, old_value) != 0) {
    return 1;
  }
  if (*old_value == expected) {
    static_cast<Memory*>(context)->put(address, operand, size);
  }
  return 0;
}

// Six undecided branches force arm merging. A saved jump target then has to
// survive a store whose address mentions caller junk that cancels out, either
// arithmetically, as (x | m) + (x & m) - x, or through nested XORs. With `real`
// the junk does not cancel and the target must not be assumed.
bool testCancellingJunkAddress() {
  constexpr std::size_t body = 0xa0;
  constexpr std::uint32_t slot = 0x100;
  bool ok = true;
  for (const unsigned variant : {0u, 1u, 2u}) {
    const bool real = variant == 2;
    Bytes code{0x48, 0xb8}; // mov rax,body
    immediate64(code, kEntryVa + body);
    code.insert(code.end(), {0x48, 0x89, 0x05, slot + 8 - 17, 0, 0, 0}); // mov [slot+8],rax
    for (unsigned index = 0; index < 6; ++index) {
      code.insert(code.end(), {0x49, 0xd1, 0xe8, 0x73, 0x04, // shr r8,1; jae other
                               0x01, 0xd1, 0xeb, 0x02,       // add ecx,edx; jmp join
                               0x29, 0xd1});                 // other: sub ecx,edx
    }
    code.insert(code.end(), {0x48, 0x8d, 0x05}); // lea rax,[slot]
    const auto next = static_cast<std::uint32_t>(code.size() + 4);
    for (unsigned byte = 0; byte < 4; ++byte) {
      code.push_back(static_cast<std::uint8_t>((slot - next) >> (8 * byte)));
    }
    if (variant == 1) {
      code.insert(code.end(), {0x4d, 0x89, 0xca,         // mov r10,r9
                               0x49, 0x83, 0xf2, 0x15,   // xor r10,0x15
                               0x4c, 0x31, 0xd0,         // xor rax,r10
                               0x4c, 0x31, 0xc8,         // xor rax,r9
                               0x48, 0x83, 0xf0, 0x15}); // xor rax,0x15
    } else {
      code.insert(code.end(), {0x4d, 0x89, 0xca,         // mov r10,r9
                               0x49, 0x83, 0xca, 0x15,   // or r10,0x15
                               0x4d, 0x89, 0xcb,         // mov r11,r9
                               0x49, 0x83, 0xe3, 0x15,   // and r11,0x15
                               0x4d, 0x01, 0xda,         // add r10,r11
                               0x4c, 0x01, 0xd0,         // add rax,r10
                               0x48, 0x83, 0xe8, 0x15}); // sub rax,0x15
      if (!real) {
        code.insert(code.end(), {0x4c, 0x29, 0xc8}); // sub rax,r9
      }
    }
    code.insert(code.end(), {0x89, 0x10, 0xff, 0x25}); // mov [rax],edx; jmp [slot+8]
    const auto end = static_cast<std::uint32_t>(code.size() + 4);
    for (unsigned byte = 0; byte < 4; ++byte) {
      code.push_back(static_cast<std::uint8_t>((slot + 8 - end) >> (8 * byte)));
    }
    if (!expect(code.size() <= body, "junk address fixture fits")) {
      return false;
    }
    code.resize(body, 0x27);
    code.insert(code.end(), {0x89, 0xc8, 0xc3}); // mov eax,ecx; ret
    code.resize(slot + 16, 0);

    auto image = makePe(code);
    writeU32(image, kOptionalHeaderOffset + 0xf0 + 36, 0xe0000020); // writable section
    LiftRequest request{image, Va{kEntryVa}, {160, 1600}};
    request.options.mode = LiftMode::Static;
    const auto lifted = LiftService{}.lift(request);
    if (!expect(static_cast<bool>(lifted), "junk address fixture lifts" +
                    (lifted ? std::string{} : ": " + lifted.error().message))) {
      return false;
    }
    for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
      auto compiled = compile(*ir);
      if (!compiled) {
        return false;
      }
      for (const std::uint64_t junk : {0ULL, 0x15ULL, 0xfeedface12345678ULL, ~0ULL}) {
        // The last case overwrites the jump target when the junk is real.
        const std::uint64_t r9 = real ? 8 : junk;
        Memory backing;
        GuestMemoryV1 memory{&backing, &readMemory, &writeMemory};
        GuestCpuStateV1 state{};
        state.gpr[1] = 1000;
        state.gpr[2] = 7;
        state.gpr[4] = 0x20000;
        state.gpr[8] = junk;
        state.gpr[9] = r9;
        state.rflags = 2;
        std::uint32_t expected = 1000;
        for (unsigned index = 0; index < 6; ++index) {
          expected += ((junk >> index) & 1) != 0 ? 7u : 0u - 7u;
        }
        const auto exit = compiled->function(&state, &memory);
        if (real) {
          ok &= expect(exit == static_cast<unsigned>(LiftExitCode::IndirectTargetPending) &&
                           state.rip == ((kEntryVa + body) & ~0xffffffffULL) + 7,
                       "a store through real junk leaves the actual jump target");
        } else {
          ok &= expect(exit == static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                           state.gpr[0] == expected,
                       "junk that cancels out of an address keeps the jump target");
        }
      }
    }
  }
  return ok;
}

// A spin lock, six branches on caller junk, and a jump target one arm changes
// and a later correlated branch restores. Lifting each path separately exceeds
// the limit; joining the arms does not.
bool testMergedArms() {
  constexpr unsigned diamonds = 6;
  constexpr std::size_t body = 0xa0;
  constexpr std::size_t lock = 0x100;
  Bytes code{0x31, 0xc0,                                     // spin: xor eax,eax
             0xf0, 0x0f, 0xb1, 0x15, lock - 10, 0, 0, 0,     // lock cmpxchg [lock],edx
             0x75, 0xf4,                                     // jne spin
             0x48, 0xb8};                                    // mov rax,body
  immediate64(code, kEntryVa + body);
  code.push_back(0x50); // push rax
  for (unsigned index = 0; index < diamonds; ++index) {
    code.insert(code.end(), {0x49, 0xd1, 0xe8,             // shr r8,1
                             0x73, 0x06,                   // jae other
                             0x53, 0x01, 0xd1, 0x5b,       // push rbx; add ecx,edx; pop rbx
                             0xeb, 0x02,                   // jmp join
                             0x29, 0xd1});                 // other: sub ecx,edx
  }
  code.insert(code.end(), {0x58,                               // pop rax
                           0x45, 0x31, 0xc9,                   // xor r9d,r9d
                           0x49, 0xd1, 0xe8, 0x73, 0x0a,       // shr r8,1; jae skip
                           0x41, 0xb9, 1, 0, 0, 0,             // mov r9d,1
                           0x48, 0x83, 0xf0, 0x40,             // xor rax,0x40
                           0x45, 0x85, 0xc9, 0x74, 0x04,       // skip: test r9d,r9d; je done
                           0x48, 0x83, 0xf0, 0x40,             // xor rax,0x40
                           0xff, 0xe0});                       // done: jmp rax
  if (!expect(code.size() <= body, "merge fixture fits")) {
    return false;
  }
  code.resize(body, 0x27);
  code.insert(code.end(), {0x89, 0xc8, 0xc3}); // mov eax,ecx; ret
  code.resize(lock + 4, 0);

  auto image = makePe(code);
  writeU32(image, kOptionalHeaderOffset + 0xf0 + 36, 0xe0000020); // writable section
  bool ok = true;
  LiftRequest request{image, Va{kEntryVa}, {300, 3000}};
  request.options.mode = LiftMode::Static;
  const auto lifted = LiftService{}.lift(request);
  if (!expect(static_cast<bool>(lifted), "undecided arms merge within the limit" +
                  (lifted ? std::string{} : ": " + lifted.error().message))) {
    return false;
  }
  for (const auto* ir : {&lifted.value().raw_ir, &lifted.value().optimized_ir}) {
    auto compiled = compile(*ir);
    if (!compiled) {
      return false;
    }
    for (std::uint64_t junk = 0; junk < (1u << (diamonds + 1)); ++junk) {
      for (const bool held : {false, true}) {
        Memory backing;
        backing.put(kEntryVa + lock, held ? 1 : 0, 4);
        GuestMemoryV1 memory{&backing, &readMemory, &writeMemory};
        memory.atomic_rmw = &compareExchange;
        GuestCpuStateV1 state{};
        state.gpr[1] = 1000;
        state.gpr[2] = 7;
        state.gpr[4] = 0x20000;
        state.gpr[8] = junk;
        state.rflags = 2;
        const auto exit = compiled->function(&state, &memory);
        if (held) {
          ok &= expect(exit == static_cast<unsigned>(LiftExitCode::SpeculationMismatch) &&
                           state.rip == kEntryVa + 2 && state.gpr[1] == 1000 &&
                           state.gpr[4] == 0x20000 && backing.writes == 0,
                       "a held lock exits before the compare-exchange");
          continue;
        }
        std::uint32_t expected = 1000;
        for (unsigned index = 0; index < diamonds; ++index) {
          expected += ((junk >> index) & 1) != 0 ? 7u : 0u - 7u;
        }
        ok &= expect(exit == static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                         state.gpr[0] == expected && state.gpr[4] == 0x20000 &&
                         state.gpr[9] == ((junk >> diamonds) & 1) &&
                         state.gpr[8] == junk >> (diamonds + 1),
                     "merged arms keep every path's result");
      }
    }
  }
  return ok;
}

} // namespace

int main() {
  llvm::InitializeNativeTarget();
  llvm::InitializeNativeTargetAsmPrinter();
  bool ok = true;
  ok &= testDeepKnownPredicate();
  ok &= testMergedArms();
  ok &= testCancellingJunkAddress();
  ok &= testAlignedDisjointSavedSlot();
  ok &= testUnprovedAliasesInvalidate(false);
  ok &= testUnprovedAliasesInvalidate(true);
  ok &= testCorrelatedAlignedCopy();
  ok &= testLongWidenedStackSpine();
  ok &= testComplementAffineAndIdempotence();
  ok &= testRepSequentialAndFaultPrefixes();
  ok &= testRepZeroAndBudgetFallbacks();
  ok &= testRootStackBoundaryAndWrittenTargets();
  ok &= testNonAlignmentPartialMaskStaysOpaque();
  ok &= testRuntimePollingKeepsDispatcherPhases();
  ok &= testSharedCallContinuationFactsStayScoped();
  ok &= testProfileCallDataAndActualRootReturn();
  ok &= testProfileNestedGuestReturns();
  ok &= testProfileConditionalSuccessors();
  ok &= testProfileKnownConditionalAndInvalidSuccessor();
  return ok ? 0 : 1;
}
