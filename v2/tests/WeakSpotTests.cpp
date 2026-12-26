// Weak spots of the lifter, one small guest program each: wrong results,
// crashes, unbounded work, refusals of ordinary code, and missed
// simplification.
//
// `want` is always the correct outcome. A case with a `gap` is a known defect:
// `gap` is what happens today. The case fails when the defect is fixed (delete
// the gap) and when it starts failing differently. `--strict` ignores gaps, so
// it lists every open defect as a failure. `--case <name>` runs one case in
// this process and prints its outcome.
//
// Every case runs in a child process: some defects crash or do not finish.

#include "mergen/v2/LiftService.hpp"

#include "support/LiftedExecution.hpp"
#include "support/PeFixtureBuilder.hpp"
#include "support/TestSupport.hpp"

#include <llvm/IR/Constants.h>
#include <llvm/IR/InstIterator.h>
#include <llvm/IR/InstrTypes.h>
#include <llvm/Support/FileSystem.h>
#include <llvm/Support/FileUtilities.h>
#include <llvm/Support/MemoryBuffer.h>
#include <llvm/Support/Program.h>
#include <llvm/Support/Signals.h>
#include <llvm/Support/TargetSelect.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

using namespace mergen::v2;
using namespace mergen::v2::tests::support;

namespace {

using Bytes = std::vector<std::uint8_t>;

// Exhausting either limit is an outcome: "timeout", or "crash" for memory. A
// lift that stops at the default instruction limit takes one to two seconds; the
// slowest case takes about six on an idle machine, and ctest may run in parallel.
constexpr unsigned kTimeoutSeconds = 30;
constexpr unsigned kMemoryLimitMb = 768;
constexpr std::uint64_t kGuestStack = 0x10000;
constexpr std::uint64_t kGuestData = 0x20000;
constexpr std::size_t kSectionCharacteristics = 0x188 + 36;

enum class Config { Guarded, GuardedFlat, Static, StaticFlat };

struct Input {
  std::uint64_t rcx = 0;
  std::uint64_t rdx = 0;
};

struct Case {
  std::string name;
  Config config = Config::Guarded;
  Bytes image;
  std::vector<Input> inputs;
  // RCX receives the address of 16 zeroed guest bytes, on top of Input::rcx.
  bool data_pointer = false;
  std::string want;
  std::string gap;
  // Check the size of the optimized expression instead of running it: at most
  // this many integer operations may survive with only RAX live.
  std::optional<unsigned> max_operations;
  bool recover_dispatch = false;
  // Flat memory: map the image at its VA, for programs that read a table.
  bool map_image = false;
  // The host returns from this many calls, then declines.
  unsigned host_calls = 0;
  // Bytes the guest sees at run time where the file has something else.
  std::vector<std::pair<std::uint64_t, std::uint64_t>> loader_writes;
};

Bytes hex(std::string_view text) {
  const auto digit = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
  Bytes bytes;
  for (std::size_t index = 0; index + 1 < text.size(); index += 2) {
    bytes.push_back(static_cast<std::uint8_t>(digit(text[index]) << 4 | digit(text[index + 1])));
  }
  return bytes;
}

void append(Bytes& bytes, const Bytes& tail) {
  bytes.insert(bytes.end(), tail.begin(), tail.end());
}

std::string number(std::uint64_t value) {
  std::array<char, 24> text{};
  std::snprintf(text.data(), text.size(), "0x%llx", static_cast<unsigned long long>(value));
  return text.data();
}

// The outcome of inputs that all return normally with these RAX values.
std::string returns(std::initializer_list<std::uint64_t> values) {
  std::string text;
  for (const auto value : values) {
    text += (text.empty() ? "" : "; ") + ("exit 1 rax " + number(value));
  }
  return text;
}

// --- guest programs built from a repeated block ---------------------------

// Independent `if (ecx & (1 << i)) eax ^= edx`: 2^count paths, 2 per join.
Bytes sequentialBranches(unsigned count, bool save_register) {
  Bytes code = save_register ? hex("53") : Bytes{};
  for (unsigned index = 0; index < count; ++index) {
    append(code, hex("f7c1"));
    const std::uint32_t mask = 1U << index;
    for (unsigned byte = 0; byte < 4; ++byte) {
      code.push_back(static_cast<std::uint8_t>(mask >> (byte * 8)));
    }
    append(code, hex("740231d0")); // je +2; xor eax, edx
  }
  append(code, save_register ? hex("5bc3") : hex("c3"));
  return code;
}

// r9 counts blocks whose guard `ecx * (ecx + 1) is odd` can never be true.
Bytes opaquePredicates(unsigned count) {
  Bytes code = hex("534531c9"); // push rbx; xor r9d, r9d
  for (unsigned index = 0; index < count; ++index) {
    // mov eax,ecx; imul eax,ecx; add eax,ecx; test al,1; jne junk;
    // add r9,1; jmp next; junk: imul r9,r9,3
    append(code, hex("89c80fafc101c8a80175064983c101eb044d6bc903"));
  }
  append(code, hex("4c89c85bc3")); // mov rax, r9; pop rbx; ret
  return code;
}

// The same 5^depth * rcx computation feeds two equality branches.
Bytes repeatedCondition(unsigned depth) {
  Bytes code = hex("53");
  for (unsigned copy = 0; copy < 2; ++copy) {
    append(code, hex("4889c8")); // mov rax, rcx
    for (unsigned level = 0; level < depth; ++level) {
      append(code, hex("488d0480")); // lea rax, [rax+rax*4]
    }
    append(code, hex("4883f8057400")); // cmp rax, 5; je next
  }
  append(code, hex("5bc3"));
  return code;
}

// --- images -----------------------------------------------------------------

Bytes writableCode(const Bytes& code) {
  auto image = makePe(code);
  writeU32(image, kSectionCharacteristics, 0xe0000020);
  return image;
}

// PointerToRawData 0x210. Windows rounds it down to 0x200 when it maps the
// section, so the entry is `mov eax, 1`; file offset 0x210 holds `mov eax, 2`.
Bytes unalignedRawPointer() {
  auto image = makePe(hex("b801000000c300000000000000000000b802000000c3"));
  writeU32(image, 0x188 + 20, kSectionRawOffset + 0x10);
  writeU32(image, 0x188 + 16, kSectionRawSize - 0x10);
  return image;
}

// call [guard_dispatch]: the loader replaces the slot named by the Load Config
// directory, exactly as it replaces an IAT slot.
Bytes guardDispatchSlot() {
  Bytes code = hex("488d0529000000ff15f3000000c3"); // lea rax,[1030h]; call [1100h]; ret
  code.resize(0x200);
  const auto put = [&](std::size_t offset, const Bytes& bytes) {
    std::copy(bytes.begin(), bytes.end(), code.begin() + static_cast<std::ptrdiff_t>(offset));
  };
  put(0x30, hex("b82a000000c3"));
  put(0x40, hex("ffe0"));
  put(0x50, hex("ffe0"));
  writeU64(code, 0x100, kEntryVa + 0x40);
  writeU32(code, 0x180, 0x80);
  writeU64(code, 0x180 + 120, kEntryVa + 0x100);
  auto image = makePe(code);
  writeU32(image, kOptionalHeaderOffset + 112 + 80, kSectionRva + 0x180);
  writeU32(image, kOptionalHeaderOffset + 112 + 84, 0x80);
  return image;
}

// 2,000 import descriptors share one 5,000-entry table: 10 million imports
// described by a file of about 80 KB.
Bytes sharedImportTables() {
  constexpr std::uint32_t descriptors = 2000;
  constexpr std::uint32_t entries = 5000;
  constexpr std::uint32_t directory = 0x100;
  constexpr std::uint32_t table = directory + (descriptors + 1) * 20 + 4;
  constexpr std::uint32_t dll = table + (entries + 1) * 8;
  constexpr std::uint32_t size = (dll + 16 + 0xfff) & ~0xfffU;
  auto image = makePe(hex("31c0c3"));
  image.resize(kSectionRawOffset + size);
  writeU32(image, kOptionalHeaderOffset + 56, kSectionRva + size);
  writeU32(image, 0x188 + 8, size);
  writeU32(image, 0x188 + 16, size);
  const auto at = [](std::uint32_t offset) { return kSectionRawOffset + offset; };
  for (std::uint32_t index = 0; index < entries; ++index) {
    writeU64(image, at(table) + index * 8, 0x8000000000000001ULL);
  }
  image[at(dll)] = 'a';
  for (std::uint32_t index = 0; index < descriptors; ++index) {
    const auto descriptor = at(directory) + index * 20;
    writeU32(image, descriptor, kSectionRva + table);
    writeU32(image, descriptor + 12, kSectionRva + dll);
    writeU32(image, descriptor + 16, kSectionRva + table);
  }
  writeU32(image, kOptionalHeaderOffset + 120, kSectionRva + directory);
  writeU32(image, kOptionalHeaderOffset + 124, (descriptors + 1) * 20);
  writeU32(image, kOptionalHeaderOffset + 208, kSectionRva + table);
  writeU32(image, kOptionalHeaderOffset + 212, (entries + 1) * 8);
  return image;
}

std::vector<Case> cases() {
  std::vector<Case> all;
  const auto run = [&](std::string name, Config config, Bytes image, std::vector<Input> inputs,
                       std::string want, std::string gap = {}) -> Case& {
    all.push_back({std::move(name), config, std::move(image), std::move(inputs), false,
                   std::move(want), std::move(gap)});
    return all.back();
  };
  const auto simplify = [&](std::string name, std::string_view code, unsigned operations,
                            std::string gap = {}) {
    all.push_back({std::move(name), Config::StaticFlat, makePe(hex(code)), {}, false,
                   "simplified", std::move(gap), operations});
  };

  // == Crashes and wrong results ==

  // A flattened loop: state 11 -> 33 -> 44 -> exit. One state leaves through
  // the block that is also the predecessor of another state's edge.
  // mov eax,11; h: cmp eax,33; je w; cmp eax,11; mov eax,33; je h; ret;
  // w: mov rax,[rcx]; inc rdx; test rax,rax; mov eax,44; mov r8d,11;
  // cmovne eax,r8d; jmp h
  const auto dispatcher = makePe(hex("b80b00000083f821740b83f80bb82100000074f1c3"
                                     "488b0148ffc24885c0b82c00000041b80b000000410f45c0ebd6"));
  run("dispatcher_guarded", Config::Guarded, dispatcher, {{}}, returns({33})).data_pointer = true;
  run("dispatcher_guarded_flat", Config::GuardedFlat, dispatcher, {{}}, returns({33}))
      .data_pointer = true;
  run("dispatcher_static_flat", Config::StaticFlat, dispatcher, {{}}, returns({33}))
      .data_pointer = true;

  // mov eax,ecx; mov r12,rdx; switch (eax & 3): case 0 calls g twice, g calls f
  // twice, f is `and r12w,4`; mov rax,r12; ret. Recovery shares one body of f
  // and g between the calls, so the return routing is a finite state machine
  // that carries r12 from one call into the next.
  auto& shared_calls = run(
      "shared_calls_carry_register", Config::GuardedFlat,
      makePe(hex("89c84989d44881ec0002000083e003488d0d09000000486304814801c8ffe0"
                 "10000000570000005c00000061000000e9330000004881ec80000000e915000000"
                 "4881ec80000000664181e404004881c480000000c3e8e6ffffffe8e1ffffff"
                 "4881c480000000c3e8c8ffffffe8c3ffffffe90f000000e90a000000e905000000"
                 "e9000000004881c4000200004c89e0c3")),
      {{0, 0xffffffffffff0007}, {1, 7}}, returns({0xffffffffffff0004, 7}));
  shared_calls.recover_dispatch = true;
  shared_calls.map_image = true;

  // mov byte [rip+1],2bh; mov eax,2ah; ret: the store patches the immediate.
  run("self_modifying_code", Config::Guarded, writableCode(hex("c605010000002bb82a000000c3")),
      {{}}, returns({0x2b}));
  // The patched byte is CL, or the patch runs in a loop: the bytes that will
  // execute are unknown, so lifting them from the file would be wrong.
  run("code_patched_with_runtime_value", Config::Guarded,
      writableCode(hex("880d01000000b82a000000c3")), {{}}, "refused ir.unsupported_instruction");
  run("code_patched_in_loop", Config::Guarded,
      writableCode(hex("c605060000002b48ffc975f4b82a000000c3")), {{2}},
      "refused ir.unsupported_instruction");
  run("unaligned_raw_pointer", Config::Guarded, unalignedRawPointer(), {{}}, returns({1}));

  // push rbx; mov dword [g],5; mov byte [rcx],1; mov eax,[g]; pop rbx; ret
  run("global_after_pointer_store", Config::Guarded,
      writableCode(hex("53c705f500000005000000c601018b05ec0000005bc3")), {{}}, returns({5}))
      .data_pointer = true;
  // mov dword [g],5; mov rdi,rcx; mov ecx,edx; rep stosb; mov eax,[g]; ret
  run("global_after_rep_stos", Config::Guarded,
      writableCode(hex("c7050e000000050000004889cf89d1f3aa8b0501000000c300000000")), {{0, 3}},
      returns({5}))
      .data_pointer = true;
  // mov rsi,rcx; lea rdi,[rcx+8]; mov ecx,8; mov eax,1; test eax,eax;
  // repe cmpsb; sete al; movzx eax,al; ret: ZF is clear before, set after.
  run("flags_after_repe_cmps", Config::Guarded,
      makePe(hex("4889ce488d7908b908000000b80100000085c0f3a60f94c00fb6c0c3")), {{}}, returns({1}))
      .data_pointer = true;
  auto& guard = run("guard_dispatch_slot", Config::Guarded, guardDispatchSlot(), {{}},
                    "exit 11 rax " + number(kEntryVa + 0x30));
  guard.loader_writes = {{kEntryVa + 0x100, kEntryVa + 0x50}};

  // == Loops ==

  // xor eax,eax; l: add rax,rcx; dec rcx; jne l; ret, with and without a saved
  // register. The runtime trip count cannot be unrolled away.
  const auto plain_loop = makePe(hex("31c04801c848ffc975f8c3"));
  const auto saved_loop = makePe(hex("5331c04801c848ffc975f85bc3"));
  const std::vector<Input> trips{{1}, {5}, {1000}};
  run("counted_loop", Config::Guarded, plain_loop, trips, returns({1, 15, 500500}));
  run("counted_loop_saved_register", Config::Guarded, saved_loop, trips,
      returns({1, 15, 500500}));
  run("counted_loop_static", Config::StaticFlat, plain_loop, trips, returns({1, 15, 500500}));
  // Two entries into one cycle: xor eax,eax; test edx,1; je b;
  // a: add rax,1; dec ecx; je d; b: add rax,3; dec ecx; jne a; d: ret
  run("irreducible_loop", Config::Guarded,
      makePe(hex("31c0f7c20100000074084883c001ffc974084883c003ffc975f0c3")),
      {{5, 1}, {5, 0}, {1, 1}}, returns({9, 11, 1}));
  // call [iat]; jmp start: a service loop. The host returns three times.
  auto& service = run("endless_host_call_loop", Config::Guarded,
                      makeImportPe(hex("ff15ba000000ebf8"), true), {{}}, "exit 11 rax 0x3");
  service.host_calls = 3;

  // == State explosion and opaque predicates ==

  const std::vector<Input> parities{{0, 7}, {1, 7}, {0xfff, 7}, {0x7ff, 7}};
  run("branches_12", Config::Guarded, makePe(sequentialBranches(12, false)), parities,
      returns({0, 7, 0, 7}));
  run("branches_12_static", Config::StaticFlat, makePe(sequentialBranches(12, false)), parities,
      returns({0, 7, 0, 7}));
  run("branches_8_saved_register", Config::Guarded, makePe(sequentialBranches(8, true)), parities,
      returns({0, 7, 0, 0}));
  run("branches_12_saved_register", Config::Guarded, makePe(sequentialBranches(12, true)), parities,
      returns({0, 7, 0, 7}));
  run("opaque_predicates_6", Config::Guarded, makePe(opaquePredicates(6)), {{0}, {3}, {~0ULL}},
      returns({6, 6, 6}));
  run("opaque_predicates_13", Config::Guarded, makePe(opaquePredicates(13)), {{0}, {3}, {~0ULL}},
      returns({13, 13, 13}));
  run("repeated_condition_12", Config::Guarded, makePe(repeatedCondition(12)), {{1}},
      returns({244140625}));
  run("repeated_condition_40", Config::Guarded, makePe(repeatedCondition(40)), {{1}},
      returns({0xc35ca4bfabb9f561}));
  run("shared_import_tables", Config::Guarded, sharedImportTables(), {{}}, returns({0}));

  // == Calls, returns and code layout ==

  // push rbx; mov ebx,ecx; xor eax,eax; test ecx,ecx; je out; dec ecx;
  // call start; add eax,ebx; out: pop rbx; ret
  run("recursion_saved_register", Config::Guarded,
      makePe(hex("5389cb31c085c97409ffc9e8f0ffffff01d85bc3")), {{0}, {5}}, returns({0, 15}));
  // call a; mov eax,1; ret; a: call b; mov eax,9; ret; b: add rsp,8; ret
  const auto skip_frame = makePe(hex("e806000000b801000000c3e806000000b809000000c34883c408c3"));
  run("callee_skips_frame_static", Config::Static, skip_frame, {{}}, returns({1}));
  // call next; next: pop rax; ret, and the same in a loop on rcx.
  const auto call_pop = makePe(hex("e80000000058c3"));
  run("call_pop_static", Config::Static, call_pop, {{}}, returns({kEntryVa + 5}));
  run("call_pop", Config::Guarded, call_pop, {{}}, returns({kEntryVa + 5}));
  run("call_pop_loop", Config::Guarded, makePe(hex("e8000000005848ffc975f5c3")), {{3}, {2000}},
      returns({kEntryVa + 5, kEntryVa + 5}));
  // call f; jmp <outside the image>; f: add rsp,8; mov eax,42; ret
  run("decodable_junk_after_call", Config::Guarded,
      makePe(hex("e805000000e9000000704883c408b82a000000c3")), {{}}, returns({42}));
  // xor eax,eax; je +1; <junk e8 or e9>; mov eax,42; ret
  run("junk_call_after_constant_branch", Config::Guarded, makePe(hex("31c07401e8b82a000000c3")),
      {{}}, returns({42}));
  run("junk_jump_after_constant_branch", Config::Guarded, makePe(hex("31c07401e9b82a000000c3")),
      {{}}, returns({42}));
  // xor ecx,ecx; div ecx; <undecodable>
  run("junk_after_constant_divide_fault", Config::Guarded, makePe(hex("31c9f7f106")), {{}},
      "exit 3 rax 0x0");
  // test rcx,rcx; je trap; ret; trap: ud2
  run("ud2_on_untaken_path", Config::Guarded, makePe(hex("4885c97401c30f0b")), {{1}},
      returns({0}));

  // == Indirect targets ==

  // default: ret 255, cases 0..3 return 1, 2, 1, 2.
  const std::vector<Input> selectors{{0}, {3}, {4}, {~0ULL}};
  run("switch_unsigned_bound", Config::Static,
      makePe(hex("4883f903771c488d151b0000004863048a4801d0ffe0b801000000c3b802000000c3"
                 "b8ff000000c3eefffffff4ffffffeefffffff4ffffff")),
      selectors, returns({1, 2, 255, 255}));
  // test rcx,rcx; js default; cmp rcx,3; jg default
  run("switch_signed_bound", Config::Static,
      makePe(hex("4885c978224883f9037f1c488d151e0000004863048a4801d0ffe0b801000000c3"
                 "b802000000c3b8ff000000c30f1f00ebfffffff1ffffffebfffffff1ffffff")),
      selectors, returns({1, 2, 255, 255}));
  // jmp table[(rcx & 3) + (rcx & 3)] with seven slots, then the same with
  // rcx & 7 and fifteen. The slot after either table is never read.
  run("switch_correlated_index_3", Config::Static,
      makePe(hex("4889c84883e0034889ca4883e2034801d0488d1534000000486304824801d0ffe0"
                 "b801000000c3b802000000c3b803000000c3b804000000c3b805000000c3b806000000c3"
                 "b807000000c390d5ffffffdbffffffe1ffffffe7ffffffedfffffff3fffffff9ffffff")),
      {{0}, {3}}, returns({1, 7}));
  run("switch_correlated_index_7", Config::Static,
      makePe(hex("4889c84883e0074889ca4883e2074801d0488d1564000000486304824801d0ffe0"
                 "b801000000c3b802000000c3b803000000c3b804000000c3b805000000c3b806000000c3"
                 "b807000000c3b808000000c3b809000000c3b80a000000c3b80b000000c3b80c000000c3"
                 "b80d000000c3b80e000000c3b80f000000c390"
                 "a5ffffffabffffffb1ffffffb7ffffffbdffffffc3ffffffc9ffffffcfffffffd5ffffff"
                 "dbffffffe1ffffffe7ffffffedfffffff3fffffff9ffffff")),
      {{0}, {7}}, returns({1, 15}));
  // for (i = 40; i; --i, ecx = ror(ecx, 2)) switch (ecx & 3): a small
  // interpreter. Its 4^40 paths need a loop join, after which Guarded no longer
  // trusts the table bytes and retries with recovery, which checks each target.
  const auto interpreter = makePe(
      hex("4531d241b92800000089c883e0034c8d050b000000496304804c01c0ffe0669010000000"
          "160000001c000000210000004183c201eb0f4183f203eb0941d1e2eb044183ea07c1c902"
          "41ffc975bc4489d0c3"));
  run("interpreter_loop_recovered", Config::Guarded, interpreter,
      {{0}, {0x1b}, {0x12345678}}, returns({0x28, 0xffffffea, 0xfffffbdf}));
  // switch (ecx & 3), whose case 0 runs another switch; then a loop on
  // (edx & 3) + 1. Plain lifting follows both switches. Recovery alone hands
  // off at the second one, so the automatic retry must not replace the result.
  // RAX ends as the address of the last case.
  run("retry_keeps_resolved_switches", Config::GuardedFlat,
      makePe(hex("89c84881ec0002000083e003488d0d09000000486304814801c8ffe0"
                 "100000004c000000510000005600000083e003488d0d09000000486304814801c8ffe0"
                 "10000000150000001a0000001f000000e90f000000e90a000000e905000000e900000000"
                 "e90f000000e90a000000e905000000e900000000"
                 "4189d54183e50341ffc541ffcd0f85f7ffffff4881c400020000c3")),
      {{0, 1}, {1, 3}, {3, 0}}, returns({0x14000104f, 0x140001068, 0x140001072}))
      .map_image = true;
  // main calls g twice, g calls f twice, and f is a switch on eax & 3 that
  // leaves the case address in RAX. Conditional jumps between the calls multiply
  // the paths past the instruction limit; the retry joins them instead.
  run("limit_refusal_recovered", Config::GuardedFlat,
      makePe(hex("89c84881ec00020000e97c0000004881ec80000000e9460000004881ec8000000083e003488d0d09"
                 "000000486304814801c8ffe010000000150000001a0000001f000000e90f000000e90a000000e905"
                 "000000e9000000004881c480000000c3e8b5ffffffe8b0ffffff85d50f8a0e0000006644014c2411"
                 "4110d4e90000000089c34881c480000000c3e87fffffffe87affffff6631f14080e300448b5424204881c4000200004839c8c3")),
      {{0, 5}, {1, 5}, {2, 5}, {3, 5}},
      returns({0x140001044, 0x140001049, 0x14000104e, 0x140001053}))
      .map_image = true;
  // for (i = 9; i; --i, ecx = ror(ecx, 1)) if (ecx & 1) r10d += ecx; then a
  // jump through RAX to the next instruction. The 512 paths fit the instruction
  // limit, so only the retry for oversized results joins them.
  const auto fitting_paths = makePe(
      hex("4531d241b809000000f6c10174034101cad1c941ffc875f1488d0502000000ffe04489d0c3"));
  run("fitting_paths_keep_values", Config::Guarded, fitting_paths, {{0}, {1}, {3}},
      returns({0, 1, 0x80000004}));
  run("fitting_paths_are_joined", Config::Guarded, fitting_paths, {{}}, "simplified")
      .max_operations = 100;
  // Calls f twice. f switches on eax & 3 and leaves the case address in RAX, so
  // the second call takes a case that depends on the first. Recovery finds
  // case 3 only in the first call and has to offer it to the second one too.
  run("switch_in_two_calls_recovered", Config::GuardedFlat,
      makePe(hex("89c866904881ec00020000664433442428e9600000004881ec8000000083e003488d0d09000000"
                 "486304814801c8ffe0100000001a0000001f0000002400000066014c244be924000000"
                 "e91f000000e91a0000004189d54183e50341ffc541ffcd0f85f7fffffff6e8e900000000"
                 "4881c480000000c3e89bffffffe896ffffff4881c400020000c3")),
      {{0, 1}, {1, 2}, {2, 3}, {3, 0}},
      returns({0x140001040, 0x14000104f, 0x140001b90, 0x140001040}))
      .map_image = true;
  // switch (ecx & 3): case 1 leads to a second switch, the others straight to a
  // loop on (edx & 3) + 1. The search for targets must not spend its allowance
  // on that loop before it has seen the second switch.
  auto& beside_loop = run(
      "switch_beside_loop_recovered", Config::GuardedFlat,
      makePe(hex("89c84881ec0002000083e003488d0d09000000486304814801c8ffe01000000015000000"
                 "5100000056000000e94600000083e003488d0d09000000486304814801c8ffe010000000"
                 "150000001a0000001f000000e90f000000e90a000000e905000000e900000000"
                 "e90a000000e905000000e9000000004189d54183e50341ffc541ffcd0f85f7ffffff"
                 "4881c400020000c3")),
      {{0, 0}, {1, 3}, {2, 1}, {3, 2}},
      returns({0x14000102c, 0x140001059, 0x14000106d, 0x140001072}));
  beside_loop.recover_dispatch = true;
  beside_loop.map_image = true;
  // switch (ecx & 3); a loop on (edx & 3) + 1; switch (edx & 3)
  run("switch_after_loop_recovered", Config::Guarded,
      makePe(hex("4531d289c883e0034c8d0509000000496304804c01c0ffe010000000160000001c00000021"
                 "0000004183c201eb0f4183f203eb0941d1e2eb044183ea074189d34183e30341ffc34501da"
                 "41ffcb75f889d083e0034c8d0509000000496304804c01c0ffe010000000160000001c0000"
                 "00210000004183c201eb0f4183f203eb0941d1e2eb044183ea074489d0c3")),
      {{0, 0}, {1, 3}, {2, 1}}, returns({3, 6, 0}))
      .recover_dispatch = true;
  // mov rdi,rcx; mov eax,5ah; mov ecx,4; lea r11,[h]; rep stosb; jmp r11;
  // h: mov eax,42; ret
  run("target_across_rep_stos", Config::Guarded,
      makePe(hex("4889cfb85a000000b9040000004c8d1d05000000f3aa41ffe3b82a000000c3")), {{}},
      returns({42}))
      .data_pointer = true;
  // lea rdx,[h]; mov rcx,-1; pext rax,rdx,rcx; jmp rax; h: mov eax,42; ret
  run("target_through_constant_pext", Config::Guarded,
      makePe(hex("488d150e00000048c7c1ffffffffc4e2eaf5c1ffe0b82a000000c3")), {{}}, returns({42}));

  // == Instruction coverage ==
  // XMM registers start as all ones, so zeroing is observable.

  run("xorps_zero", Config::Guarded, makePe(hex("0f57c066480f7ec0c3")), {{}}, returns({0}));
  run("pcmpeqb_pmovmskb", Config::Guarded, makePe(hex("660f74c0660fd7c0c3")), {{}},
      returns({0xffff}));
  run("cvtsi2sd", Config::Guarded, makePe(hex("f20f2ac166480f7ec0c3")), {{0xffffffff}, {2}},
      returns({0xbff0000000000000, 0x4000000000000000}));
  run("shlx", Config::Guarded, makePe(hex("c4e2e9f7c1c3")), {{3, 65}, {1, 63}},
      returns({6, 0x8000000000000000}));
  run("endbr64", Config::Guarded, makePe(hex("f30f1efab82a000000c3")), {{}}, returns({42}));
  run("rep_ret", Config::Guarded, makePe(hex("f3c3")), {{}}, returns({0}));
  run("jrcxz", Config::Guarded, makePe(hex("b801000000e305b802000000c3")), {{0}, {1}},
      returns({1, 2}));
  run("lodsb", Config::Guarded, makePe(hex("4889ce83c8ffacc3")), {{}}, returns({0xffffff00}))
      .data_pointer = true;
  run("lock_inc", Config::Guarded, makePe(hex("f0ff018b01c3")), {{}}, returns({1}))
      .data_pointer = true;

  // == MBA: at most this many operations may survive ==

  simplify("mba_add", "4889c84831d04989c84921d04a8d0440c3", 1);     // (x^y) + 2(x&y) = x+y
  simplify("mba_sub", "4889d048f7d04801c848ffc0c3", 1);             // ~y + x + 1 = x-y
  simplify("mba_add3", "4889c84831d04989c94921d14a8d04484989c14d21c14c31c04a8d0448c3", 2);
  simplify("opaque_square_mod_4", "89c80fafc183e003d1e8c3", 0);     // (x*x & 3) >> 1 = 0
  // (x|y) - 2(x&y) + (x&y) = x^y
  simplify("mba_xor_scaled", "4889c84809d04989c84921d04d89c149d1e14c29c84c01c0c3", 1);
  // (x&y)(x|y) + (x&~y)(~x&y) = x*y
  simplify("mba_mul",
           "4889c84821d04989c84909d0490fafc04989d149f7d14921c94989ca49f7d24921d24d0fafca4c01c8c3", 1);
  // (x^y^z) + 2((x&y) | ((x^y)&z)) - x - y - z = 0
  simplify("mba_zero_3_variables",
           "4889c84831d04c31c04989c94921d14989ca4931d24d21c24d09d14a8d04484829c84829d04c29c0c3", 0);
  // t = (x&y) | (~x&z); t - (t | (y&z)) = 0
  simplify("bitwise_consensus",
           "4889c84821d04989c949f7d14d21c14989d24d21c24c09c84989c34d09d34c29d8c3", 0);
  // x*x == 7*y*y - 1 has no solution modulo 2^32, so eax is always 1.
  simplify("opaque_7y2_minus_1", "89c80fafc04489c20fafd2448d14d5000000004129d241ffca4439d0"
                                 "b8010000007505b802000000c3", 0);

  // == Values that Static mode proves equal ==

  // rax = ror(rol(rcx ^ rdx, 56), 56) ^ rdx = rcx
  simplify("rotated_key_cancels", "4889c84831d048c1c03848c1c8384831d0c3", 0);
  // if (cl & 8) x = rol(x ^ k, 56); else x += k; then the same test undoes it.
  simplify("same_condition_undoes_encoding",
           "4889c8f6c10874094831d048c1c038eb034801d0"
           "f6c108740948c1c0084831d0eb034829d0c3",
           0);
  // Lookalikes: rotating back by 55, and testing bit 2 the second time.
  run("rotated_key_remains", Config::Static, makePe(hex("4889c84831d048c1c03848c1c8374831d0c3")),
      {{1, 0}, {0x8000000000000000, 0}, {1, 2}}, returns({2, 1, 4}));
  run("different_condition_keeps_encoding", Config::Static,
      makePe(hex("4889c8f6c10874094831d048c1c038eb034801d0"
                 "f6c104740948c1c0084831d0eb034829d0c3")),
      {{0, 1}, {12, 1}, {8, 0}, {4, 1}}, returns({0, 12, 0x800000000000000, 0x501}));
  // u = c - (edx & 31); (u ^ (c + 1)) + ~(2u & 20) = edx & 31
  simplify("bounded_value_through_masks", "4889d083e01f48c7c1f4bd0cb24829c14889c84835f5bd0cb24801c9"
                                          "83e11448f7d14801c8c3", 1);
  // u = ~d - ecx; (~u & m) - (u & d) = ecx, as m and d split the 33 bits of the sum.
  simplify("complementary_masks_cover_sum", "89c848c7c1efd654b54829c148baefd654b5010000004889d04821c8"
                                            "4831d04881e11029ab4a4829c8c3", 1);
  // Lookalike: m lacks bit 0.
  run("masks_miss_a_bit", Config::Static,
      makePe(hex("89c848c7c1efd654b54829c148baeed654b5010000004889d04821c8"
                 "4831d04881e11029ab4a4829c8c3")),
      {{0}, {1}, {2}}, returns({0, 0, 2}));
  // w = rol(edx, 5) + 4d39d78h. Returns rcx ^ ffffffffh if cl & 8, else
  // rcx ^ ((w << 32) - w + ffffffffh) ^ ((w << 32) + w). The halves share no
  // bit, so w cancels and both are equal.
  simplify("disjoint_halves_cancel",
           "89d0c1c00505789dd3044989c049c1e0204d89c14929c141baffffffff4d01d14901c0"
           "4931c9f6c10874094531c04989c94d31d14c89c84c31c0c3", 1);
  // Lookalike: w << 31 overlaps w.
  run("overlapping_halves", Config::Static,
      makePe(hex("89d0c1c00505789dd3044989c049c1e01f4d89c14929c141baffffffff4d01d14901c0"
                 "4931c9f6c10874094531c04989c94d31d14c89c84c31c0c3")),
      {{0, 0x8000000}, {5, 0x18000003}, {8, 1}},
      returns({0x1ffffffff, 0x3fffffffa, 0xfffffff7}));
  // rcx is encoded twice, with keys rdx and ~rdx, each time by XOR or by adding
  // as bit 0 of rdx and bit 1 of rcx say. Bit 2 of rdx picks a copy with its key
  // and its bit, which then decode it.
  const std::string encode_twice =
      "4989d149f7d1488d04114989c84931d0f6c201490f45c0"
      "4e8d14094989c84d31c8f6c1024d0f45d0"
      "4189d34183e3014189c841d1e84183e001f6c204490f45c2450f45d84889d1";
  const std::string decode = "490f45c94989c04931c84829c84585db490f45c0c3";
  simplify("joint_choice_undoes_encoding", encode_twice + decode, 0);
  // x = rcx, encoded and decoded like that; y = (x - (x & 1)) ^ (x & 1); returns
  // y + (y & 1). Bit 0 of that XOR needs bit 0 of x, which is the same XOR.
  run("low_bit_of_own_xor", Config::Static,
      makePe(hex("4889ce" + encode_twice + decode.substr(0, decode.size() - 2) +
                 "4989c04883e6014929f04931f04c89c04883e0014c01c0c3")),
      {{0, 1}, {5, 3}, {7, 2}, {4, 4}}, returns({0, 6, 8, 4}));
  // r8d = (ecx >> 3) & 1; rax = rcx, encoded with rdx by XOR if r8d is 0 and by
  // adding if it is 1; decoded by testing r8d == 0 and then r8d == 1.
  const std::string encode_by_number = "4189c841c1e8034183e0014889c84989c94931d1488d04114585c0490f44c1"
                                       "4989c14931d14989c24929d24585c0490f44c14183f801";
  simplify("number_picks_decoder", encode_by_number + "490f44c2c3", 0);
  // Lookalike: the second test is r8d == 2, which never holds.
  run("number_picks_no_decoder", Config::Static,
      makePe(hex("4189c841c1e8034183e0014889c84989c94931d1488d04114585c0490f44c1"
                 "4989c14931d14989c24929d24585c0490f44c14183f802490f44c2c3")),
      {{1, 2}, {8, 2}, {9, 1}}, returns({1, 0xa, 0xa}));
  // Lookalike: bit 3 picks the key.
  run("separate_choice_keeps_encoding", Config::Static, makePe(hex(encode_twice + "f6c208" + decode)),
      {{5, 4}, {5, 12}, {5, 8}, {5, 1}}, returns({0xfffffffffffffffc, 5, 0x16, 5}));
  // r8d = rol(ecx, 5) + 12345678h, r9 = r8 * (2^32 + 1), eax = edx & 31. If
  // cl & 8, rax = rol(rax ^ r9, 56) and al = (rax >> 56) ^ r8b; otherwise r9 is
  // added and r8 subtracted. Returns al, which is edx & 31 again.
  const std::string narrow_encode =
      "4189c841c1c0054181c0785634124d89c149c1e1204d09c189d083e01f"
      "f6c10874094c31c848c1c038eb034c01c8f6c108";
  simplify("narrow_value_undoes_encoding", narrow_encode + "740948c1e8384c31c0eb034c29c00fb6c0c3", 1);
  // Lookalike: shifts back by 55.
  run("narrow_value_keeps_encoding", Config::Static,
      makePe(hex(narrow_encode + "740948c1e8374c31c0eb034c29c00fb6c0c3")),
      {{0, 1}, {8, 0}, {8, 3}}, returns({1, 0x88, 0x8e}));
  // for (eax = 1; --rcx; eax = 0): the exit test says nothing about the
  // iteration that set eax.
  run("loop_flag_from_earlier_iteration", Config::Static,
      makePe(hex("b80100000048ffc9740431c0ebf7c3")), {{1}, {2}, {5}}, returns({1, 0, 0}));
  return all;
}

// --- child: run one case ----------------------------------------------------

struct Host {
  Memory memory;
  std::uint64_t calls = 0;
  std::uint64_t accepted = 0;
};

std::uint32_t hostRead(void* context, std::uint64_t address, std::uint32_t size,
                       std::uint64_t* value) {
  return readMemory(&static_cast<Host*>(context)->memory, address, size, value);
}

std::uint32_t hostWrite(void* context, std::uint64_t address, std::uint32_t size,
                        std::uint64_t value) {
  return writeMemory(&static_cast<Host*>(context)->memory, address, size, value);
}

// Returns the number of calls so far, through the pushed return address.
std::uint32_t hostCall(void* context, GuestCpuStateV1* frame) {
  auto& host = *static_cast<Host*>(context);
  if (host.calls == host.accepted) {
    return static_cast<std::uint32_t>(GuestHostCallStatus::Declined);
  }
  frame->gpr[0] = ++host.calls;
  readMemory(&host.memory, frame->gpr[4], 8, &frame->rip);
  frame->gpr[4] += 8;
  return static_cast<std::uint32_t>(GuestHostCallStatus::Completed);
}

bool isFlat(Config config) {
  return config == Config::GuardedFlat || config == Config::StaticFlat;
}

std::string execute(const Case& test, const std::string& ir) {
  auto compiled = compile(ir);
  if (!compiled) {
    return "does not compile";
  }
  void* const base = reinterpret_cast<void*>(kEntryVa & ~std::uint64_t{0xffff});
  if (test.map_image) {
    const std::size_t size = test.image.size() - kSectionRawOffset;
    if (VirtualAlloc(base, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) != base) {
      return "image address is in use";
    }
    std::memcpy(reinterpret_cast<void*>(kEntryVa), test.image.data() + kSectionRawOffset, size);
  }
  std::string outcome;
  for (const auto& input : test.inputs) {
    // Flat guest addresses are host addresses.
    std::array<std::uint64_t, 2> flat_data{};
    std::vector<std::uint64_t> flat_stack(512);
    Host host;
    host.accepted = test.host_calls;
    for (std::size_t index = kSectionRawOffset; index < test.image.size() && !isFlat(test.config);
         ++index) {
      host.memory.bytes[kEntryVa + index - kSectionRawOffset] = test.image[index];
    }
    for (const auto& [address, value] : test.loader_writes) {
      host.memory.put(address, value, 8);
    }
    host.memory.put(kGuestStack, 0, 8);
    host.memory.put(kGuestData, 0, 8);
    host.memory.put(kGuestData + 8, 0, 8);
    GuestMemoryV1 memory{};
    memory.context = &host;
    memory.read = hostRead;
    memory.write = hostWrite;
    memory.atomic_rmw = [](void* context, std::uint64_t address, std::uint32_t size,
                           mergen::v2::GuestAtomicMemoryOperation operation,
                           std::uint64_t operand, std::uint64_t, std::uint64_t* old) {
      // The fixture runs on a single thread; the callback owns this whole transaction.
      if (operation != mergen::v2::GuestAtomicMemoryOperation::Add) {
        return std::uint32_t{1};
      }
      const auto status = hostRead(context, address, size, old);
      return status != 0 ? status : hostWrite(context, address, size, *old + operand);
    };
    memory.host_call = hostCall;
    GuestCpuStateV1 state{};
    std::fill_n(&state.xmm[0][0], sizeof state.xmm, std::uint8_t{0xff});
    state.gpr[1] = input.rcx;
    state.gpr[2] = input.rdx;
    state.gpr[4] = isFlat(test.config) ? reinterpret_cast<std::uint64_t>(&flat_stack[256])
                                       : kGuestStack;
    if (test.data_pointer) {
      state.gpr[1] += isFlat(test.config) ? reinterpret_cast<std::uint64_t>(flat_data.data())
                                          : kGuestData;
    }
    state.rip = kEntryVa;
    state.rflags = 0x202;
    state.mxcsr = 0x1f80;
    const auto exit = compiled->function(&state, &memory);
    outcome += (outcome.empty() ? "exit " : "; exit ") + std::to_string(exit) + " rax " +
               number(state.gpr[0]);
  }
  if (test.map_image) {
    VirtualFree(base, 0, MEM_RELEASE);
  }
  return outcome;
}

// Operations left in the optimized function, and whether it can observe an
// undefined value.
struct Shape {
  unsigned operations = 0;
  bool undefined = false;
};

std::optional<Shape> inspect(const std::string& ir) {
  llvm::LLVMContext context;
  llvm::SMDiagnostic error;
  auto module = llvm::parseAssemblyString(ir, error, context);
  const auto* function = module ? module->getFunction("lifted") : nullptr;
  if (function == nullptr) {
    return std::nullopt;
  }
  Shape shape;
  for (const auto& instruction : llvm::instructions(*function)) {
    shape.operations += llvm::isa<llvm::BinaryOperator>(instruction);
    for (const auto& operand : instruction.operands()) {
      // Poison is an UndefValue too.
      shape.undefined |= llvm::isa<llvm::UndefValue>(operand.get());
    }
  }
  return shape;
}

std::string observe(const Case& test) {
  LiftRequest request;
  request.image = test.image;
  request.entry = Va{kEntryVa};
  request.options.mode = test.config == Config::Static || test.config == Config::StaticFlat
                             ? LiftMode::Static
                             : LiftMode::Guarded;
  request.options.memory = isFlat(test.config) ? MemoryModel::Flat : MemoryModel::Callback;
  request.options.host_calls = test.host_calls != 0;
  request.options.recover_dispatch = test.recover_dispatch;
  if (test.max_operations) {
    request.options.live = LiveOutputs{1, false, false, false, false};
  }
  auto lifted = LiftService{}.lift(std::move(request));
  if (!lifted) {
    return "refused " + std::string(codeName(lifted.error().code));
  }
  const auto shape = inspect(lifted.value().optimized_ir);
  if (!shape) {
    return "optimized IR does not parse";
  }
  if (shape->undefined) {
    return "optimized IR uses undef or poison";
  }
  if (test.max_operations) {
    return shape->operations <= *test.max_operations ? "simplified" : "not simplified";
  }
  const auto raw = execute(test, lifted.value().raw_ir);
  const auto optimized = execute(test, lifted.value().optimized_ir);
  return raw == optimized ? optimized : "raw " + raw + " / optimized " + optimized;
}

// --- parent: run a case in a child process ------------------------------------

std::string observeInChild(const std::string& program, const Case& test) {
  llvm::SmallString<128> output;
  if (llvm::sys::fs::createTemporaryFile("mergen-weak-spot", "txt", output)) {
    return "no temporary file";
  }
  const llvm::FileRemover remover(output);
  const std::optional<llvm::StringRef> redirects[] = {llvm::StringRef(""), output.str(),
                                                      llvm::StringRef("")};
  std::string error;
  bool launch_failed = false;
  const auto start = std::chrono::steady_clock::now();
  const int code =
      llvm::sys::ExecuteAndWait(program, {program, "--case", test.name}, std::nullopt, redirects,
                                kTimeoutSeconds, kMemoryLimitMb, &error, &launch_failed);
  if (launch_failed) {
    return "launch failed: " + error;
  }
  if (code != 0) {
    // LLVM reports a killed child on Windows as an ordinary exit code 1.
    const auto elapsed = std::chrono::steady_clock::now() - start;
    return elapsed >= std::chrono::seconds(kTimeoutSeconds) ? "timeout" : "crash";
  }
  auto text = llvm::MemoryBuffer::getFile(output, true);
  return text ? (*text)->getBuffer().trim().str() : "no output";
}

} // namespace

int main(int argc, char** argv) {
  const auto all = cases();
  if (argc == 3 && std::string_view(argv[1]) == "--case") {
    llvm::sys::DisableSystemDialogsOnCrash();
    llvm::InitializeNativeTarget();
    llvm::InitializeNativeTargetAsmPrinter();
    for (const auto& test : all) {
      if (test.name == argv[2]) {
        std::cout << observe(test) << '\n';
        return 0;
      }
    }
    std::cerr << "unknown case\n";
    return 2;
  }
  const bool strict = argc == 2 && std::string_view(argv[1]) == "--strict";
  if (argc != 1 && !strict) {
    std::cerr << "usage: weak_spots [--strict | --case <name>]\n";
    return 2;
  }
  const auto program =
      llvm::sys::fs::getMainExecutable(argv[0], reinterpret_cast<void*>(&observeInChild));
  bool ok = true;
  unsigned gaps = 0;
  for (const auto& test : all) {
    const auto outcome = observeInChild(program, test);
    if (outcome == test.want) {
      ok &= expect(strict || test.gap.empty(),
                   test.name + ": fixed, delete its gap (" + test.gap + ")");
    } else if (!strict && !test.gap.empty() && outcome == test.gap) {
      ++gaps;
      std::cout << "GAP: " << test.name << ": " << outcome << "\n     want " << test.want << '\n';
    } else {
      ok = expect(false, test.name + ": " + outcome + "\n     want " + test.want +
                             (strict || test.gap.empty() ? "" : "\n     known gap " + test.gap));
    }
  }
  std::cout << all.size() << " cases, " << gaps << " known gaps\n";
  return ok ? 0 : 1;
}
