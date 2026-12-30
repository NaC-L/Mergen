#include "mergen/v2/CpuStateAbi.hpp"
#include "mergen/v2/LiftService.hpp"
#include "../src/ir/PrivateSlotFolding.hpp"

#include "support/LiftedExecution.hpp"
#include "support/PeFixtureBuilder.hpp"
#include "support/TestSupport.hpp"

#include <llvm/IR/InstIterator.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/Verifier.h>
#include <llvm/Support/TargetSelect.h>
#include <llvm/Support/raw_ostream.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <cstring>
#include <memory>
#include <new>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using namespace mergen::v2;
using namespace mergen::v2::tests::support;
using Bytes = std::vector<std::uint8_t>;

constexpr std::uint32_t kDataRva = 0x2000;
constexpr std::uint32_t kDataSize = 0x200;
constexpr std::uint32_t kImageSize = 0x3000;
// Offsets in the private section.
constexpr std::uint32_t kSlot = 0x00;
constexpr std::uint32_t kInitialized = 0x10;
constexpr std::uint32_t kLeft = 0x20;
constexpr std::uint32_t kRight = 0x30;
constexpr std::uint32_t kBuffer = 0x100;

// Flat lifts dereference guest addresses, so the image lives where its headers
// say it does.
struct Image {
  struct Release {
    void operator()(std::uint8_t* bytes) const {
      ::operator delete(bytes, std::align_val_t{0x10000});
    }
  };
  std::unique_ptr<std::uint8_t, Release> memory{
      static_cast<std::uint8_t*>(::operator new(kImageSize, std::align_val_t{0x10000}))};

  std::uint64_t base() const { return reinterpret_cast<std::uintptr_t>(memory.get()); }
  std::uint64_t data(std::uint32_t offset) const { return base() + kDataRva + offset; }
  std::uint32_t read(std::uint32_t offset) const {
    std::uint32_t value = 0;
    std::memcpy(&value, memory.get() + kDataRva + offset, sizeof(value));
    return value;
  }
};

Bytes initialData() {
  Bytes data(kDataSize);
  for (std::size_t index = 0; index < data.size(); ++index) {
    data[index] = static_cast<std::uint8_t>(index * 7 + 3);
  }
  return data;
}

std::uint32_t initialValue(std::uint32_t offset) {
  std::uint32_t value = 0;
  std::memcpy(&value, initialData().data() + offset, sizeof(value));
  return value;
}

// makePe plus a writable ".vmdat" section.
Bytes makeImage(const Bytes& code, std::uint64_t base) {
  Bytes image = makePe(code);
  constexpr std::size_t section = kOptionalHeaderOffset + 0xf0 + 40;
  constexpr std::uint32_t raw = kSectionRawOffset + kSectionRawSize;
  writeU16(image, 0x84 + 2, 2);
  writeU64(image, kOptionalHeaderOffset + 24, base);
  writeU32(image, kOptionalHeaderOffset + 56, kImageSize);
  std::memcpy(image.data() + section, ".vmdat", 6);
  writeU32(image, section + 8, kDataSize);
  writeU32(image, section + 12, kDataRva);
  writeU32(image, section + 16, kDataSize);
  writeU32(image, section + 20, raw);
  writeU32(image, section + 36, 0xc0000040);
  const Bytes data = initialData();
  image.insert(image.end(), data.begin(), data.end());
  return image;
}

// `opcode` with a RIP-relative operand in the private section.
void relative(Bytes& code, std::initializer_list<std::uint8_t> opcode, std::uint32_t offset) {
  code.insert(code.end(), opcode);
  const auto end = static_cast<std::uint32_t>(kSectionRva + code.size() + 4);
  const std::uint32_t displacement = kDataRva + offset - end;
  for (unsigned byte = 0; byte < 4; ++byte) {
    code.push_back(static_cast<std::uint8_t>(displacement >> (8 * byte)));
  }
}

LiftRequest makeRequest(const Bytes& code, std::uint64_t base) {
  LiftRequest request{makeImage(code, base), Va{base + kSectionRva}};
  request.options.mode = LiftMode::Static;
  request.options.memory = MemoryModel::Flat;
  request.options.live = {1, true, false, false, false};
  request.options.private_sections = {".vmdat"};
  return request;
}

struct Input {
  std::uint32_t ecx;
  std::uint32_t edx;
  std::uint64_t r8;
  std::uint64_t r9;
};

struct Case {
  const char* name;
  Bytes code;
  std::vector<Input> inputs;
  std::uint32_t (*expected)(const Input&);
  bool removed;
  // Whether a store at a runtime address changes file bytes that are read next.
  // Unless that was known when lifting, the read has to report a mismatch.
  bool (*overwrites)(const Input&) = [](const Input&) { return false; };
};

// Runs a lift on fresh memory and checks EAX, and that removed writes are gone.
bool check(const Case& test, const LiftResult& lifted, const Image& image, bool removed) {
  bool ok = true;
  for (const std::string* ir : {&lifted.raw_ir, &lifted.optimized_ir}) {
    const bool optimized = ir == &lifted.optimized_ir;
    const auto compiled = compile(*ir);
    if (!compiled) {
      return false;
    }
    for (const Input& input : test.inputs) {
      const Bytes data = initialData();
      std::memcpy(image.memory.get() + kDataRva, data.data(), data.size());
      alignas(16) std::array<std::uint8_t, 512> stack{};
      GuestCpuStateV1 state{};
      GuestMemoryV1 memory{};
      state.gpr[1] = input.ecx;
      state.gpr[2] = input.edx;
      state.gpr[4] = reinterpret_cast<std::uintptr_t>(stack.data() + 256);
      state.gpr[8] = input.r8;
      state.gpr[9] = input.r9;
      state.rflags = 2;
      const auto exit = compiled->function(&state, &memory);
      const bool mismatch = !removed && test.overwrites(input);
      ok &= expect(mismatch
                       ? exit == static_cast<unsigned>(LiftExitCode::SpeculationMismatch)
                       : exit == static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                             static_cast<std::uint32_t>(state.gpr[0]) == test.expected(input),
                   std::string(test.name) + (optimized ? " (optimized)" : " (raw)") +
                       ": exit " + std::to_string(exit) + ", eax " +
                       std::to_string(state.gpr[0]) + ", expected " +
                       std::to_string(test.expected(input)));
      if (optimized) {
        const bool untouched =
            std::memcmp(image.memory.get() + kDataRva, data.data(), data.size()) == 0 &&
            std::all_of(stack.begin(), stack.end(), [](std::uint8_t byte) { return byte == 0; });
        ok &= expect(untouched == removed,
                     std::string(test.name) + (removed ? ": private memory is not written"
                                                       : ": visible writes are kept"));
      }
    }
  }
  return ok;
}

bool testExecution() {
  const Image image;
  std::vector<Case> cases;

  Bytes code;
  relative(code, {0x89, 0x0d}, kSlot);        // mov [slot],ecx
  relative(code, {0x8b, 0x05}, kInitialized); // mov eax,[initialized]
  relative(code, {0x03, 0x05}, kSlot);        // add eax,[slot]
  code.insert(code.end(), {0x50, 0x58, 0xc3}); // push rax; pop rax; ret
  const std::vector<Input> plain{{0, 0, 0, 0}, {0xffffffff, 1, 2, 3}, {0x12345678, 0, 0, 0}};
  cases.push_back({"state and stack", code, plain,
                   [](const Input& input) { return input.ecx + initialValue(kInitialized); },
                   true});

  code = {0x89, 0xc8};                          // mov eax,ecx
  relative(code, {0x87, 0x05}, kInitialized);   // xchg [initialized],eax
  relative(code, {0x03, 0x05}, kInitialized);   // add eax,[initialized]
  code.push_back(0xc3);
  cases.push_back({"atomic exchange", code, plain,
                   [](const Input& input) { return input.ecx + initialValue(kInitialized); },
                   true});

  // The store may hit the bytes read next, so their file contents are not enough.
  code = {0x45, 0x0f, 0xb6, 0xc9};                       // movzx r9d,r9b
  relative(code, {0x4c, 0x8d, 0x15}, kBuffer);           // lea r10,[buffer]
  code.insert(code.end(), {0x43, 0x88, 0x14, 0x0a});     // mov [r10+r9],dl
  relative(code, {0x8b, 0x05}, kBuffer + 4);             // mov eax,[buffer+4]
  code.push_back(0xc3);
  cases.push_back({"store at a bounded unknown offset", code,
                   {{0, 0x5a, 0, 0}, {0, 0x5a, 0, 4}, {0, 0x5a, 0, 7}, {0, 0x5a, 0, 0xff08}},
                   [](const Input& input) {
                     const std::uint64_t offset = input.r9 & 0xff;
                     std::uint32_t value = initialValue(kBuffer + 4);
                     if (offset >= 4 && offset < 8) {
                       const auto shift = static_cast<unsigned>(offset - 4) * 8;
                       value = (value & ~(0xffu << shift)) | (input.edx & 0xff) << shift;
                     }
                     return value;
                   },
                   true,
                   [](const Input& input) {
                     return (input.r9 & 0xff) >= 4 && (input.r9 & 0xff) < 8;
                   }});

  relative(code = {}, {0x4c, 0x8d, 0x15}, kLeft);        // lea r10,[left]
  relative(code, {0x4c, 0x8d, 0x1d}, kRight);            // lea r11,[right]
  code.insert(code.end(), {0x45, 0x85, 0xc0,             // test r8d,r8d
                           0x4d, 0x0f, 0x44, 0xd3,       // cmove r10,r11
                           0x41, 0x89, 0x0a});           // mov [r10],ecx
  relative(code, {0x8b, 0x05}, kLeft);                   // mov eax,[left]
  code.push_back(0xc3);
  cases.push_back({"store through one of two pointers", code,
                   {{0x11111111, 0, 0, 0}, {0x22222222, 0, 1, 0}},
                   [](const Input& input) {
                     return input.r8 != 0 ? input.ecx : initialValue(kLeft);
                   },
                   true, [](const Input& input) { return input.r8 != 0; }});

  // With a = r9 ^ 0x216 and K = 0x13579216, (a ^ K) + (2a & 2K) - a = K for any
  // r9, so the store always hits the slot.
  code = {0x4c, 0x89, 0xc8,                               // mov rax,r9
          0x48, 0x35, 0x16, 0x02, 0x00, 0x00,             // xor rax,0x216
          0x4d, 0x89, 0xca,                               // mov r10,r9
          0x49, 0x81, 0xf2, 0x00, 0x90, 0x57, 0x13,       // xor r10,0x13579000
          0x4c, 0x8d, 0x1c, 0x00,                         // lea r11,[rax+rax]
          0x49, 0x81, 0xe3, 0x2c, 0x24, 0xaf, 0x26,       // and r11,0x26af242c
          0x4d, 0x01, 0xda,                               // add r10,r11
          0x49, 0x29, 0xc2};                              // sub r10,rax
  relative(code, {0x4c, 0x8d, 0x1d}, kSlot);              // lea r11,[slot]
  code.insert(code.end(), {0x4f, 0x8d, 0x94, 0x1a, 0xea, 0x6d, 0xa8, 0xec, // lea r10,[r10+r11-K]
                           0x41, 0x89, 0x0a});                             // mov [r10],ecx
  relative(code, {0x8b, 0x05}, kInitialized);             // mov eax,[initialized]
  code.push_back(0xc3);
  cases.push_back({"store at a hidden constant address", code,
                   {{7, 0, 0, 0}, {8, 0, 0, 0x216}, {9, 0, 0, 0xfedcba9876543210}},
                   [](const Input&) { return initialValue(kInitialized); },
                   true});

  // [r8] can be anywhere, including the private section: nothing is removed,
  // and the later read notices the store.
  code = {};
  relative(code, {0x89, 0x0d}, kSlot);          // mov [slot],ecx
  code.insert(code.end(), {0x41, 0x89, 0x10});  // mov [r8],edx
  relative(code, {0x8b, 0x05}, kInitialized);   // mov eax,[initialized]
  code.push_back(0xc3);
  cases.push_back({"store through an unknown pointer", code,
                   {{7, 0x33333333, image.data(kInitialized), 0},
                    {7, 0x44444444, image.data(kRight), 1}},
                   [](const Input& input) {
                     return input.r9 == 0 ? input.edx : initialValue(kInitialized);
                   },
                   false, [](const Input& input) { return input.r9 == 0; }});

  bool ok = true;
  for (const Case& test : cases) {
    LiftRequest request = makeRequest(test.code, image.base());
    const auto lifted = LiftService{}.lift(request);
    request.options.private_sections.clear();
    const auto plain_lift = LiftService{}.lift(std::move(request));
    if (!expect(lifted && plain_lift, std::string(test.name) + " lifts")) {
      return false;
    }
    const RecoveryReport& report = lifted.value().recovery;
    ok &= expect(report.private_memory_removed == test.removed &&
                     report.options.private_sections == std::vector<std::string>{".vmdat"} &&
                     report.options.stack_outside_image &&
                     !plain_lift.value().recovery.private_memory_removed,
                 std::string(test.name) + ": the report says what was removed");
    ok &= check(test, lifted.value(), image, test.removed);
    ok &= check(test, plain_lift.value(), image, false);
  }
  return ok;
}

// private_stack drops writes below the entry RSP and nothing else.
bool testPrivateStack() {
  const Image image;
  Bytes code = {0x48, 0x8d, 0x44, 0x24, 0xc0,        // lea rax,[rsp-0x40]
                0x49, 0x89, 0xc2,                    // mov r10,rax
                0x48, 0x83, 0xe0, 0xf0,              // and rax,-16
                0x49, 0x83, 0xca, 0x0f,              // or r10,15
                0x89, 0x48, 0x08,                    // mov [rax+8],ecx
                0x66, 0x41, 0x89, 0x52, 0xf9};       // mov [r10-7],dx
  relative(code, {0x89, 0x15}, kSlot);               // mov [slot],edx
  code.insert(code.end(), {0x8b, 0x40, 0x08, 0xc3}); // mov eax,[rax+8]; ret
  LiftRequest request = makeRequest(code, image.base());
  request.options.private_sections.clear();
  request.options.private_stack = true;
  LiftRequest guarded = request;
  guarded.options.mode = LiftMode::Guarded;
  const auto refused = LiftService{}.lift(std::move(guarded));
  bool ok = expect(!refused && refused.error().code == DiagnosticCode::LiftInvalidOptions,
                   "private_stack needs static mode");
  const auto lifted = LiftService{}.lift(std::move(request));
  if (!expect(static_cast<bool>(lifted), "private stack lifts")) {
    return false;
  }
  const RecoveryReport& report = lifted.value().recovery;
  ok &= expect(report.private_memory_removed && report.options.private_stack &&
                   report.options.stack_outside_image && report.options.private_sections.empty(),
               "the report says that only the stack is private");
  const auto compiled = compile(lifted.value().optimized_ir);
  if (!compiled) {
    return false;
  }
  for (std::size_t alignment = 0; alignment < 16; ++alignment) {
    alignas(16) std::array<std::uint8_t, 512> stack{};
    GuestCpuStateV1 state{};
    GuestMemoryV1 memory{};
    state.gpr[1] = 0x11223344;
    state.gpr[2] = 0xaabbccdd;
    state.gpr[4] = reinterpret_cast<std::uintptr_t>(stack.data() + 256 + alignment);
    const auto exit = compiled->function(&state, &memory);
    std::uint32_t slot = 0;
    std::memcpy(&slot, image.memory.get() + kDataRva + kSlot, sizeof(slot));
    ok &= expect(exit == static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                     static_cast<std::uint32_t>(state.gpr[0]) == 0x1122ccdd,
                 "an aligned private stack keeps its values");
    ok &= expect(slot == 0xaabbccdd, "private_stack keeps writes to sections");
    ok &= expect(std::all_of(stack.begin(), stack.end(),
                             [](std::uint8_t byte) { return byte == 0; }),
                 "private_stack drops writes below the entry RSP");
  }
  return ok;
}

// x + key == key only holds for x == 0, and only with the key that encoded x.
// A small VM: every handler ends in mov rax,[rsi]; add rsi,8; jmp rax. The
// program has four branches on bits of ecx that skip a handler or not.
bool testJoinedVmBranches() {
  constexpr unsigned rounds = 4;
  const Image image;
  const std::uint64_t code_base = image.base() + kSectionRva;
  Bytes code;
  const auto quad = [&](std::uint64_t value) {
    for (unsigned byte = 0; byte < 8; ++byte) {
      code.push_back(static_cast<std::uint8_t>(value >> (8 * byte)));
    }
  };
  const auto handler = [&](std::initializer_list<Bytes> parts) {
    const std::uint64_t address = code_base + code.size();
    for (const Bytes& part : parts) {
      code.insert(code.end(), part.begin(), part.end());
    }
    code.insert(code.end(), {0x48, 0x8b, 0x06, 0x48, 0x83, 0xc6, 0x08, 0xff, 0xe0});
    return address;
  };
  handler({{0x31, 0xd2}, {0x48, 0xbe, 0, 0, 0, 0, 0, 0, 0, 0}}); // xor edx,edx; mov rsi,program
  const std::uint64_t mix = handler({{0x8d, 0x54, 0x52, 0x01}}); // lea edx,[rdx+rdx*2+1]
  const std::uint64_t blend = handler({{0x31, 0xca}});           // xor edx,ecx
  Bytes hidden; // Enough NOTs that the mask is not a small set of values.
  for (unsigned count = 0; count < 20; ++count) {
    hidden.insert(hidden.end(), {0x49, 0xf7, 0xd2}); // not r10
  }
  const std::uint64_t branch = handler({{0x41, 0x89, 0xca,         // mov r10d,ecx
                                         0x41, 0x83, 0xe2, 0x01,   // and r10d,1
                                         0x49, 0xf7, 0xda},        // neg r10
                                        hidden,
                                        {0x4c, 0x8b, 0x06,         // mov r8,[rsi]
                                         0x4c, 0x8b, 0x4e, 0x08,   // mov r9,[rsi+8]
                                         0x4d, 0x31, 0xc1,         // xor r9,r8
                                         0x4d, 0x21, 0xd1,         // and r9,r10
                                         0x4d, 0x31, 0xc8,         // xor r8,r9
                                         0x4c, 0x89, 0xc6,         // mov rsi,r8
                                         0xd1, 0xe9}});            // shr ecx,1
  const std::uint64_t leave = code_base + code.size();
  code.insert(code.end(), {0x89, 0xd0, 0xc3}); // mov eax,edx; ret
  code.resize((code.size() + 15) / 16 * 16, 0xcc);
  const std::uint64_t program = code_base + code.size();
  for (unsigned byte = 0; byte < 8; ++byte) {
    code[4 + byte] = static_cast<std::uint8_t>(program >> (8 * byte));
  }
  for (unsigned round = 0; round < rounds; ++round) {
    const std::uint64_t start = code_base + code.size();
    quad(branch);
    quad(start + 24); // Where a clear bit leads, and a set one.
    quad(start + 32);
    quad(mix);
    for (const std::uint64_t next : {mix, blend, mix, mix, mix, mix}) {
      quad(next);
    }
  }
  quad(leave);
  if (!expect(code.size() <= kSectionRawSize, "the VM fits in the code section")) {
    return false;
  }
  std::memcpy(image.memory.get() + kSectionRva, code.data(), code.size());

  LiftRequest request = makeRequest(code, image.base());
  request.options.private_sections.clear();
  request.options.stack_outside_image = true;
  request.limits.max_instructions = 500; // Separate paths need more.
  const auto lifted = LiftService{}.lift(std::move(request));
  if (!expect(static_cast<bool>(lifted), "the sides of VM branches are joined")) {
    return false;
  }
  const auto compiled = compile(lifted.value().optimized_ir);
  if (!compiled) {
    return false;
  }
  bool ok = true;
  for (std::uint32_t input = 0; input < 64; ++input) {
    const std::uint32_t ecx = input | input << 13 | 0x5a000000;
    std::uint32_t rest = ecx;
    std::uint32_t expected = 0;
    const auto mixed = [&] { expected = expected * 3 + 1; };
    for (unsigned round = 0; round < rounds; ++round) {
      const bool skip = (rest & 1) != 0;
      rest >>= 1;
      if (!skip) {
        mixed();
      }
      mixed();
      expected ^= rest;
      mixed();
      mixed();
      mixed();
      mixed();
    }
    alignas(16) std::array<std::uint8_t, 256> stack{};
    GuestCpuStateV1 state{};
    GuestMemoryV1 memory{};
    state.gpr[1] = ecx;
    state.gpr[4] = reinterpret_cast<std::uintptr_t>(stack.data() + 128);
    const auto exit = compiled->function(&state, &memory);
    ok &= expect(exit == static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                     static_cast<std::uint32_t>(state.gpr[0]) == expected,
                 "joined VM branches keep each side's result");
  }
  return ok;
}

// The same kind of VM with a loop that runs once per set bit of ecx. The lifter
// cannot unroll it, so it has to find the loop in the bytecode.
bool testVmLoop() {
  const Image image;
  const std::uint64_t code_base = image.base() + kSectionRva;
  Bytes code = {0x31, 0xd2, 0x48, 0xbe, 0, 0, 0, 0, 0, 0, 0, 0}; // xor edx,edx; mov rsi,program
  const Bytes next = {0x48, 0x8b, 0x06, 0x48, 0x83, 0xc6, 0x08, 0xff, 0xe0};
  code.insert(code.end(), next.begin(), next.end());
  const auto handler = [&](const Bytes& body) {
    const std::uint64_t address = code_base + code.size();
    code.insert(code.end(), body.begin(), body.end());
    code.insert(code.end(), next.begin(), next.end());
    return address;
  };
  const std::uint64_t clear = handler({0x44, 0x8d, 0x41, 0xff,   // lea r8d,[rcx-1]
                                       0x44, 0x21, 0xc1});       // and ecx,r8d
  const std::uint64_t count = handler({0xff, 0xc2});             // inc edx
  const std::uint64_t save = handler({0x89, 0x54, 0x24, 0xf0});  // mov [rsp-16],edx
  const std::uint64_t load = handler({0x8b, 0x54, 0x24, 0xf0});  // mov edx,[rsp-16]
  Bytes body = {0x83, 0xf9, 0x01, 0x4d, 0x19, 0xd2};             // cmp ecx,1; sbb r10,r10
  for (unsigned index = 0; index < 20; ++index) {
    body.insert(body.end(), {0x49, 0xf7, 0xd2}); // not r10
  }
  body.insert(body.end(), {0x4c, 0x8b, 0x06,         // mov r8,[rsi]
                           0x4c, 0x8b, 0x4e, 0x08,   // mov r9,[rsi+8]
                           0x4d, 0x31, 0xc1,         // xor r9,r8
                           0x4d, 0x21, 0xd1,         // and r9,r10
                           0x4d, 0x31, 0xc8,         // xor r8,r9
                           0x4c, 0x89, 0xc6});       // mov rsi,r8
  const std::uint64_t branch = handler(body);
  const std::uint64_t leave = code_base + code.size();
  code.insert(code.end(), {0x89, 0xd0, 0xc3}); // mov eax,edx; ret
  code.resize((code.size() + 15) / 16 * 16, 0xcc);
  const std::uint64_t program = code_base + code.size();
  const auto quad = [&](std::uint64_t value) {
    for (unsigned byte = 0; byte < 8; ++byte) {
      code.push_back(static_cast<std::uint8_t>(value >> (8 * byte)));
    }
  };
  for (unsigned byte = 0; byte < 8; ++byte) {
    code[4 + byte] = static_cast<std::uint8_t>(program >> (8 * byte));
  }
  for (const std::uint64_t item : {clear, count, save, load, save, branch}) {
    quad(item);
  }
  quad(program);      // Bits are left.
  quad(program + 64); // None is.
  quad(leave);
  if (!expect(code.size() <= kSectionRawSize, "the looping VM fits in the code section")) {
    return false;
  }
  std::memcpy(image.memory.get() + kSectionRva, code.data(), code.size());

  LiftRequest request = makeRequest(code, image.base());
  request.options.private_sections.clear();
  request.options.private_stack = true;
  const auto lifted = LiftService{}.lift(std::move(request));
  if (!expect(static_cast<bool>(lifted), "a VM loop lifts")) {
    return false;
  }
  const auto compiled = compile(lifted.value().optimized_ir);
  if (!compiled) {
    return false;
  }
  bool ok = true;
  for (const std::uint32_t ecx : {1u, 2u, 3u, 0x80000000u, 0x12345678u, 0xffffffffu}) {
    alignas(16) std::array<std::uint8_t, 256> stack{};
    GuestCpuStateV1 state{};
    GuestMemoryV1 memory{};
    state.gpr[1] = ecx;
    state.gpr[4] = reinterpret_cast<std::uintptr_t>(stack.data() + 128);
    const auto exit = compiled->function(&state, &memory);
    ok &= expect(exit == static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                     static_cast<unsigned>(std::popcount(ecx)) ==
                         static_cast<std::uint32_t>(state.gpr[0]),
                 "a VM loop runs once per set bit");
  }
  return ok;
}

// The same loop in a VM that keeps its place in the bytecode and its values in
// the private section. One cell is first written inside the loop, so only its
// first pass reads the image's bytes there. Its address can be hidden behind a
// cell that every pass changes: address ^ cell ^ cell. With `pending`, the first
// handler of a pass writes where the handler before it said, which is another
// place on the first pass than on the others.
bool testVmLoopInPrivateSection(bool hidden, bool pending = false) {
  constexpr std::uint32_t place = 0x40;
  constexpr std::uint32_t rest = 0x48;
  constexpr std::uint32_t total = 0x50;
  constexpr std::uint32_t passes = 0x58;
  constexpr std::uint32_t mark = 0x60;
  constexpr std::uint32_t noise = 0x68;
  constexpr std::uint32_t slot = 0x70;
  constexpr std::uint8_t first_slot = 0x78;
  constexpr std::uint8_t other_slot = 0x80;
  const Image image;
  const std::uint64_t code_base = image.base() + kSectionRva;
  Bytes code;
  const auto leaveSlot = [&](std::uint8_t offset) {
    if (pending) {
      code.insert(code.end(), {0xba, offset, 0, 0, 0}); // mov edx,offset
      relative(code, {0x89, 0x15}, slot);               // mov [slot],edx
    }
  };
  const auto next = [&] {
    relative(code, {0x48, 0x8b, 0x35}, place);       // mov rsi,[place]
    code.insert(code.end(), {0x48, 0x8b, 0x06,       // mov rax,[rsi]
                             0x48, 0x83, 0xc6, 8});  // add rsi,8
    relative(code, {0x48, 0x89, 0x35}, place);       // mov [place],rsi
    code.insert(code.end(), {0x31, 0xf6,             // xor esi,esi
                             0xff, 0xe0});           // jmp rax
  };
  code.insert(code.end(), {0x48, 0xbe, 0, 0, 0, 0, 0, 0, 0, 0}); // mov rsi,program
  relative(code, {0x48, 0x89, 0x35}, place);
  relative(code, {0x89, 0x0d}, rest); // mov [rest],ecx
  relative(code, {0x48, 0x89, 0x0d}, noise); // mov [noise],rcx
  code.insert(code.end(), {0x31, 0xd2});
  relative(code, {0x89, 0x15}, total); // mov [total],edx
  relative(code, {0x89, 0x15}, passes);
  leaveSlot(first_slot);
  next();
  const std::uint64_t clear = code_base + code.size();
  relative(code, {0x8b, 0x0d}, rest);
  code.insert(code.end(), {0x44, 0x8d, 0x41, 0xff,   // lea r8d,[rcx-1]
                           0x44, 0x21, 0xc1});       // and ecx,r8d
  relative(code, {0x89, 0x0d}, rest);
  relative(code, {0x48, 0x89, 0x0d}, noise);
  next();
  const std::uint64_t add = code_base + code.size();
  if (pending) {
    relative(code, {0x44, 0x0f, 0xb7, 0x1d}, slot); // movzx r11d,word [slot]
    code.insert(code.end(), {0x49, 0xb9});          // mov r9,data
    for (unsigned byte = 0; byte < 8; ++byte) {
      code.push_back(static_cast<std::uint8_t>(image.data(0) >> (8 * byte)));
    }
    code.insert(code.end(), {0x43, 0xff, 0x04, 0x0b}); // inc dword [r11+r9]
  }
  relative(code, {0x8b, 0x15}, total);
  if (hidden) {
    code.insert(code.end(), {0x49, 0xbb}); // mov r11,mark
    for (unsigned byte = 0; byte < 8; ++byte) {
      code.push_back(static_cast<std::uint8_t>(image.data(mark) >> (8 * byte)));
    }
    relative(code, {0x4c, 0x8b, 0x0d}, noise);         // mov r9,[noise]
    code.insert(code.end(), {0x4d, 0x31, 0xcb});       // xor r11,r9
    relative(code, {0x4c, 0x8b, 0x0d}, noise);         // mov r9,[noise]
    code.insert(code.end(), {0x4d, 0x31, 0xcb,         // xor r11,r9
                             0x41, 0x03, 0x13});       // add edx,[r11]
  } else {
    relative(code, {0x03, 0x15}, mark); // add edx,[mark]
  }
  relative(code, {0x89, 0x15}, total);
  code.insert(code.end(), {0xba, 5, 0, 0, 0}); // mov edx,5
  if (hidden) {
    code.insert(code.end(), {0x41, 0x89, 0x13}); // mov [r11],edx
  } else {
    relative(code, {0x89, 0x15}, mark);
  }
  next();
  const std::uint64_t count = code_base + code.size();
  relative(code, {0x8b, 0x15}, passes);
  code.insert(code.end(), {0xff, 0xc2}); // inc edx
  relative(code, {0x89, 0x15}, passes);
  next();
  const std::uint64_t branch = code_base + code.size();
  relative(code, {0x8b, 0x0d}, rest);
  code.insert(code.end(), {0x45, 0x31, 0xd2,    // xor r10d,r10d
                           0x83, 0xf9, 0x01,    // cmp ecx,1
                           0x4d, 0x19, 0xd2});  // sbb r10,r10
  for (unsigned index = 0; index < 20; ++index) {
    code.insert(code.end(), {0x49, 0xf7, 0xd2}); // not r10
  }
  relative(code, {0x48, 0x8b, 0x35}, place);
  code.insert(code.end(), {0x4c, 0x8b, 0x06,         // mov r8,[rsi]
                           0x4c, 0x8b, 0x4e, 0x08,   // mov r9,[rsi+8]
                           0x4d, 0x31, 0xc1,         // xor r9,r8
                           0x4d, 0x21, 0xd1,         // and r9,r10
                           0x4d, 0x31, 0xc8});       // xor r8,r9
  relative(code, {0x4c, 0x89, 0x05}, place);         // mov [place],r8
  leaveSlot(other_slot);
  next();
  const std::uint64_t leave = code_base + code.size();
  relative(code, {0x8b, 0x05}, total); // mov eax,[total]
  relative(code, {0x8b, 0x15}, passes);
  code.insert(code.end(), {0x01, 0xd0}); // add eax,edx
  if (pending) {
    relative(code, {0x03, 0x05}, first_slot); // add eax,[first_slot]
    relative(code, {0x03, 0x05}, other_slot);
  }
  code.push_back(0xc3);
  code.resize((code.size() + 15) / 16 * 16, 0xcc);
  const std::uint64_t program = code_base + code.size();
  for (unsigned byte = 0; byte < 8; ++byte) {
    code[2 + byte] = static_cast<std::uint8_t>(program >> (8 * byte));
  }
  for (const std::uint64_t value : {add, clear, count, count, branch, // Again or leave:
                                    program, program + 56, leave}) {
    for (unsigned byte = 0; byte < 8; ++byte) {
      code.push_back(static_cast<std::uint8_t>(value >> (8 * byte)));
    }
  }
  if (!expect(code.size() <= kSectionRawSize, "the VM with private cells fits")) {
    return false;
  }
  const auto lifted = LiftService{}.lift(makeRequest(code, image.base()));
  if (!expect(static_cast<bool>(lifted), "a VM loop in a private section lifts")) {
    return false;
  }
  const auto compiled = compile(lifted.value().optimized_ir);
  if (!compiled) {
    return false;
  }
  bool ok = true;
  const Bytes data = initialData();
  for (const std::uint32_t ecx : {1u, 2u, 3u, 0x80000000u, 0x12345678u, 0xffffffffu}) {
    std::memcpy(image.memory.get() + kSectionRva, code.data(), code.size());
    std::memcpy(image.memory.get() + kDataRva, data.data(), data.size());
    alignas(16) std::array<std::uint8_t, 256> stack{};
    GuestCpuStateV1 state{};
    GuestMemoryV1 memory{};
    state.gpr[1] = ecx;
    state.gpr[4] = reinterpret_cast<std::uintptr_t>(stack.data() + 128);
    const auto exit = compiled->function(&state, &memory);
    const auto bits = static_cast<std::uint32_t>(std::popcount(ecx));
    ok &= expect(exit == static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                     static_cast<std::uint32_t>(state.gpr[0]) ==
                         initialValue(mark) + 5 * (bits - 1) + 2 * bits +
                             (pending ? initialValue(first_slot) + initialValue(other_slot) + bits
                                      : 0),
                 "a VM loop does not read stale bytes from a private section");
  }
  return ok;
}

// A jump through a stack slot that was written at an encrypted address. The key
// comes from registers and is computed again, in another order, to decrypt it.
bool testEncryptedStackAddress() {
  const Image image;
  Bytes code = {0x4c, 0x8d, 0x54, 0x24, 0xc0, // lea r10,[rsp-0x40]
                0x4b, 0x8d, 0x04, 0x08,       // lea rax,[r8+r9]
                0x49, 0x01, 0xc2,             // add r10,rax
                0x49, 0xc1, 0xc2, 0x0d,       // rol r10,13
                0x49, 0xc1, 0xca, 0x0d,       // ror r10,13
                0x4f, 0x8d, 0x1c, 0x01,       // lea r11,[r9+r8]
                0x4d, 0x29, 0xda,             // sub r10,r11
                0x48, 0xb8};                  // mov rax,target
  const std::uint64_t target = image.base() + kSectionRva + code.size() + 15;
  for (unsigned byte = 0; byte < 8; ++byte) {
    code.push_back(static_cast<std::uint8_t>(target >> (8 * byte)));
  }
  code.insert(code.end(), {0x49, 0x89, 0x02,         // mov [r10],rax
                           0xff, 0x64, 0x24, 0xc0,   // jmp [rsp-0x40]
                           0x8d, 0x04, 0x11, 0xc3}); // target: lea eax,[rcx+rdx]; ret
  LiftRequest request = makeRequest(code, image.base());
  request.options.private_sections.clear();
  request.options.private_stack = true;
  const Case test{"encrypted stack address",
                  code,
                  {{1, 2, 3, 4}, {7, 9, 0x123456789abcdef0, 0xfedcba9876543210}, {0, 0, 0, 0}},
                  [](const Input& input) { return input.ecx + input.edx; },
                  true};
  const auto lifted = LiftService{}.lift(std::move(request));
  return expect(static_cast<bool>(lifted), std::string(test.name) + " lifts") &&
         check(test, lifted.value(), image, true);
}

// A jump through a cell that was written at cell - step + (((x + step) ^ x) & 0xff).
// That is the cell itself for a step of 0x80. A smaller step can carry into the
// bits above it, so for some x the write goes elsewhere.
bool testCarryJunkAddress(std::uint8_t step) {
  constexpr std::uint32_t cell = 0x40;
  const bool always = step == 0x80;
  const Image image;
  Bytes code = {0x4b, 0x8d, 0x04, 0x08,             // lea rax,[r8+r9]
                0x4c, 0x8d, 0x90, step, 0, 0, 0,    // lea r10,[rax+step]
                0x49, 0x31, 0xc2,                   // xor r10,rax
                0x45, 0x0f, 0xb6, 0xd2,             // movzx r10d,r10b
                0x49, 0xbb};                        // mov r11,cell-step
  const auto immediate = [&](std::uint64_t value) {
    for (unsigned byte = 0; byte < 8; ++byte) {
      code.push_back(static_cast<std::uint8_t>(value >> (8 * byte)));
    }
  };
  immediate(image.data(cell) - step);
  code.insert(code.end(), {0x4d, 0x01, 0xda,  // add r10,r11
                           0x48, 0xb8});      // mov rax,target
  const std::uint64_t target = image.base() + kSectionRva + code.size() + 17;
  immediate(target);
  code.insert(code.end(), {0x49, 0x89, 0x02});        // mov [r10],rax
  relative(code, {0xff, 0x25}, cell);                 // jmp [cell]
  code.insert(code.end(), {0x8d, 0x04, 0x11, 0xc3});  // target: lea eax,[rcx+rdx]; ret
  LiftRequest request = makeRequest(code, image.base());
  request.options.live = {};
  const auto lifted = LiftService{}.lift(std::move(request));
  if (!lifted) { // The cell's own bytes, one of two targets then, are no code address.
    return expect(!always, "a jump through a junk address lifts");
  }
  const auto compiled = compile(lifted.value().optimized_ir);
  if (!compiled) {
    return false;
  }
  const Bytes data = initialData();
  std::uint64_t original = 0;
  std::memcpy(&original, data.data() + cell, sizeof(original));
  bool ok = true;
  for (const std::uint64_t x : {0x0ULL, 0x3fULL, 0x40ULL, 0x80ULL, 0xffffffffffffffffULL}) {
    std::memcpy(image.memory.get() + kDataRva, data.data(), data.size());
    alignas(16) std::array<std::uint8_t, 256> stack{};
    GuestCpuStateV1 state{};
    GuestMemoryV1 memory{};
    state.gpr[1] = 5;
    state.gpr[2] = 7;
    state.gpr[4] = reinterpret_cast<std::uintptr_t>(stack.data() + 128);
    state.gpr[8] = x - 3;
    state.gpr[9] = 3;
    state.rflags = 2;
    const auto exit = static_cast<LiftExitCode>(compiled->function(&state, &memory));
    if (always) {
      ok &= expect(exit == LiftExitCode::ReturnPending && state.gpr[0] == 12,
                   "junk that always cancels does not hide an address");
    } else {
      const bool written = (x & step) == 0;
      ok &= expect(exit != LiftExitCode::ReturnPending &&
                       state.rip == (written ? target : original),
                   "junk that cancels for some inputs only is not a constant");
    }
  }
  return ok;
}

// A VM that encrypts one of two cells with pointers for a while. Bits of ecx pick
// whether, the cell and how: +key or ^key. The next handler undoes it for the cell that a
// mark names, and the one after writes through both pointers. The place in the
// bytecode is in the same section, so no write may seem to go anywhere. When the
// decryption tests another bit (`mask` is not 2), the pointers really change.
bool testPendingCell(std::uint8_t mask) {
  constexpr unsigned rounds = 7; // Too many key bits to decide all at once.
  constexpr std::uint8_t place = 0x10;
  constexpr std::array<std::uint8_t, 2> pointers = {0x18, 0x20};
  constexpr std::uint8_t mark = 0x28;
  constexpr std::array<std::uint8_t, 2> targets = {0x48, 0x68};
  const Image image;
  const std::uint64_t code_base = image.base() + kSectionRva;
  Bytes code;
  const auto quad = [&](std::uint64_t value) {
    for (unsigned byte = 0; byte < 8; ++byte) {
      code.push_back(static_cast<std::uint8_t>(value >> (8 * byte)));
    }
  };
  const auto emit = [&](std::initializer_list<std::uint8_t> bytes) {
    code.insert(code.end(), bytes);
  };
  const auto next = [&] {
    emit({0x49, 0x8b, 0x73, place,  // mov rsi,[r11+place]
          0x48, 0x8b, 0x06,         // mov rax,[rsi]
          0x48, 0x83, 0xc6, 0x08,   // add rsi,8
          0x49, 0x89, 0x73, place,  // mov [r11+place],rsi
          0xff, 0xe0});             // jmp rax
  };
  emit({0x4c, 0x89, 0xc8, 0x89, 0xc8, // mov rax,r9; mov eax,ecx
        0x31, 0xd2, 0x49, 0xbb});     // xor edx,edx; mov r11,data
  quad(image.data(0));
  for (unsigned cell = 0; cell < 2; ++cell) {
    emit({0x49, 0xb8}); // mov r8,target
    quad(image.data(targets[cell]));
    emit({0x4d, 0x89, 0x43, pointers[cell]}); // mov [r11+pointer],r8
  }
  emit({0x49, 0xb8}); // mov r8,program
  const std::size_t program_at = code.size();
  quad(0);
  emit({0x4d, 0x89, 0x43, place,                           // mov [r11+place],r8
        0x41, 0xc7, 0x43, mark, 0xff, 0xff, 0xff, 0xff}); // mov dword [r11+mark],-1
  next();
  const std::uint64_t encrypt = code_base + code.size();
  emit({0xf7, 0xc1, 4, 0, 0, 0,        // test ecx,4
        0x74, 41,                      // jz done
        0x89, 0xc8,                    // mov eax,ecx
        0x83, 0xe0, 0x01,              // and eax,1
        0x41, 0x89, 0x43, mark,        // mov [r11+mark],eax
        0x4d, 0x8d, 0x53, pointers[0], // lea r10,[r11+pointers]
        0x74, 4,                       // jz first (flags of the and)
        0x49, 0x83, 0xc2, 0x08,        // add r10,8
        0x4d, 0x8b, 0x02,              // first: mov r8,[r10]
        0xf7, 0xc1, 2, 0, 0, 0,        // test ecx,2
        0x74, 5,                       // jz add
        0x4d, 0x31, 0xc8, 0xeb, 3,     // xor r8,r9; jmp store
        0x4d, 0x01, 0xc8,              // add: add r8,r9
        0x4d, 0x89, 0x02});            // store: mov [r10],r8
  next();
  const std::uint64_t decrypt = code_base + code.size();
  for (std::uint8_t cell = 0; cell < 2; ++cell) {
    emit({0x45, 0x8b, 0x53, mark,                       // mov r10d,[r11+mark]
          0x41, 0x83, 0xfa, cell,                       // cmp r10d,cell
          0x75, 32,                                     // jnz done
          0x4d, 0x8b, 0x43, pointers[cell],             // mov r8,[r11+pointer]
          0xf7, 0xc1, mask, 0, 0, 0,                    // test ecx,mask
          0x74, 5,                                      // jz sub
          0x4d, 0x31, 0xc8, 0xeb, 3,                    // xor r8,r9; jmp store
          0x4d, 0x29, 0xc8,                             // sub: sub r8,r9
          0x4d, 0x89, 0x43, pointers[cell],             // store: mov [r11+pointer],r8
          0x41, 0xc7, 0x43, mark, 0xff, 0xff, 0xff, 0xff}); // mov dword [r11+mark],-1
  }                                                     // done:
  next();
  const std::uint64_t use = code_base + code.size();
  for (const std::uint8_t pointer : pointers) {
    emit({0x4d, 0x8b, 0x43, pointer, // mov r8,[r11+pointer]
          0x01, 0xca,                // add edx,ecx
          0x41, 0x03, 0x10,          // add edx,[r8]
          0x41, 0x89, 0x10});        // mov [r8],edx
  }
  emit({0xc1, 0xe9, 3}); // shr ecx,3
  next();
  const std::uint64_t leave = code_base + code.size();
  emit({0x89, 0xd0, 0xc3}); // mov eax,edx; ret
  code.resize((code.size() + 15) / 16 * 16, 0xcc);
  const std::uint64_t program = code_base + code.size();
  for (unsigned byte = 0; byte < 8; ++byte) {
    code[program_at + byte] = static_cast<std::uint8_t>(program >> (8 * byte));
  }
  for (unsigned round = 0; round < rounds; ++round) {
    quad(encrypt);
    quad(decrypt);
    quad(use);
  }
  quad(leave);
  if (!expect(code.size() <= kSectionRawSize, "the VM with encrypted pointers fits")) {
    return false;
  }
  LiftRequest request = makeRequest(code, image.base());
  request.limits.max_instructions = 3'000; // Separate paths need more.
  const auto lifted = LiftService{}.lift(std::move(request));
  if (!lifted) { // Rightly refused when a pointer can be anything.
    return expect(mask != 2, "a VM with encrypted pointers lifts");
  }
  const auto compiled = compile(lifted.value().optimized_ir);
  if (!compiled) {
    return false;
  }
  bool ok = true;
  const Bytes data = initialData();
  for (std::uint32_t input = 0; input < 64; ++input) {
    const std::uint32_t ecx = input * 0x9e3779b1U;
    // A small key keeps pointers that are not restored inside the section.
    const std::uint64_t key = mask == 2 ? input * 0x123456789abcdefULL : 8;
    Bytes expected_data = data;
    std::array<std::uint64_t, 2> pointer = {targets[0], targets[1]};
    std::uint32_t rest = ecx;
    std::uint32_t expected = 0;
    bool inside = true;
    for (unsigned round = 0; round < rounds; ++round) {
      std::uint64_t& chosen = pointer[rest & 1];
      const std::uint64_t base = image.data(0);
      if ((rest & 4) != 0) {
        chosen = ((rest & 2) != 0 ? (chosen + base) ^ key : chosen + base + key) - base;
        chosen = ((rest & mask) != 0 ? (chosen + base) ^ key : chosen + base - key) - base;
      }
      for (const std::uint64_t at : pointer) {
        inside &= at >= 0x30 && at + 4 <= data.size();
        if (inside) {
          std::uint32_t value = 0;
          std::memcpy(&value, expected_data.data() + at, 4);
          expected += rest + value;
          std::memcpy(expected_data.data() + at, &expected, 4);
        }
      }
      rest >>= 3;
    }
    if (!inside) {
      continue; // It overwrites the VM's own cells.
    }
    std::memcpy(image.memory.get() + kSectionRva, code.data(), code.size());
    std::memcpy(image.memory.get() + kDataRva, data.data(), data.size());
    alignas(16) std::array<std::uint8_t, 256> stack{};
    GuestCpuStateV1 state{};
    GuestMemoryV1 memory{};
    state.gpr[1] = ecx;
    state.gpr[9] = key;
    state.gpr[4] = reinterpret_cast<std::uintptr_t>(stack.data() + 128);
    const auto exit = compiled->function(&state, &memory);
    // Stopping where the pointers are not known is right when they change.
    const bool returned = exit == static_cast<unsigned>(LiftExitCode::ReturnPending);
    ok &= expect(returned ? static_cast<std::uint32_t>(state.gpr[0]) == expected : mask != 2,
                 "encrypted pointers lead where they did before");
  }
  return ok;
}

// PUSH; RET to an unknown address is a jump. It must not look like the return of
// the lifted function, which the same code has on its other path.
bool testReturnUsedAsJump() {
  const Image image;
  const Bytes code = {0x8d, 0x04, 0x11, // lea eax,[rcx+rdx]
                      0x85, 0xc9,       // test ecx,ecx
                      0x74, 0x03,       // je done
                      0x41, 0x50,       // push r8
                      0xc3,             // ret
                      0xc3};            // done: ret
  LiftRequest request = makeRequest(code, image.base());
  request.options.private_sections.clear();
  request.options.live = {};
  const auto lifted = LiftService{}.lift(std::move(request));
  if (!expect(static_cast<bool>(lifted), "a RET used as a jump lifts")) {
    return false;
  }
  const auto compiled = compile(lifted.value().optimized_ir);
  if (!compiled) {
    return false;
  }
  bool ok = true;
  for (const std::uint32_t ecx : {0U, 5U}) {
    alignas(16) std::array<std::uint8_t, 256> stack{};
    GuestMemoryV1 memory{};
    GuestCpuStateV1 state{};
    const std::uint64_t rsp = reinterpret_cast<std::uintptr_t>(stack.data() + 128);
    state.gpr[1] = ecx;
    state.gpr[2] = 7;
    state.gpr[4] = rsp;
    state.gpr[8] = 0x123456789abc;
    state.rflags = 2;
    const auto exit = static_cast<LiftExitCode>(compiled->function(&state, &memory));
    if (ecx == 0) {
      ok &= expect(exit == LiftExitCode::ReturnPending && state.gpr[4] == rsp,
                   "the function's own RET is still a return");
    } else {
      ok &= expect(exit == LiftExitCode::ReturnTargetPending && state.gpr[4] == rsp &&
                       state.rip == 0x123456789abc && state.gpr[0] == 12,
                   "a RET used as a jump reports its target");
    }
  }
  return ok;
}

// Stack slots around a rounded RSP, at addresses a VM computes with NOT, OR and
// SUB, where values of different sizes overlap.
bool testRoundedStackSlots() {
  const Image image;
  const Bytes code = {0x48, 0x8d, 0x44, 0x24, 0xc0,  // lea rax,[rsp-0x40]
                      0x48, 0x83, 0xe0, 0xf0,        // and rax,-16
                      0x49, 0x89, 0xc2,              // mov r10,rax
                      0x4d, 0x09, 0xd2,              // or r10,r10
                      0x49, 0xf7, 0xd2,              // not r10
                      0x49, 0xc7, 0xc3, 0xf7, 0xff, 0xff, 0xff, // mov r11,-9
                      0x4d, 0x29, 0xd3,              // sub r11,r10 (rax-8)
                      0x89, 0x08,                    // mov [rax],ecx
                      0x41, 0x89, 0x13,              // mov [r11],edx
                      0x66, 0x41, 0x89, 0x4b, 0x01,  // mov [r11+1],cx
                      0x8b, 0x00,                    // mov eax,[rax]
                      0x41, 0x03, 0x03,              // add eax,[r11]
                      0xc3};
  LiftRequest request = makeRequest(code, image.base());
  request.options.private_sections.clear();
  request.options.private_stack = true;
  const auto lifted = LiftService{}.lift(std::move(request));
  if (!expect(static_cast<bool>(lifted), "rounded stack slots lift")) {
    return false;
  }
  bool ok = expect(lifted.value().recovery.private_memory_removed &&
                       lifted.value().optimized_ir.find("alloca") == std::string::npos,
                   "rounded stack slots become values");
  const auto compiled = compile(lifted.value().optimized_ir);
  if (!compiled) {
    return false;
  }
  for (std::size_t alignment = 0; alignment < 16; ++alignment) {
    alignas(16) std::array<std::uint8_t, 512> stack{};
    GuestCpuStateV1 state{};
    GuestMemoryV1 memory{};
    state.gpr[1] = 0x11223344;
    state.gpr[2] = 0xaabbccdd;
    state.gpr[4] = reinterpret_cast<std::uintptr_t>(stack.data() + 256 + alignment);
    const auto exit = compiled->function(&state, &memory);
    ok &= expect(exit == static_cast<unsigned>(LiftExitCode::ReturnPending) &&
                     static_cast<std::uint32_t>(state.gpr[0]) == 0x11223344u + 0xaa3344ddu,
                 "rounded stack slots keep overlapping values");
  }
  return ok;
}

bool testEncodedZero() {
  bool ok = true;
  for (const bool same_key : {true, false}) {
    std::string input = R"IR(
declare i64 @llvm.fshl.i64(i64, i64, i64)

define i32 @lifted(ptr %state, ptr %memory) {
  %slots = alloca [24 x i8], align 8
  %x.input = getelementptr i64, ptr %state, i64 1
  %key.input = getelementptr i64, ptr %state, i64 2
  %flags.input = getelementptr i64, ptr %state, i64 3
  %x = load i64, ptr %x.input
  %key.full = load i64, ptr %key.input
  %flags = load i64, ptr %flags.input
  %mode = trunc i64 %flags to i1
  %flags.high = lshr i64 %flags, 1
  %second = trunc i64 %flags.high to i1
  %index = select i1 %second, i64 13, i64 3
  %index.other = select i1 %second, i64 3, i64 13
  %slot = getelementptr i8, ptr %slots, i64 %index
  %slot.other = getelementptr i8, ptr %slots, i64 %index.other
  %key.narrow = trunc i64 %key.full to i29
  %key = zext i29 %key.narrow to i64
  %other = add i64 %key, 1
  %added = add i64 %x, %key
  %mixed = xor i64 %x, %key
  %turned = call i64 @llvm.fshl.i64(i64 %mixed, i64 %mixed, i64 11)
  %encoded = select i1 %mode, i64 %turned, i64 %added
  store i64 %encoded, ptr %slot, align 1
  store i64 7, ptr %slot.other, align 1
  br i1 %mode, label %done, label %add
add:
  %read = load i64, ptr %slot, align 1
  %zero = icmp eq i64 %read, %key
  %plain = sub i64 %read, %key
  %zero.wide = zext i1 %zero to i64
  store i64 %zero.wide, ptr %state
  store i64 %plain, ptr %flags.input
  br label %done
done:
  ret i32 1
}
)IR";
    if (!same_key) {
      const std::string_view test = "icmp eq i64 %read, %key";
      input.replace(input.find(test), test.size(), "icmp eq i64 %read, %other");
    }
    llvm::LLVMContext context;
    llvm::SMDiagnostic diagnostic;
    auto module = llvm::parseAssemblyString(input, diagnostic, context);
    if (!expect(module != nullptr, diagnostic.getMessage().str())) {
      return false;
    }
    ok &= expect(foldPrivateSlots(*module->getFunction("lifted")) == same_key,
                 "an encoded zero is only tested with its own key");
    if (!expect(!llvm::verifyModule(*module, &llvm::errs()), "encoded zero")) {
      return false;
    }
    std::string output;
    llvm::raw_string_ostream stream(output);
    module->print(stream, nullptr);
    const auto optimized = compile(output);
    if (!optimized) {
      return false;
    }
    for (const std::uint64_t slot : {0ULL, 2ULL}) {
      for (const std::uint64_t x : {0ULL, 1ULL, 0x8000000000000000ULL}) {
        GuestCpuStateV1 state{};
        state.gpr[1] = x;
        state.gpr[2] = 0x123456789abcdefULL;
        state.gpr[3] = slot;
        ok &= expect(optimized->function(&state, nullptr) == 1 &&
                         state.gpr[0] == (x == (same_key ? 0U : 1U)) && state.gpr[3] == x,
                     "encoded zero keeps its results");
      }
    }
  }
  return ok;
}

bool testSlotFolding() {
  const std::string fixture = R"IR(
declare i64 @llvm.fshl.i64(i64, i64, i64)
declare i64 @llvm.fshr.i64(i64, i64, i64)

define i32 @lifted(ptr %state, ptr %memory) {
entry:
  %slots = alloca [80 x i8], align 8
  %a = getelementptr i8, ptr %slots, i64 16
  %b = getelementptr i8, ptr %slots, i64 56
  %a.input = getelementptr i64, ptr %state, i64 1
  %b.input = getelementptr i64, ptr %state, i64 2
  %flags.input = getelementptr i64, ptr %state, i64 3
  %x = load i64, ptr %a.input
  %y = load i64, ptr %b.input
  %flags = load i64, ptr %flags.input
  %choose = trunc i64 %flags to i1
  %mode.a.bits = lshr i64 %flags, 1
  %mode.b.bits = lshr i64 %flags, 2
  %mode.a = trunc i64 %mode.a.bits to i1
  %mode.b = trunc i64 %mode.b.bits to i1
  %key.a = trunc i64 %x to i17
  %key.b = trunc i64 %y to i17
  %wide.a = zext i17 %key.a to i64
  %wide.b = zext i17 %key.b to i64
  %scaled.a = mul i64 %wide.a, 524299
  %scaled.b = mul i64 %wide.b, 524299
  %add.a = add i64 %x, %scaled.a
  %add.b = add i64 %y, %scaled.b
  %xor.a = xor i64 %x, %scaled.a
  %xor.b = xor i64 %y, %scaled.b
  %rot.a = call i64 @llvm.fshl.i64(i64 %xor.a, i64 %xor.a, i64 23)
  %rot.b = call i64 @llvm.fshl.i64(i64 %xor.b, i64 %xor.b, i64 23)
  %enc.a = select i1 %mode.a, i64 %rot.a, i64 %add.a
  %enc.b = select i1 %mode.b, i64 %rot.b, i64 %add.b
  store i64 %enc.a, ptr %a
  store i64 %enc.b, ptr %b
  br i1 %choose, label %left, label %right
left:
  br label %join
right:
  br label %join
join:
  %first = phi i64 [ 16, %left ], [ 56, %right ]
  %second = phi i64 [ 56, %left ], [ 16, %right ]
  %key.first = phi i17 [ %key.a, %left ], [ %key.b, %right ]
  %key.second = phi i17 [ %key.b, %left ], [ %key.a, %right ]
  %mode.first = phi i1 [ %mode.a, %left ], [ %mode.b, %right ]
  %mode.second = phi i1 [ %mode.b, %left ], [ %mode.a, %right ]
  %p = getelementptr i8, ptr %slots, i64 %first
  %q = getelementptr i8, ptr %slots, i64 %second
  %k1.wide = zext i17 %key.first to i64
  %k2.wide = zext i17 %key.second to i64
  %k1 = mul i64 %k1.wide, 524299
  %k2 = mul i64 %k2.wide, 524299
  %c1 = load i64, ptr %p
  %sub1 = sub i64 %c1, %k1
  %ror1 = call i64 @llvm.fshr.i64(i64 %c1, i64 %c1, i64 23)
  %xor1 = xor i64 %k1, %ror1
  %plain1 = select i1 %mode.first, i64 %xor1, i64 %sub1
  store i64 %plain1, ptr %p
  %c2 = load i64, ptr %q
  %neg2 = mul i64 %k2.wide, -524299
  %sub2 = add i64 %neg2, %c2
  %ror2 = call i64 @llvm.fshl.i64(i64 %c2, i64 %c2, i64 41)
  %xor2 = xor i64 %ror2, %k2
  %plain2 = select i1 %mode.second, i64 %xor2, i64 %sub2
  store i64 %plain2, ptr %q
  %r2.projected = lshr i64 %c2, 23
  %r2.trunc = trunc i64 %r2.projected to i19
  %k2.projected = zext i17 %key.second to i19
  %k2.projected.scaled = mul i19 %k2.projected, 11
  %mode2.rot = xor i19 %r2.trunc, %k2.projected.scaled
  %mode2.add = trunc i64 %sub2 to i19
  %mode2.out = select i1 %mode.second, i19 %mode2.rot, i19 %mode2.add
  %mode2.zext = zext i19 %mode2.out to i64
  %projected.out = getelementptr i64, ptr %state, i64 4
  store i64 %mode2.zext, ptr %projected.out
  %out.a = load i64, ptr %a
  %out.b = load i64, ptr %b
  %result = sub i64 %out.a, %out.b
  store i64 %result, ptr %state
  ret i32 1
}
)IR";
  struct Variation {
    const char* name;
    std::string_view find;
    std::string_view replacement;
    unsigned stores = 0;
    bool swapped = false; // Encodes by x ^ k or a rotated x - k.
  };
  const std::string swapped = [&] {
    std::string ir = fixture;
    for (const auto& [from, to] : std::initializer_list<std::pair<std::string_view, std::string_view>>{
             {"%xor.a = xor", "%xor.a = sub"},
             {"%xor.b = xor", "%xor.b = sub"},
             {"%add.a = add", "%add.a = xor"},
             {"%add.b = add", "%add.b = xor"},
             {"%sub1 = sub", "%sub1 = xor"},
             {"%xor1 = xor", "%xor1 = add"},
             {"%sub2 = add i64 %neg2, %c2", "%sub2 = xor i64 %c2, %k2"},
             {"%xor2 = xor", "%xor2 = add"},
             {"%mode2.rot = xor", "%mode2.rot = add"}}) {
      ir.replace(ir.find(from), from.size(), to);
    }
    return ir;
  }();
  const Variation cases[] = {
      {"correlated slot, key and mode", "", "", 4},
      {"swapped addition and XOR", "", "", 4, true},
      {"swapped operations with a wrong decoder", "%sub1 = xor", "%sub1 = sub", 0, true},
      {"XOR written as a sum", "  %add.a = xor i64 %x, %scaled.a\n",
       "  %both = and i64 %x, %scaled.a\n  %twice = mul i64 %both, -2\n"
       "  %part = add i64 %twice, %scaled.a\n  %add.a = add i64 %part, %x\n", 4, true},
      {"XOR written with complements", "  %add.a = xor i64 %x, %scaled.a\n",
       "  %not.x = xor i64 %x, -1\n  %not.key = sub i64 -1, %scaled.a\n"
       "  %either = or i64 %not.x, %not.key\n  %twice = shl i64 %either, 1\n"
       "  %part = add i64 %twice, %scaled.a\n  %more = add i64 %part, 2\n"
       "  %add.a = add i64 %more, %x\n", 4, true},
      {"slot computed from the bit that chooses it",
       "  %p = getelementptr i8, ptr %slots, i64 %first\n",
       "  %bit = and i64 %flags, 1\n  %back = mul i64 %bit, -40\n"
       "  %computed = add i64 %back, 56\n"
       "  %p = getelementptr i8, ptr %slots, i64 %computed\n", 4},
      {"slot computed from another bit",
       "  %p = getelementptr i8, ptr %slots, i64 %first\n",
       "  %flags.high = lshr i64 %flags, 3\n"
       "  %bit = and i64 %flags.high, 1\n  %back = mul i64 %bit, -40\n"
       "  %computed = add i64 %back, 56\n"
       "  %p = getelementptr i8, ptr %slots, i64 %computed\n"},
      {"encryption stores in separate branch arms",
       "  store i64 %enc.a, ptr %a\n",
       "  br i1 %mode.a, label %rot.arm, label %add.arm\n"
       "rot.arm:\n  store i64 %rot.a, ptr %a\n  br label %enc.join\n"
       "add.arm:\n  store i64 %add.a, ptr %a\n  br label %enc.join\n"
       "enc.join:\n", 4},
      {"store behind a contradictory branch", "  store i64 %plain2, ptr %q\n",
       "  store i64 %plain2, ptr %q\n  br i1 %choose, label %chosen, label %rest\n"
       "chosen:\n  %agrees = icmp eq i64 %first, 16\n"
       "  br i1 %agrees, label %rest, label %impossible\n"
       "impossible:\n  store i64 917, ptr %p\n  br label %rest\n"
       "rest:\n", 4},
      {"contradictory switch", "  store i64 %plain2, ptr %q\n",
       "  store i64 %plain2, ptr %q\n  %state.byte = zext i1 %mode.first to i8\n"
       "  switch i8 %state.byte, label %impossible [\n    i8 0, label %rest\n"
       "    i8 1, label %rest\n    i8 -1, label %impossible\n  ]\n"
       "impossible:\n  store i64 917, ptr %p\n  br label %rest\n"
       "rest:\n", 4},
      {"one bit tested in two forms", "  store i64 %plain2, ptr %q\n",
       "  store i64 %plain2, ptr %q\n  %bit.wide = and i64 %flags, 8\n"
       "  %bit.set = icmp ne i64 %bit.wide, 0\n"
       "  br i1 %bit.set, label %chosen, label %rest\n"
       "chosen:\n  %flags.low = trunc i64 %flags to i8\n  %flags.moved = lshr i8 %flags.low, 3\n"
       "  %bit.low = and i8 %flags.moved, 1\n  %bit.clear = icmp eq i8 %bit.low, 0\n"
       "  br i1 %bit.clear, label %impossible, label %rest\n"
       "impossible:\n  store i64 917, ptr %p\n  br label %rest\n"
       "rest:\n", 4},
      {"one bit merged in two forms", "  store i64 %plain2, ptr %q\n",
       "  store i64 %plain2, ptr %q\n  %x.wide = and i64 %x, 4294967295\n"
       "  br i1 %choose, label %chosen, label %other\n"
       "chosen:\n  %sum.wide = mul i64 %x.wide, 77\n  %sum.byte = trunc i64 %sum.wide to i8\n"
       "  %sum.word = trunc i64 %sum.wide to i32\n  br label %met\n"
       "other:\n  %mix.wide = mul i64 %y, 91\n  %mix.byte = trunc i64 %mix.wide to i8\n"
       "  %mix.word = trunc i64 %mix.wide to i32\n  br label %met\n"
       "met:\n  %met.byte = phi i8 [ %sum.byte, %chosen ], [ %mix.byte, %other ]\n"
       "  %met.word = phi i32 [ %mix.word, %other ], [ %sum.word, %chosen ]\n"
       "  %met.low = and i8 %met.byte, 1\n  %met.clear = icmp eq i8 %met.low, 0\n"
       "  br i1 %met.clear, label %even, label %rest\n"
       "even:\n  %word.low = and i32 %met.word, 1\n  %word.set = icmp ne i32 %word.low, 0\n"
       "  br i1 %word.set, label %impossible, label %rest\n"
       "impossible:\n  store i64 917, ptr %p\n  br label %rest\n"
       "rest:\n", 4},
      {"store behind a possible branch", "  store i64 %plain2, ptr %q\n",
       "  store i64 %plain2, ptr %q\n  br i1 %mode.second, label %rest, label %possible\n"
       "possible:\n  store i64 %plain1, ptr %p\n  br label %rest\n"
       "rest:\n", 5},
      {"encoded bytes as a key of dead encodings", "  %c1 = load i64, ptr %p\n",
       "  %raw = load i32, ptr %p\n  %raw.wide = zext i32 %raw to i64\n"
       "  %scratch = getelementptr i8, ptr %slots, i64 72\n"
       "  store i64 %raw.wide, ptr %scratch\n  %raw.bit = trunc i32 %raw to i1\n"
       "  br i1 %raw.bit, label %odd, label %even\n"
       "odd:\n  store i64 3, ptr %scratch\n  br label %even\n"
       "even:\n  %c1 = load i64, ptr %p\n", 4},
      {"encoded bytes that choose between equal sums", "  %c1 = load i64, ptr %p\n",
       "  %raw = load i32, ptr %p\n  %raw.bit = trunc i32 %raw to i1\n"
       "  br i1 %raw.bit, label %odd, label %even\n"
       "odd:\n  %odd.low = trunc i64 %y to i32\n  %odd.wide = zext i32 %odd.low to i64\n"
       "  %odd.sum = add nuw i64 %odd.wide, 5\n  br label %met\n"
       "even:\n  %even.low = trunc i64 %y to i32\n  %even.wide = zext i32 %even.low to i64\n"
       "  %even.sum = add i64 %even.wide, 5\n  br label %met\n"
       "met:\n  %sum = phi i64 [ %odd.sum, %odd ], [ %even.sum, %even ]\n"
       "  %sum.out = getelementptr i64, ptr %state, i64 5\n  store i64 %sum, ptr %sum.out\n"
       "  %c1 = load i64, ptr %p\n", 5},
      {"encoded bytes that decide a visible write", "  %c1 = load i64, ptr %p\n",
       "  %raw = load i32, ptr %p\n  %raw.bit = trunc i32 %raw to i1\n"
       "  br i1 %raw.bit, label %odd, label %even\n"
       "odd:\n  store i64 3, ptr %b.input\n  br label %even\n"
       "even:\n  %c1 = load i64, ptr %p\n"},
      {"inverse of merged reads", "  %c1 = load i64, ptr %p\n",
       "  br i1 %mode.b, label %read.one, label %read.two\n"
       "read.one:\n  %c1.one = load i64, ptr %p\n  br label %read\n"
       "read.two:\n  %c1.two = load i64, ptr %p\n  br label %read\n"
       "read:\n  %c1 = phi i64 [ %c1.one, %read.one ], [ %c1.two, %read.two ]\n", 4},
      {"merged reads of different slots", "  %c1 = load i64, ptr %p\n",
       "  br i1 %mode.b, label %read.one, label %read.two\n"
       "read.one:\n  %c1.one = load i64, ptr %p\n  br label %read\n"
       "read.two:\n  %c1.two = load i64, ptr %q\n  br label %read\n"
       "read:\n  %c1 = phi i64 [ %c1.one, %read.one ], [ %c1.two, %read.two ]\n"},
      {"read before inverse", "  %c1 = load i64, ptr %p\n",
       "  %c1 = load i64, ptr %p\n  store i64 %c1, ptr %b.input\n"},
      {"mismatched key", "  %k1 = mul i64 %k1.wide, 524299",
       "  %k1 = mul i64 %k1.wide, 524301"},
      {"mismatched mode", "%mode.first = phi i1 [ %mode.a, %left ], [ %mode.b, %right ]",
       "%mode.first = phi i1 [ %mode.b, %left ], [ %mode.a, %right ]"},
      {"potentially aliasing write", "  %sub1 = sub i64 %c1, %k1",
       "  %alias = select i1 %mode.b, ptr %p, ptr %q\n"
       "  store i64 917, ptr %alias\n  %sub1 = sub i64 %c1, %k1"},
      {"mismatched rotation", "i64 %c2, i64 %c2, i64 41", "i64 %c2, i64 %c2, i64 40"},
      {"undefined key", "%key.first = phi i17 [ %key.a, %left ], [ %key.b, %right ]",
       "%key.first = phi i17 [ %key.a, %left ], [ undef, %right ]"},
      {"undefined mode", "%mode.first = phi i1 [ %mode.a, %left ], [ %mode.b, %right ]",
       "%mode.first = phi i1 [ %mode.a, %left ], [ undef, %right ]"},
      {"duplicate entry",
       "%second = phi i64 [ 56, %left ], [ 16, %right ]\n"
       "  %key.first = phi i17 [ %key.a, %left ], [ %key.b, %right ]\n"
       "  %key.second = phi i17 [ %key.b, %left ], [ %key.a, %right ]\n"
       "  %mode.first = phi i1 [ %mode.a, %left ], [ %mode.b, %right ]\n"
       "  %mode.second = phi i1 [ %mode.b, %left ], [ %mode.a, %right ]",
       "%second = phi i64 [ 16, %left ], [ 16, %right ]\n"
       "  %key.first = phi i17 [ %key.a, %left ], [ %key.b, %right ]\n"
       "  %key.second = phi i17 [ %key.a, %left ], [ %key.a, %right ]\n"
       "  %mode.first = phi i1 [ %mode.a, %left ], [ %mode.b, %right ]\n"
       "  %mode.second = phi i1 [ %mode.a, %left ], [ %mode.a, %right ]"},
  };
  bool ok = testEncodedZero();
  for (const auto& test : cases) {
    std::string input = test.swapped ? swapped : fixture;
    const bool should_fold = test.stores != 0;
    if (!test.find.empty()) {
      input.replace(input.find(test.find), test.find.size(), test.replacement);
    }
    llvm::LLVMContext context;
    llvm::SMDiagnostic diagnostic;
    auto module = llvm::parseAssemblyString(input, diagnostic, context);
    if (!expect(module != nullptr, diagnostic.getMessage().str())) {
      return false;
    }
    std::string original;
    llvm::raw_string_ostream initial(original);
    module->print(initial, nullptr);
    auto& function = *module->getFunction("lifted");
    const bool changed = foldPrivateSlots(function);
    ok &= expect(changed == should_fold, test.name);
    if (!expect(!llvm::verifyModule(*module, &llvm::errs()), test.name)) {
      return false;
    }
    std::string output;
    llvm::raw_string_ostream stream(output);
    module->print(stream, nullptr);
    if (!should_fold) {
      ok &= expect(original == output, std::string(test.name) + ": left all IR unchanged");
      continue;
    }
    const auto instructions = llvm::instructions(function);
    const auto stores = std::count_if(instructions.begin(), instructions.end(),
        [](const llvm::Instruction& i) { return llvm::isa<llvm::StoreInst>(i); });
    ok &= expect(stores == test.stores, "only the plain slot writes and the two result writes remain");
    const auto optimized = compile(output);
    if (!optimized) {
      return false;
    }
    for (std::uint64_t flags = 0; flags < 16; ++flags) {
      for (const std::uint64_t x : {0ULL, 0x8000000000047261ULL, 0xffffffffffffffffULL}) {
        GuestCpuStateV1 state{};
        state.gpr[1] = x;
        state.gpr[2] = 0xfedcba9876543210ULL;
        state.gpr[3] = flags;
        const std::uint64_t second = (flags & 1) != 0 ? state.gpr[2] : x;
        ok &= expect(optimized->function(&state, nullptr) == 1 &&
                         state.gpr[0] == x - state.gpr[2] &&
                         state.gpr[4] == (second & 0x7ffff), test.name);
      }
    }
  }
  return ok;
}

// A slot that carries a value from one pass of a loop to the next. In the cases
// that must not fold, the first pass decodes correctly and a later one does not.
bool testSlotLoops() {
  const std::string fixture = R"IR(
declare i64 @llvm.fshl.i64(i64, i64, i64)
declare i64 @llvm.fshr.i64(i64, i64, i64)

define i32 @lifted(ptr %state, ptr %memory) {
entry:
  %slots = alloca [48 x i8], align 8
  %x.input = getelementptr i64, ptr %state, i64 1
  %key.input = getelementptr i64, ptr %state, i64 2
  %flags.input = getelementptr i64, ptr %state, i64 3
  %x = load i64, ptr %x.input
  %key = load i64, ptr %key.input
  %flags = load i64, ptr %flags.input
  %mode = trunc i64 %flags to i1
  %choose.bits = lshr i64 %flags, 1
  %choose = trunc i64 %choose.bits to i1
  %count.bits = lshr i64 %flags, 2
  %count = and i64 %count.bits, 7
  %index = select i1 %choose, i64 8, i64 32
  %slot = getelementptr i8, ptr %slots, i64 %index
  %index.other = select i1 %choose, i64 32, i64 8
  %other = getelementptr i8, ptr %slots, i64 %index.other
  %add.x = add i64 %x, %key
  %xor.x = xor i64 %x, %key
  %rot.x = call i64 @llvm.fshl.i64(i64 %xor.x, i64 %xor.x, i64 23)
  %enc.x = select i1 %mode, i64 %rot.x, i64 %add.x
  store i64 %enc.x, ptr %slot
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %i.next, %loop ]
  %k = phi i64 [ %key, %entry ], [ %k.next, %loop ]
  %late = phi i64 [ %key, %entry ], [ %k, %loop ]
  %k.next = add i64 %k, 12345
  %odd = trunc i64 %i to i1
  store i64 %i, ptr %other
  %read = load i64, ptr %slot
  %sub = sub i64 %read, %key
  %ror = call i64 @llvm.fshr.i64(i64 %read, i64 %read, i64 23)
  %xor = xor i64 %ror, %key
  %plain = select i1 %mode, i64 %xor, i64 %sub
  %tripled = mul i64 %plain, 3
  %y = add i64 %tripled, %i
  %add.y = add i64 %y, %key
  %xor.y = xor i64 %y, %key
  %rot.y = call i64 @llvm.fshl.i64(i64 %xor.y, i64 %xor.y, i64 23)
  %enc.y = select i1 %mode, i64 %rot.y, i64 %add.y
  store i64 %enc.y, ptr %slot
  %i.next = add i64 %i, 1
  %again = icmp ult i64 %i, %count
  br i1 %again, label %loop, label %done
done:
  store i64 %y, ptr %state
  ret i32 1
}
)IR";
  struct Case {
    const char* name;
    std::vector<std::pair<std::string, std::string>> changes;
    bool folds;
  };
  const std::pair<std::string, std::string> rolled_write[] = {
      {"%add.y = add i64 %y, %key", "%add.y = add i64 %y, %k.next"},
      {"%xor.y = xor i64 %y, %key", "%xor.y = xor i64 %y, %k.next"}};
  // LLVM leaves only the key of an encoding of zero.
  const auto zero_with = [](const std::string& key, const std::string& operation) {
    return std::vector<std::pair<std::string, std::string>>{
        {"%add.x = add i64 %x, %key", "%add.x = sub i64 0, %key"},
        {"%xor.x = xor i64 %x, %key", "%xor.x = " + key},
        {"%sub = sub i64 %read, %key", "%sub = add i64 %read, %key"},
        {"%add.y = add i64 %y, %key", "%add.y = sub i64 %y, %key"},
        {"%xor.y = xor i64 %y, %key", "%xor.y = " + operation + " i64 %y, %key"},
        {"%xor = xor i64 %ror, %key",
         "%xor = " + std::string(operation == "xor" ? "xor" : "sub") + " i64 %ror, %key"}};
  };
  const std::vector<Case> cases = {
      {"the same key on every pass", {}, true},
      {"a key that each pass hands to the next",
       {rolled_write[0], rolled_write[1],
        {"%sub = sub i64 %read, %key", "%sub = sub i64 %read, %k"},
        {"%xor = xor i64 %ror, %key", "%xor = xor i64 %ror, %k"}}, true},
      {"a key that changes without the read", {rolled_write[0], rolled_write[1]}, false},
      {"a read that is one key behind",
       {rolled_write[0], rolled_write[1],
        {"%sub = sub i64 %read, %key", "%sub = sub i64 %read, %late"},
        {"%xor = xor i64 %ror, %key", "%xor = xor i64 %ror, %late"}}, false},
      {"a key made from the value of this pass",
       {{"%add.y = add i64 %y, %key", "%add.y = add i64 %y, %plain"},
        {"%xor.y = xor i64 %y, %key", "%xor.y = xor i64 %y, %plain"},
        {"%sub = sub i64 %read, %key", "%sub = sub i64 %read, %k"},
        {"%xor = xor i64 %ror, %key", "%xor = xor i64 %ror, %k"}}, false},
      {"a mode that depends on the pass",
       {{"%enc.y = select i1 %mode,", "%enc.y = select i1 %odd,"}}, false},
      {"an encoded zero with an XOR", zero_with("add i64 %key, 0", "xor"), true},
      {"an encoded zero with a rotated sum", zero_with("add i64 %key, 0", "add"), true},
      {"a zero with another key", zero_with("add i64 %key, 1", "xor"), false},
      {"a mode that is known", {{"%mode = trunc i64 %flags to i1", "%mode = icmp eq i64 0, 0"}},
       true},
      {"a known mode with a key that changes",
       {rolled_write[0], rolled_write[1],
        {"%mode = trunc i64 %flags to i1", "%mode = icmp eq i64 0, 0"}}, false},
      {"a key that depends on a condition of the pass before",
       {{"%y = add i64 %tripled, %i",
         "%y.odd = add i64 %tripled, %i\n"
         "  %y = select i1 %odd, i64 %y.odd, i64 %i"},
        {"store i64 %enc.y, ptr %slot",
         "%key.even = add i64 %key, 1\n"
         "  %add.even = add i64 %y, %key.even\n"
         "  %xor.even = xor i64 %y, %key.even\n"
         "  %rot.even = call i64 @llvm.fshl.i64(i64 %xor.even, i64 %xor.even, i64 23)\n"
         "  %enc.even = select i1 %mode, i64 %rot.even, i64 %add.even\n"
         "  %enc.next = select i1 %odd, i64 %enc.y, i64 %enc.even\n"
         "  store i64 %enc.next, ptr %slot"}}, false},
      {"a slot that starts out plain", {{"store i64 %enc.x, ptr", "store i64 %x, ptr"}}, false},
      {"a slot that keeps what it held before the loop",
       {{"%slot = getelementptr i8, ptr %slots, i64 %index",
         "%slot = getelementptr i8, ptr %slots, i64 %index\n"
         "  %fixed = getelementptr i8, ptr %slots, i64 8"},
        {"store i64 %enc.y, ptr %slot", "store i64 %enc.y, ptr %fixed"}}, true},
  };
  bool ok = true;
  for (const Case& test : cases) {
    std::string input = fixture;
    for (const auto& [find, replacement] : test.changes) {
      input.replace(input.find(find), find.size(), replacement);
    }
    llvm::LLVMContext context;
    llvm::SMDiagnostic diagnostic;
    auto module = llvm::parseAssemblyString(input, diagnostic, context);
    if (!expect(module != nullptr, diagnostic.getMessage().str())) {
      return false;
    }
    std::string original;
    llvm::raw_string_ostream(original) << *module;
    ok &= expect(foldPrivateSlots(*module->getFunction("lifted")) == test.folds, test.name);
    if (!expect(!llvm::verifyModule(*module, &llvm::errs()), test.name)) {
      return false;
    }
    std::string output;
    llvm::raw_string_ostream(output) << *module;
    if (!test.folds) {
      ok &= expect(original == output, std::string(test.name) + ": left all IR unchanged");
      continue;
    }
    const auto before = compile(original);
    const auto after = compile(output);
    if (!before || !after) {
      return false;
    }
    for (std::uint64_t flags = 0; flags < 32; ++flags) {
      for (const std::uint64_t x : {0ULL, 0x8000000000047261ULL, 0xffffffffffffffffULL}) {
        GuestCpuStateV1 expected{};
        expected.gpr[1] = x;
        expected.gpr[2] = 0xfedcba9876543210ULL;
        expected.gpr[3] = flags;
        GuestCpuStateV1 state = expected;
        ok &= expect(before->function(&expected, nullptr) == 1 &&
                         after->function(&state, nullptr) == 1 && state.gpr[0] == expected.gpr[0],
                     test.name);
      }
    }
  }
  return ok;
}

bool testInvalidOptions() {
  struct Case {
    const char* name;
    void (*change)(LiftOptions&);
  };
  const Case cases[] = {
      {"unknown section", [](LiftOptions& options) { options.private_sections = {".nope"}; }},
      {"read-only section",
       [](LiftOptions& options) { options.private_sections.push_back(".text"); }},
      {"guarded mode", [](LiftOptions& options) { options.mode = LiftMode::Guarded; }},
      {"callback memory", [](LiftOptions& options) { options.memory = MemoryModel::Callback; }},
      {"host calls", [](LiftOptions& options) { options.host_calls = true; }},
  };
  bool ok = true;
  for (const Case& test : cases) {
    LiftRequest request = makeRequest({0xc3}, kImageBase);
    test.change(request.options);
    const auto lifted = LiftService{}.lift(std::move(request));
    ok &= expect(!lifted && lifted.error().code == DiagnosticCode::LiftInvalidOptions,
                 std::string("private sections are rejected: ") + test.name);
  }
  return ok;
}

} // namespace

int main() {
  llvm::InitializeNativeTarget();
  llvm::InitializeNativeTargetAsmPrinter();
  bool ok = true;
  ok &= testExecution();
  ok &= testPrivateStack();
  ok &= testJoinedVmBranches();
  ok &= testVmLoop();
  ok &= testVmLoopInPrivateSection(false);
  ok &= testVmLoopInPrivateSection(true);
  ok &= testVmLoopInPrivateSection(false, true);
  ok &= testEncryptedStackAddress();
  ok &= testCarryJunkAddress(0x80);
  ok &= testCarryJunkAddress(0x40);
  ok &= testPendingCell(2);
  ok &= testPendingCell(8);
  ok &= testReturnUsedAsJump();
  ok &= testRoundedStackSlots();
  ok &= testSlotFolding();
  ok &= testSlotLoops();
  ok &= testInvalidOptions();
  return ok ? 0 : 1;
}
