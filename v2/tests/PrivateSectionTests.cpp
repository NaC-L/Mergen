#include "mergen/v2/CpuStateAbi.hpp"
#include "mergen/v2/LiftService.hpp"

#include "support/LiftedExecution.hpp"
#include "support/PeFixtureBuilder.hpp"
#include "support/TestSupport.hpp"

#include <llvm/Support/TargetSelect.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <memory>
#include <new>
#include <string>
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
  ok &= testInvalidOptions();
  return ok ? 0 : 1;
}
