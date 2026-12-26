#include "mergen/v2/PeImage.hpp"

#include "support/PeFixtureBuilder.hpp"
#include "support/TestSupport.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <utility>
#include <vector>

namespace {

using mergen::v2::DiagnosticCode;
using mergen::v2::DiagnosticStage;
using mergen::v2::PeImage;
using mergen::v2::Va;
using namespace mergen::v2::tests::support;

bool testValidMapping() {
  const std::vector<std::uint8_t> code = {
      0xb8, 0x07, 0x00, 0x00, 0x00, // mov eax, 7
      0x05, 0x05, 0x00, 0x00, 0x00, // add eax, 5
      0xc3,                         // ret
  };

  auto parsed = PeImage::parse(makePe(code));
  if (!expect(static_cast<bool>(parsed), "valid PE32+ AMD64 image parses")) {
    return false;
  }

  bool ok = true;
  auto mapped = parsed.value().vaToFileOffset(Va{kEntryVa});
  ok &= expect(static_cast<bool>(mapped), "entry VA maps to file data");
  if (mapped) {
    ok &= expect(mapped.value() == kSectionRawOffset,
                 "entry VA maps to the .text raw offset");
  }

  auto checked_code = parsed.value().readVa(Va{kEntryVa}, code.size());
  ok &= expect(static_cast<bool>(checked_code), "entry bytes are file-backed");
  if (checked_code) {
    ok &= expect(std::equal(checked_code.value().begin(), checked_code.value().end(),
                            code.begin(), code.end()),
                 "mapped entry bytes match the synthetic code");
  }
  return ok;
}

bool testRawSectorMapping() {
  constexpr auto section = kOptionalHeaderOffset + 0xf0;
  auto image = makePe({0xc3}, kAmd64Machine, 0x400);
  image.resize(kSectionRawOffset + 0x400);
  writeU32(image, section + 20, kSectionRawOffset + 0x10);
  writeU32(image, section + 16, 0x1f8);
  image[kSectionRawOffset + 0x210] = 0x7b;
  auto parsed = PeImage::parse(image);
  if (!expect(static_cast<bool>(parsed), "high-alignment raw extent parses")) {
    return false;
  }
  auto mapped = parsed.value().readCodeVa(Va{kEntryVa + 0x210}, 1);
  bool ok = expect(parsed.value().sections()[0].raw_size == 0x400 &&
                       mapped && mapped.value().front() == 0x7b,
                   "high-alignment sections cover both sectors intersecting the raw range");
  writeU32(image, kOptionalHeaderOffset + 32, 0x200);
  parsed = PeImage::parse(std::move(image));
  ok &= expect(parsed && parsed.value().sections()[0].raw_offset == kSectionRawOffset + 0x10 &&
                   parsed.value().sections()[0].raw_size == 0x1f8,
               "low-alignment raw offset and extent are unchanged");
  return ok;
}

bool testHeadersOverlappingSectionData() {
  constexpr auto section = kOptionalHeaderOffset + 0xf0;
  auto image = makePe({0xc3});
  writeU32(image, kOptionalHeaderOffset + 60, kSectionRawOffset + 0x28);
  auto parsed = PeImage::parse(image);
  if (!expect(static_cast<bool>(parsed),
              "SizeOfHeaders may extend into the first section's raw data")) {
    return false;
  }
  auto code = parsed.value().readCodeVa(Va{kEntryVa}, 1);
  auto header = parsed.value().readVa(Va{kImageBase + kSectionRawOffset}, 1);
  bool ok = expect(code && code.value().front() == 0xc3 && header &&
                       header.value().front() == 0xc3,
                   "overlapping bytes are readable through both mappings");

  writeU32(image, section + 20, section);
  auto rejected = PeImage::parse(std::move(image));
  ok &= expect(!rejected, "section data over the section table is rejected");
  if (!rejected) {
    ok &= expectDiagnostic(rejected.error(), DiagnosticStage::PeLoader,
                           DiagnosticCode::PeSectionRawRangeOutOfFile, Va{kEntryVa},
                           "section data over the section table");
  }
  return ok;
}

bool testRejectedImagesAndVirtualOnlyMapping() {
  bool ok = true;

  auto malformed = PeImage::parse(std::vector<std::uint8_t>{0x4d, 0x5a});
  ok &= expect(!malformed, "truncated PE image is rejected");
  if (!malformed) {
    ok &= expectDiagnostic(malformed.error(), DiagnosticStage::PeLoader,
                           DiagnosticCode::PeDosHeaderTruncated, Va{},
                           "truncated PE image");
  }

  auto wrong_machine = PeImage::parse(makePe({0xc3}, 0x014c));
  ok &= expect(!wrong_machine, "non-AMD64 PE image is rejected");
  if (!wrong_machine) {
    ok &= expectDiagnostic(wrong_machine.error(), DiagnosticStage::PeLoader,
                           DiagnosticCode::PeUnsupportedMachine, Va{},
                           "non-AMD64 PE image");
  }

  constexpr std::uint64_t virtual_only_va = kEntryVa + kSectionRawSize;
  auto virtual_tail = PeImage::parse(
      makePe({0xc3}, kAmd64Machine, kSectionRawSize + 0x100));
  ok &= expect(static_cast<bool>(virtual_tail),
               "PE image with a virtual-only section tail parses");
  if (virtual_tail) {
    auto virtual_only = virtual_tail.value().vaToFileOffset(Va{virtual_only_va});
    ok &= expect(!virtual_only, "virtual-only section entry is rejected");
    if (!virtual_only) {
      ok &= expectDiagnostic(virtual_only.error(), DiagnosticStage::PeLoader,
                             DiagnosticCode::PeVaNotFileBacked,
                             Va{virtual_only_va}, "virtual-only section entry");
    }
  }

  return ok;
}

bool testLoaderBoundImports() {
  bool ok = true;
  for (const bool ordinal : {false, true}) {
    auto image = makeImportPe({0xc3}, ordinal);
    // The descriptor must identify its IAT even without directory 12.
    writeU32(image, kOptionalHeaderOffset + 208, 0);
    writeU32(image, kOptionalHeaderOffset + 212, 0);
    auto parsed = PeImage::parse(std::move(image));
    if (!expect(static_cast<bool>(parsed), "named/ordinal import metadata parses")) {
      ok = false;
      continue;
    }
    constexpr Va slot{kImageBase + kImportIatRva};
    ok &= expect(parsed.value().isLoaderBound(slot, 8) &&
                     parsed.value().isLoaderBound(Va{slot.value + 7}, 1) &&
                     parsed.value().isLoaderBound(Va{slot.value - 1}, 2),
                 "every overlapping IAT byte is loader-bound");
    ok &= expect(!parsed.value().isLoaderBound(slot, 0) &&
                     !parsed.value().isLoaderBound(Va{slot.value - 1}, 1) &&
                     !parsed.value().isLoaderBound(Va{slot.value + 16}, 1) &&
                     !parsed.value().isLoaderBound(Va{kEntryVa}, 8),
                 "empty and adjacent non-IAT ranges are not loader-bound");
    ok &= expect(parsed.value().isRuntimeInitialized(slot, 8),
                 "runtime-initialized ranges include the existing IAT exclusion");
    const auto* imported = parsed.value().importAt(slot);
    ok &= expect(imported && imported->slot == slot && imported->dll == "test.dll" &&
                     (ordinal ? imported->name.empty() && imported->ordinal == 0x67
                              : imported->name == "Imported" && !imported->ordinal),
                 "exact IAT slot retains validated DLL and named/ordinal provenance");
    ok &= expect(!parsed.value().importAt(Va{slot.value + 1}) &&
                     !parsed.value().importAt(Va{slot.value + 7}) &&
                     !parsed.value().importAt(Va{slot.value + 8}) &&
                     !parsed.value().importAt(Va{slot.value - 8}) &&
                     !parsed.value().importAt(Va{std::numeric_limits<std::uint64_t>::max()}),
                 "partial, terminal, adjacent, and out-of-image slots have no import identity");
  }
  for (const bool ordinal : {false, true}) {
    auto fallback = makeImportPe({0xc3}, ordinal);
    writeU32(fallback, kSectionRawOffset + 0x80, 0);
    auto parsed = PeImage::parse(std::move(fallback));
    const auto* imported = parsed ? parsed.value().importAt(Va{kImageBase + kImportIatRva})
                                  : nullptr;
    ok &= expect(imported && imported->dll == "test.dll" &&
                     (ordinal ? imported->ordinal == 0x67 : imported->name == "Imported"),
                 "unbound FirstThunk-only entries retain validated import provenance");
  }
  auto iat_only = makeImportPe({0xc3}, false);
  writeU32(iat_only, kOptionalHeaderOffset + 120, 0);
  writeU32(iat_only, kOptionalHeaderOffset + 124, 0);
  auto parsed = PeImage::parse(std::move(iat_only));
  ok &= expect(parsed && parsed.value().isLoaderBound(Va{kImageBase + kImportIatRva}, 16),
               "IAT directory alone conservatively excludes loader-written bytes");
  ok &= expect(parsed && !parsed.value().importAt(Va{kImageBase + kImportIatRva}),
               "IAT-only file entries never imply import names");
  return ok;
}

bool testBoundAndAmbiguousImports() {
  bool ok = true;
  auto bound = makeImportPe({0xc3}, false);
  writeU32(bound, kSectionRawOffset + 0x84, 1);
  writeU64(bound, kSectionRawOffset + 0xc0, 0x7ffabc123456ULL);
  auto parsed = PeImage::parse(bound);
  const auto* imported = parsed ? parsed.value().importAt(Va{kImageBase + kImportIatRva})
                                : nullptr;
  ok &= expect(imported && imported->name == "Imported" && imported->dll == "test.dll",
               "bound IAT retains provenance from intact OriginalFirstThunk");
  writeU32(bound, kSectionRawOffset + 0x80, 0);
  parsed = PeImage::parse(std::move(bound));
  ok &= expect(!parsed, "bound FirstThunk-only values do not invent lookup metadata");
  if (!parsed) {
    ok &= expectDiagnostic(parsed.error(), DiagnosticStage::PeLoader,
                           DiagnosticCode::PeMalformedImportDirectory,
                           Va{kImageBase + kImportIatRva}, "bound FirstThunk-only import");
  }

  for (const bool conflicting : {false, true}) {
    auto duplicate = makeImportPe({0xc3}, false);
    // Relocate descriptors to leave room for two descriptors and a terminator.
    std::copy_n(duplicate.begin() + kSectionRawOffset + 0x80, 20,
                duplicate.begin() + kSectionRawOffset + 0x100);
    std::copy_n(duplicate.begin() + kSectionRawOffset + 0x80, 20,
                duplicate.begin() + kSectionRawOffset + 0x114);
    writeU32(duplicate, kOptionalHeaderOffset + 120, kSectionRva + 0x100);
    writeU32(duplicate, kOptionalHeaderOffset + 124, 60);
    if (conflicting) {
      writeU32(duplicate, kSectionRawOffset + 0x114, kSectionRva + 0x150);
      writeU64(duplicate, kSectionRawOffset + 0x150, 0x8000000000000067ULL);
    }
    parsed = PeImage::parse(std::move(duplicate));
    ok &= expect(parsed &&
                     parsed.value().isLoaderBound(Va{kImageBase + kImportIatRva}, 8) &&
                     !parsed.value().importAt(Va{kImageBase + kImportIatRva}),
                 "identical or conflicting duplicate descriptors leave a slot ambiguous");
  }
  auto overlapping = makeImportPe({0xc3}, true);
  std::copy_n(overlapping.begin() + kSectionRawOffset + 0x80, 20,
              overlapping.begin() + kSectionRawOffset + 0x100);
  std::copy_n(overlapping.begin() + kSectionRawOffset + 0x80, 20,
              overlapping.begin() + kSectionRawOffset + 0x114);
  writeU32(overlapping, kOptionalHeaderOffset + 120, kSectionRva + 0x100);
  writeU32(overlapping, kOptionalHeaderOffset + 124, 60);
  writeU32(overlapping, kSectionRawOffset + 0x114, kSectionRva + 0x150);
  writeU32(overlapping, kSectionRawOffset + 0x124, kImportIatRva + 4);
  writeU64(overlapping, kSectionRawOffset + 0x150, 0x8000000000000068ULL);
  // The shifted table's terminator extends into the original DLL-name bytes.
  std::copy_n(overlapping.begin() + kSectionRawOffset + 0xd0, 9,
              overlapping.begin() + kSectionRawOffset + 0x170);
  std::fill_n(overlapping.begin() + kSectionRawOffset + 0xd0, 9, 0);
  writeU32(overlapping, kSectionRawOffset + 0x10c, kSectionRva + 0x170);
  writeU32(overlapping, kSectionRawOffset + 0x120, kSectionRva + 0x170);
  parsed = PeImage::parse(std::move(overlapping));
  ok &= expect(parsed &&
                   !parsed.value().importAt(Va{kImageBase + kImportIatRva}) &&
                   !parsed.value().importAt(Va{kImageBase + kImportIatRva + 4}),
               "partially overlapping loader bindings cannot describe an unambiguous slot");
  return ok;
}

bool testShiftedImportExpansion() {
  constexpr unsigned descriptors = 40;
  constexpr unsigned entries = 120;
  constexpr std::uint32_t directory = 0x20;
  constexpr std::uint32_t table = 0x400;
  constexpr std::uint32_t dll = 0x800;
  auto image = makePe({0xc3}, kAmd64Machine, 0xa00);
  image.resize(kSectionRawOffset + 0xa00);
  writeU32(image, kOptionalHeaderOffset + 0xf0 + 16, 0xa00);
  writeU32(image, kOptionalHeaderOffset + 120, kSectionRva + directory);
  writeU32(image, kOptionalHeaderOffset + 124, (descriptors + 1) * 20);
  image[kSectionRawOffset + dll] = 'a';
  for (unsigned index = 0; index < entries; ++index) {
    writeU64(image, kSectionRawOffset + table + index * 8, 0x8000000000000001ULL);
  }
  for (unsigned index = 0; index < descriptors; ++index) {
    const auto offset = kSectionRawOffset + directory + index * 20;
    writeU32(image, offset + 12, kSectionRva + dll);
    writeU32(image, offset + 16, kSectionRva + table + index * 8);
  }
  // Every descriptor has a different, individually valid suffix of the table.
  // Counting each suffix independently would exceed the entire file's slots.
  auto parsed = PeImage::parse(std::move(image));
  return expect(!parsed && parsed.error().stage == DiagnosticStage::PeLoader &&
                    parsed.error().code == DiagnosticCode::PeMalformedImportDirectory,
                "large overlaps between distinct IAT starts exceed slot capacity");
}

constexpr std::uint32_t kLoadConfigRva = kSectionRva + 0x100;
constexpr std::size_t kLoadConfigOffset = kSectionRawOffset + 0x100;
constexpr Va kCookieVa{kEntryVa + 0x170};

void setLoadConfig(std::vector<std::uint8_t>& image, std::uint32_t structure_size,
                   Va cookie, std::uint32_t directory_size = 96) {
  writeU32(image, kOptionalHeaderOffset + 192, kLoadConfigRva);
  writeU32(image, kOptionalHeaderOffset + 196, directory_size);
  writeU32(image, kLoadConfigOffset, structure_size);
  writeU64(image, kLoadConfigOffset + 88, cookie.value);
}

bool testRuntimeInitializedCookie() {
  auto image = makeImportPe({0xc3}, false);
  setLoadConfig(image, 96, kCookieVa);
  writeU64(image, kSectionRawOffset + 0x170, 0x2b992ddfa232ULL);
  auto parsed = PeImage::parse(std::move(image));
  if (!expect(static_cast<bool>(parsed), "file-backed Load Config cookie parses")) {
    return false;
  }
  bool ok = true;
  for (std::uint64_t byte = 0; byte < 8; ++byte) {
    ok &= expect(parsed.value().isRuntimeInitialized(Va{kCookieVa.value + byte}, 1),
                 "every SecurityCookie byte is runtime initialized");
  }
  ok &= expect(parsed.value().isRuntimeInitialized(kCookieVa, 8) &&
                   parsed.value().isRuntimeInitialized(Va{kCookieVa.value - 7}, 8) &&
                   parsed.value().isRuntimeInitialized(
                       Va{}, std::numeric_limits<std::size_t>::max()) &&
                   parsed.value().isRuntimeInitialized(Va{kImageBase + kImportIatRva}, 8),
               "overlapping cookie reads and IAT reads are runtime initialized");
  ok &= expect(!parsed.value().isRuntimeInitialized(kCookieVa, 0) &&
                   !parsed.value().isRuntimeInitialized(Va{kCookieVa.value - 1}, 1) &&
                   !parsed.value().isRuntimeInitialized(Va{kCookieVa.value + 8}, 1) &&
                   !parsed.value().isRuntimeInitialized(
                       Va{std::numeric_limits<std::uint64_t>::max() - 3}, 8) &&
                   !parsed.value().isLoaderBound(kCookieVa, 8),
               "empty/adjacent/overflowing queries do not change legacy IAT classification");

  auto zero_file = makePe({0xc3});
  setLoadConfig(zero_file, 96, kCookieVa);
  parsed = PeImage::parse(std::move(zero_file));
  ok &= expect(parsed && parsed.value().isRuntimeInitialized(kCookieVa, 8),
               "zero file cookie bytes do not substitute for runtime initialization");
  auto virtual_cookie = makePe({0xc3}, kAmd64Machine, kSectionRawSize + 0x100);
  const Va virtual_va{kEntryVa + kSectionRawSize};
  setLoadConfig(virtual_cookie, 96, virtual_va);
  parsed = PeImage::parse(std::move(virtual_cookie));
  ok &= expect(parsed && parsed.value().isRuntimeInitialized(virtual_va, 8) &&
                   !parsed.value().readVa(virtual_va, 8),
               "virtual-only mapped cookie storage is excluded without fabricated file bytes");

  auto overlapping = makeImportPe({0xc3}, true);
  setLoadConfig(overlapping, 96, Va{kImageBase + kImportIatRva + 4});
  parsed = PeImage::parse(std::move(overlapping));
  ok &= expect(parsed &&
                   parsed.value().isRuntimeInitialized(Va{kImageBase + kImportIatRva + 11}, 1) &&
                   !parsed.value().importAt(Va{kImageBase + kImportIatRva}),
               "cookie/IAT overlap has runtime exclusion but no unambiguous import identity");
  return ok;
}

bool testAbsentAndShortLoadConfig() {
  bool ok = true;
  auto absent = PeImage::parse(makePe({0xc3}));
  ok &= expect(absent && !absent.value().isRuntimeInitialized(kCookieVa, 8),
               "absent Load Config leaves ordinary image bytes unchanged");
  for (const std::uint32_t size : {4U, 64U, 88U}) {
    auto short_config = makePe({0xc3});
    setLoadConfig(short_config, size, kCookieVa, size);
    auto parsed = PeImage::parse(std::move(short_config));
    ok &= expect(parsed && !parsed.value().isRuntimeInitialized(kCookieVa, 8),
                 "legitimate older short Load Config omits the cookie field");
  }
  auto padded = makePe({0xc3});
  setLoadConfig(padded, 88, kCookieVa);
  auto parsed = PeImage::parse(std::move(padded));
  ok &= expect(parsed && !parsed.value().isRuntimeInitialized(kCookieVa, 8),
               "directory padding beyond structure Size cannot advertise a cookie");
  auto null_cookie = makePe({0xc3});
  setLoadConfig(null_cookie, 96, Va{});
  parsed = PeImage::parse(std::move(null_cookie));
  ok &= expect(parsed && !parsed.value().isRuntimeInitialized(kCookieVa, 8),
               "zero SecurityCookie pointer denotes no cookie");
  auto missing_directory = makePe({0xc3});
  setLoadConfig(missing_directory, 96, kCookieVa);
  writeU32(missing_directory, kOptionalHeaderOffset + 108, 10);
  parsed = PeImage::parse(std::move(missing_directory));
  ok &= expect(parsed && !parsed.value().isRuntimeInitialized(kCookieVa, 8),
               "directory 10 is absent when NumberOfRvaAndSizes excludes it");
  return ok;
}

bool testGuardSlots() {
  constexpr std::array<std::size_t, 5> offsets{112, 120, 280, 288, 296};
  bool ok = true;
  for (const auto field : offsets) {
    auto image = makeImportPe({0xc3}, true);
    image.resize(kSectionRawOffset + 0x400);
    writeU32(image, kOptionalHeaderOffset + 0xf0 + 16, 0x400);
    const auto directory_size = static_cast<std::uint32_t>(field + 8);
    setLoadConfig(image, static_cast<std::uint32_t>(field), Va{}, directory_size);
    const Va slot{kImageBase + kImportIatRva - 4};
    writeU64(image, kLoadConfigOffset + field, slot.value);
    auto parsed = PeImage::parse(image);
    ok &= expect(parsed && parsed.value().importAt(Va{kImageBase + kImportIatRva}) &&
                     !parsed.value().isRuntimeInitialized(slot, 1),
                 "guard pointer outside advertised Size has no effect");
    writeU32(image, kLoadConfigOffset, directory_size);
    parsed = PeImage::parse(std::move(image));
    ok &= expect(parsed && !parsed.value().importAt(Va{kImageBase + kImportIatRva}) &&
                     parsed.value().isLoaderBound(slot, 1),
                 "present guard pointer excludes its entire slot and ambiguous import");
  }
  return ok;
}

bool testMalformedLoadConfig() {
  struct Case {
    std::size_t offset;
    std::uint32_t value;
    Va error_address;
    const char* name;
  };
  const Case cases[]{
      {kOptionalHeaderOffset + 192, 0, Va{kImageBase}, "missing Load Config RVA"},
      {kOptionalHeaderOffset + 196, 0, Va{kImageBase + kLoadConfigRva}, "missing Load Config size"},
      {kOptionalHeaderOffset + 196, 3, Va{kImageBase + kLoadConfigRva}, "truncated Load Config Size"},
      {kLoadConfigOffset, 0, Va{kImageBase + kLoadConfigRva}, "zero Load Config Size"},
      {kLoadConfigOffset, 3, Va{kImageBase + kLoadConfigRva}, "undersized Load Config Size"},
      {kLoadConfigOffset, 97, Va{kImageBase + kLoadConfigRva}, "Size exceeds directory"},
      {kLoadConfigOffset, 89, Va{kImageBase + kLoadConfigRva}, "partial cookie field"},
      {kLoadConfigOffset, 95, Va{kImageBase + kLoadConfigRva}, "truncated cookie VA"},
      {kOptionalHeaderOffset + 192, 0x1ff0, Va{kImageBase + 0x1ff0}, "Load Config beyond image"},
      {kOptionalHeaderOffset + 192, 0x11f0, Va{kImageBase + 0x11f0}, "Load Config not fully file backed"},
      {kOptionalHeaderOffset + 192, 0x1200, Va{kImageBase + 0x1200}, "virtual-only Load Config metadata"},
      {kOptionalHeaderOffset + 192, 0xffffffff, Va{kImageBase + 0xffffffffULL}, "Load Config RVA outside image"},
  };
  bool ok = true;
  for (const Case& test : cases) {
    auto image = makePe({0xc3}, kAmd64Machine, kSectionRawSize + 0x100);
    setLoadConfig(image, 96, kCookieVa);
    writeU32(image, test.offset, test.value);
    auto parsed = PeImage::parse(std::move(image));
    ok &= expect(!parsed, test.name);
    if (!parsed) {
      ok &= expectDiagnostic(parsed.error(), DiagnosticStage::PeLoader,
                             DiagnosticCode::PeReadOutOfRange, test.error_address, test.name);
    }
  }
  for (const std::uint64_t cookie : {kImageBase - 1, kImageBase + 0x2000,
                                     kImageBase + 0x800, kEntryVa + 0x1fc,
                                     std::numeric_limits<std::uint64_t>::max() - 3}) {
    auto image = makePe({0xc3});
    setLoadConfig(image, 96, Va{cookie});
    auto parsed = PeImage::parse(std::move(image));
    ok &= expect(!parsed, "unmapped/out-of-image/cross-boundary cookie is rejected");
    if (!parsed) {
      ok &= expectDiagnostic(parsed.error(), DiagnosticStage::PeLoader,
                             DiagnosticCode::PeReadOutOfRange, Va{cookie}, "invalid cookie VA");
    }
  }
  return ok;
}

bool testRuntimeInitializedVaBoundaries() {
  constexpr std::uint64_t high_base = std::numeric_limits<std::uint64_t>::max() - 0x2000;
  constexpr Va high_cookie{high_base + kSectionRva + kSectionRawSize - 8};
  auto high = makePe({0xc3});
  setLoadConfig(high, 96, high_cookie);
  writeU64(high, kOptionalHeaderOffset + 24, high_base);
  auto parsed = PeImage::parse(std::move(high));
  if (!expect(static_cast<bool>(parsed), "high-base image and cookie do not overflow")) {
    return false;
  }
  bool ok = expect(parsed.value().isRuntimeInitialized(high_cookie, 8) &&
                       parsed.value().isRuntimeInitialized(Va{high_cookie.value - 1}, 2) &&
                       !parsed.value().isRuntimeInitialized(Va{high_cookie.value + 8}, 8) &&
                       !parsed.value().isRuntimeInitialized(
                           Va{std::numeric_limits<std::uint64_t>::max() - 3}, 8),
                   "cookie overlap remains precise at high VA boundaries");
  auto overflowing_directory = makePe({0xc3});
  setLoadConfig(overflowing_directory, 96, high_cookie);
  writeU64(overflowing_directory, kOptionalHeaderOffset + 24, high_base);
  writeU32(overflowing_directory, kOptionalHeaderOffset + 192, 0xffffffff);
  parsed = PeImage::parse(std::move(overflowing_directory));
  ok &= expect(!parsed, "overflowing Load Config VA is rejected");
  if (!parsed) {
    ok &= expectDiagnostic(parsed.error(), DiagnosticStage::PeLoader,
                           DiagnosticCode::PeReadOutOfRange,
                           Va{std::numeric_limits<std::uint64_t>::max()},
                           "overflowing directory address is not wrapped");
  }
  auto low = makePe({0xc3});
  constexpr Va low_cookie{kSectionRva + 0x170};
  setLoadConfig(low, 96, low_cookie);
  writeU64(low, kOptionalHeaderOffset + 24, 0);
  parsed = PeImage::parse(std::move(low));
  ok &= expect(parsed && parsed.value().isRuntimeInitialized(low_cookie, 8) &&
                   parsed.value().isRuntimeInitialized(Va{}, low_cookie.value + 1) &&
                   !parsed.value().isRuntimeInitialized(Va{}, low_cookie.value),
               "zero-base image overlap uses subtraction without off-by-one errors");
  return ok;
}

bool testMalformedImports() {
  struct Case {
    std::size_t offset;
    std::uint32_t value;
    std::uint32_t error_rva;
    const char* name;
  };
  const Case cases[]{
      {kOptionalHeaderOffset + 124, 0, kImportDescriptorRva, "missing import size"},
      {kOptionalHeaderOffset + 120, 0, 0, "missing import RVA"},
      {kOptionalHeaderOffset + 124, 20, kImportDescriptorRva, "missing descriptor terminator"},
      {kOptionalHeaderOffset + 120, 0x1ff0, 0x1ff0, "unbacked import descriptors"},
      {kOptionalHeaderOffset + 212, 0, kImportIatRva, "missing IAT size"},
      {kOptionalHeaderOffset + 208, 0, 0, "missing IAT RVA"},
      {kOptionalHeaderOffset + 212, 15, kImportIatRva, "partial IAT slot"},
      {kOptionalHeaderOffset + 208, 0xfffffff8, 0xfffffff8, "IAT outside image"},
      {kSectionRawOffset + 0x80, 0x1ff8, kImportIatRva, "unbacked lookup table"},
      {kSectionRawOffset + 0x8c, 0, kImportDescriptorRva, "missing DLL name"},
      {kSectionRawOffset + 0x90, 0, kImportDescriptorRva, "missing FirstThunk"},
      {kSectionRawOffset + 0xb0, 0x1fff, kImportLookupRva, "unbacked hint/name"},
      {kSectionRawOffset + 0xc0, 0, kImportIatRva, "IAT shorter than lookup table"},
      {kSectionRawOffset + 0xc8, 1, kImportIatRva + 8, "missing IAT terminator"},
  };
  bool ok = true;
  for (const Case& test : cases) {
    auto image = makeImportPe({0xc3}, false);
    writeU32(image, test.offset, test.value);
    auto parsed = PeImage::parse(std::move(image));
    ok &= expect(!parsed, test.name);
    if (!parsed) {
      ok &= expectDiagnostic(parsed.error(), DiagnosticStage::PeLoader,
                             DiagnosticCode::PeMalformedImportDirectory,
                             Va{kImageBase + test.error_rva}, test.name);
    }
  }
  auto ordinal = makeImportPe({0xc3}, true);
  writeU64(ordinal, kSectionRawOffset + 0xb0, 0x8000000000010067ULL);
  auto parsed = PeImage::parse(std::move(ordinal));
  ok &= expect(!parsed, "reserved ordinal bits are rejected");
  if (!parsed) {
    ok &= expectDiagnostic(parsed.error(), DiagnosticStage::PeLoader,
                           DiagnosticCode::PeMalformedImportDirectory,
                           Va{kImageBase + kImportLookupRva}, "reserved ordinal bits");
  }
  auto unterminated = makeImportPe({0xc3}, false);
  std::fill(unterminated.begin() + kSectionRawOffset + 0xe2, unterminated.end(), 'x');
  parsed = PeImage::parse(std::move(unterminated));
  ok &= expect(!parsed, "unterminated import name is rejected");
  if (!parsed) {
    ok &= expectDiagnostic(parsed.error(), DiagnosticStage::PeLoader,
                           DiagnosticCode::PeMalformedImportDirectory,
                           Va{kImageBase + kImportLookupRva}, "unterminated import name");
  }
  auto unterminated_dll = makeImportPe({0xc3}, false);
  std::fill(unterminated_dll.begin() + kSectionRawOffset + 0xd0,
            unterminated_dll.end(), 'x');
  parsed = PeImage::parse(std::move(unterminated_dll));
  ok &= expect(!parsed, "unterminated DLL name is rejected");
  if (!parsed) {
    ok &= expectDiagnostic(parsed.error(), DiagnosticStage::PeLoader,
                           DiagnosticCode::PeMalformedImportDirectory,
                           Va{kImageBase + kImportDescriptorRva}, "unterminated DLL name");
  }
  auto unterminated_thunks = makeImportPe({0xc3}, true);
  writeU32(unterminated_thunks, kSectionRawOffset + 0x80, kSectionRva + 0x1f8);
  writeU64(unterminated_thunks, kSectionRawOffset + 0x1f8, 0x8000000000000067ULL);
  parsed = PeImage::parse(std::move(unterminated_thunks));
  ok &= expect(!parsed, "lookup table cannot continue beyond its file-backed range");
  if (!parsed) {
    ok &= expectDiagnostic(parsed.error(), DiagnosticStage::PeLoader,
                           DiagnosticCode::PeMalformedImportDirectory,
                           Va{kEntryVa + 0x1f8}, "unterminated import lookup table");
  }
  auto truncated_directory = makePe({0xc3});
  writeU32(truncated_directory, kOptionalHeaderOffset + 108, 17);
  parsed = PeImage::parse(std::move(truncated_directory));
  ok &= expect(!parsed, "directory count must fit optional header");
  if (!parsed) {
    ok &= expectDiagnostic(parsed.error(), DiagnosticStage::PeLoader,
                           DiagnosticCode::PeOptionalHeaderTruncated, Va{kImageBase},
                           "truncated directory table");
  }
  auto no_directories = makePe({0xc3});
  writeU32(no_directories, kOptionalHeaderOffset + 108, 0);
  ok &= expect(static_cast<bool>(PeImage::parse(std::move(no_directories))),
               "unchanged valid image with no directories parses");
  return ok;
}

} // namespace

int main() {
  bool ok = true;
  ok &= testValidMapping();
  ok &= testRawSectorMapping();
  ok &= testHeadersOverlappingSectionData();
  ok &= testRejectedImagesAndVirtualOnlyMapping();
  ok &= testLoaderBoundImports();
  ok &= testMalformedImports();
  ok &= testBoundAndAmbiguousImports();
  ok &= testShiftedImportExpansion();
  ok &= testRuntimeInitializedCookie();
  ok &= testAbsentAndShortLoadConfig();
  ok &= testGuardSlots();
  ok &= testMalformedLoadConfig();
  ok &= testRuntimeInitializedVaBoundaries();
  return ok ? 0 : 1;
}
