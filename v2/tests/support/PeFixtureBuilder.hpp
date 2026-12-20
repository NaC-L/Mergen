#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <vector>

namespace mergen::v2::tests::support {

inline constexpr std::uint16_t kAmd64Machine = 0x8664;
inline constexpr std::uint64_t kImageBase = 0x0000000140000000ULL;
inline constexpr std::uint32_t kSectionRva = 0x1000;
inline constexpr std::uint32_t kSectionRawOffset = 0x200;
inline constexpr std::uint32_t kSectionRawSize = 0x200;
inline constexpr std::uint64_t kEntryVa = kImageBase + kSectionRva;

inline void writeU16(std::vector<std::uint8_t>& bytes, std::size_t offset,
                     std::uint16_t value) {
  bytes[offset] = static_cast<std::uint8_t>(value);
  bytes[offset + 1] = static_cast<std::uint8_t>(value >> 8);
}

inline void writeU32(std::vector<std::uint8_t>& bytes, std::size_t offset,
                     std::uint32_t value) {
  for (std::size_t index = 0; index < 4; ++index) {
    bytes[offset + index] = static_cast<std::uint8_t>(value >> (index * 8));
  }
}

inline void writeU64(std::vector<std::uint8_t>& bytes, std::size_t offset,
                     std::uint64_t value) {
  for (std::size_t index = 0; index < 8; ++index) {
    bytes[offset + index] = static_cast<std::uint8_t>(value >> (index * 8));
  }
}

inline std::vector<std::uint8_t>
makePe(const std::vector<std::uint8_t>& code,
       std::uint16_t machine = kAmd64Machine,
       std::uint32_t virtual_size = kSectionRawSize) {
  constexpr std::size_t nt_offset = 0x80;
  constexpr std::size_t coff_offset = nt_offset + 4;
  constexpr std::size_t optional_offset = coff_offset + 20;
  constexpr std::uint16_t optional_size = 0xf0;
  constexpr std::size_t section_offset = optional_offset + optional_size;

  std::vector<std::uint8_t> image(kSectionRawOffset + kSectionRawSize, 0);

  writeU16(image, 0, 0x5a4d);
  writeU32(image, 0x3c, static_cast<std::uint32_t>(nt_offset));

  writeU32(image, nt_offset, 0x00004550);
  writeU16(image, coff_offset, machine);
  writeU16(image, coff_offset + 2, 1);
  writeU16(image, coff_offset + 16, optional_size);
  writeU16(image, coff_offset + 18, 0x0022);

  writeU16(image, optional_offset, 0x020b);
  writeU32(image, optional_offset + 4, kSectionRawSize);
  writeU32(image, optional_offset + 16, kSectionRva);
  writeU32(image, optional_offset + 20, kSectionRva);
  writeU64(image, optional_offset + 24, kImageBase);
  writeU32(image, optional_offset + 32, 0x1000);
  writeU32(image, optional_offset + 36, 0x200);
  writeU16(image, optional_offset + 40, 6);
  writeU16(image, optional_offset + 48, 6);
  writeU32(image, optional_offset + 56, 0x2000);
  writeU32(image, optional_offset + 60, kSectionRawOffset);
  writeU16(image, optional_offset + 68, 3);
  writeU64(image, optional_offset + 72, 0x100000);
  writeU64(image, optional_offset + 80, 0x1000);
  writeU64(image, optional_offset + 88, 0x100000);
  writeU64(image, optional_offset + 96, 0x1000);
  writeU32(image, optional_offset + 108, 16);

  image[section_offset] = '.';
  image[section_offset + 1] = 't';
  image[section_offset + 2] = 'e';
  image[section_offset + 3] = 'x';
  image[section_offset + 4] = 't';
  writeU32(image, section_offset + 8, virtual_size);
  writeU32(image, section_offset + 12, kSectionRva);
  writeU32(image, section_offset + 16, kSectionRawSize);
  writeU32(image, section_offset + 20, kSectionRawOffset);
  writeU32(image, section_offset + 36, 0x60000020);

  std::copy(code.begin(), code.end(), image.begin() + kSectionRawOffset);
  return image;
}

inline std::vector<std::uint8_t>
makePe(std::initializer_list<std::uint8_t> code,
       std::uint16_t machine = kAmd64Machine,
       std::uint32_t virtual_size = kSectionRawSize) {
  return makePe(std::vector<std::uint8_t>(code), machine, virtual_size);
}

inline constexpr std::size_t kOptionalHeaderOffset = 0x98;
inline constexpr std::uint32_t kImportDescriptorRva = kSectionRva + 0x80;
inline constexpr std::uint32_t kImportLookupRva = kSectionRva + 0xb0;
inline constexpr std::uint32_t kImportIatRva = kSectionRva + 0xc0;
inline constexpr std::uint32_t kImportDllRva = kSectionRva + 0xd0;
inline constexpr std::uint32_t kImportNameRva = kSectionRva + 0xe0;

// One read-only section deliberately contains both code and import metadata.
// The loader's IAT values must not be inferred from its file characteristics.
inline std::vector<std::uint8_t> makeImportPe(const std::vector<std::uint8_t>& code,
                                             bool ordinal) {
  auto image = makePe(code);
  const auto offset = [](std::uint32_t rva) {
    return kSectionRawOffset + rva - kSectionRva;
  };
  writeU32(image, kOptionalHeaderOffset + 120, kImportDescriptorRva);
  writeU32(image, kOptionalHeaderOffset + 124, 40);
  writeU32(image, kOptionalHeaderOffset + 208, kImportIatRva);
  writeU32(image, kOptionalHeaderOffset + 212, 16);
  writeU32(image, offset(kImportDescriptorRva), kImportLookupRva);
  writeU32(image, offset(kImportDescriptorRva) + 12, kImportDllRva);
  writeU32(image, offset(kImportDescriptorRva) + 16, kImportIatRva);
  const std::uint64_t thunk = ordinal ? 0x8000000000000067ULL : kImportNameRva;
  writeU64(image, offset(kImportLookupRva), thunk);
  writeU64(image, offset(kImportIatRva), thunk);
  constexpr char dll[] = "test.dll";
  constexpr char name[] = "Imported";
  std::copy_n(dll, sizeof(dll), image.begin() + offset(kImportDllRva));
  std::copy_n(name, sizeof(name), image.begin() + offset(kImportNameRva) + 2);
  return image;
}

} // namespace mergen::v2::tests::support
