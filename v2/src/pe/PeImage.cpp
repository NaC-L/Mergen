#include "mergen/v2/PeImage.hpp"

#include <algorithm>
#include <limits>
#include <map>

namespace mergen::v2 {
namespace {

constexpr std::uint16_t dosMagic = 0x5a4d;
constexpr std::uint32_t peSignature = 0x00004550;
constexpr std::uint16_t amd64Machine = 0x8664;
constexpr std::uint16_t pe32PlusMagic = 0x020b;
constexpr std::size_t dosHeaderSize = 64;
constexpr std::size_t coffHeaderSize = 20;
constexpr std::size_t sectionHeaderSize = 40;
constexpr std::size_t minimumPe32PlusOptionalHeaderSize = 112;

bool fits(std::size_t offset, std::size_t length, std::size_t total) {
  return offset <= total && length <= total - offset;
}

bool readU16(std::span<const std::uint8_t> bytes, std::size_t offset,
             std::uint16_t& value) {
  if (!fits(offset, 2, bytes.size())) {
    return false;
  }
  value = static_cast<std::uint16_t>(bytes[offset]) |
          (static_cast<std::uint16_t>(bytes[offset + 1]) << 8);
  return true;
}

bool readU32(std::span<const std::uint8_t> bytes, std::size_t offset,
             std::uint32_t& value) {
  if (!fits(offset, 4, bytes.size())) {
    return false;
  }
  value = static_cast<std::uint32_t>(bytes[offset]) |
          (static_cast<std::uint32_t>(bytes[offset + 1]) << 8) |
          (static_cast<std::uint32_t>(bytes[offset + 2]) << 16) |
          (static_cast<std::uint32_t>(bytes[offset + 3]) << 24);
  return true;
}

bool readU64(std::span<const std::uint8_t> bytes, std::size_t offset,
             std::uint64_t& value) {
  if (!fits(offset, 8, bytes.size())) {
    return false;
  }
  value = 0;
  for (std::size_t index = 0; index < 8; ++index) {
    value |= static_cast<std::uint64_t>(bytes[offset + index]) << (index * 8);
  }
  return true;
}


std::string sectionName(std::span<const std::uint8_t> bytes, std::size_t offset) {
  std::string name;
  name.reserve(8);
  for (std::size_t index = 0; index < 8; ++index) {
    const auto byte = bytes[offset + index];
    if (byte == 0) {
      break;
    }
    if (byte >= 0x20 && byte <= 0x7e) {
      name.push_back(static_cast<char>(byte));
    } else {
      name.push_back('?');
    }
  }
  return name;
}

bool intervalsOverlap(std::uint64_t first_begin, std::uint64_t first_end,
                      std::uint64_t second_begin, std::uint64_t second_end) {
  return first_begin < first_end && second_begin < second_end &&
         first_begin < second_end && second_begin < first_end;
}

Diagnostic peError(DiagnosticCode code, Va address, std::string message) {
  return makeError(DiagnosticStage::PeLoader, code, address, std::move(message));
}

} // namespace

Result<PeImage> PeImage::parse(std::vector<std::uint8_t> bytes) {
  if (bytes.empty()) {
    return Result<PeImage>::failure(
        peError(DiagnosticCode::PeEmptyImage, Va{}, "input image is empty"));
  }

  const std::span<const std::uint8_t> data(bytes);
  if (data.size() < dosHeaderSize) {
    return Result<PeImage>::failure(peError(
        DiagnosticCode::PeDosHeaderTruncated, Va{}, "DOS header is truncated"));
  }

  std::uint16_t dos_signature = 0;
  readU16(data, 0, dos_signature);
  if (dos_signature != dosMagic) {
    return Result<PeImage>::failure(peError(
        DiagnosticCode::PeInvalidDosSignature, Va{}, "DOS signature is not MZ"));
  }

  std::uint32_t nt_offset_raw = 0;
  readU32(data, 0x3c, nt_offset_raw);
  const auto nt_offset = static_cast<std::size_t>(nt_offset_raw);
  if (nt_offset < dosHeaderSize || nt_offset > data.size()) {
    return Result<PeImage>::failure(peError(
        DiagnosticCode::PeNtOffsetOutOfRange, Va{}, "e_lfanew is outside the input"));
  }
  if (!fits(nt_offset, 4 + coffHeaderSize, data.size())) {
    return Result<PeImage>::failure(peError(
        DiagnosticCode::PeNtHeadersTruncated, Va{}, "PE signature or COFF header is truncated"));
  }

  std::uint32_t pe_signature = 0;
  readU32(data, nt_offset, pe_signature);
  if (pe_signature != peSignature) {
    return Result<PeImage>::failure(peError(
        DiagnosticCode::PeInvalidNtSignature, Va{}, "NT signature is not PE\\0\\0"));
  }

  const std::size_t coff_offset = nt_offset + 4;
  std::uint16_t machine = 0;
  std::uint16_t section_count = 0;
  std::uint16_t optional_size = 0;
  readU16(data, coff_offset, machine);
  readU16(data, coff_offset + 2, section_count);
  readU16(data, coff_offset + 16, optional_size);

  if (machine != amd64Machine) {
    return Result<PeImage>::failure(peError(
        DiagnosticCode::PeUnsupportedMachine, Va{}, "COFF machine is not AMD64"));
  }
  if (section_count == 0) {
    return Result<PeImage>::failure(
        peError(DiagnosticCode::PeNoSections, Va{}, "PE image has no sections"));
  }

  const std::size_t optional_offset = coff_offset + coffHeaderSize;
  if (optional_size < minimumPe32PlusOptionalHeaderSize ||
      !fits(optional_offset, optional_size, data.size())) {
    return Result<PeImage>::failure(peError(DiagnosticCode::PeOptionalHeaderTruncated,
                                            Va{}, "PE optional header is truncated"));
  }

  std::uint16_t optional_magic = 0;
  readU16(data, optional_offset, optional_magic);
  if (optional_magic != pe32PlusMagic) {
    return Result<PeImage>::failure(peError(DiagnosticCode::PeUnsupportedOptionalMagic,
                                            Va{}, "optional header is not PE32+"));
  }

  std::uint64_t image_base_raw = 0;
  std::uint32_t image_size = 0;
  std::uint32_t headers_size = 0;
  std::uint32_t section_alignment = 0;
  readU64(data, optional_offset + 24, image_base_raw);
  readU32(data, optional_offset + 32, section_alignment);
  readU32(data, optional_offset + 56, image_size);
  readU32(data, optional_offset + 60, headers_size);

  if (image_size == 0) {
    return Result<PeImage>::failure(peError(
        DiagnosticCode::PeInvalidImageSize, Va{image_base_raw}, "SizeOfImage is zero"));
  }
  if (image_base_raw > std::numeric_limits<std::uint64_t>::max() - image_size) {
    return Result<PeImage>::failure(peError(DiagnosticCode::PeInvalidImageRange,
                                            Va{image_base_raw}, "image VA range overflows"));
  }
  if (headers_size == 0 || headers_size > image_size || headers_size > data.size()) {
    return Result<PeImage>::failure(peError(DiagnosticCode::PeHeadersOutOfRange,
                                            Va{image_base_raw},
                                            "SizeOfHeaders is outside the image or file"));
  }

  const std::size_t section_table_offset = optional_offset + optional_size;
  const std::size_t section_table_size =
      static_cast<std::size_t>(section_count) * sectionHeaderSize;
  if (!fits(section_table_offset, section_table_size, data.size())) {
    return Result<PeImage>::failure(peError(DiagnosticCode::PeSectionTableTruncated,
                                            Va{image_base_raw},
                                            "section table is truncated"));
  }
  if (section_table_offset > headers_size || section_table_size >
                                                   headers_size - section_table_offset) {
    return Result<PeImage>::failure(peError(DiagnosticCode::PeHeadersOutOfRange,
                                            Va{image_base_raw},
                                            "section table extends beyond SizeOfHeaders"));
  }

  std::vector<PeSection> sections;
  sections.reserve(section_count);
  for (std::size_t index = 0; index < section_count; ++index) {
    const std::size_t section_offset = section_table_offset + index * sectionHeaderSize;
    PeSection section;
    section.name = sectionName(data, section_offset);
    readU32(data, section_offset + 8, section.virtual_size);
    readU32(data, section_offset + 12, section.virtual_address);
    readU32(data, section_offset + 16, section.raw_size);
    readU32(data, section_offset + 20, section.raw_offset);
    readU32(data, section_offset + 36, section.characteristics);

    const bool declared_raw_in_file = fits(section.raw_offset, section.raw_size, data.size());
    constexpr std::uint64_t page = 0x1000;
    constexpr std::uint64_t sector = 0x200;
    if (section_alignment >= page && section.raw_size != 0 && declared_raw_in_file) {
      // The image mapper covers the sectors intersecting the declared raw
      // range, without increasing the number of pages requested by raw size.
      const std::uint64_t start = section.raw_offset & ~(sector - 1);
      const std::uint64_t end = (section.raw_offset + std::uint64_t{section.raw_size} +
                                 sector - 1) & ~(sector - 1);
      const std::uint64_t pages = (section.raw_size + page - 1) & ~(page - 1);
      section.raw_offset = static_cast<std::uint32_t>(start);
      section.raw_size = static_cast<std::uint32_t>(
          std::min({end - start, pages, std::uint64_t{data.size()} - start,
                    std::uint64_t{std::numeric_limits<std::uint32_t>::max()}}));
    }

    const std::uint64_t virtual_span =
        std::max<std::uint64_t>(section.virtual_size, section.raw_size);
    const std::uint64_t virtual_end =
        static_cast<std::uint64_t>(section.virtual_address) + virtual_span;
    const Va section_va{
        image_base_raw <= std::numeric_limits<std::uint64_t>::max() -
                              section.virtual_address
            ? image_base_raw + section.virtual_address
            : std::numeric_limits<std::uint64_t>::max()};
    if (virtual_span != 0 &&
        (section.virtual_address < headers_size || virtual_end > image_size)) {
      return Result<PeImage>::failure(peError(
          DiagnosticCode::PeSectionVirtualRangeOutOfImage, section_va,
          "section '" + section.name + "' has an invalid virtual range"));
    }

    // SizeOfHeaders may extend into the first section's raw data; the file bytes
    // are then mapped twice. Only the header structures themselves are off limits.
    if (section.raw_size != 0 &&
        (section.raw_offset < section_table_offset + section_table_size ||
         !declared_raw_in_file)) {
      return Result<PeImage>::failure(peError(
          DiagnosticCode::PeSectionRawRangeOutOfFile, section_va,
          "section '" + section.name + "' has an invalid raw-data range"));
    }

    for (const PeSection& prior : sections) {
      const std::uint64_t prior_virtual_end =
          static_cast<std::uint64_t>(prior.virtual_address) +
          std::max<std::uint64_t>(prior.virtual_size, prior.raw_size);
      if (intervalsOverlap(section.virtual_address, virtual_end, prior.virtual_address,
                           prior_virtual_end)) {
        return Result<PeImage>::failure(peError(
            DiagnosticCode::PeOverlappingSections, section_va,
            "section '" + section.name + "' overlaps another virtual section"));
      }

      const std::uint64_t raw_end =
          static_cast<std::uint64_t>(section.raw_offset) + section.raw_size;
      const std::uint64_t prior_raw_end =
          static_cast<std::uint64_t>(prior.raw_offset) + prior.raw_size;
      if (intervalsOverlap(section.raw_offset, raw_end, prior.raw_offset,
                           prior_raw_end)) {
        return Result<PeImage>::failure(peError(
            DiagnosticCode::PeOverlappingSections, section_va,
            "section '" + section.name + "' overlaps another raw-data range"));
      }
    }

    sections.push_back(std::move(section));
  }

  std::uint32_t directory_count = 0;
  readU32(data, optional_offset + 108, directory_count);
  if (directory_count > (optional_size - minimumPe32PlusOptionalHeaderSize) / 8) {
    return Result<PeImage>::failure(peError(
        DiagnosticCode::PeOptionalHeaderTruncated, Va{image_base_raw},
        "data directory count exceeds the optional header"));
  }
  const auto directory = [&](std::size_t index) {
    std::pair<std::uint32_t, std::uint32_t> range{};
    if (index < directory_count) {
      readU32(data, optional_offset + 112 + index * 8, range.first);
      readU32(data, optional_offset + 116 + index * 8, range.second);
    }
    return range;
  };
  const auto [imports_rva, imports_size] = directory(1);
  const auto [iat_rva, iat_size] = directory(12);
  const auto [load_config_rva, load_config_size] = directory(10);
  PeImage image(std::move(bytes), Va{image_base_raw}, image_size, headers_size,
                std::move(sections));
  const auto loadConfigError = [&](Va address, std::string message) {
    return Result<PeImage>::failure(peError(
        DiagnosticCode::PeReadOutOfRange, address, "load config: " + message));
  };
  const Va load_config_va{
      image_base_raw > std::numeric_limits<std::uint64_t>::max() - load_config_rva
          ? std::numeric_limits<std::uint64_t>::max()
          : image_base_raw + load_config_rva};
  if ((load_config_rva == 0) != (load_config_size == 0)) {
    return loadConfigError(load_config_va, "directory has an incomplete range");
  }
  if (load_config_size != 0) {
    if (load_config_rva >= image_size || load_config_size > image_size - load_config_rva) {
      return loadConfigError(load_config_va, "directory lies outside the image");
    }
    auto config = image.readVa(load_config_va, load_config_size);
    std::uint32_t structure_size = 0;
    if (!config || !readU32(config.value(), 0, structure_size) ||
        structure_size < 4 || structure_size > load_config_size) {
      return loadConfigError(load_config_va, "directory or advertised Size is not file-backed");
    }
    // These IMAGE_LOAD_CONFIG_DIRECTORY64 fields hold VAs of loader-written slots.
    constexpr std::pair<std::size_t, const char*> slot_fields[]{
        {88, "SecurityCookie"},
        {112, "GuardCFCheckFunctionPointer"},
        {120, "GuardCFDispatchFunctionPointer"},
        {280, "GuardXFGCheckFunctionPointer"},
        {288, "GuardXFGDispatchFunctionPointer"},
        {296, "GuardXFGTableDispatchFunctionPointer"},
    };
    constexpr std::size_t slot_size = 8;
    for (const auto& [offset, name] : slot_fields) {
      if (structure_size <= offset) {
        break;
      }
      if (structure_size < offset + slot_size) {
        return loadConfigError(
            load_config_va, std::string("Size truncates the ") + name + " field");
      }
      std::uint64_t slot_va = 0;
      readU64(config.value(), offset, slot_va);
      if (slot_va == 0) {
        continue;
      }
      if (slot_va < image_base_raw || slot_va - image_base_raw >= image_size ||
          slot_size > image_size - (slot_va - image_base_raw)) {
        return loadConfigError(Va{slot_va}, std::string(name) + " range lies outside the image");
      }
      const std::uint64_t rva = slot_va - image_base_raw;
      bool mapped = rva < headers_size && slot_size <= headers_size - rva;
      for (const PeSection& section : image.sections_) {
        const std::uint64_t span =
            std::max<std::uint64_t>(section.virtual_size, section.raw_size);
        if (rva >= section.virtual_address &&
            rva - section.virtual_address < span &&
            slot_size <= span - (rva - section.virtual_address)) {
          mapped = true;
          break;
        }
      }
      if (!mapped) {
        return loadConfigError(Va{slot_va}, std::string(name) + " range is not mapped");
      }
      const RvaRange range{rva, rva + slot_size};
      if (offset == slot_fields[0].first) {
        image.security_cookie_ = range;
      } else {
        image.guard_slots_.push_back(range);
      }
    }
  }
  const auto importError = [&](std::uint64_t rva, std::string message) {
    return Result<PeImage>::failure(peError(
        DiagnosticCode::PeMalformedImportDirectory, Va{image_base_raw + rva},
        std::move(message)));
  };
  const auto terminatedName = [&](std::uint32_t rva, std::size_t prefix)
      -> std::span<const std::uint8_t> {
    if (rva == 0) {
      return {};
    }
    auto mapped = image.map(Va{image_base_raw + rva});
    if (!mapped || mapped.value().available <= prefix) {
      return {};
    }
    const Mapping& mapping = mapped.value();
    const auto name = image.bytes().subspan(mapping.file_offset + prefix,
                                            mapping.available - prefix);
    const auto end = std::find(name.begin(), name.end(), 0);
    if (end == name.begin() || end == name.end()) {
      return {};
    }
    return name.first(static_cast<std::size_t>(end - name.begin()));
  };

  if ((iat_rva == 0) != (iat_size == 0)) {
    return importError(iat_rva, "IAT directory has an incomplete range");
  }
  if (iat_size != 0) {
    if (iat_size % 8 != 0 || !image.readVa(Va{image_base_raw + iat_rva}, iat_size)) {
      return importError(iat_rva, "IAT directory is not a file-backed array of 64-bit slots");
    }
    image.loader_bound_.push_back(
        RvaRange{iat_rva, static_cast<std::uint64_t>(iat_rva) + iat_size});
  }
  if ((imports_rva == 0) != (imports_size == 0)) {
    return importError(imports_rva, "import directory has an incomplete range");
  }
  if (imports_size == 0) {
    return Result<PeImage>::success(std::move(image));
  }
  auto descriptors = image.readVa(Va{image_base_raw + imports_rva}, imports_size);
  if (!descriptors) {
    return importError(imports_rva, "import descriptor directory is not file-backed");
  }
  struct ImportTable {
    std::uint64_t end = 0; // excludes the terminal zero slot
    bool shared = false;
  };
  std::map<std::pair<std::uint32_t, std::uint32_t>, ImportTable> parsed_tables;
  std::map<std::uint32_t, std::span<const std::uint8_t>> dll_names;
  // Distinct nonoverlapping slots each require eight file-backed image bytes.
  // Allow small ambiguous overlaps, but not expansion beyond that capacity.
  const std::size_t import_limit = std::min<std::size_t>(data.size(), image_size) / 8;
  bool descriptors_terminated = false;
  for (std::size_t offset = 0; fits(offset, 20, imports_size); offset += 20) {
    std::uint32_t lookup_rva = 0;
    std::uint32_t timestamp = 0;
    std::uint32_t forwarder = 0;
    std::uint32_t name_rva = 0;
    std::uint32_t first_thunk = 0;
    readU32(descriptors.value(), offset, lookup_rva);
    readU32(descriptors.value(), offset + 4, timestamp);
    readU32(descriptors.value(), offset + 8, forwarder);
    readU32(descriptors.value(), offset + 12, name_rva);
    readU32(descriptors.value(), offset + 16, first_thunk);
    if (lookup_rva == 0 && timestamp == 0 && forwarder == 0 &&
        name_rva == 0 && first_thunk == 0) {
      descriptors_terminated = true;
      break;
    }
    const auto [dll_entry, new_dll] = dll_names.try_emplace(name_rva);
    if (new_dll) {
      dll_entry->second = terminatedName(name_rva, 0);
    }
    const auto dll = dll_entry->second;
    if (first_thunk == 0 || dll.empty()) {
      return importError(imports_rva + offset, "import descriptor has no valid DLL name or IAT");
    }
    // OriginalFirstThunk may be absent in an unbound image; FirstThunk then
    // contains the ordinal/name lookup entries as well as the loader's slots.
    if (lookup_rva == 0) {
      lookup_rva = first_thunk;
    }
    const auto [table, new_table] = parsed_tables.try_emplace({lookup_rva, first_thunk});
    if (!new_table) {
      if (!table->second.shared && first_thunk != table->second.end) {
        image.shared_import_slots_.push_back(RvaRange{first_thunk, table->second.end});
        table->second.shared = true;
      }
      continue;
    }
    auto lookup = image.map(Va{image_base_raw + lookup_rva});
    auto iat = image.map(Va{image_base_raw + first_thunk});
    if (!lookup || !iat) {
      return importError(first_thunk, "import lookup table or IAT is not file-backed");
    }
    const std::size_t capacity = std::min(lookup.value().available, iat.value().available) / 8;
    bool thunks_terminated = false;
    for (std::size_t index = 0; index < capacity; ++index) {
      std::uint64_t thunk = 0;
      std::uint64_t slot = 0;
      readU64(image.bytes(), lookup.value().file_offset + index * 8, thunk);
      readU64(image.bytes(), iat.value().file_offset + index * 8, slot);
      if (thunk == 0) {
        if (slot != 0) {
          return importError(first_thunk + index * 8, "import IAT is missing its terminator");
        }
        table->second.end = first_thunk + index * 8;
        image.loader_bound_.push_back(RvaRange{first_thunk, table->second.end + 8});
        thunks_terminated = true;
        break;
      }
      if (slot == 0) {
        return importError(first_thunk + index * 8, "import IAT ends before its lookup table");
      }
      if (image.imports_.size() == import_limit) {
        return importError(first_thunk + index * 8, "overlapping import tables exceed slot capacity");
      }
      std::optional<std::uint16_t> ordinal;
      std::span<const std::uint8_t> name;
      if ((thunk & (std::uint64_t{1} << 63)) != 0) {
        if ((thunk & 0x7fffffffffff0000ULL) != 0) {
          return importError(lookup_rva + index * 8, "ordinal import has reserved bits set");
        }
        ordinal = static_cast<std::uint16_t>(thunk);
      } else {
        name = thunk <= std::numeric_limits<std::uint32_t>::max()
                   ? terminatedName(static_cast<std::uint32_t>(thunk), 2)
                   : std::span<const std::uint8_t>{};
        if (name.empty()) {
          return importError(lookup_rva + index * 8, "named import has no file-backed hint/name");
        }
      }
      image.imports_.push_back(
          PeImport{Va{image_base_raw + first_thunk + index * 8},
                   std::string(dll.begin(), dll.end()),
                   name.empty() ? std::string{} : std::string(name.begin(), name.end()), ordinal});
    }
    if (!thunks_terminated) {
      return importError(lookup_rva, "import lookup table is not terminated within file data");
    }
  }
  if (!descriptors_terminated) {
    return importError(imports_rva, "import descriptor directory is missing its terminator");
  }
  std::sort(image.imports_.begin(), image.imports_.end(),
            [](const PeImport& left, const PeImport& right) {
              return left.slot.value < right.slot.value;
            });
  return Result<PeImage>::success(std::move(image));
}

bool PeImage::RvaRange::overlaps(Va base, Va address, std::size_t length) const noexcept {
  const std::uint64_t first = base.value + begin;
  // Subtraction avoids overflowing the queried range's end address.
  return length != 0 && address.value < base.value + end &&
         (address.value >= first || length > first - address.value);
}

bool PeImage::isLoaderBound(Va address, std::size_t length) const noexcept {
  if (length == 0) {
    return false;
  }
  const auto overlaps = [&](const RvaRange& range) {
    return range.overlaps(image_base_, address, length);
  };
  return std::any_of(loader_bound_.begin(), loader_bound_.end(), overlaps) ||
         std::any_of(guard_slots_.begin(), guard_slots_.end(), overlaps);
}

const PeImport* PeImage::importAt(Va slot) const noexcept {
  const auto found = std::lower_bound(
      imports_.begin(), imports_.end(), slot.value,
      [](const PeImport& imported, std::uint64_t address) {
        return imported.slot.value < address;
      });
  if (found == imports_.end() || found->slot.value != slot.value ||
      (found != imports_.begin() && slot.value - (found - 1)->slot.value < 8) ||
      (found + 1 != imports_.end() && (found + 1)->slot.value - slot.value < 8)) {
    return nullptr;
  }
  const auto overlaps = [&](const RvaRange& range) {
    return range.overlaps(image_base_, slot, 8);
  };
  if ((security_cookie_ && overlaps(*security_cookie_)) ||
      std::any_of(guard_slots_.begin(), guard_slots_.end(), overlaps) ||
      std::any_of(shared_import_slots_.begin(), shared_import_slots_.end(), overlaps)) {
    return nullptr;
  }
  return &*found;
}

bool PeImage::isRuntimeInitialized(Va address, std::size_t length) const noexcept {
  return isLoaderBound(address, length) ||
         (security_cookie_ && security_cookie_->overlaps(image_base_, address, length));
}

Result<PeImage::Mapping> PeImage::map(Va address) const {
  if (address.value < image_base_.value) {
    return Result<Mapping>::failure(peError(DiagnosticCode::PeVaBelowImageBase, address,
                                            "VA is below the image base"));
  }

  const std::uint64_t rva = address.value - image_base_.value;
  if (rva >= image_size_) {
    return Result<Mapping>::failure(peError(DiagnosticCode::PeVaOutsideImage, address,
                                            "VA is outside SizeOfImage"));
  }

  if (rva < headers_size_) {
    return Result<Mapping>::success(
        Mapping{static_cast<std::size_t>(rva),
                static_cast<std::size_t>(headers_size_ - rva)});
  }

  for (const PeSection& section : sections_) {
    const std::uint64_t virtual_span =
        std::max<std::uint64_t>(section.virtual_size, section.raw_size);
    const std::uint64_t section_begin = section.virtual_address;
    const std::uint64_t section_end = section_begin + virtual_span;
    if (rva < section_begin || rva >= section_end) {
      continue;
    }

    const std::uint64_t delta = rva - section_begin;
    if (delta >= section.raw_size) {
      return Result<Mapping>::failure(peError(
          DiagnosticCode::PeVaNotFileBacked, address,
          "VA is in a virtual section tail with no file backing"));
    }

    const std::size_t file_offset =
        static_cast<std::size_t>(section.raw_offset) + static_cast<std::size_t>(delta);
    return Result<Mapping>::success(
        Mapping{file_offset, static_cast<std::size_t>(section.raw_size - delta)});
  }

  return Result<Mapping>::failure(
      peError(DiagnosticCode::PeVaUnmapped, address, "VA does not map to a PE section"));
}

Result<std::size_t> PeImage::vaToFileOffset(Va address) const {
  auto mapping = map(address);
  if (!mapping) {
    return Result<std::size_t>::failure(std::move(mapping).error());
  }
  return Result<std::size_t>::success(mapping.value().file_offset);
}

Result<std::span<const std::uint8_t>> PeImage::readVa(Va address,
                                                      std::size_t length) const {
  if (length == 0) {
    return Result<std::span<const std::uint8_t>>::failure(peError(
        DiagnosticCode::PeInvalidReadLength, address, "checked read length is zero"));
  }

  auto mapping = map(address);
  if (!mapping) {
    return Result<std::span<const std::uint8_t>>::failure(std::move(mapping).error());
  }
  if (length > mapping.value().available) {
    return Result<std::span<const std::uint8_t>>::failure(peError(
        DiagnosticCode::PeReadOutOfRange, address,
        "checked read crosses the file-backed mapping boundary"));
  }

  return Result<std::span<const std::uint8_t>>::success(
      std::span<const std::uint8_t>(bytes_).subspan(mapping.value().file_offset, length));
}

Result<std::span<const std::uint8_t>> PeImage::readCodeVa(Va address,
                                                          std::size_t length) const {
  constexpr std::uint32_t kSectionMemExecute = 0x20000000;
  auto bytes = readVa(address, length);
  if (!bytes) {
    return bytes;
  }
  const std::uint64_t rva = address.value - image_base_.value;
  for (const PeSection& section : sections_) {
    if (rva >= section.virtual_address && rva - section.virtual_address < section.raw_size) {
      if ((section.characteristics & kSectionMemExecute) != 0) {
        return bytes;
      }
      break;
    }
  }
  return Result<std::span<const std::uint8_t>>::failure(peError(
      DiagnosticCode::PeVaNotExecutable, address,
      "VA is not in an executable PE section"));
}

Result<std::span<const std::uint8_t>>
PeImage::bytesFromVa(Va address, std::size_t maximum_length) const {
  if (maximum_length == 0) {
    return Result<std::span<const std::uint8_t>>::failure(peError(
        DiagnosticCode::PeInvalidReadLength, address, "maximum read length is zero"));
  }

  auto mapping = map(address);
  if (!mapping) {
    return Result<std::span<const std::uint8_t>>::failure(std::move(mapping).error());
  }

  const std::size_t length = std::min(maximum_length, mapping.value().available);
  return Result<std::span<const std::uint8_t>>::success(
      std::span<const std::uint8_t>(bytes_).subspan(mapping.value().file_offset, length));
}

} // namespace mergen::v2
