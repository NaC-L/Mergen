#pragma once

#include "mergen/v2/Result.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace mergen::v2 {

struct PeSection {
  std::string name;
  std::uint32_t virtual_address = 0;
  std::uint32_t virtual_size = 0;
  std::uint32_t raw_offset = 0;
  std::uint32_t raw_size = 0;
  std::uint32_t characteristics = 0;
};

// Descriptive import provenance only; the runtime IAT remains target authority.
struct PeImport {
  Va slot;
  std::string dll;
  std::string name;
  std::optional<std::uint16_t> ordinal;
};

class PeImage {
public:
  static Result<PeImage> parse(std::vector<std::uint8_t> bytes);

  [[nodiscard]] Va imageBase() const noexcept { return image_base_; }
  [[nodiscard]] std::uint32_t imageSize() const noexcept { return image_size_; }
  [[nodiscard]] std::span<const std::uint8_t> bytes() const noexcept { return bytes_; }
  [[nodiscard]] const std::vector<PeSection>& sections() const noexcept { return sections_; }

  Result<std::size_t> vaToFileOffset(Va address) const;
  Result<std::span<const std::uint8_t>> readVa(Va address, std::size_t length) const;
  // Like readVa, but the whole range must lie in one IMAGE_SCN_MEM_EXECUTE
  // section; headers and non-executable sections are not instruction bytes.
  Result<std::span<const std::uint8_t>> readCodeVa(Va address, std::size_t length) const;
  Result<std::span<const std::uint8_t>> bytesFromVa(Va address,
                                                    std::size_t maximum_length) const;
  // The loader overwrites import address tables and Guard CF/XFG slots;
  // their file bytes do not represent runtime values.
  [[nodiscard]] bool isLoaderBound(Va address, std::size_t length) const noexcept;
  // Exact full IAT slot only; overlapping loader writes have no identity.
  [[nodiscard]] const PeImport* importAt(Va slot) const noexcept;
  // Loader-bound and Load Config SecurityCookie bytes cannot supply image
  // expectations, even when they have file backing.
  [[nodiscard]] bool isRuntimeInitialized(Va address, std::size_t length) const noexcept;

private:
  struct Mapping {
    std::size_t file_offset = 0;
    std::size_t available = 0;
  };

  PeImage(std::vector<std::uint8_t> bytes, Va image_base, std::uint32_t image_size,
          std::uint32_t headers_size, std::vector<PeSection> sections)
      : bytes_(std::move(bytes)), image_base_(image_base), image_size_(image_size),
        headers_size_(headers_size), sections_(std::move(sections)) {}

  struct RvaRange {
    std::uint64_t begin = 0;
    std::uint64_t end = 0;

    bool overlaps(Va base, Va address, std::size_t length) const noexcept;
  };

  Result<Mapping> map(Va address) const;

  std::vector<std::uint8_t> bytes_;
  Va image_base_;
  std::uint32_t image_size_ = 0;
  std::uint32_t headers_size_ = 0;
  std::vector<PeSection> sections_;
  std::vector<RvaRange> loader_bound_;
  std::vector<RvaRange> guard_slots_;
  std::vector<RvaRange> shared_import_slots_;
  std::vector<PeImport> imports_;
  std::optional<RvaRange> security_cookie_;
};

} // namespace mergen::v2
