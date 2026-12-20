#pragma once

#include "mergen/v2/Result.hpp"

#include <cstddef>
#include <cstdint>
#include <span>

namespace mergen::v2 {

class Decoder {
public:
  static constexpr std::size_t maximumInstructionLength = 15;

  Result<DecodedInstruction> decode(std::span<const std::uint8_t> bytes,
                                    Va address) const;
};

} // namespace mergen::v2
