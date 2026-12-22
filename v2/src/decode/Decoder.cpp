#include "mergen/v2/Decoder.hpp"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <utility>

namespace mergen::v2 {
namespace {

Diagnostic decodeError(DiagnosticCode code, Va address, std::string message) {
  return makeError(DiagnosticStage::Decoder, code, address, std::move(message));
}

Va byteAddress(Va start, std::size_t offset) {
  if (offset > std::numeric_limits<std::uint64_t>::max() - start.value) {
    return Va{std::numeric_limits<std::uint64_t>::max()};
  }
  return Va{start.value + offset};
}

Result<DecodedInstruction> fail(DiagnosticCode code, Va address, std::string message) {
  return Result<DecodedInstruction>::failure(
      decodeError(code, address, std::move(message)));
}

Result<DecodedInstruction> unsupported(Va address, std::string message) {
  return fail(DiagnosticCode::DecodeUnsupportedOpcode, address, std::move(message));
}

Result<DecodedInstruction> unsupportedPrefix(Va address, std::string message) {
  return fail(DiagnosticCode::DecodeUnsupportedPrefix, address, std::move(message));
}

Result<DecodedInstruction> unsupportedSize(Va address, std::string message) {
  return fail(DiagnosticCode::DecodeUnsupportedOperandSize, address, std::move(message));
}

Result<DecodedInstruction> malformed(Va address, std::string message) {
  return fail(DiagnosticCode::DecodeMalformedEncoding, address, std::move(message));
}

Result<DecodedInstruction> truncated(Va address, std::size_t offset) {
  return fail(DiagnosticCode::DecodeTruncated, byteAddress(address, offset),
              "instruction bytes end before the encoding is complete");
}

struct PrefixInfo {
  std::size_t opcode_offset = 0;
  std::uint8_t first = 0;
  bool has_opcode = false;
  bool operand_size = false;
  bool address_size = false;
  bool lock = false;
  std::uint8_t repeat = 0;
  std::uint8_t segment = 0;
  bool multiple_segments = false;
  bool has_rex = false;
  std::uint8_t rex = 0;
};

struct PrefixScan {
  PrefixInfo info;
  std::optional<Diagnostic> error;
};

bool isLegacyPrefix(std::uint8_t byte) {
  switch (byte) {
  case 0xf0:
  case 0xf2:
  case 0xf3:
  case 0x2e:
  case 0x36:
  case 0x3e:
  case 0x26:
  case 0x64:
  case 0x65:
  case 0x66:
  case 0x67:
    return true;
  default:
    return false;
  }
}

PrefixScan scanPrefixes(std::span<const std::uint8_t> bytes, Va address) {
  PrefixScan scan;
  std::size_t offset = 0;
  while (offset < bytes.size()) {
    const std::uint8_t byte = bytes[offset];
    if (isLegacyPrefix(byte)) {
      if (scan.info.has_rex) {
        scan.error = decodeError(
            DiagnosticCode::DecodeUnsupportedPrefix, address,
            "legacy prefix after REX is outside the decoder subset");
        return scan;
      }
      ++offset;
      switch (byte) {
      case 0x66:
        scan.info.operand_size = true;
        break;
      case 0x67:
        scan.info.address_size = true;
        scan.error = decodeError(
            DiagnosticCode::DecodeUnsupportedPrefix, address,
            "address-size prefix is outside the decoder subset");
        return scan;
      case 0xf0:
        if (scan.info.lock) {
          scan.error = decodeError(DiagnosticCode::DecodeUnsupportedPrefix, address,
                                   "multiple LOCK prefixes are outside the decoder subset");
          return scan;
        }
        scan.info.lock = true;
        break;
      case 0xf2:
      case 0xf3:
        scan.info.repeat = byte;
        break;
      default:
        scan.info.multiple_segments |= scan.info.segment != 0;
        scan.info.segment = byte;
        break;
      }
      continue;
    }

    if (byte >= 0x40 && byte <= 0x4f) {
      if (scan.info.has_rex) {
        scan.error = decodeError(
            DiagnosticCode::DecodeUnsupportedPrefix, address,
            "multiple REX prefixes are outside the decoder subset");
        return scan;
      }
      scan.info.has_rex = true;
      scan.info.rex = byte;
      ++offset;
      continue;
    }

    scan.info.opcode_offset = offset;
    scan.info.first = byte;
    scan.info.has_opcode = true;
    return scan;
  }
  scan.info.opcode_offset = offset;
  return scan;
}

std::optional<std::uint8_t> secondOpcodeByte(const PrefixInfo& prefixes,
                                             std::span<const std::uint8_t> bytes) {
  const std::size_t offset = prefixes.opcode_offset + 1;
  if (!prefixes.has_opcode || offset >= bytes.size()) {
    return std::nullopt;
  }
  return bytes[offset];
}

bool isByteOneByteOpcode(std::uint8_t opcode) {
  if (opcode < 0x40) {
    const std::uint8_t low = opcode & 0x07;
    return low == 0 || low == 2 || low == 4;
  }
  return (opcode >= 0xb0 && opcode <= 0xb7) || opcode == 0x80 ||
         opcode == 0x84 || opcode == 0x86 || opcode == 0x88 ||
         opcode == 0x8a || opcode == 0xa0 || opcode == 0xa2 ||
         opcode == 0xa8 || opcode == 0xc0 ||
         opcode == 0xc6 || opcode == 0xd0 || opcode == 0xd2 ||
         opcode == 0xf6 || opcode == 0xfe;
}

std::optional<Diagnostic> validatePrefixPolicy(const PrefixInfo& prefixes,
                                               std::span<const std::uint8_t> bytes,
                                               Va address) {
  if (!prefixes.has_opcode) {
    return std::nullopt;
  }

  const std::optional<std::uint8_t> second =
      secondOpcodeByte(prefixes, bytes);
  if (prefixes.lock) {
    const auto first = prefixes.first;
    const bool exchange = first == 0x0f &&
        (!second || *second == 0xb0 || *second == 0xb1 ||
         *second == 0xc0 || *second == 0xc1);
    const bool alu_register = first == 0x00 || first == 0x01 ||
        first == 0x10 || first == 0x11 || first == 0x28 || first == 0x29;
    const bool alu_immediate = first == 0x80 || first == 0x81 || first == 0x83;
    const bool unary = first == 0xfe || first == 0xff;
    const std::size_t modrm_offset = prefixes.opcode_offset + (exchange ? 2 : 1);
    bool accepted = exchange || alu_register || alu_immediate || unary;
    if (modrm_offset < bytes.size()) {
      const auto modrm = bytes[modrm_offset];
      const auto group = (modrm >> 3) & 7;
      accepted &= (modrm & 0xc0) != 0xc0 &&
                  (!alu_immediate || group == 0 || group == 2 || group == 5) &&
                  (!unary || group <= 1);
    }
    if (prefixes.repeat != 0 || !accepted) {
      return decodeError(DiagnosticCode::DecodeUnsupportedPrefix, address,
                         "LOCK requires a supported memory operation without HLE prefixes");
    }
  }
  const bool gs_mov = prefixes.segment == 0x65 &&
                      ((prefixes.first >= 0xa0 && prefixes.first <= 0xa3) ||
                       (prefixes.first >= 0x88 && prefixes.first <= 0x8b));
  if (gs_mov && prefixes.multiple_segments) {
    return decodeError(DiagnosticCode::DecodeUnsupportedPrefix, address,
                       "multiple segment prefixes on GS MOV are outside the decoder subset");
  }
  const bool ignored_segment = !prefixes.multiple_segments &&
      (prefixes.segment == 0x26 || prefixes.segment == 0x2e ||
       prefixes.segment == 0x36 || prefixes.segment == 0x3e);
  if (prefixes.segment != 0 && !gs_mov && !ignored_segment &&
      (prefixes.first != 0x0f || (second && *second != 0x1f))) {
    return decodeError(DiagnosticCode::DecodeUnsupportedPrefix, address,
                       "segment override requires one ignored CS/DS/ES/SS prefix, absolute GS MOV, or NOP");
  }

  if (prefixes.first == 0xc4 &&
      (prefixes.operand_size || prefixes.repeat != 0 || prefixes.has_rex)) {
    return decodeError(DiagnosticCode::DecodeUnsupportedPrefix, address,
                       "legacy or REX prefix before VEX is invalid");
  }

  if (prefixes.repeat != 0) {
    bool accepted = false;
    if (prefixes.first == 0xa4 || prefixes.first == 0xa5 ||
        prefixes.first == 0xa6 || prefixes.first == 0xa7 ||
        prefixes.first == 0xaa || prefixes.first == 0xab ||
        prefixes.first == 0xae || prefixes.first == 0xaf ||
        prefixes.first == 0xc2 || prefixes.first == 0xc3) {
      accepted = true;
    } else if (prefixes.first == 0x90) {
      accepted = prefixes.repeat == 0xf3 && !prefixes.operand_size &&
                 !prefixes.has_rex;
    } else if (prefixes.first == 0x0f && second) {
      accepted =
          ((*second == 0x7e || *second == 0x6f || *second == 0x7f) &&
           prefixes.repeat == 0xf3 && !prefixes.operand_size) ||
          (*second == 0x70 && prefixes.repeat == 0xf2 &&
           !prefixes.operand_size) ||
          ((*second == 0x10 || *second == 0x11 || *second == 0x2a ||
            *second == 0x2c || *second == 0x51 || *second == 0x58 || *second == 0x59 ||
            *second == 0x5a || *second == 0x5c || *second == 0x5d ||
            *second == 0x5e || *second == 0x5f) && !prefixes.operand_size) ||
          (*second == 0x1e && prefixes.repeat == 0xf3 && !prefixes.operand_size &&
           !prefixes.has_rex) ||
          (*second == 0xb8 && prefixes.repeat == 0xf3) ||
          ((*second == 0xbc || *second == 0xbd) &&
           prefixes.repeat == 0xf3);
    }
    if (!accepted) {
      return decodeError(DiagnosticCode::DecodeUnsupportedPrefix, address,
                         "repeat prefix is outside the decoder subset for this opcode");
    }
  }

  if (prefixes.operand_size) {
    if (isByteOneByteOpcode(prefixes.first) || prefixes.first == 0x63 ||
        prefixes.first == 0xc2 || prefixes.first == 0xc3 || prefixes.first == 0xc9 ||
        prefixes.first == 0xcc || prefixes.first == 0xcd ||
        prefixes.first == 0xe8 || prefixes.first == 0xe9 ||
        prefixes.first == 0xeb ||
        (prefixes.first >= 0x70 && prefixes.first <= 0x7f) ||
        (prefixes.first >= 0xe0 && prefixes.first <= 0xe2) ||
        prefixes.first == 0x9e || prefixes.first == 0x9f ||
        prefixes.first == 0xfa || prefixes.first == 0xfc ||
        prefixes.first == 0xfd || prefixes.first == 0xf5 ||
        prefixes.first == 0xf8 || prefixes.first == 0xf9) {
      return decodeError(DiagnosticCode::DecodeUnsupportedPrefix, address,
                         "operand-size prefix is not meaningful on this opcode");
    }
    if (prefixes.first == 0x0f && second &&
        ((*second >= 0x80 && *second <= 0x8f) ||
         (*second >= 0x90 && *second <= 0x9f) || *second == 0x31 ||
         *second == 0xa2 || *second == 0x01 || *second == 0xb0 ||
         *second == 0xc0)) {
      return decodeError(DiagnosticCode::DecodeUnsupportedPrefix, address,
                         "operand-size prefix is outside the decoder subset for this opcode");
    }
  }

  if (prefixes.has_rex) {
    const bool fixed_one_byte = prefixes.first == 0xc2 || prefixes.first == 0xc3 ||
                                prefixes.first == 0xc9 ||
                                prefixes.first == 0xcc || prefixes.first == 0xcd ||
                                prefixes.first == 0x9c || prefixes.first == 0x9d ||
                                prefixes.first == 0x9e || prefixes.first == 0x9f ||
                                prefixes.first == 0xfa || prefixes.first == 0xfc ||
                                prefixes.first == 0xfd || prefixes.first == 0xf5 ||
                                prefixes.first == 0xf8 || prefixes.first == 0xf9 ||
                                prefixes.first == 0xe8 || prefixes.first == 0xe9 ||
                                prefixes.first == 0xeb ||
                                (prefixes.first >= 0x70 && prefixes.first <= 0x7f) ||
                                (prefixes.first >= 0xe0 && prefixes.first <= 0xe2);
    const bool fixed_two_byte =
        prefixes.first == 0x0f && second &&
        ((*second >= 0x80 && *second <= 0x8f) || *second == 0x31 ||
         *second == 0xa2 || *second == 0x01);
    if (fixed_one_byte || fixed_two_byte ||
        (prefixes.first == 0x90 && (prefixes.rex & 0x01) == 0)) {
      return decodeError(DiagnosticCode::DecodeUnsupportedPrefix, address,
                         "REX prefix is outside the decoder subset for this opcode");
    }
  }

  return std::nullopt;
}

std::optional<Result<DecodedInstruction>> classifyControlOrReserved(
    const PrefixInfo& prefixes, std::span<const std::uint8_t> bytes, Va address) {
  if (!prefixes.has_opcode) {
    return std::nullopt;
  }

  if (prefixes.first == 0x9a) {
    return fail(DiagnosticCode::DecodeCallUnsupported, address,
                "far CALL is invalid in 64-bit mode");
  }
  if (prefixes.first == 0xea ||
      prefixes.first == 0xca ||
      prefixes.first == 0xcb) {
    return fail(DiagnosticCode::DecodeUnsupportedControlFlow, address,
                "control-flow encoding is outside the decoder subset");
  }

  const auto modRmOperation = [&](std::size_t offset) -> std::optional<std::uint8_t> {
    if (offset >= bytes.size()) {
      return std::nullopt;
    }
    return static_cast<std::uint8_t>((bytes[offset] >> 3) & 0x07);
  };

  if (prefixes.first == 0xff) {
    const auto operation = modRmOperation(prefixes.opcode_offset + 1);
    if (!operation) {
      return std::nullopt;
    }
    if ((*operation == 2 || *operation == 4) && prefixes.operand_size) {
      return fail(DiagnosticCode::DecodeUnsupportedOperandSize, address,
                  "indirect control flow requires an r/m64 target");
    }
    if (*operation == 3) {
      return fail(DiagnosticCode::DecodeCallUnsupported, address,
                  "far indirect CALL is outside the decoder subset");
    }
    if (*operation == 5) {
      return fail(DiagnosticCode::DecodeUnsupportedControlFlow, address,
                  "far indirect JMP is outside the decoder subset");
    }
    if (*operation == 7) {
      return unsupported(address, "FF group operation is outside the decoder subset");
    }
  }

  if (prefixes.first == 0x8f) {
    const auto operation = modRmOperation(prefixes.opcode_offset + 1);
    if (operation && *operation != 0) {
      return unsupported(address, "8F group operation is outside the decoder subset");
    }
  }
  if (prefixes.first == 0xfe) {
    const auto operation = modRmOperation(prefixes.opcode_offset + 1);
    if (operation && *operation > 1) {
      return unsupported(address, "FE group operation is outside the decoder subset");
    }
  }

  if (prefixes.first == 0xf6 || prefixes.first == 0xf7) {
    const auto operation = modRmOperation(prefixes.opcode_offset + 1);
    if (operation && *operation == 1) {
      return unsupported(address,
                         "undocumented TEST alias is outside the decoder subset");
    }
  }

  const auto second = secondOpcodeByte(prefixes, bytes);
  if (prefixes.first == 0x0f && second && *second == 0xba) {
    const auto operation = modRmOperation(prefixes.opcode_offset + 2);
    if (operation && *operation < 4) {
      return unsupported(address,
                         "reserved 0F BA operation is outside the decoder subset");
    }
  }
  if (prefixes.first == 0x0f && second && *second == 0xb8 &&
      prefixes.repeat == 0) {
    return unsupported(address, "POPCNT requires its mandatory F3 prefix");
  }
  return std::nullopt;
}

std::size_t truncationOffset(const ZydisDecodedInstruction& instruction,
                             std::size_t available) {
  std::size_t result = available;
  const auto consider = [&](std::uint8_t offset, std::size_t size,
                            std::size_t& current) {
    if (offset > 0 && size > 0 &&
        static_cast<std::size_t>(offset) + size > available) {
      current = std::min(current, static_cast<std::size_t>(offset));
    }
  };

  consider(instruction.raw.disp.offset, instruction.raw.disp.size / 8, result);
  for (const auto& immediate : instruction.raw.imm) {
    consider(immediate.offset, immediate.size / 8, result);
  }
  if (instruction.raw.modrm.offset > 0 && instruction.raw.modrm.offset >= available) {
    result = std::min(result, static_cast<std::size_t>(instruction.raw.modrm.offset));
  }
  if (instruction.raw.sib.offset > 0 && instruction.raw.sib.offset >= available) {
    result = std::min(result, static_cast<std::size_t>(instruction.raw.sib.offset));
  }
  return result;
}

std::optional<RegisterWidth> registerWidth(std::uint16_t bits) {
  switch (bits) {
  case 8:
    return RegisterWidth::Bits8;
  case 16:
    return RegisterWidth::Bits16;
  case 32:
    return RegisterWidth::Bits32;
  case 64:
    return RegisterWidth::Bits64;
  case 128:
    return RegisterWidth::Bits128;
  default:
    return std::nullopt;
  }
}

std::optional<RegisterOperand> convertGpr(const ZydisDecodedOperand& operand) {
  const auto width = registerWidth(operand.size);
  if (!width || *width == RegisterWidth::Bits128) {
    return std::nullopt;
  }
  const ZydisRegisterClass register_class =
      ZydisRegisterGetClass(operand.reg.value);
  if (register_class != ZYDIS_REGCLASS_GPR8 &&
      register_class != ZYDIS_REGCLASS_GPR16 &&
      register_class != ZYDIS_REGCLASS_GPR32 &&
      register_class != ZYDIS_REGCLASS_GPR64) {
    return std::nullopt;
  }

  int id = ZydisRegisterGetId(operand.reg.value);
  bool high_byte = false;
  if (operand.reg.value >= ZYDIS_REGISTER_AH &&
      operand.reg.value <= ZYDIS_REGISTER_BH) {
    id -= 4;
    high_byte = true;
  } else if (register_class == ZYDIS_REGCLASS_GPR8 && id >= 8) {
    id -= 4;
  }
  if (id < 0 || id > 15) {
    return std::nullopt;
  }
  return RegisterOperand{static_cast<Gpr>(id), *width, high_byte};
}

std::optional<Gpr> convertAddressRegister(ZydisRegister reg) {
  if (reg == ZYDIS_REGISTER_NONE) {
    return std::nullopt;
  }
  if (ZydisRegisterGetClass(reg) != ZYDIS_REGCLASS_GPR64) {
    return std::nullopt;
  }
  const int id = ZydisRegisterGetId(reg);
  if (id < 0 || id > 15) {
    return std::nullopt;
  }
  return static_cast<Gpr>(id);
}

std::uint64_t bitMask(std::uint16_t bits) {
  if (bits == 0 || bits >= 64) {
    return std::numeric_limits<std::uint64_t>::max();
  }
  return (std::uint64_t{1} << bits) - 1;
}

std::optional<Operand> convertOperand(const ZydisDecodedInstruction& instruction,
                                      const ZydisDecodedOperand& operand) {
  switch (operand.type) {
  case ZYDIS_OPERAND_TYPE_REGISTER: {
    if (ZydisRegisterGetClass(operand.reg.value) == ZYDIS_REGCLASS_XMM) {
      const int id = ZydisRegisterGetId(operand.reg.value);
      if (id < 0 || id > 15) {
        return std::nullopt;
      }
      return Operand{VectorOperand{static_cast<std::uint8_t>(id)}};
    }
    const auto reg = convertGpr(operand);
    if (!reg) {
      return std::nullopt;
    }
    return Operand{*reg};
  }
  case ZYDIS_OPERAND_TYPE_MEMORY: {
    const auto width = registerWidth(operand.size);
    if (!width) {
      return std::nullopt;
    }
    MemoryOperand memory;
    memory.width = *width;
    memory.gs_relative = operand.mem.segment == ZYDIS_REGISTER_GS &&
                         instruction.opcode_map == ZYDIS_OPCODE_MAP_DEFAULT &&
                         ((instruction.opcode >= 0xa0 && instruction.opcode <= 0xa3) ||
                          (instruction.opcode >= 0x88 && instruction.opcode <= 0x8b));
    if (operand.mem.base == ZYDIS_REGISTER_RIP) {
      memory.rip_relative = true;
    } else if (operand.mem.base != ZYDIS_REGISTER_NONE) {
      memory.base = convertAddressRegister(operand.mem.base);
      if (!memory.base) {
        return std::nullopt;
      }
    }
    if (operand.mem.index != ZYDIS_REGISTER_NONE) {
      memory.index = convertAddressRegister(operand.mem.index);
      if (!memory.index) {
        return std::nullopt;
      }
    }
    memory.scale = 1;
    if ((instruction.attributes & ZYDIS_ATTRIB_HAS_SIB) != 0) {
      memory.scale = static_cast<std::uint8_t>(1U << instruction.raw.sib.scale);
    } else if (operand.mem.scale != 0) {
      memory.scale = operand.mem.scale;
    }
    memory.displacement = operand.mem.disp.value;
    return Operand{memory};
  }
  case ZYDIS_OPERAND_TYPE_IMMEDIATE: {
    const std::uint8_t encoded_bits = instruction.raw.imm[0].size;
    const std::uint64_t value = encoded_bits == 0
                                    ? operand.imm.value.u
                                    : operand.imm.value.u & bitMask(encoded_bits);
    return Operand{ImmediateOperand{value, encoded_bits, false}};
  }
  default:
    return std::nullopt;
  }
}

std::optional<Opcode> conditionOpcode(ZydisMnemonic mnemonic, Opcode first) {
  unsigned offset = 0;
  switch (mnemonic) {
  case ZYDIS_MNEMONIC_JO:
  case ZYDIS_MNEMONIC_CMOVO:
  case ZYDIS_MNEMONIC_SETO:
    offset = 0;
    break;
  case ZYDIS_MNEMONIC_JNO:
  case ZYDIS_MNEMONIC_CMOVNO:
  case ZYDIS_MNEMONIC_SETNO:
    offset = 1;
    break;
  case ZYDIS_MNEMONIC_JB:
  case ZYDIS_MNEMONIC_CMOVB:
  case ZYDIS_MNEMONIC_SETB:
    offset = 2;
    break;
  case ZYDIS_MNEMONIC_JNB:
  case ZYDIS_MNEMONIC_CMOVNB:
  case ZYDIS_MNEMONIC_SETNB:
    offset = 3;
    break;
  case ZYDIS_MNEMONIC_JZ:
  case ZYDIS_MNEMONIC_CMOVZ:
  case ZYDIS_MNEMONIC_SETZ:
    offset = 4;
    break;
  case ZYDIS_MNEMONIC_JNZ:
  case ZYDIS_MNEMONIC_CMOVNZ:
  case ZYDIS_MNEMONIC_SETNZ:
    offset = 5;
    break;
  case ZYDIS_MNEMONIC_JBE:
  case ZYDIS_MNEMONIC_CMOVBE:
  case ZYDIS_MNEMONIC_SETBE:
    offset = 6;
    break;
  case ZYDIS_MNEMONIC_JNBE:
  case ZYDIS_MNEMONIC_CMOVNBE:
  case ZYDIS_MNEMONIC_SETNBE:
    offset = 7;
    break;
  case ZYDIS_MNEMONIC_JS:
  case ZYDIS_MNEMONIC_CMOVS:
  case ZYDIS_MNEMONIC_SETS:
    offset = 8;
    break;
  case ZYDIS_MNEMONIC_JNS:
  case ZYDIS_MNEMONIC_CMOVNS:
  case ZYDIS_MNEMONIC_SETNS:
    offset = 9;
    break;
  case ZYDIS_MNEMONIC_JP:
  case ZYDIS_MNEMONIC_CMOVP:
  case ZYDIS_MNEMONIC_SETP:
    offset = 10;
    break;
  case ZYDIS_MNEMONIC_JNP:
  case ZYDIS_MNEMONIC_CMOVNP:
  case ZYDIS_MNEMONIC_SETNP:
    offset = 11;
    break;
  case ZYDIS_MNEMONIC_JL:
  case ZYDIS_MNEMONIC_CMOVL:
  case ZYDIS_MNEMONIC_SETL:
    offset = 12;
    break;
  case ZYDIS_MNEMONIC_JNL:
  case ZYDIS_MNEMONIC_CMOVNL:
  case ZYDIS_MNEMONIC_SETNL:
    offset = 13;
    break;
  case ZYDIS_MNEMONIC_JLE:
  case ZYDIS_MNEMONIC_CMOVLE:
  case ZYDIS_MNEMONIC_SETLE:
    offset = 14;
    break;
  case ZYDIS_MNEMONIC_JNLE:
  case ZYDIS_MNEMONIC_CMOVNLE:
  case ZYDIS_MNEMONIC_SETNLE:
    offset = 15;
    break;
  default:
    return std::nullopt;
  }
  return static_cast<Opcode>(static_cast<unsigned>(first) + offset);
}

std::optional<Opcode> mapMnemonic(const ZydisDecodedInstruction& instruction) {
  if (const auto opcode = conditionOpcode(instruction.mnemonic, Opcode::JccO)) {
    if (instruction.mnemonic >= ZYDIS_MNEMONIC_JB &&
        instruction.mnemonic <= ZYDIS_MNEMONIC_JZ) {
      return opcode;
    }
  }
  if (const auto opcode = conditionOpcode(instruction.mnemonic, Opcode::CmovO)) {
    if (instruction.mnemonic >= ZYDIS_MNEMONIC_CMOVB &&
        instruction.mnemonic <= ZYDIS_MNEMONIC_CMOVZ) {
      return opcode;
    }
  }
  if (const auto opcode = conditionOpcode(instruction.mnemonic, Opcode::SetO)) {
    if (instruction.mnemonic >= ZYDIS_MNEMONIC_SETB &&
        instruction.mnemonic <= ZYDIS_MNEMONIC_SETZ) {
      return opcode;
    }
  }

  switch (instruction.mnemonic) {
  case ZYDIS_MNEMONIC_NOP:
    return Opcode::Nop;
  case ZYDIS_MNEMONIC_MOV:
    return Opcode::Mov;
  case ZYDIS_MNEMONIC_ADD:
    return Opcode::Add;
  case ZYDIS_MNEMONIC_OR:
    return Opcode::Or;
  case ZYDIS_MNEMONIC_ADC:
    return Opcode::Adc;
  case ZYDIS_MNEMONIC_SBB:
    return Opcode::Sbb;
  case ZYDIS_MNEMONIC_AND:
    return Opcode::And;
  case ZYDIS_MNEMONIC_SUB:
    return Opcode::Sub;
  case ZYDIS_MNEMONIC_XOR:
    return Opcode::Xor;
  case ZYDIS_MNEMONIC_CMP:
    return Opcode::Cmp;
  case ZYDIS_MNEMONIC_TEST:
    return Opcode::Test;
  case ZYDIS_MNEMONIC_NOT:
    return Opcode::Not;
  case ZYDIS_MNEMONIC_NEG:
    return Opcode::Neg;
  case ZYDIS_MNEMONIC_INC:
    return Opcode::Inc;
  case ZYDIS_MNEMONIC_DEC:
    return Opcode::Dec;
  case ZYDIS_MNEMONIC_BSWAP:
    return Opcode::Bswap;
  case ZYDIS_MNEMONIC_MUL:
    return Opcode::Mul;
  case ZYDIS_MNEMONIC_IMUL:
    return instruction.operand_count_visible == 1 ? Opcode::ImulWide
                                                   : Opcode::Imul;
  case ZYDIS_MNEMONIC_DIV:
    return Opcode::Div;
  case ZYDIS_MNEMONIC_IDIV:
    return Opcode::Idiv;
  case ZYDIS_MNEMONIC_ROL:
    return Opcode::Rol;
  case ZYDIS_MNEMONIC_ROR:
    return Opcode::Ror;
  case ZYDIS_MNEMONIC_RCL:
    return Opcode::Rcl;
  case ZYDIS_MNEMONIC_RCR:
    return Opcode::Rcr;
  case ZYDIS_MNEMONIC_SHL:
    return Opcode::Shl;
  case ZYDIS_MNEMONIC_SHR:
    return Opcode::Shr;
  case ZYDIS_MNEMONIC_SAR:
    return Opcode::Sar;
  case ZYDIS_MNEMONIC_XCHG:
    return Opcode::Xchg;
  case ZYDIS_MNEMONIC_MOVSXD:
    return Opcode::Movsxd;
  case ZYDIS_MNEMONIC_LEA:
    return Opcode::Lea;
  case ZYDIS_MNEMONIC_PUSH:
    return Opcode::Push;
  case ZYDIS_MNEMONIC_POP:
    return Opcode::Pop;
  case ZYDIS_MNEMONIC_LEAVE:
    return Opcode::Leave;
  case ZYDIS_MNEMONIC_CBW:
  case ZYDIS_MNEMONIC_CWDE:
  case ZYDIS_MNEMONIC_CDQE:
    return Opcode::Cdqe;
  case ZYDIS_MNEMONIC_CWD:
  case ZYDIS_MNEMONIC_CDQ:
  case ZYDIS_MNEMONIC_CQO:
    return Opcode::Cqo;
  case ZYDIS_MNEMONIC_CLC:
    return Opcode::Clc;
  case ZYDIS_MNEMONIC_STC:
    return Opcode::Stc;
  case ZYDIS_MNEMONIC_CMC:
    return Opcode::Cmc;
  case ZYDIS_MNEMONIC_MOVZX:
    return Opcode::Movzx;
  case ZYDIS_MNEMONIC_MOVSX:
    return Opcode::Movsx;
  case ZYDIS_MNEMONIC_POPCNT:
    return Opcode::Popcnt;
  case ZYDIS_MNEMONIC_LZCNT:
    return Opcode::Lzcnt;
  case ZYDIS_MNEMONIC_TZCNT:
    return Opcode::Tzcnt;
  case ZYDIS_MNEMONIC_BSF:
    return Opcode::Bsf;
  case ZYDIS_MNEMONIC_BSR:
    return Opcode::Bsr;
  case ZYDIS_MNEMONIC_SHLD:
    return Opcode::Shld;
  case ZYDIS_MNEMONIC_SHRD:
    return Opcode::Shrd;
  case ZYDIS_MNEMONIC_BT:
    return Opcode::Bt;
  case ZYDIS_MNEMONIC_BTR:
    return Opcode::Btr;
  case ZYDIS_MNEMONIC_BTS:
    return Opcode::Bts;
  case ZYDIS_MNEMONIC_BTC:
    return Opcode::Btc;
  case ZYDIS_MNEMONIC_XADD:
    return Opcode::Xadd;
  case ZYDIS_MNEMONIC_CMPXCHG:
    return Opcode::Cmpxchg;
  case ZYDIS_MNEMONIC_ANDN:
    return Opcode::Andn;
  case ZYDIS_MNEMONIC_PEXT:
    return Opcode::Pext;
  case ZYDIS_MNEMONIC_PDEP:
    return Opcode::Pdep;
  case ZYDIS_MNEMONIC_BEXTR:
    return Opcode::Bextr;
  case ZYDIS_MNEMONIC_BZHI:
    return Opcode::Bzhi;
  case ZYDIS_MNEMONIC_BLSI:
    return Opcode::Blsi;
  case ZYDIS_MNEMONIC_BLSR:
    return Opcode::Blsr;
  case ZYDIS_MNEMONIC_BLSMSK:
    return Opcode::Blsmsk;
  case ZYDIS_MNEMONIC_LAHF:
    return Opcode::Lahf;
  case ZYDIS_MNEMONIC_SAHF:
    return Opcode::Sahf;
  case ZYDIS_MNEMONIC_STD:
    return Opcode::Std;
  case ZYDIS_MNEMONIC_CLD:
    return Opcode::Cld;
  case ZYDIS_MNEMONIC_CLI:
    return Opcode::Cli;
  case ZYDIS_MNEMONIC_INT3:
  case ZYDIS_MNEMONIC_INT:
    return Opcode::Int;
  case ZYDIS_MNEMONIC_PUSHF:
  case ZYDIS_MNEMONIC_PUSHFQ:
    return Opcode::Pushfq;
  case ZYDIS_MNEMONIC_POPF:
  case ZYDIS_MNEMONIC_POPFQ:
    return Opcode::Popfq;
  case ZYDIS_MNEMONIC_MOVSB:
  case ZYDIS_MNEMONIC_MOVSW:
  case ZYDIS_MNEMONIC_MOVSQ:
    return Opcode::Movs;
  case ZYDIS_MNEMONIC_MOVSD:
    return instruction.opcode_map == ZYDIS_OPCODE_MAP_DEFAULT ? Opcode::Movs : Opcode::Movsd;
  case ZYDIS_MNEMONIC_LODSB:
  case ZYDIS_MNEMONIC_LODSW:
  case ZYDIS_MNEMONIC_LODSD:
  case ZYDIS_MNEMONIC_LODSQ:
    return Opcode::Lods;
  case ZYDIS_MNEMONIC_CMPSB:
  case ZYDIS_MNEMONIC_CMPSW:
  case ZYDIS_MNEMONIC_CMPSD:
  case ZYDIS_MNEMONIC_CMPSQ:
    return instruction.opcode_map == ZYDIS_OPCODE_MAP_DEFAULT
               ? std::optional{Opcode::Cmps} : std::nullopt;
  case ZYDIS_MNEMONIC_STOSB:
  case ZYDIS_MNEMONIC_STOSW:
  case ZYDIS_MNEMONIC_STOSD:
  case ZYDIS_MNEMONIC_STOSQ:
    return Opcode::Stos;
  case ZYDIS_MNEMONIC_SCASB:
  case ZYDIS_MNEMONIC_SCASW:
  case ZYDIS_MNEMONIC_SCASD:
  case ZYDIS_MNEMONIC_SCASQ:
    return Opcode::Scas;
  case ZYDIS_MNEMONIC_RDTSC:
    return Opcode::Rdtsc;
  case ZYDIS_MNEMONIC_CPUID:
    return Opcode::Cpuid;
  case ZYDIS_MNEMONIC_XGETBV:
    return Opcode::Xgetbv;
  case ZYDIS_MNEMONIC_MOVDQA:
    return Opcode::Movdqa;
  case ZYDIS_MNEMONIC_MOVQ:
    return Opcode::Movq;
  case ZYDIS_MNEMONIC_MOVD:
    return Opcode::Movd;
  case ZYDIS_MNEMONIC_PUNPCKLQDQ:
    return Opcode::Punpcklqdq;
  case ZYDIS_MNEMONIC_PAND:
    return Opcode::Pand;
  case ZYDIS_MNEMONIC_POR:
    return Opcode::Por;
  case ZYDIS_MNEMONIC_PXOR:
    return Opcode::Pxor;
  case ZYDIS_MNEMONIC_MOVDQU:
    return Opcode::Movdqu;
  case ZYDIS_MNEMONIC_MOVAPS:
    return Opcode::Movaps;
  case ZYDIS_MNEMONIC_MOVUPS:
    return Opcode::Movups;
  case ZYDIS_MNEMONIC_PADDB:
    return Opcode::Paddb;
  case ZYDIS_MNEMONIC_PADDD:
    return Opcode::Paddd;
  case ZYDIS_MNEMONIC_PADDQ:
    return Opcode::Paddq;
  case ZYDIS_MNEMONIC_PSUBD:
    return Opcode::Psubd;
  case ZYDIS_MNEMONIC_PSUBQ:
    return Opcode::Psubq;
  case ZYDIS_MNEMONIC_PMULUDQ:
    return Opcode::Pmuludq;
  case ZYDIS_MNEMONIC_PCMPGTD:
    return Opcode::Pcmpgtd;
  case ZYDIS_MNEMONIC_PUNPCKLBW:
    return Opcode::Punpcklbw;
  case ZYDIS_MNEMONIC_PUNPCKLWD:
    return Opcode::Punpcklwd;
  case ZYDIS_MNEMONIC_PUNPCKLDQ:
    return Opcode::Punpckldq;
  case ZYDIS_MNEMONIC_PSHUFD:
    return Opcode::Pshufd;
  case ZYDIS_MNEMONIC_PSHUFLW:
    return Opcode::Pshuflw;
  case ZYDIS_MNEMONIC_ADDSD:
    return Opcode::Addsd;
  case ZYDIS_MNEMONIC_ADDSS:
    return Opcode::Addss;
  case ZYDIS_MNEMONIC_SUBSD:
    return Opcode::Subsd;
  case ZYDIS_MNEMONIC_SUBSS:
    return Opcode::Subss;
  case ZYDIS_MNEMONIC_MULSD:
    return Opcode::Mulsd;
  case ZYDIS_MNEMONIC_MULSS:
    return Opcode::Mulss;
  case ZYDIS_MNEMONIC_CVTTSD2SI:
    return Opcode::Cvttsd2si;
  case ZYDIS_MNEMONIC_CVTTSS2SI:
    return Opcode::Cvttss2si;
  case ZYDIS_MNEMONIC_ENDBR64:
  case ZYDIS_MNEMONIC_ENDBR32:
  case ZYDIS_MNEMONIC_PREFETCH:
  case ZYDIS_MNEMONIC_PREFETCHIT0:
  case ZYDIS_MNEMONIC_PREFETCHIT1:
  case ZYDIS_MNEMONIC_PREFETCHNTA:
  case ZYDIS_MNEMONIC_PREFETCHT0:
  case ZYDIS_MNEMONIC_PREFETCHT1:
  case ZYDIS_MNEMONIC_PREFETCHT2:
  case ZYDIS_MNEMONIC_PREFETCHW:
  case ZYDIS_MNEMONIC_PREFETCHWT1:
  case ZYDIS_MNEMONIC_LFENCE:
  case ZYDIS_MNEMONIC_MFENCE:
  case ZYDIS_MNEMONIC_SFENCE:
    return Opcode::Nop;
  case ZYDIS_MNEMONIC_UD2:
    return Opcode::Ud2;
  case ZYDIS_MNEMONIC_JRCXZ:
    return Opcode::Jrcxz;
  case ZYDIS_MNEMONIC_ANDPS:
  case ZYDIS_MNEMONIC_ANDPD:
    return Opcode::Pand;
  case ZYDIS_MNEMONIC_ANDNPS:
  case ZYDIS_MNEMONIC_ANDNPD:
  case ZYDIS_MNEMONIC_PANDN:
    return Opcode::Pandn;
  case ZYDIS_MNEMONIC_ORPS:
  case ZYDIS_MNEMONIC_ORPD:
    return Opcode::Por;
  case ZYDIS_MNEMONIC_XORPS:
  case ZYDIS_MNEMONIC_XORPD:
    return Opcode::Pxor;
  case ZYDIS_MNEMONIC_MOVAPD:
    return Opcode::Movaps;
  case ZYDIS_MNEMONIC_MOVUPD:
    return Opcode::Movups;
  case ZYDIS_MNEMONIC_MOVHPD:
  case ZYDIS_MNEMONIC_MOVHPS:
    return Opcode::Movhps;
  case ZYDIS_MNEMONIC_MOVLPD:
  case ZYDIS_MNEMONIC_MOVLPS:
    return Opcode::Movlps;
  case ZYDIS_MNEMONIC_MOVHLPS:
    return Opcode::Movhlps;
  case ZYDIS_MNEMONIC_MOVLHPS:
    return Opcode::Movlhps;
  case ZYDIS_MNEMONIC_MOVSS:
    return Opcode::Movss;
  case ZYDIS_MNEMONIC_SHLX:
    return Opcode::Shlx;
  case ZYDIS_MNEMONIC_SHRX:
    return Opcode::Shrx;
  case ZYDIS_MNEMONIC_SARX:
    return Opcode::Sarx;
  case ZYDIS_MNEMONIC_RORX:
    return Opcode::Rorx;
  case ZYDIS_MNEMONIC_MULX:
    return Opcode::Mulx;
  case ZYDIS_MNEMONIC_MOVBE:
    return Opcode::Movbe;
  case ZYDIS_MNEMONIC_PCMPEQB:
    return Opcode::Pcmpeqb;
  case ZYDIS_MNEMONIC_PCMPEQW:
    return Opcode::Pcmpeqw;
  case ZYDIS_MNEMONIC_PCMPEQD:
    return Opcode::Pcmpeqd;
  case ZYDIS_MNEMONIC_PCMPGTB:
    return Opcode::Pcmpgtb;
  case ZYDIS_MNEMONIC_PCMPGTW:
    return Opcode::Pcmpgtw;
  case ZYDIS_MNEMONIC_PMOVMSKB:
    return Opcode::Pmovmskb;
  case ZYDIS_MNEMONIC_MOVMSKPS:
    return Opcode::Movmskps;
  case ZYDIS_MNEMONIC_MOVMSKPD:
    return Opcode::Movmskpd;
  case ZYDIS_MNEMONIC_PADDW:
    return Opcode::Paddw;
  case ZYDIS_MNEMONIC_PSUBB:
    return Opcode::Psubb;
  case ZYDIS_MNEMONIC_PSUBW:
    return Opcode::Psubw;
  case ZYDIS_MNEMONIC_PMULLW:
    return Opcode::Pmullw;
  case ZYDIS_MNEMONIC_PSLLDQ:
    return Opcode::Pslldq;
  case ZYDIS_MNEMONIC_PSRLDQ:
    return Opcode::Psrldq;
  case ZYDIS_MNEMONIC_PSLLW:
    return Opcode::Psllw;
  case ZYDIS_MNEMONIC_PSLLD:
    return Opcode::Pslld;
  case ZYDIS_MNEMONIC_PSLLQ:
    return Opcode::Psllq;
  case ZYDIS_MNEMONIC_PSRLW:
    return Opcode::Psrlw;
  case ZYDIS_MNEMONIC_PSRLD:
    return Opcode::Psrld;
  case ZYDIS_MNEMONIC_PSRLQ:
    return Opcode::Psrlq;
  case ZYDIS_MNEMONIC_PSRAW:
    return Opcode::Psraw;
  case ZYDIS_MNEMONIC_PSRAD:
    return Opcode::Psrad;
  case ZYDIS_MNEMONIC_PUNPCKHBW:
    return Opcode::Punpckhbw;
  case ZYDIS_MNEMONIC_PUNPCKHWD:
    return Opcode::Punpckhwd;
  case ZYDIS_MNEMONIC_PUNPCKHDQ:
    return Opcode::Punpckhdq;
  case ZYDIS_MNEMONIC_PUNPCKHQDQ:
    return Opcode::Punpckhqdq;
  case ZYDIS_MNEMONIC_PMAXUB:
    return Opcode::Pmaxub;
  case ZYDIS_MNEMONIC_PMINUB:
    return Opcode::Pminub;
  case ZYDIS_MNEMONIC_PMAXSW:
    return Opcode::Pmaxsw;
  case ZYDIS_MNEMONIC_PMINSW:
    return Opcode::Pminsw;
  case ZYDIS_MNEMONIC_SHUFPS:
    return Opcode::Shufps;
  case ZYDIS_MNEMONIC_PACKUSWB:
    return Opcode::Packuswb;
  case ZYDIS_MNEMONIC_PACKSSDW:
    return Opcode::Packssdw;
  case ZYDIS_MNEMONIC_CVTSI2SD:
    return Opcode::Cvtsi2sd;
  case ZYDIS_MNEMONIC_CVTSI2SS:
    return Opcode::Cvtsi2ss;
  case ZYDIS_MNEMONIC_CVTSS2SD:
    return Opcode::Cvtss2sd;
  case ZYDIS_MNEMONIC_CVTSD2SS:
    return Opcode::Cvtsd2ss;
  case ZYDIS_MNEMONIC_UCOMISD:
    return Opcode::Ucomisd;
  case ZYDIS_MNEMONIC_UCOMISS:
    return Opcode::Ucomiss;
  case ZYDIS_MNEMONIC_COMISD:
    return Opcode::Comisd;
  case ZYDIS_MNEMONIC_COMISS:
    return Opcode::Comiss;
  case ZYDIS_MNEMONIC_MINSD:
    return Opcode::Minsd;
  case ZYDIS_MNEMONIC_MINSS:
    return Opcode::Minss;
  case ZYDIS_MNEMONIC_MAXSD:
    return Opcode::Maxsd;
  case ZYDIS_MNEMONIC_MAXSS:
    return Opcode::Maxss;
  case ZYDIS_MNEMONIC_DIVSD:
    return Opcode::Divsd;
  case ZYDIS_MNEMONIC_DIVSS:
    return Opcode::Divss;
  case ZYDIS_MNEMONIC_SQRTSD:
    return Opcode::Sqrtsd;
  case ZYDIS_MNEMONIC_SQRTSS:
    return Opcode::Sqrtss;
  case ZYDIS_MNEMONIC_PAUSE:
    return Opcode::Pause;
  case ZYDIS_MNEMONIC_CALL:
    return Opcode::Call;
  case ZYDIS_MNEMONIC_JMP:
    return Opcode::Jmp;
  case ZYDIS_MNEMONIC_LOOP:
    return Opcode::Loop;
  case ZYDIS_MNEMONIC_LOOPE:
    return Opcode::Loope;
  case ZYDIS_MNEMONIC_LOOPNE:
    return Opcode::Loopne;
  case ZYDIS_MNEMONIC_RET:
    return Opcode::Ret;
  default:
    return std::nullopt;
  }
}

bool isAluOpcode(Opcode opcode) {
  return opcode >= Opcode::Add && opcode <= Opcode::Cmp;
}

bool supportedDefaultEncoding(std::uint8_t raw, Opcode opcode) {
  if (raw < 0x40 && (raw & 0x07) <= 5) {
    return isAluOpcode(opcode) || opcode == Opcode::Test;
  }
  if ((raw >= 0x50 && raw <= 0x5f) || (raw >= 0x70 && raw <= 0x7f) ||
      (raw >= 0xb0 && raw <= 0xbf) || (raw >= 0x90 && raw <= 0x97)) {
    return true;
  }
  switch (raw) {
  case 0xcc:
  case 0xcd:
    return opcode == Opcode::Int;
  case 0x63:
  case 0x68:
  case 0x69:
  case 0x6a:
  case 0x6b:
  case 0x80:
  case 0x81:
  case 0x83:
  case 0x84:
  case 0x85:
  case 0x86:
  case 0x87:
  case 0x88:
  case 0x89:
  case 0x8a:
  case 0x8b:
  case 0x8d:
  case 0x8f:
  case 0x98:
  case 0x99:
  case 0x9c:
  case 0x9d:
  case 0x9e:
  case 0x9f:
  case 0xa0:
  case 0xa1:
  case 0xa2:
  case 0xa3:
  case 0xa4:
  case 0xa5:
  case 0xa6:
  case 0xa7:
  case 0xa8:
  case 0xa9:
  case 0xaa:
  case 0xab:
  case 0xac:
  case 0xad:
  case 0xae:
  case 0xaf:
  case 0xc0:
  case 0xc1:
  case 0xc2:
  case 0xc3:
  case 0xc6:
  case 0xc7:
  case 0xc9:
  case 0xd0:
  case 0xd1:
  case 0xd2:
  case 0xd3:
  case 0xe0:
  case 0xe1:
  case 0xe2:
  case 0xe3:
  case 0xe8:
  case 0xe9:
  case 0xeb:
  case 0xf5:
  case 0xf6:
  case 0xf7:
  case 0xf8:
  case 0xf9:
  case 0xfa:
  case 0xfc:
  case 0xfd:
  case 0xfe:
  case 0xff:
    return true;
  default:
    return false;
  }
}

bool supported0FEncoding(std::uint8_t raw, Opcode opcode) {
  if ((raw >= 0x40 && raw <= 0x4f) || (raw >= 0x80 && raw <= 0x9f) ||
      (raw >= 0xc8 && raw <= 0xcf)) {
    return true;
  }
  switch (raw) {
  case 0x01:
    return opcode == Opcode::Xgetbv;
  case 0x0b:
    return opcode == Opcode::Ud2;
  case 0x0d:
  case 0x18:
  case 0x1e:
  case 0x1f:
  case 0xae:
    return opcode == Opcode::Nop;
  case 0x10:
  case 0x11:
    return opcode == Opcode::Movups || opcode == Opcode::Movss || opcode == Opcode::Movsd;
  case 0x12:
  case 0x13:
    return opcode == Opcode::Movlps || opcode == Opcode::Movhlps;
  case 0x16:
  case 0x17:
    return opcode == Opcode::Movhps || opcode == Opcode::Movlhps;
  case 0x54:
    return opcode == Opcode::Pand;
  case 0x55:
  case 0xdf:
    return opcode == Opcode::Pandn;
  case 0x56:
    return opcode == Opcode::Por;
  case 0x57:
    return opcode == Opcode::Pxor;
  case 0x74:
    return opcode == Opcode::Pcmpeqb;
  case 0x75:
    return opcode == Opcode::Pcmpeqw;
  case 0x76:
    return opcode == Opcode::Pcmpeqd;
  case 0x64:
    return opcode == Opcode::Pcmpgtb;
  case 0x65:
    return opcode == Opcode::Pcmpgtw;
  case 0xd7:
    return opcode == Opcode::Pmovmskb;
  case 0x50:
    return opcode == Opcode::Movmskps || opcode == Opcode::Movmskpd;
  case 0xfd:
    return opcode == Opcode::Paddw;
  case 0xf8:
    return opcode == Opcode::Psubb;
  case 0xf9:
    return opcode == Opcode::Psubw;
  case 0xd5:
    return opcode == Opcode::Pmullw;
  case 0x73:
    return opcode == Opcode::Pslldq || opcode == Opcode::Psrldq || opcode == Opcode::Psllq || opcode == Opcode::Psrlq;
  case 0x71:
    return opcode == Opcode::Psllw || opcode == Opcode::Psrlw || opcode == Opcode::Psraw;
  case 0xf1:
    return opcode == Opcode::Psllw;
  case 0x72:
    return opcode == Opcode::Pslld || opcode == Opcode::Psrld || opcode == Opcode::Psrad;
  case 0xf2:
    return opcode == Opcode::Pslld;
  case 0xf3:
    return opcode == Opcode::Psllq;
  case 0xd1:
    return opcode == Opcode::Psrlw;
  case 0xd2:
    return opcode == Opcode::Psrld;
  case 0xd3:
    return opcode == Opcode::Psrlq;
  case 0xe1:
    return opcode == Opcode::Psraw;
  case 0xe2:
    return opcode == Opcode::Psrad;
  case 0x68:
    return opcode == Opcode::Punpckhbw;
  case 0x69:
    return opcode == Opcode::Punpckhwd;
  case 0x6a:
    return opcode == Opcode::Punpckhdq;
  case 0x6d:
    return opcode == Opcode::Punpckhqdq;
  case 0xde:
    return opcode == Opcode::Pmaxub;
  case 0xda:
    return opcode == Opcode::Pminub;
  case 0xee:
    return opcode == Opcode::Pmaxsw;
  case 0xea:
    return opcode == Opcode::Pminsw;
  case 0xc6:
    return opcode == Opcode::Shufps;
  case 0x67:
    return opcode == Opcode::Packuswb;
  case 0x6b:
    return opcode == Opcode::Packssdw;
  case 0x2a:
    return opcode == Opcode::Cvtsi2sd || opcode == Opcode::Cvtsi2ss;
  case 0x5a:
    return opcode == Opcode::Cvtss2sd || opcode == Opcode::Cvtsd2ss;
  case 0x2e:
    return opcode == Opcode::Ucomisd || opcode == Opcode::Ucomiss;
  case 0x2f:
    return opcode == Opcode::Comisd || opcode == Opcode::Comiss;
  case 0x5d:
    return opcode == Opcode::Minsd || opcode == Opcode::Minss;
  case 0x5f:
    return opcode == Opcode::Maxsd || opcode == Opcode::Maxss;
  case 0x51:
    return opcode == Opcode::Sqrtsd || opcode == Opcode::Sqrtss;
  case 0x5e:
    return opcode == Opcode::Divsd || opcode == Opcode::Divss;
  case 0x28:
  case 0x29:
    return opcode == Opcode::Movaps;
  case 0x2c:
    return opcode == Opcode::Cvttsd2si || opcode == Opcode::Cvttss2si;
  case 0x58:
    return opcode == Opcode::Addsd || opcode == Opcode::Addss;
  case 0x5c:
    return opcode == Opcode::Subsd || opcode == Opcode::Subss;
  case 0x59:
    return opcode == Opcode::Mulsd || opcode == Opcode::Mulss;
  case 0x31:
    return opcode == Opcode::Rdtsc;
  case 0x60:
    return opcode == Opcode::Punpcklbw;
  case 0x61:
    return opcode == Opcode::Punpcklwd;
  case 0x62:
    return opcode == Opcode::Punpckldq;
  case 0x66:
    return opcode == Opcode::Pcmpgtd;
  case 0x6c:
    return opcode == Opcode::Punpcklqdq;
  case 0x6e:
  case 0x7e:
    return opcode == Opcode::Movd || opcode == Opcode::Movq;
  case 0x6f:
  case 0x7f:
    return opcode == Opcode::Movdqa || opcode == Opcode::Movdqu;
  case 0x70:
    return opcode == Opcode::Pshufd || opcode == Opcode::Pshuflw;
  case 0xa2:
    return opcode == Opcode::Cpuid;
  case 0xa3:
  case 0xab:
  case 0xb3:
  case 0xbb:
  case 0xba:
    return opcode >= Opcode::Bt && opcode <= Opcode::Btc;
  case 0xa4:
  case 0xa5:
    return opcode == Opcode::Shld;
  case 0xac:
  case 0xad:
    return opcode == Opcode::Shrd;
  case 0xaf:
    return opcode == Opcode::Imul;
  case 0xb0:
  case 0xb1:
    return opcode == Opcode::Cmpxchg;
  case 0xb6:
  case 0xb7:
    return opcode == Opcode::Movzx;
  case 0xb8:
    return opcode == Opcode::Popcnt;
  case 0xbc:
    return opcode == Opcode::Bsf || opcode == Opcode::Tzcnt;
  case 0xbd:
    return opcode == Opcode::Bsr || opcode == Opcode::Lzcnt;
  case 0xbe:
  case 0xbf:
    return opcode == Opcode::Movsx;
  case 0xc0:
  case 0xc1:
    return opcode == Opcode::Xadd;
  case 0xd4:
    return opcode == Opcode::Paddq;
  case 0xd6:
    return opcode == Opcode::Movq;
  case 0xdb:
    return opcode == Opcode::Pand;
  case 0xeb:
    return opcode == Opcode::Por;
  case 0xef:
    return opcode == Opcode::Pxor;
  case 0xf4:
    return opcode == Opcode::Pmuludq;
  case 0xfa:
    return opcode == Opcode::Psubd;
  case 0xfb:
    return opcode == Opcode::Psubq;
  case 0xfc:
    return opcode == Opcode::Paddb;
  case 0xfe:
    return opcode == Opcode::Paddd;
  default:
    return false;
  }
}

bool isSupportedEncoding(const ZydisDecodedInstruction& instruction,
                         Opcode opcode) {
  if (instruction.encoding == ZYDIS_INSTRUCTION_ENCODING_VEX) {
    if (instruction.opcode_map == ZYDIS_OPCODE_MAP_0F3A) {
      return instruction.opcode == 0xf0 && opcode == Opcode::Rorx;
    }
    if (instruction.opcode_map != ZYDIS_OPCODE_MAP_0F38) {
      return false;
    }
    switch (instruction.opcode) {
    case 0xf2:
      return opcode == Opcode::Andn;
    case 0xf3:
      return opcode == Opcode::Blsi || opcode == Opcode::Blsr ||
             opcode == Opcode::Blsmsk;
    case 0xf5:
      return opcode == Opcode::Bzhi || opcode == Opcode::Pext ||
             opcode == Opcode::Pdep;
    case 0xf6:
      return opcode == Opcode::Mulx;
    case 0xf7:
      return opcode == Opcode::Bextr || opcode == Opcode::Shlx ||
             opcode == Opcode::Shrx || opcode == Opcode::Sarx;
    default:
      return false;
    }
  }
  if (instruction.encoding != ZYDIS_INSTRUCTION_ENCODING_LEGACY) {
    return false;
  }
  if (opcode == Opcode::Movsxd && instruction.operand_width != 64) {
    return false;
  }
  if (instruction.opcode_map == ZYDIS_OPCODE_MAP_DEFAULT) {
    return supportedDefaultEncoding(instruction.opcode, opcode);
  }
  if (instruction.opcode_map == ZYDIS_OPCODE_MAP_0F) {
    return supported0FEncoding(instruction.opcode, opcode);
  }
  return instruction.opcode_map == ZYDIS_OPCODE_MAP_0F38 &&
         (instruction.opcode == 0xf0 || instruction.opcode == 0xf1) &&
         opcode == Opcode::Movbe;
}

std::optional<RegisterWidth> operandWidth(const Operand& operand) {
  if (const auto* reg = std::get_if<RegisterOperand>(&operand)) {
    return reg->width;
  }
  if (const auto* memory = std::get_if<MemoryOperand>(&operand)) {
    return memory->width;
  }
  if (std::holds_alternative<VectorOperand>(operand)) {
    return RegisterWidth::Bits128;
  }
  return std::nullopt;
}

MemoryOperand implicitMemory(Gpr base, RegisterWidth width) {
  MemoryOperand memory;
  memory.base = base;
  memory.width = width;
  return memory;
}

std::uint64_t signExtend(std::uint64_t value, std::uint8_t bits) {
  if (bits == 0 || bits >= 64) {
    return value;
  }
  const std::uint64_t sign = std::uint64_t{1} << (bits - 1);
  return (value ^ sign) - sign;
}

void normalizeImmediate(ImmediateOperand& immediate, RegisterWidth width) {
  const auto width_bits = static_cast<std::uint8_t>(width);
  if (immediate.encoded_bits == 0 || immediate.encoded_bits >= width_bits) {
    return;
  }
  immediate.value = signExtend(immediate.value, immediate.encoded_bits) &
                    bitMask(width_bits);
  immediate.sign_extended = true;
}

bool isShiftOpcode(Opcode opcode) {
  return opcode >= Opcode::Rol && opcode <= Opcode::Sar;
}

bool isDoubleShift(Opcode opcode) {
  return opcode == Opcode::Shld || opcode == Opcode::Shrd;
}

Result<DecodedInstruction> buildInstruction(
    const ZydisDecodedInstruction& decoded,
    const ZydisDecodedOperand (&zydis_operands)[ZYDIS_MAX_OPERAND_COUNT],
    const PrefixInfo& prefixes, Va address, Opcode opcode) {
  DecodedInstruction instruction;
  instruction.address = address;
  instruction.length = decoded.length;
  instruction.opcode = opcode;

  if (opcode == Opcode::IndirectCall || opcode == Opcode::IndirectJmp) {
    if (prefixes.operand_size || decoded.operand_count_visible != 1 ||
        zydis_operands[0].visibility != ZYDIS_OPERAND_VISIBILITY_EXPLICIT ||
        (zydis_operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER &&
         zydis_operands[0].type != ZYDIS_OPERAND_TYPE_MEMORY) ||
        zydis_operands[0].size != 64) {
      return unsupportedSize(address, "indirect control flow requires an r/m64 target");
    }
    auto target = convertOperand(decoded, zydis_operands[0]);
    if (!target || operandWidth(*target) != RegisterWidth::Bits64 ||
        (!std::holds_alternative<RegisterOperand>(*target) &&
         !std::holds_alternative<MemoryOperand>(*target))) {
      return unsupported(address, "indirect control-flow target is outside the decoder subset");
    }
    instruction.flow = opcode == Opcode::IndirectCall ? FlowKind::IndirectCall
                                                       : FlowKind::IndirectBranch;
    instruction.operands.push_back(std::move(*target));
    return Result<DecodedInstruction>::success(std::move(instruction));
  }

  const bool branch = opcode == Opcode::Call || opcode == Opcode::Jmp ||
                      (opcode >= Opcode::JccO && opcode <= Opcode::JccG) ||
                      opcode == Opcode::Loop || opcode == Opcode::Loope ||
                      opcode == Opcode::Loopne || opcode == Opcode::Jrcxz;
  if (branch) {
    instruction.flow = opcode == Opcode::Call
                           ? FlowKind::Call
                           : opcode == Opcode::Jmp ? FlowKind::DirectBranch
                                                   : FlowKind::ConditionalBranch;
    if (decoded.operand_count_visible == 0 ||
        zydis_operands[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE ||
        !zydis_operands[0].imm.is_relative) {
      return unsupported(address, "indirect control flow is outside the decoder subset");
    }
    instruction.target = Va{address.value + decoded.length +
                            static_cast<std::uint64_t>(zydis_operands[0].imm.value.s)};
    return Result<DecodedInstruction>::success(std::move(instruction));
  }

  if (opcode == Opcode::Ret) {
    instruction.flow = FlowKind::Return;
    // RET imm16 releases imm16 further bytes after popping the target.
    if (decoded.operand_count_visible == 1) {
      if (zydis_operands[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        return unsupported(address, "RET operand is outside the decoder subset");
      }
      instruction.operands.push_back(
          ImmediateOperand{zydis_operands[0].imm.value.u & 0xffff, 16, false});
    } else if (decoded.operand_count_visible != 0) {
      return unsupported(address, "RET operand is outside the decoder subset");
    }
    return Result<DecodedInstruction>::success(std::move(instruction));
  }

  if (opcode == Opcode::Int) {
    instruction.flow = FlowKind::Interrupt;
    return Result<DecodedInstruction>::success(std::move(instruction));
  }

  if (opcode == Opcode::Xchg &&
      decoded.opcode_map == ZYDIS_OPCODE_MAP_DEFAULT &&
      decoded.opcode == 0x90 && prefixes.operand_size &&
      (prefixes.rex & 0x01) == 0) {
    instruction.operands = {RegisterOperand{Gpr::Rax, RegisterWidth::Bits16},
                            RegisterOperand{Gpr::Rax, RegisterWidth::Bits16}};
    return Result<DecodedInstruction>::success(std::move(instruction));
  }

  if (opcode == Opcode::Nop || opcode == Opcode::Pause || opcode == Opcode::Leave ||
      opcode == Opcode::Clc || opcode == Opcode::Stc || opcode == Opcode::Cmc ||
      opcode == Opcode::Lahf || opcode == Opcode::Sahf || opcode == Opcode::Std ||
      opcode == Opcode::Cld || opcode == Opcode::Cli || opcode == Opcode::Rdtsc ||
      opcode == Opcode::Cpuid || opcode == Opcode::Xgetbv ||
      opcode == Opcode::Pushfq || opcode == Opcode::Popfq) {
    if ((opcode == Opcode::Pushfq || opcode == Opcode::Popfq) &&
        prefixes.operand_size) {
      instruction.stack_width = RegisterWidth::Bits16;
    }
    return Result<DecodedInstruction>::success(std::move(instruction));
  }

  if (opcode == Opcode::Cdqe || opcode == Opcode::Cqo) {
    const auto width = registerWidth(decoded.operand_width);
    if (!width || *width == RegisterWidth::Bits8 ||
        *width == RegisterWidth::Bits128) {
      return unsupportedSize(address, "unsupported accumulator conversion width");
    }
    instruction.operands = {RegisterOperand{Gpr::Rax, *width}};
    return Result<DecodedInstruction>::success(std::move(instruction));
  }

  if (opcode == Opcode::Movs || opcode == Opcode::Stos || opcode == Opcode::Scas ||
      opcode == Opcode::Lods || opcode == Opcode::Cmps) {
    const auto width = registerWidth(decoded.operand_width);
    if (!width) {
      return unsupportedSize(address, "unsupported string-operation width");
    }
    instruction.repeat = prefixes.repeat == 0xf3
                             ? DecodedInstruction::Repeat::Rep
                             : prefixes.repeat == 0xf2
                                   ? DecodedInstruction::Repeat::Repne
                                   : DecodedInstruction::Repeat::None;
    if (opcode == Opcode::Movs) {
      instruction.operands = {implicitMemory(Gpr::Rdi, *width),
                              implicitMemory(Gpr::Rsi, *width)};
    } else if (opcode == Opcode::Cmps) {
      instruction.operands = {implicitMemory(Gpr::Rsi, *width),
                              implicitMemory(Gpr::Rdi, *width)};
    } else if (opcode == Opcode::Stos) {
      instruction.operands = {implicitMemory(Gpr::Rdi, *width),
                              RegisterOperand{Gpr::Rax, *width}};
    } else {
      instruction.operands = {RegisterOperand{Gpr::Rax, *width},
                              implicitMemory(opcode == Opcode::Lods ? Gpr::Rsi : Gpr::Rdi,
                                             *width)};
    }
    return Result<DecodedInstruction>::success(std::move(instruction));
  }

  if (opcode == Opcode::Xchg && decoded.opcode_map == ZYDIS_OPCODE_MAP_DEFAULT &&
      decoded.opcode >= 0x90 && decoded.opcode <= 0x97) {
    if (decoded.operand_count_visible < 2) {
      return unsupported(address, "short XCHG operands are unavailable");
    }
    const auto accumulator = convertOperand(decoded, zydis_operands[1]);
    const auto reg = convertOperand(decoded, zydis_operands[0]);
    if (!accumulator || !reg) {
      return unsupported(address, "short XCHG operand form is outside the decoder subset");
    }
    instruction.operands = {*accumulator, *reg};
  } else {
    const bool accumulator_immediate =
        decoded.opcode_map == ZYDIS_OPCODE_MAP_DEFAULT &&
        ((decoded.opcode < 0x40 &&
          ((decoded.opcode & 0x07) == 4 || (decoded.opcode & 0x07) == 5)) ||
         decoded.opcode == 0xa8 || decoded.opcode == 0xa9);
    // Moffs encodes its accumulator in the opcode, so Zydis exposes it as
    // implicit just like accumulator-immediate arithmetic.
    const bool moffs = decoded.opcode_map == ZYDIS_OPCODE_MAP_DEFAULT &&
                       decoded.opcode >= 0xa0 && decoded.opcode <= 0xa3;
    const bool include_implicit = isShiftOpcode(opcode) || isDoubleShift(opcode) ||
                                  accumulator_immediate || moffs;
    instruction.operands.reserve(decoded.operand_count_visible);
    for (std::uint8_t index = 0; index < decoded.operand_count; ++index) {
      const auto visibility = zydis_operands[index].visibility;
      if (visibility != ZYDIS_OPERAND_VISIBILITY_EXPLICIT &&
          !(include_implicit && visibility == ZYDIS_OPERAND_VISIBILITY_IMPLICIT)) {
        continue;
      }
      const auto operand = convertOperand(decoded, zydis_operands[index]);
      if (!operand) {
        return unsupported(address, "operand form is outside the decoder subset");
      }
      instruction.operands.push_back(*operand);
    }
  }

  if (opcode == Opcode::Lea && instruction.operands.size() == 2) {
    const auto width = operandWidth(instruction.operands[0]);
    auto* memory = std::get_if<MemoryOperand>(&instruction.operands[1]);
    if (!width || !memory) {
      return malformed(address, "LEA requires a memory operand");
    }
    memory->width = *width;
  }

  if (prefixes.segment == 0x65) {
    const MemoryOperand* memory = nullptr;
    const RegisterOperand* reg = nullptr;
    if (instruction.operands.size() == 2) {
      memory = std::get_if<MemoryOperand>(&instruction.operands[0]);
      reg = std::get_if<RegisterOperand>(&instruction.operands[1]);
      if (memory == nullptr) {
        memory = std::get_if<MemoryOperand>(&instruction.operands[1]);
        reg = std::get_if<RegisterOperand>(&instruction.operands[0]);
      }
    }
    if (opcode != Opcode::Mov || memory == nullptr || reg == nullptr ||
        !memory->gs_relative || memory->base || memory->index ||
        memory->rip_relative || memory->scale != 1 || reg->width != memory->width) {
      return unsupportedPrefix(address,
                               "GS MOV requires one absolute memory operand and a same-width GPR");
    }
  }
  if (prefixes.segment == 0x64 &&
      std::any_of(instruction.operands.begin(), instruction.operands.end(),
                  [](const Operand& operand) {
                    return std::holds_alternative<MemoryOperand>(operand);
                  })) {
    return unsupportedPrefix(address,
                             "FS memory overrides are outside the decoder subset");
  }

  if ((opcode == Opcode::Movzx || opcode == Opcode::Movsx) &&
      instruction.operands.size() == 2) {
    const auto destination_width = operandWidth(instruction.operands[0]);
    const auto source_width = operandWidth(instruction.operands[1]);
    if (!destination_width || !source_width ||
        *destination_width == *source_width) {
      return unsupportedSize(
          address, "MOVZX/MOVSX requires a destination wider than its source");
    }
  }

  if ((isShiftOpcode(opcode) || isDoubleShift(opcode)) &&
      instruction.operands.size() >= 2) {
    const auto width = operandWidth(instruction.operands[0]);
    if (!width) {
      return unsupported(address, "shift destination is outside the decoder subset");
    }
  }

  if (opcode == Opcode::Push && decoded.opcode_map == ZYDIS_OPCODE_MAP_DEFAULT &&
      (decoded.opcode == 0x68 || decoded.opcode == 0x6a)) {
    instruction.stack_width = prefixes.operand_size ? RegisterWidth::Bits16
                                                    : RegisterWidth::Bits64;
  }

  const bool normalize_alu = isAluOpcode(opcode) || opcode == Opcode::Test;
  const bool normalize_imul = opcode == Opcode::Imul && instruction.operands.size() == 3;
  const bool normalize_push = opcode == Opcode::Push &&
                              decoded.opcode_map == ZYDIS_OPCODE_MAP_DEFAULT &&
                              (decoded.opcode == 0x68 || decoded.opcode == 0x6a);
  const bool normalize_mov = opcode == Opcode::Mov &&
                             decoded.opcode_map == ZYDIS_OPCODE_MAP_DEFAULT &&
                             decoded.opcode == 0xc7;
  if (normalize_alu || normalize_imul || normalize_push || normalize_mov) {
    std::optional<RegisterWidth> width;
    if (normalize_push) {
      width = instruction.stack_width;
    } else if (!instruction.operands.empty()) {
      width = operandWidth(instruction.operands.front());
    }
    if (width) {
      for (auto& operand : instruction.operands) {
        if (auto* immediate = std::get_if<ImmediateOperand>(&operand)) {
          normalizeImmediate(*immediate, *width);
        }
      }
    }
  }

  // Keep the native SUB opcode through encoding validation and immediate
  // normalization; only its validated LOCK form has indivisible semantics.
  if (prefixes.lock && opcode == Opcode::Sub) {
    const auto* memory = instruction.operands.size() == 2
                             ? std::get_if<MemoryOperand>(&instruction.operands[0])
                             : nullptr;
    const auto* source = instruction.operands.size() == 2
                             ? std::get_if<RegisterOperand>(&instruction.operands[1])
                             : nullptr;
    if (!memory || memory->width == RegisterWidth::Bits128 ||
        (source ? source->width != memory->width
                : !std::holds_alternative<ImmediateOperand>(instruction.operands[1]))) {
      return unsupportedPrefix(
          address, "LOCK SUB requires a scalar memory destination and register or immediate source");
    }
    instruction.opcode = Opcode::LockedSub;
  }

  if (prefixes.lock) {
    switch (opcode) {
    case Opcode::Add: instruction.opcode = Opcode::LockedAdd; break;
    case Opcode::Adc: instruction.opcode = Opcode::LockedAdc; break;
    case Opcode::Inc: instruction.opcode = Opcode::LockedInc; break;
    case Opcode::Dec: instruction.opcode = Opcode::LockedDec; break;
    case Opcode::Xadd: instruction.opcode = Opcode::LockedXadd; break;
    default: break; // CMPXCHG and the normalized LOCK SUB above.
    }
  }

  return Result<DecodedInstruction>::success(std::move(instruction));
}

} // namespace

Result<DecodedInstruction> Decoder::decode(std::span<const std::uint8_t> bytes,
                                           Va address) const {
  if (bytes.empty()) {
    return fail(DiagnosticCode::DecodeEmptyInput, address,
                "decoder received no bytes");
  }

  const std::size_t available =
      std::min(bytes.size(), Decoder::maximumInstructionLength);
  const std::span<const std::uint8_t> bounded = bytes.first(available);
  const PrefixScan prefix_scan = scanPrefixes(bounded, address);
  if (prefix_scan.error) {
    return Result<DecodedInstruction>::failure(*prefix_scan.error);
  }
  if (!prefix_scan.info.has_opcode) {
    return available == Decoder::maximumInstructionLength
               ? malformed(address,
                           "instruction exceeds the architectural 15-byte limit")
               : truncated(address, available);
  }
  if (const auto prefix_error =
          validatePrefixPolicy(prefix_scan.info, bounded, address)) {
    return Result<DecodedInstruction>::failure(*prefix_error);
  }
  if (const auto classified =
          classifyControlOrReserved(prefix_scan.info, bounded, address)) {
    return *classified;
  }

  ZydisDecoder decoder;
  if (ZYAN_FAILED(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64,
                                   ZYDIS_STACK_WIDTH_64))) {
    return malformed(address, "failed to initialize the x86-64 decoder");
  }

  ZydisDecodedInstruction decoded{};
  ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT]{};
  const ZyanStatus status = ZydisDecoderDecodeFull(
      &decoder, bounded.data(), bounded.size(), &decoded, operands);
  if (status == ZYDIS_STATUS_NO_MORE_DATA) {
    if (available == Decoder::maximumInstructionLength) {
      return malformed(address,
                       "instruction exceeds the architectural 15-byte limit");
    }
    return truncated(address, truncationOffset(decoded, available));
  }
  if (ZYAN_FAILED(status)) {
    return malformed(address, "Zydis rejected the instruction encoding");
  }

  auto opcode = mapMnemonic(decoded);
  if (decoded.opcode_map == ZYDIS_OPCODE_MAP_DEFAULT &&
      decoded.opcode == 0x90 && prefix_scan.info.operand_size &&
      (prefix_scan.info.rex & 0x01) == 0) {
    opcode = Opcode::Xchg;
  }
  if (opcode && decoded.opcode_map == ZYDIS_OPCODE_MAP_DEFAULT &&
      decoded.opcode == 0xff) {
    const std::uint8_t operation = (bounded[decoded.raw.modrm.offset] >> 3) & 0x07;
    if (operation == 2) {
      opcode = Opcode::IndirectCall;
    } else if (operation == 4) {
      opcode = Opcode::IndirectJmp;
    }
  }
  if (!opcode || !isSupportedEncoding(decoded, *opcode)) {
    return unsupported(address, "instruction is outside the decoder subset");
  }

  return buildInstruction(decoded, operands, prefix_scan.info, address, *opcode);
}

} // namespace mergen::v2
