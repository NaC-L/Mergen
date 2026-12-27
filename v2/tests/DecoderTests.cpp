#include "mergen/v2/Decoder.hpp"

#include "support/TestSupport.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>
#include <utility>

namespace {

using mergen::v2::DecodedInstruction;
using mergen::v2::Decoder;
using mergen::v2::DiagnosticCode;
using mergen::v2::DiagnosticStage;
using mergen::v2::FlowKind;
using mergen::v2::Gpr;
using mergen::v2::ImmediateOperand;
using mergen::v2::Opcode;
using mergen::v2::RegisterOperand;
using mergen::v2::VectorOperand;
using mergen::v2::RegisterWidth;
using mergen::v2::Va;
using namespace mergen::v2::tests::support;

bool expectDecoded(const std::vector<std::uint8_t>& bytes, Opcode opcode,
                   std::uint8_t length, FlowKind flow,
                   std::string_view context) {
  Decoder decoder;
  auto decoded = decoder.decode(std::span<const std::uint8_t>(bytes), Va{0x1000});
  if (!expect(static_cast<bool>(decoded),
              std::string(context) + ": instruction decodes")) {
    return false;
  }

  const DecodedInstruction& instruction = decoded.value();
  bool ok = true;
  ok &= expect(instruction.address == Va{0x1000},
               std::string(context) + ": address is preserved");
  ok &= expect(instruction.opcode == opcode,
               std::string(context) + ": opcode is normalized");
  ok &= expect(instruction.length == length,
               std::string(context) + ": encoded length is reported");
  ok &= expect(instruction.flow == flow,
               std::string(context) + ": flow kind is reported");
  return ok;
}

bool testSupportedSubset() {
  bool ok = true;
  ok &= expectDecoded({0x90}, Opcode::Nop, 1, FlowKind::Fallthrough, "NOP");
  ok &= expectDecoded({0xc9}, Opcode::Leave, 1, FlowKind::Fallthrough, "LEAVE");
  ok &= expectDecoded({0xb8, 0x07, 0x00, 0x00, 0x00}, Opcode::Mov, 5,
                      FlowKind::Fallthrough, "MOV immediate");
  ok &= expectDecoded({0x05, 0x05, 0x00, 0x00, 0x00}, Opcode::Add, 5,
                      FlowKind::Fallthrough, "ADD immediate");
  ok &= expectDecoded({0x2d, 0x05, 0x00, 0x00, 0x00}, Opcode::Sub, 5,
                      FlowKind::Fallthrough, "SUB immediate");
  ok &= expectDecoded({0x35, 0x05, 0x00, 0x00, 0x00}, Opcode::Xor, 5,
                      FlowKind::Fallthrough, "XOR immediate");
  ok &= expectDecoded({0x0d, 0x05, 0x00, 0x00, 0x00}, Opcode::Or, 5,
                      FlowKind::Fallthrough, "OR accumulator immediate");
  ok &= expectDecoded({0x15, 0x05, 0x00, 0x00, 0x00}, Opcode::Adc, 5,
                      FlowKind::Fallthrough, "ADC accumulator immediate");
  ok &= expectDecoded({0x1d, 0x05, 0x00, 0x00, 0x00}, Opcode::Sbb, 5,
                      FlowKind::Fallthrough, "SBB accumulator immediate");
  ok &= expectDecoded({0x25, 0x05, 0x00, 0x00, 0x00}, Opcode::And, 5,
                      FlowKind::Fallthrough, "AND accumulator immediate");
  ok &= expectDecoded({0x3d, 0x05, 0x00, 0x00, 0x00}, Opcode::Cmp, 5,
                      FlowKind::Fallthrough, "CMP accumulator immediate");
  ok &= expectDecoded({0x49, 0x83, 0xc9, 0x01}, Opcode::Or, 4,
                      FlowKind::Fallthrough, "OR r9, imm8");
  ok &= expectDecoded({0x48, 0x83, 0xd1, 0x01}, Opcode::Adc, 4,
                      FlowKind::Fallthrough, "ADC rcx, imm8");
  ok &= expectDecoded({0x48, 0x83, 0xd9, 0x01}, Opcode::Sbb, 4,
                      FlowKind::Fallthrough, "SBB rcx, imm8");
  ok &= expectDecoded({0x81, 0xe1, 0xff, 0x00, 0x00, 0x00}, Opcode::And, 6,
                      FlowKind::Fallthrough, "AND ecx, imm32");
  ok &= expectDecoded({0x48, 0x81, 0xf9, 0x00, 0x00, 0x00, 0x80}, Opcode::Cmp, 7,
                      FlowKind::Fallthrough, "CMP rcx, imm32");
  ok &= expectDecoded({0x4d, 0x01, 0xc8}, Opcode::Add, 3,
                      FlowKind::Fallthrough, "ADD r8, r9 (r/m, reg)");
  ok &= expectDecoded({0x2b, 0xc1}, Opcode::Sub, 2,
                      FlowKind::Fallthrough, "SUB eax, ecx (reg, r/m)");
  ok &= expectDecoded({0x48, 0x89, 0xc8}, Opcode::Mov, 3,
                      FlowKind::Fallthrough, "MOV rax, rcx (89)");
  ok &= expectDecoded({0x8b, 0xc1}, Opcode::Mov, 2,
                      FlowKind::Fallthrough, "MOV eax, ecx (8B)");
  ok &= expectDecoded({0x48, 0x85, 0xc0}, Opcode::Test, 3,
                      FlowKind::Fallthrough, "TEST rax, rax");
  ok &= expectDecoded({0xa9, 0x01, 0x00, 0x00, 0x00}, Opcode::Test, 5,
                      FlowKind::Fallthrough, "TEST eax, imm32");
  ok &= expectDecoded({0x49, 0xf7, 0xc1, 0x01, 0x00, 0x00, 0x00}, Opcode::Test, 7,
                      FlowKind::Fallthrough, "TEST r9, imm32");
  ok &= expectDecoded({0xf7, 0xd1}, Opcode::Not, 2, FlowKind::Fallthrough, "NOT ecx");
  ok &= expectDecoded({0x49, 0xf7, 0xd9}, Opcode::Neg, 3, FlowKind::Fallthrough, "NEG r9");
  ok &= expectDecoded({0x48, 0xf7, 0xe1}, Opcode::Mul, 3, FlowKind::Fallthrough, "MUL rcx");
  ok &= expectDecoded({0xf7, 0xe9}, Opcode::ImulWide, 2, FlowKind::Fallthrough, "IMUL ecx");
  ok &= expectDecoded({0xff, 0xc0}, Opcode::Inc, 2, FlowKind::Fallthrough, "INC eax");
  ok &= expectDecoded({0x48, 0xff, 0xc9}, Opcode::Dec, 3, FlowKind::Fallthrough, "DEC rcx");
  ok &= expectDecoded({0x48, 0x0f, 0xaf, 0xc1}, Opcode::Imul, 4, FlowKind::Fallthrough,
                      "IMUL rax, rcx");
  for (std::uint8_t condition = 0; condition < 16; ++condition) {
    const auto opcode = static_cast<Opcode>(static_cast<std::uint8_t>(Opcode::CmovO) + condition);
    ok &= expectDecoded({0x0f, static_cast<std::uint8_t>(0x40 + condition), 0xc1}, opcode, 3,
                        FlowKind::Fallthrough, "CMOVcc eax, ecx");
  }
  ok &= expectDecoded({0x4d, 0x0f, 0x4f, 0xc1}, Opcode::CmovG, 4,
                      FlowKind::Fallthrough, "CMOVG r8, r9");
  ok &= expectDecoded({0x6b, 0xc1, 0x05}, Opcode::Imul, 3, FlowKind::Fallthrough,
                      "IMUL eax, ecx, imm8");
  ok &= expectDecoded({0x48, 0x69, 0xc1, 0x00, 0x01, 0x00, 0x00}, Opcode::Imul, 7,
                      FlowKind::Fallthrough, "IMUL rax, rcx, imm32");
  ok &= expectDecoded({0x48, 0xc1, 0xe0, 0x04}, Opcode::Shl, 4, FlowKind::Fallthrough,
                      "SHL rax, 4");
  ok &= expectDecoded({0xd1, 0xf8}, Opcode::Sar, 2, FlowKind::Fallthrough, "SAR eax, 1");
  ok &= expectDecoded({0x49, 0xd3, 0xd0}, Opcode::Rcl, 3, FlowKind::Fallthrough,
                      "RCL r8, cl");
  ok &= expectDecoded({0x48, 0x87, 0xca}, Opcode::Xchg, 3, FlowKind::Fallthrough,
                      "XCHG rdx, rcx");
  ok &= expectDecoded({0x41, 0x90}, Opcode::Xchg, 2, FlowKind::Fallthrough,
                      "XCHG eax, r8d (REX.B 90)");
  ok &= expectDecoded({0x93}, Opcode::Xchg, 1, FlowKind::Fallthrough, "XCHG eax, ebx");
  ok &= expectDecoded({0x49, 0x0f, 0xc9}, Opcode::Bswap, 3, FlowKind::Fallthrough,
                      "BSWAP r9");
  ok &= expectDecoded({0x48, 0x63, 0xc1}, Opcode::Movsxd, 3, FlowKind::Fallthrough,
                      "MOVSXD rax, ecx");
  ok &= expectDecoded({0x48, 0x98}, Opcode::Cdqe, 2, FlowKind::Fallthrough, "CDQE");
  ok &= expectDecoded({0x99}, Opcode::Cqo, 1, FlowKind::Fallthrough, "CDQ");
  ok &= expectDecoded({0xf8}, Opcode::Clc, 1, FlowKind::Fallthrough, "CLC");
  ok &= expectDecoded({0xf9}, Opcode::Stc, 1, FlowKind::Fallthrough, "STC");
  ok &= expectDecoded({0xf5}, Opcode::Cmc, 1, FlowKind::Fallthrough, "CMC");
  ok &= expectDecoded({0xc3}, Opcode::Ret, 1, FlowKind::Return, "RET");
  return ok;
}

bool testRexWArithmetic() {
  Decoder decoder;
  bool ok = true;

  const std::vector<std::uint8_t> group_imm32 = {
      0x48, 0x81, 0xc0, 0x78, 0x56, 0x34, 0x12};
  auto add64 = decoder.decode(std::span<const std::uint8_t>(group_imm32), Va{0x1000});
  ok &= expect(static_cast<bool>(add64), "REX.W ADD imm32 decodes");
  if (add64) {
    const auto& destination = std::get<mergen::v2::RegisterOperand>(
        add64.value().operands[0]);
    const auto& immediate =
        std::get<mergen::v2::ImmediateOperand>(add64.value().operands[1]);
    ok &= expect(destination.width == mergen::v2::RegisterWidth::Bits64,
                 "REX.W ADD uses a 64-bit destination");
    ok &= expect(immediate.value == 0x12345678ULL && immediate.encoded_bits == 32 &&
                     immediate.sign_extended,
                 "REX.W ADD sign-extends imm32");
  }

  const std::vector<std::uint8_t> group_imm8 = {0x48, 0x83, 0xe8, 0xff};
  auto sub64 = decoder.decode(std::span<const std::uint8_t>(group_imm8), Va{0x1000});
  ok &= expect(static_cast<bool>(sub64), "REX.W SUB imm8 decodes");
  if (sub64) {
    const auto& immediate =
        std::get<mergen::v2::ImmediateOperand>(sub64.value().operands[1]);
    ok &= expect(immediate.value == 0xffffffffffffffffULL &&
                     immediate.encoded_bits == 8 && immediate.sign_extended,
                 "REX.W SUB sign-extends imm8");
  }

  auto xor64 = decoder.decode(
      std::span<const std::uint8_t>(
          std::vector<std::uint8_t>{0x48, 0x35, 0xff, 0xff, 0xff, 0xff}),
      Va{0x1000});
  ok &= expect(static_cast<bool>(xor64), "REX.W accumulator XOR decodes");
  if (xor64) {
    const auto& destination = std::get<mergen::v2::RegisterOperand>(
        xor64.value().operands[0]);
    ok &= expect(destination.width == mergen::v2::RegisterWidth::Bits64,
                 "REX.W accumulator XOR uses RAX width 64");
  }
  return ok;
}

bool testIgnoredRexGroupExtension() {
  const std::vector<std::uint8_t> code = {0x4c, 0x81, 0xc0, 0x01, 0x00, 0x00, 0x00};
  bool ok = expectDecoded(code, Opcode::Add, 7, FlowKind::Fallthrough,
                          "ignored REX.R on group arithmetic");
  Decoder decoder;
  auto decoded = decoder.decode(std::span<const std::uint8_t>(code), Va{0x1000});
  if (decoded) {
    const auto& destination =
        std::get<mergen::v2::RegisterOperand>(decoded.value().operands[0]);
    ok &= expect(destination.reg == Gpr::Rax &&
                     destination.width == RegisterWidth::Bits64,
                 "ignored REX.R arithmetic keeps the RAX destination");
  }
  return ok;
}

bool testUnsupportedOpcodeDiagnostic() {
  const std::vector<std::uint8_t> code = {0xf4};
  Decoder decoder;
  auto decoded = decoder.decode(std::span<const std::uint8_t>(code), Va{0x1000});
  if (!expect(!decoded, "unsupported opcode fails closed")) {
    return false;
  }

  bool ok = expectDiagnostic(decoded.error(), DiagnosticStage::Decoder,
                             DiagnosticCode::DecodeUnsupportedOpcode, Va{0x1000},
                             "unsupported opcode");
  ok &= expect(mergen::v2::stageName(decoded.error().stage) == "decode",
               "unsupported opcode diagnostic has a typed stage name");
  ok &= expect(mergen::v2::codeName(decoded.error().code) ==
                   "decode.unsupported_opcode",
               "unsupported opcode diagnostic has a typed code name");
  return ok;
}

bool expectDecodeFailure(const std::vector<std::uint8_t>& bytes, DiagnosticCode code,
                         std::string_view context, Va address = Va{0x1000}) {
  Decoder decoder;
  auto decoded = decoder.decode(std::span<const std::uint8_t>(bytes), Va{0x1000});
  if (!expect(!decoded, std::string(context) + ": fails closed")) {
    return false;
  }
  return expectDiagnostic(decoded.error(), DiagnosticStage::Decoder, code, address,
                          context);
}

bool testInterruptHandoffs() {
  Decoder decoder;
  bool ok = true;
  for (const auto& bytes : std::vector<std::vector<std::uint8_t>>{
           {0xcc}, {0xcd, 0x00}, {0xcd, 0x03}, {0xcd, 0x29}, {0xcd, 0xff}}) {
    auto decoded = decoder.decode(bytes, Va{0x1000});
    if (!expect(static_cast<bool>(decoded), "INT3 and INT imm8 decode")) {
      ok = false;
      continue;
    }
    const auto& instruction = decoded.value();
    ok &= expect(instruction.address == Va{0x1000} &&
                     instruction.opcode == Opcode::Int &&
                     instruction.length == bytes.size() &&
                     instruction.flow == FlowKind::Interrupt &&
                     instruction.operands.empty() && !instruction.target,
                 "interrupt preserves encoded length and terminal operand-free form");
  }
  ok &= expectDecodeFailure({0xcd}, DiagnosticCode::DecodeTruncated,
                            "INT requires its imm8 vector", Va{0x1001});
  ok &= expectDecodeFailure({0xf1}, DiagnosticCode::DecodeUnsupportedOpcode,
                            "INT1 remains unsupported");
  ok &= expectDecodeFailure({0xce}, DiagnosticCode::DecodeMalformedEncoding,
                            "INTO remains invalid in 64-bit mode");
  ok &= expectDecodeFailure({0xf4}, DiagnosticCode::DecodeUnsupportedOpcode,
                            "HLT remains unsupported");
  for (const std::uint8_t prefix : {0x66, 0x67, 0x48, 0x65, 0xf0, 0xf2, 0xf3}) {
    ok &= expectDecodeFailure({prefix, 0xcc},
                              DiagnosticCode::DecodeUnsupportedPrefix,
                              "prefixed INT3 remains outside the subset");
    ok &= expectDecodeFailure({prefix, 0xcd, 0x29},
                              DiagnosticCode::DecodeUnsupportedPrefix,
                              "prefixed INT imm8 remains outside the subset");
  }
  return ok;
}

bool testValidButUnsupportedInstructionFamilies() {
  const std::vector<std::pair<std::vector<std::uint8_t>, std::string_view>> cases = {
      {{0xd9, 0xe8}, "x87 FLD1"},
      {{0x0f, 0x58, 0xc1}, "packed-single ADDPS"},
      {{0xc5, 0xf9, 0xef, 0xc1}, "VEX VPXOR"},
      {{0x0f, 0xfc, 0xc1}, "MMX PADDB"},
      {{0xc5, 0xf9, 0xfc, 0xc1}, "VEX VPADDB"},
      {{0x62, 0xf1, 0x7d, 0x48, 0xef, 0xc1}, "EVEX VPXORD"},
  };
  bool ok = true;
  for (const auto& [bytes, context] : cases) {
    Decoder decoder;
    const auto decoded = decoder.decode(std::span<const std::uint8_t>(bytes), Va{0x1000});
    if (!expect(!decoded, std::string(context) + ": valid but unsupported instruction fails closed")) {
      ok = false;
      continue;
    }
    const auto code = decoded.error().code;
    const bool unsupported =
        code == DiagnosticCode::DecodeUnsupportedPrefix ||
        code == DiagnosticCode::DecodeUnsupportedOpcode ||
        code == DiagnosticCode::DecodeUnsupportedControlFlow ||
        code == DiagnosticCode::DecodeUnsupportedOperandSize;
    ok &= expect(decoded.error().stage == DiagnosticStage::Decoder && unsupported &&
                     decoded.error().address == Va{0x1000},
                 std::string(context) + ": classified as valid but unsupported");
  }
  return ok;
}

bool testEncodingFailures() {
  bool ok = true;
  ok &= expectDecoded({0x4a, 0x85, 0xc0}, Opcode::Test, 3,
                      FlowKind::Fallthrough, "ignored REX.X on TEST rax, rax");
  ok &= expectDecoded({0x42, 0x01, 0x00}, Opcode::Add, 3,
                      FlowKind::Fallthrough,
                      "ignored REX.X without SIB on ADD [rax], eax");
  ok &= expectDecodeFailure({0x48, 0x8d, 0xc1}, DiagnosticCode::DecodeMalformedEncoding,
                            "LEA with a register operand");
  ok &= expectDecodeFailure({0xf7, 0xc9}, DiagnosticCode::DecodeUnsupportedOpcode,
                            "undocumented TEST alias (F7 /1)");
  ok &= expectDecodeFailure({0x48, 0x01}, DiagnosticCode::DecodeTruncated,
                            "ADD without ModRM", Va{0x1002});
  ok &= expectDecodeFailure({0x0f, 0x44}, DiagnosticCode::DecodeTruncated,
                            "CMOVE without ModRM", Va{0x1002});
  ok &= expectDecodeFailure({0x8b, 0x04}, DiagnosticCode::DecodeTruncated,
                            "MOV without SIB", Va{0x1002});
  ok &= expectDecodeFailure({0x8b, 0x80, 0x01, 0x02}, DiagnosticCode::DecodeTruncated,
                            "MOV with truncated disp32", Va{0x1002});
  ok &= expectDecodeFailure({0xff, 0xf8}, DiagnosticCode::DecodeUnsupportedOpcode,
                            "FF /7");
  ok &= expectDecodeFailure({0x8f, 0xc8}, DiagnosticCode::DecodeUnsupportedOpcode,
                            "8F /1");
  ok &= expectDecodeFailure({0x67, 0x8b, 0x00}, DiagnosticCode::DecodeUnsupportedPrefix,
                            "address-size prefix");
  ok &= expectDecodeFailure({0x65, 0x48, 0x8b, 0x00}, DiagnosticCode::DecodeUnsupportedPrefix,
                            "GS segment override");
  ok &= expectDecoded({0xc1, 0xf0, 0x01}, Opcode::Shl, 3,
                      FlowKind::Fallthrough, "SAL alias (C1 /6)");
  ok &= expectDecodeFailure({0x63, 0xc1}, DiagnosticCode::DecodeUnsupportedOpcode,
                            "MOVSXD without REX.W");
  ok &= expectDecoded({0x48, 0x90}, Opcode::Nop, 2, FlowKind::Fallthrough,
                      "REX.W 90 without REX.B is NOP");
  ok &= expectDecoded({0x46, 0x90}, Opcode::Nop, 2, FlowKind::Fallthrough,
                      "unused REX bits before NOP");
  ok &= expectDecodeFailure({0x48, 0xc9}, DiagnosticCode::DecodeUnsupportedPrefix,
                            "REX-prefixed LEAVE");
  ok &= expectDecodeFailure({0x48, 0xf8}, DiagnosticCode::DecodeUnsupportedPrefix,
                            "REX-prefixed CLC");
  ok &= expectDecodeFailure({0x40, 0xf9}, DiagnosticCode::DecodeUnsupportedPrefix,
                            "REX-prefixed STC");
  ok &= expectDecodeFailure({0x49, 0xf5}, DiagnosticCode::DecodeUnsupportedPrefix,
                            "REX-prefixed CMC");
  ok &= expectDecoded({0x4c, 0xf7, 0xd0}, Opcode::Not, 3,
                      FlowKind::Fallthrough, "ignored REX.R on NOT");
  return ok;
}

std::optional<DecodedInstruction>
decodeSuccessfully(const std::vector<std::uint8_t>& bytes, std::string_view context) {
  Decoder decoder;
  auto decoded = decoder.decode(std::span<const std::uint8_t>(bytes), Va{0x1000});
  if (!expect(static_cast<bool>(decoded), std::string(context) + ": decodes")) {
    return std::nullopt;
  }
  return decoded.value();
}

bool expectRegisterOperand(const DecodedInstruction& instruction, std::size_t index, Gpr reg,
                           RegisterWidth width, bool high_byte, std::string_view context) {
  if (!expect(index < instruction.operands.size(),
              std::string(context) + ": register operand exists")) {
    return false;
  }
  const auto* operand =
      std::get_if<mergen::v2::RegisterOperand>(&instruction.operands[index]);
  if (!expect(operand != nullptr, std::string(context) + ": operand is a register")) {
    return false;
  }
  bool ok = true;
  ok &= expect(operand->reg == reg, std::string(context) + ": register identity");
  ok &= expect(operand->width == width, std::string(context) + ": register width");
  ok &= expect(operand->high_byte == high_byte,
               std::string(context) + ": high-byte identity");
  return ok;
}

bool expectImmediateOperand(const DecodedInstruction& instruction, std::size_t index,
                            std::uint64_t value, std::uint8_t encoded_bits,
                            bool sign_extended, std::string_view context) {
  if (!expect(index < instruction.operands.size(),
              std::string(context) + ": immediate operand exists")) {
    return false;
  }
  const auto* operand =
      std::get_if<mergen::v2::ImmediateOperand>(&instruction.operands[index]);
  if (!expect(operand != nullptr, std::string(context) + ": operand is an immediate")) {
    return false;
  }
  bool ok = true;
  ok &= expect(operand->value == value, std::string(context) + ": immediate value");
  ok &= expect(operand->encoded_bits == encoded_bits,
               std::string(context) + ": immediate encoded width");
  ok &= expect(operand->sign_extended == sign_extended,
               std::string(context) + ": immediate extension");
  return ok;
}

bool expectVectorOperand(const DecodedInstruction& instruction, std::size_t index,
                         std::uint8_t xmm, std::string_view context) {
  if (!expect(index < instruction.operands.size(),
              std::string(context) + ": vector operand exists")) {
    return false;
  }
  const auto* operand = std::get_if<VectorOperand>(&instruction.operands[index]);
  return expect(operand != nullptr, std::string(context) + ": operand is XMM") &&
         expect(operand->index == xmm, std::string(context) + ": XMM index");
}

bool expectDataMemoryOperand(const DecodedInstruction& instruction, std::size_t index,
                             Gpr base, RegisterWidth width,
                             std::string_view context) {
  if (!expect(index < instruction.operands.size(),
              std::string(context) + ": memory operand exists")) {
    return false;
  }
  const auto* operand =
      std::get_if<mergen::v2::MemoryOperand>(&instruction.operands[index]);
  if (!expect(operand != nullptr, std::string(context) + ": operand is memory")) {
    return false;
  }
  return expect(operand->base == base, std::string(context) + ": memory base") &&
         expect(!operand->index && !operand->rip_relative &&
                    operand->displacement == 0 && operand->scale == 1,
                std::string(context) + ": fixed implicit address") &&
         expect(operand->width == width, std::string(context) + ": memory width");
}

bool expectStringForm(const std::vector<std::uint8_t>& bytes, Opcode opcode,
                      RegisterWidth width, DecodedInstruction::Repeat repeat,
                      std::string_view context) {
  auto instruction = decodeSuccessfully(bytes, context);
  if (!instruction) {
    return false;
  }
  bool ok = true;
  ok &= expect(instruction->opcode == opcode, std::string(context) + ": opcode");
  ok &= expect(instruction->length == bytes.size(), std::string(context) + ": length");
  ok &= expect(instruction->repeat == repeat, std::string(context) + ": repeat mode");
  ok &= expect(instruction->operands.size() == 2,
               std::string(context) + ": two implicit data operands");
  if (opcode == Opcode::Movs) {
    ok &= expectDataMemoryOperand(*instruction, 0, Gpr::Rdi, width,
                                  std::string(context) + " destination");
    ok &= expectDataMemoryOperand(*instruction, 1, Gpr::Rsi, width,
                                  std::string(context) + " source");
  } else if (opcode == Opcode::Stos) {
    ok &= expectDataMemoryOperand(*instruction, 0, Gpr::Rdi, width,
                                  std::string(context) + " destination");
    ok &= expectRegisterOperand(*instruction, 1, Gpr::Rax, width, false,
                                std::string(context) + " accumulator");
  } else {
    ok &= expectRegisterOperand(*instruction, 0, Gpr::Rax, width, false,
                                std::string(context) + " accumulator");
    ok &= expectDataMemoryOperand(*instruction, 1, Gpr::Rdi, width,
                                  std::string(context) + " source");
  }
  return ok;
}

bool testStringAndSystemOpcodes() {
  using Repeat = DecodedInstruction::Repeat;
  bool ok = true;
  ok &= expectStringForm({0xa4}, Opcode::Movs, RegisterWidth::Bits8,
                         Repeat::None, "MOVSB");
  ok &= expectStringForm({0x66, 0xa5}, Opcode::Movs, RegisterWidth::Bits16,
                         Repeat::None, "MOVSW");
  ok &= expectStringForm({0xa5}, Opcode::Movs, RegisterWidth::Bits32,
                         Repeat::None, "MOVSD");
  ok &= expectStringForm({0xf3, 0x48, 0xa5}, Opcode::Movs,
                         RegisterWidth::Bits64, Repeat::Rep, "REP MOVSQ");

  ok &= expectStringForm({0xaa}, Opcode::Stos, RegisterWidth::Bits8,
                         Repeat::None, "STOSB");
  ok &= expectStringForm({0x66, 0xab}, Opcode::Stos, RegisterWidth::Bits16,
                         Repeat::None, "STOSW");
  ok &= expectStringForm({0xab}, Opcode::Stos, RegisterWidth::Bits32,
                         Repeat::None, "STOSD");
  ok &= expectStringForm({0xf2, 0x48, 0xab}, Opcode::Stos,
                         RegisterWidth::Bits64, Repeat::Repne, "REPNE STOSQ");

  ok &= expectStringForm({0xae}, Opcode::Scas, RegisterWidth::Bits8,
                         Repeat::None, "SCASB");
  ok &= expectStringForm({0x66, 0xaf}, Opcode::Scas, RegisterWidth::Bits16,
                         Repeat::None, "SCASW");
  ok &= expectStringForm({0xaf}, Opcode::Scas, RegisterWidth::Bits32,
                         Repeat::None, "SCASD");
  ok &= expectStringForm({0xf3, 0x48, 0xaf}, Opcode::Scas,
                         RegisterWidth::Bits64, Repeat::Rep, "REPE SCASQ");
  ok &= expectStringForm({0xf2, 0xae}, Opcode::Scas, RegisterWidth::Bits8,
                         Repeat::Repne, "REPNE SCASB");

  ok &= expectDecoded({0xfa}, Opcode::Cli, 1, FlowKind::Fallthrough, "CLI");
  ok &= expectDecoded({0x0f, 0xa2}, Opcode::Cpuid, 2,
                      FlowKind::Fallthrough, "CPUID");
  ok &= expectDecoded({0x0f, 0x31}, Opcode::Rdtsc, 2,
                      FlowKind::Fallthrough, "RDTSC");
  ok &= expectDecoded({0x0f, 0x01, 0xd0}, Opcode::Xgetbv, 3,
                      FlowKind::Fallthrough, "XGETBV");
  return ok;
}

bool testSse2Opcodes() {
  bool ok = true;

  auto movdqa = decodeSuccessfully({0x66, 0x45, 0x0f, 0x6f, 0xc1},
                                   "MOVDQA xmm8, xmm9");
  if (movdqa) {
    ok &= expect(movdqa->opcode == Opcode::Movdqa, "MOVDQA opcode");
    ok &= expectVectorOperand(*movdqa, 0, 8, "MOVDQA destination");
    ok &= expectVectorOperand(*movdqa, 1, 9, "MOVDQA source");
  } else {
    ok = false;
  }

  auto movdqa_store =
      decodeSuccessfully({0x66, 0x0f, 0x7f, 0x00}, "MOVDQA [rax], xmm0");
  if (movdqa_store) {
    ok &= expectDataMemoryOperand(*movdqa_store, 0, Gpr::Rax,
                                  RegisterWidth::Bits128,
                                  "MOVDQA memory destination");
    ok &= expectVectorOperand(*movdqa_store, 1, 0, "MOVDQA register source");
  } else {
    ok = false;
  }

  auto movq_xmm = decodeSuccessfully({0xf3, 0x0f, 0x7e, 0xc1},
                                     "MOVQ xmm0, xmm1");
  if (movq_xmm) {
    ok &= expectVectorOperand(*movq_xmm, 0, 0, "MOVQ XMM destination");
    ok &= expectVectorOperand(*movq_xmm, 1, 1, "MOVQ XMM source");
  } else {
    ok = false;
  }
  auto movq_load =
      decodeSuccessfully({0xf3, 0x0f, 0x7e, 0x00}, "MOVQ xmm0, [rax]");
  if (movq_load) {
    ok &= expectVectorOperand(*movq_load, 0, 0, "MOVQ load destination");
    ok &= expectDataMemoryOperand(*movq_load, 1, Gpr::Rax,
                                  RegisterWidth::Bits64, "MOVQ load source");
  } else {
    ok = false;
  }
  auto movq_from_gpr =
      decodeSuccessfully({0x66, 0x48, 0x0f, 0x6e, 0xc1}, "MOVQ xmm0, rcx");
  if (movq_from_gpr) {
    ok &= expectVectorOperand(*movq_from_gpr, 0, 0, "MOVQ from GPR destination");
    ok &= expectRegisterOperand(*movq_from_gpr, 1, Gpr::Rcx,
                                RegisterWidth::Bits64, false,
                                "MOVQ from GPR source");
  } else {
    ok = false;
  }
  auto movd_from_gpr =
      decodeSuccessfully({0x66, 0x0f, 0x6e, 0xc1}, "MOVD xmm0, ecx");
  if (movd_from_gpr) {
    ok &= expectVectorOperand(*movd_from_gpr, 0, 0, "MOVD from GPR destination");
    ok &= expectRegisterOperand(*movd_from_gpr, 1, Gpr::Rcx,
                                RegisterWidth::Bits32, false,
                                "MOVD from GPR source");
  } else {
    ok = false;
  }
  auto movd_to_gpr =
      decodeSuccessfully({0x66, 0x0f, 0x7e, 0xc1}, "MOVD ecx, xmm0");
  if (movd_to_gpr) {
    ok &= expectRegisterOperand(*movd_to_gpr, 0, Gpr::Rcx,
                                RegisterWidth::Bits32, false,
                                "MOVD to GPR destination");
    ok &= expectVectorOperand(*movd_to_gpr, 1, 0, "MOVD to GPR source");
  } else {
    ok = false;
  }
  auto movq_to_gpr =
      decodeSuccessfully({0x66, 0x48, 0x0f, 0x7e, 0xc1}, "MOVQ rcx, xmm0");
  if (movq_to_gpr) {
    ok &= expectRegisterOperand(*movq_to_gpr, 0, Gpr::Rcx,
                                RegisterWidth::Bits64, false,
                                "MOVQ to GPR destination");
    ok &= expectVectorOperand(*movq_to_gpr, 1, 0, "MOVQ to GPR source");
  } else {
    ok = false;
  }
  auto movq_store =
      decodeSuccessfully({0x66, 0x0f, 0xd6, 0xc1}, "MOVQ xmm1, xmm0");
  if (movq_store) {
    ok &= expectVectorOperand(*movq_store, 0, 1, "MOVQ store destination");
    ok &= expectVectorOperand(*movq_store, 1, 0, "MOVQ store source");
  } else {
    ok = false;
  }

  ok &= expectDecoded({0x66, 0x0f, 0x6c, 0xc1}, Opcode::Punpcklqdq, 4,
                      FlowKind::Fallthrough, "PUNPCKLQDQ xmm0, xmm1");
  ok &= expectDecoded({0x66, 0x0f, 0xdb, 0xc1}, Opcode::Pand, 4,
                      FlowKind::Fallthrough, "PAND xmm0, xmm1");
  ok &= expectDecoded({0x66, 0x0f, 0xeb, 0xc1}, Opcode::Por, 4,
                      FlowKind::Fallthrough, "POR xmm0, xmm1");
  ok &= expectDecoded({0x66, 0x0f, 0xef, 0xc1}, Opcode::Pxor, 4,
                      FlowKind::Fallthrough, "PXOR xmm0, xmm1");

  struct Form {
    std::vector<std::uint8_t> bytes;
    Opcode opcode;
    const char* name;
  };
  for (const Form& form : std::vector<Form>{
           {{0x0f, 0x10, 0xc1}, Opcode::Movups, "MOVUPS xmm0, xmm1"},
           {{0x0f, 0x28, 0xc1}, Opcode::Movaps, "MOVAPS xmm0, xmm1"},
           {{0xf3, 0x0f, 0x6f, 0xc1}, Opcode::Movdqu, "MOVDQU xmm0, xmm1"},
           {{0x66, 0x0f, 0xfc, 0xc1}, Opcode::Paddb, "PADDB xmm0, xmm1"},
           {{0x66, 0x0f, 0xfe, 0xc1}, Opcode::Paddd, "PADDD xmm0, xmm1"},
           {{0x66, 0x0f, 0xd4, 0xc1}, Opcode::Paddq, "PADDQ xmm0, xmm1"},
           {{0x66, 0x0f, 0xfa, 0xc1}, Opcode::Psubd, "PSUBD xmm0, xmm1"},
           {{0x66, 0x0f, 0xfb, 0xc1}, Opcode::Psubq, "PSUBQ xmm0, xmm1"},
           {{0x66, 0x0f, 0xf4, 0xc1}, Opcode::Pmuludq, "PMULUDQ xmm0, xmm1"},
           {{0x66, 0x0f, 0x66, 0xc1}, Opcode::Pcmpgtd, "PCMPGTD xmm0, xmm1"},
           {{0x66, 0x0f, 0x60, 0xc1}, Opcode::Punpcklbw, "PUNPCKLBW xmm0, xmm1"},
           {{0x66, 0x0f, 0x61, 0xc1}, Opcode::Punpcklwd, "PUNPCKLWD xmm0, xmm1"},
           {{0x66, 0x0f, 0x62, 0xc1}, Opcode::Punpckldq, "PUNPCKLDQ xmm0, xmm1"},
           {{0xf2, 0x0f, 0x58, 0xc1}, Opcode::Addsd, "ADDSD xmm0, xmm1"},
           {{0xf3, 0x0f, 0x58, 0xc1}, Opcode::Addss, "ADDSS xmm0, xmm1"},
           {{0xf2, 0x0f, 0x5c, 0xc1}, Opcode::Subsd, "SUBSD xmm0, xmm1"},
           {{0xf3, 0x0f, 0x5c, 0xc1}, Opcode::Subss, "SUBSS xmm0, xmm1"},
           {{0xf2, 0x0f, 0x59, 0xc1}, Opcode::Mulsd, "MULSD xmm0, xmm1"},
           {{0xf3, 0x0f, 0x59, 0xc1}, Opcode::Mulss, "MULSS xmm0, xmm1"}}) {
    auto instruction = decodeSuccessfully(form.bytes, form.name);
    if (!instruction) {
      ok = false;
      continue;
    }
    ok &= expect(instruction->opcode == form.opcode, std::string(form.name) + ": opcode");
    ok &= expect(instruction->length == form.bytes.size(), std::string(form.name) + ": length");
    ok &= expectVectorOperand(*instruction, 0, 0, form.name);
    ok &= expectVectorOperand(*instruction, 1, 1, form.name);
  }

  auto paddb_memory = decodeSuccessfully({0x66, 0x0f, 0xfc, 0x08}, "PADDB xmm1, [rax]");
  if (paddb_memory) {
    ok &= expect(paddb_memory->opcode == Opcode::Paddb, "PADDB memory opcode");
    ok &= expectVectorOperand(*paddb_memory, 0, 1, "PADDB destination");
    ok &= expectDataMemoryOperand(*paddb_memory, 1, Gpr::Rax, RegisterWidth::Bits128,
                                  "PADDB source");
  } else {
    ok = false;
  }

  // Store forms write ModRM.rm from ModRM.reg.
  for (const Form& form : std::vector<Form>{
           {{0x0f, 0x11, 0x08}, Opcode::Movups, "MOVUPS [rax], xmm1"},
           {{0x0f, 0x29, 0x08}, Opcode::Movaps, "MOVAPS [rax], xmm1"},
           {{0xf3, 0x0f, 0x7f, 0x08}, Opcode::Movdqu, "MOVDQU [rax], xmm1"}}) {
    auto store = decodeSuccessfully(form.bytes, form.name);
    if (!store) {
      ok = false;
      continue;
    }
    ok &= expect(store->opcode == form.opcode, std::string(form.name) + ": opcode");
    ok &= expectDataMemoryOperand(*store, 0, Gpr::Rax, RegisterWidth::Bits128, form.name);
    ok &= expectVectorOperand(*store, 1, 1, form.name);
  }

  for (const Form& form : std::vector<Form>{
           {{0x66, 0x0f, 0x70, 0xca, 0x1b}, Opcode::Pshufd, "PSHUFD xmm1, xmm2, 0x1b"},
           {{0xf2, 0x0f, 0x70, 0xca, 0x1b}, Opcode::Pshuflw, "PSHUFLW xmm1, xmm2, 0x1b"}}) {
    auto shuffle = decodeSuccessfully(form.bytes, form.name);
    if (!shuffle) {
      ok = false;
      continue;
    }
    ok &= expect(shuffle->opcode == form.opcode && shuffle->length == 5 &&
                     shuffle->operands.size() == 3,
                 std::string(form.name) + ": opcode, length, operand count");
    ok &= expectVectorOperand(*shuffle, 0, 1, form.name);
    ok &= expectVectorOperand(*shuffle, 1, 2, form.name);
    const auto* order = shuffle->operands.size() == 3
                            ? std::get_if<ImmediateOperand>(&shuffle->operands[2])
                            : nullptr;
    ok &= expect(order != nullptr && order->value == 0x1b && order->encoded_bits == 8 &&
                     !order->sign_extended,
                 std::string(form.name) + ": imm8 order");
  }

  // Scalar sources read only their lane width from memory.
  auto addsd_memory = decodeSuccessfully({0xf2, 0x0f, 0x58, 0x00}, "ADDSD xmm0, [rax]");
  ok &= addsd_memory &&
        expectDataMemoryOperand(*addsd_memory, 1, Gpr::Rax, RegisterWidth::Bits64,
                                "ADDSD m64 source");
  auto mulsd_memory = decodeSuccessfully({0xf2, 0x0f, 0x59, 0x00}, "MULSD xmm0, [rax]");
  ok &= mulsd_memory &&
        expectDataMemoryOperand(*mulsd_memory, 1, Gpr::Rax, RegisterWidth::Bits64,
                                "MULSD m64 source");
  auto mulss_memory = decodeSuccessfully({0xf3, 0x0f, 0x59, 0x00}, "MULSS xmm0, [rax]");
  ok &= mulss_memory &&
        expectDataMemoryOperand(*mulss_memory, 1, Gpr::Rax, RegisterWidth::Bits32,
                                "MULSS m32 source");
  for (const auto& [bytes, opcode, width, name] :
       std::vector<std::tuple<std::vector<std::uint8_t>, Opcode, RegisterWidth, const char*>>{
           {{0xf2, 0x0f, 0x2c, 0xc1}, Opcode::Cvttsd2si, RegisterWidth::Bits32, "CVTTSD2SI"},
           {{0xf2, 0x48, 0x0f, 0x2c, 0xc1}, Opcode::Cvttsd2si, RegisterWidth::Bits64,
            "CVTTSD2SI"},
           {{0xf3, 0x0f, 0x2c, 0xc1}, Opcode::Cvttss2si, RegisterWidth::Bits32, "CVTTSS2SI"},
           {{0xf3, 0x48, 0x0f, 0x2c, 0xc1}, Opcode::Cvttss2si, RegisterWidth::Bits64,
            "CVTTSS2SI"}}) {
    auto convert = decodeSuccessfully(bytes, name);
    if (!convert) {
      ok = false;
      continue;
    }
    const auto* destination = convert->operands.empty()
                                  ? nullptr
                                  : std::get_if<RegisterOperand>(&convert->operands[0]);
    ok &= expect(convert->opcode == opcode && destination != nullptr &&
                     destination->reg == Gpr::Rax && destination->width == width,
                 std::string(name) + " GPR destination width");
    ok &= expectVectorOperand(*convert, 1, 1, std::string(name) + " source");
  }
  auto cvttss_memory = decodeSuccessfully({0xf3, 0x0f, 0x2c, 0x00},
                                         "CVTTSS2SI eax, [rax]");
  ok &= cvttss_memory && cvttss_memory->opcode == Opcode::Cvttss2si &&
        expectDataMemoryOperand(*cvttss_memory, 1, Gpr::Rax, RegisterWidth::Bits32,
                                "CVTTSS2SI m32 source");
  auto cvttss_memory_wide = decodeSuccessfully({0xf3, 0x48, 0x0f, 0x2c, 0x00},
                                              "CVTTSS2SI rax, [rax]");
  ok &= cvttss_memory_wide && cvttss_memory_wide->opcode == Opcode::Cvttss2si &&
        expectDataMemoryOperand(*cvttss_memory_wide, 1, Gpr::Rax, RegisterWidth::Bits32,
                                "CVTTSS2SI r64 m32 source");

  // Neighbouring encodings stay unsupported.
  ok &= expectDecodeFailure({0xf2, 0x0f, 0x2d, 0xc1}, DiagnosticCode::DecodeUnsupportedPrefix,
                            "CVTSD2SI (rounding, not truncating)");
  ok &= expectDecodeFailure({0x66, 0xf3, 0x0f, 0x2c, 0xc1},
                            DiagnosticCode::DecodeUnsupportedPrefix,
                            "CVTTSS2SI with operand-size prefix");
  ok &= expectDecodeFailure({0x0f, 0x2c, 0xc1}, DiagnosticCode::DecodeUnsupportedOpcode,
                            "CVTTPS2PI is not CVTTSS2SI");
  ok &= expectDecoded({0xf2, 0x0f, 0x10, 0xc1}, Opcode::Movsd, 4,
                      FlowKind::Fallthrough, "MOVSD");
  ok &= expectDecoded({0x66, 0x0f, 0x28, 0xc1}, Opcode::Movaps, 4,
                      FlowKind::Fallthrough, "MOVAPD");
  ok &= expectDecodeFailure({0xf3, 0x0f, 0x70, 0xc1, 0x00},
                            DiagnosticCode::DecodeUnsupportedPrefix, "PSHUFHW");
  return ok;
}

bool testBmiOpcodes() {
  bool ok = true;
  auto andn = decodeSuccessfully({0xc4, 0xe2, 0x70, 0xf2, 0xc2},
                                 "ANDN eax, ecx, edx");
  if (andn) {
    ok &= expect(andn->opcode == Opcode::Andn, "ANDN opcode");
    ok &= expectRegisterOperand(*andn, 0, Gpr::Rax, RegisterWidth::Bits32,
                                false, "ANDN destination");
    ok &= expectRegisterOperand(*andn, 1, Gpr::Rcx, RegisterWidth::Bits32,
                                false, "ANDN first source");
    ok &= expectRegisterOperand(*andn, 2, Gpr::Rdx, RegisterWidth::Bits32,
                                false, "ANDN second source");
  } else {
    ok = false;
  }

  auto bextr = decodeSuccessfully({0xc4, 0xe2, 0x70, 0xf7, 0xc2},
                                  "BEXTR eax, edx, ecx");
  if (bextr) {
    ok &= expect(bextr->opcode == Opcode::Bextr, "BEXTR opcode");
    ok &= expectRegisterOperand(*bextr, 1, Gpr::Rdx, RegisterWidth::Bits32,
                                false, "BEXTR source");
    ok &= expectRegisterOperand(*bextr, 2, Gpr::Rcx, RegisterWidth::Bits32,
                                false, "BEXTR control");
  } else {
    ok = false;
  }

  auto bzhi = decodeSuccessfully({0xc4, 0xe2, 0x70, 0xf5, 0xc2},
                                 "BZHI eax, edx, ecx");
  if (bzhi) {
    ok &= expect(bzhi->opcode == Opcode::Bzhi, "BZHI opcode");
    ok &= expectRegisterOperand(*bzhi, 1, Gpr::Rdx, RegisterWidth::Bits32,
                                false, "BZHI source");
    ok &= expectRegisterOperand(*bzhi, 2, Gpr::Rcx, RegisterWidth::Bits32,
                                false, "BZHI index");
  } else {
    ok = false;
  }

  ok &= expectDecoded({0xc4, 0xe2, 0x72, 0xf5, 0xc2}, Opcode::Pext, 5,
                      FlowKind::Fallthrough, "PEXT eax, ecx, edx");
  ok &= expectDecoded({0xc4, 0xe2, 0x73, 0xf5, 0xc2}, Opcode::Pdep, 5,
                      FlowKind::Fallthrough, "PDEP eax, ecx, edx");
  ok &= expectDecoded({0xc4, 0xe2, 0x78, 0xf3, 0xc9}, Opcode::Blsr, 5,
                      FlowKind::Fallthrough, "BLSR eax, ecx");
  ok &= expectDecoded({0xc4, 0xe2, 0x78, 0xf3, 0xd1}, Opcode::Blsmsk, 5,
                      FlowKind::Fallthrough, "BLSMSK eax, ecx");
  ok &= expectDecoded({0xc4, 0xe2, 0x78, 0xf3, 0xd9}, Opcode::Blsi, 5,
                      FlowKind::Fallthrough, "BLSI eax, ecx");

  auto andn64 = decodeSuccessfully({0xc4, 0x42, 0xb0, 0xf2, 0xc2},
                                   "ANDN r8, r9, r10");
  if (andn64) {
    ok &= expectRegisterOperand(*andn64, 0, Gpr::R8, RegisterWidth::Bits64,
                                false, "ANDN64 destination");
    ok &= expectRegisterOperand(*andn64, 1, Gpr::R9, RegisterWidth::Bits64,
                                false, "ANDN64 first source");
    ok &= expectRegisterOperand(*andn64, 2, Gpr::R10, RegisterWidth::Bits64,
                                false, "ANDN64 second source");
  } else {
    ok = false;
  }

  auto andn_memory =
      decodeSuccessfully({0xc4, 0xe2, 0x70, 0xf2, 0x00},
                         "ANDN eax, ecx, [rax]");
  if (andn_memory) {
    ok &= expectDataMemoryOperand(*andn_memory, 2, Gpr::Rax,
                                  RegisterWidth::Bits32,
                                  "ANDN memory source");
  } else {
    ok = false;
  }
  return ok;
}

bool testExtendedScalarForms() {
  bool ok = true;
  auto push_register = decodeSuccessfully({0x66, 0x50}, "PUSH ax");
  if (push_register) {
    ok &= expectRegisterOperand(*push_register, 0, Gpr::Rax,
                                RegisterWidth::Bits16, false,
                                "PUSH ax operand");
  } else {
    ok = false;
  }
  auto pop_register = decodeSuccessfully({0x66, 0x59}, "POP cx");
  if (pop_register) {
    ok &= expectRegisterOperand(*pop_register, 0, Gpr::Rcx,
                                RegisterWidth::Bits16, false,
                                "POP cx operand");
  } else {
    ok = false;
  }
  auto push_immediate =
      decodeSuccessfully({0x66, 0x68, 0x34, 0x12}, "PUSH imm16");
  if (push_immediate) {
    ok &= expectImmediateOperand(*push_immediate, 0, 0x1234, 16, false,
                                 "PUSH imm16 operand");
  } else {
    ok = false;
  }
  auto push_immediate8 =
      decodeSuccessfully({0x66, 0x6a, 0xff}, "PUSH imm8 to word");
  if (push_immediate8) {
    ok &= expectImmediateOperand(*push_immediate8, 0, 0xffff, 8, true,
                                 "PUSH imm8 word operand");
  } else {
    ok = false;
  }

  auto xchg16 = decodeSuccessfully({0x66, 0x87, 0xc8}, "XCHG ax, cx");
  if (xchg16) {
    ok &= expectRegisterOperand(*xchg16, 0, Gpr::Rax,
                                RegisterWidth::Bits16, false,
                                "XCHG16 first operand");
    ok &= expectRegisterOperand(*xchg16, 1, Gpr::Rcx,
                                RegisterWidth::Bits16, false,
                                "XCHG16 second operand");
  } else {
    ok = false;
  }
  auto xchg16_accumulator =
      decodeSuccessfully({0x66, 0x90}, "XCHG ax, ax");
  if (xchg16_accumulator) {
    ok &= expectRegisterOperand(*xchg16_accumulator, 0, Gpr::Rax,
                                RegisterWidth::Bits16, false,
                                "XCHG AX first operand");
    ok &= expectRegisterOperand(*xchg16_accumulator, 1, Gpr::Rax,
                                RegisterWidth::Bits16, false,
                                "XCHG AX second operand");
  } else {
    ok = false;
  }


  ok &= expectDecoded({0xf6, 0xe0}, Opcode::Mul, 2, FlowKind::Fallthrough,
                      "MUL al");
  ok &= expectDecoded({0xf6, 0xe9}, Opcode::ImulWide, 2, FlowKind::Fallthrough,
                      "IMUL cl");
  ok &= expectDecoded({0xf6, 0xf2}, Opcode::Div, 2, FlowKind::Fallthrough,
                      "DIV dl");
  ok &= expectDecoded({0xf6, 0xfb}, Opcode::Idiv, 2, FlowKind::Fallthrough,
                      "IDIV bl");

  auto lea16 = decodeSuccessfully({0x66, 0x8d, 0x00}, "LEA ax, [rax]");
  if (lea16) {
    ok &= expectRegisterOperand(*lea16, 0, Gpr::Rax,
                                RegisterWidth::Bits16, false,
                                "LEA16 destination");
    ok &= expectDataMemoryOperand(*lea16, 1, Gpr::Rax,
                                  RegisterWidth::Bits16, "LEA16 source");
  } else {
    ok = false;
  }
  return ok;
}

bool testScalarOpcodeCoverage() {
  bool ok = true;
  ok &= expectDecoded({0x0f, 0xb6, 0xc1}, Opcode::Movzx, 3, FlowKind::Fallthrough,
                      "MOVZX eax, cl");
  ok &= expectDecoded({0x0f, 0xbe, 0xc1}, Opcode::Movsx, 3, FlowKind::Fallthrough,
                      "MOVSX eax, cl");
  ok &= expectDecoded({0xf3, 0x0f, 0xb8, 0xc1}, Opcode::Popcnt, 4,
                      FlowKind::Fallthrough, "POPCNT eax, ecx");
  ok &= expectDecoded({0xf3, 0x0f, 0xbd, 0xc1}, Opcode::Lzcnt, 4,
                      FlowKind::Fallthrough, "LZCNT eax, ecx");
  ok &= expectDecoded({0xf3, 0x0f, 0xbc, 0xc1}, Opcode::Tzcnt, 4,
                      FlowKind::Fallthrough, "TZCNT eax, ecx");
  ok &= expectDecoded({0x0f, 0xbc, 0xc1}, Opcode::Bsf, 3, FlowKind::Fallthrough,
                      "BSF eax, ecx");
  ok &= expectDecoded({0x0f, 0xbd, 0xc1}, Opcode::Bsr, 3, FlowKind::Fallthrough,
                      "BSR eax, ecx");
  ok &= expectDecoded({0x0f, 0xa4, 0xc8, 0x04}, Opcode::Shld, 4,
                      FlowKind::Fallthrough, "SHLD eax, ecx, 4");
  ok &= expectDecoded({0x0f, 0xad, 0xc8}, Opcode::Shrd, 3, FlowKind::Fallthrough,
                      "SHRD eax, ecx, cl");
  ok &= expectDecoded({0x0f, 0xa3, 0xc8}, Opcode::Bt, 3, FlowKind::Fallthrough,
                      "BT eax, ecx");
  ok &= expectDecoded({0x0f, 0xb3, 0xc8}, Opcode::Btr, 3, FlowKind::Fallthrough,
                      "BTR eax, ecx");
  ok &= expectDecoded({0x0f, 0xab, 0xc8}, Opcode::Bts, 3, FlowKind::Fallthrough,
                      "BTS eax, ecx");
  ok &= expectDecoded({0x0f, 0xbb, 0xc8}, Opcode::Btc, 3, FlowKind::Fallthrough,
                      "BTC eax, ecx");
  ok &= expectDecoded({0x0f, 0xba, 0xe0, 0x01}, Opcode::Bt, 4,
                      FlowKind::Fallthrough, "BT eax, imm8");
  ok &= expectDecoded({0x0f, 0xba, 0xe8, 0x01}, Opcode::Bts, 4,
                      FlowKind::Fallthrough, "BTS eax, imm8");
  ok &= expectDecoded({0x0f, 0xba, 0xf0, 0x01}, Opcode::Btr, 4,
                      FlowKind::Fallthrough, "BTR eax, imm8");
  ok &= expectDecoded({0x0f, 0xba, 0xf8, 0x01}, Opcode::Btc, 4,
                      FlowKind::Fallthrough, "BTC eax, imm8");
  ok &= expectDecoded({0x0f, 0xc1, 0xc8}, Opcode::Xadd, 3, FlowKind::Fallthrough,
                      "XADD eax, ecx");
  ok &= expectDecoded({0x0f, 0xb1, 0xc8}, Opcode::Cmpxchg, 3,
                      FlowKind::Fallthrough, "CMPXCHG eax, ecx");
  for (std::uint8_t condition = 0; condition < 16; ++condition) {
    const auto opcode =
        static_cast<Opcode>(static_cast<std::uint8_t>(Opcode::SetO) + condition);
    ok &= expectDecoded({0x0f, static_cast<std::uint8_t>(0x90 + condition), 0xc0},
                        opcode, 3, FlowKind::Fallthrough, "SETcc al");
  }
  ok &= expectDecoded({0x9f}, Opcode::Lahf, 1, FlowKind::Fallthrough, "LAHF");
  ok &= expectDecoded({0x9e}, Opcode::Sahf, 1, FlowKind::Fallthrough, "SAHF");
  ok &= expectDecoded({0xfd}, Opcode::Std, 1, FlowKind::Fallthrough, "STD");
  ok &= expectDecoded({0xfc}, Opcode::Cld, 1, FlowKind::Fallthrough, "CLD");
  ok &= expectDecoded({0x9c}, Opcode::Pushfq, 1, FlowKind::Fallthrough, "PUSHFQ");
  ok &= expectDecoded({0x9d}, Opcode::Popfq, 1, FlowKind::Fallthrough, "POPFQ");
  ok &= expectDecoded({0xf3, 0x90}, Opcode::Pause, 2, FlowKind::Fallthrough, "PAUSE");
  return ok;
}

bool testScalarOperandWidths() {
  bool ok = true;

  auto movzx_ah = decodeSuccessfully({0x0f, 0xb6, 0xc4}, "MOVZX eax, ah");
  if (movzx_ah) {
    ok &= expectRegisterOperand(*movzx_ah, 0, Gpr::Rax, RegisterWidth::Bits32, false,
                                "MOVZX eax, ah destination");
    ok &= expectRegisterOperand(*movzx_ah, 1, Gpr::Rax, RegisterWidth::Bits8, true,
                                "MOVZX eax, ah source");
  } else {
    ok = false;
  }

  auto movzx_spl = decodeSuccessfully({0x40, 0x0f, 0xb6, 0xc4}, "MOVZX eax, spl");
  if (movzx_spl) {
    ok &= expectRegisterOperand(*movzx_spl, 1, Gpr::Rsp, RegisterWidth::Bits8, false,
                                "REX changes byte code 4 to SPL");
  } else {
    ok = false;
  }

  auto movsx16 = decodeSuccessfully({0x66, 0x0f, 0xbe, 0xc4}, "MOVSX ax, ah");
  if (movsx16) {
    ok &= expectRegisterOperand(*movsx16, 0, Gpr::Rax, RegisterWidth::Bits16, false,
                                "MOVSX ax destination");
    ok &= expectRegisterOperand(*movsx16, 1, Gpr::Rax, RegisterWidth::Bits8, true,
                                "MOVSX ah source");
  } else {
    ok = false;
  }

  auto movsx64 = decodeSuccessfully({0x48, 0x0f, 0xbf, 0xc1}, "MOVSX rax, cx");
  if (movsx64) {
    ok &= expectRegisterOperand(*movsx64, 0, Gpr::Rax, RegisterWidth::Bits64, false,
                                "MOVSX r64 destination");
    ok &= expectRegisterOperand(*movsx64, 1, Gpr::Rcx, RegisterWidth::Bits16, false,
                                "MOVSX word source");
  } else {
    ok = false;
  }

  auto popcnt16 =
      decodeSuccessfully({0xf3, 0x66, 0x0f, 0xb8, 0xc1}, "POPCNT ax, cx");
  if (popcnt16) {
    ok &= expectRegisterOperand(*popcnt16, 0, Gpr::Rax, RegisterWidth::Bits16, false,
                                "POPCNT word destination");
    ok &= expectRegisterOperand(*popcnt16, 1, Gpr::Rcx, RegisterWidth::Bits16, false,
                                "POPCNT word source");
  } else {
    ok = false;
  }

  auto lzcnt64 =
      decodeSuccessfully({0xf3, 0x48, 0x0f, 0xbd, 0xc1}, "LZCNT rax, rcx");
  if (lzcnt64) {
    ok &= expectRegisterOperand(*lzcnt64, 0, Gpr::Rax, RegisterWidth::Bits64, false,
                                "LZCNT qword destination");
    ok &= expectRegisterOperand(*lzcnt64, 1, Gpr::Rcx, RegisterWidth::Bits64, false,
                                "LZCNT qword source");
  } else {
    ok = false;
  }

  auto shld16 =
      decodeSuccessfully({0x66, 0x0f, 0xa4, 0xc8, 0x04}, "SHLD ax, cx, 4");
  if (shld16) {
    ok &= expectRegisterOperand(*shld16, 0, Gpr::Rax, RegisterWidth::Bits16, false,
                                "SHLD word destination");
    ok &= expectRegisterOperand(*shld16, 1, Gpr::Rcx, RegisterWidth::Bits16, false,
                                "SHLD word source");
    ok &= expectImmediateOperand(*shld16, 2, 4, 8, false, "SHLD immediate count");
  } else {
    ok = false;
  }

  auto shrd64 =
      decodeSuccessfully({0x48, 0x0f, 0xad, 0xc8}, "SHRD rax, rcx, cl");
  if (shrd64) {
    ok &= expectRegisterOperand(*shrd64, 0, Gpr::Rax, RegisterWidth::Bits64, false,
                                "SHRD qword destination");
    ok &= expectRegisterOperand(*shrd64, 1, Gpr::Rcx, RegisterWidth::Bits64, false,
                                "SHRD qword source");
    ok &= expectRegisterOperand(*shrd64, 2, Gpr::Rcx, RegisterWidth::Bits8, false,
                                "SHRD CL count");
  } else {
    ok = false;
  }

  auto btr64 =
      decodeSuccessfully({0x48, 0x0f, 0xba, 0xf0, 0x3f}, "BTR rax, 63");
  if (btr64) {
    ok &= expectRegisterOperand(*btr64, 0, Gpr::Rax, RegisterWidth::Bits64, false,
                                "BTR qword destination");
    ok &= expectImmediateOperand(*btr64, 1, 63, 8, false, "BTR immediate index");
  } else {
    ok = false;
  }

  auto xadd_ah = decodeSuccessfully({0x0f, 0xc0, 0xcc}, "XADD ah, cl");
  if (xadd_ah) {
    ok &= expectRegisterOperand(*xadd_ah, 0, Gpr::Rax, RegisterWidth::Bits8, true,
                                "XADD AH destination");
    ok &= expectRegisterOperand(*xadd_ah, 1, Gpr::Rcx, RegisterWidth::Bits8, false,
                                "XADD CL source");
  } else {
    ok = false;
  }

  auto xadd_spl = decodeSuccessfully({0x40, 0x0f, 0xc0, 0xcc}, "XADD spl, cl");
  if (xadd_spl) {
    ok &= expectRegisterOperand(*xadd_spl, 0, Gpr::Rsp, RegisterWidth::Bits8, false,
                                "REX changes XADD byte code 4 to SPL");
  } else {
    ok = false;
  }

  auto sete_ah = decodeSuccessfully({0x0f, 0x94, 0xc4}, "SETE ah");
  if (sete_ah) {
    ok &= expectRegisterOperand(*sete_ah, 0, Gpr::Rax, RegisterWidth::Bits8, true,
                                "SETE AH destination");
  } else {
    ok = false;
  }
  auto sete_spl = decodeSuccessfully({0x40, 0x0f, 0x94, 0xc4}, "SETE spl");
  if (sete_spl) {
    ok &= expectRegisterOperand(*sete_spl, 0, Gpr::Rsp, RegisterWidth::Bits8, false,
                                "REX changes SETE byte code 4 to SPL");
  } else {
    ok = false;
  }
  return ok;
}

bool testNarrowIntegerForms() {
  bool ok = true;

  auto mov16 = decodeSuccessfully({0x66, 0x89, 0xd8}, "MOV ax, bx");
  if (mov16) {
    ok &= expectRegisterOperand(*mov16, 0, Gpr::Rax, RegisterWidth::Bits16, false,
                                "MOV word destination");
    ok &= expectRegisterOperand(*mov16, 1, Gpr::Rbx, RegisterWidth::Bits16, false,
                                "MOV word source");
  } else {
    ok = false;
  }

  auto mov8 = decodeSuccessfully({0x88, 0xe0}, "MOV al, ah");
  if (mov8) {
    ok &= expectRegisterOperand(*mov8, 0, Gpr::Rax, RegisterWidth::Bits8, false,
                                "MOV AL destination");
    ok &= expectRegisterOperand(*mov8, 1, Gpr::Rax, RegisterWidth::Bits8, true,
                                "MOV AH source");
  } else {
    ok = false;
  }

  auto mov_spl = decodeSuccessfully({0x40, 0xb4, 0x7f}, "MOV spl, 127");
  if (mov_spl) {
    ok &= expectRegisterOperand(*mov_spl, 0, Gpr::Rsp, RegisterWidth::Bits8, false,
                                "MOV SPL immediate destination");
    ok &= expectImmediateOperand(*mov_spl, 1, 0x7f, 8, false,
                                 "MOV SPL immediate");
  } else {
    ok = false;
  }

  auto add16 =
      decodeSuccessfully({0x66, 0x81, 0xc0, 0x34, 0x12}, "ADD ax, 0x1234");
  if (add16) {
    ok &= expectRegisterOperand(*add16, 0, Gpr::Rax, RegisterWidth::Bits16, false,
                                "ADD word destination");
    ok &= expectImmediateOperand(*add16, 1, 0x1234, 16, false,
                                 "ADD word immediate");
  } else {
    ok = false;
  }

  auto add8 = decodeSuccessfully({0x00, 0xe0}, "ADD al, ah");
  if (add8) {
    ok &= expectRegisterOperand(*add8, 0, Gpr::Rax, RegisterWidth::Bits8, false,
                                "ADD AL destination");
    ok &= expectRegisterOperand(*add8, 1, Gpr::Rax, RegisterWidth::Bits8, true,
                                "ADD AH source");
  } else {
    ok = false;
  }

  auto neg16 = decodeSuccessfully({0x66, 0xf7, 0xd8}, "NEG ax");
  if (neg16) {
    ok &= expectRegisterOperand(*neg16, 0, Gpr::Rax, RegisterWidth::Bits16, false,
                                "NEG word operand");
  } else {
    ok = false;
  }
  auto not_ah = decodeSuccessfully({0xf6, 0xd4}, "NOT ah");
  if (not_ah) {
    ok &= expectRegisterOperand(*not_ah, 0, Gpr::Rax, RegisterWidth::Bits8, true,
                                "NOT AH operand");
  } else {
    ok = false;
  }
  auto inc_ah = decodeSuccessfully({0xfe, 0xc4}, "INC ah");
  if (inc_ah) {
    ok &= expectRegisterOperand(*inc_ah, 0, Gpr::Rax, RegisterWidth::Bits8, true,
                                "INC AH operand");
  } else {
    ok = false;
  }
  ok &= expectDecoded({0xd0, 0xe0}, Opcode::Shl, 2, FlowKind::Fallthrough,
                      "SHL al, 1");
  ok &= expectDecoded({0xd2, 0xc4}, Opcode::Rol, 2, FlowKind::Fallthrough,
                      "ROL ah, cl");
  ok &= expectDecoded({0x66, 0xd1, 0xe0}, Opcode::Shl, 3, FlowKind::Fallthrough,
                      "SHL ax, 1");

  auto cbw = decodeSuccessfully({0x66, 0x98}, "CBW");
  if (cbw) {
    ok &= expect(cbw->opcode == Opcode::Cdqe, "CBW uses accumulator sign-extension opcode");
    ok &= expectRegisterOperand(*cbw, 0, Gpr::Rax, RegisterWidth::Bits16, false,
                                "CBW operand width");
  } else {
    ok = false;
  }
  auto cwd = decodeSuccessfully({0x66, 0x99}, "CWD");
  if (cwd) {
    ok &= expect(cwd->opcode == Opcode::Cqo, "CWD uses double-width sign-extension opcode");
    ok &= expectRegisterOperand(*cwd, 0, Gpr::Rax, RegisterWidth::Bits16, false,
                                "CWD operand width");
  } else {
    ok = false;
  }
  return ok;
}

bool testNarrowShiftCounts() {
  bool ok = true;
  const std::vector<std::tuple<std::vector<std::uint8_t>, Opcode, Gpr,
                               RegisterWidth, std::string_view>> dynamic_cases = {
      {{0xd2, 0xe0}, Opcode::Shl, Gpr::Rax, RegisterWidth::Bits8, "SHL al, cl"},
      {{0xd2, 0xe8}, Opcode::Shr, Gpr::Rax, RegisterWidth::Bits8, "SHR al, cl"},
      {{0xd2, 0xf8}, Opcode::Sar, Gpr::Rax, RegisterWidth::Bits8, "SAR al, cl"},
      {{0x66, 0xd3, 0xe0}, Opcode::Shl, Gpr::Rax, RegisterWidth::Bits16, "SHL ax, cl"},
      {{0x66, 0xd3, 0xe8}, Opcode::Shr, Gpr::Rax, RegisterWidth::Bits16, "SHR ax, cl"},
      {{0x66, 0xd3, 0xf8}, Opcode::Sar, Gpr::Rax, RegisterWidth::Bits16, "SAR ax, cl"},
      {{0x66, 0xd3, 0xf7}, Opcode::Shl, Gpr::Rdi, RegisterWidth::Bits16, "SAL di, cl"},
      {{0x41, 0xd2, 0xe8}, Opcode::Shr, Gpr::R8, RegisterWidth::Bits8, "SHR r8b, cl"},
  };
  for (const auto& [bytes, opcode, destination, width, context] : dynamic_cases) {
    auto instruction = decodeSuccessfully(bytes, context);
    if (!instruction) {
      ok = false;
      continue;
    }
    ok &= expect(instruction->opcode == opcode && instruction->length == bytes.size() &&
                     instruction->flow == FlowKind::Fallthrough &&
                     instruction->operands.size() == 2,
                 std::string(context) + ": opcode, length and operand count");
    ok &= expectRegisterOperand(*instruction, 0, destination, width, false, context);
    ok &= expectRegisterOperand(*instruction, 1, Gpr::Rcx, RegisterWidth::Bits8, false,
                                "narrow shift CL count");
  }

  const std::vector<std::tuple<Opcode, std::uint8_t>> shifts = {
      {Opcode::Shl, 0xe0}, {Opcode::Shr, 0xe8}, {Opcode::Sar, 0xf8},
  };
  for (const auto width : {RegisterWidth::Bits8, RegisterWidth::Bits16}) {
    for (const auto& [opcode, modrm] : shifts) {
      for (const std::uint8_t count : {0, 1, 7, 8, 15, 16, 17, 31, 32, 255}) {
        std::vector<std::uint8_t> bytes;
        if (width == RegisterWidth::Bits16) {
          bytes.push_back(0x66);
        }
        bytes.insert(bytes.end(),
                     {static_cast<std::uint8_t>(width == RegisterWidth::Bits8 ? 0xc0 : 0xc1),
                      modrm, count});
        auto instruction = decodeSuccessfully(bytes, "narrow immediate shift");
        if (!instruction) {
          ok = false;
          continue;
        }
        ok &= expect(instruction->opcode == opcode && instruction->length == bytes.size() &&
                         instruction->flow == FlowKind::Fallthrough &&
                         instruction->operands.size() == 2,
                     "narrow immediate shift preserves opcode, length and operand count");
        ok &= expectRegisterOperand(*instruction, 0, Gpr::Rax, width, false,
                                    "narrow immediate shift destination");
        ok &= expectImmediateOperand(*instruction, 1, count, 8, false,
                                     "narrow shift keeps raw imm8 for runtime masking");
      }
    }
  }

  for (const auto& [opcode, immediate_opcode, cl_opcode] :
       std::vector<std::tuple<Opcode, std::uint8_t, std::uint8_t>>{
           {Opcode::Shld, 0xa4, 0xa5}, {Opcode::Shrd, 0xac, 0xad}}) {
    auto dynamic = decodeSuccessfully({0x66, 0x0f, cl_opcode, 0xc8},
                                      "word double shift with CL");
    if (dynamic) {
      ok &= expect(dynamic->opcode == opcode && dynamic->length == 4 &&
                       dynamic->flow == FlowKind::Fallthrough && dynamic->operands.size() == 3,
                   "word double shift CL opcode, length and operand count");
      ok &= expectRegisterOperand(*dynamic, 0, Gpr::Rax, RegisterWidth::Bits16, false,
                                  "word double shift destination");
      ok &= expectRegisterOperand(*dynamic, 1, Gpr::Rcx, RegisterWidth::Bits16, false,
                                  "word double shift source");
      ok &= expectRegisterOperand(*dynamic, 2, Gpr::Rcx, RegisterWidth::Bits8, false,
                                  "word double shift CL count");
    } else {
      ok = false;
    }
    for (const std::uint8_t count : {0, 1, 15, 16, 17, 31, 32, 255}) {
      auto immediate = decodeSuccessfully({0x66, 0x0f, immediate_opcode, 0xc8, count},
                                          "word double shift with imm8");
      if (!immediate) {
        ok = false;
        continue;
      }
      ok &= expect(immediate->opcode == opcode && immediate->length == 5 &&
                       immediate->flow == FlowKind::Fallthrough && immediate->operands.size() == 3,
                   "word double shift imm8 opcode, length and operand count");
      ok &= expectRegisterOperand(*immediate, 0, Gpr::Rax, RegisterWidth::Bits16, false,
                                  "word double shift immediate destination");
      ok &= expectRegisterOperand(*immediate, 1, Gpr::Rcx, RegisterWidth::Bits16, false,
                                  "word double shift immediate source");
      ok &= expectImmediateOperand(*immediate, 2, count, 8, false,
                                   "word double shift keeps raw imm8 for runtime masking");
    }
  }

  auto shrd_sample = decodeSuccessfully({0x66, 0x0f, 0xac, 0xfb, 0xb4},
                                        "SHRD bx, di, 180");
  if (shrd_sample) {
    ok &= expect(shrd_sample->opcode == Opcode::Shrd && shrd_sample->length == 5 &&
                     shrd_sample->flow == FlowKind::Fallthrough &&
                     shrd_sample->operands.size() == 3,
                 "SHRD sample opcode, length and operand count");
    ok &= expectRegisterOperand(*shrd_sample, 0, Gpr::Rbx, RegisterWidth::Bits16, false,
                                "SHRD sample word destination");
    ok &= expectRegisterOperand(*shrd_sample, 1, Gpr::Rdi, RegisterWidth::Bits16, false,
                                "SHRD sample word source");
    ok &= expectImmediateOperand(*shrd_sample, 2, 0xb4, 8, false, "SHRD sample raw count");
  } else {
    ok = false;
  }
  return ok;
}

bool testBswapOperandWidths() {
  bool ok = true;
  const std::vector<std::tuple<std::vector<std::uint8_t>, RegisterWidth, unsigned>> cases = {
      {{}, RegisterWidth::Bits32, 0},
      {{0x66}, RegisterWidth::Bits16, 0},
      {{0x41}, RegisterWidth::Bits32, 8},
      {{0x66, 0x41}, RegisterWidth::Bits16, 8},
      {{0x48}, RegisterWidth::Bits64, 0},
      {{0x66, 0x48}, RegisterWidth::Bits64, 0},
      {{0x49}, RegisterWidth::Bits64, 8},
      {{0x66, 0x49}, RegisterWidth::Bits64, 8},
  };
  for (const auto& [prefixes, width, register_base] : cases) {
    for (unsigned index = 0; index < 8; ++index) {
      auto bytes = prefixes;
      bytes.insert(bytes.end(), {0x0f, static_cast<std::uint8_t>(0xc8 + index)});
      auto instruction = decodeSuccessfully(bytes, "BSWAP operand width");
      if (!instruction) {
        ok = false;
        continue;
      }
      ok &= expect(instruction->opcode == Opcode::Bswap && instruction->length == bytes.size() &&
                       instruction->flow == FlowKind::Fallthrough &&
                       instruction->operands.size() == 1,
                   "BSWAP preserves opcode, length and operand count");
      ok &= expectRegisterOperand(*instruction, 0, static_cast<Gpr>(register_base + index),
                                  width, false, "BSWAP honors 66, REX.B and REX.W precedence");
    }
  }
  return ok;
}

bool testScalarEncodingFailures() {
  bool ok = true;
  ok &= expectDecodeFailure({0x0f, 0xb6}, DiagnosticCode::DecodeTruncated,
                            "MOVZX without ModRM", Va{0x1002});
  ok &= expectDecodeFailure({0xf3, 0x0f, 0xb8}, DiagnosticCode::DecodeTruncated,
                            "POPCNT without ModRM", Va{0x1003});
  ok &= expectDecodeFailure({0x66, 0x0f, 0xa4, 0xc8}, DiagnosticCode::DecodeTruncated,
                            "SHLD without imm8", Va{0x1004});
  ok &= expectDecodeFailure({0x0f, 0xba, 0xe0}, DiagnosticCode::DecodeTruncated,
                            "BT immediate without imm8", Va{0x1003});
  ok &= expectDecodeFailure({0x0f, 0x94}, DiagnosticCode::DecodeTruncated,
                            "SETE without ModRM", Va{0x1002});
  ok &= expectDecodeFailure({0x66}, DiagnosticCode::DecodeTruncated,
                            "operand-size prefix without opcode", Va{0x1001});

  ok &= expectDecodeFailure({0x66, 0x0f, 0xb7, 0xc0},
                            DiagnosticCode::DecodeUnsupportedOperandSize,
                            "MOVZX word to word");
  ok &= expectDecoded({0x0f, 0x94, 0xc8}, Opcode::SetE, 3,
                      FlowKind::Fallthrough, "SETE ignores ModRM.reg");
  ok &= expectDecodeFailure({0xf2, 0x0f, 0xb8, 0xc1},
                            DiagnosticCode::DecodeUnsupportedPrefix,
                            "F2 POPCNT");
  ok &= expectDecodeFailure({0x0f, 0xb8, 0xc1}, DiagnosticCode::DecodeUnsupportedOpcode,
                            "POPCNT without F3");
  ok &= expectDecodeFailure({0xf3, 0x0f, 0xb6, 0xc1},
                            DiagnosticCode::DecodeUnsupportedPrefix,
                            "REP MOVZX");
  ok &= expectDecodeFailure({0xf2, 0x90}, DiagnosticCode::DecodeUnsupportedPrefix,
                            "F2 NOP is not PAUSE");
  ok &= expectDecodeFailure({0x48, 0x66, 0x0f, 0xb6, 0xc1},
                            DiagnosticCode::DecodeUnsupportedPrefix,
                            "legacy prefix after REX");
  ok &= expectDecodeFailure({0x40, 0x41, 0x0f, 0xb6, 0xc1},
                            DiagnosticCode::DecodeUnsupportedPrefix,
                            "multiple REX prefixes");
  ok &= expectDecodeFailure({0xf0, 0x0f, 0xc1, 0xc8},
                            DiagnosticCode::DecodeUnsupportedPrefix, "LOCK XADD");
  ok &= expectDecoded({0xf0, 0x0f, 0xc1, 0x08}, Opcode::LockedXadd, 4,
                      FlowKind::Fallthrough, "LOCK memory XADD");
  ok &= expectDecoded({0xf0, 0x01, 0x08}, Opcode::LockedAdd, 3,
                      FlowKind::Fallthrough, "LOCK memory ADD");
  ok &= expectDecodeFailure({0xf0, 0x0f, 0xb1, 0xc8},
                            DiagnosticCode::DecodeUnsupportedPrefix, "LOCK register CMPXCHG");
  ok &= expectDecodeFailure({0xf2, 0xf0, 0x0f, 0xb1, 0x08},
                            DiagnosticCode::DecodeUnsupportedPrefix, "XACQUIRE CMPXCHG");
  ok &= expectDecodeFailure({0xf0, 0xf3, 0x0f, 0xb1, 0x08},
                            DiagnosticCode::DecodeUnsupportedPrefix, "XRELEASE CMPXCHG");
  ok &= expectDecodeFailure({0xf0, 0x0f, 0xc7, 0x08},
                            DiagnosticCode::DecodeUnsupportedPrefix, "LOCK CMPXCHG8B");
  ok &= expectDecodeFailure({0xf0, 0x48, 0x0f, 0xc7, 0x08},
                            DiagnosticCode::DecodeUnsupportedPrefix, "LOCK CMPXCHG16B");
  ok &= expectDecodeFailure({0xf0, 0x66, 0x0f, 0xb0, 0x08},
                            DiagnosticCode::DecodeUnsupportedPrefix, "66 on byte CMPXCHG");
  ok &= expectDecodeFailure({0xf0, 0x64, 0x0f, 0xb1, 0x08},
                            DiagnosticCode::DecodeUnsupportedPrefix, "LOCK FS CMPXCHG");
  ok &= expectDecodeFailure({0xf0, 0xf0, 0x0f, 0xb1, 0x08},
                            DiagnosticCode::DecodeUnsupportedPrefix, "repeated LOCK");
  ok &= expectDecodeFailure({0xf0, 0x0f, 0xb1}, DiagnosticCode::DecodeTruncated,
                            "LOCK CMPXCHG without ModRM", Va{0x1003});
  ok &= expectDecodeFailure({0x66, 0x0f, 0xc0, 0xc8},
                            DiagnosticCode::DecodeUnsupportedPrefix,
                            "operand-size prefix on byte XADD");
  ok &= expectDecodeFailure({0x0f, 0xba, 0xc0, 0x01},
                            DiagnosticCode::DecodeUnsupportedOpcode,
                            "reserved 0F BA operation");
  ok &= expectDecodeFailure({0x66, 0xd2, 0xe0},
                            DiagnosticCode::DecodeUnsupportedPrefix,
                            "operand-size prefix still rejected on byte SHL");
  ok &= expectDecodeFailure({0x66, 0xc0, 0xe0, 0x08},
                            DiagnosticCode::DecodeUnsupportedPrefix,
                            "operand-size prefix still rejected on immediate byte SHL");
  ok &= expectDecodeFailure({0x66, 0xc1, 0xe0},
                            DiagnosticCode::DecodeTruncated,
                            "word SHL without imm8", Va{0x1003});
  ok &= expectDecodeFailure({0x66, 0x0f, 0xac, 0xfb},
                            DiagnosticCode::DecodeTruncated,
                            "word SHRD without imm8", Va{0x1004});
  for (const std::uint8_t prefix : {0xf0, 0xf2, 0xf3, 0x65, 0x67}) {
    ok &= expectDecodeFailure({prefix, 0x66, 0x0f, 0xcb},
                              DiagnosticCode::DecodeUnsupportedPrefix,
                              "BSWAP word does not broaden other prefix allowances");
  }
  ok &= expectDecodeFailure({0x48, 0x66, 0x0f, 0xcb},
                            DiagnosticCode::DecodeUnsupportedPrefix,
                            "BSWAP legacy prefix after REX stays rejected");
  ok &= expectDecodeFailure({0x66, 0x0f},
                            DiagnosticCode::DecodeTruncated,
                            "prefixed two-byte opcode without second byte", Va{0x1002});

  ok &= expectDecodeFailure({0x66, 0x0f, 0x6f},
                            DiagnosticCode::DecodeTruncated,
                            "MOVDQA without ModRM", Va{0x1003});
  ok &= expectDecodeFailure({0x0f, 0x6f, 0xc1},
                            DiagnosticCode::DecodeUnsupportedOpcode,
                            "unprefixed MMX MOVQ alias");
  ok &= expectDecoded({0x66, 0x0f, 0x6e, 0xc1}, Opcode::Movd, 4,
                      FlowKind::Fallthrough, "MOVD is decoded");
  ok &= expectDecodeFailure({0xf3, 0x66, 0x0f, 0x7e, 0xc1},
                            DiagnosticCode::DecodeUnsupportedPrefix,
                            "conflicting MOVQ mandatory prefixes");
  ok &= expectDecodeFailure({0xc4}, DiagnosticCode::DecodeTruncated,
                            "truncated VEX prefix", Va{0x1001});
  ok &= expectDecodeFailure({0xc4, 0xe2}, DiagnosticCode::DecodeTruncated,
                            "truncated VEX payload", Va{0x1002});
  ok &= expectDecodeFailure({0xc4, 0xe2, 0x70},
                            DiagnosticCode::DecodeTruncated,
                            "VEX without opcode", Va{0x1003});
  ok &= expectDecodeFailure({0xc4, 0xe2, 0x74, 0xf2, 0xc2},
                            DiagnosticCode::DecodeMalformedEncoding,
                            "BMI with VEX.L=1");
  ok &= expectDecodeFailure({0xc4, 0xe2, 0x78, 0xf3, 0xc1},
                            DiagnosticCode::DecodeMalformedEncoding,
                            "reserved BLS ModRM operation");
  ok &= expectDecoded({0xc4, 0x62, 0x78, 0xf3, 0xc9}, Opcode::Blsr, 5,
                      FlowKind::Fallthrough, "BLS ignores VEX.R extension");
  ok &= expectDecodeFailure({0x66, 0xc4, 0xe2, 0x70, 0xf2, 0xc2},
                            DiagnosticCode::DecodeUnsupportedPrefix,
                            "legacy prefix before VEX");
  ok &= expectDecodeFailure({0x0f, 0x01}, DiagnosticCode::DecodeTruncated,
                            "XGETBV without fixed ModRM", Va{0x1002});
  ok &= expectDecodeFailure({0x0f, 0x01, 0xd1},
                            DiagnosticCode::DecodeUnsupportedOpcode,
                            "unsupported 0F 01 system instruction");
  ok &= expectDecodeFailure({0x66, 0x0f, 0xa2},
                            DiagnosticCode::DecodeUnsupportedPrefix,
                            "prefixed CPUID");
  ok &= expectDecodeFailure({0x66, 0xfa},
                            DiagnosticCode::DecodeUnsupportedPrefix,
                            "prefixed CLI");

  std::vector<std::uint8_t> maximum_pause(14, 0xf3);
  maximum_pause.push_back(0x90);
  ok &= expectDecoded(maximum_pause, Opcode::Pause, 15, FlowKind::Fallthrough,
                      "15-byte PAUSE");
  std::vector<std::uint8_t> overlong_pause(15, 0xf3);
  overlong_pause.push_back(0x90);
  ok &= expectDecodeFailure(overlong_pause, DiagnosticCode::DecodeMalformedEncoding,
                            "overlong PAUSE");

  // 0F 1F /0 multi-byte NOP, as emitted for alignment padding.
  ok &= expectDecoded({0x0f, 0x1f, 0x00}, Opcode::Nop, 3, FlowKind::Fallthrough,
                      "3-byte NOP");
  ok &= expectDecoded({0x65, 0x0f, 0x1f, 0x00}, Opcode::Nop, 4, FlowKind::Fallthrough,
                      "GS-prefixed NOP does not access memory");
  ok &= expectDecoded({0x0f, 0x1f, 0xc0}, Opcode::Nop, 3, FlowKind::Fallthrough,
                      "register-form NOP");
  ok &= expectDecoded({0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00}, Opcode::Nop, 6,
                      FlowKind::Fallthrough, "6-byte NOPW");
  ok &= expectDecoded({0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00}, Opcode::Nop, 7,
                      FlowKind::Fallthrough, "disp32 NOP");
  ok &= expectDecoded({0x66, 0x66, 0x66, 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00,
                       0x00, 0x00, 0x00},
                      Opcode::Nop, 14, FlowKind::Fallthrough, "CS-prefixed 14-byte NOPW");
  ok &= expectDecoded({0x0f, 0x1f, 0x08}, Opcode::Nop, 3,
                      FlowKind::Fallthrough, "0F 1F ignores ModRM.reg");
  ok &= expectDecodeFailure({0xf3, 0x0f, 0x1f, 0x00}, DiagnosticCode::DecodeUnsupportedPrefix,
                            "REP multi-byte NOP");
  ok &= expectDecoded({0x2e, 0x90}, Opcode::Nop, 2, FlowKind::Fallthrough,
                      "CS-prefixed one-byte NOP");
  ok &= expectDecodeFailure({0x64, 0x0f, 0xb6, 0xc1}, DiagnosticCode::DecodeUnsupportedPrefix,
                            "FS-prefixed two-byte opcode");
  ok &= expectDecodeFailure({0x64, 0x36, 0x41, 0x89, 0x31},
                            DiagnosticCode::DecodeUnsupportedPrefix,
                            "mixed FS/SS prefixes do not erase unsupported segment state");
  ok &= expectDecodeFailure({0x0f, 0x1f, 0x84, 0x00, 0x00}, DiagnosticCode::DecodeTruncated,
                            "truncated multi-byte NOP", Va{0x1004});
  return ok;
}

bool expectRelative(const std::vector<std::uint8_t>& bytes, Opcode opcode, std::uint8_t length,
                    FlowKind flow, Va target, std::string_view context) {
  auto instruction = decodeSuccessfully(bytes, context);
  if (!instruction) {
    return false;
  }
  bool ok = true;
  ok &= expect(instruction->opcode == opcode, std::string(context) + ": opcode");
  ok &= expect(instruction->length == length, std::string(context) + ": length");
  ok &= expect(instruction->flow == flow, std::string(context) + ": flow");
  ok &= expect(instruction->target == target, std::string(context) + ": target");
  return ok;
}

bool testDirectRelativeControlFlow() {
  bool ok = true;
  ok &= expectRelative({0xeb, 0xfe}, Opcode::Jmp, 2, FlowKind::DirectBranch, Va{0x1000},
                       "JMP rel8 backward");
  ok &= expectRelative({0xe9, 0x01, 0x00, 0x00, 0x00}, Opcode::Jmp, 5,
                       FlowKind::DirectBranch, Va{0x1006}, "JMP rel32 forward");
  ok &= expectRelative({0x75, 0xfc}, Opcode::JccNe, 2, FlowKind::ConditionalBranch,
                       Va{0x0ffe}, "JNE rel8 backward");
  ok &= expectRelative({0x0f, 0x84, 0xfc, 0xff, 0xff, 0xff}, Opcode::JccE, 6,
                       FlowKind::ConditionalBranch, Va{0x1002}, "JE rel32 backward");
  ok &= expectRelative({0xe8, 0xfb, 0xff, 0xff, 0xff}, Opcode::Call, 5, FlowKind::Call,
                       Va{0x1000}, "CALL rel32 backward");
  ok &= expectRelative({0xe2, 0xfe}, Opcode::Loop, 2, FlowKind::ConditionalBranch,
                       Va{0x1000}, "LOOP rel8");
  ok &= expectRelative({0xe1, 0x02}, Opcode::Loope, 2, FlowKind::ConditionalBranch,
                       Va{0x1004}, "LOOPE rel8");
  ok &= expectRelative({0xe0, 0x00}, Opcode::Loopne, 2, FlowKind::ConditionalBranch,
                       Va{0x1002}, "LOOPNE rel8");
  ok &= expectRelative({0xe3, 0xfc}, Opcode::Jrcxz, 2, FlowKind::ConditionalBranch,
                       Va{0x0ffe}, "JRCXZ rel8");
  ok &= expectDecoded({0x0f, 0x0b}, Opcode::Ud2, 2, FlowKind::Fallthrough, "UD2");
  for (const std::uint8_t prefix : {0xf2, 0xf3}) {
    ok &= expectDecoded({prefix, 0xc3}, Opcode::Ret, 2, FlowKind::Return, "prefixed RET");
    ok &= expectDecoded({prefix, 0xc2, 0, 0}, Opcode::Ret, 4, FlowKind::Return,
                        "prefixed RET imm16");
  }
  ok &= expectDecodeFailure({0xe8, 0x01, 0x00}, DiagnosticCode::DecodeTruncated,
                            "truncated CALL rel32", Va{0x1001});
  auto ret_imm = decodeSuccessfully({0xc2, 0x10, 0x80}, "RET imm16");
  if (ret_imm) {
    const auto* immediate = ret_imm->operands.size() == 1
                                ? std::get_if<ImmediateOperand>(&ret_imm->operands[0])
                                : nullptr;
    ok &= expect(ret_imm->opcode == Opcode::Ret && ret_imm->flow == FlowKind::Return &&
                     ret_imm->length == 3 && immediate != nullptr &&
                     immediate->value == 0x8010 && immediate->encoded_bits == 16,
                 "RET imm16 keeps the unsigned release count");
  } else {
    ok = false;
  }
  ok &= expectDecodeFailure({0x66, 0xc2, 0x08, 0x00}, DiagnosticCode::DecodeUnsupportedPrefix,
                            "16-bit RET imm16");
  ok &= expectDecodeFailure({0x48, 0xc2, 0x08, 0x00}, DiagnosticCode::DecodeUnsupportedPrefix,
                            "REX RET imm16");
  ok &= expectDecodeFailure({0xca, 0x08, 0x00}, DiagnosticCode::DecodeUnsupportedControlFlow,
                            "far RET imm16");
  return ok;
}

bool testIndirectControlFlow() {
  bool ok = true;
  for (const auto& [bytes, opcode, flow, reg, context] :
       std::vector<std::tuple<std::vector<std::uint8_t>, Opcode, FlowKind, Gpr,
                              std::string_view>>{
           {{0xff, 0xd0}, Opcode::IndirectCall, FlowKind::IndirectCall, Gpr::Rax,
            "CALL rax"},
           {{0x41, 0xff, 0xd1}, Opcode::IndirectCall, FlowKind::IndirectCall, Gpr::R9,
            "CALL r9"},
           {{0xff, 0xe0}, Opcode::IndirectJmp, FlowKind::IndirectBranch, Gpr::Rax,
            "JMP rax"},
           {{0x41, 0xff, 0xe2}, Opcode::IndirectJmp, FlowKind::IndirectBranch, Gpr::R10,
            "JMP r10"}}) {
    auto instruction = decodeSuccessfully(bytes, context);
    if (!instruction) {
      ok = false;
      continue;
    }
    ok &= expect(instruction->opcode == opcode && instruction->flow == flow &&
                     instruction->length == bytes.size() && !instruction->target &&
                     instruction->operands.size() == 1,
                 std::string(context) + ": opcode, flow, length, and dynamic target");
    ok &= expectRegisterOperand(*instruction, 0, reg, RegisterWidth::Bits64, false,
                                context);
  }

  for (const auto& [bytes, opcode, flow, base, rip_relative, displacement, context] :
       std::vector<std::tuple<std::vector<std::uint8_t>, Opcode, FlowKind,
                              std::optional<Gpr>, bool, std::int64_t, std::string_view>>{
           {{0xff, 0x10}, Opcode::IndirectCall, FlowKind::IndirectCall, Gpr::Rax, false,
            0, "CALL [rax]"},
           {{0xff, 0x25, 0x04, 0x00, 0x00, 0x00}, Opcode::IndirectJmp,
            FlowKind::IndirectBranch, std::nullopt, true, 4, "JMP [rip+4]"}}) {
    auto instruction = decodeSuccessfully(bytes, context);
    if (!instruction) {
      ok = false;
      continue;
    }
    ok &= expect(instruction->opcode == opcode && instruction->flow == flow &&
                     instruction->length == bytes.size() && !instruction->target &&
                     instruction->operands.size() == 1,
                 std::string(context) + ": opcode, flow, length, and dynamic target");
    const auto* memory = instruction->operands.size() == 1
                             ? std::get_if<mergen::v2::MemoryOperand>(
                                   &instruction->operands.front())
                             : nullptr;
    ok &= expect(memory && memory->base == base && !memory->index &&
                     memory->scale == 1 && memory->displacement == displacement &&
                     memory->rip_relative == rip_relative &&
                     memory->width == RegisterWidth::Bits64,
                 std::string(context) + ": r/m64 target address");
  }
  ok &= expectDecodeFailure({0xff, 0x18}, DiagnosticCode::DecodeCallUnsupported,
                            "far CALL /3 remains rejected");
  ok &= expectDecodeFailure({0xff, 0x28}, DiagnosticCode::DecodeUnsupportedControlFlow,
                            "far JMP /5 remains rejected");
  ok &= expectDecodeFailure({0x66, 0xff, 0xd0},
                            DiagnosticCode::DecodeUnsupportedOperandSize,
                            "CALL r/m16 is not a valid near r/m64 target");
  ok &= expectDecodeFailure({0x66, 0xff, 0xe0},
                            DiagnosticCode::DecodeUnsupportedOperandSize,
                            "JMP r/m16 is not a valid near r/m64 target");
  return ok;
}

// Decodes `bytes` and returns operand `index` as a memory operand.
const mergen::v2::MemoryOperand* memoryOperand(const DecodedInstruction& instruction,
                                              std::size_t index) {
  if (index >= instruction.operands.size()) {
    return nullptr;
  }
  return std::get_if<mergen::v2::MemoryOperand>(&instruction.operands[index]);
}

bool expectMemory(const std::vector<std::uint8_t>& bytes, Opcode opcode, std::uint8_t length,
                  std::size_t operand_index, std::optional<Gpr> base, std::optional<Gpr> index,
                  std::uint8_t scale, std::int64_t displacement, bool rip_relative,
                  RegisterWidth width, std::string_view context) {
  Decoder decoder;
  auto decoded = decoder.decode(std::span<const std::uint8_t>(bytes), Va{0x1000});
  if (!expect(static_cast<bool>(decoded), std::string(context) + ": decodes")) {
    return false;
  }
  const DecodedInstruction& instruction = decoded.value();
  const mergen::v2::MemoryOperand* memory = memoryOperand(instruction, operand_index);
  if (!expect(memory != nullptr, std::string(context) + ": has a memory operand")) {
    return false;
  }
  bool ok = true;
  ok &= expect(instruction.opcode == opcode, std::string(context) + ": opcode");
  ok &= expect(instruction.length == length, std::string(context) + ": length");
  ok &= expect(memory->base == base, std::string(context) + ": base");
  ok &= expect(memory->index == index, std::string(context) + ": index");
  ok &= expect(memory->scale == scale, std::string(context) + ": scale");
  ok &= expect(memory->displacement == displacement, std::string(context) + ": displacement");
  ok &= expect(memory->rip_relative == rip_relative, std::string(context) + ": rip-relative");
  ok &= expect(memory->width == width, std::string(context) + ": access width");
  return ok;
}

bool testMemoryOperands() {
  constexpr auto none = std::nullopt;
  constexpr auto w8 = RegisterWidth::Bits8;
  constexpr auto w16 = RegisterWidth::Bits16;
  constexpr auto w32 = RegisterWidth::Bits32;
  constexpr auto w64 = RegisterWidth::Bits64;
  bool ok = true;
  ok &= expectMemory({0x01, 0x00}, Opcode::Add, 2, 0, Gpr::Rax, none, 1, 0, false, w32,
                     "ADD [rax], eax");
  ok &= expectMemory({0x48, 0x8b, 0x04, 0x24}, Opcode::Mov, 4, 1, Gpr::Rsp, none, 1, 0, false,
                     w64, "MOV rax, [rsp]");
  ok &= expectMemory({0x48, 0x8b, 0x45, 0xf8}, Opcode::Mov, 4, 1, Gpr::Rbp, none, 1, -8, false,
                     w64, "MOV rax, [rbp-8]");
  ok &= expectMemory({0x48, 0x0f, 0x44, 0x45, 0xf8}, Opcode::CmovE, 5, 1, Gpr::Rbp, none, 1,
                     -8, false, w64, "CMOVE rax, [rbp-8]");
  ok &= expectMemory({0x0f, 0x45, 0x01}, Opcode::CmovNe, 3, 1, Gpr::Rcx, none, 1,
                     0, false, w32, "CMOVNE eax, [rcx]");
  ok &= expectMemory({0x41, 0x8b, 0x45, 0x00}, Opcode::Mov, 4, 1, Gpr::R13, none, 1, 0, false,
                     w32, "MOV eax, [r13+0]");
  ok &= expectMemory({0x4b, 0x8b, 0x84, 0xcc, 0x78, 0x56, 0x34, 0x12}, Opcode::Mov, 8, 1,
                     Gpr::R12, Gpr::R9, 8, 0x12345678, false, w64,
                     "MOV rax, [r12+r9*8+disp32]");
  ok &= expectMemory({0x42, 0x8b, 0x04, 0x25, 0x00, 0x10, 0x00, 0x00}, Opcode::Mov, 8, 1, none,
                     Gpr::R12, 1, 0x1000, false, w32, "MOV eax, [r12*1+disp32] (no base)");
  ok &= expectMemory({0x8b, 0x04, 0x25, 0x00, 0x00, 0x00, 0x80}, Opcode::Mov, 7, 1, none, none,
                     1, -0x80000000LL, false, w32, "MOV eax, [disp32] (absolute)");
  ok &= expectMemory({0x48, 0x8b, 0x05, 0x10, 0x00, 0x00, 0x00}, Opcode::Mov, 7, 1, none, none,
                     1, 0x10, true, w64, "MOV rax, [rip+0x10]");
  ok &= expectMemory({0x48, 0x8d, 0x44, 0x88, 0x10}, Opcode::Lea, 5, 1, Gpr::Rax, Gpr::Rcx, 4,
                     0x10, false, w64, "LEA rax, [rax+rcx*4+0x10]");
  ok &= expectMemory({0x48, 0x63, 0x07}, Opcode::Movsxd, 3, 1, Gpr::Rdi, none, 1, 0, false, w32,
                     "MOVSXD rax, dword [rdi]");
  ok &= expectMemory({0x48, 0x83, 0x40, 0x08, 0x01}, Opcode::Add, 5, 0, Gpr::Rax, none, 1, 8,
                     false, w64, "ADD qword [rax+8], 1");
  ok &= expectMemory({0xc7, 0x00, 0x01, 0x00, 0x00, 0x00}, Opcode::Mov, 6, 0, Gpr::Rax, none, 1,
                     0, false, w32, "MOV dword [rax], imm32");
  ok &= expectMemory({0xff, 0x30}, Opcode::Push, 2, 0, Gpr::Rax, none, 1, 0, false, w64,
                     "PUSH qword [rax]");
  ok &= expectMemory({0x8f, 0x00}, Opcode::Pop, 2, 0, Gpr::Rax, none, 1, 0, false, w64,
                     "POP qword [rax]");
  ok &= expectMemory({0x66, 0xff, 0x30}, Opcode::Push, 3, 0, Gpr::Rax, none, 1, 0,
                     false, w16, "PUSH word [rax]");
  ok &= expectMemory({0x66, 0x8f, 0x00}, Opcode::Pop, 3, 0, Gpr::Rax, none, 1, 0,
                     false, w16, "POP word [rax]");
  ok &= expectMemory({0x48, 0x87, 0x08}, Opcode::Xchg, 3, 0, Gpr::Rax, none, 1, 0,
                     false, w64, "XCHG [rax], rcx");
  ok &= expectMemory({0x66, 0x87, 0x08}, Opcode::Xchg, 3, 0, Gpr::Rax, none, 1, 0,
                     false, w16, "XCHG word [rax], cx");
  ok &= expectMemory({0x0f, 0xc1, 0x08}, Opcode::Xadd, 3, 0, Gpr::Rax, none, 1, 0,
                     false, w32, "XADD [rax], ecx");
  ok &= expectMemory({0x0f, 0xb1, 0x08}, Opcode::Cmpxchg, 3, 0, Gpr::Rax, none, 1, 0,
                     false, w32, "CMPXCHG [rax], ecx");
  ok &= expectMemory({0xf0, 0x0f, 0xb0, 0x08}, Opcode::Cmpxchg, 4, 0, Gpr::Rax,
                     none, 1, 0, false, w8, "LOCK CMPXCHG byte [rax], cl");
  ok &= expectMemory({0xf0, 0x66, 0x0f, 0xb1, 0x08}, Opcode::Cmpxchg, 5, 0, Gpr::Rax,
                     none, 1, 0, false, w16, "LOCK CMPXCHG word [rax], cx");
  ok &= expectMemory({0x66, 0xf0, 0x0f, 0xb1, 0x08}, Opcode::Cmpxchg, 5, 0, Gpr::Rax,
                     none, 1, 0, false, w16, "66 before LOCK CMPXCHG");
  ok &= expectMemory({0xf0, 0x0f, 0xb1, 0x0c, 0x2b}, Opcode::Cmpxchg, 5, 0, Gpr::Rbx,
                     Gpr::Rbp, 1, 0, false, w32, "LOCK CMPXCHG [rbx+rbp], ecx");
  ok &= expectMemory({0xf0, 0x48, 0x0f, 0xb1, 0x08}, Opcode::Cmpxchg, 5, 0, Gpr::Rax,
                     none, 1, 0, false, w64, "LOCK CMPXCHG qword [rax], rcx");
  ok &= expectMemory({0x0f, 0xa3, 0x08}, Opcode::Bt, 3, 0, Gpr::Rax, none, 1, 0,
                     false, w32, "BT [rax], ecx");
  ok &= expectMemory({0x0f, 0xb3, 0x08}, Opcode::Btr, 3, 0, Gpr::Rax, none, 1, 0,
                     false, w32, "BTR [rax], ecx");
  ok &= expectMemory({0x0f, 0xab, 0x08}, Opcode::Bts, 3, 0, Gpr::Rax, none, 1, 0,
                     false, w32, "BTS [rax], ecx");
  ok &= expectMemory({0x0f, 0xbb, 0x08}, Opcode::Btc, 3, 0, Gpr::Rax, none, 1, 0,
                     false, w32, "BTC [rax], ecx");
  ok &= expectMemory({0x0f, 0xba, 0x20, 0x20}, Opcode::Bt, 4, 0, Gpr::Rax, none, 1, 0,
                     false, w32, "BT [rax], imm8");
  ok &= expectMemory({0x48, 0xf7, 0x31}, Opcode::Div, 3, 0, Gpr::Rcx, none, 1, 0, false, w64,
                     "DIV qword [rcx]");
  ok &= expectMemory({0xd1, 0x20}, Opcode::Shl, 2, 0, Gpr::Rax, none, 1, 0, false, w32,
                     "SHL dword [rax], 1");
  ok &= expectMemory({0x0f, 0xb6, 0x00}, Opcode::Movzx, 3, 1, Gpr::Rax, none, 1, 0, false, w8,
                     "MOVZX eax, byte [rax]");
  ok &= expectMemory({0xf3, 0x66, 0x0f, 0xb8, 0x00}, Opcode::Popcnt, 5, 1, Gpr::Rax, none, 1,
                     0, false, w16, "POPCNT ax, word [rax]");
  ok &= expectMemory({0x0f, 0x94, 0x00}, Opcode::SetE, 3, 0, Gpr::Rax, none, 1, 0, false, w8,
                     "SETE byte [rax]");
  ok &= expectMemory({0x0f, 0xa5, 0x08}, Opcode::Shld, 3, 0, Gpr::Rax, none, 1, 0, false, w32,
                     "SHLD dword [rax], ecx, cl");

  ok &= expectDecoded({0x50}, Opcode::Push, 1, FlowKind::Fallthrough, "PUSH rax");
  ok &= expectDecoded({0x41, 0x5f}, Opcode::Pop, 2, FlowKind::Fallthrough, "POP r15");
  ok &= expectDecoded({0x6a, 0xff}, Opcode::Push, 2, FlowKind::Fallthrough, "PUSH imm8");
  ok &= expectDecoded({0x68, 0x00, 0x00, 0x00, 0x80}, Opcode::Push, 5, FlowKind::Fallthrough,
                      "PUSH imm32");
  ok &= expectDecoded({0xf7, 0xf9}, Opcode::Idiv, 2, FlowKind::Fallthrough, "IDIV ecx");
  return ok;
}

bool testLockedSub() {
  constexpr auto w8 = RegisterWidth::Bits8;
  constexpr auto w16 = RegisterWidth::Bits16;
  constexpr auto w32 = RegisterWidth::Bits32;
  constexpr auto w64 = RegisterWidth::Bits64;
  bool ok = true;
  for (const auto& [bytes, width, source, high_byte, context] :
       std::vector<std::tuple<std::vector<std::uint8_t>, RegisterWidth, Gpr, bool,
                              std::string_view>>{
           {{0xf0, 0x28, 0x08}, w8, Gpr::Rcx, false, "LOCK SUB byte [rax], cl"},
           {{0xf0, 0x28, 0x20}, w8, Gpr::Rax, true, "LOCK SUB byte [rax], ah"},
           {{0xf0, 0x40, 0x28, 0x20}, w8, Gpr::Rsp, false, "LOCK SUB byte [rax], spl"},
           {{0xf0, 0x66, 0x29, 0x08}, w16, Gpr::Rcx, false, "LOCK SUB word [rax], cx"},
           {{0xf0, 0x29, 0x08}, w32, Gpr::Rcx, false, "LOCK SUB dword [rax], ecx"},
           {{0xf0, 0x48, 0x29, 0x08}, w64, Gpr::Rcx, false, "LOCK SUB qword [rax], rcx"}}) {
    auto instruction = decodeSuccessfully(bytes, context);
    if (!instruction) {
      ok = false;
      continue;
    }
    ok &= expect(instruction->opcode == Opcode::LockedSub &&
                     instruction->length == bytes.size() &&
                     instruction->flow == FlowKind::Fallthrough &&
                     instruction->operands.size() == 2 && !instruction->target,
                 std::string(context) + ": dedicated atomic opcode and complete form");
    ok &= expectDataMemoryOperand(*instruction, 0, Gpr::Rax, width, context);
    ok &= expectRegisterOperand(*instruction, 1, source, width, high_byte, context);
    const std::vector<std::uint8_t> unlocked(bytes.begin() + 1, bytes.end());
    ok &= expectDecoded(unlocked, Opcode::Sub, static_cast<std::uint8_t>(unlocked.size()),
                        FlowKind::Fallthrough, "unlocked memory SUB remains ordinary SUB");
  }

  for (const auto& [bytes, width, value, encoded_bits, sign_extended, context] :
       std::vector<std::tuple<std::vector<std::uint8_t>, RegisterWidth, std::uint64_t,
                              std::uint8_t, bool, std::string_view>>{
           {{0xf0, 0x80, 0x28, 0xff}, w8, 0xff, 8, false, "LOCK SUB byte [rax], imm8"},
           {{0xf0, 0x66, 0x81, 0x28, 0xff, 0xff}, w16, 0xffff, 16, false,
            "LOCK SUB word [rax], imm16"},
           {{0xf0, 0x81, 0x28, 0x00, 0x00, 0x00, 0x80}, w32, 0x80000000, 32, false,
            "LOCK SUB dword [rax], imm32"},
           {{0xf0, 0x48, 0x81, 0x28, 0x00, 0x00, 0x00, 0x80}, w64,
            0xffffffff80000000ULL, 32, true, "LOCK SUB qword [rax], signed imm32"},
           {{0xf0, 0x66, 0x83, 0x28, 0xff}, w16, 0xffff, 8, true,
            "LOCK SUB word [rax], negative imm8"},
           {{0xf0, 0x83, 0x28, 0xff}, w32, 0xffffffff, 8, true,
            "LOCK SUB dword [rax], negative imm8"},
           {{0xf0, 0x48, 0x83, 0x28, 0xff}, w64, 0xffffffffffffffffULL, 8, true,
            "LOCK SUB qword [rax], negative imm8"},
           {{0xf0, 0x48, 0x83, 0x28, 0x01}, w64, 1, 8, true,
            "LOCK SUB qword [rax], positive imm8"}}) {
    auto instruction = decodeSuccessfully(bytes, context);
    if (!instruction) {
      ok = false;
      continue;
    }
    ok &= expect(instruction->opcode == Opcode::LockedSub &&
                     instruction->length == bytes.size() &&
                     instruction->flow == FlowKind::Fallthrough &&
                     instruction->operands.size() == 2 && !instruction->target,
                 std::string(context) + ": dedicated atomic opcode and complete form");
    ok &= expectDataMemoryOperand(*instruction, 0, Gpr::Rax, width, context);
    ok &= expectImmediateOperand(*instruction, 1, value, encoded_bits, sign_extended, context);
    const std::vector<std::uint8_t> unlocked(bytes.begin() + 1, bytes.end());
    ok &= expectDecoded(unlocked, Opcode::Sub, static_cast<std::uint8_t>(unlocked.size()),
                        FlowKind::Fallthrough, "unlocked immediate SUB remains ordinary SUB");
  }

  ok &= expectMemory({0x66, 0xf0, 0x29, 0x08}, Opcode::LockedSub, 4, 0,
                     Gpr::Rax, std::nullopt, 1, 0, false, w16, "66 before LOCK SUB");
  ok &= expectMemory({0xf0, 0x48, 0x29, 0x4c, 0xab, 0xf8}, Opcode::LockedSub, 6, 0,
                     Gpr::Rbx, Gpr::Rbp, 4, -8, false, w64, "LOCK SUB with SIB and disp8");
  ok &= expectMemory({0xf0, 0x29, 0x0d, 0x10, 0x00, 0x00, 0x00}, Opcode::LockedSub, 7, 0,
                     std::nullopt, std::nullopt, 1, 0x10, true, w32, "RIP-relative LOCK SUB");
  auto extended = decodeSuccessfully({0xf0, 0x4d, 0x29, 0x0b}, "LOCK SUB [r11], r9");
  if (extended) {
    ok &= expect(extended->opcode == Opcode::LockedSub && extended->length == 4,
                 "REX extensions preserve LOCK SUB opcode and length");
    ok &= expectDataMemoryOperand(*extended, 0, Gpr::R11, w64, "extended LOCK SUB destination");
    ok &= expectRegisterOperand(*extended, 1, Gpr::R9, w64, false, "extended LOCK SUB source");
  } else {
    ok = false;
  }
  auto counter = decodeSuccessfully({0xf0, 0x41, 0x81, 0x2b, 0x01, 0x00, 0x00, 0x00},
                                    "protected-byte LOCK SUB dword [r11], 1");
  if (counter) {
    ok &= expect(counter->opcode == Opcode::LockedSub && counter->length == 8,
                 "protected-byte counter uses complete atomic SUB encoding");
    ok &= expectDataMemoryOperand(*counter, 0, Gpr::R11, w32, "counter LOCK SUB destination");
    ok &= expectImmediateOperand(*counter, 1, 1, 32, false, "counter LOCK SUB immediate");
  } else {
    ok = false;
  }

  for (const auto& [bytes, context] :
       std::vector<std::tuple<std::vector<std::uint8_t>, std::string_view>>{
           {{0xf0, 0x28, 0xc8}, "LOCK SUB byte register destination"},
           {{0xf0, 0x29, 0xc8}, "LOCK SUB dword register destination"},
           {{0xf0, 0x66, 0x29, 0xc8}, "LOCK SUB word register destination"},
           {{0xf0, 0x48, 0x29, 0xc8}, "LOCK SUB qword register destination"},
           {{0xf0, 0x80, 0xe8, 0x01}, "LOCK SUB byte register immediate"},
           {{0xf0, 0x81, 0xe8, 0x01, 0x00, 0x00, 0x00}, "LOCK SUB register imm32"},
           {{0xf0, 0x83, 0xe8, 0x01}, "LOCK SUB register imm8"},
           {{0xf0, 0x2a, 0x08}, "LOCK SUB byte register destination from memory"},
           {{0xf0, 0x2b, 0x08}, "LOCK SUB register destination from memory"},
           {{0xf0, 0x2c, 0x01}, "LOCK SUB AL immediate"},
           {{0xf0, 0x2d, 0x01, 0x00, 0x00, 0x00}, "LOCK SUB EAX immediate"},
           {{0xf2, 0xf0, 0x29, 0x08}, "XACQUIRE LOCK SUB"},
           {{0xf0, 0xf2, 0x83, 0x28, 0x01}, "LOCK XACQUIRE SUB immediate"},
           {{0xf3, 0xf0, 0x29, 0x08}, "XRELEASE LOCK SUB"},
           {{0xf0, 0xf3, 0x83, 0x28, 0x01}, "LOCK XRELEASE SUB immediate"},
           {{0xf0, 0xf0, 0x29, 0x08}, "repeated LOCK SUB"},
           {{0xf0, 0x66, 0x28, 0x08}, "redundant word prefix on byte LOCK SUB"},
           {{0xf0, 0x66, 0x80, 0x28, 0x01}, "redundant word prefix on byte LOCK SUB immediate"},
           {{0xf0, 0x67, 0x29, 0x08}, "address-size override on LOCK SUB"},
           {{0xf0, 0x64, 0x29, 0x08}, "FS LOCK SUB"},
           {{0xf0, 0x65, 0x29, 0x08}, "GS LOCK SUB"},
           {{0x48, 0xf0, 0x29, 0x08}, "LOCK SUB legacy prefix after REX"}}) {
    ok &= expectDecodeFailure(bytes, DiagnosticCode::DecodeUnsupportedPrefix, context);
  }
  for (const std::uint8_t group : {0x80, 0x81, 0x83}) {
    for (std::uint8_t operation = 0; operation < 8; ++operation) {
      std::vector<std::uint8_t> bytes = {0xf0, group,
                                       static_cast<std::uint8_t>(operation << 3), 0x01};
      if (group == 0x81) {
        bytes.insert(bytes.end(), {0x00, 0x00, 0x00});
      }
      if (operation == 0 || operation == 2 || operation == 5) {
        const Opcode opcode = operation == 0 ? Opcode::LockedAdd
                              : operation == 2 ? Opcode::LockedAdc : Opcode::LockedSub;
        ok &= expectDecoded(bytes, opcode, static_cast<std::uint8_t>(bytes.size()),
                            FlowKind::Fallthrough, "LOCK supported group-1 operation");
      } else {
        ok &= expectDecodeFailure(bytes, DiagnosticCode::DecodeUnsupportedPrefix,
                                  "LOCK unsupported group-1 operation");
      }
    }
  }
  for (const std::uint8_t opcode : {0x28, 0x29, 0x80, 0x81, 0x83}) {
    ok &= expectDecodeFailure({0xf0, opcode}, DiagnosticCode::DecodeTruncated,
                              "LOCK SUB without ModRM", Va{0x1002});
  }
  ok &= expectDecodeFailure({0xf0}, DiagnosticCode::DecodeTruncated,
                            "LOCK without opcode", Va{0x1001});
  ok &= expectDecodeFailure({0xf0, 0x29, 0x0c}, DiagnosticCode::DecodeTruncated,
                            "LOCK SUB without SIB", Va{0x1003});
  ok &= expectDecodeFailure({0xf0, 0x29, 0x88, 0x01, 0x02}, DiagnosticCode::DecodeTruncated,
                            "LOCK SUB with truncated disp32", Va{0x1003});
  ok &= expectDecodeFailure({0xf0, 0x80, 0x28}, DiagnosticCode::DecodeTruncated,
                            "LOCK SUB without imm8", Va{0x1003});
  ok &= expectDecodeFailure({0xf0, 0x83, 0x28}, DiagnosticCode::DecodeTruncated,
                            "LOCK SUB without sign-extended imm8", Va{0x1003});
  ok &= expectDecodeFailure({0xf0, 0x81, 0x28, 0x01, 0x00}, DiagnosticCode::DecodeTruncated,
                            "LOCK SUB with truncated imm32", Va{0x1003});
  std::vector<std::uint8_t> overlong(14, 0x66);
  overlong.insert(overlong.end(), {0xf0, 0x29, 0x08});
  ok &= expectDecodeFailure(overlong, DiagnosticCode::DecodeMalformedEncoding,
                            "overlong LOCK SUB");
  return ok;
}

bool testMoffsOperands() {
  bool ok = true;
  Decoder decoder;
  constexpr std::uint64_t offset = 0xfedcba9876543210ULL;
  for (const bool gs : {false, true}) {
    for (const unsigned size : {1u, 2u, 4u, 8u}) {
      for (const bool store : {false, true}) {
        std::vector<std::uint8_t> code;
        if (gs) {
          code.push_back(0x65);
        }
        if (size == 2) {
          code.push_back(0x66);
        } else if (size == 8) {
          code.push_back(0x48);
        }
        code.push_back(static_cast<std::uint8_t>(
            store ? (size == 1 ? 0xa2 : 0xa3) : (size == 1 ? 0xa0 : 0xa1)));
        for (unsigned shift = 0; shift < 64; shift += 8) {
          code.push_back(static_cast<std::uint8_t>(offset >> shift));
        }
        auto decoded = decoder.decode(code, Va{0x1000});
        if (!expect(static_cast<bool>(decoded), "MOV moffs decodes each width and direction")) {
          ok = false;
          continue;
        }
        const auto& instruction = decoded.value();
        const auto* memory = instruction.operands.size() == 2
                                 ? std::get_if<mergen::v2::MemoryOperand>(
                                       &instruction.operands[store ? 0 : 1])
                                 : nullptr;
        const auto* accumulator = instruction.operands.size() == 2
                                      ? std::get_if<RegisterOperand>(
                                            &instruction.operands[store ? 1 : 0])
                                      : nullptr;
        const auto width = static_cast<RegisterWidth>(size * 8);
        ok &= expect(instruction.opcode == Opcode::Mov &&
                         instruction.length == code.size() &&
                         instruction.flow == FlowKind::Fallthrough &&
                         memory != nullptr && !memory->base && !memory->index &&
                         memory->scale == 1 && !memory->rip_relative &&
                         static_cast<std::uint64_t>(memory->displacement) == offset &&
                         memory->gs_relative == gs && memory->width == width &&
                         accumulator != nullptr && accumulator->reg == Gpr::Rax &&
                         accumulator->width == width && !accumulator->high_byte,
                     "MOV moffs retains full address bits, segment, accumulator and data width");
      }
    }
  }
  ok &= expectDecodeFailure({0x65, 0x48, 0xa1, 0x88, 0x01},
                            DiagnosticCode::DecodeTruncated,
                            "GS MOV moffs requires all eight offset bytes", Va{0x1003});
  ok &= expectDecodeFailure({0x64, 0x48, 0xa1}, DiagnosticCode::DecodeUnsupportedPrefix,
                            "FS moffs remains unsupported");
  ok &= expectDecodeFailure({0x67, 0x65, 0xa1}, DiagnosticCode::DecodeUnsupportedPrefix,
                            "GS moffs does not enable 32-bit address size");
  ok &= expectDecodeFailure({0x65, 0xa4}, DiagnosticCode::DecodeUnsupportedPrefix,
                            "GS string source remains unsupported");
  ok &= expectDecodeFailure({0x65, 0x48, 0x8d, 0x00},
                            DiagnosticCode::DecodeUnsupportedPrefix,
                            "GS LEA remains unsupported");
  ok &= expectDecodeFailure({0x65, 0x48, 0x8b, 0x00},
                            DiagnosticCode::DecodeUnsupportedPrefix,
                            "GS base-relative ModRM MOV remains unsupported");
  ok &= expectDecodeFailure({0x65, 0x65, 0xa1}, DiagnosticCode::DecodeUnsupportedPrefix,
                            "duplicate GS prefix remains unsupported");
  ok &= expectDecodeFailure({0x64, 0x65, 0xa1}, DiagnosticCode::DecodeUnsupportedPrefix,
                            "FS then GS moffs remains unsupported");
  ok &= expectDecodeFailure({0x65, 0x64, 0xa1}, DiagnosticCode::DecodeUnsupportedPrefix,
                            "GS then FS moffs remains unsupported");
  ok &= expectDecodeFailure({0xf3, 0x65, 0xa1}, DiagnosticCode::DecodeUnsupportedPrefix,
                            "REP GS moffs remains unsupported");
  ok &= expectDecodeFailure({0xf0, 0x65, 0xa3}, DiagnosticCode::DecodeUnsupportedPrefix,
                            "LOCK GS moffs remains unsupported");
  ok &= expectDecodeFailure({0x65, 0x66, 0xa0}, DiagnosticCode::DecodeUnsupportedPrefix,
                            "redundant word prefix on byte GS moffs remains unsupported");
  return ok;
}

bool testGsAbsoluteModRmMov() {
  bool ok = true;
  const auto expect_gs_mov = [](const std::vector<std::uint8_t>& code,
                                Gpr reg, RegisterWidth width, bool high_byte,
                                bool store, std::int64_t displacement,
                                std::string_view context) {
    auto instruction = decodeSuccessfully(code, context);
    if (!instruction) {
      return false;
    }
    const auto* memory = instruction->operands.size() == 2
                             ? std::get_if<mergen::v2::MemoryOperand>(
                                   &instruction->operands[store ? 0 : 1])
                             : nullptr;
    bool result = expect(instruction->opcode == Opcode::Mov &&
                             instruction->length == code.size() &&
                             instruction->flow == FlowKind::Fallthrough &&
                             memory != nullptr && memory->gs_relative &&
                             !memory->base && !memory->index && !memory->rip_relative &&
                             memory->scale == 1 && memory->width == width &&
                             memory->displacement == displacement,
                         std::string(context) + ": absolute guest GS offset and width");
    result &= expectRegisterOperand(*instruction, store ? 1 : 0, reg, width,
                                    high_byte, context);
    return result;
  };
  ok &= expect_gs_mov({0x65, 0x4c, 0x8b, 0x1c, 0x25, 0x10, 0x00, 0x00, 0x00},
                      Gpr::R11, RegisterWidth::Bits64, false, false, 0x10,
                      "__chkstk MOV r11, gs:[0x10]");
  for (const unsigned size : {1u, 2u, 4u, 8u}) {
    for (const bool store : {false, true}) {
      for (const auto& [reg, high_byte] :
           std::vector<std::pair<Gpr, bool>>{
               {Gpr::Rcx, false}, {Gpr::R11, false}, {Gpr::Rsp, false},
               {Gpr::Rax, true}, {Gpr::Rcx, true}, {Gpr::Rdx, true}, {Gpr::Rbx, true}}) {
        if (high_byte && size != 1) {
          continue;
        }
        for (const std::int64_t displacement : {0x10LL, -0x10LL, -0x80000000LL}) {
          std::vector<std::uint8_t> code = {0x65};
          if (size == 2) {
            code.push_back(0x66);
          }
          const auto number = static_cast<std::uint8_t>(
              static_cast<std::uint8_t>(reg) + (high_byte ? 4 : 0));
          const auto rex = static_cast<std::uint8_t>(
              0x40 | (size == 8 ? 8 : 0) | (number >= 8 ? 4 : 0));
          if (rex != 0x40 || (size == 1 && !high_byte && number >= 4)) {
            code.push_back(rex);
          }
          code.push_back(static_cast<std::uint8_t>(
              store ? (size == 1 ? 0x88 : 0x89) : (size == 1 ? 0x8a : 0x8b)));
          code.push_back(static_cast<std::uint8_t>(((number & 7) << 3) | 4));
          code.push_back(0x25);
          for (unsigned shift = 0; shift < 32; shift += 8) {
            code.push_back(static_cast<std::uint8_t>(
                static_cast<std::uint32_t>(displacement) >> shift));
          }
          ok &= expect_gs_mov(code, reg, static_cast<RegisterWidth>(size * 8),
                              high_byte, store, displacement,
                              "GS absolute ModRM MOV width, direction and register");
        }
      }
    }
  }

  for (const auto& [bytes, context] :
       std::vector<std::tuple<std::vector<std::uint8_t>, std::string_view>>{
           {{0x65, 0x88, 0xc8}, "GS byte register-only store"},
           {{0x65, 0x89, 0xc8}, "GS dword register-only store"},
           {{0x65, 0x8a, 0xc8}, "GS byte register-only load"},
           {{0x65, 0x8b, 0xc8}, "GS dword register-only load"},
           {{0x65, 0x48, 0x8b, 0x00}, "GS base-relative MOV"},
           {{0x65, 0x48, 0x89, 0x0c, 0x08}, "GS base-plus-index MOV"},
           {{0x65, 0x48, 0x8b, 0x0c, 0x0d, 0x10, 0x00, 0x00, 0x00},
            "GS index-only MOV"},
           {{0x65, 0x42, 0x8b, 0x0c, 0x25, 0x10, 0x00, 0x00, 0x00},
            "GS extended index-only MOV"},
           {{0x65, 0x48, 0x8b, 0x0d, 0x10, 0x00, 0x00, 0x00},
            "GS RIP-relative MOV"},
           {{0x65, 0x8b, 0x0c, 0x65, 0x10, 0x00, 0x00, 0x00},
            "GS no-index SIB with scale two"},
           {{0x65, 0x67, 0x8b, 0x0c, 0x25, 0x10, 0x00, 0x00, 0x00},
            "GS addr32 MOV"},
           {{0x64, 0x8b, 0x0c, 0x25, 0x10, 0x00, 0x00, 0x00},
            "FS absolute ModRM MOV"},
           {{0x65, 0xc6, 0x04, 0x25, 0x10, 0x00, 0x00, 0x00, 0x01},
            "GS absolute byte immediate MOV"},
           {{0x65, 0xc7, 0x04, 0x25, 0x10, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00},
            "GS absolute dword immediate MOV"},
           {{0x65, 0xb9, 0x01, 0x00, 0x00, 0x00}, "GS register immediate MOV"},
           {{0x65, 0x03, 0x0c, 0x25, 0x10, 0x00, 0x00, 0x00}, "GS absolute ADD"},
           {{0x65, 0x48, 0x8d, 0x0c, 0x25, 0x10, 0x00, 0x00, 0x00},
            "GS absolute LEA"},
           {{0x65, 0x0f, 0xb6, 0x0c, 0x25, 0x10, 0x00, 0x00, 0x00},
            "GS absolute MOVZX"},
           {{0x65, 0x66, 0x8a, 0x0c, 0x25, 0x10, 0x00, 0x00, 0x00},
            "redundant word prefix on GS byte MOV"}}) {
    ok &= expectDecodeFailure(bytes, DiagnosticCode::DecodeUnsupportedPrefix, context);
  }
  for (const std::uint8_t prefix : {0xf0, 0xf2, 0xf3, 0x64, 0x65, 0x2e, 0x48}) {
    std::vector<std::uint8_t> code = {
        prefix, 0x65, 0x4c, 0x8b, 0x1c, 0x25, 0x10, 0x00, 0x00, 0x00};
    ok &= expectDecodeFailure(code, DiagnosticCode::DecodeUnsupportedPrefix,
                              "invalid prefix combination on GS absolute MOV");
  }
  ok &= expectDecodeFailure({0x65, 0x64, 0x8b, 0x0c, 0x25, 0x10, 0x00, 0x00, 0x00},
                            DiagnosticCode::DecodeUnsupportedPrefix,
                            "GS then FS absolute MOV");
  for (const std::uint8_t opcode : {0x88, 0x89, 0x8a, 0x8b}) {
    ok &= expectDecodeFailure({0x65, opcode}, DiagnosticCode::DecodeTruncated,
                              "GS MOV missing ModRM", Va{0x1002});
    ok &= expectDecodeFailure({0x65, opcode, 0x0c}, DiagnosticCode::DecodeTruncated,
                              "GS MOV missing SIB", Va{0x1003});
    ok &= expectDecodeFailure({0x65, opcode, 0x0c, 0x25, 0x10, 0x00},
                              DiagnosticCode::DecodeTruncated,
                              "GS MOV truncated absolute disp32", Va{0x1004});
  }
  std::vector<std::uint8_t> overlong(9, 0x66);
  overlong.insert(overlong.end(), {0x65, 0x8b, 0x0c, 0x25, 0x10, 0x00, 0x00, 0x00});
  ok &= expectDecodeFailure(overlong, DiagnosticCode::DecodeMalformedEncoding,
                            "overlong GS absolute MOV");
  return ok;
}

} // namespace

int main() {
  bool ok = true;
  ok &= testSupportedSubset();
  ok &= testRexWArithmetic();
  ok &= testUnsupportedOpcodeDiagnostic();
  ok &= testIgnoredRexGroupExtension();
  ok &= testValidButUnsupportedInstructionFamilies();
  ok &= testStringAndSystemOpcodes();
  ok &= testInterruptHandoffs();
  ok &= testSse2Opcodes();
  ok &= testBmiOpcodes();
  ok &= testExtendedScalarForms();
  ok &= testScalarOpcodeCoverage();
  ok &= testScalarOperandWidths();
  ok &= testNarrowIntegerForms();
  ok &= testNarrowShiftCounts();
  ok &= testBswapOperandWidths();
  ok &= testScalarEncodingFailures();
  ok &= testDirectRelativeControlFlow();
  ok &= testIndirectControlFlow();
  ok &= testMemoryOperands();
  ok &= testLockedSub();
  ok &= testMoffsOperands();
  ok &= testGsAbsoluteModRmMov();
  return ok ? 0 : 1;
}
