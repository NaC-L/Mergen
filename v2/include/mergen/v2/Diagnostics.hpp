#pragma once

#include "mergen/v2/Model.hpp"

#include <string>
#include <string_view>
#include <utility>

namespace mergen::v2 {

enum class DiagnosticStage {
  PeLoader,
  Decoder,
  LiftService,
  IrEmitter,
};

enum class DiagnosticSeverity {
  Error,
};

enum class DiagnosticCode {
  PeEmptyImage,
  PeDosHeaderTruncated,
  PeInvalidDosSignature,
  PeNtOffsetOutOfRange,
  PeNtHeadersTruncated,
  PeInvalidNtSignature,
  PeUnsupportedMachine,
  PeNoSections,
  PeOptionalHeaderTruncated,
  PeUnsupportedOptionalMagic,
  PeInvalidImageSize,
  PeInvalidImageRange,
  PeHeadersOutOfRange,
  PeSectionTableTruncated,
  PeSectionRawRangeOutOfFile,
  PeSectionVirtualRangeOutOfImage,
  PeOverlappingSections,
  PeInvalidReadLength,
  PeVaBelowImageBase,
  PeVaOutsideImage,
  PeVaUnmapped,
  PeVaNotFileBacked,
  PeReadOutOfRange,
  PeVaNotExecutable,
  PeMalformedImportDirectory,

  DecodeEmptyInput,
  DecodeTruncated,
  DecodeUnsupportedPrefix,
  DecodeUnsupportedOpcode,
  DecodeUnsupportedControlFlow,
  DecodeCallUnsupported,
  DecodeUnsupportedOperandSize,
  DecodeMalformedEncoding,

  LiftAddressOverflow,
  LiftInstructionLimitExceeded,
  LiftByteLimitExceeded,
  LiftInvalidOptions,

  IrEmptyFunction,
  IrEntryMismatch,
  IrNonContiguousInstruction,
  IrEarlyReturn,
  IrMissingReturn,
  IrInvalidInstruction,
  IrUnsupportedInstruction,
  IrUnresolvedIndirectTarget,
  IrVerificationFailed,
};

struct Diagnostic {
  DiagnosticStage stage = DiagnosticStage::LiftService;
  DiagnosticCode code = DiagnosticCode::IrInvalidInstruction;
  DiagnosticSeverity severity = DiagnosticSeverity::Error;
  Va address;
  std::string message;
};

constexpr std::string_view stageName(DiagnosticStage stage) {
  switch (stage) {
  case DiagnosticStage::PeLoader:
    return "pe";
  case DiagnosticStage::Decoder:
    return "decode";
  case DiagnosticStage::LiftService:
    return "lift";
  case DiagnosticStage::IrEmitter:
    return "ir";
  }
  return "unknown";
}

constexpr std::string_view codeName(DiagnosticCode code) {
  switch (code) {
  case DiagnosticCode::PeEmptyImage:
    return "pe.empty_image";
  case DiagnosticCode::PeDosHeaderTruncated:
    return "pe.dos_header_truncated";
  case DiagnosticCode::PeInvalidDosSignature:
    return "pe.invalid_dos_signature";
  case DiagnosticCode::PeNtOffsetOutOfRange:
    return "pe.nt_offset_out_of_range";
  case DiagnosticCode::PeNtHeadersTruncated:
    return "pe.nt_headers_truncated";
  case DiagnosticCode::PeInvalidNtSignature:
    return "pe.invalid_nt_signature";
  case DiagnosticCode::PeUnsupportedMachine:
    return "pe.unsupported_machine";
  case DiagnosticCode::PeNoSections:
    return "pe.no_sections";
  case DiagnosticCode::PeOptionalHeaderTruncated:
    return "pe.optional_header_truncated";
  case DiagnosticCode::PeUnsupportedOptionalMagic:
    return "pe.unsupported_optional_magic";
  case DiagnosticCode::PeInvalidImageSize:
    return "pe.invalid_image_size";
  case DiagnosticCode::PeInvalidImageRange:
    return "pe.invalid_image_range";
  case DiagnosticCode::PeHeadersOutOfRange:
    return "pe.headers_out_of_range";
  case DiagnosticCode::PeSectionTableTruncated:
    return "pe.section_table_truncated";
  case DiagnosticCode::PeSectionRawRangeOutOfFile:
    return "pe.section_raw_range_out_of_file";
  case DiagnosticCode::PeSectionVirtualRangeOutOfImage:
    return "pe.section_virtual_range_out_of_image";
  case DiagnosticCode::PeOverlappingSections:
    return "pe.overlapping_sections";
  case DiagnosticCode::PeInvalidReadLength:
    return "pe.invalid_read_length";
  case DiagnosticCode::PeVaBelowImageBase:
    return "pe.va_below_image_base";
  case DiagnosticCode::PeVaOutsideImage:
    return "pe.va_outside_image";
  case DiagnosticCode::PeVaUnmapped:
    return "pe.va_unmapped";
  case DiagnosticCode::PeVaNotFileBacked:
    return "pe.va_not_file_backed";
  case DiagnosticCode::PeReadOutOfRange:
    return "pe.read_out_of_range";
  case DiagnosticCode::PeVaNotExecutable:
    return "pe.va_not_executable";
  case DiagnosticCode::PeMalformedImportDirectory:
    return "pe.malformed_import_directory";
  case DiagnosticCode::DecodeEmptyInput:
    return "decode.empty_input";
  case DiagnosticCode::DecodeTruncated:
    return "decode.truncated";
  case DiagnosticCode::DecodeUnsupportedPrefix:
    return "decode.unsupported_prefix";
  case DiagnosticCode::DecodeUnsupportedOpcode:
    return "decode.unsupported_opcode";
  case DiagnosticCode::DecodeUnsupportedControlFlow:
    return "decode.unsupported_control_flow";
  case DiagnosticCode::DecodeCallUnsupported:
    return "decode.call_unsupported";
  case DiagnosticCode::DecodeUnsupportedOperandSize:
    return "decode.unsupported_operand_size";
  case DiagnosticCode::DecodeMalformedEncoding:
    return "decode.malformed_encoding";
  case DiagnosticCode::LiftAddressOverflow:
    return "lift.address_overflow";
  case DiagnosticCode::LiftInstructionLimitExceeded:
    return "lift.instruction_limit_exceeded";
  case DiagnosticCode::LiftByteLimitExceeded:
    return "lift.byte_limit_exceeded";
  case DiagnosticCode::LiftInvalidOptions:
    return "lift.invalid_options";
  case DiagnosticCode::IrEmptyFunction:
    return "ir.empty_function";
  case DiagnosticCode::IrEntryMismatch:
    return "ir.entry_mismatch";
  case DiagnosticCode::IrNonContiguousInstruction:
    return "ir.non_contiguous_instruction";
  case DiagnosticCode::IrEarlyReturn:
    return "ir.early_return";
  case DiagnosticCode::IrMissingReturn:
    return "ir.missing_return";
  case DiagnosticCode::IrInvalidInstruction:
    return "ir.invalid_instruction";
  case DiagnosticCode::IrUnsupportedInstruction:
    return "ir.unsupported_instruction";
  case DiagnosticCode::IrUnresolvedIndirectTarget:
    return "ir.unresolved_indirect_target";
  case DiagnosticCode::IrVerificationFailed:
    return "ir.verification_failed";
  }
  return "unknown";
}

inline Diagnostic makeError(DiagnosticStage stage, DiagnosticCode code, Va address,
                            std::string message) {
  return Diagnostic{stage, code, DiagnosticSeverity::Error, address, std::move(message)};
}

} // namespace mergen::v2
