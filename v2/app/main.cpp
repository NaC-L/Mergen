#include "mergen/v2/LiftService.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#endif

namespace {

namespace fs = std::filesystem;

// GuestCpuStateV1 GPR field names, indexed by Gpr.
constexpr std::array<std::string_view, 16> kGprNames{
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"};

// Published file names and their keys in the --json response, in step.
constexpr std::array<std::string_view, 4> kArtifactFiles{
    "output_no_opts.ll", "output.ll", "output_diagnostics.json", "output_recovery.json"};
constexpr std::array<std::string_view, 4> kArtifactKeys{
    "raw_ir", "optimized_ir", "diagnostics", "recovery"};

struct PendingArtifact {
  fs::path target;
  std::string_view contents;
  fs::path temporary;
  fs::path backup;
  bool had_original = false;
  bool target_touched = false;
};

bool parseEntryVa(std::string_view text, std::uint64_t& value) {
  if (text.empty() || text.front() == '-') {
    return false;
  }
  if (text.front() == '+') {
    text.remove_prefix(1);
    if (text.empty()) {
      return false;
    }
  }

  int base = 10;
  if (text.size() >= 2 && text[0] == '0' &&
      (text[1] == 'x' || text[1] == 'X')) {
    base = 16;
    text.remove_prefix(2);
    if (text.empty()) {
      return false;
    }
  } else if (text.size() > 1 && text.front() == '0') {
    base = 8;
  }

  const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value, base);
  return parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size();
}

bool readDispatchProfile(const fs::path& path,
                         std::map<mergen::v2::Va, std::vector<mergen::v2::Va>>& targets,
                         std::string& error) {
  std::ifstream input(path);
  if (!input) {
    error = "unable to open dispatch profile '" + path.string() + "'";
    return false;
  }

  std::string line;
  std::size_t line_number = 0;
  while (std::getline(input, line)) {
    ++line_number;
    std::string_view fields(line);
    const auto nextToken = [&fields]() -> std::string_view {
      const auto start = fields.find_first_not_of(" \t\r\n\f\v");
      if (start == std::string_view::npos) {
        fields = {};
        return {};
      }
      fields.remove_prefix(start);
      const auto token = fields.substr(0, fields.find_first_of(" \t\r\n\f\v"));
      fields.remove_prefix(token.size());
      return token;
    };
    const auto source_text = nextToken();
    if (source_text.empty()) {
      continue;
    }
    const auto target_text = nextToken();
    std::uint64_t source = 0;
    std::uint64_t target = 0;
    if (target_text.empty() || !nextToken().empty() ||
        !parseEntryVa(source_text, source) || !parseEntryVa(target_text, target)) {
      error = "invalid dispatch profile '" + path.string() + "' at line " +
              std::to_string(line_number) + ": expected exactly two valid VAs";
      return false;
    }
    targets[mergen::v2::Va{source}].push_back(mergen::v2::Va{target});
  }
  if (input.bad() || !input.eof()) {
    error = "unable to read dispatch profile '" + path.string() + "'";
    return false;
  }
  if (targets.empty()) {
    error = "dispatch profile '" + path.string() + "' contains no target pairs";
    return false;
  }
  for (auto& [source, destinations] : targets) {
    std::sort(destinations.begin(), destinations.end());
    destinations.erase(std::unique(destinations.begin(), destinations.end()),
                       destinations.end());
  }
  return true;
}

// Comma-separated GuestCpuStateV1 fields for --live-out (ADR 0014).
bool parseLiveOutputs(std::string_view text, mergen::v2::LiveOutputs& live) {
  live = mergen::v2::LiveOutputs{0, false, false, false, false};
  while (true) {
    const std::size_t comma = text.find(',');
    const std::string_view field = text.substr(0, comma);
    const auto gpr = std::find(kGprNames.begin(), kGprNames.end(), field);
    if (gpr != kGprNames.end()) {
      live.gprs |= static_cast<std::uint16_t>(1u << (gpr - kGprNames.begin()));
    } else if (field == "rip") {
      live.rip = true;
    } else if (field == "rflags") {
      live.rflags = true;
    } else if (field == "xmm") {
      live.xmm = true;
    } else if (field == "mxcsr") {
      live.mxcsr = true;
    } else {
      return false;
    }
    if (comma == std::string_view::npos) {
      return true;
    }
    text.remove_prefix(comma + 1);
  }
}

// Comma-separated section names for --private-section.
bool parseSectionNames(std::string_view text, std::vector<std::string>& names) {
  while (true) {
    const std::size_t comma = text.find(',');
    if (text.empty() || comma == 0) {
      return false;
    }
    names.emplace_back(text.substr(0, comma));
    if (comma == std::string_view::npos) {
      return true;
    }
    text.remove_prefix(comma + 1);
  }
}

std::optional<std::vector<std::uint8_t>> readBinaryFile(const fs::path& path,
                                                        std::string& error) {
  std::ifstream input(path, std::ios::binary | std::ios::ate);
  if (!input) {
    error = "unable to open input file '" + path.string() + "'";
    return std::nullopt;
  }

  const std::streamoff end = input.tellg();
  if (end < 0) {
    error = "unable to determine the size of input file '" + path.string() + "'";
    return std::nullopt;
  }
  const auto length = static_cast<std::uintmax_t>(end);
  if (length > std::numeric_limits<std::size_t>::max()) {
    error = "input file is too large to read: '" + path.string() + "'";
    return std::nullopt;
  }

  std::vector<std::uint8_t> bytes(static_cast<std::size_t>(length));
  input.seekg(0, std::ios::beg);
  if (!input) {
    error = "unable to seek input file '" + path.string() + "'";
    return std::nullopt;
  }

  std::size_t offset = 0;
  while (offset < bytes.size()) {
    const auto remaining = bytes.size() - offset;
    const auto chunk = static_cast<std::streamsize>(std::min<std::size_t>(
        remaining, static_cast<std::size_t>(std::numeric_limits<std::streamsize>::max())));
    input.read(reinterpret_cast<char*>(bytes.data() + offset), chunk);
    if (input.gcount() != chunk) {
      error = "unable to read the complete input file '" + path.string() + "'";
      return std::nullopt;
    }
    offset += static_cast<std::size_t>(chunk);
  }

  return bytes;
}

fs::path uniqueSiblingPath(const fs::path& target, std::string_view role,
                           std::error_code& error) {
  static std::uint64_t sequence = 0;
  const auto tick = static_cast<std::uint64_t>(
      std::chrono::steady_clock::now().time_since_epoch().count());

  for (unsigned int attempt = 0; attempt < 100; ++attempt) {
    const std::string name = "." + target.filename().string() + "." +
                             std::string(role) + "." + std::to_string(tick) + "." +
                             std::to_string(++sequence);
    fs::path candidate = target.parent_path() / name;
    const bool exists = fs::exists(candidate, error);
    if (error) {
      return {};
    }
    if (!exists) {
      return candidate;
    }
  }

  error = std::make_error_code(std::errc::file_exists);
  return {};
}

bool writeTemporaryFile(const fs::path& path, std::string_view contents,
                        std::string& error) {
  std::ofstream output(path, std::ios::binary | std::ios::trunc);
  if (!output) {
    error = "unable to create temporary output file '" + path.string() + "'";
    return false;
  }

  std::size_t offset = 0;
  while (offset < contents.size()) {
    const auto remaining = contents.size() - offset;
    const auto chunk = static_cast<std::streamsize>(std::min<std::size_t>(
        remaining, static_cast<std::size_t>(std::numeric_limits<std::streamsize>::max())));
    output.write(contents.data() + offset, chunk);
    if (!output) {
      error = "unable to write temporary output file '" + path.string() + "'";
      output.close();
      return false;
    }
    offset += static_cast<std::size_t>(chunk);
  }

  output.flush();
  if (!output) {
    error = "unable to flush temporary output file '" + path.string() + "'";
    output.close();
    return false;
  }
  output.close();
  if (!output) {
    error = "unable to close temporary output file '" + path.string() + "'";
    return false;
  }
  return true;
}

void removeIfPresent(const fs::path& path) {
  if (path.empty()) {
    return;
  }
  std::error_code ignored;
  fs::remove(path, ignored);
}

void writeJsonString(std::ostream& output, std::string_view text) {
  constexpr char hex[] = "0123456789abcdef";
  output << '"';
  for (const unsigned char byte : text) {
    if (byte == '"' || byte == '\\') {
      output << '\\' << static_cast<char>(byte);
    } else if (byte <= 0x1f) {
      output << "\\u00" << hex[byte >> 4] << hex[byte & 0xf];
    } else {
      output << static_cast<char>(byte);
    }
  }
  output << '"';
}

void writeJsonAddress(std::ostream& output, mergen::v2::Va address) {
  output << "\"0x" << std::hex << address.value << std::dec << '"';
}

// Diagnostic text embeds argv and path bytes in the process's narrow encoding.
std::string nativeToUtf8(std::string_view text) {
#ifdef _WIN32
  if (std::all_of(text.begin(), text.end(),
                  [](unsigned char byte) { return byte < 0x80; })) {
    return std::string(text);
  }
  const int length = static_cast<int>(text.size());
  std::wstring wide(static_cast<std::size_t>(length), L'\0');
  const int wide_length =
      MultiByteToWideChar(CP_ACP, 0, text.data(), length, wide.data(), length);
  std::string utf8(static_cast<std::size_t>(wide_length) * 3, '\0');
  utf8.resize(static_cast<std::size_t>(WideCharToMultiByte(
      CP_UTF8, 0, wide.data(), wide_length, utf8.data(),
      static_cast<int>(utf8.size()), nullptr, nullptr)));
  return utf8;
#else
  return std::string(text);
#endif
}

// One request's failure channel: the stderr line, or with --json the sole
// stdout object. Every exit path that is not a publication goes through it.
struct Reporter {
  bool json = false;

  int fail(std::string_view stage, std::string_view code, std::uint64_t address,
           std::string_view message) const {
    if (!json) {
      std::cerr << "stage=" << stage << " code=" << code << " address=0x"
                << std::hex << address << std::dec << " message=" << message << '\n';
      return 1;
    }
    std::ostringstream response;
    response << "{\"schema_version\":1,\"status\":\"error\",\"error\":{\"stage\":";
    writeJsonString(response, stage);
    response << ",\"code\":";
    writeJsonString(response, code);
    response << ",\"address\":";
    writeJsonAddress(response, mergen::v2::Va{address});
    response << ",\"message\":";
    writeJsonString(response, nativeToUtf8(message));
    response << "}}\n";
    std::cout << std::move(response).str() << std::flush;
    return 1;
  }

  int fail(const mergen::v2::Diagnostic& diagnostic) const {
    return fail(mergen::v2::stageName(diagnostic.stage),
                mergen::v2::codeName(diagnostic.code), diagnostic.address.value,
                diagnostic.message);
  }
};

std::string_view modeName(mergen::v2::LiftMode mode) {
  return mode == mergen::v2::LiftMode::Static ? "static" : "guarded";
}

std::string_view memoryName(mergen::v2::MemoryModel memory) {
  return memory == mergen::v2::MemoryModel::Flat ? "flat" : "callback";
}

std::string_view flowName(mergen::v2::FlowKind flow) {
  using mergen::v2::FlowKind;
  switch (flow) {
  case FlowKind::Fallthrough: return "fallthrough";
  case FlowKind::DirectBranch: return "direct_branch";
  case FlowKind::IndirectBranch: return "indirect_branch";
  case FlowKind::ConditionalBranch: return "conditional_branch";
  case FlowKind::Call: return "call";
  case FlowKind::IndirectCall: return "indirect_call";
  case FlowKind::Return: return "return";
  case FlowKind::Interrupt: return "interrupt";
  }
  std::terminate();
}

std::string_view evidenceName(mergen::v2::RecoveryEvidence evidence) {
  using mergen::v2::RecoveryEvidence;
  switch (evidence) {
  case RecoveryEvidence::Proven: return "proven";
  case RecoveryEvidence::RuntimeGuarded: return "runtime_guarded";
  case RecoveryEvidence::Unknown: return "unknown";
  }
  std::terminate();
}

void writeJsonBlocks(std::ostream& output, const std::vector<std::string>& blocks) {
  output << '[';
  for (std::size_t index = 0; index < blocks.size(); ++index) {
    if (index != 0) {
      output << ", ";
    }
    writeJsonString(output, blocks[index]);
  }
  output << ']';
}

void writeSectionNames(std::ostream& output, const std::vector<std::string>& names) {
  output << '[';
  for (std::size_t index = 0; index < names.size(); ++index) {
    output << (index == 0 ? "" : ", ");
    writeJsonString(output, names[index]);
  }
  output << ']';
}

std::string renderRecoveryReport(const mergen::v2::RecoveryReport& report) {
  std::ostringstream output;
  output << "{\n  \"schema_version\": 1,\n  \"scope\": \"emitted_paths\",\n  \"entry\": ";
  writeJsonAddress(output, report.entry);
  output << ",\n  \"options\": {\"mode\": ";
  writeJsonString(output, modeName(report.options.mode));
  output << ", \"memory\": ";
  writeJsonString(output, memoryName(report.options.memory));
  output << ", \"host_calls\": " << (report.options.host_calls ? "true" : "false")
         << ", \"recover_dispatch\": " << (report.options.recover_dispatch ? "true" : "false")
         << ", \"prefer_loops\": " << (report.options.prefer_loops ? "true" : "false")
         << ", \"stack_outside_image\": "
         << (report.options.stack_outside_image ? "true" : "false")
         << ", \"private_sections\": ";
  writeSectionNames(output, report.options.private_sections);
  output << ", \"private_stack\": " << (report.options.private_stack ? "true" : "false");
  output << ", \"private_memory_removed\": "
         << (report.private_memory_removed ? "true" : "false")
         << ", \"dispatch_targets\": [";
  bool first_target = true;
  for (const auto& [source, destinations] : report.options.dispatch_targets) {
    for (const auto target : destinations) {
      output << (first_target ? "" : ", ") << "{\"source\": ";
      writeJsonAddress(output, source);
      output << ", \"target\": ";
      writeJsonAddress(output, target);
      output << '}';
      first_target = false;
    }
  }
  output << "]},\n  \"mapping_semantics\": \"surviving_instruction_metadata\",\n"
            "  \"instructions\": [";
  for (std::size_t index = 0; index < report.instructions.size(); ++index) {
    const auto& instruction = report.instructions[index];
    output << (index == 0 ? "\n    " : ",\n    ") << "{\"address\": ";
    writeJsonAddress(output, instruction.address);
    output << ", \"size\": " << static_cast<unsigned int>(instruction.length)
           << ", \"flow\": ";
    writeJsonString(output, flowName(instruction.flow));
    output << ", \"raw_blocks\": ";
    writeJsonBlocks(output, instruction.raw_blocks);
    output << ", \"optimized_blocks\": ";
    writeJsonBlocks(output, instruction.optimized_blocks);
    output << '}';
  }
  output << (report.instructions.empty() ? "],\n" : "\n  ],\n")
         << "  \"events\": [";
  for (std::size_t index = 0; index < report.events.size(); ++index) {
    const auto& event = report.events[index];
    output << (index == 0 ? "\n    " : ",\n    ") << "{\"source\": ";
    writeJsonAddress(output, event.source);
    output << ", \"kind\": ";
    writeJsonString(output, event.kind);
    output << ", \"evidence\": ";
    writeJsonString(output, evidenceName(event.evidence));
    output << ", \"target\": ";
    if (event.target) {
      writeJsonAddress(output, *event.target);
    } else {
      output << "null";
    }
    output << ", \"exit_code\": ";
    if (event.exit_code) {
      output << *event.exit_code;
    } else {
      output << "null";
    }
    output << '}';
  }
  output << (report.events.empty() ? "]\n" : "\n  ]\n") << "}\n";
  return std::move(output).str();
}

std::string rollBack(std::array<PendingArtifact, 4>& artifacts) {
  std::string rollback_error;
  for (auto& artifact : artifacts) {
    if (!artifact.target_touched) {
      continue;
    }

    std::error_code error;
    fs::remove(artifact.target, error);
    if (error && rollback_error.empty()) {
      rollback_error = "unable to remove incomplete artifact '" +
                       artifact.target.string() + "': " + error.message();
    }

    if (artifact.had_original) {
      error.clear();
      fs::rename(artifact.backup, artifact.target, error);
      if (error && rollback_error.empty()) {
        rollback_error = "unable to restore original artifact '" +
                         artifact.target.string() + "': " + error.message();
      } else if (!error) {
        artifact.backup.clear();
      }
    }
  }
  return rollback_error;
}

// The --json success object. It summarizes the report rather than repeating
// its arrays; emitted_paths/not_run mark what a lift does not establish.
std::string renderLiftResponse(const mergen::v2::RecoveryReport& recovery,
                               const mergen::v2::LiftLimits& limits,
                               std::uint64_t optimized_instructions,
                               std::chrono::microseconds lift_time,
                               const fs::path& artifact_root) {
  const mergen::v2::LiftOptions& options = recovery.options;
  std::ostringstream output;
  output << "{\"schema_version\":1,\"status\":\"lifted\",\"scope\":\"emitted_paths\","
            "\"semantic_validation\":\"not_run\",\"entry\":";
  writeJsonAddress(output, recovery.entry);
  output << ",\"options\":{\"mode\":";
  writeJsonString(output, modeName(options.mode));
  output << ",\"memory\":";
  writeJsonString(output, memoryName(options.memory));
  std::size_t profile_pairs = 0;
  for (const auto& [source, destinations] : options.dispatch_targets) {
    profile_pairs += destinations.size();
  }
  output << ",\"host_calls\":" << (options.host_calls ? "true" : "false")
         << ",\"recover_dispatch\":" << (options.recover_dispatch ? "true" : "false")
         << ",\"prefer_loops\":" << (options.prefer_loops ? "true" : "false")
         << ",\"stack_outside_image\":" << (options.stack_outside_image ? "true" : "false")
         << ",\"private_sections\":";
  writeSectionNames(output, options.private_sections);
  output << ",\"private_stack\":" << (options.private_stack ? "true" : "false");
  output << ",\"private_memory_removed\":"
         << (recovery.private_memory_removed ? "true" : "false")
         << ",\"dispatch_profile_pairs\":" << profile_pairs << ",\"live_out\":[";
  bool first_field = true;
  const auto liveField = [&output, &first_field](bool live, std::string_view name) {
    if (live) {
      output << (first_field ? "" : ",");
      writeJsonString(output, name);
      first_field = false;
    }
  };
  for (std::size_t gpr = 0; gpr < kGprNames.size(); ++gpr) {
    liveField(((options.live.gprs >> gpr) & 1u) != 0, kGprNames[gpr]);
  }
  liveField(options.live.rip, "rip");
  liveField(options.live.rflags, "rflags");
  liveField(options.live.xmm, "xmm");
  liveField(options.live.mxcsr, "mxcsr");

  std::vector<std::uint32_t> exit_codes;
  for (const auto& event : recovery.events) {
    if (event.exit_code) {
      exit_codes.push_back(*event.exit_code);
    }
  }
  std::sort(exit_codes.begin(), exit_codes.end());
  exit_codes.erase(std::unique(exit_codes.begin(), exit_codes.end()), exit_codes.end());
  // Limits are decimal strings: a JSON number reader may not hold a uint64.
  output << "]},\"limits\":{\"max_instructions\":\"" << limits.max_instructions
         << "\",\"max_bytes\":\"" << limits.max_bytes
         << "\"},\"mapped_instructions\":" << recovery.instructions.size()
         << ",\"optimized_instructions\":" << optimized_instructions
         << ",\"reported_exit_codes\":[";
  for (std::size_t index = 0; index < exit_codes.size(); ++index) {
    output << (index == 0 ? "" : ",") << exit_codes[index];
  }
  output << "],\"lift_us\":" << lift_time.count() << ",\"artifacts\":{";
  for (std::size_t index = 0; index < kArtifactFiles.size(); ++index) {
    output << (index == 0 ? "" : ",");
    writeJsonString(output, kArtifactKeys[index]);
    output << ':';
    const std::u8string path = (artifact_root / kArtifactFiles[index]).u8string();
    writeJsonString(output, {reinterpret_cast<const char*>(path.data()), path.size()});
  }
  output << "}}\n";
  return std::move(output).str();
}

// Claims a leaf that did not exist, so one run owns everything inside it.
// Returns the failure code, or an empty view once the leaf is claimed.
std::string_view claimOutputDirectory(const fs::path& directory, std::string& error) {
  std::error_code failure;
  if (const fs::path parent = directory.parent_path(); !parent.empty()) {
    fs::create_directories(parent, failure);
  }
  if (!failure) {
    if (fs::create_directory(directory, failure)) {
      return {};
    }
    if (!failure || failure == std::errc::file_exists) {
      error = "output directory '" + directory.string() + "' already exists";
      return "io.output_exists";
    }
  }
  error = "unable to create output directory '" + directory.string() +
          "': " + failure.message();
  return "io.create_output_dir_failed";
}

bool writeArtifactsAtomically(const fs::path& directory, std::string_view raw_ir,
                             std::string_view optimized_ir,
                             std::string_view recovery_json, std::string& error) {
  constexpr std::string_view empty_diagnostics = "{\n  \"diagnostics\": []\n}\n";
  std::array<PendingArtifact, 4> artifacts{{
      {directory / kArtifactFiles[0], raw_ir},
      {directory / kArtifactFiles[1], optimized_ir},
      {directory / kArtifactFiles[2], empty_diagnostics},
      {directory / kArtifactFiles[3], recovery_json},
  }};

  for (auto& artifact : artifacts) {
    std::error_code path_error;
    artifact.temporary = uniqueSiblingPath(artifact.target, "tmp", path_error);
    if (path_error) {
      error = "unable to reserve a temporary path for '" + artifact.target.string() +
              "': " + path_error.message();
      for (const auto& pending : artifacts) {
        removeIfPresent(pending.temporary);
      }
      return false;
    }
    if (!writeTemporaryFile(artifact.temporary, artifact.contents, error)) {
      for (const auto& pending : artifacts) {
        removeIfPresent(pending.temporary);
      }
      return false;
    }
  }

  for (auto& artifact : artifacts) {
    std::error_code path_error;
    artifact.had_original = fs::exists(artifact.target, path_error);
    if (path_error) {
      error = "unable to inspect output path '" + artifact.target.string() +
              "': " + path_error.message();
      for (const auto& pending : artifacts) {
        removeIfPresent(pending.temporary);
        removeIfPresent(pending.backup);
      }
      return false;
    }
    if (!artifact.had_original) {
      continue;
    }

    artifact.backup = uniqueSiblingPath(artifact.target, "bak", path_error);
    if (path_error) {
      error = "unable to reserve a backup path for '" + artifact.target.string() +
              "': " + path_error.message();
      for (const auto& pending : artifacts) {
        removeIfPresent(pending.temporary);
        removeIfPresent(pending.backup);
      }
      return false;
    }
    fs::copy_file(artifact.target, artifact.backup, fs::copy_options::none, path_error);
    if (path_error) {
      error = "unable to preserve existing artifact '" + artifact.target.string() +
              "': " + path_error.message();
      for (const auto& pending : artifacts) {
        removeIfPresent(pending.temporary);
        removeIfPresent(pending.backup);
      }
      return false;
    }
  }

  for (auto& artifact : artifacts) {
    std::error_code replace_error;
    fs::rename(artifact.temporary, artifact.target, replace_error);
    if (replace_error && artifact.had_original) {
      replace_error.clear();
      fs::remove(artifact.target, replace_error);
      if (!replace_error) {
        artifact.target_touched = true;
        fs::rename(artifact.temporary, artifact.target, replace_error);
      }
    }

    if (replace_error) {
      error = "unable to replace artifact '" + artifact.target.string() +
              "': " + replace_error.message();
      const std::string rollback_error = rollBack(artifacts);
      if (!rollback_error.empty()) {
        error += "; " + rollback_error;
      }
      for (const auto& pending : artifacts) {
        removeIfPresent(pending.temporary);
        if (!pending.target_touched) {
          removeIfPresent(pending.backup);
        }
      }
      return false;
    }
    artifact.target_touched = true;
    artifact.temporary.clear();
  }

  for (const auto& artifact : artifacts) {
    removeIfPresent(artifact.backup);
  }
  return true;
}

} // namespace

int main(int argc, char** argv) {
  constexpr std::string_view json_switch = "--json";
  // Decided before any option is validated, so every failure below already
  // answers in the requested form. A leading --json is always the switch,
  // even with operands missing; a file of that name is spelled ./--json.
  const bool leading_json = argc > 1 && argv[1] == json_switch;
  Reporter report{leading_json};
  for (int scan = 2; !report.json && scan < argc - 2; ++scan) {
    report.json = argv[scan] == json_switch;
  }

  mergen::v2::LiftOptions options;
  mergen::v2::LiftLimits limits;
  std::optional<std::string_view> dispatch_profile;
  std::optional<std::string_view> output_dir;
  bool json_seen = false;
  // Options precede the two positionals, so a PE path may still start with '-'.
  int index = 1;
  for (; argc - index > 2 || (index == 1 && leading_json); ++index) {
    const std::string_view argument(argv[index]);
    constexpr std::string_view live_prefix = "--live-out=";
    constexpr std::string_view instructions_prefix = "--max-instructions=";
    constexpr std::string_view bytes_prefix = "--max-bytes=";
    constexpr std::string_view profile_prefix = "--dispatch-profile=";
    constexpr std::string_view output_prefix = "--output-dir=";
    constexpr std::string_view private_prefix = "--private-section=";
    if (argument == json_switch) {
      if (json_seen) {
        return report.fail("cli", "cli.invalid_arguments", 0, "--json given more than once");
      }
      json_seen = true;
    } else if (argument.starts_with(output_prefix)) {
      if (output_dir) {
        return report.fail("cli", "cli.invalid_arguments", 0,
                           "--output-dir given more than once");
      }
      output_dir = argument.substr(output_prefix.size());
      if (output_dir->empty()) {
        return report.fail("cli", "cli.invalid_output_dir", 0,
                           "--output-dir requires a non-empty path");
      }
    } else if (argument == "--static") {
      options.mode = mergen::v2::LiftMode::Static;
    } else if (argument == "--flat") {
      options.memory = mergen::v2::MemoryModel::Flat;
    } else if (argument == "--host-calls") {
      options.host_calls = true;
    } else if (argument == "--recover-dispatch") {
      options.recover_dispatch = true;
    } else if (argument == "--prefer-loops") {
      options.prefer_loops = true;
    } else if (argument == "--stack-outside-image") {
      options.stack_outside_image = true;
    } else if (argument == "--private-stack") {
      options.private_stack = true;
    } else if (argument.starts_with(private_prefix)) {
      if (!parseSectionNames(argument.substr(private_prefix.size()), options.private_sections)) {
        return report.fail("cli", "cli.invalid_arguments", 0,
                           "--private-section requires comma-separated section names");
      }
    } else if (argument.starts_with(profile_prefix)) {
      dispatch_profile = argument.substr(profile_prefix.size());
    } else if (argument.starts_with(instructions_prefix) ||
               argument.starts_with(bytes_prefix)) {
      const bool instructions = argument.starts_with(instructions_prefix);
      const auto text = argument.substr(
          instructions ? instructions_prefix.size() : bytes_prefix.size());
      std::uint64_t value = 0;
      if (!parseEntryVa(text, value) || value == 0) {
        return report.fail("cli", "cli.invalid_limit", 0,
                           "expected a positive integer in '" + std::string(argument) + "'");
      }
      (instructions ? limits.max_instructions : limits.max_bytes) = value;
    } else if (argument.starts_with(live_prefix)) {
      if (!parseLiveOutputs(argument.substr(live_prefix.size()), options.live)) {
        return report.fail("cli", "cli.invalid_live_out", 0,
                           "invalid --live-out field list '" +
                               std::string(argument.substr(live_prefix.size())) + "'");
      }
    } else {
      break;
    }
  }
  if (argc - index != 2) {
    return report.fail(
        "cli", "cli.invalid_arguments", 0,
        "usage: mergen_v2 [--json] [--output-dir=<path>] [--static] [--flat] "
        "[--host-calls] [--recover-dispatch] [--prefer-loops] [--stack-outside-image] "
        "[--private-section=<names>] [--private-stack] [--dispatch-profile=<path>] "
        "[--live-out=<fields>] [--max-instructions=<count>] [--max-bytes=<count>] "
        "<pe-file> <entry-va>");
  }

  const int file_index = index;
  const int entry_index = index + 1;
  std::uint64_t entry_va = 0;
  if (!parseEntryVa(argv[entry_index], entry_va)) {
    return report.fail("cli", "cli.invalid_entry_va", 0,
                       std::string("invalid entry VA '") + argv[entry_index] + "'");
  }

  try {
    std::string io_error;
    if (dispatch_profile &&
        !readDispatchProfile(fs::path(*dispatch_profile), options.dispatch_targets, io_error)) {
      return report.fail("cli", "cli.invalid_dispatch_profile", entry_va, io_error);
    }
    auto image = readBinaryFile(fs::path(argv[file_index]), io_error);
    if (!image) {
      return report.fail("io", "io.read_failed", entry_va, io_error);
    }

    mergen::v2::LiftService service;
    mergen::v2::LiftRequest request{std::move(*image), mergen::v2::Va{entry_va}};
    request.options = std::move(options);
    request.limits = limits;
    // Engine time only: optimization included, file I/O and reporting excluded.
    const auto lift_start = std::chrono::steady_clock::now();
    auto result = service.lift(std::move(request));
    const auto lift_time = std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now() - lift_start);
    if (!result) {
      return report.fail(result.error());
    }

    const mergen::v2::RecoveryReport& recovery = result.value().recovery;
    const std::string recovery_json = renderRecoveryReport(recovery);
    // An empty directory keeps the caller's working directory and its
    // replace-in-place behavior; --output-dir publishes into a leaf it creates.
    fs::path directory;
    if (output_dir) {
      directory = fs::path(*output_dir).lexically_normal();
      if (!directory.has_filename()) {
        directory = directory.parent_path();
      }
    }
    // Rendered before anything is published, so no failure can follow it.
    std::string response;
    if (report.json) {
      response = renderLiftResponse(
          recovery, limits, result.value().optimized_instructions, lift_time,
          directory.empty() ? fs::current_path() : fs::absolute(directory));
    }
    if (output_dir) {
      const std::string_view claim_failure = claimOutputDirectory(directory, io_error);
      if (!claim_failure.empty()) {
        return report.fail("io", claim_failure, entry_va, io_error);
      }
    }
    if (!writeArtifactsAtomically(directory, result.value().raw_ir,
                                  result.value().optimized_ir, recovery_json, io_error)) {
      if (output_dir) {
        // Only the leaf claimed above, and only while it is still empty.
        std::error_code ignored;
        fs::remove(directory, ignored);
      }
      return report.fail("io", "io.write_failed", entry_va, io_error);
    }
    std::cout << response << std::flush;
  } catch (const std::exception& exception) {
    return report.fail("cli", "cli.unexpected_error", entry_va, exception.what());
  } catch (...) {
    return report.fail("cli", "cli.unexpected_error", entry_va, "unknown error");
  }

  return 0;
}
