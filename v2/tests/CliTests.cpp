#include "support/PeFixtureBuilder.hpp"
#include "support/TestSupport.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iostream>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

#ifdef _WIN32
#include <process.h>
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#endif

namespace {

namespace fs = std::filesystem;
using namespace mergen::v2::tests::support;

constexpr std::string_view kEntryArgument = "0x140001000";

bool writeBinary(const fs::path& path, const std::vector<std::uint8_t>& bytes) {
  std::ofstream output(path, std::ios::binary | std::ios::trunc);
  output.write(reinterpret_cast<const char*>(bytes.data()),
               static_cast<std::streamsize>(bytes.size()));
  return static_cast<bool>(output);
}

std::string readText(const fs::path& path) {
  std::ifstream input(path, std::ios::binary);
  return std::string(std::istreambuf_iterator<char>(input),
                     std::istreambuf_iterator<char>());
}

#ifndef _WIN32
std::string shellQuote(std::string_view argument) {
  std::string quoted = "'";
  for (const char character : argument) {
    if (character == '\'') {
      quoted += "'\\''";
    } else {
      quoted += character;
    }
  }
  quoted += '\'';
  return quoted;
}
#endif

int runCli(const fs::path& executable,
           std::initializer_list<std::string_view> arguments) {
  const std::string executable_text = executable.string();
#ifdef _WIN32
  const auto quote = [](std::string_view argument) {
    std::string result;
    result.reserve(argument.size() * 2 + 2);
    result += '"';
    std::size_t slashes = 0;
    for (char character : argument) {
      if (character == '\\') {
        ++slashes;
        continue;
      }
      result.append(character == '"' ? slashes * 2 + 1 : slashes, '\\');
      result += character;
      slashes = 0;
    }
    result.append(slashes * 2, '\\');
    result += '"';
    return result;
  };
  std::vector<std::string> owned_arguments;
  owned_arguments.reserve(arguments.size() + 1);
  owned_arguments.push_back(quote(executable_text));
  for (const std::string_view argument : arguments) {
    owned_arguments.push_back(quote(argument));
  }
  std::vector<const char*> argv;
  argv.reserve(owned_arguments.size() + 1);
  for (const std::string& argument : owned_arguments) {
    argv.push_back(argument.c_str());
  }
  argv.push_back(nullptr);
  return static_cast<int>(_spawnv(_P_WAIT, executable_text.c_str(), argv.data()));
#else
  std::string command = shellQuote(executable_text);
  for (const std::string_view argument : arguments) {
    command += " " + shellQuote(argument);
  }
  return std::system(command.c_str());
#endif
}

bool artifactsExist(const fs::path& directory) {
  return fs::exists(directory / "output_no_opts.ll") &&
         fs::exists(directory / "output.ll") &&
         fs::exists(directory / "output_diagnostics.json") &&
         fs::exists(directory / "output_recovery.json");
}

bool artifactsAbsent(const fs::path& directory) {
  return !fs::exists(directory / "output_no_opts.ll") &&
         !fs::exists(directory / "output.ll") &&
         !fs::exists(directory / "output_diagnostics.json") &&
         !fs::exists(directory / "output_recovery.json");
}

bool testSuccessfulInvocation(const fs::path& executable,
                              const fs::path& workspace) {
  const fs::path directory = workspace / "success";
  fs::create_directories(directory);
  const auto image = makePe({0xb8, 0x07, 0x00, 0x00, 0x00,
                             0x05, 0x05, 0x00, 0x00, 0x00, 0xc3});
  if (!expect(writeBinary(directory / "input.pe", image) &&
                  writeBinary(directory / "-input.pe", image),
              "success fixtures are written")) {
    return false;
  }

  const fs::path previous = fs::current_path();
  fs::current_path(directory);
  const int first_exit_code = runCli(executable, {"input.pe", kEntryArgument});
  const int dash_filename_exit_code =
      runCli(executable, {"-input.pe", kEntryArgument});
  const std::string first_raw_ir =
      fs::exists(directory / "output_no_opts.ll")
          ? readText(directory / "output_no_opts.ll")
          : std::string{};
  const std::string first_optimized_ir =
      fs::exists(directory / "output.ll") ? readText(directory / "output.ll")
                                           : std::string{};
  const std::string first_diagnostics =
      fs::exists(directory / "output_diagnostics.json")
          ? readText(directory / "output_diagnostics.json")
          : std::string{};
  const std::string first_recovery =
      fs::exists(directory / "output_recovery.json")
          ? readText(directory / "output_recovery.json") : std::string{};
  const int static_exit_code =
      runCli(executable, {"--static", "input.pe", kEntryArgument});
  const int flat_exit_code = runCli(
      executable, {"--static", "--flat", "--live-out=rax,rip", "input.pe", kEntryArgument});
  const std::string flat_recovery = readText(directory / "output_recovery.json");
  const int second_exit_code = runCli(executable, {"input.pe", kEntryArgument});
  fs::current_path(previous);

  bool ok = true;
  ok &= expect(first_exit_code == 0, "CLI succeeds for a supported PE image");
  ok &= expect(second_exit_code == 0,
               "CLI repeated invocation succeeds for a supported PE image");
  ok &= expect(dash_filename_exit_code == 0,
               "CLI accepts dash-prefixed static PE filenames");
  ok &= expect(static_exit_code == 0, "CLI accepts explicit --static mode");
  ok &= expect(flat_exit_code == 0, "CLI accepts --flat and --live-out options");
  ok &= expect(artifactsExist(directory),
               "successful CLI invocation creates every output artifact");
  if (artifactsExist(directory)) {
    const std::string raw_ir = readText(directory / "output_no_opts.ll");
    const std::string optimized_ir = readText(directory / "output.ll");
    const std::string diagnostics =
        readText(directory / "output_diagnostics.json");
    const std::string recovery = readText(directory / "output_recovery.json");
    ok &= expect(raw_ir == first_raw_ir,
                 "repeated CLI invocation preserves raw IR bytes");
    ok &= expect(optimized_ir == first_optimized_ir,
                 "repeated CLI invocation preserves output IR bytes");
    ok &= expect(diagnostics == first_diagnostics,
                 "repeated CLI invocation preserves diagnostics bytes");
    ok &= expect(recovery == first_recovery,
                 "repeated CLI invocation preserves deterministic recovery bytes");
    ok &= expect(recovery.find("\"schema_version\": 1") != std::string::npos &&
                     recovery.find("\"scope\": \"emitted_paths\"") != std::string::npos &&
                     recovery.find("\"entry\": \"0x140001000\"") != std::string::npos &&
                     recovery.find("\"mapping_semantics\": \"surviving_instruction_metadata\"") !=
                         std::string::npos,
                 "recovery JSON identifies schema, scope, entry, and mapping semantics");
    ok &= expect(recovery.find("\"mode\": \"guarded\"") != std::string::npos &&
                     recovery.find("\"memory\": \"callback\"") != std::string::npos &&
                     recovery.find("\"host_calls\": false") != std::string::npos &&
                     recovery.find("\"recover_dispatch\": false") != std::string::npos &&
                     recovery.find("\"dispatch_targets\": []") != std::string::npos,
                 "recovery JSON records actual default options");
    ok &= expect(recovery.find("\"address\": \"0x14000100a\", \"size\": 1, \"flow\": \"return\"") !=
                         std::string::npos &&
                     recovery.find("\"raw_blocks\": [") != std::string::npos &&
                     recovery.find("\"optimized_blocks\": [") != std::string::npos &&
                     recovery.find("\"source\": \"0x14000100a\", \"kind\": \"handoff\", "
                                   "\"evidence\": \"unknown\", \"target\": null, \"exit_code\": 1") !=
                         std::string::npos,
                 "recovery JSON serializes guest mapping and root return evidence");
    ok &= expect(flat_recovery.find("\"mode\": \"static\"") != std::string::npos &&
                     flat_recovery.find("\"memory\": \"flat\"") != std::string::npos,
                 "recovery JSON records requested static and flat options");
    ok &= expect(raw_ir.find("define i32 @lifted(ptr %state, ptr %memory)") !=
                     std::string::npos,
                 "raw CLI artifact uses the versioned CPU-state ABI");
    ok &= expect(optimized_ir.find("@lifted(") != std::string::npos,
                 "optimized CLI artifact preserves the ABI entry point");
    ok &= expect(diagnostics == "{\n  \"diagnostics\": []\n}\n",
                 "successful CLI diagnostics artifact is empty");
  }
  return ok;
}

bool testUnsupportedOpcodeLeavesNoArtifacts(const fs::path& executable,
                                             const fs::path& workspace) {
  const fs::path directory = workspace / "unsupported";
  fs::create_directories(directory);
  if (!expect(writeBinary(directory / "input.pe", makePe({0xf4})),
              "unsupported-opcode fixture is written")) {
    return false;
  }

  const fs::path previous = fs::current_path();
  fs::current_path(directory);
  const int exit_code = runCli(executable, {"input.pe", kEntryArgument});
  fs::current_path(previous);

  bool ok = true;
  ok &= expect(exit_code != 0, "CLI fails for an unsupported opcode");
  ok &= expect(artifactsAbsent(directory),
               "unsupported-opcode failure leaves no output artifacts");
  return ok;
}

bool testAutomaticIndirectInvocation(const fs::path& executable,
                                    const fs::path& workspace) {
  const fs::path directory = workspace / "indirect_automatic";
  fs::create_directories(directory);
  // mov rax, 0x14000100c; jmp rax; ret
  const auto image = makePe({0x48, 0xb8, 0x0c, 0x10, 0x00, 0x40, 0x01,
                             0x00, 0x00, 0x00, 0xff, 0xe0, 0xc3});
  if (!expect(writeBinary(directory / "input.pe", image),
              "indirect fixture is written")) {
    return false;
  }

  const fs::path previous = fs::current_path();
  fs::current_path(directory);
  const int exit_code = runCli(executable, {"input.pe", kEntryArgument});
  fs::current_path(previous);
  bool ok = true;
  ok &= expect(exit_code == 0 && artifactsExist(directory),
               "ordinary CLI invocation resolves a constant indirect jump");
  if (artifactsExist(directory)) {
    ok &= expect(readText(directory / "output_diagnostics.json") ==
                     "{\n  \"diagnostics\": []\n}\n",
                 "automatic lift publishes successful diagnostics");
    const std::string recovery = readText(directory / "output_recovery.json");
    ok &= expect(recovery.find("\"source\": \"0x14000100a\", \"kind\": \"indirect_target\", "
                               "\"evidence\": \"proven\", \"target\": \"0x14000100c\", "
                               "\"exit_code\": null") != std::string::npos,
                 "bounded indirect dispatch reports its concrete proven target");
  }
  return ok;
}

// ADR 0011: an unknown indirect target lifts to a runtime handoff exit.
bool testUnknownIndirectTargetHandsOff(const fs::path& executable,
                                       const fs::path& workspace) {
  const fs::path directory = workspace / "indirect_unknown";
  fs::create_directories(directory);
  if (!expect(writeBinary(directory / "input.pe", makePe({0xff, 0xe0, 0xc3})),
              "unknown-target fixture is written")) {
    return false;
  }

  const fs::path previous = fs::current_path();
  fs::current_path(directory);
  const int exit_code =
      runCli(executable, {"input.pe", kEntryArgument});
  fs::current_path(previous);
  bool ok = expect(exit_code == 0 && artifactsExist(directory),
                   "automatic lift publishes an unknown indirect target handoff");
  if (artifactsExist(directory)) {
    const std::string recovery = readText(directory / "output_recovery.json");
    ok &= expect(recovery.find("\"evidence\": \"unknown\", \"target\": null, \"exit_code\": 11") !=
                     std::string::npos,
                 "unknown indirect handoff remains unknown in recovery evidence");
  }
  return ok;
}

bool testHostCallContinuationInvocation(const fs::path& executable,
                                       const fs::path& workspace) {
  const fs::path directory = workspace / "host_call_continuation";
  fs::create_directories(directory);
  // call rax; mov eax, 42; ret. Only lift this safe synthetic image.
  if (!expect(writeBinary(directory / "input.pe",
                          makePe({0xff, 0xd0, 0xb8, 0x2a, 0, 0, 0, 0xc3})),
              "host-call continuation fixture is written")) {
    return false;
  }
  const fs::path previous = fs::current_path();
  fs::current_path(directory);
  const int default_exit = runCli(executable, {"input.pe", kEntryArgument});
  const bool default_artifacts = artifactsExist(directory);
  const int enabled_exit =
      runCli(executable, {"--host-calls", "input.pe", kEntryArgument});
  const bool enabled_artifacts = artifactsExist(directory);
  const int combined_exit = runCli(
      executable, {"--static", "--flat", "--live-out=rax,rip", "--host-calls",
                   "--recover-dispatch", "input.pe", kEntryArgument});
  fs::current_path(previous);

  bool ok = true;
  ok &= expect(default_exit == 0 && default_artifacts,
               "default unknown CALL publishes its handoff artifacts");
  ok &= expect(enabled_exit == 0 && enabled_artifacts,
               "--host-calls publishes successful continuation artifacts");
  ok &= expect(combined_exit == 0 && artifactsExist(directory),
               "--host-calls composes with static, flat, and live-output options");
  if (artifactsExist(directory)) {
    const std::string recovery = readText(directory / "output_recovery.json");
    ok &= expect(recovery.find("\"host_calls\": true") != std::string::npos &&
                     recovery.find("\"recover_dispatch\": true") != std::string::npos &&
                     recovery.find("\"kind\": \"host_call\", \"evidence\": \"unknown\"") !=
                         std::string::npos &&
                     recovery.find("\"kind\": \"host_continuation\", "
                                   "\"evidence\": \"runtime_guarded\"") != std::string::npos,
                 "host-call recovery reports opt-ins and runtime-guarded continuation");
  }
  return ok;
}

bool testHostCallFailurePreservesArtifacts(const fs::path& executable,
                                          const fs::path& workspace) {
  const fs::path directory = workspace / "host_call_failure";
  fs::create_directories(directory);
  // The continuation is unreachable by default, but opt-in must reject HLT.
  if (!expect(writeBinary(directory / "input.pe", makePe({0xff, 0xd0, 0xf4})),
              "unsupported host-call continuation fixture is written")) {
    return false;
  }
  const fs::path previous = fs::current_path();
  fs::current_path(directory);
  const int fresh_failure =
      runCli(executable, {"--host-calls", "input.pe", kEntryArgument});
  bool ok = expect(fresh_failure != 0 && artifactsAbsent(directory),
                   "unsupported host-call continuation publishes no fresh artifacts");
  const int default_exit = runCli(executable, {"input.pe", kEntryArgument});
  const std::string raw_ir = readText(directory / "output_no_opts.ll");
  const std::string optimized_ir = readText(directory / "output.ll");
  const std::string diagnostics = readText(directory / "output_diagnostics.json");
  const std::string recovery = readText(directory / "output_recovery.json");
  const int replacement_failure =
      runCli(executable, {"--host-calls", "input.pe", kEntryArgument});
  fs::current_path(previous);
  ok &= expect(default_exit == 0 && artifactsExist(directory),
               "default CALL handoff still accepts an unreachable unsupported tail");
  ok &= expect(replacement_failure != 0 &&
                   readText(directory / "output_no_opts.ll") == raw_ir &&
                   readText(directory / "output.ll") == optimized_ir &&
                   readText(directory / "output_diagnostics.json") == diagnostics &&
                   readText(directory / "output_recovery.json") == recovery,
               "host-call lift failure preserves prior successful artifacts");
  return ok;
}
bool testRecoveryDestinationFailure(const fs::path& executable,
                                    const fs::path& workspace) {
  const fs::path directory = workspace / "recovery_destination_failure";
  fs::create_directories(directory / "output_recovery.json");
  if (!expect(writeBinary(directory / "input.pe", makePe({0xc3})) &&
                  writeBinary(directory / "output_recovery.json" / "keep", {0x42}),
              "blocked recovery destination fixture is written")) {
    return false;
  }
  const fs::path previous = fs::current_path();
  fs::current_path(directory);
  const int fresh_failure = runCli(executable, {"input.pe", kEntryArgument});
  bool ok = expect(fresh_failure != 0 &&
                       !fs::exists(directory / "output_no_opts.ll") &&
                       !fs::exists(directory / "output.ll") &&
                       !fs::exists(directory / "output_diagnostics.json") &&
                       readText(directory / "output_recovery.json" / "keep") == "B",
                   "blocked report destination publishes no partial fresh artifacts");
  fs::remove_all(directory / "output_recovery.json");
  const int successful_exit = runCli(executable, {"input.pe", kEntryArgument});
  const std::string raw_ir = readText(directory / "output_no_opts.ll");
  const std::string optimized_ir = readText(directory / "output.ll");
  const std::string diagnostics = readText(directory / "output_diagnostics.json");
#ifdef _WIN32
  const std::string recovery = readText(directory / "output_recovery.json");
  // Allow backup reads, but deny rename/delete so publication of the fourth
  // artifact fails after the preceding three have been replaced.
  const HANDLE report = CreateFileW((directory / "output_recovery.json").c_str(),
                                   GENERIC_READ, FILE_SHARE_READ, nullptr,
                                   OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  ok &= expect(report != INVALID_HANDLE_VALUE,
               "prior report can be locked against replacement");
  int replacement_failure = 0;
  if (report != INVALID_HANDLE_VALUE) {
    replacement_failure =
        runCli(executable, {"--static", "input.pe", kEntryArgument});
    CloseHandle(report);
  }
  ok &= expect(replacement_failure != 0 &&
                   readText(directory / "output_recovery.json") == recovery,
               "failed fourth-artifact replacement preserves the old report");
#else
  fs::remove(directory / "output_recovery.json");
  fs::create_directory(directory / "output_recovery.json");
  ok &= expect(writeBinary(directory / "output_recovery.json" / "keep", {0x42}),
               "replacement report destination is blocked");
  const int replacement_failure =
      runCli(executable, {"--static", "input.pe", kEntryArgument});
  ok &= expect(replacement_failure != 0 &&
                   readText(directory / "output_recovery.json" / "keep") == "B",
               "report destination failure preserves its existing directory");
#endif
  fs::current_path(previous);
  ok &= expect(successful_exit == 0 &&
                   readText(directory / "output_no_opts.ll") == raw_ir &&
                   readText(directory / "output.ll") == optimized_ir &&
                   readText(directory / "output_diagnostics.json") == diagnostics,
               "report destination failure restores all preceding artifacts");
  for (const auto& entry : fs::directory_iterator(directory)) {
    ok &= expect(!entry.path().filename().string().starts_with(".output"),
                 "failed report publication removes temporary and backup files");
  }
  return ok;
}

bool testExplicitLimits(const fs::path& executable, const fs::path& workspace) {
  const fs::path directory = workspace / "explicit_limits";
  fs::create_directories(directory);
  if (!expect(writeBinary(directory / "input.pe", makePe({0xb8, 7, 0, 0, 0, 0xc3})),
              "limit fixture is written")) {
    return false;
  }
  const fs::path previous = fs::current_path();
  fs::current_path(directory);
  bool ok = true;
  ok &= expect(runCli(executable, {"--max-instructions=1", "input.pe", kEntryArgument}) != 0 &&
                   artifactsAbsent(directory),
               "instruction exhaustion publishes no partial artifacts");
  ok &= expect(runCli(executable, {"--max-instructions=2", "--max-bytes=5",
                                  "input.pe", kEntryArgument}) != 0 &&
                   artifactsAbsent(directory),
               "byte exhaustion publishes no partial artifacts");
  for (const auto invalid : {"--max-instructions=0", "--max-bytes=-1",
                            "--max-instructions=18446744073709551616",
                            "--max-bytes=6junk", "--max-bytes="}) {
    ok &= expect(runCli(executable, {invalid, "input.pe", kEntryArgument}) != 0 &&
                     artifactsAbsent(directory),
                 "invalid limit fails without artifacts");
  }
  ok &= expect(runCli(executable, {"--max-instructions=2", "--max-bytes=6",
                                  "input.pe", kEntryArgument}) == 0 &&
                   artifactsExist(directory),
               "exact instruction and byte limits permit the complete lift");
  constexpr std::array names{"output.ll", "output_no_opts.ll",
                             "output_diagnostics.json", "output_recovery.json"};
  std::array<std::string, names.size()> before;
  for (std::size_t index = 0; index < names.size(); ++index) {
    before[index] = readText(names[index]);
  }
  ok &= expect(runCli(executable, {"--max-instructions=1", "input.pe", kEntryArgument}) != 0,
               "later exhausted lift fails");
  for (std::size_t index = 0; index < names.size(); ++index) {
    ok &= expect(readText(names[index]) == before[index],
                 "exhaustion preserves the previous successful artifact set");
  }
  fs::current_path(previous);
  return ok;
}

bool testDispatchProfileInvocation(const fs::path& executable,
                                   const fs::path& workspace) {
  const fs::path directory = workspace / "dispatch_profile";
  fs::create_directories(directory);
  // The symbolic JMP target is not statically known; both observed destinations RET.
  if (!expect(writeBinary(directory / "input.pe", makePe({0xff, 0xe0, 0xc3, 0xc3})),
              "dispatch-profile fixture is written")) {
    return false;
  }
  {
    std::ofstream profile(directory / "observed targets.txt");
    profile << "\n \t\r\n0x140001000 0X140001003\n"
               "5368713216 +5368713218\n050000010000 050000010003";
    if (!expect(static_cast<bool>(profile), "dispatch profile is written")) {
      return false;
    }
  }

  const fs::path previous = fs::current_path();
  fs::current_path(directory);
  const int exit_code = runCli(
      executable, {"--dispatch-profile=observed targets.txt", "input.pe", kEntryArgument});
  bool ok = expect(exit_code == 0 && artifactsExist(directory),
                   "CLI accepts a profile without native execution or recovery opt-in");
  if (artifactsExist(directory)) {
    const std::string recovery = readText("output_recovery.json");
    ok &= expect(
        recovery.find("\"address\": \"0x140001002\"") != std::string::npos &&
            recovery.find("\"address\": \"0x140001003\"") != std::string::npos,
        "CLI profile recovers both observed return destinations");
  }
  constexpr std::array names{"output.ll", "output_no_opts.ll",
                             "output_diagnostics.json", "output_recovery.json"};
  std::array<std::string, names.size()> before;
  for (std::size_t index = 0; index < names.size(); ++index) {
    before[index] = readText(names[index]);
  }
  {
    std::ofstream profile("invalid.targets");
    profile << "0x140001000 0x140001002 trailing\n";
  }
  ok &= expect(runCli(executable, {"--dispatch-profile=invalid.targets", "input.pe",
                                   kEntryArgument}) != 0,
               "malformed replacement profile fails");
  for (std::size_t index = 0; index < names.size(); ++index) {
    ok &= expect(readText(names[index]) == before[index],
                 "profile failure preserves the previous successful artifact set");
  }
  fs::current_path(previous);
  return ok;
}

bool testInvalidDispatchProfiles(const fs::path& executable,
                                 const fs::path& workspace) {
  struct Case {
    const char* name;
    std::string_view contents;
  };
  const std::array cases = {
      Case{"empty", ""},
      Case{"blank", "\n \t\r\n"},
      Case{"one_token", "0x140001000\n"},
      Case{"extra_token", "0x140001000 0x140001002 extra\n"},
      Case{"negative_source", "-1 0x140001002\n"},
      Case{"negative_target", "0x140001000 -1\n"},
      Case{"overflow_source", "18446744073709551616 0x140001002\n"},
      Case{"overflow_target", "0x140001000 0x10000000000000000\n"},
      Case{"junk_source", "0x140001000junk 0x140001002\n"},
      Case{"junk_target", "0x140001000 0x140001002junk\n"},
      Case{"invalid_octal", "0x140001000 09\n"},
      Case{"empty_hexadecimal", "0x 0x140001002\n"},
      Case{"malformed_later_line", "0x140001000 0x140001002\n0x140001000\n"},
  };
  bool ok = true;
  for (const Case& test : cases) {
    const fs::path directory = workspace / "invalid_dispatch_profile" / test.name;
    fs::create_directories(directory / "profile_directory");
    ok &= expect(writeBinary(directory / "input.pe", makePe({0xc3})),
                 "invalid-profile PE fixture is written");
    {
      std::ofstream profile(directory / "input.targets");
      profile << test.contents;
      ok &= expect(static_cast<bool>(profile), "invalid profile fixture is written");
    }
    const fs::path previous = fs::current_path();
    fs::current_path(directory);
    ok &= expect(runCli(executable, {"--dispatch-profile=input.targets", "input.pe",
                                     kEntryArgument}) != 0 &&
                     artifactsAbsent(directory),
                 std::string(test.name) + ": invalid profile publishes no artifacts");
    if (test.contents.empty()) {
      for (const auto argument : {"--dispatch-profile=missing.targets",
                                 "--dispatch-profile=profile_directory",
                                 "--dispatch-profile="}) {
        ok &= expect(runCli(executable, {argument, "input.pe", kEntryArgument}) != 0 &&
                         artifactsAbsent(directory),
                     "missing, unreadable, or unnamed profile publishes no artifacts");
      }
    }
    fs::current_path(previous);
  }
  return ok;
}

bool testInvalidArgumentsLeaveNoArtifacts(const fs::path& executable,
                                          const fs::path& workspace) {
  const fs::path directory = workspace / "invalid_arguments";
  fs::create_directories(directory);
  if (!expect(writeBinary(directory / "input.pe", makePe({0xc3})),
              "invalid-arguments fixture is written")) {
    return false;
  }

  const fs::path previous = fs::current_path();
  fs::current_path(directory);
  const int unknown_flag =
      runCli(executable, {"--unknown", "input.pe", kEntryArgument});
  const int misplaced_flag =
      runCli(executable, {"input.pe", kEntryArgument, "--removed-option"});
  const int missing_entry = runCli(executable, {"input.pe"});
  const int extra_argument =
      runCli(executable, {"input.pe", kEntryArgument, "extra"});
  const int unknown_live_field =
      runCli(executable, {"--live-out=rax,bogus", "input.pe", kEntryArgument});
  const int empty_live_field =
      runCli(executable, {"--live-out=rax,", "input.pe", kEntryArgument});
  const int misplaced_host_calls =
      runCli(executable, {"input.pe", kEntryArgument, "--host-calls"});
  const int valued_host_calls =
      runCli(executable, {"--host-calls=true", "input.pe", kEntryArgument});
  const int misplaced_recovery =
      runCli(executable, {"input.pe", kEntryArgument, "--recover-dispatch"});
  const int valued_recovery =
      runCli(executable, {"--recover-dispatch=true", "input.pe", kEntryArgument});
  fs::current_path(previous);

  return expect(unknown_flag != 0 && misplaced_flag != 0 &&
                    missing_entry != 0 && extra_argument != 0 &&
                    unknown_live_field != 0 && empty_live_field != 0 &&
                    misplaced_host_calls != 0 && valued_host_calls != 0 &&
                    misplaced_recovery != 0 && valued_recovery != 0 &&
                    artifactsAbsent(directory),
                "CLI rejects unknown flags, bad live-out fields, and wrong arity "
                "without artifacts");
}
bool testEntryVaFormats(const fs::path& executable, const fs::path& workspace) {
  struct Case {
    const char* name;
    std::string_view entry_va;
    bool succeeds;
  };
  const std::array cases = {
      Case{"decimal", "5368713216", true},
      Case{"uppercase hexadecimal", "0X140001000", true},
      Case{"octal", "050000010000", true},
      Case{"empty hexadecimal", "0x", false},
      Case{"invalid octal digit", "09", false},
      Case{"trailing characters", "0x140001000x", false},
      Case{"negative", "-1", false},
      Case{"uint64 overflow", "18446744073709551616", false},
  };
  bool ok = true;
  for (const Case& test : cases) {
    const fs::path directory = workspace / test.name;
    fs::create_directories(directory);
    ok &= expect(writeBinary(directory / "input.pe", makePe({0xc3})),
                 std::string(test.name) + ": fixture is written");
    const fs::path previous = fs::current_path();
    fs::current_path(directory);
    const int exit_code = runCli(executable, {"input.pe", test.entry_va});
    fs::current_path(previous);
    ok &= expect((exit_code == 0) == test.succeeds,
                 std::string(test.name) + ": expected CLI exit status");
    ok &= expect(test.succeeds ? artifactsExist(directory) : artifactsAbsent(directory),
                 std::string(test.name) + ": expected artifact publication");
  }
  return ok;
}

} // namespace

int main(int argc, char** argv) {
  if (argc != 2) {
    std::cerr << "FAIL: expected the mergen_v2 executable path\n";
    return 1;
  }

  try {
    const fs::path executable = fs::absolute(argv[1]);
    const fs::path original_directory = fs::current_path();
    const fs::path workspace = original_directory / "mergen_v2_cli_test_workspace";
    fs::remove_all(workspace);
    fs::create_directories(workspace);

    bool ok = true;
    ok &= testSuccessfulInvocation(executable, workspace);
    ok &= testUnsupportedOpcodeLeavesNoArtifacts(executable, workspace);
    ok &= testAutomaticIndirectInvocation(executable, workspace);
    ok &= testUnknownIndirectTargetHandsOff(executable, workspace);
    ok &= testHostCallContinuationInvocation(executable, workspace);
    ok &= testHostCallFailurePreservesArtifacts(executable, workspace);
    ok &= testRecoveryDestinationFailure(executable, workspace);
    ok &= testEntryVaFormats(executable, workspace);
    ok &= testExplicitLimits(executable, workspace);
    ok &= testDispatchProfileInvocation(executable, workspace);
    ok &= testInvalidDispatchProfiles(executable, workspace);
    ok &= testInvalidArgumentsLeaveNoArtifacts(executable, workspace);

    fs::current_path(original_directory);
    fs::remove_all(workspace);
    return ok ? 0 : 1;
  } catch (const std::exception& exception) {
    std::cerr << "FAIL: CLI test setup failed: " << exception.what() << '\n';
    return 1;
  }
}
