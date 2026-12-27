// Baseline for the mergen_v2 command line as an automated caller sees it.
//
//   mergen_v2_cli_baseline_tests <mergen_v2 executable> [--bench]
//   mergen_v2_cli_baseline_tests <mergen_v2 executable> --compare-v1 <v1 lifter>
//
// The default run checks the --json / --output-dir contract against the real
// executable, then executes both published IR files of each synthetic case and
// compares the guest state with values computed here. The expected values
// never come from the lifter: not from v1, IR text, or the other IR variant.
// --bench times those same lifts after verifying them; it reports numbers and
// asserts no threshold. --compare-v1 gives the original lifter the same PE,
// entry, inputs and expected results, and reports both engines side by side;
// only a v2 failure fails that run.

#include "mergen/v2/CpuStateAbi.hpp"

#include "support/LiftedExecution.hpp"
#include "support/PeFixtureBuilder.hpp"
#include "support/TestJit.hpp"
#include "support/TestSupport.hpp"

#include <llvm/ADT/StringRef.h>
#include <llvm/Config/llvm-config.h>
#include <llvm/IR/Constants.h>
#include <llvm/IR/Function.h>
#include <llvm/IR/IRBuilder.h>
#include <llvm/Support/Error.h>
#include <llvm/Support/FileSystem.h>
#include <llvm/Support/JSON.h>
#include <llvm/Support/Process.h>
#include <llvm/Support/Program.h>
#include <llvm/Support/TargetSelect.h>
#include <llvm/Support/raw_ostream.h>
#include <llvm/TargetParser/Host.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace {

namespace fs = std::filesystem;
using namespace mergen::v2;
using namespace mergen::v2::tests::support;
using Bytes = std::vector<std::uint8_t>;

const std::string kEntry = "0x140001000";
constexpr unsigned kTimeoutSeconds = 60;
constexpr std::uint64_t kEntryRsp = 0x10000;
constexpr std::array<std::string_view, 4> kArtifactKeys{
    "raw_ir", "optimized_ir", "diagnostics", "recovery"};
constexpr std::array<std::string_view, 4> kArtifactFiles{
    "output_no_opts.ll", "output.ll", "output_diagnostics.json", "output_recovery.json"};
const std::vector<std::string> kAllLiveFields{
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8",  "r9",
    "r10", "r11", "r12", "r13", "r14", "r15", "rip", "rflags", "xmm", "mxcsr"};

// mov eax, 7; ret: two instructions, six bytes.
const Bytes kMovRet{0xb8, 0x07, 0x00, 0x00, 0x00, 0xc3};

std::string utf8(const fs::path& path) {
  const std::u8string text = path.u8string();
  return {text.begin(), text.end()};
}

fs::path fromUtf8(std::string_view text) {
  return fs::path(std::u8string(text.begin(), text.end()));
}

bool writeBinary(const fs::path& path, const Bytes& bytes) {
  std::ofstream output(path, std::ios::binary | std::ios::trunc);
  output.write(reinterpret_cast<const char*>(bytes.data()),
               static_cast<std::streamsize>(bytes.size()));
  return static_cast<bool>(output);
}

bool writeText(const fs::path& path, std::string_view text) {
  std::ofstream output(path, std::ios::binary | std::ios::trunc);
  output << text;
  return static_cast<bool>(output);
}

std::string readText(const fs::path& path) {
  std::ifstream input(path, std::ios::binary);
  return std::string(std::istreambuf_iterator<char>(input),
                     std::istreambuf_iterator<char>());
}

std::string hex(std::uint64_t value) {
  std::ostringstream output;
  output << "0x" << std::hex << value;
  return std::move(output).str();
}

template <typename T> std::string show(const std::vector<T>& values) {
  std::ostringstream output;
  output << '[';
  for (std::size_t index = 0; index < values.size(); ++index) {
    output << (index == 0 ? "" : ",") << values[index];
  }
  output << ']';
  return std::move(output).str();
}

struct ScopedCurrentPath {
  fs::path previous = fs::current_path();
  explicit ScopedCurrentPath(const fs::path& directory) { fs::current_path(directory); }
  ~ScopedCurrentPath() {
    std::error_code ignored;
    fs::current_path(previous, ignored);
  }
};

struct CliRun {
  // False for a launch error, crash, or timeout: never an expected rejection.
  bool completed = false;
  int exit_code = -1;
  std::string out;
  std::string err;
  // Parent wall time across process creation, lift, publication, and exit.
  std::int64_t elapsed_us = 0;
};

struct Harness {
  fs::path executable;
  fs::path workspace;
  unsigned sequence = 0;
  bool processes_ok = true;

  // A path under the workspace that no earlier call returned; not created.
  fs::path fresh(std::string_view stem) {
    return workspace / (std::string(stem) + " " + std::to_string(++sequence));
  }

  CliRun run(const std::vector<std::string>& arguments) {
    return launch(executable, arguments, true);
  }

  // `must_complete` makes a launch error, crash, or timeout fail the run; the
  // caller reports it instead when the program is not the one under test.
  CliRun launch(const fs::path& program_path, const std::vector<std::string>& arguments,
                bool must_complete) {
    const std::string program = utf8(program_path);
    const std::string out_path = utf8(workspace / "stdout.txt");
    const std::string err_path = utf8(workspace / "stderr.txt");
    std::vector<llvm::StringRef> argv{program};
    argv.insert(argv.end(), arguments.begin(), arguments.end());
    const std::array<std::optional<llvm::StringRef>, 3> redirects{
        llvm::StringRef(), llvm::StringRef(out_path), llvm::StringRef(err_path)};
    std::string launch_error;
    bool launch_failed = false;

    const auto start = std::chrono::steady_clock::now();
    const int code = llvm::sys::ExecuteAndWait(program, argv, std::nullopt, redirects,
                                               kTimeoutSeconds, 0, &launch_error,
                                               &launch_failed);
    const auto stop = std::chrono::steady_clock::now();

    CliRun result;
    result.elapsed_us =
        std::chrono::duration_cast<std::chrono::microseconds>(stop - start).count();
    result.completed = !launch_failed && code >= 0;
    if (!result.completed && !must_complete) {
      return result;
    }
    if (!result.completed) {
      processes_ok = false;
      std::string command;
      for (const std::string& argument : arguments) {
        command += " " + argument;
      }
      expect(false, "CLI did not run to an exit code (launch error, crash, or timeout):" +
                        command + ": " + launch_error);
      return result;
    }
    result.exit_code = code;
    result.out = readText(workspace / "stdout.txt");
    result.err = readText(workspace / "stderr.txt");
    return result;
  }
};

std::string text(const llvm::json::Object& object, llvm::StringRef key) {
  const auto value = object.getString(key);
  return value ? value->str() : std::string("<missing>");
}

std::vector<std::string> texts(const llvm::json::Object& object, llvm::StringRef key) {
  std::vector<std::string> values;
  const llvm::json::Array* array = object.getArray(key);
  if (array == nullptr) {
    return {"<missing>"};
  }
  for (const llvm::json::Value& value : *array) {
    const auto item = value.getAsString();
    values.push_back(item ? item->str() : std::string("<not a string>"));
  }
  return values;
}

std::vector<std::int64_t> integers(const llvm::json::Object& object, llvm::StringRef key) {
  std::vector<std::int64_t> values;
  const llvm::json::Array* array = object.getArray(key);
  if (array == nullptr) {
    return {-1};
  }
  for (const llvm::json::Value& value : *array) {
    values.push_back(value.getAsInteger().value_or(-1));
  }
  return values;
}

std::string compact(const llvm::json::Object& object) {
  std::string rendered;
  llvm::raw_string_ostream stream(rendered);
  stream << llvm::json::Value(llvm::json::Object(object));
  return rendered;
}

// Stdout must be exactly one JSON object and a newline; stderr stays empty.
std::optional<llvm::json::Object> parseResponse(const CliRun& run,
                                                const std::string& context) {
  std::string_view body = run.out;
  bool ok = expect(!body.empty() && body.back() == '\n',
                   context + ": stdout ends with a newline");
  if (ok) {
    body.remove_suffix(1);
    if (!body.empty() && body.back() == '\r') {
      body.remove_suffix(1);
    }
  }
  ok &= expect(body.find('\n') == std::string_view::npos,
               context + ": stdout holds a single line");
  ok &= expect(run.err.empty(), context + ": --json writes no human log: " + run.err);
  auto parsed = llvm::json::parse(llvm::StringRef(body.data(), body.size()));
  if (!parsed) {
    expect(false, context + ": stdout is valid UTF-8 JSON: " +
                      llvm::toString(parsed.takeError()) + ": " + run.out);
    return std::nullopt;
  }
  llvm::json::Object* object = parsed->getAsObject();
  if (!expect(object != nullptr, context + ": response is a JSON object") || !ok) {
    return std::nullopt;
  }
  return std::move(*object);
}

bool isLowerHexAddress(std::string_view value) {
  return value.size() > 2 && value.substr(0, 2) == "0x" &&
         value.find_first_not_of("0123456789abcdef", 2) == std::string_view::npos;
}

// An empty expected address accepts any well-formed one.
bool expectError(const CliRun& run, std::string_view stage, std::string_view code,
                 std::string_view address, const std::string& context) {
  if (!run.completed) {
    return false;
  }
  bool ok = expect(run.exit_code == 1,
                   context + ": exits 1, got " + std::to_string(run.exit_code));
  const auto response = parseResponse(run, context);
  if (!response) {
    return false;
  }
  ok &= expect(response->getInteger("schema_version") == std::optional<std::int64_t>(1) &&
                   text(*response, "status") == "error",
               context + ": error response has schema_version 1 and status error");
  ok &= expect(response->size() == 3 && response->get("artifacts") == nullptr,
               context + ": error response advertises no artifacts: " + run.out);
  const llvm::json::Object* error = response->getObject("error");
  if (!expect(error != nullptr, context + ": error object is present")) {
    return false;
  }
  ok &= expect(text(*error, "stage") == stage,
               context + ": stage " + std::string(stage) + ", got " + text(*error, "stage"));
  ok &= expect(text(*error, "code") == code,
               context + ": code " + std::string(code) + ", got " + text(*error, "code"));
  const std::string actual_address = text(*error, "address");
  ok &= expect(address.empty() ? isLowerHexAddress(actual_address)
                               : actual_address == address,
               context + ": address " + std::string(address) + ", got " + actual_address);
  ok &= expect(error->getString("message").has_value() &&
                   !error->getString("message")->empty(),
               context + ": message is a non-empty string");
  return ok;
}

struct Lifted {
  llvm::json::Object response;
  std::array<fs::path, 4> artifacts;
};

std::array<std::string, 4> artifactBytes(const fs::path& directory) {
  std::array<std::string, 4> bytes;
  for (std::size_t index = 0; index < kArtifactFiles.size(); ++index) {
    bytes[index] = readText(directory / kArtifactFiles[index]);
  }
  return bytes;
}

bool artifactsAbsent(const fs::path& directory) {
  return std::none_of(kArtifactFiles.begin(), kArtifactFiles.end(),
                      [&directory](std::string_view file) {
                        return fs::exists(directory / file);
                      });
}

// Checks the invariant part of a publication and that every advertised
// artifact is an absolute path to the published file inside `directory`.
std::optional<Lifted> expectLifted(const CliRun& run, const fs::path& directory,
                                   const std::string& context) {
  if (!run.completed) {
    return std::nullopt;
  }
  bool ok = expect(run.exit_code == 0, context + ": exits 0, got " +
                                           std::to_string(run.exit_code) + ": " + run.out +
                                           run.err);
  auto response = parseResponse(run, context);
  if (!response) {
    return std::nullopt;
  }
  ok &= expect(response->getInteger("schema_version") == std::optional<std::int64_t>(1) &&
                   text(*response, "status") == "lifted" &&
                   text(*response, "scope") == "emitted_paths" &&
                   text(*response, "semantic_validation") == "not_run" &&
                   text(*response, "entry") == kEntry,
               context + ": identifies a lifted, not validated, emitted-path result: " +
                   run.out);
  ok &= expect(response->getInteger("lift_us").value_or(-1) >= 0,
               context + ": lift_us is a non-negative integer");
  ok &= expect(response->getInteger("mapped_instructions").value_or(-1) >= 0 &&
                   response->getInteger("optimized_instructions").value_or(0) > 0 &&
                   response->getArray("reported_exit_codes") != nullptr &&
                   response->getObject("options") != nullptr &&
                   response->getObject("limits") != nullptr,
               context + ": carries instruction, exit-code, option and limit fields");

  Lifted lifted;
  const llvm::json::Object* artifacts = response->getObject("artifacts");
  if (!expect(artifacts != nullptr && artifacts->size() == kArtifactKeys.size(),
              context + ": advertises exactly four artifacts")) {
    return std::nullopt;
  }
  for (std::size_t index = 0; index < kArtifactKeys.size(); ++index) {
    const std::string key(kArtifactKeys[index]);
    lifted.artifacts[index] = fromUtf8(text(*artifacts, key));
    std::error_code error;
    ok &= expect(lifted.artifacts[index].is_absolute() &&
                     fs::is_regular_file(lifted.artifacts[index], error) &&
                     fs::equivalent(lifted.artifacts[index],
                                    directory / kArtifactFiles[index], error),
                 context + ": artifact " + key + " is the absolute published path, got " +
                     text(*artifacts, key));
  }
  if (!ok) {
    return std::nullopt;
  }
  lifted.response = std::move(*response);
  return lifted;
}

bool expectDefaultOptions(const llvm::json::Object& response, const std::string& context) {
  const llvm::json::Object& options = *response.getObject("options");
  const llvm::json::Object& limits = *response.getObject("limits");
  bool ok = true;
  ok &= expect(text(options, "mode") == "guarded" && text(options, "memory") == "callback" &&
                   options.getBoolean("host_calls") == std::optional<bool>(false) &&
                   options.getBoolean("recover_dispatch") == std::optional<bool>(false) &&
                   options.getBoolean("prefer_loops") == std::optional<bool>(false) &&
                   options.getBoolean("stack_outside_image") == std::optional<bool>(false) &&
                   texts(options, "private_sections").empty() &&
                   options.getBoolean("private_stack") == std::optional<bool>(false) &&
                   options.getBoolean("private_memory_removed") == std::optional<bool>(false) &&
                   options.getInteger("dispatch_profile_pairs") ==
                       std::optional<std::int64_t>(0) &&
                   options.size() == 11,
               context + ": reports default options: " + compact(options));
  ok &= expect(texts(options, "live_out") == kAllLiveFields,
               context + ": default live_out lists every field in ABI order: " +
                   show(texts(options, "live_out")));
  ok &= expect(text(limits, "max_instructions") == "15000" &&
                   text(limits, "max_bytes") == "150000" && limits.size() == 2,
               context + ": reports default limits as decimal strings: " + compact(limits));
  return ok;
}

bool testDefaultInvocation(Harness& harness) {
  const fs::path directory = harness.fresh("default cwd");
  fs::create_directories(directory);
  if (!expect(writeBinary(directory / "input.pe", makePe(kMovRet)),
              "default fixture is written")) {
    return false;
  }
  const ScopedCurrentPath scope(directory);
  bool ok = true;

  const auto in_cwd =
      expectLifted(harness.run({"--json", "input.pe", kEntry}), directory, "default --json");
  if (!in_cwd) {
    return false;
  }
  ok &= expectDefaultOptions(in_cwd->response, "default --json");
  ok &= expect(in_cwd->response.getInteger("mapped_instructions") ==
                   std::optional<std::int64_t>(2),
               "default --json maps both instructions");
  ok &= expect(integers(in_cwd->response, "reported_exit_codes") ==
                   std::vector<std::int64_t>{1},
               "default --json reports the pending-return exit code: " +
                   show(integers(in_cwd->response, "reported_exit_codes")));
  const auto cwd_bytes = artifactBytes(directory);

  // A relative directory resolves against the caller and may contain spaces.
  const fs::path relative_leaf = directory / "out dir" / "run 1";
  const auto in_leaf = expectLifted(
      harness.run({"--json", "--output-dir=out dir/run 1", "input.pe", kEntry}),
      relative_leaf, "relative --output-dir");
  ok &= expect(in_leaf.has_value(), "relative --output-dir publishes");
  if (in_leaf) {
    ok &= expectDefaultOptions(in_leaf->response, "relative --output-dir");
    ok &= expect(artifactBytes(relative_leaf) == cwd_bytes,
                 "independent runs publish byte-identical artifacts");
    ok &= expect(artifactBytes(directory) == cwd_bytes,
                 "--output-dir leaves the caller directory's artifacts untouched");
  }

  const fs::path silent_leaf = directory / "silent";
  const CliRun silent =
      harness.run({"--output-dir=" + utf8(silent_leaf), "input.pe", kEntry});
  ok &= expect(silent.completed && silent.exit_code == 0 && silent.out.empty() &&
                   silent.err.empty() && artifactBytes(silent_leaf) == cwd_bytes,
               "--output-dir without --json publishes silently: " + silent.out + silent.err);

  // Without --json the stderr line keeps its format and stdout stays empty.
  CliRun human = harness.run({"--max-instructions=0", "input.pe", kEntry});
  human.err.erase(std::remove(human.err.begin(), human.err.end(), '\r'), human.err.end());
  ok &= expect(human.completed && human.exit_code == 1 && human.out.empty() &&
                   human.err == "stage=cli code=cli.invalid_limit address=0x0 "
                                "message=expected a positive integer in "
                                "'--max-instructions=0'\n",
               "human failure format is unchanged: " + human.err);
  const CliRun valued = harness.run({"--json=1", "input.pe", kEntry});
  ok &= expect(valued.completed && valued.exit_code == 1 && valued.out.empty() &&
                   valued.err.find("code=cli.invalid_arguments") != std::string::npos,
               "--json takes no value and does not select JSON mode when malformed");
  return ok;
}

bool testCombinedOptions(Harness& harness) {
  const fs::path directory = harness.fresh("combined");
  fs::create_directories(directory);
  // jmp rax; ret; ret: both observed destinations of the symbolic jump return.
  if (!expect(writeBinary(directory / "input.pe", makePe(kMovRet)) &&
                  writeBinary(directory / "dispatch.pe", makePe({0xff, 0xe0, 0xc3, 0xc3})) &&
                  writeText(directory / "observed targets.txt",
                            "0x140001000 0x140001003\n0x140001000 0x140001002\n"
                            "0x140001000 0X140001003\n"),
              "combined-option fixtures are written")) {
    return false;
  }
  bool ok = true;

  const fs::path leaf = directory / "all options";
  const auto combined = expectLifted(
      harness.run({"--static", "--flat", "--host-calls", "--recover-dispatch",
                   "--prefer-loops", "--stack-outside-image", "--live-out=rip,rax",
                   "--max-instructions=64",
                   "--max-bytes=18446744073709551615", "--output-dir=" + utf8(leaf), "--json",
                   utf8(directory / "input.pe"), kEntry}),
      leaf, "combined options");
  ok &= expect(combined.has_value(), "combined options publish");
  if (combined) {
    const llvm::json::Object& options = *combined->response.getObject("options");
    const llvm::json::Object& limits = *combined->response.getObject("limits");
    ok &= expect(text(options, "mode") == "static" && text(options, "memory") == "flat" &&
                     options.getBoolean("host_calls") == std::optional<bool>(true) &&
                     options.getBoolean("recover_dispatch") == std::optional<bool>(true) &&
                     options.getBoolean("prefer_loops") == std::optional<bool>(true) &&
                     options.getBoolean("stack_outside_image") == std::optional<bool>(true) &&
                     options.getInteger("dispatch_profile_pairs") ==
                         std::optional<std::int64_t>(0),
                 "combined options are reported as effective: " + compact(options));
    ok &= expect(texts(options, "live_out") == std::vector<std::string>{"rax", "rip"},
                 "live_out is reported in ABI order, not argument order: " +
                     show(texts(options, "live_out")));
    ok &= expect(text(limits, "max_instructions") == "64" &&
                     text(limits, "max_bytes") == "18446744073709551615",
                 "limits keep full uint64 precision as strings: " + compact(limits));
  }

  const fs::path profile_leaf = directory / "profile";
  const auto profiled = expectLifted(
      harness.run({"--json",
                   "--dispatch-profile=" + utf8(directory / "observed targets.txt"),
                   "--output-dir=" + utf8(profile_leaf), utf8(directory / "dispatch.pe"),
                   kEntry}),
      profile_leaf, "dispatch profile");
  ok &= expect(profiled.has_value(), "dispatch profile publishes");
  if (profiled) {
    const auto codes = integers(profiled->response, "reported_exit_codes");
    ok &= expect(profiled->response.getObject("options")->getInteger(
                     "dispatch_profile_pairs") == std::optional<std::int64_t>(2),
                 "dispatch_profile_pairs counts deduplicated pairs");
    ok &= expect(std::is_sorted(codes.begin(), codes.end()) &&
                     std::adjacent_find(codes.begin(), codes.end()) == codes.end() &&
                     std::find(codes.begin(), codes.end(), 11) != codes.end(),
                 "profile lift reports sorted unique exit codes with the unlisted-target "
                 "handoff: " + show(codes));
  }
  return ok;
}

// ADR 0011: an unbounded indirect target is a successful lift whose only
// reported exit is the runtime handoff, never an error and never a return.
bool testIndirectHandoff(Harness& harness) {
  const fs::path directory = harness.fresh("handoff");
  fs::create_directories(directory);
  if (!expect(writeBinary(directory / "input.pe", makePe({0xff, 0xe0, 0xc3})),
              "handoff fixture is written")) {
    return false;
  }
  const fs::path leaf = directory / "run";
  const auto lifted = expectLifted(
      harness.run({"--json", "--output-dir=" + utf8(leaf), utf8(directory / "input.pe"),
                   kEntry}),
      leaf, "indirect handoff");
  if (!lifted) {
    return false;
  }
  return expect(integers(lifted->response, "reported_exit_codes") ==
                    std::vector<std::int64_t>{11},
                "unknown indirect target reports exit code 11 alone: " +
                    show(integers(lifted->response, "reported_exit_codes")));
}

bool testStructuredErrors(Harness& harness) {
  const fs::path directory = harness.fresh("errors");
  fs::create_directories(directory);
  if (!expect(writeBinary(directory / "input.pe", makePe(kMovRet)) &&
                  writeBinary(directory / "bad.pe", Bytes(512, 0x41)),
              "error fixtures are written")) {
    return false;
  }
  struct Case {
    const char* name;
    std::vector<std::string> arguments;
    std::string_view stage;
    std::string_view code;
    std::string_view address;
  };
  const std::vector<Case> cases{
      {"invalid limit before --json",
       {"--max-instructions=0", "--json", "input.pe", kEntry},
       "cli", "cli.invalid_limit", "0x0"},
      {"unknown option before --json",
       {"--unknown", "--json", "input.pe", kEntry},
       "cli", "cli.invalid_arguments", "0x0"},
      {"invalid live-out before --json",
       {"--live-out=rax,bogus", "--json", "input.pe", kEntry},
       "cli", "cli.invalid_live_out", "0x0"},
      {"leading --json without operands", {"--json"}, "cli", "cli.invalid_arguments", "0x0"},
      {"leading --json without entry",
       {"--json", "input.pe"},
       "cli", "cli.invalid_arguments", "0x0"},
      {"duplicate --json",
       {"--json", "--json", "input.pe", kEntry},
       "cli", "cli.invalid_arguments", "0x0"},
      {"valued --json", {"--json", "--json=1", "input.pe", kEntry},
       "cli", "cli.invalid_arguments", "0x0"},
      {"duplicate --output-dir",
       {"--json", "--output-dir=a", "--output-dir=b", "input.pe", kEntry},
       "cli", "cli.invalid_arguments", "0x0"},
      {"--output-dir without a value",
       {"--json", "--output-dir", "input.pe", kEntry},
       "cli", "cli.invalid_arguments", "0x0"},
      {"empty --output-dir",
       {"--json", "--output-dir=", "input.pe", kEntry},
       "cli", "cli.invalid_output_dir", "0x0"},
      {"empty private section name",
       {"--json", "--private-section=.vm,", "input.pe", kEntry},
       "cli", "cli.invalid_arguments", "0x0"},
      {"unknown private section",
       {"--json", "--static", "--flat", "--private-section=.vm", "input.pe", kEntry},
       "lift", "lift.invalid_options", kEntry},
      {"invalid entry", {"--json", "input.pe", "0x"}, "cli", "cli.invalid_entry_va", "0x0"},
      {"missing input", {"--json", "missing.pe", kEntry}, "io", "io.read_failed", kEntry},
      {"bad PE", {"--json", "bad.pe", kEntry}, "pe", "pe.invalid_dos_signature", ""},
      {"entry outside the image",
       {"--json", "input.pe", "0x150000000"},
       "pe", "pe.va_outside_image", "0x150000000"},
      {"missing dispatch profile",
       {"--json", "--dispatch-profile=missing.targets", "input.pe", kEntry},
       "cli", "cli.invalid_dispatch_profile", kEntry},
      // Each budget rejects on its own; 2 instructions / 6 bytes is exact.
      {"one instruction is too few",
       {"--json", "--max-instructions=1", "--max-bytes=6", "input.pe", kEntry},
       "lift", "lift.instruction_limit_exceeded", ""},
      {"five bytes are too few",
       {"--json", "--max-instructions=2", "--max-bytes=5", "input.pe", kEntry},
       "lift", "lift.byte_limit_exceeded", ""},
  };

  const ScopedCurrentPath scope(directory);
  bool ok = true;
  for (const Case& test : cases) {
    ok &= expectError(harness.run(test.arguments), test.stage, test.code, test.address,
                      test.name);
  }
  ok &= expect(artifactsAbsent(directory) && !fs::exists(directory / "a") &&
                   !fs::exists(directory / "b"),
               "failed requests publish nothing and create no output directory");

  const fs::path exact = directory / "exact budget";
  const auto lifted = expectLifted(
      harness.run({"--json", "--max-instructions=2", "--max-bytes=6", "--output-dir=exact budget",
                   "input.pe", kEntry}),
      exact, "exact budget");
  ok &= expect(lifted.has_value(), "exact instruction and byte budgets lift");
  if (lifted) {
    const llvm::json::Object& limits = *lifted->response.getObject("limits");
    ok &= expect(text(limits, "max_instructions") == "2" && text(limits, "max_bytes") == "6" &&
                     lifted->response.getInteger("mapped_instructions") ==
                         std::optional<std::int64_t>(2),
                 "exact budget reports its limits and both instructions");
  }
  return ok;
}

bool testOutputDirectoryOwnership(Harness& harness) {
  const fs::path root = harness.fresh("output dirs");
  fs::create_directories(root);
  const std::string input = utf8(root / "input.pe");
  if (!expect(writeBinary(root / "input.pe", makePe(kMovRet)),
              "output-directory fixture is written")) {
    return false;
  }
  bool ok = true;

  // A failed request must leave the directory free for the retry.
  const fs::path leaf = root / "nested parent" / "run";
  const std::string leaf_option = "--output-dir=" + utf8(leaf);
  ok &= expectError(harness.run({"--json", "--max-instructions=1", leaf_option, input, kEntry}),
                    "lift", "lift.instruction_limit_exceeded", "", "failure before retry");
  ok &= expect(!fs::exists(leaf.parent_path()),
               "a failed lift creates neither the output directory nor its parents");
  const auto retried =
      expectLifted(harness.run({"--json", leaf_option, input, kEntry}), leaf, "retry");
  if (!retried) {
    return false;
  }
  const auto published = artifactBytes(leaf);

  // A second request for the same leaf is refused and changes nothing in it.
  ok &= expectError(harness.run({"--json", "--static", leaf_option, input, kEntry}), "io",
                    "io.output_exists", kEntry, "collision with a previous success");
  ok &= expect(artifactBytes(leaf) == published &&
                   std::distance(fs::directory_iterator(leaf), fs::directory_iterator()) == 4,
               "a refused request leaves the previous publication byte-identical");

  const fs::path empty_leaf = root / "empty";
  fs::create_directory(empty_leaf);
  ok &= expectError(
      harness.run({"--json", "--output-dir=" + utf8(empty_leaf), input, kEntry}), "io",
      "io.output_exists", kEntry, "existing empty directory");
  ok &= expect(fs::is_directory(empty_leaf) && fs::is_empty(empty_leaf),
               "an existing empty directory is neither used nor removed");

  const fs::path file_leaf = root / "file leaf";
  ok &= expect(writeText(file_leaf, "keep"), "file at the leaf is written");
  ok &= expectError(harness.run({"--json", "--output-dir=" + utf8(file_leaf), input, kEntry}),
                    "io", "io.output_exists", kEntry, "file at the leaf");
  ok &= expectError(
      harness.run({"--json", "--output-dir=" + utf8(file_leaf / "run"), input, kEntry}), "io",
      "io.create_output_dir_failed", kEntry, "file as the parent");
  ok &= expect(readText(file_leaf) == "keep", "a file in the way is preserved");

  const fs::path trailing = root / "trailing";
  ok &= expect(expectLifted(harness.run({"--json", "--output-dir=" + utf8(trailing) + "/",
                                         input, kEntry}),
                            trailing, "trailing separator")
                   .has_value(),
               "a trailing separator still names a new leaf");
  return ok;
}

struct Input {
  std::uint64_t rcx = 0;
  std::uint64_t rdx = 0;
};

struct Outcome {
  std::uint64_t rax = 0;
  // Bytes the function stores, keyed by offset from the entry RSP.
  std::map<std::int64_t, std::uint8_t> memory;
};

void store(Outcome& outcome, std::int64_t offset, std::uint64_t value, unsigned size) {
  for (unsigned index = 0; index < size; ++index) {
    outcome.memory[offset + index] = static_cast<std::uint8_t>(value >> (index * 8));
  }
}

// Option sets every case is lifted and executed under.
struct Config {
  const char* name;
  std::vector<std::string> options;
  bool flat;     // Guest addresses are host addresses; no memory callback runs.
  bool rip_live; // RIP is written back at exit; otherwise it keeps its entry value.
};

const std::vector<Config>& configs() {
  static const std::vector<Config> all{
      {"default", {}, false, true},
      {"static_flat", {"--static", "--flat"}, true, true},
      // The original lifter's assumptions: static image, flat private memory,
      // and only RAX observed. Used for the --compare-v1 report.
      {"static_flat_rax", {"--static", "--flat", "--live-out=rax"}, true, false},
  };
  return all;
}

struct SemanticCase {
  const char* name;
  Bytes code; // Ends in its only RET.
  std::vector<Input> inputs;
  // x86-64 semantics of `code`, written from the instruction definitions.
  Outcome (*reference)(const Input& input);
};

const std::vector<SemanticCase>& semanticCases() {
  static const std::vector<SemanticCase> cases{
      // mov rax,rcx; add rax,rdx; imul rax,rcx; xor rax,0x5a; sub rax,rdx; ret
      {"arithmetic",
       {0x48, 0x89, 0xc8, 0x48, 0x01, 0xd0, 0x48, 0x0f, 0xaf, 0xc1,
        0x48, 0x83, 0xf0, 0x5a, 0x48, 0x29, 0xd0, 0xc3},
       {{0, 0}, {1, 2}, {0xffffffffffffffffULL, 1},
        {0x123456789abcdef0ULL, 0x0fedcba987654321ULL}},
       [](const Input& input) {
         Outcome expected;
         expected.rax = (((input.rcx + input.rdx) * input.rcx) ^ 0x5a) - input.rdx;
         return expected;
       }},
      // mov [rsp-8],ecx; mov [rsp-4],edx; mov eax,[rsp-6]; ret
      // The dword read takes two bytes from each of two adjacent stores.
      {"misaligned_read_across_stores",
       {0x89, 0x4c, 0x24, 0xf8, 0x89, 0x54, 0x24, 0xfc, 0x8b, 0x44, 0x24, 0xfa, 0xc3},
       {{0x11223344, 0x55667788}, {0xffffffffdeadbeefULL, 0x12345678cafebabeULL},
        {0, 0xffffffff}, {0xffffffff, 0}},
       [](const Input& input) {
         const auto low = static_cast<std::uint32_t>(input.rcx);
         const auto high = static_cast<std::uint32_t>(input.rdx);
         Outcome expected;
         expected.rax = static_cast<std::uint32_t>((low >> 16) | (high << 16));
         store(expected, -8, low, 4);
         store(expected, -4, high, 4);
         return expected;
       }},
      // mov [rsp-8],rcx; mov eax,[rsp-8]; ret
      // The first three inputs differ only above bit 31 and must agree; the
      // last changes a low bit and must not.
      {"narrow_reload_of_wide_store",
       {0x48, 0x89, 0x4c, 0x24, 0xf8, 0x8b, 0x44, 0x24, 0xf8, 0xc3},
       {{0x0000000089abcdefULL, 0}, {0xffffffff89abcdefULL, 0}, {0x1234567889abcdefULL, 0},
        {0xffffffff89abcdeeULL, 0}},
       [](const Input& input) {
         Outcome expected;
         expected.rax = input.rcx & 0xffffffffULL;
         store(expected, -8, input.rcx, 8);
         return expected;
       }},
      // and ecx,7; xor eax,eax; test ecx,ecx; jz done;
      // loop: add eax,ecx; dec ecx; jnz loop; done: ret
      // Zero, one, and several trips; the mask bounds it at seven.
      {"bounded_loop",
       {0x83, 0xe1, 0x07, 0x31, 0xc0, 0x85, 0xc9, 0x74, 0x06,
        0x01, 0xc8, 0xff, 0xc9, 0x75, 0xfa, 0xc3},
       {{0, 0}, {1, 0}, {5, 0}, {7, 0}, {0xfffffffffffffff8ULL, 0}, {0x13, 0}},
       [](const Input& input) {
         const std::uint64_t trips = input.rcx & 7;
         Outcome expected;
         expected.rax = trips * (trips + 1) / 2;
         return expected;
       }},
  };
  return cases;
}

std::string describe(std::uint32_t exit, std::uint64_t rip, std::uint64_t rsp,
                     std::uint64_t rax, const std::map<std::int64_t, std::uint8_t>& memory) {
  std::string description = "exit=" + std::to_string(exit) + " rip=" + hex(rip) +
                            " rsp=" + hex(rsp) + " rax=" + hex(rax) + " memory={";
  for (const auto& [offset, byte] : memory) {
    description += "rsp" + std::string(offset < 0 ? "" : "+") + std::to_string(offset) + ":" +
                   hex(byte) + " ";
  }
  return description + "}";
}

constexpr std::size_t kFlatStackBytes = 1024;
constexpr std::size_t kFlatStackTop = 768;

// Runs every input through one published IR file with fresh guest state.
bool executeVariant(const SemanticCase& test, const Config& config, std::string_view variant,
                    const fs::path& ir) {
  const std::string label = "case=" + std::string(test.name) + " options=" + config.name +
                            " variant=" + std::string(variant);
  auto compiled = compile(readText(ir));
  if (!compiled) {
    return expect(false, label + ": published IR does not compile: " + utf8(ir));
  }
  const std::uint64_t ret_va = kEntryVa + test.code.size() - 1;
  bool ok = true;
  for (const Input& input : test.inputs) {
    // Flat memory dereferences guest addresses, so RSP is a real host stack.
    alignas(16) std::array<std::uint8_t, kFlatStackBytes> stack{};
    const std::uint64_t entry_rsp =
        config.flat ? reinterpret_cast<std::uintptr_t>(stack.data() + kFlatStackTop)
                    : kEntryRsp;
    Memory backing;
    GuestMemoryV1 memory{&backing, &readMemory, &writeMemory};
    GuestCpuStateV1 state{};
    state.gpr[1] = input.rcx;
    state.gpr[2] = input.rdx;
    state.gpr[4] = entry_rsp;
    state.rflags = 2;
    state.mxcsr = 0x1f80;
    const std::uint32_t exit = compiled->function(&state, &memory);

    const Outcome expected = test.reference(input);
    // What the run stored, as offsets from the entry RSP. Callback memory
    // records the exact touched set; a flat stack shows its non-zero bytes
    // and is compared as a whole image, so a stray write cannot hide.
    std::map<std::int64_t, std::uint8_t> stored;
    bool memory_matches = false;
    if (config.flat) {
      std::array<std::uint8_t, kFlatStackBytes> image{};
      for (const auto& [offset, byte] : expected.memory) {
        image[static_cast<std::size_t>(static_cast<std::int64_t>(kFlatStackTop) + offset)] =
            byte;
      }
      for (std::size_t index = 0; index < stack.size(); ++index) {
        if (stack[index] != 0) {
          stored[static_cast<std::int64_t>(index) - static_cast<std::int64_t>(kFlatStackTop)] =
              stack[index];
        }
      }
      memory_matches = stack == image && backing.reads == 0 && backing.writes == 0;
    } else {
      for (const auto& [address, byte] : backing.bytes) {
        stored[static_cast<std::int64_t>(address - kEntryRsp)] = byte;
      }
      memory_matches = stored == expected.memory;
    }
    const std::uint64_t expected_rip = config.rip_live ? ret_va : 0;
    const bool matches = exit == static_cast<std::uint32_t>(LiftExitCode::ReturnPending) &&
                         state.rip == expected_rip && state.gpr[4] == entry_rsp &&
                         state.gpr[0] == expected.rax && memory_matches;
    ok &= expect(matches,
                 label + " input={rcx=" + hex(input.rcx) + " rdx=" + hex(input.rdx) +
                     "}\n  expected " +
                     describe(1, expected_rip, entry_rsp, expected.rax, expected.memory) +
                     "\n  actual   " +
                     describe(exit, state.rip, state.gpr[4], state.gpr[0], stored) +
                     (config.flat ? " memory_callbacks=" +
                                        std::to_string(backing.reads + backing.writes)
                                  : std::string()));
  }
  return ok;
}

// Lifts one case under one option set into a directory nothing else used.
std::optional<Lifted> liftCase(Harness& harness, const SemanticCase& test,
                               const Config& config, CliRun& run) {
  const fs::path directory = harness.fresh(std::string(test.name) + " " + config.name);
  const fs::path input = harness.workspace / (std::string(test.name) + ".pe");
  if (!fs::exists(input) &&
      !expect(writeBinary(input, makePe(test.code)),
              std::string(test.name) + ": fixture is written")) {
    return std::nullopt;
  }
  std::vector<std::string> arguments{"--json"};
  arguments.insert(arguments.end(), config.options.begin(), config.options.end());
  arguments.insert(arguments.end(), {"--output-dir=" + utf8(directory), utf8(input), kEntry});
  run = harness.run(arguments);
  return expectLifted(run, directory, std::string(test.name) + " " + config.name);
}

bool executePublishedIr(const SemanticCase& test, const Config& config, const Lifted& lifted) {
  bool ok = executeVariant(test, config, "raw_ir", lifted.artifacts[0]);
  ok &= executeVariant(test, config, "optimized_ir", lifted.artifacts[1]);
  return ok;
}

bool testPublishedIrBehavior(Harness& harness) {
  bool ok = true;
  for (const SemanticCase& test : semanticCases()) {
    for (const Config& config : configs()) {
      const std::string label = std::string(test.name) + " " + config.name;
      CliRun run;
      const auto lifted = liftCase(harness, test, config, run);
      if (!expect(lifted.has_value(), label + ": lifts")) {
        ok = false;
        continue;
      }
      const llvm::json::Object& options = *lifted->response.getObject("options");
      ok &= expect(text(options, "mode") == (config.flat ? "static" : "guarded") &&
                       text(options, "memory") == (config.flat ? "flat" : "callback") &&
                       texts(options, "live_out").size() == (config.rip_live ? 20u : 1u),
                   label + ": the option set took effect: " + compact(options));
      ok &= executePublishedIr(test, config, *lifted);
    }
  }
  return ok;
}

struct Spread {
  std::int64_t median = 0;
  std::int64_t minimum = 0;
  std::int64_t maximum = 0;
};

Spread spread(std::vector<std::int64_t> samples) {
  std::sort(samples.begin(), samples.end());
  return {samples[samples.size() / 2], samples.front(), samples.back()};
}

std::ostream& operator<<(std::ostream& output, const Spread& value) {
  return output << "median=" << value.median << " min=" << value.minimum
                << " max=" << value.maximum;
}

constexpr std::size_t kSamples = 7;

void printEnvironment() {
#if defined(__clang__)
  const std::string compiler = "clang " __clang_version__;
#elif defined(_MSC_VER)
  const std::string compiler = "msvc " + std::to_string(_MSC_FULL_VER);
#else
  const std::string compiler = "gcc " __VERSION__;
#endif
#ifdef NDEBUG
  const char* assertions = "NDEBUG";
#else
  const char* assertions = "assertions";
#endif
  std::cout << "toolchain: " << compiler << ", LLVM " << LLVM_VERSION_STRING << ", "
            << assertions << '\n'
            << "host: " << llvm::sys::getHostCPUName().str() << ", "
            << llvm::sys::getProcessTriple() << ", "
            << std::thread::hardware_concurrency() << " hardware threads\n";
}

struct V2Measure {
  Spread engine;  // The CLI's lift_us.
  Spread total;   // Parent wall time of the whole process.
  Spread outside; // Per sample: total minus engine.
  std::array<std::size_t, 4> artifact_bytes{};
  std::int64_t mapped_instructions = 0;
  std::string options;
  std::string limits;
};

// One correctness-checked warmup, then kSamples lifts into fresh directories.
// Timing never decides pass or fail, and a sample counts only if it is the
// same lift as the verified warmup: same effective options, same bytes.
std::optional<V2Measure> measureV2(Harness& harness, const SemanticCase& test,
                                   const Config& config) {
  CliRun run;
  const auto warmup = liftCase(harness, test, config, run);
  if (!warmup || !executePublishedIr(test, config, *warmup)) {
    expect(false, std::string(test.name) + " " + config.name +
                      ": warmup is not a verified lift; not timed");
    return std::nullopt;
  }
  std::array<std::string, 4> warm_bytes;
  V2Measure measure;
  for (std::size_t index = 0; index < warm_bytes.size(); ++index) {
    warm_bytes[index] = readText(warmup->artifacts[index]);
    measure.artifact_bytes[index] = warm_bytes[index].size();
  }

  std::vector<std::int64_t> lift_us;
  std::vector<std::int64_t> total_us;
  std::vector<std::int64_t> outside_us;
  for (std::size_t sample = 0; sample < kSamples; ++sample) {
    const auto lifted = liftCase(harness, test, config, run);
    bool same = lifted.has_value();
    if (same) {
      same = *lifted->response.getObject("options") ==
                 *warmup->response.getObject("options") &&
             *lifted->response.getObject("limits") == *warmup->response.getObject("limits");
      for (std::size_t index = 0; same && index < warm_bytes.size(); ++index) {
        same = readText(lifted->artifacts[index]) == warm_bytes[index];
      }
    }
    if (!expect(same, std::string(test.name) + ": sample " + std::to_string(sample) +
                          " differs from the verified warmup; withheld")) {
      continue;
    }
    lift_us.push_back(*lifted->response.getInteger("lift_us"));
    total_us.push_back(run.elapsed_us);
    outside_us.push_back(total_us.back() - lift_us.back());
  }
  if (lift_us.size() != kSamples) {
    return std::nullopt;
  }
  measure.engine = spread(lift_us);
  measure.total = spread(total_us);
  measure.outside = spread(outside_us);
  measure.mapped_instructions = *warmup->response.getInteger("mapped_instructions");
  measure.options = compact(*warmup->response.getObject("options"));
  measure.limits = compact(*warmup->response.getObject("limits"));
  return measure;
}

bool runBench(Harness& harness) {
  printEnvironment();
  std::cout << "bench method: 1 verified warmup, then " << kSamples
            << " sequential lifts per case into fresh directories; "
               "lift_us = engine (CLI steady_clock around the lift), "
               "total_us = parent wall time of the whole process\n";

  bool ok = true;
  // A request rejected before any work: what process creation, static
  // initialization and exit cost with no input read, lift, or publication.
  std::vector<std::int64_t> floor_us;
  for (std::size_t sample = 0; sample <= kSamples; ++sample) {
    const CliRun rejected = harness.run({"--json"});
    if (!expectError(rejected, "cli", "cli.invalid_arguments", "0x0", "bench floor")) {
      ok = false;
    } else if (sample != 0) { // The first run is the warmup.
      floor_us.push_back(rejected.elapsed_us);
    }
  }
  if (floor_us.size() == kSamples) {
    std::cout << "bench floor (rejected request, no lift): total_us " << spread(floor_us)
              << '\n';
  }

  for (const SemanticCase& test : semanticCases()) {
    const auto measure = measureV2(harness, test, configs().front());
    if (!measure) {
      ok = false;
      continue;
    }
    std::cout << "bench case=" << test.name << " options=" << measure->options
              << " limits=" << measure->limits << '\n'
              << "  code_bytes=" << test.code.size()
              << " mapped_instructions=" << measure->mapped_instructions
              << " raw_ir_bytes=" << measure->artifact_bytes[0]
              << " optimized_ir_bytes=" << measure->artifact_bytes[1]
              << " recovery_bytes=" << measure->artifact_bytes[3] << '\n'
              << "  lift_us  " << measure->engine << '\n'
              << "  total_us " << measure->total << '\n'
              << "  outside_engine_us " << measure->outside << '\n';
  }
  return ok;
}

// v1 addresses guest memory as offsets from its `memory` argument and places
// its stack below a fixed constant; this zeroed range covers that stack.
constexpr std::size_t kV1MemoryBytes = 0x200000;

// Child-process mode: executes one v1 IR file for (rcx, rdx, r8, r9) groups
// and prints each returned value. v1's `main` takes every register by value;
// the wrapper binds the four Win64 argument registers and `memory` by
// argument name and zeroes the rest, so it survives v1's dead-argument
// elimination. Running in a child contains a wild memory access or an
// endless loop in that IR.
int runV1Ir(int argc, char** argv) {
  auto context = std::make_unique<llvm::LLVMContext>();
  llvm::SMDiagnostic error;
  auto module = llvm::parseAssemblyString(readText(fromUtf8(argv[2])), error, *context);
  if (module == nullptr) {
    std::cerr << "IR does not parse: " << error.getMessage().str() << '\n';
    return 3;
  }
  llvm::Function* lifted = module->getFunction("main");
  llvm::Type* i64 = llvm::Type::getInt64Ty(*context);
  llvm::Type* pointer = llvm::PointerType::getUnqual(*context);
  if (lifted == nullptr || lifted->isDeclaration() || lifted->getReturnType() != i64) {
    std::cerr << "no `i64 main(...)` definition\n";
    return 3;
  }
  llvm::Function* entry = llvm::Function::Create(
      llvm::FunctionType::get(i64, {i64, i64, i64, i64, pointer}, false),
      llvm::Function::ExternalLinkage, "mergen_compare_entry", module.get());
  llvm::IRBuilder<> builder(llvm::BasicBlock::Create(*context, "entry", entry));
  std::vector<llvm::Value*> arguments;
  constexpr std::array<std::string_view, 4> registers{"RCX", "RDX", "R8", "R9"};
  for (llvm::Argument& argument : lifted->args()) {
    const auto reg = std::find(registers.begin(), registers.end(), argument.getName().str());
    if (reg != registers.end() && argument.getType() == i64) {
      arguments.push_back(entry->getArg(static_cast<unsigned>(reg - registers.begin())));
    } else if (argument.getName() == "memory" && argument.getType() == pointer) {
      arguments.push_back(entry->getArg(4));
    } else {
      arguments.push_back(llvm::Constant::getNullValue(argument.getType()));
    }
  }
  builder.CreateRet(builder.CreateCall(lifted, arguments));

  auto jit = mergen::v2::test::createTestJit();
  if (!jit) {
    std::cerr << "JIT creation: " << llvm::toString(jit.takeError()) << '\n';
    return 3;
  }
  if (auto added = (*jit)->addIRModule(
          llvm::orc::ThreadSafeModule(std::move(module), std::move(context)))) {
    std::cerr << "JIT module: " << llvm::toString(std::move(added)) << '\n';
    return 3;
  }
  auto symbol = (*jit)->lookup("mergen_compare_entry");
  if (!symbol) {
    std::cerr << "JIT lookup: " << llvm::toString(symbol.takeError()) << '\n';
    return 3;
  }
  const auto function = symbol->toPtr<std::uint64_t (*)(
      std::uint64_t, std::uint64_t, std::uint64_t, std::uint64_t, std::uint8_t*)>();
  for (int index = 3; index + 3 < argc; index += 4) {
    std::vector<std::uint8_t> memory(kV1MemoryBytes);
    std::cout << hex(function(std::stoull(argv[index], nullptr, 0),
                              std::stoull(argv[index + 1], nullptr, 0),
                              std::stoull(argv[index + 2], nullptr, 0),
                              std::stoull(argv[index + 3], nullptr, 0), memory.data()))
              << std::endl;
  }
  return 0;
}

// The same inputs and expected RAX as the v2 checks. v1 has no exit code,
// RIP or observable stack in its ABI, so the returned value is all there is.
std::string v1Verdict(Harness& harness, const fs::path& self, const SemanticCase& test,
                      const fs::path& ir) {
  if (!fs::exists(ir)) {
    return "no_file";
  }
  std::vector<std::string> arguments{"--run-v1-ir", utf8(ir)};
  for (const Input& input : test.inputs) {
    arguments.insert(arguments.end(), {hex(input.rcx), hex(input.rdx), "0", "0"});
  }
  const CliRun run = harness.launch(self, arguments, false);
  if (!run.completed) {
    return "crashed_or_timed_out";
  }
  if (run.exit_code != 0) {
    return "not_executable(" + run.err.substr(0, run.err.find_first_of("\r\n")) + ")";
  }
  std::istringstream lines(run.out);
  std::string line;
  std::size_t wrong = 0;
  std::string first;
  for (const Input& input : test.inputs) {
    std::getline(lines, line);
    line.erase(std::remove(line.begin(), line.end(), '\r'), line.end());
    const std::string expected = hex(test.reference(input).rax);
    if (line != expected) {
      if (wrong++ == 0) {
        first = "rcx=" + hex(input.rcx) + ",rdx=" + hex(input.rdx) + ":expected=" + expected +
                ",actual=" + (line.empty() ? std::string("<none>") : line);
      }
    }
  }
  return wrong == 0 ? std::string("pass")
                    : "FAIL(" + std::to_string(wrong) + "/" +
                          std::to_string(test.inputs.size()) + ";" + first + ")";
}

struct V1Lift {
  CliRun run;
  fs::path directory;
};

// v1 writes its three output files into the working directory.
V1Lift liftV1(Harness& harness, const fs::path& v1, const SemanticCase& test) {
  V1Lift lift;
  lift.directory = harness.fresh(std::string("v1 ") + test.name);
  fs::create_directories(lift.directory);
  writeBinary(lift.directory / "input.pe", makePe(test.code));
  const ScopedCurrentPath scope(lift.directory);
  lift.run = harness.launch(v1, {"input.pe", kEntry}, false);
  return lift;
}

struct V1Diagnostics {
  // v1's own profile: lift + optimization, the closest match to lift_us.
  std::optional<std::int64_t> engine_us;
  std::string first_error;
};

V1Diagnostics readV1Diagnostics(const fs::path& directory) {
  V1Diagnostics result;
  auto parsed = llvm::json::parse(readText(directory / "output_diagnostics.json"));
  if (!parsed) {
    llvm::consumeError(parsed.takeError());
    return result;
  }
  const llvm::json::Object* object = parsed->getAsObject();
  if (object == nullptr) {
    return result;
  }
  if (const llvm::json::Object* profile = object->getObject("profile")) {
    const auto lift = profile->getNumber("lift");
    const auto optimization = profile->getNumber("optimization");
    if (lift && optimization) {
      result.engine_us = static_cast<std::int64_t>((*lift + *optimization) * 1000.0);
    }
  }
  if (const llvm::json::Array* diagnostics = object->getArray("diagnostics")) {
    for (const llvm::json::Value& value : *diagnostics) {
      const llvm::json::Object* entry = value.getAsObject();
      if (entry != nullptr && text(*entry, "severity") == "error") {
        result.first_error = text(*entry, "message");
        break;
      }
    }
  }
  return result;
}

bool runCompare(Harness& harness, const fs::path& self, const fs::path& v1) {
  printEnvironment();
  std::cout << "compare v2=" << utf8(harness.executable) << '\n'
            << "compare v1=" << utf8(v1) << '\n'
            << "compare method: both engines get the same PE and entry; both IR files of "
               "each are executed on the same inputs against the same expected RAX. v2 "
               "runs under its default options and under static_flat_rax (--static --flat "
               "--live-out=rax), the closest match to v1's assumptions, and is also "
               "checked for exit code, RIP, RSP and stored bytes, which v1's ABI does not "
               "expose. Timing: 1 warmup then "
            << kSamples
            << " sequential runs; total_us = parent wall time of the process; engine_us = "
               "v2 lift_us, v1 self-reported profile lift+optimization\n";
  bool ok = true;
  for (const SemanticCase& test : semanticCases()) {
    std::cout << "compare case=" << test.name << " code_bytes=" << test.code.size() << '\n';

    for (const Config* config : {&configs().front(), &configs().back()}) {
      const auto v2 = measureV2(harness, test, *config);
      if (v2) {
        std::cout << "  v2[" << config->name
                  << "] lift=ok raw_ir=pass optimized_ir=pass raw_ir_bytes="
                  << v2->artifact_bytes[0] << " optimized_ir_bytes=" << v2->artifact_bytes[1]
                  << "\n     engine_us " << v2->engine << "\n     total_us  " << v2->total
                  << '\n';
      } else {
        ok = false;
        std::cout << "  v2[" << config->name << "] lift=FAILED (see FAIL lines)\n";
      }
    }

    const V1Lift first = liftV1(harness, v1, test);
    if (!first.run.completed) {
      std::cout << "  v1 lift=CRASHED_OR_TIMED_OUT elapsed_us=" << first.run.elapsed_us << '\n';
      continue;
    }
    const std::string raw = readText(first.directory / "output_no_opts.ll");
    const std::string optimized = readText(first.directory / "output.ll");
    const std::string raw_verdict =
        v1Verdict(harness, self, test, first.directory / "output_no_opts.ll");
    const std::string optimized_verdict =
        v1Verdict(harness, self, test, first.directory / "output.ll");
    if (first.run.exit_code != 0) {
      // Not sampled further: a failed lift is not a timing of a lift.
      std::cout << "  v1 lift=FAILED exit=" << first.run.exit_code << " error=\""
                << readV1Diagnostics(first.directory).first_error
                << "\" elapsed_us=" << first.run.elapsed_us << " (single run)\n"
                << "     files left on disk by the failed lift: raw_ir=" << raw_verdict
                << " optimized_ir=" << optimized_verdict << " raw_ir_bytes=" << raw.size()
                << " optimized_ir_bytes=" << optimized.size() << '\n';
      continue;
    }

    std::vector<std::int64_t> engine_us;
    std::vector<std::int64_t> total_us;
    std::size_t withheld = 0;
    for (std::size_t sample = 0; sample < kSamples; ++sample) {
      const V1Lift lift = liftV1(harness, v1, test);
      const auto diagnostics = readV1Diagnostics(lift.directory);
      if (!lift.run.completed || lift.run.exit_code != 0 || !diagnostics.engine_us ||
          readText(lift.directory / "output_no_opts.ll") != raw ||
          readText(lift.directory / "output.ll") != optimized) {
        ++withheld;
        continue;
      }
      engine_us.push_back(*diagnostics.engine_us);
      total_us.push_back(lift.run.elapsed_us);
    }
    std::cout << "  v1 lift=ok raw_ir=" << raw_verdict << " optimized_ir=" << optimized_verdict
              << " raw_ir_bytes=" << raw.size() << " optimized_ir_bytes=" << optimized.size()
              << '\n';
    if (withheld != 0 || engine_us.empty()) {
      std::cout << "     " << withheld
                << " sample(s) failed or differed from the first run; not timed\n";
    } else {
      std::cout << "     engine_us " << spread(engine_us) << "\n     total_us  "
                << spread(total_us) << '\n';
    }
  }
  return ok;
}

} // namespace

int main(int argc, char** argv) {
  const std::string_view mode = argc >= 3 ? std::string_view(argv[2]) : std::string_view();
  llvm::InitializeNativeTarget();
  llvm::InitializeNativeTargetAsmPrinter();
  if (std::string_view(argc >= 2 ? argv[1] : "") == "--run-v1-ir" && argc >= 3) {
    return runV1Ir(argc, argv);
  }
  const bool bench = argc == 3 && mode == "--bench";
  const bool compare = argc == 4 && mode == "--compare-v1";
  if (argc != 2 && !bench && !compare) {
    std::cerr << "FAIL: usage: mergen_v2_cli_baseline_tests <mergen_v2 executable> "
                 "[--bench | --compare-v1 <v1 lifter executable>]\n";
    return 1;
  }

  try {
    Harness harness;
    harness.executable = fs::absolute(argv[1]);
    // Unique per process and deliberately spelled with spaces.
    harness.workspace =
        fs::temp_directory_path() /
        ("mergen_v2 cli baseline " + std::to_string(llvm::sys::Process::getProcessId()) + " " +
         std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    if (!expect(fs::create_directory(harness.workspace),
                "scratch directory is new: " + utf8(harness.workspace))) {
      return 1;
    }

    bool ok = true;
    if (bench) {
      ok &= runBench(harness);
    } else if (compare) {
      static int anchor = 0;
      ok &= runCompare(harness, fromUtf8(llvm::sys::fs::getMainExecutable(argv[0], &anchor)),
                       fs::absolute(argv[3]));
    } else {
      ok &= testDefaultInvocation(harness);
      ok &= testCombinedOptions(harness);
      ok &= testIndirectHandoff(harness);
      ok &= testStructuredErrors(harness);
      ok &= testOutputDirectoryOwnership(harness);
      ok &= testPublishedIrBehavior(harness);
    }
    ok &= harness.processes_ok;

    if (ok) {
      fs::remove_all(harness.workspace);
    } else {
      // Keep the failing inputs and artifacts for diagnosis.
      std::cerr << "FAIL: scratch directory kept at " << utf8(harness.workspace) << '\n';
    }
    return ok ? 0 : 1;
  } catch (const std::exception& exception) {
    std::cerr << "FAIL: CLI baseline setup failed: " << exception.what() << '\n';
    return 1;
  }
}
