#pragma once

#include "mergen/v2/Diagnostics.hpp"

#include <iostream>
#include <string>
#include <string_view>

namespace mergen::v2::tests::support {

inline bool expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
  }
  return condition;
}

inline bool expectDiagnostic(const Diagnostic& diagnostic, DiagnosticStage stage,
                             DiagnosticCode code, Va address,
                             std::string_view context) {
  bool ok = true;
  ok &= expect(diagnostic.stage == stage,
               std::string(context) + ": wrong diagnostic stage");
  ok &= expect(diagnostic.code == code,
               std::string(context) + ": wrong diagnostic code");
  ok &= expect(diagnostic.severity == DiagnosticSeverity::Error,
               std::string(context) + ": wrong diagnostic severity");
  ok &= expect(diagnostic.address == address,
               std::string(context) + ": wrong diagnostic address");
  ok &= expect(!diagnostic.message.empty(),
               std::string(context) + ": empty diagnostic message");
  return ok;
}

} // namespace mergen::v2::tests::support
