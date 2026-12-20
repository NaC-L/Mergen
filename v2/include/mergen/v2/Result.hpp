#pragma once

#include "mergen/v2/Diagnostics.hpp"

#include <utility>
#include <variant>

namespace mergen::v2 {

template <typename T> class [[nodiscard]] Result {
public:
  static Result success(T value) {
    return Result(std::variant<T, Diagnostic>(std::in_place_index<0>, std::move(value)));
  }

  static Result failure(Diagnostic diagnostic) {
    return Result(
        std::variant<T, Diagnostic>(std::in_place_index<1>, std::move(diagnostic)));
  }

  [[nodiscard]] bool hasValue() const noexcept { return storage_.index() == 0; }
  [[nodiscard]] explicit operator bool() const noexcept { return hasValue(); }

  T& value() & { return std::get<0>(storage_); }
  const T& value() const& { return std::get<0>(storage_); }
  T&& value() && { return std::get<0>(std::move(storage_)); }

  Diagnostic& error() & { return std::get<1>(storage_); }
  const Diagnostic& error() const& { return std::get<1>(storage_); }
  Diagnostic&& error() && { return std::get<1>(std::move(storage_)); }

private:
  explicit Result(std::variant<T, Diagnostic> storage) : storage_(std::move(storage)) {}

  std::variant<T, Diagnostic> storage_;
};

} // namespace mergen::v2
