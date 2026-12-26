#pragma once

#include <llvm/ADT/DenseMap.h>
#include <llvm/IR/Value.h>

#include <cstdint>
#include <functional>
#include <optional>
#include <unordered_map>
#include <vector>

namespace llvm {
class BasicBlock;
class Function;
class Instruction;
} // namespace llvm

namespace mergen::v2 {

// What integer values of a function are on many made-up inputs. Values that
// agree on all of them are only candidates: they still need a proof.
class SampledValues {
public:
  // What a value was on every input: that of `value`, or its complement for an
  // i1, or else `constant`.
  struct Candidate {
    llvm::Value* value = nullptr;
    bool inverted = false;
    std::uint64_t constant = 0;
  };

  explicit SampledValues(const llvm::Function& function);

  // The best candidate among constants and `usable` values. Those must be known
  // to be computed whenever this value is.
  [[nodiscard]] std::optional<Candidate>
  candidate(const llvm::Instruction& value,
            const std::function<bool(const llvm::Instruction&)>& usable);

private:
  void run(unsigned input);
  [[nodiscard]] bool ran(std::size_t value, unsigned input) const {
    return (ran_[value * words_ + input / 64] >> (input % 64) & 1) != 0;
  }
  [[nodiscard]] std::uint64_t at(std::size_t value, unsigned input) const {
    return values_[value * inputs_ + input];
  }

  const llvm::Function& function_;
  std::vector<llvm::Instruction*> instructions_; // Sampled ones, by number.
  llvm::DenseMap<const llvm::Value*, unsigned> numbers_;
  llvm::DenseMap<const llvm::BasicBlock*, unsigned> order_; // Reverse post-order.
  unsigned inputs_ = 0;
  unsigned words_ = 0;
  std::vector<std::uint64_t> values_; // By value, then input.
  std::vector<std::uint64_t> ran_;    // Bits: whether the input computed the value.
  // The values with each result on one input, made when first needed.
  std::unordered_map<unsigned, std::unordered_multimap<std::uint64_t, unsigned>> by_result_;
};

// Whether the low bits of `other` always equal `value`, or `other` extended with
// zeros when it is narrower. Exact for values that combine at most a few common
// ones with operations whose low result bits only depend on low operand bits:
// sums, differences, bitwise operations, left shifts and casts.
[[nodiscard]] bool agreeBitwise(const llvm::Value& value, const llvm::Value& other,
                                bool inverted);

} // namespace mergen::v2
