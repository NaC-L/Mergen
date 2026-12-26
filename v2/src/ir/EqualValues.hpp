#pragma once

#include <llvm/ADT/APInt.h>
#include <llvm/ADT/DenseMap.h>
#include <llvm/IR/Value.h>

#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include <utility>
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
            const std::function<bool(const llvm::Instruction&)>& usable) const;

private:
  // An integer operation on numbered values. One without `known` operands or of
  // another kind has a made-up result.
  struct Step {
    const llvm::Instruction* instruction = nullptr;
    unsigned opcode = 0;
    unsigned detail = 0; // A comparison's predicate or an intrinsic's ID.
    unsigned width = 0;
    unsigned source_width = 0;
    bool known = false;
    bool wide = false; // Whether it or an operand has over 64 bits.
    std::array<unsigned, 3> operands{};
    std::vector<std::pair<unsigned, unsigned>> incoming; // Of a phi, by source block.
  };
  struct Block {
    unsigned first = 0; // Steps are numbered like their results.
    unsigned phis = 0;  // Ends of the phis and of all steps.
    unsigned last = 0;
    std::optional<unsigned> condition;
    std::vector<std::pair<std::uint64_t, unsigned>> cases;
    unsigned otherwise = 0; // The next block when no case applies.
  };
  struct Guess {
    std::optional<unsigned> value; // Else a constant.
    bool inverted = false;
    std::uint64_t constant = 0;
  };

  void number();
  template <typename Done> std::size_t run(std::uint64_t input, Done done);
  [[nodiscard]] std::uint64_t compute(const Step& step, std::uint64_t input,
                                      std::uint64_t& random) const;
  [[nodiscard]] std::optional<llvm::APInt> computeWide(const Step& step) const;
  void guess(std::size_t inputs, const std::vector<std::uint64_t>& values);
  void confirm(std::size_t block);

  const llvm::Function& function_;
  llvm::DenseMap<const llvm::Value*, unsigned> numbers_; // Constants come last.
  std::vector<Step> steps_;
  std::vector<unsigned> block_of_; // By step.
  std::vector<Block> blocks_;      // In reverse post-order.
  std::vector<std::uint64_t> now_; // Each number's value on the current input.
  llvm::DenseMap<unsigned, llvm::APInt> wide_; // Those of over 64 bits.
  std::vector<std::vector<std::uint64_t>> ran_; // By block, a bit for each input.
  std::vector<std::vector<Guess>> guesses_;     // By step, the best one first.
};

// Whether the low bits of `other` always equal `value`, or `other` extended with
// zeros when it is narrower. Exact for values that combine at most a few common
// ones with operations whose low result bits only depend on low operand bits:
// sums, differences, bitwise operations, left shifts and casts.
[[nodiscard]] bool agreeBitwise(const llvm::Value& value, const llvm::Value& other,
                                bool inverted);

} // namespace mergen::v2
