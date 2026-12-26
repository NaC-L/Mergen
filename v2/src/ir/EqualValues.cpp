#include "EqualValues.hpp"

#include <llvm/ADT/APInt.h>
#include <llvm/ADT/DenseSet.h>
#include <llvm/ADT/PostOrderIterator.h>
#include <llvm/ADT/SmallPtrSet.h>
#include <llvm/Analysis/ValueTracking.h>
#include <llvm/IR/CFG.h>
#include <llvm/IR/Constants.h>
#include <llvm/IR/Function.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/IntrinsicInst.h>
#include <llvm/IR/Module.h>

#include <algorithm>
#include <array>
#include <random>
#include <utility>

namespace mergen::v2 {
namespace {

using llvm::APInt;

// A value nothing is known about: often one that takes a rare path.
APInt invented(unsigned width, unsigned input, std::mt19937_64& random) {
  constexpr unsigned max_random_bits = 64;
  static constexpr std::array<std::int64_t, 12> kCorners{0, 1, 2, 3, 7, 8, 16, 31, 32, -1, -2, -8};
  const APInt any(width, random());
  switch (input % 8) {
  case 0:
    return APInt(max_random_bits, static_cast<std::uint64_t>(kCorners[random() % kCorners.size()]),
                 true)
        .sextOrTrunc(width);
  case 1:
    return any.lshr(std::min(width - std::min(width, 8U), width - 1));
  case 2:
    return any.lshr(std::min(width - std::min(width, 16U), width - 1));
  case 3:
    return APInt(width, 1).shl(static_cast<unsigned>(random() % width));
  default:
    return any;
  }
}

std::optional<APInt> computeBinary(const llvm::Instruction& instruction, const APInt& left,
                                   const APInt& right) {
  using llvm::Instruction;
  switch (instruction.getOpcode()) {
  case Instruction::Add:
    return left + right;
  case Instruction::Sub:
    return left - right;
  case Instruction::Mul:
    return left * right;
  case Instruction::And:
    return left & right;
  case Instruction::Or:
    return left | right;
  case Instruction::Xor:
    return left ^ right;
  default:
    break;
  }
  if (instruction.isShift()) {
    if (right.uge(left.getBitWidth())) {
      return std::nullopt;
    }
    return instruction.getOpcode() == Instruction::Shl    ? left.shl(right)
           : instruction.getOpcode() == Instruction::LShr ? left.lshr(right)
                                                          : left.ashr(right);
  }
  if (right.isZero()) {
    return std::nullopt;
  }
  switch (instruction.getOpcode()) {
  case Instruction::UDiv:
    return left.udiv(right);
  case Instruction::URem:
    return left.urem(right);
  case Instruction::SDiv:
    return left.sdiv(right);
  case Instruction::SRem:
    return left.srem(right);
  default:
    return std::nullopt;
  }
}

// The result of a pure integer operation, or nullopt to make one up.
std::optional<APInt>
compute(const llvm::Instruction& instruction,
        const std::function<std::optional<APInt>(const llvm::Value*)>& known) {
  using llvm::Instruction;
  const auto operand = [&](unsigned index) { return known(instruction.getOperand(index)); };
  if (const auto* const select = llvm::dyn_cast<llvm::SelectInst>(&instruction)) {
    const auto condition = known(select->getCondition());
    return condition ? known(condition->isZero() ? select->getFalseValue()
                                                 : select->getTrueValue())
                     : std::nullopt;
  }
  if (const auto* const call = llvm::dyn_cast<llvm::IntrinsicInst>(&instruction)) {
    const auto id = call->getIntrinsicID();
    if (id != llvm::Intrinsic::fshl && id != llvm::Intrinsic::fshr &&
        id != llvm::Intrinsic::ctpop) {
      return std::nullopt;
    }
    const auto high = operand(0);
    if (!high) {
      return std::nullopt;
    }
    const unsigned width = high->getBitWidth();
    if (id == llvm::Intrinsic::ctpop) {
      return APInt(width, high->popcount());
    }
    const auto low = operand(1);
    const auto distance = operand(2);
    if (!low || !distance) {
      return std::nullopt;
    }
    const auto amount = static_cast<unsigned>(distance->urem(width));
    if (id == llvm::Intrinsic::fshl) {
      return amount == 0 ? *high : high->shl(amount) | low->lshr(width - amount);
    }
    return amount == 0 ? *low : high->shl(width - amount) | low->lshr(amount);
  }
  if (!llvm::isa<llvm::BinaryOperator, llvm::CastInst, llvm::ICmpInst, llvm::FreezeInst>(
          instruction)) {
    return std::nullopt;
  }
  const auto left = operand(0);
  if (!left) {
    return std::nullopt;
  }
  switch (instruction.getOpcode()) {
  case Instruction::Freeze:
    return left;
  case Instruction::Trunc:
    return left->trunc(instruction.getType()->getIntegerBitWidth());
  case Instruction::ZExt:
    return left->zext(instruction.getType()->getIntegerBitWidth());
  case Instruction::SExt:
    return left->sext(instruction.getType()->getIntegerBitWidth());
  default:
    break;
  }
  if (llvm::isa<llvm::CastInst>(instruction)) {
    return std::nullopt;
  }
  const auto right = operand(1);
  if (!right) {
    return std::nullopt;
  }
  if (const auto* const compare = llvm::dyn_cast<llvm::ICmpInst>(&instruction)) {
    return APInt(1, llvm::ICmpInst::compare(*left, *right, compare->getPredicate()) ? 1 : 0);
  }
  return computeBinary(instruction, *left, *right);
}

// Computes two values one bit at a time from the lowest, for every combination
// of carries that can reach that bit.
class CarrySweep {
public:
  std::optional<unsigned> add(const llvm::Value* value, unsigned depth = 0) {
    constexpr unsigned max_depth = 24;
    constexpr unsigned max_nodes = 48;
    constexpr unsigned max_leaves = 4;
    if (const auto found = numbers_.find(value); found != numbers_.end()) {
      return found->second;
    }
    if (nodes_.size() >= max_nodes || !value->getType()->isIntegerTy()) {
      return std::nullopt;
    }
    Node node{Kind::Leaf, value->getType()->getIntegerBitWidth()};
    const auto* const instruction = llvm::dyn_cast<llvm::Instruction>(value);
    if (const auto* const constant = llvm::dyn_cast<llvm::ConstantInt>(value)) {
      node.kind = Kind::Constant;
      node.bits = constant->getValue();
    } else if (instruction != nullptr && depth < max_depth) {
      node.kind = kindOf(*instruction);
    }
    if (node.kind == Kind::Leaf) {
      if (leaves_ == max_leaves) {
        return std::nullopt;
      }
      node.slot = leaves_++;
      node.bits = instruction != nullptr
                      ? ~llvm::computeKnownBits(value, instruction->getModule()->getDataLayout())
                             .Zero
                      : APInt::getAllOnes(node.width);
    } else if (node.kind != Kind::Constant) {
      const auto left = add(instruction->getOperand(0), depth + 1);
      if (!left) {
        return std::nullopt;
      }
      node.left = *left;
      unsigned held = 0;
      if (node.kind == Kind::Shift) {
        held = static_cast<unsigned>(
            llvm::cast<llvm::ConstantInt>(instruction->getOperand(1))->getZExtValue());
        node.shift = held;
      } else if (llvm::isa<llvm::BinaryOperator>(instruction)) {
        const auto right = add(instruction->getOperand(1), depth + 1);
        if (!right) {
          return std::nullopt;
        }
        node.right = *right;
      }
      if (node.kind == Kind::Sum || node.kind == Kind::Difference ||
          node.kind == Kind::SignExtend) {
        held = 1;
      }
      node.slot = state_bits_;
      state_bits_ += held;
      if (state_bits_ > kMaxStateBits) {
        return std::nullopt;
      }
    }
    nodes_.push_back(std::move(node));
    const auto number = static_cast<unsigned>(nodes_.size() - 1);
    numbers_.try_emplace(value, number);
    return number;
  }

  // Whether the bits of `left` equal those of `right`, or their complement.
  bool agree(unsigned left, unsigned right, bool inverted) const {
    constexpr std::size_t max_states = 512;
    std::vector<std::uint64_t> reached{0};
    std::vector<char> bits(nodes_.size());
    for (unsigned position = 0; position < nodes_[left].width; ++position) {
      llvm::DenseSet<std::uint64_t> seen;
      std::vector<std::uint64_t> next;
      for (const std::uint64_t state : reached) {
        for (unsigned inputs = 0; inputs < 1U << leaves_; ++inputs) {
          const std::uint64_t after = step(position, state, inputs, bits);
          if ((bits[left] == bits[right]) == inverted) {
            return false;
          }
          if (seen.insert(after).second) {
            next.push_back(after);
            if (next.size() > max_states) {
              return false;
            }
          }
        }
      }
      reached = std::move(next);
    }
    return true;
  }

private:
  enum class Kind {
    Leaf,
    Constant,
    Sum,
    Difference,
    And,
    Or,
    Xor,
    Shift,
    Extend,
    SignExtend,
    Truncate
  };
  struct Node {
    Kind kind;
    unsigned width;
    unsigned left = 0;
    unsigned right = 0;
    APInt bits = APInt(); // Of a constant, or those a leaf can have.
    unsigned slot = 0;    // The leaf's number, or its first bit of state.
    unsigned shift = 0;
  };
  static constexpr unsigned kMaxStateBits = 60;

  static Kind kindOf(const llvm::Instruction& instruction) {
    using llvm::Instruction;
    constexpr unsigned max_shift = 16;
    switch (instruction.getOpcode()) {
    case Instruction::Add:
      return Kind::Sum;
    case Instruction::Sub:
      return Kind::Difference;
    case Instruction::And:
      return Kind::And;
    case Instruction::Or:
      return Kind::Or;
    case Instruction::Xor:
      return Kind::Xor;
    case Instruction::ZExt:
      return Kind::Extend;
    case Instruction::SExt:
      return Kind::SignExtend;
    case Instruction::Trunc:
      return Kind::Truncate;
    case Instruction::Shl: {
      const auto* const amount = llvm::dyn_cast<llvm::ConstantInt>(instruction.getOperand(1));
      return amount != nullptr && amount->getValue().ult(max_shift) && !amount->isZero()
                 ? Kind::Shift
                 : Kind::Leaf;
    }
    default:
      return Kind::Leaf;
    }
  }

  // Computes bit `position` of every node, and returns the carries out of it.
  std::uint64_t step(unsigned position, std::uint64_t state, unsigned inputs,
                     std::vector<char>& bits) const {
    std::uint64_t after = 0;
    for (std::size_t index = 0; index < nodes_.size(); ++index) {
      const Node& node = nodes_[index];
      bits[index] = 0;
      if (position >= node.width) {
        continue;
      }
      const bool left = bits[node.left] != 0;
      const bool right = bits[node.right] != 0;
      bool result = false;
      bool carry = false;
      const auto held = [&] { return (state >> node.slot & 1) != 0; };
      switch (node.kind) {
      case Kind::Leaf:
        result = (inputs >> node.slot & 1) != 0 && node.bits[position];
        break;
      case Kind::Constant:
        result = node.bits[position];
        break;
      case Kind::Sum:
        result = (left != right) != held();
        carry = (left && right) || (held() && (left || right));
        break;
      case Kind::Difference:
        result = (left != right) != held();
        carry = (!left && right) || (held() && left == right);
        break;
      case Kind::And:
        result = left && right;
        break;
      case Kind::Or:
        result = left || right;
        break;
      case Kind::Xor:
        result = left != right;
        break;
      case Kind::Shift: {
        // The last bits of the operand, the oldest one highest.
        const std::uint64_t mask = (std::uint64_t{1} << node.shift) - 1;
        const std::uint64_t queue = state >> node.slot & mask;
        result = (queue >> (node.shift - 1) & 1) != 0;
        after |= ((queue << 1 | (left ? 1 : 0)) & mask) << node.slot;
        break;
      }
      case Kind::SignExtend:
        result = position < nodes_[node.left].width ? left : held();
        carry = result;
        break;
      case Kind::Extend:
      case Kind::Truncate:
        result = left;
        break;
      }
      bits[index] = result ? 1 : 0;
      if (carry) {
        after |= std::uint64_t{1} << node.slot;
      }
    }
    return after;
  }

  std::vector<Node> nodes_; // Operands first.
  llvm::DenseMap<const llvm::Value*, unsigned> numbers_;
  unsigned leaves_ = 0;
  unsigned state_bits_ = 0;
};

} // namespace

SampledValues::SampledValues(const llvm::Function& function) : function_(function) {
  constexpr std::size_t max_samples = std::size_t{1} << 23; // 64 MiB of values.
  constexpr std::size_t max_inputs = 1024;
  constexpr std::size_t min_inputs = 128;
  constexpr unsigned max_width = 64;
  llvm::ReversePostOrderTraversal<const llvm::Function*> order(&function);
  for (const llvm::BasicBlock* block : order) {
    order_.try_emplace(block, static_cast<unsigned>(order_.size()));
    for (const llvm::Instruction& instruction : *block) {
      if (instruction.getType()->isIntegerTy() &&
          instruction.getType()->getIntegerBitWidth() <= max_width) {
        numbers_.try_emplace(&instruction, static_cast<unsigned>(instructions_.size()));
        instructions_.push_back(const_cast<llvm::Instruction*>(&instruction));
      }
    }
  }
  if (instructions_.empty() || max_samples / instructions_.size() < min_inputs) {
    return;
  }
  inputs_ = static_cast<unsigned>(std::min(max_inputs, max_samples / instructions_.size()));
  words_ = (inputs_ + 63) / 64;
  values_.resize(instructions_.size() * inputs_);
  ran_.resize(instructions_.size() * words_);
  for (unsigned input = 0; input < inputs_; ++input) {
    run(input);
  }
}

// Follows one path from the entry until it returns or enters a loop again.
void SampledValues::run(unsigned input) {
  std::mt19937_64 random(input);
  llvm::DenseMap<const llvm::Value*, APInt> results;
  const std::function<std::optional<APInt>(const llvm::Value*)> known =
      [&](const llvm::Value* value) -> std::optional<APInt> {
    if (const auto* const constant = llvm::dyn_cast<llvm::ConstantInt>(value)) {
      return constant->getValue();
    }
    const auto found = results.find(value);
    return found != results.end() ? std::optional(found->second) : std::nullopt;
  };
  const llvm::BasicBlock* from = nullptr;
  const llvm::BasicBlock* block = &function_.getEntryBlock();
  while (block != nullptr) {
    const unsigned number = order_.lookup(block);
    const bool loop = std::any_of(llvm::pred_begin(block), llvm::pred_end(block),
                                  [&](const llvm::BasicBlock* source) {
                                    const auto found = order_.find(source);
                                    return found != order_.end() && found->second >= number;
                                  });
    std::vector<std::pair<const llvm::Value*, APInt>> received; // All at once.
    for (const llvm::Instruction& instruction : *block) {
      if (!instruction.getType()->isIntegerTy()) {
        continue;
      }
      const auto* const phi = llvm::dyn_cast<llvm::PHINode>(&instruction);
      // A loop's phi is not always what it starts with.
      auto result = phi == nullptr        ? compute(instruction, known)
                    : from == nullptr || loop ? std::nullopt
                                          : known(phi->getIncomingValueForBlock(from));
      APInt value = result ? std::move(*result)
                           : invented(instruction.getType()->getIntegerBitWidth(), input, random);
      if (const auto found = numbers_.find(&instruction); found != numbers_.end()) {
        values_[std::size_t{found->second} * inputs_ + input] = value.getZExtValue();
        ran_[std::size_t{found->second} * words_ + input / 64] |= std::uint64_t{1} << (input % 64);
      }
      if (phi != nullptr) {
        received.emplace_back(phi, std::move(value));
        if (llvm::isa<llvm::PHINode>(instruction.getNextNode())) {
          continue;
        }
      }
      for (auto& [each, now] : received) {
        results.try_emplace(each, std::move(now));
      }
      received.clear();
      if (phi == nullptr) {
        results.try_emplace(&instruction, std::move(value));
      }
    }
    const llvm::Instruction* const end = block->getTerminator();
    const llvm::BasicBlock* next = nullptr;
    if (const auto* const branch = llvm::dyn_cast<llvm::BranchInst>(end)) {
      const auto condition =
          branch->isConditional() ? known(branch->getCondition()) : std::optional(APInt(1, 1));
      next = condition ? branch->getSuccessor(condition->isZero() ? 1 : 0) : nullptr;
    } else if (const auto* const choice = llvm::dyn_cast<llvm::SwitchInst>(end)) {
      if (const auto condition = known(choice->getCondition())) {
        next = choice->getDefaultDest();
        for (const auto& option : choice->cases()) {
          if (option.getCaseValue()->getValue() == *condition) {
            next = option.getCaseSuccessor();
          }
        }
      }
    }
    from = block;
    block = next != nullptr && order_.lookup(next) > number ? next : nullptr;
  }
}

std::optional<SampledValues::Candidate>
SampledValues::candidate(const llvm::Instruction& value,
                         const std::function<bool(const llvm::Instruction&)>& usable) {
  constexpr unsigned min_inputs = 8; // Fewer say little.
  const auto found = numbers_.find(&value);
  if (inputs_ == 0 || found == numbers_.end()) {
    return std::nullopt;
  }
  const std::size_t self = found->second;
  std::vector<unsigned> inputs;
  for (unsigned input = 0; input < inputs_; ++input) {
    if (ran(self, input)) {
      inputs.push_back(input);
    }
  }
  if (inputs.size() < min_inputs) {
    return std::nullopt;
  }
  const std::uint64_t first = at(self, inputs[0]);
  if (std::all_of(inputs.begin(), inputs.end(),
                  [&](unsigned input) { return at(self, input) == first; })) {
    return Candidate{nullptr, false, first};
  }
  auto [results, inserted] = by_result_.try_emplace(inputs[0]);
  if (inserted) {
    for (std::size_t other = 0; other < instructions_.size(); ++other) {
      if (ran(other, inputs[0])) {
        results->second.emplace(at(other, inputs[0]), static_cast<unsigned>(other));
      }
    }
  }
  // The earliest one, but rather one that needs no cast.
  const llvm::Type* const type = value.getType();
  const auto search = [&](bool inverted) {
    std::optional<unsigned> best;
    const auto range = results->second.equal_range(first ^ (inverted ? 1 : 0));
    for (auto item = range.first; item != range.second; ++item) {
      const unsigned other = item->second;
      const llvm::Instruction& instruction = *instructions_[other];
      const auto rank = [&](unsigned number) {
        return std::pair(instructions_[number]->getType() != type, number);
      };
      if (other == self || (inverted && instruction.getType() != type) ||
          (best && rank(*best) < rank(other)) ||
          !std::all_of(inputs.begin(), inputs.end(),
                       [&](unsigned input) {
                         return ran(other, input) &&
                                at(other, input) == (at(self, input) ^ (inverted ? 1 : 0));
                       }) ||
          !usable(instruction)) {
        continue;
      }
      best = other;
    }
    return best;
  };
  if (const auto best = search(false)) {
    return Candidate{instructions_[*best], false, 0};
  }
  if (type->isIntegerTy(1)) {
    if (const auto best = search(true)) {
      return Candidate{instructions_[*best], true, 0};
    }
  }
  return std::nullopt;
}

bool agreeBitwise(const llvm::Value& value, const llvm::Value& other, bool inverted) {
  CarrySweep sweep;
  const auto left = sweep.add(&value);
  const auto right = left ? sweep.add(&other) : std::nullopt;
  return right && sweep.agree(*left, *right, inverted);
}

} // namespace mergen::v2
