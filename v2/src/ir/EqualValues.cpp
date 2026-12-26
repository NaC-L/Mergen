#include "EqualValues.hpp"

#include <llvm/ADT/APInt.h>
#include <llvm/ADT/DenseSet.h>
#include <llvm/ADT/PostOrderIterator.h>
#include <llvm/ADT/SmallPtrSet.h>
#include <llvm/ADT/bit.h>
#include <llvm/Analysis/ValueTracking.h>
#include <llvm/IR/CFG.h>
#include <llvm/IR/Constants.h>
#include <llvm/IR/Function.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/IntrinsicInst.h>
#include <llvm/IR/Module.h>
#include <llvm/Support/MathExtras.h>

#include <algorithm>
#include <array>
#include <unordered_map>
#include <utility>

namespace mergen::v2 {
namespace {

using llvm::APInt;

constexpr unsigned kWordBits = 64;

// The next number of a sequence that starts anywhere (SplitMix64).
std::uint64_t next(std::uint64_t& random) {
  random += 0x9e3779b97f4a7c15ULL;
  std::uint64_t mixed = random;
  mixed = (mixed ^ (mixed >> 30)) * 0xbf58476d1ce4e5b9ULL;
  mixed = (mixed ^ (mixed >> 27)) * 0x94d049bb133111ebULL;
  return mixed ^ (mixed >> 31);
}

// A value nothing is known about: often one that takes a rare path.
std::uint64_t invented(unsigned width, std::uint64_t input, std::uint64_t& random) {
  static constexpr std::array<std::int64_t, 12> kCorners{0, 1, 2, 3, 7, 8, 16, 31, 32, -1, -2, -8};
  width = std::min(width, kWordBits);
  const std::uint64_t mask = llvm::maskTrailingOnes<std::uint64_t>(width);
  const std::uint64_t any = next(random);
  switch (input % 8) {
  case 0:
    return static_cast<std::uint64_t>(kCorners[any % kCorners.size()]) & mask;
  case 1:
    return any & mask & 0xff;
  case 2:
    return any & mask & 0xffff;
  case 3:
    return std::uint64_t{1} << (any % width);
  default:
    return any & mask;
  }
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
  constexpr std::size_t max_steps = std::size_t{1} << 28;
  constexpr std::size_t max_confirming = std::size_t{1} << 16;
  number();
  if (steps_.empty() || max_samples / steps_.size() < min_inputs) {
    return;
  }
  const std::size_t inputs = std::min(max_inputs, max_samples / steps_.size());
  std::vector<std::uint64_t> values(steps_.size() * inputs); // By step, then input.
  ran_.assign(blocks_.size(), std::vector<std::uint64_t>((inputs + 63) / 64));
  std::size_t work = 0;
  for (std::size_t input = 0; input < inputs; ++input) {
    work += run(input, [&](unsigned block) {
      ran_[block][input / 64] |= std::uint64_t{1} << (input % 64);
      for (unsigned step = blocks_[block].first; step < blocks_[block].last; ++step) {
        values[step * inputs + input] = now_[step];
      }
    });
  }
  guess(inputs, values);
  // Failed proofs are slow, and a rare path can still tell values apart. This
  // takes about max_steps, as paths differ in length.
  const std::size_t confirming =
      std::min(max_confirming, max_steps / std::max<std::size_t>(work / inputs, 1));
  for (std::size_t input = inputs; input < confirming; ++input) {
    run(input, [&](unsigned block) { confirm(block); });
  }
}

void SampledValues::number() {
  using llvm::Instruction;
  llvm::DenseMap<const llvm::BasicBlock*, unsigned> order;
  std::vector<const llvm::BasicBlock*> blocks;
  for (const llvm::BasicBlock* block : llvm::ReversePostOrderTraversal(&function_)) {
    order.try_emplace(block, static_cast<unsigned>(blocks.size()));
    blocks.push_back(block);
    Block& entry = blocks_.emplace_back();
    entry.first = entry.phis = static_cast<unsigned>(steps_.size());
    for (const Instruction& instruction : *block) {
      if (instruction.getType()->isIntegerTy()) {
        numbers_.try_emplace(&instruction, static_cast<unsigned>(steps_.size()));
        Step& step = steps_.emplace_back();
        step.instruction = &instruction;
        step.opcode = instruction.getOpcode();
        step.width = instruction.getType()->getIntegerBitWidth();
        step.wide = step.width > kWordBits;
        block_of_.push_back(order.lookup(block));
        entry.phis += llvm::isa<llvm::PHINode>(instruction) ? 1 : 0;
      }
    }
    entry.last = static_cast<unsigned>(steps_.size());
  }
  now_.resize(steps_.size());
  const auto find = [&](const llvm::Value& value) -> std::optional<unsigned> {
    if (const auto* const constant = llvm::dyn_cast<llvm::ConstantInt>(&value)) {
      const auto [found, inserted] =
          numbers_.try_emplace(constant, static_cast<unsigned>(now_.size()));
      if (inserted) {
        now_.push_back(constant->getValue().getRawData()[0]);
        if (constant->getBitWidth() > kWordBits) {
          wide_.try_emplace(found->second, constant->getValue());
        }
      }
      return found->second;
    }
    const auto found = numbers_.find(&value);
    return found != numbers_.end() ? std::optional(found->second) : std::nullopt;
  };
  for (Step& step : steps_) {
    const Instruction& instruction = *step.instruction;
    const unsigned block = order.lookup(instruction.getParent());
    if (const auto* const phi = llvm::dyn_cast<llvm::PHINode>(&instruction)) {
      step.known = true;
      for (unsigned index = 0; index < phi->getNumIncomingValues(); ++index) {
        const auto source = order.find(phi->getIncomingBlock(index));
        if (source == order.end()) {
          continue;
        }
        const auto value = find(*phi->getIncomingValue(index));
        // A loop's phi is not always what it starts with.
        step.known &= value && source->second < block;
        step.incoming.emplace_back(source->second, value.value_or(0));
      }
      continue;
    }
    const auto* const call = llvm::dyn_cast<llvm::IntrinsicInst>(&instruction);
    if (call != nullptr) {
      step.detail = call->getIntrinsicID();
      if (step.detail != llvm::Intrinsic::fshl && step.detail != llvm::Intrinsic::fshr &&
          step.detail != llvm::Intrinsic::ctpop) {
        continue;
      }
    } else if (const auto* const compare = llvm::dyn_cast<llvm::ICmpInst>(&instruction)) {
      step.detail = compare->getPredicate();
    } else if (!llvm::isa<llvm::BinaryOperator, llvm::CastInst, llvm::SelectInst,
                          llvm::FreezeInst>(instruction)) {
      continue;
    }
    step.known = true;
    const unsigned count = call != nullptr ? call->arg_size() : instruction.getNumOperands();
    for (unsigned index = 0; index < count; ++index) {
      const auto operand = find(*instruction.getOperand(index));
      step.known &= operand.has_value();
      step.operands[index] = operand.value_or(0);
      step.wide |= step.known &&
                   instruction.getOperand(index)->getType()->getIntegerBitWidth() > kWordBits;
    }
    if (step.known) {
      step.source_width = instruction.getOperand(0)->getType()->getIntegerBitWidth();
    }
  }
  for (std::size_t number = 0; number < blocks.size(); ++number) {
    Block& block = blocks_[number];
    const Instruction* const end = blocks[number]->getTerminator();
    const auto next = [&](const llvm::BasicBlock* successor) { return order.lookup(successor); };
    // The entry is never next, so it stands for the end of the path.
    if (const auto* const branch = llvm::dyn_cast<llvm::BranchInst>(end)) {
      if (!branch->isConditional()) {
        block.otherwise = next(branch->getSuccessor(0));
      } else if ((block.condition = find(*branch->getCondition()))) {
        block.otherwise = next(branch->getSuccessor(0));
        block.cases.emplace_back(0, next(branch->getSuccessor(1)));
      }
    } else if (const auto* const choice = llvm::dyn_cast<llvm::SwitchInst>(end);
               choice != nullptr && (block.condition = find(*choice->getCondition()))) {
      block.otherwise = next(choice->getDefaultDest());
      for (const auto& option : choice->cases()) {
        block.cases.emplace_back(option.getCaseValue()->getZExtValue(),
                                 next(option.getCaseSuccessor()));
      }
    }
  }
}

// Follows one path from the entry until it returns or enters a loop again, and
// reports each block after its values are known. Returns how many steps it took.
template <typename Done> std::size_t SampledValues::run(std::uint64_t input, Done done) {
  std::uint64_t random = input;
  std::size_t steps = 0;
  std::vector<std::uint64_t> received; // Phis get their values all at once.
  unsigned from = 0;
  unsigned number = 0;
  do {
    const Block& block = blocks_[number];
    received.clear();
    std::vector<std::pair<unsigned, APInt>> received_wide;
    for (unsigned step = block.first; step < block.phis; ++step) {
      const Step& phi = steps_[step];
      const auto arm = std::find_if(phi.incoming.begin(), phi.incoming.end(),
                                    [&](const auto& incoming) { return incoming.first == from; });
      const bool known = phi.known && arm != phi.incoming.end();
      received.push_back(known ? now_[arm->second] : invented(phi.width, input, random));
      if (phi.wide) {
        received_wide.emplace_back(step, known ? wide_.at(arm->second)
                                               : APInt(phi.width, received.back()));
      }
    }
    std::copy(received.begin(), received.end(), now_.begin() + block.first);
    for (auto& [step, value] : received_wide) {
      wide_[step] = std::move(value);
    }
    for (unsigned step = block.phis; step < block.last; ++step) {
      if (!steps_[step].wide) {
        now_[step] = compute(steps_[step], input, random);
        continue;
      }
      const unsigned width = steps_[step].width;
      const auto value = computeWide(steps_[step]);
      now_[step] = value ? value->getRawData()[0] : invented(width, input, random);
      if (width > kWordBits) {
        wide_[step] = value ? *value : APInt(width, now_[step]);
      }
    }
    steps += block.last - block.first;
    done(number);
    unsigned next = block.otherwise;
    if (block.condition) {
      for (const auto& [value, target] : block.cases) {
        next = now_[*block.condition] == value ? target : next;
      }
    }
    from = number;
    number = next;
  } while (number > from);
  return steps;
}

std::uint64_t SampledValues::compute(const Step& step, std::uint64_t input,
                                     std::uint64_t& random) const {
  using llvm::Instruction;
  if (!step.known) {
    return invented(step.width, input, random);
  }
  const unsigned width = step.width;
  const std::uint64_t mask = llvm::maskTrailingOnes<std::uint64_t>(width);
  const std::uint64_t a = now_[step.operands[0]];
  const std::uint64_t b = now_[step.operands[1]];
  const std::uint64_t c = now_[step.operands[2]];
  switch (step.opcode) {
  case Instruction::Add:
    return (a + b) & mask;
  case Instruction::Sub:
    return (a - b) & mask;
  case Instruction::Mul:
    return (a * b) & mask;
  case Instruction::And:
    return a & b;
  case Instruction::Or:
    return a | b;
  case Instruction::Xor:
    return a ^ b;
  case Instruction::Trunc:
    return a & mask;
  case Instruction::ZExt:
  case Instruction::Freeze:
    return a;
  case Instruction::SExt:
    return static_cast<std::uint64_t>(llvm::SignExtend64(a, step.source_width)) & mask;
  case Instruction::Select:
    return a != 0 ? b : c;
  case Instruction::Shl:
  case Instruction::LShr:
  case Instruction::AShr:
    if (b >= width) {
      break;
    }
    return step.opcode == Instruction::Shl    ? (a << b) & mask
           : step.opcode == Instruction::LShr ? a >> b
                 : static_cast<std::uint64_t>(llvm::SignExtend64(a, width) >> b) & mask;
  case Instruction::UDiv:
  case Instruction::URem:
    if (b == 0) {
      break;
    }
    return step.opcode == Instruction::UDiv ? a / b : a % b;
  case Instruction::SDiv:
  case Instruction::SRem: {
    const std::int64_t left = llvm::SignExtend64(a, width);
    const std::int64_t right = llvm::SignExtend64(b, width);
    if (right == 0 || right == -1) { // The latter can overflow.
      break;
    }
    return static_cast<std::uint64_t>(step.opcode == Instruction::SDiv ? left / right
                                                                       : left % right) &
           mask;
  }
  case Instruction::ICmp: {
    const std::int64_t left = llvm::SignExtend64(a, step.source_width);
    const std::int64_t right = llvm::SignExtend64(b, step.source_width);
    switch (step.detail) {
    case llvm::ICmpInst::ICMP_EQ:
      return a == b ? 1 : 0;
    case llvm::ICmpInst::ICMP_NE:
      return a != b ? 1 : 0;
    case llvm::ICmpInst::ICMP_UGT:
      return a > b ? 1 : 0;
    case llvm::ICmpInst::ICMP_UGE:
      return a >= b ? 1 : 0;
    case llvm::ICmpInst::ICMP_ULT:
      return a < b ? 1 : 0;
    case llvm::ICmpInst::ICMP_ULE:
      return a <= b ? 1 : 0;
    case llvm::ICmpInst::ICMP_SGT:
      return left > right ? 1 : 0;
    case llvm::ICmpInst::ICMP_SGE:
      return left >= right ? 1 : 0;
    case llvm::ICmpInst::ICMP_SLT:
      return left < right ? 1 : 0;
    default:
      return left <= right ? 1 : 0;
    }
  }
  case Instruction::Call: {
    if (step.detail == llvm::Intrinsic::ctpop) {
      return static_cast<std::uint64_t>(llvm::popcount(a)) & mask;
    }
    const auto amount = static_cast<unsigned>(c % width);
    if (amount == 0) {
      return step.detail == llvm::Intrinsic::fshl ? a : b;
    }
    const unsigned left = step.detail == llvm::Intrinsic::fshl ? amount : width - amount;
    return ((a << left) | (b >> (width - left))) & mask;
  }
  default:
    break;
  }
  return invented(width, input, random);
}

// The result of a common operation on integers of any width.
std::optional<APInt> SampledValues::computeWide(const Step& step) const {
  using llvm::Instruction;
  const Instruction& instruction = *step.instruction;
  if (!step.known || llvm::isa<llvm::CallBase>(instruction)) {
    return std::nullopt;
  }
  const auto operand = [&](unsigned index) {
    const unsigned width = instruction.getOperand(index)->getType()->getIntegerBitWidth();
    const unsigned number = step.operands[index];
    return width > kWordBits ? wide_.at(number) : APInt(width, now_[number]);
  };
  const APInt a = operand(0);
  switch (step.opcode) {
  case Instruction::Trunc:
    return a.trunc(step.width);
  case Instruction::ZExt:
    return a.zext(step.width);
  case Instruction::SExt:
    return a.sext(step.width);
  case Instruction::Freeze:
    return a;
  case Instruction::Select:
    return operand(a.isZero() ? 2 : 1);
  default:
    break;
  }
  const APInt b = operand(1);
  switch (step.opcode) {
  case Instruction::Add:
    return a + b;
  case Instruction::Sub:
    return a - b;
  case Instruction::Mul:
    return a * b;
  case Instruction::And:
    return a & b;
  case Instruction::Or:
    return a | b;
  case Instruction::Xor:
    return a ^ b;
  case Instruction::Shl:
    return b.ult(step.width) ? std::optional(a.shl(b)) : std::nullopt;
  case Instruction::LShr:
    return b.ult(step.width) ? std::optional(a.lshr(b)) : std::nullopt;
  case Instruction::AShr:
    return b.ult(step.width) ? std::optional(a.ashr(b)) : std::nullopt;
  case Instruction::ICmp:
    return APInt(1, llvm::ICmpInst::compare(
                        a, b, static_cast<llvm::ICmpInst::Predicate>(step.detail)) ? 1 : 0);
  default:
    return std::nullopt;
  }
}

// Collects what each value could equal, by the inputs run so far.
void SampledValues::guess(std::size_t inputs, const std::vector<std::uint64_t>& values) {
  constexpr std::size_t min_inputs = 8; // Fewer say little.
  constexpr std::size_t max_guesses = 8;
  guesses_.resize(steps_.size());
  // The values with each result on one input, made when first needed.
  std::unordered_map<unsigned, std::unordered_multimap<std::uint64_t, unsigned>> by_result;
  for (std::size_t block = 0; block < blocks_.size(); ++block) {
    std::vector<unsigned> chosen;
    for (unsigned input = 0; input < inputs; ++input) {
      if ((ran_[block][input / 64] >> (input % 64) & 1) != 0) {
        chosen.push_back(input);
      }
    }
    if (chosen.size() < min_inputs) {
      continue;
    }
    std::vector<char> also(blocks_.size()); // Blocks that ran whenever this one did.
    for (std::size_t other = 0; other < blocks_.size(); ++other) {
      also[other] = std::equal(ran_[block].begin(), ran_[block].end(), ran_[other].begin(),
                               [](std::uint64_t here, std::uint64_t there) {
                                 return (here & ~there) == 0;
                               })
                        ? 1
                        : 0;
    }
    auto [results, inserted] = by_result.try_emplace(chosen[0]);
    if (inserted) {
      for (unsigned step = 0; step < steps_.size(); ++step) {
        if (steps_[step].width <= kWordBits &&
            (ran_[block_of_[step]][chosen[0] / 64] >> (chosen[0] % 64) & 1) != 0) {
          results->second.emplace(values[step * inputs + chosen[0]], step);
        }
      }
    }
    for (unsigned self = blocks_[block].first; self < blocks_[block].last; ++self) {
      if (steps_[self].width > kWordBits) {
        continue;
      }
      const std::uint64_t* const own = &values[self * inputs];
      std::vector<Guess>& guesses = guesses_[self];
      const std::uint64_t first = own[chosen[0]];
      if (std::all_of(chosen.begin(), chosen.end(),
                      [&](unsigned input) { return own[input] == first; })) {
        guesses.push_back({std::nullopt, false, first});
      }
      for (const bool inverted : {false, true}) {
        if (inverted && steps_[self].width != 1) {
          break;
        }
        std::vector<unsigned> found;
        const auto range = results->second.equal_range(first ^ (inverted ? 1 : 0));
        for (auto item = range.first; item != range.second; ++item) {
          const unsigned other = item->second;
          const std::uint64_t* const its = &values[other * inputs];
          if (other < self && also[block_of_[other]] != 0 &&
              (!inverted || steps_[other].width == 1) &&
              std::all_of(chosen.begin(), chosen.end(), [&](unsigned input) {
                return its[input] == (own[input] ^ (inverted ? 1 : 0));
              })) {
            found.push_back(other);
          }
        }
        // The earliest one, but rather one that needs no cast.
        std::sort(found.begin(), found.end(), [&](unsigned left, unsigned right) {
          return std::pair(steps_[left].width != steps_[self].width, left) <
                 std::pair(steps_[right].width != steps_[self].width, right);
        });
        found.resize(std::min(found.size(), max_guesses));
        for (const unsigned other : found) {
          guesses.push_back({other, inverted, 0});
        }
      }
    }
  }
}

// Drops the guesses about a block's values that the current input refutes.
void SampledValues::confirm(std::size_t block) {
  for (unsigned step = blocks_[block].first; step < blocks_[block].last; ++step) {
    if (!guesses_[step].empty()) {
      std::erase_if(guesses_[step], [&](const Guess& guess) {
        return now_[step] != (guess.value ? now_[*guess.value] ^ (guess.inverted ? 1 : 0)
                                          : guess.constant);
      });
    }
  }
}

std::optional<SampledValues::Candidate>
SampledValues::candidate(const llvm::Instruction& value,
                         const std::function<bool(const llvm::Instruction&)>& usable) const {
  const auto found = numbers_.find(&value);
  if (found == numbers_.end() || guesses_.empty()) {
    return std::nullopt;
  }
  for (const Guess& guess : guesses_[found->second]) {
    if (!guess.value) {
      return Candidate{nullptr, false, guess.constant};
    }
    const llvm::Instruction& other = *steps_[*guess.value].instruction;
    if (usable(other)) {
      return Candidate{const_cast<llvm::Instruction*>(&other), guess.inverted, 0};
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
