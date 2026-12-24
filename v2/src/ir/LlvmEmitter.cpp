#include "mergen/v2/CpuStateAbi.hpp"
#include "mergen/v2/Decoder.hpp"
#include "mergen/v2/IrEmitter.hpp"
#include "mergen/v2/PeImage.hpp"
#include "mergen/v2/RecoveryReport.hpp"
#include "DispatchHints.hpp"
#include "FiniteStateThreading.hpp"
#include "MbaSimplification.hpp"

#include <llvm/ADT/APInt.h>
#include <llvm/ADT/DenseMap.h>
#include <llvm/ADT/SmallVector.h>
#include <llvm/IR/BasicBlock.h>
#include <llvm/IR/Constants.h>
#include <llvm/IR/ConstantRange.h>
#include <llvm/IR/DerivedTypes.h>
#include <llvm/IR/Function.h>
#include <llvm/IR/IRBuilder.h>
#include <llvm/IR/Intrinsics.h>
#include <llvm/IR/LLVMContext.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/Metadata.h>
#include <llvm/IR/Module.h>
#include <llvm/IR/ModuleSlotTracker.h>
#include <llvm/IR/ValueMap.h>
#include <llvm/IR/Verifier.h>
#include <llvm/Support/ErrorHandling.h>
#include <llvm/Support/raw_ostream.h>
#include <llvm/Analysis/InstructionSimplify.h>
#include <llvm/Analysis/ValueTracking.h>
#include <llvm/IR/PassManager.h>
#include <llvm/Passes/PassBuilder.h>
#include <llvm/Support/SourceMgr.h>
#include <llvm/AsmParser/Parser.h>
#include <llvm/Transforms/InstCombine/InstCombine.h>
#include <llvm/Transforms/Scalar/ADCE.h>
#include <llvm/Transforms/Scalar/SCCP.h>
#include <llvm/Transforms/Scalar/SimplifyCFG.h>
#include <llvm/Transforms/Scalar/EarlyCSE.h>
#include <llvm/Transforms/Scalar/GVN.h>
#include <llvm/Transforms/Scalar/SROA.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <compare>
#include <cstdint>
#include <deque>
#include <iterator>
#include <limits>
#include <map>
#include <set>
#include <string>
#include <span>
#include <optional>
#include <tuple>
#include <utility>
#include <vector>

namespace mergen::v2 {
namespace {

constexpr std::array<const char*, 16> registerNames = {
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15",
};

Diagnostic irError(DiagnosticCode code, Va address, std::string message) {
  return makeError(DiagnosticStage::IrEmitter, code, address, std::move(message));
}

// Numbers values so that two get the same number exactly when they are the
// same tree of truncations, integer comparisons and binary operators over
// identical SSA leaves. Each value is visited once, however often a tree
// shares it or a path compares it. Flags do not distinguish operators.
class ConditionNumbers {
public:
  bool same(const llvm::Value* left, const llvm::Value* right) {
    return left == right || number(left) == number(right);
  }

private:
  // Kind, detail (opcode or predicate), type, and operand numbers or a leaf.
  using Key = std::tuple<unsigned, unsigned, const void*, std::uint64_t, std::uint64_t>;

  static bool isNode(const llvm::Value* value) {
    return llvm::isa<llvm::TruncInst, llvm::ICmpInst, llvm::BinaryOperator>(value);
  }

  // The number already given to a value; leaves are numbered on demand.
  std::optional<std::uint64_t> known(const llvm::Value* value) {
    if (const auto found = numbers_.find(value); found != numbers_.end()) {
      return found->second;
    }
    if (isNode(value)) {
      return std::nullopt;
    }
    return assign(value, {0, 0, value, 0, 0}); // LLVM uniques integer constants.
  }

  std::uint64_t assign(const llvm::Value* value, const Key& key) {
    const auto number = keys_.try_emplace(key, keys_.size()).first->second;
    numbers_[value] = number;
    return number;
  }

  std::uint64_t number(const llvm::Value* root) {
    llvm::SmallVector<const llvm::Value*, 16> pending{root};
    while (true) {
      const llvm::Value* const value = pending.back();
      if (const auto done = known(value)) {
        pending.pop_back();
        if (pending.empty()) {
          return *done;
        }
        continue;
      }
      const auto* const instruction = llvm::cast<llvm::Instruction>(value);
      std::array<std::uint64_t, 2> operands{};
      bool ready = true;
      for (unsigned index = 0; index < instruction->getNumOperands(); ++index) {
        if (const auto operand = known(instruction->getOperand(index))) {
          operands[index] = *operand;
        } else {
          pending.push_back(instruction->getOperand(index));
          ready = false;
        }
      }
      if (ready) {
        const auto* const compare = llvm::dyn_cast<llvm::ICmpInst>(instruction);
        assign(value, {instruction->getOpcode(), compare ? compare->getPredicate() : 0U,
                       instruction->getType(), operands[0], operands[1]});
      }
    }
  }

  std::map<Key, std::uint64_t> keys_;
  // Erased values must not lend their number to a reused address.
  llvm::ValueMap<const llvm::Value*, std::uint64_t> numbers_;
};

void deduplicate(std::vector<llvm::APInt>& values) {
  for (std::size_t i = 0; i < values.size(); ++i) {
    for (std::size_t j = i + 1; j < values.size();) {
      if (values[i] == values[j]) {
        values.erase(values.begin() + j);
      } else {
        ++j;
      }
    }
  }
}

struct FiniteValueBudget {
  std::array<const llvm::Value*, 64> nodes{};
  std::size_t count = 0;
  bool failed = false;

  bool admit(const llvm::Value* value) {
    if (llvm::isa<llvm::ConstantInt>(value) ||
        std::find(nodes.begin(), nodes.begin() + count, value) != nodes.begin() + count) {
      return true;
    }
    if (count == nodes.size()) {
      failed = true;
      return false;
    }
    nodes[count++] = value;
    return true;
  }
};

std::optional<std::vector<llvm::APInt>> finiteValues(const llvm::Value* value,
                                                     unsigned depth = 0,
                                                     FiniteValueBudget* budget = nullptr) {
  constexpr std::size_t max_values = 16;
  if (value == nullptr || depth > 12 || !value->getType()->isIntegerTy() ||
      (budget != nullptr && !budget->admit(value))) {
    return std::nullopt;
  }
  if (const auto* constant = llvm::dyn_cast<llvm::ConstantInt>(value)) {
    return std::vector<llvm::APInt>{constant->getValue()};
  }
  if (const auto* instruction = llvm::dyn_cast<llvm::Instruction>(value)) {
    if (budget != nullptr && instruction->hasPoisonGeneratingFlags()) {
      budget->failed = true;
      return std::nullopt;
    }
    const llvm::SimplifyQuery query(instruction->getModule()->getDataLayout(), instruction);
    if (llvm::Value* simplified =
            llvm::simplifyInstruction(const_cast<llvm::Instruction*>(instruction), query)) {
      if (const auto* constant = llvm::dyn_cast<llvm::ConstantInt>(simplified)) {
        return std::vector<llvm::APInt>{constant->getValue()};
      }
    }
    const llvm::KnownBits known =
        llvm::computeKnownBits(value, instruction->getModule()->getDataLayout());
    if (known.isConstant()) {
      return std::vector<llvm::APInt>{known.getConstant()};
    }
  }
  if (const auto* select = llvm::dyn_cast<llvm::SelectInst>(value)) {
    auto yes = finiteValues(select->getTrueValue(), depth + 1, budget);
    if (!yes) {
      return std::nullopt;
    }
    const llvm::Value* tail = select->getFalseValue();
    // Image tables form constant-arm select chains. Walk those links under
    // the shared node budget, not one structural-depth level per table slot.
    if (budget != nullptr && llvm::isa<llvm::ConstantInt>(select->getTrueValue())) {
      while (const auto* next = llvm::dyn_cast<llvm::SelectInst>(tail)) {
        const auto* constant = llvm::dyn_cast<llvm::ConstantInt>(next->getTrueValue());
        if (constant == nullptr) {
          break;
        }
        if (!budget->admit(next) || next->hasPoisonGeneratingFlags()) {
          budget->failed = true;
          return std::nullopt;
        }
        yes->push_back(constant->getValue());
        if (yes->size() > max_values) {
          return std::nullopt;
        }
        tail = next->getFalseValue();
      }
    }
    auto no = finiteValues(tail, depth + 1, budget);
    if (!no || yes->size() + no->size() > max_values) {
      return std::nullopt;
    }
    yes->insert(yes->end(), no->begin(), no->end());
    deduplicate(*yes);
    return yes;
  }
  if (const auto* cast = llvm::dyn_cast<llvm::CastInst>(value)) {
    auto input = finiteValues(cast->getOperand(0), depth + 1, budget);
    if (!input) {
      return std::nullopt;
    }
    for (llvm::APInt& item : *input) {
      if (cast->getOpcode() == llvm::Instruction::ZExt) {
        item = item.zext(cast->getType()->getIntegerBitWidth());
      } else if (cast->getOpcode() == llvm::Instruction::SExt) {
        item = item.sext(cast->getType()->getIntegerBitWidth());
      } else if (cast->getOpcode() == llvm::Instruction::Trunc) {
        item = item.trunc(cast->getType()->getIntegerBitWidth());
      } else {
        return std::nullopt;
      }
    }
    return input;
  }
  const auto* binary = llvm::dyn_cast<llvm::BinaryOperator>(value);
  if (binary == nullptr) {
    return std::nullopt;
  }
  const auto* left_constant = llvm::dyn_cast<llvm::ConstantInt>(binary->getOperand(0));
  const auto* right_constant = llvm::dyn_cast<llvm::ConstantInt>(binary->getOperand(1));
  if (binary->getOpcode() == llvm::Instruction::And &&
      (left_constant != nullptr || right_constant != nullptr)) {
    const llvm::APInt mask =
        (left_constant != nullptr ? left_constant : right_constant)->getValue();
    std::vector<llvm::APInt> values{llvm::APInt(mask.getBitWidth(), 0)};
    for (unsigned bit = 0; bit < mask.getBitWidth(); ++bit) {
      if (!mask[bit]) {
        continue;
      }
      if (values.size() > max_values / 2) {
        return std::nullopt;
      }
      const std::size_t count = values.size();
      for (std::size_t i = 0; i < count; ++i) {
        llvm::APInt with_bit = values[i];
        with_bit.setBit(bit);
        values.push_back(std::move(with_bit));
      }
    }
    return values;
  }
  auto left = finiteValues(binary->getOperand(0), depth + 1, budget);
  auto right = finiteValues(binary->getOperand(1), depth + 1, budget);
  if (!left || !right || left->size() * right->size() > max_values) {
    return std::nullopt;
  }
  std::vector<llvm::APInt> values;
  for (const llvm::APInt& lhs : *left) {
    for (const llvm::APInt& rhs : *right) {
      switch (binary->getOpcode()) {
      case llvm::Instruction::Add:
        values.push_back(lhs + rhs);
        break;
      case llvm::Instruction::Sub:
        values.push_back(lhs - rhs);
        break;
      case llvm::Instruction::Mul:
        values.push_back(lhs * rhs);
        break;
      case llvm::Instruction::Or:
        values.push_back(lhs | rhs);
        break;
      case llvm::Instruction::Xor:
        values.push_back(lhs ^ rhs);
        break;
      case llvm::Instruction::And:
        values.push_back(lhs & rhs);
        break;
      case llvm::Instruction::Shl:
      case llvm::Instruction::LShr:
      case llvm::Instruction::AShr: {
        if (rhs.uge(lhs.getBitWidth())) {
          return std::nullopt;
        }
        const auto amount = static_cast<unsigned>(rhs.getZExtValue());
        values.push_back(binary->getOpcode() == llvm::Instruction::Shl    ? lhs.shl(amount)
                         : binary->getOpcode() == llvm::Instruction::LShr ? lhs.lshr(amount)
                                                                          : lhs.ashr(amount));
        break;
      }
      default:
        return std::nullopt;
      }
    }
  }
  deduplicate(values);
  return values.size() <= max_values
             ? std::optional<std::vector<llvm::APInt>>(std::move(values))
             : std::nullopt;
}

struct BoundNode {
  const llvm::Instruction* instruction = nullptr;
  std::optional<llvm::APInt> value;
  std::array<unsigned, 4> mask_bits{};
  unsigned mask_bit_count = 0;
  bool input = false;
  // An earlier node computing the same expression over the same SSA leaves.
  const llvm::Instruction* same_as = nullptr;
};

const llvm::APInt* evaluateBound(const llvm::Value* value,
                               std::array<BoundNode, 64>& nodes, std::size_t count) {
  if (const auto* constant = llvm::dyn_cast<llvm::ConstantInt>(value)) {
    return &constant->getValue();
  }
  auto node = std::find_if(nodes.begin(), nodes.begin() + count,
                           [value](const BoundNode& item) {
                             return item.instruction == value;
                           });
  if (node == nodes.begin() + count) {
    return nullptr;
  }
  if (node->value) {
    return &*node->value;
  }
  if (node->same_as != nullptr) {
    return evaluateBound(node->same_as, nodes, count);
  }
  const auto* instruction = node->instruction;
  const llvm::APInt* left = evaluateBound(instruction->getOperand(0), nodes, count);
  if (left == nullptr) {
    return nullptr;
  }
  const unsigned width = instruction->getType()->getIntegerBitWidth();
  if (instruction->getOpcode() == llvm::Instruction::Select) {
    const llvm::APInt* selected =
        evaluateBound(instruction->getOperand(left->isZero() ? 2 : 1), nodes, count);
    if (selected == nullptr) {
      return nullptr;
    }
    node->value = *selected;
  } else if (instruction->getOpcode() == llvm::Instruction::ZExt) {
    node->value = left->zext(width);
  } else if (instruction->getOpcode() == llvm::Instruction::SExt) {
    node->value = left->sext(width);
  } else if (instruction->getOpcode() == llvm::Instruction::Trunc) {
    node->value = left->trunc(width);
  } else {
    const llvm::APInt* right = evaluateBound(instruction->getOperand(1), nodes, count);
    if (right == nullptr) {
      return nullptr;
    }
    switch (instruction->getOpcode()) {
    case llvm::Instruction::Add:
      node->value = *left + *right;
      break;
    case llvm::Instruction::Sub:
      node->value = *left - *right;
      break;
    case llvm::Instruction::Mul:
      node->value = *left * *right;
      break;
    case llvm::Instruction::And:
      node->value = *left & *right;
      break;
    case llvm::Instruction::Or:
      node->value = *left | *right;
      break;
    case llvm::Instruction::Xor:
      node->value = *left ^ *right;
      break;
    case llvm::Instruction::Shl:
    case llvm::Instruction::LShr:
    case llvm::Instruction::AShr: {
      if (right->uge(width)) {
        return nullptr;
      }
      const auto amount = static_cast<unsigned>(right->getZExtValue());
      node->value = instruction->getOpcode() == llvm::Instruction::Shl    ? left->shl(amount)
                    : instruction->getOpcode() == llvm::Instruction::LShr ? left->lshr(amount)
                                                                          : left->ashr(amount);
      break;
    }
    case llvm::Instruction::ICmp:
      node->value = llvm::APInt(
          1, llvm::ICmpInst::compare(*left, *right,
                                    llvm::cast<llvm::ICmpInst>(instruction)->getPredicate()));
      break;
    default:
      return nullptr;
    }
  }
  return &*node->value;
}

std::optional<bool> decidePredicate(
    const llvm::Value* predicate,
    const std::vector<std::pair<llvm::Value*, bool>>& constraints) {
  constexpr std::size_t max_assignments = 16;
  if (!predicate->getType()->isIntegerTy(1)) {
    return std::nullopt;
  }
  if (const auto* constant = llvm::dyn_cast<llvm::ConstantInt>(predicate)) {
    return !constant->isZero();
  }
  std::array<BoundNode, 64> nodes{};
  std::size_t count = 0;
  const auto collect = [&nodes, &count](const llvm::Value* value) {
    if (!value->getType()->isIntegerTy()) {
      return false;
    }
    if (llvm::isa<llvm::ConstantInt>(value)) {
      return true;
    }
    const auto* instruction = llvm::dyn_cast<llvm::Instruction>(value);
    if (instruction == nullptr || instruction->hasPoisonGeneratingFlags()) {
      return false;
    }
    if (std::any_of(nodes.begin(), nodes.begin() + count,
                    [instruction](const BoundNode& node) {
                      return node.instruction == instruction;
                    })) {
      return true;
    }
    if (count == nodes.size()) {
      return false;
    }
    nodes[count++].instruction = instruction;
    return true;
  };
  if (!collect(predicate)) {
    return std::nullopt;
  }
  std::size_t assignments = 1;
  // The node array doubles as a bounded worklist; each SSA node is admitted once.
  const auto collect_nodes = [&nodes, &count, &collect, &assignments](
                                 std::size_t first, bool allow_new_inputs) {
    for (std::size_t index = first; index < count; ++index) {
      BoundNode& node = nodes[index];
      const auto* instruction = node.instruction;
      if (instruction->getOpcode() == llvm::Instruction::And) {
        const auto* mask = llvm::dyn_cast<llvm::ConstantInt>(instruction->getOperand(0));
        if (mask == nullptr) {
          mask = llvm::dyn_cast<llvm::ConstantInt>(instruction->getOperand(1));
        }
        if (mask != nullptr) {
          const unsigned bits = mask->getValue().popcount();
          if (!allow_new_inputs || bits > node.mask_bits.size() ||
              assignments > (max_assignments >> bits)) {
            return false;
          }
          assignments <<= bits;
          node.input = true;
          for (unsigned bit = 0; bit < mask->getBitWidth(); ++bit) {
            if (mask->getValue()[bit]) {
              node.mask_bits[node.mask_bit_count++] = bit;
            }
          }
          continue;
        }
      }
      switch (instruction->getOpcode()) {
      case llvm::Instruction::Add:
      case llvm::Instruction::Sub:
      case llvm::Instruction::Mul:
      case llvm::Instruction::And:
      case llvm::Instruction::Or:
      case llvm::Instruction::Xor:
      case llvm::Instruction::Shl:
      case llvm::Instruction::LShr:
      case llvm::Instruction::AShr:
      case llvm::Instruction::ZExt:
      case llvm::Instruction::SExt:
      case llvm::Instruction::Trunc:
      case llvm::Instruction::Select:
      case llvm::Instruction::ICmp:
        break;
      default:
        return false;
      }
      for (const llvm::Use& operand : instruction->operands()) {
        if (!collect(operand.get())) {
          return false;
        }
      }
    }
    return true;
  };
  if (!collect_nodes(0, true)) {
    return std::nullopt;
  }
  std::array<std::size_t, 64> admitted{};
  std::size_t admitted_count = 0;
  const std::size_t first_constraint =
      constraints.size() > admitted.size() ? constraints.size() - admitted.size() : 0;
  for (std::size_t index = constraints.size(); index > first_constraint;) {
    const auto& constraint = constraints[--index];
    const std::size_t saved_count = count;
    // Existing masked inputs are shared only by actual SSA identity. A new
    // masked node, even an identical-looking polling read, is not correlated.
    if (collect(constraint.first) && collect_nodes(saved_count, false)) {
      admitted[admitted_count++] = index;
    } else {
      while (count > saved_count) {
        nodes[--count] = BoundNode{};
      }
    }
  }
  std::optional<bool> decided;
  for (std::size_t assignment = 0; assignment < assignments; ++assignment) {
    std::size_t remaining = assignment;
    for (std::size_t index = 0; index < count; ++index) {
      BoundNode& node = nodes[index];
      if (!node.input) {
        node.value.reset();
        continue;
      }
      // All submasks overapproximate the input, independent of its source.
      // Repeated uses of this SSA node share the same binding and cached value.
      node.value = llvm::APInt(node.instruction->getType()->getIntegerBitWidth(), 0);
      for (unsigned bit = 0; bit < node.mask_bit_count; ++bit) {
        if ((remaining & (std::size_t{1} << bit)) != 0) {
          node.value->setBit(node.mask_bits[bit]);
        }
      }
      remaining >>= node.mask_bit_count;
    }
    bool contradicted = false;
    for (std::size_t index = 0; index < admitted_count; ++index) {
      const auto& constraint = constraints[admitted[index]];
      const llvm::APInt* result = evaluateBound(constraint.first, nodes, count);
      if (result != nullptr && (!result->isZero()) != constraint.second) {
        contradicted = true;
        break;
      }
    }
    if (contradicted) {
      continue;
    }
    const llvm::APInt* result = evaluateBound(predicate, nodes, count);
    if (result == nullptr) {
      return std::nullopt;
    }
    const bool taken = !result->isZero();
    if (decided && *decided != taken) {
      return std::nullopt;
    }
    decided = taken;
  }
  return decided;
}

using PathConstraints = std::span<const std::pair<llvm::Value*, bool>>;

// A projection is an exact modular identity, not a structural equivalence
// between reads. In particular, truncation never certifies discarded bits.
struct IntegerProjection {
  const llvm::Value* base;
  llvm::APInt offset;
};

IntegerProjection integerProjection(const llvm::Value* value, unsigned width,
                                    unsigned depth = 0) {
  IntegerProjection result{value, llvm::APInt(width, 0)};
  const auto* instruction = llvm::dyn_cast<llvm::Instruction>(value);
  if (depth > 12 || instruction == nullptr ||
      instruction->hasPoisonGeneratingFlags()) {
    return result;
  }
  if (llvm::isa<llvm::CastInst>(instruction) &&
      (instruction->getOpcode() == llvm::Instruction::Trunc ||
       instruction->getOpcode() == llvm::Instruction::ZExt ||
       instruction->getOpcode() == llvm::Instruction::SExt) &&
      instruction->getOperand(0)->getType()->getIntegerBitWidth() >= width) {
    return integerProjection(instruction->getOperand(0), width, depth + 1);
  }
  const auto* binary = llvm::dyn_cast<llvm::BinaryOperator>(instruction);
  if (binary == nullptr) {
    return result;
  }
  const llvm::Value* input = binary->getOperand(0);
  if (binary->getOpcode() == llvm::Instruction::And && input == binary->getOperand(1)) {
    return integerProjection(input, width, depth + 1); // TEST reg, reg
  }
  const auto* constant = llvm::dyn_cast<llvm::ConstantInt>(binary->getOperand(1));
  if (constant == nullptr && binary->isCommutative()) {
    constant = llvm::dyn_cast<llvm::ConstantInt>(binary->getOperand(0));
    input = binary->getOperand(1);
  }
  if (constant == nullptr) {
    return result;
  }
  const llvm::APInt amount = constant->getValue().zextOrTrunc(width);
  if (binary->getOpcode() == llvm::Instruction::And && amount.isAllOnes()) {
    return integerProjection(input, width, depth + 1);
  }
  if (binary->getOpcode() != llvm::Instruction::Add &&
      binary->getOpcode() != llvm::Instruction::Sub) {
    return result;
  }
  result = integerProjection(input, width, depth + 1);
  result.offset += binary->getOpcode() == llvm::Instruction::Add ? amount : -amount;
  return result;
}

// Transport a restriction forward through exact scalar operations. AND is
// intentionally only forward: a masked result cannot bound all of its source.
std::optional<llvm::ConstantRange> projectRange(
    const llvm::Value* query, const llvm::Value* source,
    const llvm::ConstantRange& range, unsigned depth = 0) {
  if (depth > 12 || !query->getType()->isIntegerTy()) {
    return std::nullopt;
  }
  const unsigned width = query->getType()->getIntegerBitWidth();
  if (width == range.getBitWidth()) {
    const auto left = integerProjection(query, width);
    const auto right = integerProjection(source, width);
    if (left.base == right.base) {
      return range.subtract(right.offset).add(llvm::ConstantRange(left.offset));
    }
  }
  const auto* instruction = llvm::dyn_cast<llvm::Instruction>(query);
  if (instruction == nullptr || instruction->hasPoisonGeneratingFlags()) {
    return std::nullopt;
  }
  if (const auto* cast = llvm::dyn_cast<llvm::CastInst>(instruction)) {
    if (cast->getOpcode() != llvm::Instruction::ZExt &&
        cast->getOpcode() != llvm::Instruction::SExt &&
        cast->getOpcode() != llvm::Instruction::Trunc) {
      return std::nullopt;
    }
    if (auto input = projectRange(cast->getOperand(0), source, range, depth + 1)) {
      return input->castOp(static_cast<llvm::Instruction::CastOps>(cast->getOpcode()), width);
    }
    return std::nullopt;
  }
  const auto* binary = llvm::dyn_cast<llvm::BinaryOperator>(instruction);
  if (binary == nullptr) {
    return std::nullopt;
  }
  const llvm::Value* input = binary->getOperand(0);
  const auto* constant = llvm::dyn_cast<llvm::ConstantInt>(binary->getOperand(1));
  if (constant == nullptr && binary->isCommutative()) {
    constant = llvm::dyn_cast<llvm::ConstantInt>(binary->getOperand(0));
    input = binary->getOperand(1);
  }
  if (constant == nullptr ||
      (binary->getOpcode() != llvm::Instruction::Add &&
       binary->getOpcode() != llvm::Instruction::Sub &&
       binary->getOpcode() != llvm::Instruction::And)) {
    return std::nullopt;
  }
  if (auto input_range = projectRange(input, source, range, depth + 1)) {
    return input_range->binaryOp(
        static_cast<llvm::Instruction::BinaryOps>(binary->getOpcode()),
        llvm::ConstantRange(constant->getValue()));
  }
  return std::nullopt;
}

llvm::ConstantRange comparisonRange(const llvm::Value* expression,
                                    const llvm::ConstantRange& allowed,
                                    const llvm::Value* query, unsigned depth = 0) {
  const auto full = llvm::ConstantRange::getFull(query->getType()->getIntegerBitWidth());
  if (depth > 12) {
    return full;
  }
  if (auto projected = projectRange(query, expression, allowed)) {
    return *projected;
  }
  const auto* instruction = llvm::dyn_cast<llvm::Instruction>(expression);
  if (instruction == nullptr || instruction->hasPoisonGeneratingFlags()) {
    return full;
  }
  if (instruction->getOpcode() == llvm::Instruction::ZExt ||
      instruction->getOpcode() == llvm::Instruction::SExt) {
    const llvm::Value* input = instruction->getOperand(0);
    const unsigned width = input->getType()->getIntegerBitWidth();
    const auto all = llvm::ConstantRange::getFull(width);
    const auto possible = instruction->getOpcode() == llvm::Instruction::ZExt
                              ? all.zeroExtend(allowed.getBitWidth())
                              : all.signExtend(allowed.getBitWidth());
    return comparisonRange(input, allowed.intersectWith(possible).truncate(width),
                           query, depth + 1);
  }
  // A truncation may match another low-bit projection above, but cannot
  // otherwise be inverted into a restriction on the wider source.
  const auto* binary = llvm::dyn_cast<llvm::BinaryOperator>(instruction);
  if (binary == nullptr) {
    return full;
  }
  const llvm::Value* input = binary->getOperand(0);
  const auto* constant = llvm::dyn_cast<llvm::ConstantInt>(binary->getOperand(1));
  if (constant == nullptr && binary->getOpcode() == llvm::Instruction::Add) {
    constant = llvm::dyn_cast<llvm::ConstantInt>(binary->getOperand(0));
    input = binary->getOperand(1);
  }
  if (constant == nullptr) {
    return full;
  }
  if (binary->getOpcode() == llvm::Instruction::Add) {
    return comparisonRange(input, allowed.subtract(constant->getValue()), query, depth + 1);
  }
  if (binary->getOpcode() == llvm::Instruction::Sub) {
    return comparisonRange(input, allowed.add(llvm::ConstantRange(constant->getValue())),
                           query, depth + 1);
  }
  return full;
}

// The sign bit test `value < 0` emitted for SF and OF, or nullptr.
const llvm::Value* signTested(const llvm::Value* flag) {
  const auto* compare = llvm::dyn_cast<llvm::ICmpInst>(flag);
  const auto* zero =
      compare == nullptr ? nullptr : llvm::dyn_cast<llvm::ConstantInt>(compare->getOperand(1));
  return zero != nullptr && zero->isZero() &&
                 compare->getPredicate() == llvm::CmpInst::ICMP_SLT
             ? compare->getOperand(0)
             : nullptr;
}

struct SignedLess {
  const llvm::Value* value;
  const llvm::ConstantInt* bound;
};

// SF ^ OF of `value - bound` is exactly `value < bound`, signed. OF must be
// the sign of (value ^ bound) & (value ^ difference) for the difference SF
// tests, as emitAluOperation builds it for CMP and SUB.
std::optional<SignedLess> signedLess(const llvm::BinaryOperator& flags) {
  const llvm::Value* const difference = signTested(flags.getOperand(0));
  const llvm::Value* const overflow = signTested(flags.getOperand(1));
  const auto* const both = llvm::dyn_cast_or_null<llvm::BinaryOperator>(overflow);
  if (difference == nullptr || both == nullptr ||
      both->getOpcode() != llvm::Instruction::And) {
    return std::nullopt;
  }
  const auto* const inputs = llvm::dyn_cast<llvm::BinaryOperator>(both->getOperand(0));
  const auto* const result = llvm::dyn_cast<llvm::BinaryOperator>(both->getOperand(1));
  if (inputs == nullptr || result == nullptr ||
      inputs->getOpcode() != llvm::Instruction::Xor ||
      result->getOpcode() != llvm::Instruction::Xor ||
      inputs->getOperand(0) != result->getOperand(0) || result->getOperand(1) != difference) {
    return std::nullopt;
  }
  const llvm::Value* const value = inputs->getOperand(0);
  const auto* const bound = llvm::dyn_cast<llvm::ConstantInt>(inputs->getOperand(1));
  if (bound == nullptr) {
    return std::nullopt;
  }
  const unsigned width = value->getType()->getIntegerBitWidth();
  const auto minuend = integerProjection(value, width);
  const auto computed = integerProjection(difference, width);
  if (minuend.base != computed.base ||
      minuend.offset - bound->getValue() != computed.offset) {
    return std::nullopt;
  }
  return SignedLess{value, bound};
}

llvm::ConstantRange selectedRange(const llvm::Value* predicate, bool selected,
                                  const llvm::Value* query, unsigned& nodes,
                                  unsigned depth = 0) {
  const auto full = llvm::ConstantRange::getFull(query->getType()->getIntegerBitWidth());
  if (const auto* constant = llvm::dyn_cast<llvm::ConstantInt>(predicate)) {
    return (!constant->isZero()) == selected
               ? full
               : llvm::ConstantRange::getEmpty(full.getBitWidth());
  }
  if (depth > 12 || ++nodes > 64) {
    return full;
  }
  const auto* instruction = llvm::dyn_cast<llvm::Instruction>(predicate);
  if (instruction == nullptr || instruction->hasPoisonGeneratingFlags()) {
    return full;
  }
  if (const auto* binary = llvm::dyn_cast<llvm::BinaryOperator>(instruction)) {
    if (binary->getOpcode() == llvm::Instruction::Xor) {
      for (unsigned side = 0; side < 2; ++side) {
        const auto* constant = llvm::dyn_cast<llvm::ConstantInt>(binary->getOperand(side));
        if (constant != nullptr && constant->getType()->isIntegerTy(1)) {
          return selectedRange(binary->getOperand(1 - side),
                               selected != !constant->isZero(), query, nodes, depth + 1);
        }
      }
      if (const auto less = signedLess(*binary)) {
        return comparisonRange(less->value,
                               llvm::ConstantRange::makeExactICmpRegion(
                                   selected ? llvm::CmpInst::ICMP_SLT : llvm::CmpInst::ICMP_SGE,
                                   less->bound->getValue()),
                               query);
      }
    }
    if (binary->getOpcode() == llvm::Instruction::And ||
        binary->getOpcode() == llvm::Instruction::Or) {
      const auto left = selectedRange(binary->getOperand(0), selected, query, nodes, depth + 1);
      const auto right = selectedRange(binary->getOperand(1), selected, query, nodes, depth + 1);
      const bool intersection = (binary->getOpcode() == llvm::Instruction::And) == selected;
      return intersection ? left.intersectWith(right) : left.unionWith(right);
    }
  }
  const auto* compare = llvm::dyn_cast<llvm::ICmpInst>(instruction);
  if (compare == nullptr) {
    return full;
  }
  auto predicate_kind = compare->getPredicate();
  const llvm::Value* expression = compare->getOperand(0);
  const auto* constant = llvm::dyn_cast<llvm::ConstantInt>(compare->getOperand(1));
  if (constant == nullptr) {
    constant = llvm::dyn_cast<llvm::ConstantInt>(compare->getOperand(0));
    expression = compare->getOperand(1);
    predicate_kind = llvm::CmpInst::getSwappedPredicate(predicate_kind);
  }
  if (constant == nullptr) {
    return full;
  }
  if (!selected) {
    predicate_kind = llvm::CmpInst::getInversePredicate(predicate_kind);
  }
  return comparisonRange(
      expression, llvm::ConstantRange::makeExactICmpRegion(predicate_kind, constant->getValue()),
      query);
}

// Two separately emitted pure expressions over identical SSA leaves.
bool sameExpression(const llvm::Value* left, const llvm::Value* right, unsigned depth = 0) {
  if (left == right) {
    return true;
  }
  const auto* first = llvm::dyn_cast<llvm::Instruction>(left);
  const auto* second = llvm::dyn_cast<llvm::Instruction>(right);
  if (depth == 4 || first == nullptr || second == nullptr ||
      !llvm::isa<llvm::BinaryOperator, llvm::CastInst>(first) ||
      !first->isSameOperationAs(second)) {
    return false;
  }
  for (unsigned index = 0; index < first->getNumOperands(); ++index) {
    if (!sameExpression(first->getOperand(index), second->getOperand(index), depth + 1)) {
      return false;
    }
  }
  return true;
}

std::optional<std::vector<llvm::APInt>> boundedValues(
    const llvm::Value* value, PathConstraints constraints) {
  constexpr std::size_t max_values = 16;
  std::array<BoundNode, 64> nodes{};
  std::array<std::vector<llvm::APInt>, 64> domains{};
  std::array<std::optional<llvm::ConstantRange>, 64> ranges{};
  FiniteValueBudget budget;
  std::size_t count = 0;
  std::size_t assignments = 1;
  bool incomplete = false;
  const auto collect = [&](const auto& self, const llvm::Value* item, unsigned depth) -> bool {
    if (item == nullptr || depth > 12 || !item->getType()->isIntegerTy()) {
      return false;
    }
    if (llvm::isa<llvm::ConstantInt>(item)) {
      return true;
    }
    if (std::any_of(nodes.begin(), nodes.begin() + count,
                    [item](const BoundNode& node) { return node.instruction == item; })) {
      return true;
    }
    const auto* instruction = llvm::dyn_cast<llvm::Instruction>(item);
    if (instruction == nullptr) {
      incomplete = true;
      return false;
    }
    if (instruction->hasPoisonGeneratingFlags() ||
        count == nodes.size() || !budget.admit(item)) {
      return false;
    }
    const std::size_t index = count++;
    nodes[index].instruction = instruction;
    auto range = llvm::ConstantRange::getFull(item->getType()->getIntegerBitWidth());
    const std::size_t first = constraints.size() > 64 ? constraints.size() - 64 : 0;
    for (std::size_t constraint = first; constraint < constraints.size(); ++constraint) {
      unsigned visited = 0;
      const auto selected = selectedRange(constraints[constraint].first,
                                          constraints[constraint].second, item, visited);
      if (visited > 64) {
        return false;
      }
      range = range.intersectWith(selected);
    }
    auto known = llvm::computeKnownBits(item, instruction->getModule()->getDataLayout());
    range = range.intersectWith(llvm::ConstantRange::fromKnownBits(known, false));
    if (range.isEmptySet()) {
      return false;
    }
    ranges[index] = range;
    if (llvm::isa<llvm::BinaryOperator, llvm::CastInst>(instruction)) {
      const auto same = std::find_if(
          nodes.begin(), nodes.begin() + index, [instruction](const BoundNode& node) {
            return sameExpression(node.instruction, instruction);
          });
      if (same != nodes.begin() + index) {
        nodes[index].same_as = same->instruction;
        return true;
      }
    }
    const auto range_known = range.toKnownBits();
    known.Zero |= range_known.Zero;
    known.One |= range_known.One;
    if (!(known.Zero & known.One).isZero()) {
      return false;
    }
    const llvm::APInt unknown_bits = ~(known.Zero | known.One);
    auto finite = finiteValues(item, depth, &budget);
    if (budget.failed) {
      return false;
    }
    // Arithmetic must reach its constrained operands before enumeration: an
    // unconstrained finite address set may still contain an infeasible slot.
    if (finite && (!range.isSizeLargerThan(max_values) ||
                   instruction->getOpcode() == llvm::Instruction::Select ||
                   instruction->getOpcode() == llvm::Instruction::And)) {
      for (const auto& candidate : *finite) {
        if (range.contains(candidate) && (candidate & known.Zero).isZero() &&
            (candidate & known.One) == known.One) {
          domains[index].push_back(candidate);
        }
      }
    } else if (!range.isSizeLargerThan(max_values)) {
      if (!range.isEmptySet()) {
        // A range alone admits values the operands cannot produce, such as
        // the odd sums of x + x. Prefer the operands when they cost no more
        // assignments than the range itself.
        if (llvm::isa<llvm::BinaryOperator, llvm::CastInst>(instruction)) {
          const std::size_t saved_count = count;
          const std::size_t saved_assignments = assignments;
          const bool saved_incomplete = incomplete;
          const FiniteValueBudget saved_budget = budget;
          const std::size_t range_size = (range.getUpper() - range.getLower()).getLimitedValue();
          const bool collected = std::all_of(
              instruction->op_begin(), instruction->op_end(),
              [&](const llvm::Use& operand) { return self(self, operand.get(), depth + 1); });
          if (collected &&
              assignments / saved_assignments <= std::max<std::size_t>(range_size, 1)) {
            return true;
          }
          while (count > saved_count) {
            --count;
            nodes[count] = {};
            domains[count].clear();
            ranges[count].reset();
          }
          assignments = saved_assignments;
          incomplete = saved_incomplete;
          budget = saved_budget;
        }
        llvm::APInt candidate = range.getLower();
        do {
          if ((candidate & known.Zero).isZero() && (candidate & known.One) == known.One) {
            domains[index].push_back(candidate);
          }
          ++candidate;
        } while (candidate != range.getUpper());
      }
    } else if (instruction->getOpcode() == llvm::Instruction::And &&
               unknown_bits.popcount() <= 4) {
      // A broad sparse mask can become small only after the path range
      // supplies its fixed bits. Do not reject its original mask first.
      std::array<unsigned, 4> positions{};
      unsigned bit_count = 0;
      for (unsigned bit = 0; bit < unknown_bits.getBitWidth(); ++bit) {
        if (unknown_bits[bit]) {
          positions[bit_count++] = bit;
        }
      }
      for (unsigned assignment = 0; assignment < (1u << bit_count); ++assignment) {
        llvm::APInt candidate = known.One;
        for (unsigned bit = 0; bit < bit_count; ++bit) {
          if ((assignment & (1u << bit)) != 0) {
            candidate.setBit(positions[bit]);
          }
        }
        if (range.contains(candidate)) {
          domains[index].push_back(std::move(candidate));
        }
      }
    } else {
      switch (instruction->getOpcode()) {
      case llvm::Instruction::Add:
      case llvm::Instruction::Sub:
      case llvm::Instruction::Mul:
      case llvm::Instruction::And:
      case llvm::Instruction::Or:
      case llvm::Instruction::Xor:
      case llvm::Instruction::Shl:
      case llvm::Instruction::LShr:
      case llvm::Instruction::AShr:
      case llvm::Instruction::ZExt:
      case llvm::Instruction::SExt:
      case llvm::Instruction::Trunc:
      case llvm::Instruction::Select:
      case llvm::Instruction::ICmp: {
        const std::size_t saved_count = count;
        const std::size_t saved_assignments = assignments;
        bool collected = true;
        for (const llvm::Use& operand : instruction->operands()) {
          if (!self(self, operand.get(), depth + 1)) {
            collected = false;
            break;
          }
        }
        if (collected) {
          return true;
        }
        if (!incomplete || !finite || budget.failed) {
          return false;
        }
        // Keep constrained siblings: only replace this node's unsupported
        // recursion with its complete finite proof. Work already spent counts.
        while (count > saved_count) {
          --count;
          nodes[count] = {};
          domains[count].clear();
          ranges[count].reset();
        }
        assignments = saved_assignments;
        incomplete = false;
        for (const auto& candidate : *finite) {
          if (range.contains(candidate) && (candidate & known.Zero).isZero() &&
              (candidate & known.One) == known.One) {
            domains[index].push_back(candidate);
          }
        }
        break;
      }
      default:
        incomplete = true;
        return false;
      }
    }
    if (domains[index].empty() || assignments > max_values / domains[index].size()) {
      return false;
    }
    assignments *= domains[index].size();
    nodes[index].input = true;
    return true;
  };
  if (!collect(collect, value, 0)) {
    if (!incomplete || budget.failed) {
      return std::nullopt;
    }
    // Last resort when no node-local complete proof handled an unsupported
    // leaf. Never reset work or bypass an empty/poisoned/over-budget domain.
    auto finite = finiteValues(value, 0, &budget);
    return budget.failed ? std::nullopt : finite;
  }
  std::vector<llvm::APInt> values;
  for (std::size_t assignment = 0; assignment < assignments; ++assignment) {
    std::size_t remaining = assignment;
    for (std::size_t index = 0; index < count; ++index) {
      if (nodes[index].input) {
        nodes[index].value = domains[index][remaining % domains[index].size()];
        remaining /= domains[index].size();
      } else {
        nodes[index].value.reset();
      }
    }
    const llvm::APInt* result = evaluateBound(value, nodes, count);
    if (result == nullptr) {
      return std::nullopt;
    }
    bool contradicted = false;
    for (std::size_t index = 0; index < count; ++index) {
      if (nodes[index].value && !ranges[index]->contains(*nodes[index].value)) {
        contradicted = true;
        break;
      }
    }
    if (contradicted) {
      continue;
    }
    values.push_back(*result);
  }
  deduplicate(values);
  return values.empty() || values.size() > max_values ? std::nullopt
      : std::optional<std::vector<llvm::APInt>>(std::move(values));
}

// --- Operand validation ---------------------------------------------------

// Operand layouts accepted by the emitter, one per opcode family. "rm" is a
// register or memory operand; at most one operand is memory.
enum class Shape {
  Unknown,
  None,
  IndirectTarget,
  Mov,
  Alu,
  Unary,
  Bswap,
  Accumulator,
  Imul,
  Shift,
  Exchange,
  Movsxd,
  Lea,
  Push,
  Pop,
  Cmov,
  Extend,
  BitScan,
  DoubleShift,
  BitTest,
  ExchangeAdd,
  Setcc,
  BmiTriple,
  BmiSingle,
  VectorMove,
  VectorMove32,
  VectorMove64,
  VectorAlu,
  VectorShuffle,
  VectorShift,
  VectorMask,
  VectorPartial,
  ScalarFp,
  ScalarFpFromInt,
  Movbe,
  BmiRotate,
  BmiMultiply,
  ScalarFpConvert,
  String,
};

Shape shapeOf(Opcode opcode) {
  switch (opcode) {
  case Opcode::Pandn:
  case Opcode::Pcmpeqb:
  case Opcode::Pcmpeqw:
  case Opcode::Pcmpeqd:
  case Opcode::Pcmpgtb:
  case Opcode::Pcmpgtw:
  case Opcode::Paddw:
  case Opcode::Psubb:
  case Opcode::Psubw:
  case Opcode::Pmullw:
  case Opcode::Punpckhbw:
  case Opcode::Punpckhwd:
  case Opcode::Punpckhdq:
  case Opcode::Punpckhqdq:
  case Opcode::Pmaxub:
  case Opcode::Pminub:
  case Opcode::Pmaxsw:
  case Opcode::Pminsw:
  case Opcode::Packuswb:
  case Opcode::Packssdw:
    return Shape::VectorAlu;
  case Opcode::Shufps:
    return Shape::VectorShuffle;
  case Opcode::Pslldq:
  case Opcode::Psrldq:
  case Opcode::Psllw:
  case Opcode::Pslld:
  case Opcode::Psllq:
  case Opcode::Psrlw:
  case Opcode::Psrld:
  case Opcode::Psrlq:
  case Opcode::Psraw:
  case Opcode::Psrad:
    return Shape::VectorShift;
  case Opcode::Pmovmskb:
  case Opcode::Movmskps:
  case Opcode::Movmskpd:
    return Shape::VectorMask;
  case Opcode::Movss:
  case Opcode::Movsd:
  case Opcode::Movhps:
  case Opcode::Movlps:
  case Opcode::Movhlps:
  case Opcode::Movlhps:
    return Shape::VectorPartial;
  case Opcode::Cvtsi2sd:
  case Opcode::Cvtsi2ss:
    return Shape::ScalarFpFromInt;
  case Opcode::Cvtss2sd:
  case Opcode::Cvtsd2ss:
  case Opcode::Ucomisd:
  case Opcode::Ucomiss:
  case Opcode::Comisd:
  case Opcode::Comiss:
  case Opcode::Minsd:
  case Opcode::Minss:
  case Opcode::Maxsd:
  case Opcode::Maxss:
  case Opcode::Divsd:
  case Opcode::Divss:
  case Opcode::Sqrtsd:
  case Opcode::Sqrtss:
    return Shape::ScalarFp;
  case Opcode::Nop:
  case Opcode::Ret:
  case Opcode::Leave:
  case Opcode::Clc:
  case Opcode::Stc:
  case Opcode::Cmc:
  case Opcode::Lahf:
  case Opcode::Sahf:
  case Opcode::Std:
  case Opcode::Cld:
  case Opcode::Pushfq:
  case Opcode::Popfq:
  case Opcode::Pause:
  case Opcode::Cli:
  case Opcode::Ud2:
  case Opcode::Int:
  case Opcode::Rdtsc:
  case Opcode::Cpuid:
  case Opcode::Xgetbv:
    return Shape::None;
  case Opcode::Mov:
    return Shape::Mov;
  case Opcode::Add:
  case Opcode::Or:
  case Opcode::Adc:
  case Opcode::Sbb:
  case Opcode::And:
  case Opcode::Sub:
  case Opcode::LockedSub:
  case Opcode::LockedAdd:
  case Opcode::LockedAdc:
  case Opcode::Xor:
  case Opcode::Cmp:
  case Opcode::Test:
    return Shape::Alu;
  case Opcode::Not:
  case Opcode::Neg:
  case Opcode::Inc:
  case Opcode::Dec:
  case Opcode::LockedInc:
  case Opcode::LockedDec:
  case Opcode::Mul:
  case Opcode::ImulWide:
  case Opcode::Div:
  case Opcode::Idiv:
    return Shape::Unary;
  case Opcode::Bswap:
    return Shape::Bswap;
  case Opcode::Cdqe:
  case Opcode::Cqo:
    return Shape::Accumulator;
  case Opcode::Imul:
    return Shape::Imul;
  case Opcode::Rol:
  case Opcode::Ror:
  case Opcode::Rcl:
  case Opcode::Rcr:
  case Opcode::Shl:
  case Opcode::Shr:
  case Opcode::Sar:
    return Shape::Shift;
  case Opcode::Xchg:
    return Shape::Exchange;
  case Opcode::Movsxd:
    return Shape::Movsxd;
  case Opcode::Lea:
    return Shape::Lea;
  case Opcode::Push:
    return Shape::Push;
  case Opcode::Pop:
    return Shape::Pop;
  case Opcode::CmovO:
  case Opcode::CmovNo:
  case Opcode::CmovB:
  case Opcode::CmovAe:
  case Opcode::CmovE:
  case Opcode::CmovNe:
  case Opcode::CmovBe:
  case Opcode::CmovA:
  case Opcode::CmovS:
  case Opcode::CmovNs:
  case Opcode::CmovP:
  case Opcode::CmovNp:
  case Opcode::CmovL:
  case Opcode::CmovGe:
  case Opcode::CmovLe:
  case Opcode::CmovG:
    return Shape::Cmov;
  case Opcode::Movzx:
  case Opcode::Movsx:
    return Shape::Extend;
  case Opcode::Popcnt:
  case Opcode::Lzcnt:
  case Opcode::Tzcnt:
  case Opcode::Bsf:
  case Opcode::Bsr:
    return Shape::BitScan;
  case Opcode::Shld:
  case Opcode::Shrd:
    return Shape::DoubleShift;
  case Opcode::Bt:
  case Opcode::Btr:
  case Opcode::Bts:
  case Opcode::Btc:
    return Shape::BitTest;
  case Opcode::Xadd:
  case Opcode::LockedXadd:
  case Opcode::Cmpxchg:
    return Shape::ExchangeAdd;
  case Opcode::SetO:
  case Opcode::SetNo:
  case Opcode::SetB:
  case Opcode::SetAe:
  case Opcode::SetE:
  case Opcode::SetNe:
  case Opcode::SetBe:
  case Opcode::SetA:
  case Opcode::SetS:
  case Opcode::SetNs:
  case Opcode::SetP:
  case Opcode::SetNp:
  case Opcode::SetL:
  case Opcode::SetGe:
  case Opcode::SetLe:
  case Opcode::SetG:
    return Shape::Setcc;
  case Opcode::Andn:
  case Opcode::Pext:
  case Opcode::Pdep:
  case Opcode::Bextr:
  case Opcode::Bzhi:
  case Opcode::Shlx:
  case Opcode::Shrx:
  case Opcode::Sarx:
    return Shape::BmiTriple;
  case Opcode::Rorx:
    return Shape::BmiRotate;
  case Opcode::Mulx:
    return Shape::BmiMultiply;
  case Opcode::Movbe:
    return Shape::Movbe;
  case Opcode::Blsi:
  case Opcode::Blsr:
  case Opcode::Blsmsk:
    return Shape::BmiSingle;
  case Opcode::Movdqa:
  case Opcode::Movdqu:
  case Opcode::Movaps:
  case Opcode::Movups:
    return Shape::VectorMove;
  case Opcode::Movq:
    return Shape::VectorMove64;
  case Opcode::Movd:
    return Shape::VectorMove32;
  case Opcode::Punpcklqdq:
  case Opcode::Pand:
  case Opcode::Por:
  case Opcode::Pxor:
  case Opcode::Paddb:
  case Opcode::Paddd:
  case Opcode::Paddq:
  case Opcode::Psubd:
  case Opcode::Psubq:
  case Opcode::Pmuludq:
  case Opcode::Pcmpgtd:
  case Opcode::Punpcklbw:
  case Opcode::Punpcklwd:
  case Opcode::Punpckldq:
    return Shape::VectorAlu;
  case Opcode::Pshufd:
  case Opcode::Pshuflw:
    return Shape::VectorShuffle;
  case Opcode::Addss:
  case Opcode::Subsd:
  case Opcode::Subss:
  case Opcode::Addsd:
  case Opcode::Mulsd:
  case Opcode::Mulss:
    return Shape::ScalarFp;
  case Opcode::Cvttsd2si:
  case Opcode::Cvttss2si:
    return Shape::ScalarFpConvert;
  case Opcode::Movs:
  case Opcode::Stos:
  case Opcode::Scas:
  case Opcode::Lods:
  case Opcode::Cmps:
    return Shape::String;
  case Opcode::IndirectCall:
  case Opcode::IndirectJmp:
    return Shape::IndirectTarget;
  case Opcode::Call:
  case Opcode::Jmp:
  case Opcode::JccO:
  case Opcode::JccNo:
  case Opcode::JccB:
  case Opcode::JccAe:
  case Opcode::JccE:
  case Opcode::JccNe:
  case Opcode::JccBe:
  case Opcode::JccA:
  case Opcode::JccS:
  case Opcode::JccNs:
  case Opcode::JccP:
  case Opcode::JccNp:
  case Opcode::JccL:
  case Opcode::JccGe:
  case Opcode::JccLe:
  case Opcode::JccG:
  case Opcode::Loop:
  case Opcode::Loope:
  case Opcode::Loopne:
  case Opcode::Jrcxz:
    return Shape::None;
  default:
    return Shape::Unknown;
  }
}

bool isFaultTerminator(Opcode opcode) {
  return opcode == Opcode::Cli || opcode == Opcode::Ud2;
}

bool knownOpcode(Opcode opcode) {
  return shapeOf(opcode) != Shape::Unknown;
}

bool validRegister(Gpr reg) {
  return static_cast<std::uint8_t>(reg) <= static_cast<std::uint8_t>(Gpr::R15);
}

bool scalarWidth(RegisterWidth width) {
  return width == RegisterWidth::Bits8 || width == RegisterWidth::Bits16 ||
         width == RegisterWidth::Bits32 || width == RegisterWidth::Bits64;
}

bool legacyWidth(RegisterWidth width) {
  return width == RegisterWidth::Bits32 || width == RegisterWidth::Bits64;
}

bool validRegisterOperand(const RegisterOperand& reg) {
  if (!validRegister(reg.reg) || !scalarWidth(reg.width)) {
    return false;
  }
  return !reg.high_byte ||
         (reg.width == RegisterWidth::Bits8 &&
          static_cast<std::uint8_t>(reg.reg) <= static_cast<std::uint8_t>(Gpr::Rbx));
}

const RegisterOperand* gpr(const Operand& operand) {
  const auto* reg = std::get_if<RegisterOperand>(&operand);
  return reg != nullptr && validRegisterOperand(*reg) ? reg : nullptr;
}

bool isGpr(const Operand& operand, RegisterWidth width) {
  const RegisterOperand* reg = gpr(operand);
  return reg != nullptr && reg->width == width;
}

bool validAddress(const MemoryOperand& memory) {
  if (memory.gs_relative &&
      (memory.base || memory.index || memory.rip_relative || memory.scale != 1)) {
    return false;
  }
  if (memory.rip_relative) {
    return !memory.base && !memory.index;
  }
  if (memory.base && !validRegister(*memory.base)) {
    return false;
  }
  if (memory.index && (!validRegister(*memory.index) || *memory.index == Gpr::Rsp)) {
    // RSP cannot be encoded as an index.
    return false;
  }
  return memory.scale == 1 || memory.scale == 2 || memory.scale == 4 || memory.scale == 8;
}

bool isMemory(const Operand& operand, RegisterWidth width) {
  const auto* memory = std::get_if<MemoryOperand>(&operand);
  return scalarWidth(width) && memory != nullptr && memory->width == width &&
         validAddress(*memory);
}

bool isRm(const Operand& operand, RegisterWidth width) {
  return isGpr(operand, width) || isMemory(operand, width);
}
bool isVector(const Operand& operand) {
  const auto* vector = std::get_if<VectorOperand>(&operand);
  return vector != nullptr && vector->index < 16;
}

bool isVectorMemory(const Operand& operand, RegisterWidth width) {
  const auto* memory = std::get_if<MemoryOperand>(&operand);
  return memory != nullptr && memory->width == width && validAddress(*memory);
}


// Width of a register or memory operand; Bits128 marks "neither".
RegisterWidth rmWidth(const Operand& operand) {
  if (const RegisterOperand* reg = gpr(operand)) {
    return reg->width;
  }
  if (const auto* memory = std::get_if<MemoryOperand>(&operand);
      memory != nullptr && scalarWidth(memory->width) && validAddress(*memory)) {
    return memory->width;
  }
  return RegisterWidth::Bits128;
}

bool validAluImmediate(const Operand& operand, RegisterWidth width) {
  const auto* immediate = std::get_if<ImmediateOperand>(&operand);
  if (immediate == nullptr) {
    return false;
  }
  const auto fits = [&](unsigned bits) {
    return bits == 64 || immediate->value < (1ULL << bits);
  };
  if (immediate->encoded_bits == 8) {
    return fits(static_cast<unsigned>(width)) &&
           (width == RegisterWidth::Bits8 ? !immediate->sign_extended
                                         : immediate->sign_extended);
  }
  if (immediate->encoded_bits != static_cast<unsigned>(width) &&
      !(width == RegisterWidth::Bits64 && immediate->encoded_bits == 32)) {
    return false;
  }
  return fits(static_cast<unsigned>(width)) &&
         (width == RegisterWidth::Bits64 ? immediate->sign_extended
                                        : !immediate->sign_extended);
}

bool validTestImmediate(const Operand& operand, RegisterWidth width) {
  const auto* immediate = std::get_if<ImmediateOperand>(&operand);
  if (immediate == nullptr) {
    return false;
  }
  const unsigned bits = static_cast<unsigned>(width);
  const bool encoded_width =
      immediate->encoded_bits == bits ||
      (width == RegisterWidth::Bits64 && immediate->encoded_bits == 32);
  const bool fits = bits == 64 || immediate->value < (1ULL << bits);
  return encoded_width && fits &&
         (width == RegisterWidth::Bits64 ? immediate->sign_extended
                                        : !immediate->sign_extended);
}

bool validMovImmediate(const Operand& operand, RegisterWidth width) {
  const auto* immediate = std::get_if<ImmediateOperand>(&operand);
  if (immediate == nullptr) {
    return false;
  }
  const unsigned bits = static_cast<unsigned>(width);
  const bool fits = bits == 64 || immediate->value < (1ULL << bits);
  if (width != RegisterWidth::Bits64) {
    return immediate->encoded_bits == bits && !immediate->sign_extended && fits;
  }
  return (immediate->encoded_bits == 64 && !immediate->sign_extended) ||
         (immediate->encoded_bits == 32 && immediate->sign_extended);
}

// Shift counts: implicit 1 (D1), imm8 (C1), or low CL (D3).
bool validShiftCount(const Operand& operand) {
  if (const auto* immediate = std::get_if<ImmediateOperand>(&operand)) {
    if (immediate->sign_extended) {
      return false;
    }
    return (immediate->encoded_bits == 0 && immediate->value == 1) ||
           (immediate->encoded_bits == 8 && immediate->value <= 0xff);
  }
  const auto* reg = std::get_if<RegisterOperand>(&operand);
  return reg != nullptr && validRegisterOperand(*reg) && reg->reg == Gpr::Rcx &&
         reg->width == RegisterWidth::Bits8 && !reg->high_byte;
}

bool validDoubleShiftCount(const Operand& operand) {
  if (const auto* immediate = std::get_if<ImmediateOperand>(&operand)) {
    return !immediate->sign_extended && immediate->encoded_bits == 8 &&
           immediate->value <= 0xff;
  }
  return validShiftCount(operand);
}

bool validBitIndex(const Operand& operand, RegisterWidth width) {
  if (isGpr(operand, width)) {
    return true;
  }
  const auto* immediate = std::get_if<ImmediateOperand>(&operand);
  return immediate != nullptr && immediate->encoded_bits == 8 &&
         !immediate->sign_extended && immediate->value <= 0xff;
}

std::size_t memoryOperandCount(const DecodedInstruction& instruction) {
  std::size_t count = 0;
  for (const Operand& operand : instruction.operands) {
    count += std::holds_alternative<MemoryOperand>(operand) ? 1 : 0;
  }
  return count;
}

bool highBytesAreEncodable(const DecodedInstruction& instruction) {
  bool has_high_byte = false;
  bool requires_rex = false;
  for (const Operand& operand : instruction.operands) {
    if (const auto* reg = std::get_if<RegisterOperand>(&operand)) {
      has_high_byte |= reg->high_byte;
      if (!reg->high_byte) {
        const auto number = static_cast<std::uint8_t>(reg->reg);
        requires_rex |= number >= static_cast<std::uint8_t>(Gpr::R8);
        requires_rex |= reg->width == RegisterWidth::Bits8 &&
                        number >= static_cast<std::uint8_t>(Gpr::Rsp);
        requires_rex |= reg->width == RegisterWidth::Bits64;
      }
      continue;
    }
    if (const auto* memory = std::get_if<MemoryOperand>(&operand)) {
      requires_rex |=
          (memory->base &&
           static_cast<std::uint8_t>(*memory->base) >= static_cast<std::uint8_t>(Gpr::R8)) ||
          (memory->index &&
           static_cast<std::uint8_t>(*memory->index) >= static_cast<std::uint8_t>(Gpr::R8));
    }
  }
  return !has_high_byte || !requires_rex;
}

// Bytes RET releases: the 8-byte target plus any validated imm16.
std::uint64_t returnPopBytes(const DecodedInstruction& instruction) {
  return instruction.operands.empty()
             ? 8
             : 8 + std::get<ImmediateOperand>(instruction.operands[0]).value;
}

bool operandsMatch(const DecodedInstruction& instruction) {
  if (instruction.repeat != DecodedInstruction::Repeat::None &&
      instruction.opcode != Opcode::Movs && instruction.opcode != Opcode::Stos &&
      instruction.opcode != Opcode::Scas && instruction.opcode != Opcode::Cmps) {
    return false;
  }
  const auto& operands = instruction.operands;
  for (std::size_t index = 0; index < operands.size(); ++index) {
    const auto* memory = std::get_if<MemoryOperand>(&operands[index]);
    if (memory != nullptr && memory->gs_relative) {
      if (instruction.opcode != Opcode::Mov || operands.size() != 2) {
        return false;
      }
      const RegisterOperand* reg = gpr(operands[1 - index]);
      if (reg == nullptr || reg->width != memory->width) {
        return false;
      }
    }
  }
  const bool two_memory = instruction.opcode == Opcode::Movs ||
                          instruction.opcode == Opcode::Cmps;
  if (memoryOperandCount(instruction) > (two_memory ? 2U : 1U)) {
    return false;
  }
  if (!highBytesAreEncodable(instruction)) {
    return false;
  }
  switch (shapeOf(instruction.opcode)) {
  case Shape::Unknown:
    return false;
  case Shape::None:
    if (instruction.opcode == Opcode::Ret && operands.size() == 1) {
      // RET imm16: an unsigned 16-bit count of bytes released after the pop.
      const auto* immediate = std::get_if<ImmediateOperand>(&operands[0]);
      return immediate != nullptr && immediate->encoded_bits == 16 &&
             !immediate->sign_extended && immediate->value <= 0xffff;
    }
    return operands.empty() &&
           ((instruction.opcode != Opcode::Pushfq &&
             instruction.opcode != Opcode::Popfq) ||
            instruction.stack_width == RegisterWidth::Bits16 ||
            instruction.stack_width == RegisterWidth::Bits64);
  case Shape::IndirectTarget:
    return operands.size() == 1 && isRm(operands[0], RegisterWidth::Bits64);
  case Shape::Mov:
  case Shape::Alu: {
    if (operands.size() != 2) {
      return false;
    }
    const RegisterWidth width = rmWidth(operands[0]);
    if (!scalarWidth(width) || !isRm(operands[0], width)) {
      return false;
    }
    if (instruction.opcode == Opcode::LockedSub ||
        instruction.opcode == Opcode::LockedAdd || instruction.opcode == Opcode::LockedAdc) {
      return std::holds_alternative<MemoryOperand>(operands[0]) &&
             (isGpr(operands[1], width) || validAluImmediate(operands[1], width));
    }
    if (isRm(operands[1], width)) {
      return true;
    }
    if (instruction.opcode == Opcode::Mov) {
      return validMovImmediate(operands[1], width);
    }
    return instruction.opcode == Opcode::Test
               ? validTestImmediate(operands[1], width)
               : validAluImmediate(operands[1], width);
  }
  case Shape::Cmov: {
    if (operands.size() != 2) {
      return false;
    }
    const RegisterOperand* destination = gpr(operands[0]);
    return destination != nullptr &&
           (destination->width == RegisterWidth::Bits16 || legacyWidth(destination->width)) &&
           isRm(operands[1], destination->width);
  }
  case Shape::Unary: {
    if (operands.size() != 1) {
      return false;
    }
    const RegisterWidth width = rmWidth(operands[0]);
    const bool locked = instruction.opcode == Opcode::LockedInc ||
                        instruction.opcode == Opcode::LockedDec;
    return scalarWidth(width) && isRm(operands[0], width) &&
           (!locked || std::holds_alternative<MemoryOperand>(operands[0]));
  }
  case Shape::Bswap: {
    const RegisterOperand* reg = operands.size() == 1 ? gpr(operands[0]) : nullptr;
    return reg != nullptr &&
           (reg->width == RegisterWidth::Bits16 || legacyWidth(reg->width));
  }
  case Shape::Accumulator: {
    const RegisterOperand* reg = operands.size() == 1 ? gpr(operands[0]) : nullptr;
    return reg != nullptr && reg->reg == Gpr::Rax &&
           (reg->width == RegisterWidth::Bits16 || legacyWidth(reg->width));
  }
  case Shape::Imul: {
    if (operands.size() != 2 && operands.size() != 3) {
      return false;
    }
    const RegisterOperand* destination = gpr(operands[0]);
    return destination != nullptr &&
           (destination->width == RegisterWidth::Bits16 ||
            legacyWidth(destination->width)) &&
           isRm(operands[1], destination->width) &&
           (operands.size() == 2 ||
            validAluImmediate(operands[2], destination->width));
  }
  case Shape::Shift: {
    if (operands.size() != 2) {
      return false;
    }
    const RegisterWidth width = rmWidth(operands[0]);
    return scalarWidth(width) && isRm(operands[0], width) &&
           validShiftCount(operands[1]);
  }
  case Shape::Exchange: {
    if (operands.size() != 2) {
      return false;
    }
    const RegisterOperand* second = gpr(operands[1]);
    return second != nullptr && isRm(operands[0], second->width);
  }
  case Shape::Movsxd:
    return operands.size() == 2 && isGpr(operands[0], RegisterWidth::Bits64) &&
           isRm(operands[1], RegisterWidth::Bits32);
  case Shape::Lea: {
    if (operands.size() != 2) {
      return false;
    }
    const RegisterOperand* destination = gpr(operands[0]);
    const auto* memory = std::get_if<MemoryOperand>(&operands[1]);
    return destination != nullptr &&
           (destination->width == RegisterWidth::Bits16 || legacyWidth(destination->width)) &&
           memory != nullptr && validAddress(*memory);
  }
  case Shape::Push: {
    if (operands.size() != 1) {
      return false;
    }
    const RegisterWidth width = std::holds_alternative<ImmediateOperand>(operands[0])
                                    ? instruction.stack_width : rmWidth(operands[0]);
    return (width == RegisterWidth::Bits16 || width == RegisterWidth::Bits64) &&
           (isRm(operands[0], width) ||
            validAluImmediate(operands[0], width)) &&
           (!std::holds_alternative<ImmediateOperand>(operands[0]) ||
            instruction.stack_width == width);
  }
  case Shape::Pop: {
    const RegisterWidth width = operands.size() == 1 ? rmWidth(operands[0])
                                                      : RegisterWidth::Bits128;
    return (width == RegisterWidth::Bits16 || width == RegisterWidth::Bits64) &&
           isRm(operands[0], width);
  }
  case Shape::Extend: {
    if (operands.size() != 2) {
      return false;
    }
    const RegisterOperand* destination = gpr(operands[0]);
    const RegisterWidth source_width = rmWidth(operands[1]);
    return destination != nullptr &&
           (destination->width == RegisterWidth::Bits16 ||
            destination->width == RegisterWidth::Bits32 ||
            destination->width == RegisterWidth::Bits64) &&
           (source_width == RegisterWidth::Bits8 ||
            source_width == RegisterWidth::Bits16) &&
           static_cast<unsigned>(source_width) < static_cast<unsigned>(destination->width) &&
           isRm(operands[1], source_width);
  }
  case Shape::BitScan: {
    if (operands.size() != 2) {
      return false;
    }
    const RegisterOperand* destination = gpr(operands[0]);
    return destination != nullptr &&
           (destination->width == RegisterWidth::Bits16 ||
            legacyWidth(destination->width)) &&
           isRm(operands[1], destination->width);
  }
  case Shape::DoubleShift: {
    if (operands.size() != 3) {
      return false;
    }
    const RegisterWidth width = rmWidth(operands[0]);
    return (width == RegisterWidth::Bits16 || legacyWidth(width)) &&
           isRm(operands[0], width) && isGpr(operands[1], width) &&
           validDoubleShiftCount(operands[2]);
  }
  case Shape::BitTest: {
    if (operands.size() != 2) {
      return false;
    }
    const RegisterWidth width = rmWidth(operands[0]);
    return (width == RegisterWidth::Bits16 || legacyWidth(width)) &&
           isRm(operands[0], width) && validBitIndex(operands[1], width);
  }
  case Shape::ExchangeAdd: {
    if (operands.size() != 2) {
      return false;
    }
    const RegisterOperand* source = gpr(operands[1]);
    return source != nullptr && isRm(operands[0], source->width) &&
           (instruction.opcode != Opcode::LockedXadd ||
            std::holds_alternative<MemoryOperand>(operands[0]));
  }
  case Shape::Setcc:
    return operands.size() == 1 && isRm(operands[0], RegisterWidth::Bits8);
  case Shape::BmiTriple: {
    if (operands.size() != 3) {
      return false;
    }
    const RegisterOperand* destination = gpr(operands[0]);
    if (destination == nullptr || !legacyWidth(destination->width)) {
      return false;
    }
    const RegisterWidth width = destination->width;
    return instruction.opcode == Opcode::Bextr || instruction.opcode == Opcode::Bzhi ||
                   instruction.opcode == Opcode::Shlx || instruction.opcode == Opcode::Shrx ||
                   instruction.opcode == Opcode::Sarx
               ? isRm(operands[1], width) && isGpr(operands[2], width)
               : isGpr(operands[1], width) && isRm(operands[2], width);
  }
  case Shape::BmiRotate:
  case Shape::BmiMultiply: {
    const auto* dst = operands.size() == 3 ? gpr(operands[0]) : nullptr;
    if (!dst || !legacyWidth(dst->width)) {
      return false;
    }
    if (instruction.opcode == Opcode::Mulx) {
      return isGpr(operands[1], dst->width) && isRm(operands[2], dst->width);
    }
    const auto* count = std::get_if<ImmediateOperand>(&operands[2]);
    return isRm(operands[1], dst->width) && count && count->encoded_bits == 8 &&
           !count->sign_extended && count->value <= 255;
  }
  case Shape::Movbe: {
    if (operands.size() != 2 || memoryOperandCount(instruction) != 1) {
      return false;
    }
    const RegisterWidth width = rmWidth(operands[0]);
    return (width == RegisterWidth::Bits16 || legacyWidth(width)) &&
           isRm(operands[0], width) && isRm(operands[1], width);
  }
  case Shape::BmiSingle: {
    const RegisterOperand* destination = operands.size() == 2 ? gpr(operands[0]) : nullptr;
    return destination != nullptr && legacyWidth(destination->width) &&
           isRm(operands[1], destination->width);
  }
  case Shape::VectorMove:
    return operands.size() == 2 &&
           ((isVector(operands[0]) &&
             (isVector(operands[1]) || isVectorMemory(operands[1], RegisterWidth::Bits128))) ||
            (isVectorMemory(operands[0], RegisterWidth::Bits128) && isVector(operands[1])));
  case Shape::VectorMove32:
    return operands.size() == 2 &&
           ((isVector(operands[0]) &&
             (isGpr(operands[1], RegisterWidth::Bits32) ||
              isVectorMemory(operands[1], RegisterWidth::Bits32))) ||
            ((isGpr(operands[0], RegisterWidth::Bits32) ||
              isVectorMemory(operands[0], RegisterWidth::Bits32)) &&
             isVector(operands[1])));
  case Shape::VectorMove64:
    return operands.size() == 2 &&
           ((isVector(operands[0]) &&
             (isVector(operands[1]) || isVectorMemory(operands[1], RegisterWidth::Bits64) ||
              isGpr(operands[1], RegisterWidth::Bits64))) ||
            ((isVectorMemory(operands[0], RegisterWidth::Bits64) ||
              isGpr(operands[0], RegisterWidth::Bits64)) && isVector(operands[1])));
  case Shape::VectorAlu:
    return operands.size() == 2 && isVector(operands[0]) &&
           (isVector(operands[1]) ||
            isVectorMemory(operands[1], RegisterWidth::Bits128));
  case Shape::VectorMask:
    return operands.size() == 2 && isGpr(operands[0], RegisterWidth::Bits32) &&
           isVector(operands[1]);
  case Shape::VectorPartial: {
    if (operands.size() != 2) {
      return false;
    }
    const Opcode opcode = instruction.opcode;
    if (opcode == Opcode::Movhlps || opcode == Opcode::Movlhps) {
      return isVector(operands[0]) && isVector(operands[1]);
    }
    const bool scalar = opcode == Opcode::Movss || opcode == Opcode::Movsd;
    const auto width = opcode == Opcode::Movss ? RegisterWidth::Bits32 : RegisterWidth::Bits64;
    return (isVector(operands[0]) &&
            ((scalar && isVector(operands[1])) || isVectorMemory(operands[1], width))) ||
           (isVectorMemory(operands[0], width) && isVector(operands[1]));
  }
  case Shape::VectorShift: {
    if (operands.size() != 2 || !isVector(operands[0])) {
      return false;
    }
    if (const auto* count = std::get_if<ImmediateOperand>(&operands[1])) {
      return count->encoded_bits == 8 && !count->sign_extended && count->value <= 255;
    }
    return instruction.opcode != Opcode::Pslldq && instruction.opcode != Opcode::Psrldq &&
           (isVector(operands[1]) || isVectorMemory(operands[1], RegisterWidth::Bits128));
  }
  case Shape::ScalarFpFromInt:
    return operands.size() == 2 && isVector(operands[0]) &&
           (isRm(operands[1], RegisterWidth::Bits32) || isRm(operands[1], RegisterWidth::Bits64));
  case Shape::ScalarFp: {
    const RegisterWidth width =
        instruction.opcode == Opcode::Addsd || instruction.opcode == Opcode::Subsd ||
                instruction.opcode == Opcode::Mulsd || instruction.opcode == Opcode::Minsd ||
                instruction.opcode == Opcode::Maxsd || instruction.opcode == Opcode::Comisd ||
                instruction.opcode == Opcode::Ucomisd || instruction.opcode == Opcode::Cvtsd2ss ||
                instruction.opcode == Opcode::Divsd || instruction.opcode == Opcode::Sqrtsd
            ? RegisterWidth::Bits64
            : RegisterWidth::Bits32;
    return operands.size() == 2 && isVector(operands[0]) &&
           (isVector(operands[1]) || isVectorMemory(operands[1], width));
  }
  case Shape::ScalarFpConvert: {
    const RegisterWidth width = instruction.opcode == Opcode::Cvttsd2si
                                    ? RegisterWidth::Bits64
                                    : RegisterWidth::Bits32;
    return operands.size() == 2 &&
           (isGpr(operands[0], RegisterWidth::Bits32) ||
            isGpr(operands[0], RegisterWidth::Bits64)) &&
           (isVector(operands[1]) || isVectorMemory(operands[1], width));
  }
  case Shape::VectorShuffle: {
    if (operands.size() != 3) {
      return false;
    }
    const auto* order = std::get_if<ImmediateOperand>(&operands[2]);
    return isVector(operands[0]) &&
           (isVector(operands[1]) || isVectorMemory(operands[1], RegisterWidth::Bits128)) &&
           order != nullptr && order->encoded_bits == 8 && !order->sign_extended &&
           order->value <= 0xff;
  }
  case Shape::String: {
    if (operands.size() != 2) {
      return false;
    }
    const auto isImplicitMemory = [&](const Operand& operand, Gpr base,
                                      RegisterWidth width) {
      const auto* memory = std::get_if<MemoryOperand>(&operand);
      return memory != nullptr && memory->base == base && !memory->index &&
             memory->displacement == 0 && !memory->rip_relative &&
             memory->width == width;
    };
    RegisterWidth width = instruction.opcode == Opcode::Scas
                              ? rmWidth(operands[1])
                              : rmWidth(operands[0]);
    if (!scalarWidth(width)) {
      return false;
    }
    if (instruction.opcode == Opcode::Movs) {
      return isImplicitMemory(operands[0], Gpr::Rdi, width) &&
             isImplicitMemory(operands[1], Gpr::Rsi, width);
    }
    if (instruction.opcode == Opcode::Cmps) {
      return isImplicitMemory(operands[0], Gpr::Rsi, width) &&
             isImplicitMemory(operands[1], Gpr::Rdi, width);
    }
    if (instruction.opcode == Opcode::Lods) {
      const auto* dst = gpr(operands[0]);
      return dst && dst->reg == Gpr::Rax && !dst->high_byte &&
             isImplicitMemory(operands[1], Gpr::Rsi, width);
    }
    return instruction.opcode == Opcode::Stos
               ? isImplicitMemory(operands[0], Gpr::Rdi, width) &&
                     isGpr(operands[1], width) &&
                     std::get<RegisterOperand>(operands[1]).reg == Gpr::Rax
               : isGpr(operands[0], width) &&
                     std::get<RegisterOperand>(operands[0]).reg == Gpr::Rax &&
                     isImplicitMemory(operands[1], Gpr::Rdi, width);
  }
  }
  return false;
}

Result<bool> validateSequence(std::span<const DecodedInstruction> instructions, Va entry) {
  if (instructions.empty()) {
    return Result<bool>::failure(
        irError(DiagnosticCode::IrEmptyFunction, entry, "decoded function is empty"));
  }
  if (instructions.front().address != entry) {
    return Result<bool>::failure(irError(DiagnosticCode::IrEntryMismatch,
                                         instructions.front().address,
                                         "first instruction does not begin at the entry VA"));
  }

  Va expected = entry;
  for (std::size_t index = 0; index < instructions.size(); ++index) {
    const DecodedInstruction& instruction = instructions[index];
    if (instruction.address != expected) {
      return Result<bool>::failure(irError(
          DiagnosticCode::IrNonContiguousInstruction, instruction.address,
          "decoded instructions are not a contiguous linear sequence"));
    }
    if (instruction.length == 0 || instruction.length > 15) {
      return Result<bool>::failure(irError(DiagnosticCode::IrInvalidInstruction,
                                           instruction.address,
                                           "instruction length is outside x64 limits"));
    }
    if (!knownOpcode(instruction.opcode)) {
      return Result<bool>::failure(irError(DiagnosticCode::IrUnsupportedInstruction,
                                           instruction.address,
                                           "decoded opcode has no emitter semantics"));
    }
    if (instruction.opcode == Opcode::IndirectCall ||
        instruction.opcode == Opcode::IndirectJmp) {
      return Result<bool>::failure(irError(
          DiagnosticCode::IrInvalidInstruction, instruction.address,
          "indirect control flow requires symbolic lifting"));
    }
    if (instruction.opcode == Opcode::Call || instruction.opcode == Opcode::Jmp ||
        (instruction.opcode >= Opcode::JccO && instruction.opcode <= Opcode::JccG) ||
        instruction.opcode == Opcode::Loop || instruction.opcode == Opcode::Loope ||
        instruction.opcode == Opcode::Loopne || instruction.opcode == Opcode::Jrcxz ||
        instruction.target) {
      return Result<bool>::failure(irError(DiagnosticCode::IrInvalidInstruction,
                                           instruction.address,
                                           "control-flow opcode or target in a linear sequence"));
    }

    if (instruction.opcode == Opcode::Ret || instruction.opcode == Opcode::Int ||
        isFaultTerminator(instruction.opcode)) {
      const FlowKind expected_flow = instruction.opcode == Opcode::Ret
                                         ? FlowKind::Return
                                     : instruction.opcode == Opcode::Int
                                         ? FlowKind::Interrupt
                                         : FlowKind::Fallthrough;
      if (instruction.flow != expected_flow) {
        return Result<bool>::failure(irError(DiagnosticCode::IrInvalidInstruction,
                                             instruction.address,
                                             instruction.opcode == Opcode::Ret
                                                 ? "RET instruction lacks return flow"
                                             : instruction.opcode == Opcode::Int
                                                 ? "INT instruction lacks interrupt flow"
                                                 : "terminal fault instruction lacks fallthrough flow"));
      }
      if (index + 1 != instructions.size()) {
        return Result<bool>::failure(irError(
            DiagnosticCode::IrEarlyReturn, instruction.address,
            instruction.opcode == Opcode::Ret
                ? "RET appears before the end of the decoded sequence"
                : instruction.opcode == Opcode::Int
                    ? "INT appears before the end of the decoded sequence"
                    : "terminal fault appears before the end of the decoded sequence"));
      }
    } else if (instruction.flow != FlowKind::Fallthrough) {
      return Result<bool>::failure(irError(
          DiagnosticCode::IrInvalidInstruction, instruction.address,
          "non-terminator instruction has non-fallthrough flow"));
    }

    if (!operandsMatch(instruction)) {
      return Result<bool>::failure(irError(
          DiagnosticCode::IrInvalidInstruction, instruction.address,
          "instruction operands do not match the supported form of its opcode"));
    }

    if (expected.value > std::numeric_limits<std::uint64_t>::max() - instruction.length) {
      return Result<bool>::failure(irError(DiagnosticCode::IrInvalidInstruction,
                                           instruction.address,
                                           "instruction end address overflows"));
    }
    expected = Va{expected.value + instruction.length};
  }

  if (instructions.back().opcode != Opcode::Ret &&
      instructions.back().opcode != Opcode::Int &&
      !isFaultTerminator(instructions.back().opcode)) {
    return Result<bool>::failure(irError(
        DiagnosticCode::IrMissingReturn, instructions.back().address,
        "decoded sequence is not terminated by RET, INT, CLI, or UD2"));
  }
  return Result<bool>::success(true);
}

Result<bool> validateGraph(std::span<const DecodedInstruction> instructions, Va entry) {
  if (instructions.empty()) {
    return Result<bool>::failure(
        irError(DiagnosticCode::IrEmptyFunction, entry, "decoded function is empty"));
  }
  if (instructions.front().address != entry) {
    return Result<bool>::failure(irError(DiagnosticCode::IrEntryMismatch,
                                         instructions.front().address,
                                         "first instruction does not begin at the entry VA"));
  }
  std::map<std::uint64_t, const DecodedInstruction*> by_address;
  bool has_return = false;
  for (const auto& instruction : instructions) {
    const Va address = instruction.address;
    if (instruction.repeat != DecodedInstruction::Repeat::None &&
        instruction.opcode != Opcode::Movs && instruction.opcode != Opcode::Stos &&
        instruction.opcode != Opcode::Scas && instruction.opcode != Opcode::Cmps) {
      return Result<bool>::failure(irError(DiagnosticCode::IrInvalidInstruction, address,
                                           "repeat prefix on non-string instruction"));
    }
    if (instruction.length == 0 || instruction.length > 15 ||
        address.value > std::numeric_limits<std::uint64_t>::max() - instruction.length ||
        !by_address.emplace(address.value, &instruction).second) {
      return Result<bool>::failure(irError(DiagnosticCode::IrInvalidInstruction, address,
                                           "invalid instruction length, address, or duplicate"));
    }
    if (!knownOpcode(instruction.opcode)) {
      return Result<bool>::failure(irError(DiagnosticCode::IrUnsupportedInstruction, address,
                                           "decoded opcode has no emitter semantics"));
    }
    if (instruction.opcode == Opcode::IndirectCall ||
        instruction.opcode == Opcode::IndirectJmp) {
      return Result<bool>::failure(irError(
          DiagnosticCode::IrInvalidInstruction, address,
          "indirect control flow requires symbolic lifting"));
    }
    if (instruction.opcode == Opcode::Ret) {
      has_return = true;
      if (instruction.flow != FlowKind::Return || instruction.target ||
          !operandsMatch(instruction)) {
        return Result<bool>::failure(irError(DiagnosticCode::IrInvalidInstruction, address,
                                             "invalid RET instruction"));
      }
    } else if (instruction.opcode == Opcode::Int) {
      has_return = true;
      if (instruction.flow != FlowKind::Interrupt || instruction.target ||
          !operandsMatch(instruction)) {
        return Result<bool>::failure(irError(DiagnosticCode::IrInvalidInstruction, address,
                                             "invalid interrupt instruction"));
      }
    } else if (isFaultTerminator(instruction.opcode)) {
      has_return = true;
      if (instruction.flow != FlowKind::Fallthrough || instruction.target ||
          !operandsMatch(instruction)) {
        return Result<bool>::failure(irError(DiagnosticCode::IrInvalidInstruction, address,
                                             "invalid CLI or UD2 instruction"));
      }
    } else if (instruction.opcode == Opcode::Jmp ||
               instruction.opcode == Opcode::Call ||
               (instruction.opcode >= Opcode::JccO && instruction.opcode <= Opcode::JccG) ||
               instruction.opcode == Opcode::Loop || instruction.opcode == Opcode::Loope ||
               instruction.opcode == Opcode::Loopne || instruction.opcode == Opcode::Jrcxz) {
      const FlowKind expected = instruction.opcode == Opcode::Jmp
                                    ? FlowKind::DirectBranch
                                : instruction.opcode == Opcode::Call
                                    ? FlowKind::Call
                                    : FlowKind::ConditionalBranch;
      if (instruction.flow != expected || !instruction.target ||
          !instruction.operands.empty()) {
        return Result<bool>::failure(irError(DiagnosticCode::IrInvalidInstruction, address,
                                             "invalid direct control-flow instruction"));
      }
    } else if (instruction.flow != FlowKind::Fallthrough || instruction.target ||
               !operandsMatch(instruction)) {
      return Result<bool>::failure(irError(DiagnosticCode::IrInvalidInstruction, address,
                                           "instruction operands or flow are invalid"));
    }
  }
  for (auto it = by_address.begin(); it != by_address.end(); ++it) {
    auto next = std::next(it);
    if (next != by_address.end() &&
        next->first < it->first + it->second->length) {
      return Result<bool>::failure(irError(DiagnosticCode::IrInvalidInstruction,
                                           next->second->address,
                                           "reachable instructions overlap"));
    }
  }
  std::vector<std::uint64_t> pending{entry.value};
  std::map<std::uint64_t, bool> seen;
  while (!pending.empty()) {
    const auto address = pending.back();
    pending.pop_back();
    if (!seen.emplace(address, true).second) {
      continue;
    }
    const auto it = by_address.find(address);
    if (it == by_address.end()) {
      return Result<bool>::failure(irError(DiagnosticCode::IrNonContiguousInstruction,
                                           Va{address}, "branch or fallthrough target is missing"));
    }
    const auto& instruction = *it->second;
    if (instruction.target) {
      pending.push_back(instruction.target->value);
    }
    if (!isFaultTerminator(instruction.opcode) &&
        (instruction.flow == FlowKind::Fallthrough ||
         instruction.flow == FlowKind::ConditionalBranch ||
         instruction.flow == FlowKind::Call)) {
      pending.push_back(address + instruction.length);
    }
  }
  if (seen.size() != instructions.size()) {
    return Result<bool>::failure(irError(DiagnosticCode::IrInvalidInstruction, entry,
                                         "decoded graph contains unreachable instructions"));
  }
  if (!has_return) {
    return Result<bool>::failure(irError(DiagnosticCode::IrMissingReturn, entry,
                                         "reachable graph contains no RET, INT, CLI, or UD2"));
  }
  return Result<bool>::success(true);
}

// --- Semantics ------------------------------------------------------------

// RFLAGS status bit positions.
constexpr unsigned kCarryFlag = 0;
constexpr unsigned kParityFlag = 2;
constexpr unsigned kAdjustFlag = 4;
constexpr unsigned kZeroFlag = 6;
constexpr unsigned kSignFlag = 7;
constexpr unsigned kOverflowFlag = 11;
constexpr unsigned kDirectionFlag = 10;
constexpr std::uint64_t kStatusFlagMask =
    (1ULL << kCarryFlag) | (1ULL << kParityFlag) | (1ULL << kAdjustFlag) |
    (1ULL << kZeroFlag) | (1ULL << kSignFlag) | (1ULL << kOverflowFlag);

// New values (i1) for status flags; nullptr leaves a flag unchanged.
struct FlagUpdate {
  llvm::Value* cf = nullptr;
  llvm::Value* pf = nullptr;
  llvm::Value* af = nullptr;
  llvm::Value* zf = nullptr;
  llvm::Value* sf = nullptr;
  llvm::Value* of = nullptr;
};

struct AluOutcome {
  llvm::Value* result = nullptr;
  llvm::Value* carry = nullptr;
  llvm::Value* overflow = nullptr;
  llvm::Value* adjust = nullptr;
};

// Computes result, CF, OF, and AF for one flag-setting ALU operation at the
// operand width of `lhs`. `carry_in` is the incoming CF (i1), used by ADC/SBB.
AluOutcome emitAluOperation(llvm::IRBuilderBase& builder, Opcode opcode, llvm::Value* lhs,
                            llvm::Value* rhs, llvm::Value* carry_in) {
  llvm::Type* const type = lhs->getType();
  const unsigned bits = type->getIntegerBitWidth();
  llvm::Type* const wide_type = llvm::Type::getIntNTy(builder.getContext(), bits + 1);
  // x-x and x^x are zero with the same flags as 0-0 and 0^0; folding the
  // zeroing idiom keeps later path-sensitive comparisons on the value constant.
  // Narrow register reads truncate the same full register separately.
  const auto* lhs_trunc = llvm::dyn_cast<llvm::TruncInst>(lhs);
  const auto* rhs_trunc = llvm::dyn_cast<llvm::TruncInst>(rhs);
  const bool same_value = lhs == rhs || (lhs_trunc != nullptr && rhs_trunc != nullptr &&
                                         lhs_trunc->getOperand(0) == rhs_trunc->getOperand(0));
  if (same_value &&
      (opcode == Opcode::Xor || opcode == Opcode::Sub || opcode == Opcode::Cmp)) {
    lhs = llvm::ConstantInt::get(type, 0);
    rhs = lhs;
  }
  llvm::Value* const zero_bit = builder.getFalse();
  const auto signBitSet = [&](llvm::Value* value, const char* name) {
    return builder.CreateICmpSLT(value, llvm::ConstantInt::get(type, 0), name);
  };
  const auto adjustFrom = [&](llvm::Value* result) {
    llvm::Value* const mixed = builder.CreateXor(builder.CreateXor(lhs, rhs), result);
    return builder.CreateICmpNE(
        builder.CreateAnd(mixed, llvm::ConstantInt::get(type, 0x10)),
        llvm::ConstantInt::get(type, 0), "af");
  };

  AluOutcome outcome;
  switch (opcode) {
  case Opcode::Add:
  case Opcode::Adc: {
    llvm::Value* const carry = opcode == Opcode::Adc ? carry_in : zero_bit;
    llvm::Value* const wide = builder.CreateAdd(
        builder.CreateAdd(builder.CreateZExt(lhs, wide_type), builder.CreateZExt(rhs, wide_type)),
        builder.CreateZExt(carry, wide_type), "sum.wide");
    outcome.result = builder.CreateTrunc(wide, type, "sum");
    outcome.carry = builder.CreateTrunc(builder.CreateLShr(wide, bits), builder.getInt1Ty(), "cf");
    // Signed overflow: both inputs share a sign that differs from the result.
    outcome.overflow = signBitSet(
        builder.CreateAnd(builder.CreateXor(lhs, outcome.result),
                          builder.CreateXor(rhs, outcome.result)),
        "of");
    outcome.adjust = adjustFrom(outcome.result);
    return outcome;
  }
  case Opcode::Sub:
  case Opcode::Sbb:
  case Opcode::Cmp: {
    llvm::Value* const borrow = opcode == Opcode::Sbb ? carry_in : zero_bit;
    llvm::Value* const subtrahend = builder.CreateAdd(builder.CreateZExt(rhs, wide_type),
                                                      builder.CreateZExt(borrow, wide_type));
    outcome.result =
        builder.CreateSub(builder.CreateSub(lhs, rhs), builder.CreateZExt(borrow, type), "diff");
    outcome.carry =
        builder.CreateICmpULT(builder.CreateZExt(lhs, wide_type), subtrahend, "cf");
    // Signed overflow: operand signs differ and the result sign differs from lhs.
    outcome.overflow = signBitSet(
        builder.CreateAnd(builder.CreateXor(lhs, rhs), builder.CreateXor(lhs, outcome.result)),
        "of");
    outcome.adjust = adjustFrom(outcome.result);
    return outcome;
  }
  case Opcode::And:
  case Opcode::Test:
    outcome.result = builder.CreateAnd(lhs, rhs, "and");
    break;
  case Opcode::Or:
    outcome.result = builder.CreateOr(lhs, rhs, "or");
    break;
  case Opcode::Xor:
    outcome.result = builder.CreateXor(lhs, rhs, "xor");
    break;
  default:
    llvm_unreachable("emitAluOperation called with a non-ALU opcode");
  }
  // Logical operations clear CF and OF. AF is architecturally undefined; the
  // ABI defines it as cleared.
  outcome.carry = zero_bit;
  outcome.overflow = zero_bit;
  outcome.adjust = zero_bit;
  return outcome;
}

// Emits one lifted function over GuestCpuStateV1 and GuestMemoryV1.
// Registers and RFLAGS are loaded on first use, kept in SSA values, and stored
// back at each exit. Every fallible instruction branches to an exit block that
// stores the state as it was before that instruction.
class StateLifter {
public:
  StateLifter(llvm::LLVMContext& context, llvm::Module& module, const LiftOptions& options)
      : module_(module),
        builder_(context, llvm::ConstantFolder{}, llvm::IRBuilderCallbackInserter(
            [this](llvm::Instruction* instruction) {
              if (guest_ != nullptr) {
                guest_log_.emplace_back(instruction, guest_);
              }
            })),
        guest_kind_(context.getMDKindID("mergen.guest")), options_(options),
        hints_(options.recover_dispatch) {
    llvm::PointerType* const pointer = llvm::PointerType::getUnqual(context);
    llvm::FunctionType* const function_type =
        llvm::FunctionType::get(builder_.getInt32Ty(), {pointer, pointer}, false);
    function_ = llvm::Function::Create(function_type, llvm::Function::ExternalLinkage,
                                       "lifted", module);
    state_ = function_->getArg(0);
    state_->setName("state");
    memory_ = function_->getArg(1);
    memory_->setName("memory");
    builder_.SetInsertPoint(llvm::BasicBlock::Create(context, "entry", function_));
    state_base_ = state_;
    // ADR 0014: flat memory or restricted live outputs lift over a private,
    // non-escaping copy so SROA promotes registers across blocks; exits then
    // publish only the live fields.
    if (options_.memory == MemoryModel::Flat || !options_.live.all()) {
      state_base_ = builder_.CreateAlloca(
          llvm::ArrayType::get(builder_.getInt8Ty(), sizeof(GuestCpuStateV1)), nullptr,
          "state.local");
      llvm::cast<llvm::AllocaInst>(state_base_)->setAlignment(llvm::Align(16));
      builder_.CreateMemCpy(state_base_, llvm::Align(16), state_, llvm::Align(8),
                            sizeof(GuestCpuStateV1));
    }
    module_.getOrInsertNamedMetadata("mergen.options")->addOperand(llvm::MDNode::get(
        context, {llvm::ConstantAsMetadata::get(builder_.getInt8(static_cast<unsigned>(options.mode))),
                  llvm::ConstantAsMetadata::get(builder_.getInt8(static_cast<unsigned>(options.memory))),
                  llvm::ConstantAsMetadata::get(builder_.getInt16(options.live.gprs)),
                  llvm::ConstantAsMetadata::get(builder_.getInt1(options.live.rip)),
                  llvm::ConstantAsMetadata::get(builder_.getInt1(options.live.rflags)),
                  llvm::ConstantAsMetadata::get(builder_.getInt1(options.live.xmm)),
                  llvm::ConstantAsMetadata::get(builder_.getInt1(options.live.mxcsr)),
                  llvm::ConstantAsMetadata::get(builder_.getInt1(options.host_calls)),
                  llvm::ConstantAsMetadata::get(builder_.getInt1(options.recover_dispatch))}));
    if (!options.dispatch_targets.empty()) {
      auto* profile = module_.getOrInsertNamedMetadata("mergen.dispatch_targets");
      for (const auto& [source, targets] : options.dispatch_targets) {
        for (Va target : targets) {
          profile->addOperand(llvm::MDNode::get(context,
              {llvm::ConstantAsMetadata::get(builder_.getInt64(source.value)),
               llvm::ConstantAsMetadata::get(builder_.getInt64(target.value))}));
        }
      }
    }
  }

  class GuestScope {
  public:
    GuestScope(StateLifter& lifter, llvm::MDNode* guest)
        : lifter_(lifter), previous_(lifter.guest_) {
      lifter_.guest_ = guest;
    }
    ~GuestScope() { lifter_.guest_ = previous_; }
    GuestScope(const GuestScope&) = delete;
    GuestScope& operator=(const GuestScope&) = delete;

  private:
    StateLifter& lifter_;
    llvm::MDNode* previous_;
  };

  [[nodiscard]] GuestScope guest(const DecodedInstruction& instruction) {
    auto [found, inserted] = guests_.try_emplace(instruction.address.value, nullptr);
    if (inserted) {
      found->second = llvm::MDNode::get(builder_.getContext(),
          {llvm::ConstantAsMetadata::get(builder_.getInt64(instruction.address.value)),
           llvm::ConstantAsMetadata::get(builder_.getInt8(instruction.length)),
           llvm::ConstantAsMetadata::get(builder_.getInt8(static_cast<unsigned>(instruction.flow)))});
      module_.getOrInsertNamedMetadata("mergen.instructions")->addOperand(found->second);
    }
    return GuestScope(*this, found->second);
  }

  void event(const char* kind, RecoveryEvidence evidence,
             std::optional<Va> target = std::nullopt,
             std::optional<LiftExitCode> exit = std::nullopt,
             llvm::Instruction* routing = nullptr) {
    if (guest_ == nullptr) {
      return;
    }
    llvm::LLVMContext& context = builder_.getContext();
    llvm::MDNode* const record = llvm::MDNode::get(context,
        {guest_->getOperand(0).get(), llvm::MDString::get(context, kind),
         llvm::ConstantAsMetadata::get(builder_.getInt8(static_cast<unsigned>(evidence))),
         llvm::ConstantAsMetadata::get(builder_.getInt1(target.has_value())),
         llvm::ConstantAsMetadata::get(builder_.getInt64(target ? target->value : 0)),
         llvm::ConstantAsMetadata::get(builder_.getInt1(exit.has_value())),
         llvm::ConstantAsMetadata::get(builder_.getInt32(exit ? static_cast<unsigned>(*exit) : 0))});
    // Exit events belong to their actual terminator: late witness activation
    // can replace a pending RET with routing, and must remove that old event.
    llvm::Instruction* const terminator =
        routing != nullptr ? routing : builder_.GetInsertBlock()->getTerminator();
    if (terminator != nullptr) {
      pending_events_[terminator].push_back(record);
    } else {
      module_.getOrInsertNamedMetadata("mergen.events")->addOperand(record);
    }
  }

  void erasePendingExit(llvm::BasicBlock* block) {
    llvm::Instruction* const exit = block->getTerminator();
    pending_events_.erase(exit);
    // guest_log_ still points at it, so it is freed only after publication.
    exit->removeFromParent();
    retired_.emplace_back(exit);
  }

  // Finalizes metadata and publishes private live state through one epilogue.
  // Host-record lifts only need metadata finalization.
  void publishLiveState() {
    GuestScope auxiliary(*this, nullptr);
    for (const auto& [instruction, guest] : guest_log_) {
      instruction->setMetadata(guest_kind_, guest);
    }
    guest_log_.clear();
    // In creation order, so a source that is itself a copy is already tagged.
    for (const auto& [copy, source] : guest_copies_) {
      copy->setMetadata(guest_kind_, source->getMetadata(guest_kind_));
    }
    guest_copies_.clear();
    retired_.clear();
    // Materialize each tuple once after all routing arms and late activations.
    for (const auto& [terminator, records] : pending_events_) {
      terminator->setMetadata(
          "mergen.recovery", llvm::MDNode::get(builder_.getContext(), records));
    }
    pending_events_.clear();
    if (state_base_ == state_) {
      return;
    }
    std::vector<llvm::ReturnInst*> exits;
    for (llvm::BasicBlock& block : *function_) {
      if (auto* exit = llvm::dyn_cast<llvm::ReturnInst>(block.getTerminator())) {
        exits.push_back(exit);
      }
    }
    if (exits.empty()) {
      return;
    }
    llvm::ReturnInst* publication = exits.front();
    if (exits.size() > 1) {
      llvm::BasicBlock* const epilogue =
          llvm::BasicBlock::Create(builder_.getContext(), "state.publish", function_);
      builder_.SetInsertPoint(epilogue);
      llvm::PHINode* const code =
          builder_.CreatePHI(builder_.getInt32Ty(), exits.size(), "exit.code");
      publication = builder_.CreateRet(code);
      for (llvm::ReturnInst* exit : exits) {
        code->addIncoming(exit->getReturnValue(), exit->getParent());
        builder_.SetInsertPoint(exit);
        llvm::BranchInst* const branch = builder_.CreateBr(epilogue);
        branch->setMetadata("mergen.recovery", exit->getMetadata("mergen.recovery"));
        exit->eraseFromParent();
      }
    }
    // Incoming edges already committed complete internal state. SROA can
    // select those values with PHIs without duplicating host-record stores.
    builder_.SetInsertPoint(publication);
    const LiveOutputs& live = options_.live;
    const auto copy = [&](std::size_t offset, llvm::Type* type, llvm::Align align) {
      llvm::Value* const value = builder_.CreateAlignedLoad(
          type, offsetPointer(state_base_, offset, "live.from"), align);
      builder_.CreateAlignedStore(value, offsetPointer(state_, offset, "live.to"), align);
    };
    for (std::size_t index = 0; index < 16; ++index) {
      if ((live.gprs >> index) & 1u) {
        copy(index * sizeof(std::uint64_t), builder_.getInt64Ty(), llvm::Align(8));
      }
    }
    if (live.rip) {
      copy(offsetof(GuestCpuStateV1, rip), builder_.getInt64Ty(), llvm::Align(8));
    }
    if (live.rflags) {
      copy(offsetof(GuestCpuStateV1, rflags), builder_.getInt64Ty(), llvm::Align(8));
    }
    if (live.xmm) {
      for (std::size_t index = 0; index < 16; ++index) {
        copy(offsetof(GuestCpuStateV1, xmm) + index * 16, builder_.getIntNTy(128),
             llvm::Align(1));
      }
    }
    if (live.mxcsr) {
      copy(offsetof(GuestCpuStateV1, mxcsr), builder_.getInt32Ty(), llvm::Align(4));
    }
  }

  void lift(const DecodedInstruction& instruction);
  void setExpansionBudget(LiftLimits limits, std::uint64_t& instructions,
                          std::uint64_t& bytes) {
    expansion_limits_ = limits;
    expansion_instructions_ = &instructions;
    expansion_bytes_ = &bytes;
  }
  void finish(Va return_address);
  void finishInterrupt(Va address);
  void enter(llvm::BasicBlock* block, bool first);
  void branch(llvm::BasicBlock* target, Va address);
  llvm::Value* branchPredicate(const DecodedInstruction& instruction);
  void branchIf(llvm::BasicBlock* taken, llvm::BasicBlock* fallthrough,
                const DecodedInstruction& instruction);
  llvm::BasicBlock* makeBlock(Va address);
  void prepareCalls();
  void pushCall(const DecodedInstruction& instruction, bool track_shadow = true);
  struct ReturnDispatch;
  void returnFromCall(const DecodedInstruction& instruction,
                      const std::map<std::uint64_t, llvm::BasicBlock*>& continuations,
                      ReturnDispatch* advisory);
  void returnToAncestor(const DecodedInstruction& instruction, Va continuation,
                        std::uint32_t call_depth, llvm::BasicBlock* target);
  void indirectHandoff(const DecodedInstruction& instruction, llvm::Value* target);
  void hostCall(const DecodedInstruction& instruction, llvm::Value* target,
                HintStep* preferred_push);
  llvm::Value* hostReturn();
  llvm::Value* invokeHost(LiftExitCode pending_exit, llvm::Value* target = nullptr);

  // Runtime headers reload committed state, retaining only key-certified literals.
  struct MemoryFact {
    llvm::Value* base = nullptr;
    std::uint64_t offset = 0;
    unsigned size = 0;
    llvm::Value* value = nullptr;
  };
  struct Snapshot {
    std::array<llvm::Value*, registerNames.size()> registers{};
    std::array<bool, registerNames.size()> dirty{};
    std::array<llvm::Value*, 16> xmm{};
    std::array<bool, 16> xmm_dirty{};
    llvm::Value* rflags = nullptr;
    bool rflags_dirty = false;
    llvm::Value* mxcsr = nullptr;
    bool mxcsr_dirty = false;
    std::vector<MemoryFact> memory_facts;
    // Forgotten writes still block image expectations outside the specific
    // Static runtime-join exception below.
    bool image_memory_unknown = false;
    // Only a runtime join may retain Static's immutable-image contract.
    // Canonical recovery entries and completed host calls do not certify it.
    bool static_image_after_join = false;
  };
  struct ReturnDispatch {
    llvm::Value* target = nullptr;
    llvm::BasicBlock* pending = nullptr;
    Snapshot source;
  };
  void finishReturnTarget(llvm::Value* target) {
    storeState(current_, target);
    builder_.CreateRet(builder_.getInt32(
        static_cast<std::uint32_t>(LiftExitCode::ReturnTargetPending)));
    event("handoff", RecoveryEvidence::Unknown, std::nullopt,
          LiftExitCode::ReturnTargetPending);
  }
  void unwindReturn(std::uint32_t depth) {
    builder_.CreateAlignedStore(builder_.getInt32(depth), call_depth_, llvm::Align(4));
  }
  llvm::BasicBlock* contextEntry(llvm::BasicBlock* body, std::size_t context) {
    if (call_context_ == nullptr) {
      llvm::BasicBlock& entry = function_->getEntryBlock();
      llvm::IRBuilder<> allocation(&entry, entry.begin());
      call_context_ = allocation.CreateAlloca(allocation.getInt64Ty(), nullptr,
                                              "call.context");
    }
    llvm::BasicBlock* const block =
        llvm::BasicBlock::Create(builder_.getContext(), "context.entry", function_);
    llvm::IRBuilder<> entry(block);
    entry.CreateAlignedStore(entry.getInt64(context), call_context_, llvm::Align(8));
    entry.CreateBr(body);
    return block;
  }
  llvm::SwitchInst* contextExit() {
    llvm::BasicBlock* const invalid =
        llvm::BasicBlock::Create(builder_.getContext(), "context.invalid", function_);
    llvm::IRBuilder<> unreachable(invalid);
    // Every private ordinal write registers its context-specific epilogue.
    // Neither guest inputs nor callback architectural frames can alter it.
    unreachable.CreateUnreachable();
    return builder_.CreateSwitch(
        builder_.CreateAlignedLoad(builder_.getInt64Ty(), call_context_, llvm::Align(8)),
        invalid);
  }
  void finishCallDepth(Va address) {
    storeState(current_, builder_.getInt64(address.value));
    builder_.CreateRet(builder_.getInt32(
        static_cast<std::uint32_t>(LiftExitCode::CallDepthExceeded)));
  }
  static constexpr unsigned max_call_depth = 1024;
  [[nodiscard]] Snapshot snapshot() const { return current_; }
  [[nodiscard]] bool canRetainStaticImage() const {
    return !current_.image_memory_unknown || current_.static_image_after_join;
  }
  using ConcreteRegisters =
      std::array<llvm::ConstantInt*, registerNames.size()>;
  [[nodiscard]] ConcreteRegisters concreteRegisters() const {
    ConcreteRegisters result{};
    for (std::size_t index = 0; index < result.size(); ++index) {
      result[index] = llvm::dyn_cast_or_null<llvm::ConstantInt>(current_.registers[index]);
    }
    return result;
  }
  using StackBindings = std::vector<std::pair<std::uint64_t, std::uint8_t>>;
  struct HeaderBindings {
    std::array<std::optional<std::uint64_t>, registerNames.size()> registers{};
    StackBindings stack;
    auto operator<=>(const HeaderBindings&) const = default;
  };
  [[nodiscard]] std::optional<HeaderBindings> headerBindings(std::uint64_t rsp_delta = 0) {
    HeaderBindings result;
    const auto registers = concreteRegisters();
    for (std::size_t index = 0; index < registers.size(); ++index) {
      if (registers[index] != nullptr) {
        result.registers[index] = registers[index]->getZExtValue();
      }
    }
    constexpr std::size_t rsp_index = static_cast<std::size_t>(Gpr::Rsp);
    if (result.registers[rsp_index]) {
      *result.registers[rsp_index] += rsp_delta;
    }
    if (options_.recover_dispatch) {
      // Recovery stack history stays witness-only across a join. Including
      // it in the key would version bodies by facts they must not assume.
      return result;
    }
    // Absolute addresses do not certify a stack region. No reload or guest
    // transaction is emitted while examining an incoming edge.
    llvm::Value* const rsp = current_.registers[rsp_index];
    if (rsp == nullptr) {
      return result;
    }
    const auto [base, offset] = canonicalAddress(rsp);
    if (base == nullptr) {
      return result;
    }
    std::map<std::uint64_t, std::uint8_t> bytes;
    for (const MemoryFact& fact : current_.memory_facts) {
      const auto* literal = llvm::dyn_cast_or_null<llvm::ConstantInt>(fact.value);
      if (fact.base != base || literal == nullptr) {
        continue;
      }
      for (unsigned index = 0; index < fact.size; ++index) {
        bytes.emplace(fact.offset + index - offset - rsp_delta,
                      static_cast<std::uint8_t>(
                          literal->getValue().extractBitsAsZExtValue(8, index * 8)));
        if (bytes.size() > 64) {
          return std::nullopt;
        }
      }
    }
    result.stack.assign(bytes.begin(), bytes.end());
    return result;
  }
  void seedHeaderStack(const StackBindings& bindings) {
    if (bindings.empty()) {
      return;
    }
    const auto [base, offset] = canonicalAddress(read64(Gpr::Rsp));
    for (const auto& [relative, value] : bindings) {
      // Certified facts are not guest stores or advisory store observations.
      current_.memory_facts.push_back({base, offset + relative, 1, builder_.getInt8(value)});
    }
  }
  [[nodiscard]] llvm::BasicBlock* currentBlock() const {
    return builder_.GetInsertBlock();
  }
  void clearMemoryFacts() { current_.memory_facts.clear(); }
  [[nodiscard]] Snapshot linearContinuation() {
    if (options_.mode != LiftMode::Static) {
      clearMemoryFacts();
    }
    current_.image_memory_unknown = true;
    return std::move(current_);
  }
  [[nodiscard]] DispatchHints::State hintSnapshot() const { return hints_.snapshot(); }
  [[nodiscard]] std::size_t hintLoopSeed() { return hints_.loopSeed(); }
  [[nodiscard]] std::size_t hintContext() { return hints_.context(); }
  [[nodiscard]] DispatchHints::State loopHint(std::size_t seed,
                                            const PeImage& image) const {
    return hints_.countedLoop(seed, image);
  }
  void captureHintStep(HintStep* step) {
    if (!options_.dispatch_targets.empty()) {
      step = nullptr;
    }
    hints_.capture(step);
    if (step != nullptr) {
      for (unsigned index = 0; index < current_.registers.size(); ++index) {
        hints_.bind(current_.registers[index], index);
      }
      hints_.bindFlags(current_.rflags);
    }
  }
  [[nodiscard]] DispatchHints::State replayHintStep(const HintStep& step,
                                                   DispatchHints::State state,
                                                   const PeImage& image,
                                                   const HintStep* prefix = nullptr,
                                                   bool retain_annotations = false) {
    return hints_.replay(step, std::move(state), image, prefix, retain_annotations);
  }
  [[nodiscard]] DispatchHints::State replayHostHint(const HintStep& step,
                                                   DispatchHints::State state,
                                                   const PeImage& image) {
    return hints_.replayHostPush(step, std::move(state), image);
  }
  [[nodiscard]] DispatchHints::State replayHostReturnHint(
      DispatchHints::State state, const PeImage& image) {
    return hints_.replayHostReturn(std::move(state), image);
  }
  [[nodiscard]] std::vector<Va> hintReturnCandidates(
      const PeImage& image, std::uint64_t offset = 0) const {
    return hints_.returnCandidates(image, offset);
  }
  [[nodiscard]] std::optional<bool> hintPredicate(llvm::Value* value) {
    return hints_.predicate(value);
  }
  llvm::SwitchInst* dispatchSwitch(llvm::Value* target, llvm::BasicBlock* fallback) {
    return builder_.CreateSwitch(target, fallback);
  }
  bool hasHintReturnCandidate(const PeImage& image) {
    return hints_.hasReturnCandidate(image);
  }
  void resume(llvm::BasicBlock* block, const Snapshot& state) {
    always_faults_ = false;
    builder_.SetInsertPoint(block);
    current_ = state;
    before_ = state;
    constraints_ = {};
    if (options_.recover_dispatch) {
      for (unsigned index = 0; index < current_.registers.size(); ++index) {
        hints_.bind(current_.registers[index], index);
      }
    }
  }
  void resume(llvm::BasicBlock* block, const Snapshot& state,
              DispatchHints::State hints) {
    hints_.resume(std::move(hints));
    resume(block, state);
  }
  void setConstraints(PathConstraints constraints) { constraints_ = constraints; }
  [[nodiscard]] bool tableTarget(const llvm::Value* target, unsigned depth = 0) const {
    if (depth > 12 || llvm::isa_and_nonnull<llvm::ConstantInt>(target)) {
      return false;
    }
    if (bounded_image_values_.contains(target)) {
      return true;
    }
    const auto* instruction = llvm::dyn_cast_or_null<llvm::Instruction>(target);
    if (instruction == nullptr) {
      return false;
    }
    for (const llvm::Use& operand : instruction->operands()) {
      if (operand->getType()->isIntegerTy() && tableTarget(operand.get(), depth + 1)) {
        return true;
      }
    }
    return false;
  }
  [[nodiscard]] std::vector<Va> advisoryTargets(llvm::Value* target,
                                               const PeImage& image) {
    return hints_.candidates(target, image);
  }
  void speculateFrom(const PeImage& image) {
    speculative_image_ = &image;
    track_memory_facts_ = true;
  }
  llvm::Value* indirectTarget(const DecodedInstruction& instruction) {
    instruction_ = &instruction;
    before_ = current_;
    if (const auto* reg = std::get_if<RegisterOperand>(&instruction.operands[0])) {
      return read(*reg);
    }
    if (const auto* memory = std::get_if<MemoryOperand>(&instruction.operands[0])) {
      return load(address(*memory), memory->width);
    }
    return nullptr;
  }
  // Capture before the first visit, while the entry state still dominates
  // every specialized path. Reloaded/generic snapshots cannot match this SSA.
  void captureEntryStack() { entry_rsp_ = read64(Gpr::Rsp); }
  bool atEntryStack() {
    return entry_rsp_ != nullptr &&
           canonicalAddress(read64(Gpr::Rsp)) ==
               std::pair<llvm::Value*, std::uint64_t>{entry_rsp_, 0};
  }

  void seedPushedCallReturn(std::uint64_t continuation) {
    recordMemory(read64(Gpr::Rsp), sizeof(std::uint64_t),
                 builder_.getInt64(continuation));
  }

  [[nodiscard]] bool usedImageBytes() const noexcept { return used_image_bytes_; }

  // The exact tracked qword at [RSP], constant or not, or nullptr.
  llvm::Value* trackedStackReturn() {
    const auto [base, offset] = canonicalAddress(read64(Gpr::Rsp));
    for (auto fact = current_.memory_facts.rbegin();
         fact != current_.memory_facts.rend(); ++fact) {
      if (fact->base != base ||
          !overlaps(fact->offset, fact->size, offset, sizeof(std::uint64_t))) {
        continue;
      }
      if (fact->offset != offset || fact->size != sizeof(std::uint64_t)) {
        return nullptr;
      }
      return fact->value;
    }
    return nullptr;
  }

  llvm::Value* popTrackedStackReturn(const DecodedInstruction& instruction) {
    instruction_ = &instruction;
    before_ = current_;
    llvm::Value* const old_rsp = read64(Gpr::Rsp);
    llvm::Value* const target = load(old_rsp, RegisterWidth::Bits64);
    write(RegisterOperand{Gpr::Rsp, RegisterWidth::Bits64},
          builder_.CreateAdd(old_rsp, builder_.getInt64(returnPopBytes(instruction)),
                             "rsp.ret"));
    return target;
  }
  void unreachable() { builder_.CreateUnreachable(); }
  // The last lifted instruction faults on every execution of this path.
  [[nodiscard]] bool alwaysFaults() const { return always_faults_; }
  // Image ranges this lift writes at constant addresses.
  [[nodiscard]] const std::vector<std::pair<std::uint64_t, unsigned>>& absoluteWrites() const {
    return absolute_writes_;
  }
  llvm::Value* equals(llvm::Value* value, Va constant) {
    auto* const integer_type = llvm::cast<llvm::IntegerType>(value->getType());
    return builder_.CreateICmpEQ(
        value, llvm::ConstantInt::get(integer_type, constant.value));
  }
  void branchOn(llvm::Value* predicate, llvm::BasicBlock* taken,
                llvm::BasicBlock* other, Va address) {
    storeState(current_, builder_.getInt64(address.value));
    builder_.CreateCondBr(predicate, taken, other);
  }

private:
  llvm::Type* intType(unsigned bits) { return builder_.getIntNTy(bits); }
  llvm::Type* typeOf(RegisterWidth width) {
    return intType(static_cast<unsigned>(width));
  }

  llvm::Value* pureIntrinsic(llvm::Intrinsic::ID id,
                             llvm::ArrayRef<llvm::Value*> arguments,
                             const llvm::Twine& name = "") {
    const auto* first = llvm::dyn_cast<llvm::ConstantInt>(arguments[0]);
    const auto* second = arguments.size() == 3
                             ? llvm::dyn_cast<llvm::ConstantInt>(arguments[1]) : nullptr;
    const auto* amount = arguments.size() == 3
                             ? llvm::dyn_cast<llvm::ConstantInt>(arguments[2]) : nullptr;
    if (first != nullptr &&
        (arguments.size() == 1 || (second != nullptr && amount != nullptr))) {
      if (auto folded = evaluatePureIntrinsic(
              id, first->getValue(), second != nullptr ? &second->getValue() : nullptr,
              amount != nullptr ? &amount->getValue() : nullptr)) {
        return llvm::ConstantInt::get(arguments[0]->getType(), *folded);
      }
    }
    return builder_.CreateIntrinsic(id, {arguments[0]->getType()}, arguments, nullptr, name);
  }

  llvm::Value* offsetPointer(llvm::Value* base, std::size_t offset, const char* name) {
    return builder_.CreateGEP(builder_.getInt8Ty(), base, builder_.getInt64(offset), name);
  }
  llvm::Value* stateAddress(std::size_t offset, const char* name) {
    return offsetPointer(state_base_, offset, name);
  }

  llvm::Value* read64(Gpr reg) {
    const auto index = static_cast<std::size_t>(reg);
    if (current_.registers[index] == nullptr) {
      current_.registers[index] = builder_.CreateAlignedLoad(
          builder_.getInt64Ty(), stateAddress(index * sizeof(std::uint64_t), registerNames[index]),
          llvm::Align(8), registerNames[index]);
      hints_.bind(current_.registers[index], static_cast<unsigned>(index));
    }
    return current_.registers[index];
  }
  llvm::Value* readXmm(const VectorOperand& operand) {
    const auto index = static_cast<std::size_t>(operand.index);
    if (current_.xmm[index] == nullptr) {
      current_.xmm[index] = builder_.CreateAlignedLoad(
          builder_.getIntNTy(128),
          stateAddress(offsetof(GuestCpuStateV1, xmm) + index * 16, "xmm.ptr"),
          llvm::Align(1), "xmm");
    }
    return current_.xmm[index];
  }

  void writeXmm(const VectorOperand& operand, llvm::Value* value) {
    const auto index = static_cast<std::size_t>(operand.index);
    current_.xmm[index] = value;
    current_.xmm_dirty[index] = true;
  }


  llvm::Value* read(const RegisterOperand& operand) {
    llvm::Value* value = read64(operand.reg);
    if (operand.width == RegisterWidth::Bits64) {
      return value;
    }
    const unsigned shift = operand.high_byte ? 8 : 0;
    if (llvm::Value* const known =
            knownField(value, shift, static_cast<unsigned>(operand.width))) {
      hints_.readField(known, static_cast<unsigned>(operand.reg),
                       static_cast<unsigned>(operand.width), shift);
      return known;
    }
    if (operand.high_byte) {
      value = builder_.CreateLShr(value, 8, "read.high8");
    }
    llvm::Value* const result = builder_.CreateTrunc(value, typeOf(operand.width));
    hints_.readField(result, static_cast<unsigned>(operand.reg),
                     static_cast<unsigned>(operand.width), shift);
    return result;
  }

  // 32-bit writes zero-extend. Byte and word writes preserve all unaffected
  // bits of the containing 64-bit register.
  void write(const RegisterOperand& operand, llvm::Value* value) {
    const auto index = static_cast<std::size_t>(operand.reg);
    if (operand.width == RegisterWidth::Bits64) {
      current_.registers[index] = value;
    } else if (operand.width == RegisterWidth::Bits32) {
      current_.registers[index] =
          builder_.CreateZExt(value, builder_.getInt64Ty(), "write32");
    } else {
      const unsigned shift = operand.high_byte ? 8 : 0;
      const unsigned bits = static_cast<unsigned>(operand.width);
      const std::uint64_t field_mask = ((1ULL << bits) - 1) << shift;
      llvm::Value* inserted = builder_.CreateZExt(value, builder_.getInt64Ty());
      if (shift != 0) {
        inserted = builder_.CreateShl(inserted, shift);
      }
      current_.registers[index] = builder_.CreateOr(
          builder_.CreateAnd(read64(operand.reg), builder_.getInt64(~field_mask)),
          inserted, "write.partial");
    }
    current_.dirty[index] = true;
    hints_.write(current_.registers[index], static_cast<unsigned>(index), value,
                 static_cast<unsigned>(operand.width), operand.high_byte ? 8 : 0);
  }

  // Writes only when `condition` is true. A false 32-bit write must preserve
  // the full register rather than applying normal zero-extension.
  void writeConditionally(const RegisterOperand& operand, llvm::Value* value,
                          llvm::Value* condition) {
    llvm::Value* const old_full = read64(operand.reg);
    write(operand, value);
    const auto index = static_cast<std::size_t>(operand.reg);
    current_.registers[index] = builder_.CreateSelect(
        condition, current_.registers[index], old_full, "write.conditional");
    hints_.write(current_.registers[index], static_cast<unsigned>(index));
  }

  void writeOperandConditionally(const Operand& operand, llvm::Value* value,
                                 llvm::Value* condition) {
    if (const auto* reg = std::get_if<RegisterOperand>(&operand)) {
      writeConditionally(*reg, value, condition);
      return;
    }
    if (const auto* constant = llvm::dyn_cast<llvm::ConstantInt>(condition)) {
      if (!constant->isZero()) {
        writeOperand(operand, value);
      }
      return;
    }
    llvm::Value* const location = address(std::get<MemoryOperand>(operand));
    auto original_facts = std::move(current_.memory_facts);
    llvm::LLVMContext& context = builder_.getContext();
    llvm::BasicBlock* const write_block =
        llvm::BasicBlock::Create(context, "write.taken", function_);
    llvm::BasicBlock* const done =
        llvm::BasicBlock::Create(context, "write.done", function_);
    builder_.CreateCondBr(condition, write_block, done);
    builder_.SetInsertPoint(write_block);
    hints_.guard(condition);
    store(location, value);
    hints_.unguard();
    builder_.CreateBr(done);
    builder_.SetInsertPoint(done);
    // Taken-path byte slices need not dominate the merge. Invalidate the
    // written range from the original, dominating facts instead.
    current_.memory_facts = std::move(original_facts);
    forgetMemory(location, value->getType()->getIntegerBitWidth() / 8);
  }

  llvm::Value* readGsBase() {
    if (gs_base_ == nullptr) {
      // The immutable input must dominate every path, not just the first
      // path that encounters a GS access. Emit it only when GS is used.
      llvm::IRBuilder<> entry_builder(&function_->getEntryBlock());
      if (llvm::Instruction* terminator = function_->getEntryBlock().getTerminator()) {
        entry_builder.SetInsertPoint(terminator);
      }
      llvm::Value* pointer = entry_builder.CreateGEP(
          entry_builder.getInt8Ty(), state_base_,
          entry_builder.getInt64(offsetof(GuestCpuStateV1, gs_base)), "gs.base.address");
      gs_base_ = entry_builder.CreateAlignedLoad(
          entry_builder.getInt64Ty(), pointer, llvm::Align(8), "gs.base");
    }
    return gs_base_;
  }

  // Effective address of `memory` (modulo 2^64).
  llvm::Value* address(const MemoryOperand& memory) {
    if (memory.rip_relative) {
      return builder_.getInt64(instruction_->address.value + instruction_->length +
                               static_cast<std::uint64_t>(memory.displacement));
    }
    llvm::Value* result = builder_.getInt64(static_cast<std::uint64_t>(memory.displacement));
    if (memory.base) {
      result = builder_.CreateAdd(read64(*memory.base), result);
    }
    if (memory.index) {
      result = builder_.CreateAdd(
          result, builder_.CreateMul(read64(*memory.index), builder_.getInt64(memory.scale)));
    }
    if (memory.gs_relative) {
      result = builder_.CreateAdd(readGsBase(), result, "gs.address");
    }
    return result;
  }
  struct AffineAddress {
    llvm::Value* root;
    bool negative;
    std::uint64_t offset;
  };

  // Normalize each distinct SSA node once. An explicit postorder stack handles
  // long widened stack-arithmetic spines without recursive depth limits, while
  // memoization keeps independently emitted AND/OR identities linear in size.
  std::optional<AffineAddress> affineAddress(llvm::Value* value) {
    if (const auto found = affine_addresses_.find(value);
        found != affine_addresses_.end()) {
      return found->second;
    }
    enum class Operation { Opaque, Constant, Forward, Add, Sub, Not, Identity };
    struct Work {
      llvm::Value* value;
      Operation operation = Operation::Opaque;
      llvm::Value* input = nullptr;
      llvm::Value* other = nullptr;
      std::uint64_t amount = 0;
    };
    const auto describe = [](llvm::Value* node) {
      Work result{node};
      if (!node->getType()->isIntegerTy() ||
          node->getType()->getIntegerBitWidth() < 64) {
        return result;
      }
      if (const auto* constant = llvm::dyn_cast<llvm::ConstantInt>(node)) {
        result.operation = Operation::Constant;
        result.amount = constant->getValue().zextOrTrunc(64).getZExtValue();
        return result;
      }
      if (const auto* truncation = llvm::dyn_cast<llvm::TruncInst>(node)) {
        if (truncation->getDestTy()->isIntegerTy(64)) {
          result.operation = Operation::Forward;
          result.input = truncation->getOperand(0);
        }
        return result;
      }
      if (const auto* extension = llvm::dyn_cast<llvm::ZExtInst>(node)) {
        if (extension->getSrcTy()->isIntegerTy(64)) {
          result.operation = Operation::Forward;
          result.input = extension->getOperand(0);
        }
        return result;
      }
      const auto* binary = llvm::dyn_cast<llvm::BinaryOperator>(node);
      if (binary == nullptr) {
        return result;
      }
      const unsigned opcode = binary->getOpcode();
      llvm::Value* input = binary->getOperand(0);
      const auto* constant = llvm::dyn_cast<llvm::ConstantInt>(binary->getOperand(1));
      if (constant == nullptr && binary->isCommutative()) {
        constant = llvm::dyn_cast<llvm::ConstantInt>(input);
        input = binary->getOperand(1);
      }
      if (constant != nullptr &&
          (opcode == llvm::Instruction::Add || opcode == llvm::Instruction::Sub ||
           (opcode == llvm::Instruction::Mul && constant->isOne()) ||
           (opcode == llvm::Instruction::Xor && constant->isMinusOne()))) {
        result.input = input;
        result.amount = constant->getValue().zextOrTrunc(64).getZExtValue();
        result.operation = opcode == llvm::Instruction::Add ? Operation::Add
                           : opcode == llvm::Instruction::Sub ? Operation::Sub
                           : opcode == llvm::Instruction::Xor ? Operation::Not
                                                              : Operation::Forward;
        return result;
      }
      if (opcode == llvm::Instruction::And || opcode == llvm::Instruction::Or) {
        result.input = binary->getOperand(0);
        result.other = binary->getOperand(1);
        result.operation = result.input == result.other ? Operation::Forward
                                                        : Operation::Identity;
        return result;
      }
      if (opcode == llvm::Instruction::Xor) {
        for (unsigned side = 0; side < 2; ++side) {
          const auto* inner =
              llvm::dyn_cast<llvm::BinaryOperator>(binary->getOperand(side));
          if (inner == nullptr || inner->getOpcode() != llvm::Instruction::Xor) {
            continue;
          }
          llvm::Value* const other = binary->getOperand(1 - side);
          if (inner->getOperand(0) == other || inner->getOperand(1) == other) {
            result.operation = Operation::Forward;
            result.input = inner->getOperand(inner->getOperand(0) == other ? 1 : 0);
            return result;
          }
        }
      }
      return result;
    };
    llvm::SmallVector<Work, 16> pending;
    pending.push_back(describe(value));
    while (!pending.empty()) {
      const Work& node = pending.back();
      if (node.input != nullptr && affine_addresses_.find(node.input) == affine_addresses_.end()) {
        pending.push_back(describe(node.input));
        continue;
      }
      if (node.operation == Operation::Identity &&
          affine_addresses_.find(node.other) == affine_addresses_.end()) {
        pending.push_back(describe(node.other));
        continue;
      }
      std::optional<AffineAddress> result;
      if (node.value->getType()->isIntegerTy(64)) {
        result = AffineAddress{node.value, false, 0};
      }
      if (node.operation == Operation::Constant) {
        result = AffineAddress{nullptr, false, node.amount};
      } else if (node.input != nullptr) {
        auto input = affine_addresses_.find(node.input)->second;
        if (input) {
          if (node.operation == Operation::Add) {
            input->offset += node.amount;
          } else if (node.operation == Operation::Sub) {
            input->offset -= node.amount;
          } else if (node.operation == Operation::Not) {
            input->negative = input->root != nullptr && !input->negative;
            input->offset = ~input->offset;
          }
          if (node.operation == Operation::Identity) {
            const auto& other = affine_addresses_.find(node.other)->second;
            if (other && input->root == other->root &&
                input->negative == other->negative && input->offset == other->offset) {
              result = input;
            }
          } else {
            result = input;
          }
        }
      }
      affine_addresses_.try_emplace(node.value, result);
      pending.pop_back();
    }
    return affine_addresses_.find(value)->second;
  }

  std::pair<llvm::Value*, std::uint64_t> canonicalAddress(llvm::Value* value) {
    if (const auto result = affineAddress(value); result && !result->negative) {
      if (const auto aligned = alignedSource(result->root)) {
        const auto source = affineAddress(aligned->first);
        if (source && !source->negative) {
          // Congruent inputs to the same alignment differ by an exact
          // multiple of A, including across uint64 wrap.
          const auto key = std::tuple{source->root, aligned->second,
                                      source->offset & (aligned->second - 1)};
          const auto representative = aligned_addresses_.try_emplace(
              key, std::pair{result->root, source->offset}).first;
          return {representative->second.first,
                  result->offset + source->offset - representative->second.second};
        }
      }
      return {result->root, result->offset};
    }
    return {value, 0};
  }

  struct AddressEnvelope {
    llvm::Value* root;
    // Inclusive modular interval [lower, lower + span].
    std::uint64_t lower;
    std::uint64_t span;
  };

  std::optional<AddressEnvelope> addressEnvelope(llvm::Value* value, unsigned& work,
                                                unsigned depth = 0) {
    if (work == 0 || depth == 64) {
      return std::nullopt;
    }
    --work;
    const auto exact = affineAddress(value);
    if (!exact || exact->negative) {
      return std::nullopt;
    }
    if (exact->root == nullptr) {
      return AddressEnvelope{nullptr, exact->offset, 0};
    }
    if (exact->root != value) {
      auto result = addressEnvelope(exact->root, work, depth + 1);
      if (result) {
        result->lower += exact->offset;
      }
      return result;
    }
    if (const auto aligned = alignedSource(value)) {
      auto result = addressEnvelope(aligned->first, work, depth + 1);
      if (!result || result->span >
                         std::numeric_limits<std::uint64_t>::max() - (aligned->second - 1)) {
        return std::nullopt;
      }
      result->lower -= aligned->second - 1;
      result->span += aligned->second - 1;
      return result;
    }
    return AddressEnvelope{value, 0, 0};
  }

  bool disjointRelatedRanges(const MemoryFact& fact, llvm::Value* base,
                              std::uint64_t offset, unsigned size) {
    unsigned work = 512;
    const auto envelope = [&](llvm::Value* root, std::uint64_t displacement)
        -> std::optional<AddressEnvelope> {
      auto result = root == nullptr
                        ? std::optional<AddressEnvelope>{AddressEnvelope{nullptr, 0, 0}}
                        : addressEnvelope(root, work);
      if (result) {
        result->lower += displacement;
      }
      return result;
    };
    const auto saved = envelope(fact.base, fact.offset);
    const auto written = envelope(base, offset);
    if (!saved || !written || saved->root != written->root ||
        saved->span > std::numeric_limits<std::uint64_t>::max() - written->span) {
      return false;
    }
    // W-F can overlap iff it intersects [-(writeSize-1), factSize-1].
    const std::uint64_t difference = written->lower - saved->lower - saved->span;
    const std::uint64_t span = written->span + saved->span;
    const std::uint64_t forbidden = 0 - (static_cast<std::uint64_t>(size) - 1);
    const std::uint64_t forbidden_span =
        static_cast<std::uint64_t>(fact.size) + size - 2;
    return forbidden - difference > span &&
           difference - forbidden > forbidden_span;
  }

  // Fact offsets are relative to an SSA base and wrap modulo 2^64 (stack
  // slots below the entry RSP have offsets near 2^64), so ranges compare by
  // modular distance. Accesses themselves never wrap (checkAccessRange).
  static bool overlaps(std::uint64_t left, unsigned left_size, std::uint64_t right,
                       unsigned right_size) {
    return right - left < left_size || left - right < right_size;
  }

  // Signed byte distance from `origin` to `offset` for overlapping ranges.
  static std::int64_t distance(std::uint64_t origin, std::uint64_t offset) {
    return static_cast<std::int64_t>(offset - origin);
  }

  // Bytes [first, first + count) of a tracked little-endian value.
  llvm::Value* bytesOf(llvm::Value* value, unsigned first, unsigned count) {
    llvm::Value* const shifted =
        first == 0 ? value : builder_.CreateLShr(value, first * 8, "fact.shift");
    return builder_.CreateTrunc(shifted, intType(count * 8), "fact.bytes");
  }

  // Same-base facts never overlap each other, so a read is known exactly when
  // the facts it overlaps cover all of its bytes with known values.
  llvm::Value* memoryExpectation(llvm::Value* location, RegisterWidth width,
                                 bool read_only_image = false, bool allow_image = true) {
    const auto [base, offset] = canonicalAddress(location);
    const unsigned size = static_cast<unsigned>(width) / 8;
    llvm::Type* const type = typeOf(width);
    llvm::Value* composed = nullptr;
    unsigned covered = 0;
    bool overlapped = false;
    for (const MemoryFact& fact : current_.memory_facts) {
      if (fact.base != base || !overlaps(fact.offset, fact.size, offset, size)) {
        continue;
      }
      overlapped = true;
      if (fact.value == nullptr) {
        return nullptr;
      }
      // Byte positions relative to the read.
      const std::int64_t start = distance(offset, fact.offset);
      const std::int64_t low = std::max<std::int64_t>(start, 0);
      const std::int64_t high = std::min<std::int64_t>(start + fact.size, size);
      const auto count = static_cast<unsigned>(high - low);
      llvm::Value* piece = builder_.CreateZExt(
          bytesOf(fact.value, static_cast<unsigned>(low - start), count), type);
      if (low != 0) {
        piece = builder_.CreateShl(piece, static_cast<std::uint64_t>(low) * 8);
      }
      composed = composed == nullptr ? piece : builder_.CreateOr(composed, piece);
      covered += count;
    }
    if (!overlapped) {
      return allow_image ? imageExpectation(location, width, read_only_image) : nullptr;
    }
    return covered == size ? composed : nullptr;
  }

  // Records a write; bytes of older same-base facts outside it stay known.
  // Other bases survive only when related-root envelopes prove disjointness.
  void recordMemory(llvm::Value* location, unsigned size, llvm::Value* value) {
    if (!track_memory_facts_) {
      return;
    }
    const auto [base, offset] = canonicalAddress(location);
    std::vector<MemoryFact> kept;
    // Keeps `count` bytes of `fact` starting at byte `first`.
    const auto slice = [&](const MemoryFact& fact, unsigned first, unsigned count) {
      kept.push_back({fact.base, fact.offset + first, count,
                      fact.value == nullptr ? nullptr : bytesOf(fact.value, first, count)});
    };
    for (const MemoryFact& fact : current_.memory_facts) {
      if (fact.base != base) {
        if (disjointRelatedRanges(fact, base, offset, size)) {
          kept.push_back(fact);
        } else if (fact.base == nullptr) {
          // The value may have changed, but this absolute range was written:
          // forgetting it would make the original image bytes look current.
          kept.push_back({nullptr, fact.offset, fact.size, nullptr});
        }
        continue;
      }
      if (!overlaps(fact.offset, fact.size, offset, size)) {
        kept.push_back(fact);
        continue;
      }
      // Write bytes relative to the fact: [begin, begin + size).
      const std::int64_t begin = distance(fact.offset, offset);
      if (begin > 0) {
        slice(fact, 0, static_cast<unsigned>(begin));
      }
      const std::int64_t end = begin + size;
      if (end < fact.size) {
        slice(fact, static_cast<unsigned>(end), fact.size - static_cast<unsigned>(end));
      }
    }
    kept.push_back({base, offset, size, value});
    if (base == nullptr) {
      absolute_writes_.emplace_back(offset, size);
    }
    current_.memory_facts = std::move(kept);
    hints_.store(location, size, value);
  }

  void forgetMemory(llvm::Value* location, unsigned size) {
    recordMemory(location, size, nullptr);
  }


  // Loads a callback slot of GuestMemoryV1.
  llvm::Value* memoryField(std::size_t offset, const char* name) {
    return builder_.CreateAlignedLoad(llvm::PointerType::getUnqual(builder_.getContext()),
                                      offsetPointer(memory_, offset, name), llvm::Align(8), name);
  }
  // The host exposes live, callback-coherent stack backing, not a copy: stores
  // become visible at once, including on fault and handoff exits. The bounds
  // check also excludes wrapped host/guest offsets.
  std::pair<llvm::Value*, llvm::Value*> privateStackAddress(llvm::Value* address,
                                                             unsigned size) {
    llvm::Value* const bytes = memoryField(offsetof(GuestMemoryV1, stack_bytes),
                                            "memory.stack");
    llvm::Value* const base = builder_.CreateAlignedLoad(
        builder_.getInt64Ty(), offsetPointer(memory_, offsetof(GuestMemoryV1, stack_base),
                                             "memory.stack.base"), llvm::Align(8));
    llvm::Value* const length = builder_.CreateAlignedLoad(
        builder_.getInt64Ty(), offsetPointer(memory_, offsetof(GuestMemoryV1, stack_size),
                                             "memory.stack.size"), llvm::Align(8));
    llvm::Value* const delta = builder_.CreateSub(address, base);
    llvm::Value* const valid = builder_.CreateAnd(
        builder_.CreateIsNotNull(bytes),
        builder_.CreateAnd(
            builder_.CreateICmpUGE(address, base),
            builder_.CreateAnd(builder_.CreateICmpUGE(length, builder_.getInt64(size)),
                               builder_.CreateICmpULE(
                                   delta, builder_.CreateSub(length, builder_.getInt64(size))))));
    return {valid, builder_.CreateGEP(builder_.getInt8Ty(), bytes, delta, "stack.address")};
  }

  llvm::Value* readSlot() {
    if (read_slot_ == nullptr) {
      llvm::BasicBlock& entry = function_->getEntryBlock();
      llvm::IRBuilder<> entry_builder(&entry, entry.begin());
      read_slot_ = entry_builder.CreateAlloca(builder_.getInt64Ty(), nullptr, "read.slot");
    }
    return read_slot_;
  }

  // Calls a memory callback and exits with MemoryFault on a nonzero status.
  void checkMemoryStatus(llvm::Value* status) {
    exitIf(builder_.CreateICmpNE(status, builder_.getInt32(0), "fault"),
           LiftExitCode::MemoryFault);
  }

  // Do not present an access crossing 2^64 to a host callback as a wrapped
  // guest range. Effective-address arithmetic itself still wraps as on x64.
  // Flat memory never faults (ADR 0014).
  void checkAccessRange(llvm::Value* address, unsigned size) {
    if (flatMemory()) {
      return;
    }
    exitIf(builder_.CreateICmpUGT(
               address, builder_.getInt64(std::numeric_limits<std::uint64_t>::max() - (size - 1)),
               "access.wraps"),
           LiftExitCode::MemoryFault);
  }

  [[nodiscard]] bool flatMemory() const { return options_.memory == MemoryModel::Flat; }

  // A flat-memory guest address as a host pointer (ADR 0014).
  llvm::Value* hostAddress(llvm::Value* address) {
    return builder_.CreateIntToPtr(address, llvm::PointerType::getUnqual(builder_.getContext()),
                                   "host.address");
  }

  std::optional<std::uint64_t> imageValue(std::uint64_t address, std::size_t size,
                                          bool read_only = false) const {
    if (speculative_image_->isRuntimeInitialized(Va{address}, size)) {
      return std::nullopt;
    }
    const std::uint64_t image_base = speculative_image_->imageBase().value;
    constexpr std::uint32_t kSectionReadable = 0x40000000u;
    constexpr std::uint32_t kSectionWritable = 0x80000000u;
    for (const PeSection& section : speculative_image_->sections()) {
      if (read_only && ((section.characteristics & kSectionReadable) == 0 ||
                        (section.characteristics & kSectionWritable) != 0)) {
        continue;
      }
      const std::uint64_t start = image_base + section.virtual_address;
      const std::uint64_t end = start + section.raw_size;
      if (address >= start && address <= end && size <= end - address) {
        auto bytes = speculative_image_->readVa(Va{address}, size);
        if (!bytes) {
          return std::nullopt;
        }
        std::uint64_t value = 0;
        for (std::size_t index = 0; index < size; ++index) {
          value |= static_cast<std::uint64_t>(bytes.value()[index]) << (index * 8);
        }
        return value;
      }
    }
    return std::nullopt;
  }

  // Image bytes at a constant address, or a select over a bounded address
  // set whose every member is file-backed and untouched by tracked writes.
  llvm::Value* imageExpectation(llvm::Value* location, RegisterWidth width,
                                bool read_only = false) {
    if (speculative_image_ == nullptr ||
        (current_.image_memory_unknown &&
         (options_.mode != LiftMode::Static || !current_.static_image_after_join))) {
      return nullptr;
    }
    const auto addresses = boundedValues(location, constraints_);
    if (!addresses || addresses->empty()) {
      return nullptr;
    }
    const std::size_t size = static_cast<unsigned>(width) / 8;
    llvm::Value* expected = nullptr;
    for (const llvm::APInt& candidate : *addresses) {
      if (candidate.getActiveBits() > 64) {
        return nullptr;
      }
      const std::uint64_t address = candidate.getZExtValue();
      const auto value = imageValue(address, size, read_only || current_.image_memory_unknown);
      if (!value) {
        return nullptr;
      }
      for (const MemoryFact& fact : current_.memory_facts) {
        if (fact.base == nullptr &&
            overlaps(fact.offset, fact.size, address, static_cast<unsigned>(size))) {
          return nullptr;
        }
      }
      llvm::Value* const constant = llvm::ConstantInt::get(typeOf(width), *value);
      expected = expected == nullptr
                     ? constant
                     : builder_.CreateSelect(
                           builder_.CreateICmpEQ(location, builder_.getInt64(address)),
                           constant, expected, "image.expected");
    }
    if (addresses->size() > 1 && !llvm::isa<llvm::ConstantInt>(expected)) {
      bounded_image_values_.try_emplace(expected, true);
    }
    used_image_bytes_ = true;
    return expected;
  }

  // Only actual qword loads from an exact slot establish import provenance.
  // Register copies retain this SSA identity; CPU reloads and transformed
  // values do not inherit it. Advisory dispatch witnesses are never consulted.
  void recordImportLoad(llvm::Value* value, llvm::Value* address, unsigned size) {
    if (!options_.host_calls || speculative_image_ == nullptr ||
        size != sizeof(std::uint64_t)) {
      return;
    }
    const auto [base, offset] = canonicalAddress(address);
    if (base == nullptr) {
      if (const PeImport* import = speculative_image_->importAt(Va{offset})) {
        import_loads_.try_emplace(value, import);
      }
    }
  }

  llvm::Value* load(llvm::Value* address, RegisterWidth width, bool speculate = true) {
    const unsigned size = static_cast<unsigned>(width) / 8;
    checkAccessRange(address, size);
    if (speculate && options_.mode == LiftMode::Static) {
      if (llvm::Value* expected = memoryExpectation(address, width, true)) {
        hints_.load(expected, address, size, speculative_image_);
        return expected;
      }
    }
    if (flatMemory()) {
      llvm::Value* const value = builder_.CreateAlignedLoad(
          typeOf(width), hostAddress(address), llvm::Align(1), "flat.value");
      if (llvm::Value* expected = speculate ? memoryExpectation(address, width) : nullptr) {
        exitIf(builder_.CreateICmpNE(value, expected, "speculation.mismatch"),
               LiftExitCode::SpeculationMismatch);
        hints_.load(expected, address, size, speculative_image_);
        return expected;
      }
      hints_.load(value, address, size, speculative_image_);
      recordImportLoad(value, address, size);
      return value;
    }
    llvm::LLVMContext& context = builder_.getContext();
    const auto [in_stack, stack_pointer] = privateStackAddress(address, size);
    llvm::BasicBlock* const stack_block =
        llvm::BasicBlock::Create(context, "stack.read", function_);
    llvm::BasicBlock* const other_block =
        llvm::BasicBlock::Create(context, "memory.read", function_);
    llvm::BasicBlock* const done = llvm::BasicBlock::Create(context, "read.done", function_);
    builder_.CreateCondBr(in_stack, stack_block, other_block);
    builder_.SetInsertPoint(stack_block);
    llvm::Value* const stack_value =
        builder_.CreateAlignedLoad(typeOf(width), stack_pointer, llvm::Align(1));
    builder_.CreateBr(done);
    llvm::BasicBlock* const stack_end = builder_.GetInsertBlock();

    builder_.SetInsertPoint(other_block);
    llvm::Value* trusted = imageExpectation(address, width, true);
    llvm::BasicBlock* const callback_block =
        llvm::BasicBlock::Create(context, "callback.read", function_);
    llvm::BasicBlock* const trusted_block =
        trusted != nullptr ? llvm::BasicBlock::Create(context, "image.read", function_) : nullptr;
    if (trusted != nullptr) {
      llvm::Value* const enabled = builder_.CreateAlignedLoad(
          builder_.getInt32Ty(),
          offsetPointer(memory_, offsetof(GuestMemoryV1, trusted_image),
                        "memory.trusted.image"), llvm::Align(4));
      builder_.CreateCondBr(builder_.CreateICmpNE(enabled, builder_.getInt32(0)),
                            trusted_block, callback_block);
    } else {
      builder_.CreateBr(callback_block);
    }
    if (trusted_block != nullptr) {
      builder_.SetInsertPoint(trusted_block);
      builder_.CreateBr(done);
    }

    builder_.SetInsertPoint(callback_block);
    llvm::Type* const pointer = llvm::PointerType::getUnqual(context);
    llvm::FunctionType* const callback_type = llvm::FunctionType::get(
        builder_.getInt32Ty(), {pointer, builder_.getInt64Ty(), builder_.getInt32Ty(), pointer},
        false);
    llvm::Value* const callback =
        memoryField(offsetof(GuestMemoryV1, read), "memory.read.callback");
    exitIf(builder_.CreateIsNull(callback), LiftExitCode::HostUnavailable);
    llvm::Value* const slot = readSlot();
    llvm::Value* const status = builder_.CreateCall(
        callback_type, callback,
        {memoryField(offsetof(GuestMemoryV1, context), "memory.context"), address,
         builder_.getInt32(size), slot}, "read.status");
    checkMemoryStatus(status);
    llvm::Value* const loaded =
        builder_.CreateAlignedLoad(builder_.getInt64Ty(), slot, llvm::Align(8), "loaded");
    llvm::Value* const callback_value =
        width == RegisterWidth::Bits64 ? loaded : builder_.CreateTrunc(loaded, typeOf(width));
    builder_.CreateBr(done);
    llvm::BasicBlock* const callback_end = builder_.GetInsertBlock();

    builder_.SetInsertPoint(done);
    auto* const result = builder_.CreatePHI(typeOf(width), trusted != nullptr ? 3 : 2,
                                             "memory.value");
    result->addIncoming(stack_value, stack_end);
    result->addIncoming(callback_value, callback_end);
    if (trusted != nullptr) {
      result->addIncoming(trusted, trusted_block);
    }
    if (llvm::Value* expected = speculate ? memoryExpectation(address, width) : nullptr) {
      // An opt-in trusted image never faults; callback-backed and direct stack
      // reads retain the original guard for any path-local store assumptions.
      exitIf(builder_.CreateICmpNE(result, expected, "speculation.mismatch"),
             LiftExitCode::SpeculationMismatch);
      hints_.load(expected, address, size, speculative_image_);
      return expected;
    }
    hints_.load(result, address, size, speculative_image_);
    recordImportLoad(result, address, size);
    return result;
  }

  llvm::Value* atomicMemory(llvm::Value* location, RegisterWidth width,
                            GuestAtomicMemoryOperation operation, llvm::Value* operand,
                            llvm::Value* expected) {
    const unsigned size = static_cast<unsigned>(width) / 8;
    llvm::Type* const type = typeOf(width);
    checkAccessRange(location, size);
    // Static ownership/order guarantees make fully covered same-path stores
    // authoritative. The transaction still runs once, including faults.
    // Never use image bytes to predict an atomic old value.
    llvm::Value* const known_old =
        options_.mode == LiftMode::Static
            ? memoryExpectation(location, width, false, /*allow_image=*/false)
            : nullptr;
    llvm::Value* old = nullptr;
    if (flatMemory()) {
      old = flatAtomicMemory(location, width, operation, operand, expected);
    } else {
      llvm::Value* const callback =
          memoryField(offsetof(GuestMemoryV1, atomic_rmw), "memory.atomic");
      exitIf(builder_.CreateIsNull(callback), LiftExitCode::HostUnavailable);
      llvm::Type* const pointer = llvm::PointerType::getUnqual(builder_.getContext());
      llvm::FunctionType* const signature = llvm::FunctionType::get(
          builder_.getInt32Ty(),
          {pointer, builder_.getInt64Ty(), builder_.getInt32Ty(), builder_.getInt32Ty(),
           builder_.getInt64Ty(), builder_.getInt64Ty(), pointer}, false);
      llvm::Value* const slot = readSlot();
      llvm::Value* const status = builder_.CreateCall(
          signature, callback,
          {memoryField(offsetof(GuestMemoryV1, context), "memory.context"),
           location, builder_.getInt32(size),
           builder_.getInt32(static_cast<std::uint32_t>(operation)),
           builder_.CreateZExtOrTrunc(operand, builder_.getInt64Ty()),
           builder_.CreateZExtOrTrunc(expected, builder_.getInt64Ty()), slot},
          "atomic.status");
      checkMemoryStatus(status);
      old = builder_.CreateZExtOrTrunc(
          builder_.CreateAlignedLoad(builder_.getInt64Ty(), slot, llvm::Align(8)), type);
    }
    if (options_.recover_dispatch) {
      hints_.load(known_old != nullptr ? known_old : old, location, size,
                  speculative_image_);
    }
    llvm::Value* const value = builder_.CreateZExtOrTrunc(operand, type);
    llvm::Value* next = nullptr;
    if (operation == GuestAtomicMemoryOperation::Exchange) {
      next = value;
    } else if (known_old != nullptr) {
      switch (operation) {
      case GuestAtomicMemoryOperation::Add:
        next = builder_.CreateAdd(known_old, value);
        break;
      case GuestAtomicMemoryOperation::CompareExchange:
        next = builder_.CreateSelect(
            builder_.CreateICmpEQ(known_old, builder_.CreateZExtOrTrunc(expected, type)),
            value, known_old);
        break;
      case GuestAtomicMemoryOperation::BitSet:
      case GuestAtomicMemoryOperation::BitReset:
      case GuestAtomicMemoryOperation::BitComplement: {
        llvm::Value* const bit = builder_.CreateShl(
            llvm::ConstantInt::get(type, 1),
            builder_.CreateAnd(value, llvm::ConstantInt::get(type, size * 8 - 1)));
        next = operation == GuestAtomicMemoryOperation::BitSet
                   ? builder_.CreateOr(known_old, bit)
                   : operation == GuestAtomicMemoryOperation::BitReset
                         ? builder_.CreateAnd(known_old, builder_.CreateNot(bit))
                         : builder_.CreateXor(known_old, bit);
        break;
      }
      case GuestAtomicMemoryOperation::Exchange:
        llvm_unreachable("handled above");
      }
    }
    if (next != nullptr) {
      recordMemory(location, size, next);
    } else {
      forgetMemory(location, size);
    }
    return known_old != nullptr ? known_old : old;
  }

  // ADR 0014: natural alignment keeps x86 lowering to LOCK-prefixed
  // instructions instead of libcalls; the ADR requires aligned flat atomics.
  llvm::Value* flatAtomicMemory(llvm::Value* location, RegisterWidth width,
                                GuestAtomicMemoryOperation operation, llvm::Value* operand,
                                llvm::Value* expected) {
    const unsigned size = static_cast<unsigned>(width) / 8;
    llvm::Type* const type = typeOf(width);
    llvm::Value* const pointer = hostAddress(location);
    const llvm::MaybeAlign align(size);
    constexpr auto order = llvm::AtomicOrdering::SequentiallyConsistent;
    llvm::Value* const value = builder_.CreateZExtOrTrunc(operand, type);
    llvm::Value* old = nullptr;
    if (operation == GuestAtomicMemoryOperation::CompareExchange) {
      old = builder_.CreateExtractValue(
          builder_.CreateAtomicCmpXchg(pointer, builder_.CreateZExtOrTrunc(expected, type),
                                       value, align, order, order),
          0, "flat.old");
    } else {
      llvm::Value* const bit = builder_.CreateShl(
          llvm::ConstantInt::get(type, 1),
          builder_.CreateAnd(value, llvm::ConstantInt::get(type, size * 8 - 1)));
      llvm::AtomicRMWInst::BinOp op = llvm::AtomicRMWInst::Xchg;
      llvm::Value* rhs = value;
      switch (operation) {
      case GuestAtomicMemoryOperation::Exchange:
        break;
      case GuestAtomicMemoryOperation::Add:
        op = llvm::AtomicRMWInst::Add;
        break;
      case GuestAtomicMemoryOperation::BitSet:
        op = llvm::AtomicRMWInst::Or;
        rhs = bit;
        break;
      case GuestAtomicMemoryOperation::BitReset:
        op = llvm::AtomicRMWInst::And;
        rhs = builder_.CreateNot(bit);
        break;
      case GuestAtomicMemoryOperation::BitComplement:
        op = llvm::AtomicRMWInst::Xor;
        rhs = bit;
        break;
      case GuestAtomicMemoryOperation::CompareExchange:
        llvm_unreachable("handled above");
      }
      old = builder_.CreateAtomicRMW(op, pointer, rhs, align, order);
    }
    return old;
  }

  void store(llvm::Value* address, llvm::Value* value) {
    const unsigned bits = value->getType()->getIntegerBitWidth();
    const unsigned size = bits / 8;
    checkAccessRange(address, size);
    if (flatMemory()) {
      builder_.CreateAlignedStore(value, hostAddress(address), llvm::Align(1));
      recordMemory(address, size, value);
      return;
    }
    llvm::LLVMContext& context = builder_.getContext();
    const auto [in_stack, stack_pointer] = privateStackAddress(address, size);
    llvm::BasicBlock* const stack_block =
        llvm::BasicBlock::Create(context, "stack.write", function_);
    llvm::BasicBlock* const callback_block =
        llvm::BasicBlock::Create(context, "callback.write", function_);
    llvm::BasicBlock* const done = llvm::BasicBlock::Create(context, "write.done", function_);
    builder_.CreateCondBr(in_stack, stack_block, callback_block);
    builder_.SetInsertPoint(stack_block);
    builder_.CreateAlignedStore(value, stack_pointer, llvm::Align(1));
    builder_.CreateBr(done);
    builder_.SetInsertPoint(callback_block);
    llvm::Type* const pointer = llvm::PointerType::getUnqual(context);
    llvm::FunctionType* const callback_type = llvm::FunctionType::get(
        builder_.getInt32Ty(), {pointer, builder_.getInt64Ty(), builder_.getInt32Ty(),
                                builder_.getInt64Ty()}, false);
    llvm::Value* const callback =
        memoryField(offsetof(GuestMemoryV1, write), "memory.write.callback");
    exitIf(builder_.CreateIsNull(callback), LiftExitCode::HostUnavailable);
    llvm::Value* const status = builder_.CreateCall(
        callback_type, callback,
        {memoryField(offsetof(GuestMemoryV1, context), "memory.context"), address,
         builder_.getInt32(size), builder_.CreateZExt(value, builder_.getInt64Ty())},
        "write.status");
    checkMemoryStatus(status);
    builder_.CreateBr(done);
    builder_.SetInsertPoint(done);
    recordMemory(address, size, value);
  }

  llvm::Value* vectorSlot() {
    if (vector_slot_ == nullptr) {
      llvm::BasicBlock& entry = function_->getEntryBlock();
      llvm::IRBuilder<> entry_builder(&entry, entry.begin());
      vector_slot_ = entry_builder.CreateAlloca(builder_.getIntNTy(128), nullptr, "xmm.slot");
    }
    return vector_slot_;
  }

  llvm::Value* readVectorMemory(llvm::Value* location) {
    checkAccessRange(location, 16);
    if (flatMemory()) {
      return builder_.CreateAlignedLoad(builder_.getIntNTy(128), hostAddress(location),
                                        llvm::Align(1), "flat.xmm");
    }
    llvm::Value* const callback =
        memoryField(offsetof(GuestMemoryV1, read128), "memory.read128");
    exitIf(builder_.CreateIsNull(callback), LiftExitCode::HostUnavailable);
    llvm::Type* const pointer = llvm::PointerType::getUnqual(builder_.getContext());
    llvm::FunctionType* const signature = llvm::FunctionType::get(
        builder_.getInt32Ty(), {pointer, builder_.getInt64Ty(), pointer}, false);
    llvm::Value* const slot = vectorSlot();
    llvm::Value* const status = builder_.CreateCall(
        signature, callback,
        {memoryField(offsetof(GuestMemoryV1, context), "memory.context"),
         location, slot});
    checkMemoryStatus(status);
    return builder_.CreateAlignedLoad(builder_.getIntNTy(128), slot, llvm::Align(1));
  }

  void writeVectorMemory(llvm::Value* location, llvm::Value* value) {
    checkAccessRange(location, 16);
    if (flatMemory()) {
      builder_.CreateAlignedStore(value, hostAddress(location), llvm::Align(1));
      forgetMemory(location, 16);
      return;
    }
    llvm::Value* const callback =
        memoryField(offsetof(GuestMemoryV1, write128), "memory.write128");
    exitIf(builder_.CreateIsNull(callback), LiftExitCode::HostUnavailable);
    llvm::Type* const pointer = llvm::PointerType::getUnqual(builder_.getContext());
    llvm::FunctionType* const signature = llvm::FunctionType::get(
        builder_.getInt32Ty(), {pointer, builder_.getInt64Ty(), pointer}, false);
    llvm::Value* const slot = vectorSlot();
    builder_.CreateAlignedStore(value, slot, llvm::Align(1));
    llvm::Value* const status = builder_.CreateCall(
        signature, callback,
        {memoryField(offsetof(GuestMemoryV1, context), "memory.context"),
         location, slot});
    checkMemoryStatus(status);
    forgetMemory(location, 16);
  }

  // Register, memory, or immediate operand as a value at `width`.
  llvm::Value* readOperand(const Operand& operand, RegisterWidth width) {
    if (const auto* reg = std::get_if<RegisterOperand>(&operand)) {
      return read(*reg);
    }
    if (const auto* memory = std::get_if<MemoryOperand>(&operand)) {
      return load(address(*memory), memory->width);
    }
    return llvm::ConstantInt::get(typeOf(width), std::get<ImmediateOperand>(operand).value);
  }

  void writeOperand(const Operand& operand, llvm::Value* value) {
    if (const auto* reg = std::get_if<RegisterOperand>(&operand)) {
      write(*reg, value);
      return;
    }
    store(address(std::get<MemoryOperand>(operand)), value);
  }

  static RegisterWidth widthOf(const Operand& operand) {
    if (const auto* reg = std::get_if<RegisterOperand>(&operand)) {
      return reg->width;
    }
    return std::get<MemoryOperand>(operand).width;
  }

  llvm::Value* readFlags() {
    if (current_.rflags == nullptr) {
      current_.rflags = builder_.CreateAlignedLoad(
          builder_.getInt64Ty(), stateAddress(offsetof(GuestCpuStateV1, rflags), "rflags.ptr"),
          llvm::Align(8), "rflags");
    }
    if (options_.recover_dispatch) {
      hints_.bindFlags(current_.rflags);
    }
    return current_.rflags;
  }

  llvm::Value* readMxcsr() {
    if (current_.mxcsr == nullptr) {
      current_.mxcsr = builder_.CreateAlignedLoad(
          builder_.getInt32Ty(), stateAddress(offsetof(GuestCpuStateV1, mxcsr), "mxcsr.ptr"),
          llvm::Align(4), "mxcsr");
    }
    return current_.mxcsr;
  }

  void writeMxcsr(llvm::Value* value) {
    current_.mxcsr = value;
    current_.mxcsr_dirty = true;
  }

  // Returns bits [position, position + bits) of `value` as an i<bits> when
  // they are visible through constant, zext/trunc, and/or, and constant-shift
  // chains, else nullptr. RFLAGS updates and partial register writes build
  // such chains; reusing the stored field keeps constant CMP results and
  // narrow register values constant, so path-sensitive lifting resolves
  // conditional branches and dispatch on concrete values.
  llvm::Value* knownField(llvm::Value* value, unsigned position, unsigned bits,
                          unsigned depth = 0) {
    const unsigned width = value->getType()->getIntegerBitWidth();
    llvm::Type* const type = intType(bits);
    if (position >= width) {
      return llvm::ConstantInt::get(type, 0);
    }
    if (position + bits > width) {
      return nullptr;
    }
    if (const auto* constant = llvm::dyn_cast<llvm::ConstantInt>(value)) {
      return llvm::ConstantInt::get(type, constant->getValue().extractBits(bits, position));
    }
    if (position == 0 && bits == width) {
      return value;
    }
    if (depth == 16) {
      return nullptr;
    }
    if (auto* extend = llvm::dyn_cast<llvm::ZExtInst>(value)) {
      llvm::Value* const source = extend->getOperand(0);
      const unsigned source_width = source->getType()->getIntegerBitWidth();
      if (position >= source_width) {
        return llvm::ConstantInt::get(type, 0);
      }
      return position + bits <= source_width
                 ? knownField(source, position, bits, depth + 1)
                 : nullptr;
    }
    if (auto* truncate = llvm::dyn_cast<llvm::TruncInst>(value)) {
      return knownField(truncate->getOperand(0), position, bits, depth + 1);
    }
    if (auto* select = llvm::dyn_cast<llvm::SelectInst>(value)) {
      const auto* condition = llvm::dyn_cast<llvm::ConstantInt>(select->getCondition());
      if (condition == nullptr) {
        return nullptr;
      }
      return knownField(condition->isZero() ? select->getFalseValue() : select->getTrueValue(),
                        position, bits, depth + 1);
    }
    auto* binary = llvm::dyn_cast<llvm::BinaryOperator>(value);
    if (binary == nullptr) {
      return nullptr;
    }
    llvm::Value* const left = binary->getOperand(0);
    llvm::Value* const right = binary->getOperand(1);
    const auto* amount = llvm::dyn_cast<llvm::ConstantInt>(right);
    switch (binary->getOpcode()) {
    case llvm::Instruction::And:
    case llvm::Instruction::Or: {
      const bool is_or = binary->getOpcode() == llvm::Instruction::Or;
      llvm::Value* const left_field = knownField(left, position, bits, depth + 1);
      llvm::Value* const right_field = knownField(right, position, bits, depth + 1);
      const auto* left_constant = llvm::dyn_cast_or_null<llvm::ConstantInt>(left_field);
      const auto* right_constant = llvm::dyn_cast_or_null<llvm::ConstantInt>(right_field);
      if (left_constant != nullptr && right_constant != nullptr) {
        return llvm::ConstantInt::get(type, is_or
                                                ? left_constant->getValue() | right_constant->getValue()
                                                : left_constant->getValue() & right_constant->getValue());
      }
      // The absorbing element (all ones for OR, zero for AND) decides the
      // field; the identity yields the other side.
      const auto absorbing = [&](const llvm::ConstantInt* constant) {
        return constant != nullptr && (is_or ? constant->isMinusOne() : constant->isZero());
      };
      const auto identity = [&](const llvm::ConstantInt* constant) {
        return constant != nullptr && (is_or ? constant->isZero() : constant->isMinusOne());
      };
      if (absorbing(left_constant)) {
        return left_field;
      }
      if (absorbing(right_constant)) {
        return right_field;
      }
      if (identity(left_constant)) {
        return right_field;
      }
      if (identity(right_constant)) {
        return left_field;
      }
      return nullptr;
    }
    case llvm::Instruction::Shl: {
      if (amount == nullptr || amount->getValue().uge(width)) {
        return nullptr;
      }
      const auto shift = static_cast<unsigned>(amount->getZExtValue());
      if (position >= shift) {
        return knownField(left, position - shift, bits, depth + 1);
      }
      return position + bits <= shift ? llvm::ConstantInt::get(type, 0) : nullptr;
    }
    case llvm::Instruction::LShr:
      if (amount == nullptr || amount->getValue().uge(width)) {
        return nullptr;
      }
      return knownField(left, position + static_cast<unsigned>(amount->getZExtValue()), bits,
                        depth + 1);
    default:
      return nullptr;
    }
  }

  llvm::Value* flag(unsigned position) {
    llvm::Value* value = knownField(readFlags(), position, 1);
    if (value == nullptr) {
      value = builder_.CreateTrunc(builder_.CreateLShr(readFlags(), position),
                                   builder_.getInt1Ty());
    }
    if (options_.recover_dispatch) {
      hints_.readFlag(value, position);
    }
    return value;
  }

  // Applies `update`; when `keep_old` is true at run time, RFLAGS is unchanged.
  void updateFlags(const FlagUpdate& update, llvm::Value* keep_old = nullptr) {
    const std::array<std::pair<llvm::Value*, unsigned>, 6> entries = {{
        {update.cf, kCarryFlag},
        {update.pf, kParityFlag},
        {update.af, kAdjustFlag},
        {update.zf, kZeroFlag},
        {update.sf, kSignFlag},
        {update.of, kOverflowFlag},
    }};
    std::uint64_t mask = 0;
    llvm::Value* bits = builder_.getInt64(0);
    for (const auto& [value, position] : entries) {
      if (value != nullptr) {
        mask |= 1ULL << position;
        bits = builder_.CreateOr(
            bits, builder_.CreateShl(builder_.CreateZExt(value, builder_.getInt64Ty()), position));
      }
    }
    llvm::Value* const old_flags = readFlags();
    llvm::Value* next =
        builder_.CreateOr(builder_.CreateAnd(old_flags, builder_.getInt64(~mask)), bits,
                          "rflags.next");
    if (keep_old != nullptr) {
      next = builder_.CreateSelect(keep_old, old_flags, next, "rflags.next");
    }
    current_.rflags = next;
    current_.rflags_dirty = true;
    if (options_.recover_dispatch) {
      for (const auto& [value, position] : entries) {
        hints_.setFlag(value, position, keep_old);
      }
      hints_.bindFlags(current_.rflags);
    }
  }

  void replaceFlagBits(llvm::Value* source, std::uint64_t mask) {
    llvm::Value* const old_flags = readFlags();
    current_.rflags = builder_.CreateOr(
        builder_.CreateAnd(old_flags, builder_.getInt64(~mask)),
        builder_.CreateAnd(source, builder_.getInt64(mask)), "rflags.next");
    current_.rflags_dirty = true;
    if (options_.recover_dispatch) {
      hints_.replaceFlags(source, mask);
      hints_.bindFlags(current_.rflags);
    }
  }

  llvm::Value* condition(unsigned condition) {
    llvm::Value* take = nullptr;
    switch (condition & ~1U) {
    case 0:
      take = flag(kOverflowFlag);
      break;
    case 2:
      take = flag(kCarryFlag);
      break;
    case 4:
      take = flag(kZeroFlag);
      break;
    case 6:
      take = builder_.CreateOr(flag(kCarryFlag), flag(kZeroFlag));
      break;
    case 8:
      take = flag(kSignFlag);
      break;
    case 10:
      take = flag(kParityFlag);
      break;
    case 12:
      take = builder_.CreateXor(flag(kSignFlag), flag(kOverflowFlag));
      break;
    case 14:
      take = builder_.CreateOr(flag(kZeroFlag),
                               builder_.CreateXor(flag(kSignFlag), flag(kOverflowFlag)));
      break;
    default:
      llvm_unreachable("invalid condition code");
    }
    return (condition & 1U) != 0 ? builder_.CreateNot(take) : take;
  }

  // Fills ZF, SF, and PF from `result`.
  void setResultFlags(FlagUpdate& update, llvm::Value* result) {
    llvm::Value* const zero = llvm::ConstantInt::get(result->getType(), 0);
    update.zf = builder_.CreateICmpEQ(result, zero, "zf");
    update.sf = builder_.CreateICmpSLT(result, zero, "sf");
    llvm::Value* const byte = options_.recover_dispatch ? knownField(result, 0, 8) : nullptr;
    if (const auto* constant = llvm::dyn_cast_or_null<llvm::ConstantInt>(byte)) {
      update.pf = builder_.getInt1((constant->getValue().popcount() & 1U) == 0);
    } else {
      llvm::Value* const population = pureIntrinsic(
          llvm::Intrinsic::ctpop, {builder_.CreateTrunc(result, builder_.getInt8Ty())});
      update.pf = builder_.CreateICmpEQ(builder_.CreateAnd(population, builder_.getInt8(1)),
                                        builder_.getInt8(0), "pf");
    }
  }

  llvm::Value* msb(llvm::Value* value) {
    return builder_.CreateICmpSLT(value, llvm::ConstantInt::get(value->getType(), 0));
  }
  llvm::Value* bitAt(llvm::Value* value, llvm::Value* position) {
    return builder_.CreateTrunc(builder_.CreateLShr(value, position), builder_.getInt1Ty());
  }

  // Stores `snapshot` and `rip` to the state record.
  void storeState(const Snapshot& snapshot, llvm::Value* rip) {
    for (std::size_t index = 0; index < snapshot.registers.size(); ++index) {
      if (snapshot.dirty[index]) {
        builder_.CreateAlignedStore(
            snapshot.registers[index],
            stateAddress(index * sizeof(std::uint64_t), registerNames[index]), llvm::Align(8));
      }
    }
    for (std::size_t index = 0; index < snapshot.xmm.size(); ++index) {
      if (snapshot.xmm_dirty[index]) {
        builder_.CreateAlignedStore(
            snapshot.xmm[index],
            stateAddress(offsetof(GuestCpuStateV1, xmm) + index * 16, "xmm.ptr"),
            llvm::Align(1));
      }
    }
    builder_.CreateAlignedStore(rip, stateAddress(offsetof(GuestCpuStateV1, rip), "rip.ptr"),
                                llvm::Align(8));
    if (snapshot.rflags_dirty) {
      builder_.CreateAlignedStore(
          snapshot.rflags, stateAddress(offsetof(GuestCpuStateV1, rflags), "rflags.ptr"),
          llvm::Align(8));
    }
    if (snapshot.mxcsr_dirty) {
      builder_.CreateAlignedStore(
          snapshot.mxcsr, stateAddress(offsetof(GuestCpuStateV1, mxcsr), "mxcsr.ptr"),
          llvm::Align(4));
    }
  }

  // Exits with `code` and the pre-instruction state when `condition` holds.
  void exitIf(llvm::Value* condition, LiftExitCode code) { exitIf(condition, code, before_); }

  // Exits with `code`, storing `state` (normally the pre-instruction state).
  void exitIf(llvm::Value* condition, LiftExitCode code, const Snapshot& state) {
    llvm::LLVMContext& context = builder_.getContext();
    llvm::BasicBlock* const exit = llvm::BasicBlock::Create(
        context, code == LiftExitCode::MemoryFault ? "memory.fault" : "instruction.error", function_);
    llvm::BasicBlock* const next = llvm::BasicBlock::Create(context, "continue", function_);
    builder_.CreateCondBr(condition, exit, next);
    builder_.SetInsertPoint(exit);
    storeState(state, builder_.getInt64(instruction_->address.value));
    builder_.CreateRet(builder_.getInt32(static_cast<std::uint32_t>(code)));
    if (code == LiftExitCode::ReturnAddressMismatch) {
      event("handoff", RecoveryEvidence::Unknown, std::nullopt, code);
    }
    builder_.SetInsertPoint(next);
  }

  void commitIndirectTransfer(const DecodedInstruction& instruction, llvm::Value* target);

  llvm::Function* unsignedDivide128();
  std::pair<llvm::Value*, llvm::Value*> divideMagnitude(llvm::Value* high, llvm::Value* low,
                                                        llvm::Value* divisor);

  void liftAlu(const DecodedInstruction& instruction);
  void liftUnary(const DecodedInstruction& instruction);
  void liftWideMultiply(const DecodedInstruction& instruction);
  void liftDivide(const DecodedInstruction& instruction);
  void liftImul(const DecodedInstruction& instruction);
  void liftShift(const DecodedInstruction& instruction);
  void liftPush(const DecodedInstruction& instruction);
  void liftPop(const DecodedInstruction& instruction);
  void liftCmov(const DecodedInstruction& instruction);
  void liftExtend(const DecodedInstruction& instruction);
  void liftBitScan(const DecodedInstruction& instruction);
  void liftDoubleShift(const DecodedInstruction& instruction);
  void liftBitTest(const DecodedInstruction& instruction);
  void liftXadd(const DecodedInstruction& instruction);
  void liftString(const DecodedInstruction& instruction);
  void liftCmpxchg(const DecodedInstruction& instruction);
  void liftSetcc(const DecodedInstruction& instruction);
  llvm::Value* depositExtract(llvm::Value* source, llvm::Value* mask, bool deposit);
  void liftBmi(const DecodedInstruction& instruction);
  void liftSystem(const DecodedInstruction& instruction);
  void liftPushfq(const DecodedInstruction& instruction);
  void liftPopfq(const DecodedInstruction& instruction);
  void liftVector(const DecodedInstruction& instruction);
  void liftScalarFp(const DecodedInstruction& instruction);

  llvm::Module& module_;
  llvm::MDNode* guest_ = nullptr;
  std::map<std::uint64_t, llvm::MDNode*> guests_;
  // Guest instruction of each emitted instruction. LLVM keeps attachments in a
  // hash table, which is wasted work for the many lifts that are discarded at a
  // limit, so publishLiveState() attaches them once the lift is complete.
  std::vector<std::pair<llvm::Instruction*, llvm::MDNode*>> guest_log_;
  std::vector<std::pair<llvm::Instruction*, const llvm::Instruction*>> guest_copies_;
  std::vector<llvm::unique_value> retired_;
  llvm::DenseMap<llvm::Instruction*, llvm::SmallVector<llvm::Metadata*, 4>> pending_events_;
  llvm::IRBuilder<llvm::ConstantFolder, llvm::IRBuilderCallbackInserter> builder_;
  llvm::Function* function_ = nullptr;
  llvm::Argument* state_ = nullptr;
  llvm::Argument* memory_ = nullptr;
  // The host record, or the private copy published by publishLiveState().
  llvm::Value* state_base_ = nullptr;
  llvm::Value* gs_base_ = nullptr;
  llvm::Value* entry_rsp_ = nullptr;
  llvm::Value* read_slot_ = nullptr;
  llvm::Value* vector_slot_ = nullptr;
  llvm::Value* host_call_frame_ = nullptr;
  llvm::Value* call_depth_ = nullptr;
  llvm::Value* call_stack_ = nullptr;
  llvm::Value* call_context_ = nullptr;
  llvm::Function* udiv128_ = nullptr;
  const DecodedInstruction* instruction_ = nullptr;
  Snapshot current_;
  Snapshot before_;
  const PeImage* speculative_image_ = nullptr;
  PathConstraints constraints_;
  llvm::DenseMap<const llvm::Value*, bool> bounded_image_values_;
  bool used_image_bytes_ = false;
  llvm::DenseMap<const llvm::Value*, const PeImport*> import_loads_;
  llvm::DenseMap<llvm::Value*, std::optional<AffineAddress>> affine_addresses_;
  std::map<std::tuple<llvm::Value*, std::uint64_t, std::uint64_t>,
           std::pair<llvm::Value*, std::uint64_t>> aligned_addresses_;
  LiftLimits expansion_limits_{0, 0};
  std::uint64_t* expansion_instructions_ = nullptr;
  std::uint64_t* expansion_bytes_ = nullptr;
  bool track_memory_facts_ = false;
  bool always_faults_ = false;
  std::vector<std::pair<std::uint64_t, unsigned>> absolute_writes_;
  unsigned guest_kind_;
  const LiftOptions& options_;
  DispatchHints hints_;
};

// Internal helper: {quotient, remainder} of the unsigned 128-bit value
// high:low divided by `divisor`, for high < divisor (so the quotient fits in
// 64 bits). Restoring shift-subtract division keeps the lifted module free of
// 128-bit division libcalls.
llvm::Function* StateLifter::unsignedDivide128() {
  if (udiv128_ != nullptr) {
    return udiv128_;
  }
  llvm::LLVMContext& context = builder_.getContext();
  llvm::Type* const i64 = llvm::Type::getInt64Ty(context);
  llvm::StructType* const result_type = llvm::StructType::get(i64, i64);
  udiv128_ = llvm::Function::Create(llvm::FunctionType::get(result_type, {i64, i64, i64}, false),
                                    llvm::Function::InternalLinkage, "mergen.udiv128", module_);
  llvm::Argument* const high = udiv128_->getArg(0);
  llvm::Argument* const low = udiv128_->getArg(1);
  llvm::Argument* const divisor = udiv128_->getArg(2);
  high->setName("high");
  low->setName("low");
  divisor->setName("divisor");

  llvm::BasicBlock* const entry = llvm::BasicBlock::Create(context, "entry", udiv128_);
  llvm::BasicBlock* const loop = llvm::BasicBlock::Create(context, "loop", udiv128_);
  llvm::BasicBlock* const done = llvm::BasicBlock::Create(context, "done", udiv128_);
  llvm::IRBuilder<> b(entry);
  b.CreateBr(loop);

  b.SetInsertPoint(loop);
  llvm::PHINode* const bit_index = b.CreatePHI(i64, 2, "bit");
  llvm::PHINode* const remainder = b.CreatePHI(i64, 2, "remainder");
  llvm::PHINode* const quotient = b.CreatePHI(i64, 2, "quotient");
  llvm::Value* const next_bit = b.CreateAnd(b.CreateLShr(low, bit_index), b.getInt64(1));
  // The 65-bit value remainder:next_bit; `carry` is its top bit.
  llvm::Value* const carry = b.CreateICmpSLT(remainder, b.getInt64(0));
  llvm::Value* const shifted = b.CreateOr(b.CreateShl(remainder, 1), next_bit);
  llvm::Value* const subtract = b.CreateOr(carry, b.CreateICmpUGE(shifted, divisor), "subtract");
  llvm::Value* const next_remainder =
      b.CreateSelect(subtract, b.CreateSub(shifted, divisor), shifted);
  llvm::Value* const next_quotient =
      b.CreateOr(quotient, b.CreateShl(b.CreateZExt(subtract, i64), bit_index));
  llvm::Value* const next_index = b.CreateSub(bit_index, b.getInt64(1));
  bit_index->addIncoming(b.getInt64(63), entry);
  bit_index->addIncoming(next_index, loop);
  remainder->addIncoming(high, entry);
  remainder->addIncoming(next_remainder, loop);
  quotient->addIncoming(b.getInt64(0), entry);
  quotient->addIncoming(next_quotient, loop);
  b.CreateCondBr(b.CreateICmpEQ(bit_index, b.getInt64(0)), done, loop);

  b.SetInsertPoint(done);
  llvm::Value* result = llvm::UndefValue::get(result_type);
  result = b.CreateInsertValue(result, next_quotient, 0);
  result = b.CreateInsertValue(result, next_remainder, 1);
  b.CreateRet(result);
  return udiv128_;
}

// {quotient, remainder} of the unsigned value high:low / divisor, where
// high < divisor has already been checked.
std::pair<llvm::Value*, llvm::Value*> StateLifter::divideMagnitude(llvm::Value* high,
                                                                   llvm::Value* low,
                                                                   llvm::Value* divisor) {
  const unsigned bits = divisor->getType()->getIntegerBitWidth();
  if (bits == 64) {
    llvm::Value* const pair =
        builder_.CreateCall(unsignedDivide128(), {high, low, divisor}, "udiv128");
    return {builder_.CreateExtractValue(pair, 0, "quotient"),
            builder_.CreateExtractValue(pair, 1, "remainder")};
  }
  llvm::Type* const double_type = intType(bits * 2);
  llvm::Value* const dividend = builder_.CreateOr(
      builder_.CreateShl(builder_.CreateZExt(high, double_type), bits),
      builder_.CreateZExt(low, double_type));
  llvm::Value* const wide_divisor = builder_.CreateZExt(divisor, double_type);
  return {builder_.CreateTrunc(builder_.CreateUDiv(dividend, wide_divisor), divisor->getType(),
                               "quotient"),
          builder_.CreateTrunc(builder_.CreateURem(dividend, wide_divisor), divisor->getType(),
                               "remainder")};
}

void StateLifter::liftAlu(const DecodedInstruction& instruction) {
  const Operand& destination = instruction.operands[0];
  const RegisterWidth width = widthOf(destination);
  llvm::Value* const rhs = readOperand(instruction.operands[1], width);
  Opcode opcode = instruction.opcode;
  const bool locked = opcode == Opcode::LockedSub || opcode == Opcode::LockedAdd ||
                      opcode == Opcode::LockedAdc;
  if (opcode == Opcode::LockedSub) {
    opcode = Opcode::Sub;
  } else if (opcode == Opcode::LockedAdd) {
    opcode = Opcode::Add;
  } else if (opcode == Opcode::LockedAdc) {
    opcode = Opcode::Adc;
  }
  llvm::Value* const carry_in =
      opcode == Opcode::Adc || opcode == Opcode::Sbb ? flag(kCarryFlag) : nullptr;
  llvm::Value* addend = rhs;
  if (locked && opcode == Opcode::Sub) {
    addend = builder_.CreateNeg(rhs);
  } else if (locked && carry_in) {
    addend = builder_.CreateAdd(rhs, builder_.CreateZExt(carry_in, rhs->getType()));
  }
  llvm::Value* const lhs =
      locked ? atomicMemory(address(std::get<MemoryOperand>(destination)), width,
                            GuestAtomicMemoryOperation::Add, addend,
                            llvm::ConstantInt::get(typeOf(width), 0))
             : readOperand(destination, width);
  const AluOutcome outcome = emitAluOperation(builder_, opcode, lhs, rhs, carry_in);
  if (!locked && instruction.opcode != Opcode::Cmp && instruction.opcode != Opcode::Test) {
    writeOperand(destination, outcome.result);
  }
  FlagUpdate update;
  update.cf = outcome.carry;
  update.af = outcome.adjust;
  update.of = outcome.overflow;
  setResultFlags(update, outcome.result);
  updateFlags(update);
}

void StateLifter::liftUnary(const DecodedInstruction& instruction) {
  const Operand& operand = instruction.operands[0];
  // A 16-bit BSWAP has an undefined destination; retain it per the ABI.
  if (instruction.opcode == Opcode::Bswap &&
      widthOf(operand) == RegisterWidth::Bits16) {
    return;
  }
  const RegisterWidth width = widthOf(operand);
  llvm::Type* const type = typeOf(width);
  const bool locked = instruction.opcode == Opcode::LockedInc ||
                      instruction.opcode == Opcode::LockedDec;
  llvm::Value* const value =
      locked ? atomicMemory(address(std::get<MemoryOperand>(operand)), width,
                            GuestAtomicMemoryOperation::Add,
                            llvm::ConstantInt::get(type, instruction.opcode == Opcode::LockedInc
                                                            ? 1 : ~std::uint64_t{0}),
                            llvm::ConstantInt::get(type, 0))
             : readOperand(operand, width);

  switch (instruction.opcode) {
  case Opcode::Not:
    writeOperand(operand, builder_.CreateNot(value, "not"));
    return;
  case Opcode::Bswap:
    writeOperand(operand, pureIntrinsic(llvm::Intrinsic::bswap, {value}));
    return;
  case Opcode::Neg: {
    // NEG is 0 - x; its borrow is CF = (x != 0).
    const AluOutcome outcome = emitAluOperation(
        builder_, Opcode::Sub, llvm::ConstantInt::get(type, 0), value, nullptr);
    writeOperand(operand, outcome.result);
    FlagUpdate update;
    update.cf = outcome.carry;
    update.af = outcome.adjust;
    update.of = outcome.overflow;
    setResultFlags(update, outcome.result);
    updateFlags(update);
    return;
  }
  case Opcode::Inc:
  case Opcode::Dec:
  case Opcode::LockedInc:
  case Opcode::LockedDec: {
    // INC/DEC set flags like ADD/SUB 1 but preserve CF.
    const bool increment = instruction.opcode == Opcode::Inc ||
                           instruction.opcode == Opcode::LockedInc;
    const AluOutcome outcome = emitAluOperation(
        builder_, increment ? Opcode::Add : Opcode::Sub, value,
        llvm::ConstantInt::get(type, 1), nullptr);
    if (!locked) {
      writeOperand(operand, outcome.result);
    }
    FlagUpdate update;
    update.af = outcome.adjust;
    update.of = outcome.overflow;
    setResultFlags(update, outcome.result);
    updateFlags(update);
    return;
  }
  default:
    llvm_unreachable("liftUnary called with a non-unary opcode");
  }
}

// MUL / one-operand IMUL: RDX:RAX = RAX * operand. CF = OF = the high half is
// significant. SF, ZF, AF, and PF are architecturally undefined; the ABI
// leaves them unchanged.
void StateLifter::liftWideMultiply(const DecodedInstruction& instruction) {
  const Operand& operand = instruction.operands[0];
  const RegisterWidth width = widthOf(operand);
  const unsigned bits = static_cast<unsigned>(width);
  llvm::Type* const double_type = intType(bits * 2);
  const bool is_signed = instruction.opcode == Opcode::ImulWide;

  llvm::Value* const multiplier = readOperand(operand, width);
  llvm::Value* const multiplicand = read(RegisterOperand{Gpr::Rax, width});
  const auto extend = [&](llvm::Value* value) {
    return is_signed ? builder_.CreateSExt(value, double_type)
                     : builder_.CreateZExt(value, double_type);
  };
  llvm::Value* const product = builder_.CreateMul(extend(multiplicand), extend(multiplier),
                                                  "product");
  if (width == RegisterWidth::Bits8) {
    write(RegisterOperand{Gpr::Rax, RegisterWidth::Bits16}, product);
    llvm::Value* const low_byte = builder_.CreateTrunc(product, builder_.getInt8Ty());
    llvm::Value* const overflow = is_signed
        ? builder_.CreateICmpNE(product,
                                builder_.CreateSExt(low_byte, builder_.getInt16Ty()))
        : builder_.CreateICmpUGT(product, builder_.getInt16(255));
    FlagUpdate update;
    update.cf = overflow;
    update.of = overflow;
    updateFlags(update);
    return;
  }
  llvm::Value* const low = builder_.CreateTrunc(product, typeOf(width), "product.low");
  llvm::Value* const high =
      builder_.CreateTrunc(builder_.CreateLShr(product, bits), typeOf(width), "product.high");
  write(RegisterOperand{Gpr::Rax, width}, low);
  write(RegisterOperand{Gpr::Rdx, width}, high);

  llvm::Value* const significant =
      is_signed ? builder_.CreateICmpNE(product, builder_.CreateSExt(low, double_type))
                : builder_.CreateICmpNE(high, llvm::ConstantInt::get(typeOf(width), 0));
  FlagUpdate update;
  update.cf = significant;
  update.of = significant;
  updateFlags(update);
}

// DIV / IDIV: RAX = RDX:RAX / operand, RDX = remainder. A zero divisor or a
// quotient outside the operand width exits with DivideError. All status
// flags are architecturally undefined; the ABI leaves them unchanged.
void StateLifter::liftDivide(const DecodedInstruction& instruction) {
  const Operand& operand = instruction.operands[0];
  const RegisterWidth width = widthOf(operand);
  const unsigned bits = static_cast<unsigned>(width);
  llvm::Type* const type = typeOf(width);
  const auto constant = [&](std::uint64_t value) { return llvm::ConstantInt::get(type, value); };

  llvm::Value* const divisor = readOperand(operand, width);
  if (const auto* zero = llvm::dyn_cast<llvm::ConstantInt>(divisor);
      zero != nullptr && zero->isZero()) {
    exitIf(builder_.getTrue(), LiftExitCode::DivideError);
    always_faults_ = true;
    return;
  }
  if (width == RegisterWidth::Bits8) {
    llvm::Value* const ax = read(RegisterOperand{Gpr::Rax, RegisterWidth::Bits16});
    const bool signed_division = instruction.opcode == Opcode::Idiv;
    llvm::Type* const wide_type = builder_.getInt32Ty();
    llvm::Value* const wide_dividend = signed_division
        ? builder_.CreateSExt(ax, wide_type) : builder_.CreateZExt(ax, wide_type);
    llvm::Value* const wide_divisor = signed_division
        ? builder_.CreateSExt(divisor, wide_type) : builder_.CreateZExt(divisor, wide_type);
    exitIf(builder_.CreateICmpEQ(divisor, builder_.getInt8(0)),
           LiftExitCode::DivideError);
    llvm::Value* const wide_quotient = signed_division
        ? builder_.CreateSDiv(wide_dividend, wide_divisor)
        : builder_.CreateUDiv(wide_dividend, wide_divisor);
    llvm::Value* const quotient_byte =
        builder_.CreateTrunc(wide_quotient, builder_.getInt8Ty());
    exitIf(signed_division
               ? builder_.CreateICmpNE(
                     wide_quotient, builder_.CreateSExt(quotient_byte, wide_type))
               : builder_.CreateICmpUGT(wide_quotient, builder_.getInt32(255)),
           LiftExitCode::DivideError);
    llvm::Value* const wide_remainder = signed_division
        ? builder_.CreateSRem(wide_dividend, wide_divisor)
        : builder_.CreateURem(wide_dividend, wide_divisor);
    llvm::Value* const ax_result = builder_.CreateOr(
        builder_.CreateZExt(quotient_byte, builder_.getInt16Ty()),
        builder_.CreateShl(
            builder_.CreateZExt(builder_.CreateTrunc(wide_remainder, builder_.getInt8Ty()),
                                builder_.getInt16Ty()), 8));
    write(RegisterOperand{Gpr::Rax, RegisterWidth::Bits16}, ax_result);
    return;
  }
  llvm::Value* const high = read(RegisterOperand{Gpr::Rdx, width});
  llvm::Value* const low = read(RegisterOperand{Gpr::Rax, width});

  llvm::Value* quotient = nullptr;
  llvm::Value* remainder = nullptr;
  if (instruction.opcode == Opcode::Div) {
    // high < divisor rules out both a zero divisor and quotient overflow.
    exitIf(builder_.CreateICmpUGE(high, divisor, "divide.overflow"), LiftExitCode::DivideError);
    std::tie(quotient, remainder) = divideMagnitude(high, low, divisor);
  } else {
    // Divide magnitudes, then apply signs and check the signed quotient range.
    llvm::Type* const double_type = intType(bits * 2);
    llvm::Value* const dividend_negative = msb(high);
    llvm::Value* const divisor_negative = msb(divisor);
    llvm::Value* const dividend = builder_.CreateOr(
        builder_.CreateShl(builder_.CreateZExt(high, double_type), bits),
        builder_.CreateZExt(low, double_type));
    llvm::Value* const dividend_magnitude = builder_.CreateSelect(
        dividend_negative, builder_.CreateNeg(dividend), dividend, "dividend.magnitude");
    llvm::Value* const magnitude_high =
        builder_.CreateTrunc(builder_.CreateLShr(dividend_magnitude, bits), type);
    llvm::Value* const magnitude_low = builder_.CreateTrunc(dividend_magnitude, type);
    llvm::Value* const divisor_magnitude = builder_.CreateSelect(
        divisor_negative, builder_.CreateNeg(divisor), divisor, "divisor.magnitude");
    exitIf(builder_.CreateICmpUGE(magnitude_high, divisor_magnitude, "divide.overflow"),
           LiftExitCode::DivideError);

    const auto [unsigned_quotient, unsigned_remainder] =
        divideMagnitude(magnitude_high, magnitude_low, divisor_magnitude);
    llvm::Value* const quotient_negative =
        builder_.CreateXor(dividend_negative, divisor_negative);
    const std::uint64_t sign_bit = 1ULL << (bits - 1);
    llvm::Value* const limit =
        builder_.CreateSelect(quotient_negative, constant(sign_bit), constant(sign_bit - 1));
    exitIf(builder_.CreateICmpUGT(unsigned_quotient, limit, "quotient.overflow"),
           LiftExitCode::DivideError);
    quotient = builder_.CreateSelect(quotient_negative, builder_.CreateNeg(unsigned_quotient),
                                     unsigned_quotient, "quotient");
    remainder = builder_.CreateSelect(dividend_negative, builder_.CreateNeg(unsigned_remainder),
                                      unsigned_remainder, "remainder");
  }
  write(RegisterOperand{Gpr::Rax, width}, quotient);
  write(RegisterOperand{Gpr::Rdx, width}, remainder);
}

// Two/three-operand IMUL: dst = truncate(src1 * src2). CF = OF = the signed
// product does not fit; SF, ZF, AF, and PF are left unchanged (undefined).
void StateLifter::liftImul(const DecodedInstruction& instruction) {
  const auto& destination = std::get<RegisterOperand>(instruction.operands[0]);
  const RegisterWidth width = destination.width;
  llvm::Type* const double_type = intType(static_cast<unsigned>(width) * 2);

  llvm::Value* lhs = nullptr;
  llvm::Value* rhs = nullptr;
  if (instruction.operands.size() == 3) {
    lhs = readOperand(instruction.operands[1], width);
    rhs = readOperand(instruction.operands[2], width);
  } else {
    rhs = readOperand(instruction.operands[1], width);
    lhs = read(destination);
  }
  llvm::Value* const product = builder_.CreateMul(builder_.CreateSExt(lhs, double_type),
                                                  builder_.CreateSExt(rhs, double_type),
                                                  "product");
  llvm::Value* const result = builder_.CreateTrunc(product, typeOf(width), "imul");
  write(destination, result);

  llvm::Value* const overflow =
      builder_.CreateICmpNE(product, builder_.CreateSExt(result, double_type));
  FlagUpdate update;
  update.cf = overflow;
  update.of = overflow;
  updateFlags(update);
}

// Shifts and rotates mask the encoded count to 5 bits (6 for 64-bit). Narrow
// rotates then reduce the operand rotation modulo its width (or width + 1 for
// RCL/RCR). A zero masked count preserves flags; a full-width ROL/ROR still
// updates CF even when the result equals the original operand.
void StateLifter::liftShift(const DecodedInstruction& instruction) {
  const Operand& destination = instruction.operands[0];
  const RegisterWidth width = widthOf(destination);
  const unsigned bits = static_cast<unsigned>(width);
  llvm::Type* const type = typeOf(width);
  const auto constant = [&](std::uint64_t value) { return llvm::ConstantInt::get(type, value); };

  llvm::Value* raw_count = nullptr;
  if (const auto* reg = std::get_if<RegisterOperand>(&instruction.operands[1])) {
    raw_count = read(*reg);
  } else {
    raw_count = builder_.getInt8(
        static_cast<std::uint8_t>(std::get<ImmediateOperand>(instruction.operands[1]).value));
  }
  llvm::Value* const masked =
      builder_.CreateAnd(raw_count, builder_.getInt8(bits == 64 ? 0x3f : 0x1f), "count.masked");
  llvm::Value* effective = masked;
  if (bits < 32) {
    if (instruction.opcode == Opcode::Rol || instruction.opcode == Opcode::Ror) {
      effective = builder_.CreateAnd(masked, builder_.getInt8(bits - 1), "count");
    } else if (instruction.opcode == Opcode::Rcl || instruction.opcode == Opcode::Rcr) {
      effective = builder_.CreateURem(masked, builder_.getInt8(bits + 1), "count");
    }
  }
  llvm::Value* const count = builder_.CreateZExt(effective, type);
  llvm::Value* const count_is_zero =
      builder_.CreateICmpEQ(effective, builder_.getInt8(0));
  llvm::Value* const count_is_one =
      builder_.CreateICmpEQ(masked, builder_.getInt8(1));
  // Bit positions derived from the count, kept in range when the count is 0.
  llvm::Value* const count_minus_one =
      builder_.CreateAnd(builder_.CreateSub(count, constant(1)), constant(bits - 1));
  llvm::Value* const width_minus_count =
      builder_.CreateAnd(builder_.CreateSub(constant(bits), count), constant(bits - 1));

  llvm::Value* const value = readOperand(destination, width);
  llvm::Value* const old_overflow = flag(kOverflowFlag);
  const auto overflowWhenOne = [&](llvm::Value* defined) {
    return builder_.CreateSelect(count_is_one, defined, old_overflow);
  };

  if (bits < 32 && (instruction.opcode == Opcode::Shl ||
                    instruction.opcode == Opcode::Shr ||
                    instruction.opcode == Opcode::Sar)) {
    // Every masked count fits i32, including counts at or above the operand
    // width. Sign extension makes SAR saturate without an oversized shift.
    llvm::Value* const wide_count = builder_.CreateZExt(masked, builder_.getInt32Ty());
    llvm::Value* const wide_value =
        instruction.opcode == Opcode::Sar
            ? builder_.CreateSExt(value, builder_.getInt32Ty())
            : builder_.CreateZExt(value, builder_.getInt32Ty());
    llvm::Value* const shifted =
        instruction.opcode == Opcode::Shl ? builder_.CreateShl(wide_value, wide_count)
        : instruction.opcode == Opcode::Shr ? builder_.CreateLShr(wide_value, wide_count)
                                           : builder_.CreateAShr(wide_value, wide_count);
    llvm::Value* const result = builder_.CreateTrunc(shifted, type, "shift.narrow");
    llvm::Value* const outside_width =
        builder_.CreateICmpUGE(masked, builder_.getInt8(bits));
    FlagUpdate update;
    llvm::Value* const last_bit =
        bitAt(value, instruction.opcode == Opcode::Shl ? width_minus_count
                                                       : count_minus_one);
    update.cf = builder_.CreateSelect(
        outside_width, instruction.opcode == Opcode::Sar ? msb(value) : flag(kCarryFlag),
        last_bit);
    update.of = overflowWhenOne(
        instruction.opcode == Opcode::Shl ? builder_.CreateXor(msb(result), update.cf)
        : instruction.opcode == Opcode::Shr ? msb(value) : builder_.getFalse());
    setResultFlags(update, result);
    if (std::holds_alternative<MemoryOperand>(destination)) {
      writeOperandConditionally(destination, result, builder_.CreateNot(count_is_zero));
    } else {
      writeOperand(destination, result);
    }
    updateFlags(update, count_is_zero);
    return;
  }

  llvm::Value* result = nullptr;
  FlagUpdate update;
  switch (instruction.opcode) {
  case Opcode::Shl:
    result = builder_.CreateShl(value, count, "shl");
    update.cf = bitAt(value, width_minus_count);
    update.of = overflowWhenOne(builder_.CreateXor(msb(result), update.cf));
    setResultFlags(update, result);
    break;
  case Opcode::Shr:
    result = builder_.CreateLShr(value, count, "shr");
    update.cf = bitAt(value, count_minus_one);
    update.of = overflowWhenOne(msb(value));
    setResultFlags(update, result);
    break;
  case Opcode::Sar:
    result = builder_.CreateAShr(value, count, "sar");
    update.cf = bitAt(value, count_minus_one);
    update.of = overflowWhenOne(builder_.getFalse());
    setResultFlags(update, result);
    break;
  case Opcode::Rol:
    result = pureIntrinsic(llvm::Intrinsic::fshl, {value, value, count}, "rol");
    update.cf = builder_.CreateTrunc(result, builder_.getInt1Ty());
    update.of = overflowWhenOne(builder_.CreateXor(msb(result), update.cf));
    break;
  case Opcode::Ror:
    result = pureIntrinsic(llvm::Intrinsic::fshr, {value, value, count}, "ror");
    update.cf = msb(result);
    update.of = overflowWhenOne(
        builder_.CreateXor(msb(result), bitAt(result, constant(bits - 2))));
    break;
  case Opcode::Rcl:
  case Opcode::Rcr: {
    // Rotate the (bits + 1)-bit value CF:dst.
    llvm::Type* const carry_type = intType(bits + 1);
    llvm::Value* const carry_in = flag(kCarryFlag);
    llvm::Value* const combined = builder_.CreateOr(
        builder_.CreateZExt(value, carry_type),
        builder_.CreateShl(builder_.CreateZExt(carry_in, carry_type), bits));
    // Explicit shifts avoid odd-width funnel shifts. The effective count has
    // already been reduced modulo width + 1 for narrow RCL/RCR.
    llvm::Value* const carry_count = builder_.CreateZExt(effective, carry_type);
    llvm::Value* const opposite_count = builder_.CreateSelect(
        count_is_zero, llvm::ConstantInt::get(carry_type, 0),
        builder_.CreateSub(llvm::ConstantInt::get(carry_type, bits + 1), carry_count));
    const bool left = instruction.opcode == Opcode::Rcl;
    llvm::Value* const rotated =
        left ? builder_.CreateOr(builder_.CreateShl(combined, carry_count),
                                 builder_.CreateLShr(combined, opposite_count), "rcl")
             : builder_.CreateOr(builder_.CreateLShr(combined, carry_count),
                                 builder_.CreateShl(combined, opposite_count), "rcr");
    result = builder_.CreateTrunc(rotated, type);
    update.cf = builder_.CreateTrunc(builder_.CreateLShr(rotated, bits), builder_.getInt1Ty());
    update.of = overflowWhenOne(left ? builder_.CreateXor(msb(result), update.cf)
                                     : builder_.CreateXor(msb(value), carry_in));
    break;
  }
  default:
    llvm_unreachable("liftShift called with a non-shift opcode");
  }
  writeOperand(destination, result);
  llvm::Value* const flags_unchanged =
      instruction.opcode == Opcode::Rol || instruction.opcode == Opcode::Ror
          ? builder_.CreateICmpEQ(masked, builder_.getInt8(0))
          : count_is_zero;
  updateFlags(update, flags_unchanged);
}

// PUSH reads the operand with the old RSP, then stores at RSP - operand bytes.
void StateLifter::liftPush(const DecodedInstruction& instruction) {
  const RegisterWidth width = std::holds_alternative<ImmediateOperand>(instruction.operands[0])
                                  ? instruction.stack_width : widthOf(instruction.operands[0]);
  llvm::Value* const value = readOperand(instruction.operands[0], width);
  llvm::Value* const top = builder_.CreateSub(
      read64(Gpr::Rsp), builder_.getInt64(static_cast<unsigned>(width) / 8), "rsp.push");
  store(top, value);
  write(RegisterOperand{Gpr::Rsp, RegisterWidth::Bits64}, top);
}

// POP reads from the old RSP, then increments RSP before addressing a memory
// destination; POP RSP keeps the popped value.
void StateLifter::liftPop(const DecodedInstruction& instruction) {
  const RegisterWidth width = widthOf(instruction.operands[0]);
  llvm::Value* const rsp = read64(Gpr::Rsp);
  llvm::Value* const value = load(rsp, width);
  write(RegisterOperand{Gpr::Rsp, RegisterWidth::Bits64},
        builder_.CreateAdd(rsp, builder_.getInt64(static_cast<unsigned>(width) / 8), "rsp.pop"));
  writeOperand(instruction.operands[0], value);
}

// CMOVcc reads its source even when the condition is false. A 32-bit CMOV
// zero-extends the destination's selected value in both cases.
void StateLifter::liftCmov(const DecodedInstruction& instruction) {
  const auto& destination = std::get<RegisterOperand>(instruction.operands[0]);
  llvm::Value* const source = readOperand(instruction.operands[1], destination.width);
  const unsigned code =
      static_cast<unsigned>(instruction.opcode) - static_cast<unsigned>(Opcode::CmovO);
  write(destination,
        builder_.CreateSelect(condition(code), source, read(destination), "cmov"));
}

void StateLifter::liftExtend(const DecodedInstruction& instruction) {
  const auto& destination = std::get<RegisterOperand>(instruction.operands[0]);
  const RegisterWidth source_width = widthOf(instruction.operands[1]);
  llvm::Value* const source = readOperand(instruction.operands[1], source_width);
  write(destination, instruction.opcode == Opcode::Movzx
                         ? builder_.CreateZExt(source, typeOf(destination.width), "movzx")
                         : builder_.CreateSExt(source, typeOf(destination.width), "movsx"));
}

void StateLifter::liftBitScan(const DecodedInstruction& instruction) {
  const auto& destination = std::get<RegisterOperand>(instruction.operands[0]);
  llvm::Value* const source = readOperand(instruction.operands[1], destination.width);
  llvm::Type* const type = source->getType();
  llvm::Value* const zero =
      builder_.CreateICmpEQ(source, llvm::ConstantInt::get(type, 0), "source.zero");
  llvm::Value* result = nullptr;

  if (instruction.opcode == Opcode::Popcnt) {
    result = pureIntrinsic(llvm::Intrinsic::ctpop, {source}, "popcnt");
    write(destination, result);
    FlagUpdate update;
    update.cf = builder_.getFalse();
    update.pf = builder_.getFalse();
    update.af = builder_.getFalse();
    update.zf = zero;
    update.sf = builder_.getFalse();
    update.of = builder_.getFalse();
    updateFlags(update);
    return;
  }

  const bool count_leading =
      instruction.opcode == Opcode::Lzcnt || instruction.opcode == Opcode::Bsr;
  llvm::Value* const count = builder_.CreateIntrinsic(
      count_leading ? llvm::Intrinsic::ctlz : llvm::Intrinsic::cttz, {type},
      {source, builder_.getFalse()}, nullptr, "bit.count");
  if (instruction.opcode == Opcode::Lzcnt || instruction.opcode == Opcode::Tzcnt) {
    write(destination, count);
    FlagUpdate update;
    update.cf = zero;
    update.zf =
        builder_.CreateICmpEQ(count, llvm::ConstantInt::get(type, 0), "result.zero");
    updateFlags(update);
    return;
  }

  result = instruction.opcode == Opcode::Bsf
               ? count
               : builder_.CreateSub(
                     llvm::ConstantInt::get(type, type->getIntegerBitWidth() - 1), count,
                     "bsr");
  // BSF/BSR leave the destination undefined for a zero source. ABI v0 keeps
  // the old destination rather than manufacturing an arbitrary value.
  writeConditionally(destination, result, builder_.CreateNot(zero));
  FlagUpdate update;
  update.zf = zero;
  updateFlags(update);
}

void StateLifter::liftDoubleShift(const DecodedInstruction& instruction) {
  const Operand& destination = instruction.operands[0];
  const RegisterWidth width = widthOf(destination);
  const unsigned bits = static_cast<unsigned>(width);
  llvm::Type* const type = typeOf(width);
  const auto constant = [&](std::uint64_t value) {
    return llvm::ConstantInt::get(type, value);
  };

  llvm::Value* raw_count = nullptr;
  if (const auto* reg = std::get_if<RegisterOperand>(&instruction.operands[2])) {
    raw_count = read(*reg);
  } else {
    raw_count = builder_.getInt8(
        static_cast<std::uint8_t>(std::get<ImmediateOperand>(instruction.operands[2]).value));
  }
  llvm::Value* const masked = builder_.CreateAnd(
      raw_count, builder_.getInt8(bits == 64 ? 0x3f : 0x1f), "count");
  llvm::Value* const count = builder_.CreateZExt(masked, type);
  llvm::Value* const count_is_zero =
      builder_.CreateICmpEQ(masked, builder_.getInt8(0), "count.zero");
  llvm::Value* const count_is_one =
      builder_.CreateICmpEQ(masked, builder_.getInt8(1), "count.one");

  if (bits == 16) {
    // Compose in i32 so counts 0..31 never create a width-sized LLVM shift.
    // Counts above 16 have undefined destination/flags; the ABI retains both.
    llvm::Value* const old_destination = readOperand(destination, width);
    llvm::Value* const source = read(std::get<RegisterOperand>(instruction.operands[1]));
    llvm::Value* const wide_destination =
        builder_.CreateZExt(old_destination, builder_.getInt32Ty());
    llvm::Value* const wide_source = builder_.CreateZExt(source, builder_.getInt32Ty());
    llvm::Value* const wide_count = builder_.CreateZExt(masked, builder_.getInt32Ty());
    const bool left = instruction.opcode == Opcode::Shld;
    llvm::Value* const combined = builder_.CreateOr(
        builder_.CreateShl(left ? wide_destination : wide_source, 16),
        left ? wide_source : wide_destination);
    llvm::Value* const shifted =
        left ? builder_.CreateLShr(builder_.CreateShl(combined, wide_count), 16)
             : builder_.CreateLShr(combined, wide_count);
    llvm::Value* const result = builder_.CreateTrunc(shifted, type, "double.shift.narrow");
    llvm::Value* const unchanged = builder_.CreateOr(
        count_is_zero, builder_.CreateICmpUGT(masked, builder_.getInt8(16)));
    FlagUpdate update;
    llvm::Value* const carry_position = builder_.CreateAnd(
        left ? builder_.CreateSub(constant(bits), count)
             : builder_.CreateSub(count, constant(1)),
        constant(bits - 1));
    update.cf = bitAt(old_destination, carry_position);
    update.of = builder_.CreateSelect(
        count_is_one,
        left ? builder_.CreateXor(msb(result), update.cf)
             : builder_.CreateXor(msb(old_destination), msb(result)),
        flag(kOverflowFlag));
    setResultFlags(update, result);
    writeOperandConditionally(destination, result, builder_.CreateNot(unchanged));
    updateFlags(update, unchanged);
    return;
  }
  llvm::Value* const opposite = builder_.CreateSelect(
      count_is_zero, constant(0), builder_.CreateSub(constant(bits), count),
      "opposite.count");
  llvm::Value* const low_position = builder_.CreateSelect(
      count_is_zero, constant(0), builder_.CreateSub(count, constant(1)));

  llvm::Value* const old_destination = readOperand(destination, width);
  llvm::Value* const source = read(std::get<RegisterOperand>(instruction.operands[1]));
  llvm::Value* result = nullptr;
  FlagUpdate update;
  if (instruction.opcode == Opcode::Shld) {
    result = builder_.CreateOr(builder_.CreateShl(old_destination, count),
                               builder_.CreateLShr(source, opposite), "shld");
    update.cf = bitAt(old_destination, opposite);
    update.of = builder_.CreateSelect(
        count_is_one, builder_.CreateXor(msb(result), update.cf),
        flag(kOverflowFlag));
  } else {
    result = builder_.CreateOr(builder_.CreateLShr(old_destination, count),
                               builder_.CreateShl(source, opposite), "shrd");
    update.cf = bitAt(old_destination, low_position);
    update.of = builder_.CreateSelect(
        count_is_one, builder_.CreateXor(msb(old_destination), msb(result)),
        flag(kOverflowFlag));
  }
  setResultFlags(update, result);
  result = builder_.CreateSelect(count_is_zero, old_destination, result,
                                 "double.shift.result");
  if (std::holds_alternative<RegisterOperand>(destination)) {
    // Even a zero-count 32-bit register form performs the architectural
    // destination write and therefore clears the upper 32 bits.
    writeOperand(destination, result);
  } else {
    writeOperandConditionally(destination, result, builder_.CreateNot(count_is_zero));
  }
  updateFlags(update, count_is_zero);
}

void StateLifter::liftBitTest(const DecodedInstruction& instruction) {
  const Operand& destination = instruction.operands[0];
  const RegisterWidth width = widthOf(destination);
  const unsigned bits = static_cast<unsigned>(width);
  llvm::Type* const type = typeOf(width);
  const auto* index_reg = std::get_if<RegisterOperand>(&instruction.operands[1]);
  llvm::Value* const index = index_reg
      ? read(*index_reg)
      : llvm::ConstantInt::get(
            type, std::get<ImmediateOperand>(instruction.operands[1]).value);
  llvm::Value* const position =
      builder_.CreateAnd(index, llvm::ConstantInt::get(type, bits - 1), "bit.position");
  llvm::Value* value = nullptr;
  if (const auto* memory = std::get_if<MemoryOperand>(&destination)) {
    llvm::Value* location = address(*memory);
    if (index_reg) {
      llvm::Value* const displacement = builder_.CreateSExt(index, builder_.getInt64Ty());
      location = builder_.CreateAdd(
          location,
          builder_.CreateMul(
              builder_.CreateAShr(displacement, bits == 16 ? 4 : bits == 32 ? 5 : 6),
              builder_.getInt64(bits / 8)), "bit.location");
    }
    if (instruction.opcode == Opcode::Bt) {
      value = load(location, width);
    } else {
      const GuestAtomicMemoryOperation operation =
          instruction.opcode == Opcode::Bts ? GuestAtomicMemoryOperation::BitSet
          : instruction.opcode == Opcode::Btr ? GuestAtomicMemoryOperation::BitReset
                                              : GuestAtomicMemoryOperation::BitComplement;
      value = atomicMemory(location, width, operation, position,
                           llvm::ConstantInt::get(type, 0));
    }
  } else {
    const auto& reg = std::get<RegisterOperand>(destination);
    value = read(reg);
  }
  FlagUpdate update;
  update.cf = bitAt(value, position);
  updateFlags(update);
  if (instruction.opcode == Opcode::Bt ||
      std::holds_alternative<MemoryOperand>(destination)) {
    return;
  }
  llvm::Value* const mask = builder_.CreateShl(llvm::ConstantInt::get(type, 1), position);
  llvm::Value* result = nullptr;
  switch (instruction.opcode) {
  case Opcode::Btr: result = builder_.CreateAnd(value, builder_.CreateNot(mask)); break;
  case Opcode::Bts: result = builder_.CreateOr(value, mask); break;
  case Opcode::Btc: result = builder_.CreateXor(value, mask); break;
  default: llvm_unreachable("validated bit-test opcode lacks semantics");
  }
  write(std::get<RegisterOperand>(destination), result);
}

void StateLifter::liftXadd(const DecodedInstruction& instruction) {
  const Operand& destination = instruction.operands[0];
  const auto& source = std::get<RegisterOperand>(instruction.operands[1]);
  llvm::Value* const source_value = read(source);
  llvm::Value* const destination_value =
      std::holds_alternative<MemoryOperand>(destination)
          ? atomicMemory(address(std::get<MemoryOperand>(destination)), source.width,
                         GuestAtomicMemoryOperation::Add, source_value,
                         llvm::ConstantInt::get(typeOf(source.width), 0))
          : read(std::get<RegisterOperand>(destination));
  const AluOutcome outcome =
      emitAluOperation(builder_, Opcode::Add, destination_value, source_value, nullptr);
  write(source, destination_value);
  if (const auto* reg = std::get_if<RegisterOperand>(&destination)) {
    write(*reg, outcome.result);
  }
  FlagUpdate update;
  update.cf = outcome.carry;
  update.af = outcome.adjust;
  update.of = outcome.overflow;
  setResultFlags(update, outcome.result);
  updateFlags(update);
}

void StateLifter::liftCmpxchg(const DecodedInstruction& instruction) {
  const Operand& destination = instruction.operands[0];
  const auto& source = std::get<RegisterOperand>(instruction.operands[1]);
  const RegisterOperand accumulator{Gpr::Rax, source.width};
  llvm::Value* const source_value = read(source);
  llvm::Value* const accumulator_value = read(accumulator);
  llvm::Value* const destination_value =
      std::holds_alternative<MemoryOperand>(destination)
          ? atomicMemory(address(std::get<MemoryOperand>(destination)), source.width,
                         GuestAtomicMemoryOperation::CompareExchange, source_value,
                         accumulator_value)
          : read(std::get<RegisterOperand>(destination));
  const AluOutcome outcome = emitAluOperation(
      builder_, Opcode::Cmp, accumulator_value, destination_value, nullptr);
  llvm::Value* const equal = builder_.CreateICmpEQ(
      outcome.result, llvm::ConstantInt::get(outcome.result->getType(), 0), "equal");
  // A failed register comparison does not write the destination, including
  // its upper half in the 32-bit form.
  if (const auto* reg = std::get_if<RegisterOperand>(&destination)) {
    writeConditionally(*reg, source_value, equal);
  }
  if (!std::holds_alternative<RegisterOperand>(destination) ||
      std::get<RegisterOperand>(destination).reg != Gpr::Rax ||
      std::get<RegisterOperand>(destination).high_byte) {
    writeConditionally(accumulator, destination_value, builder_.CreateNot(equal));
  }
  FlagUpdate update;
  update.cf = outcome.carry;
  update.af = outcome.adjust;
  update.of = outcome.overflow;
  setResultFlags(update, outcome.result);
  updateFlags(update);
}

void StateLifter::liftSetcc(const DecodedInstruction& instruction) {
  const unsigned code =
      static_cast<unsigned>(instruction.opcode) - static_cast<unsigned>(Opcode::SetO);
  writeOperand(instruction.operands[0],
               builder_.CreateZExt(condition(code), builder_.getInt8Ty(), "setcc"));
}

void StateLifter::liftPushfq(const DecodedInstruction& instruction) {
  constexpr std::uint64_t cleared = (1ULL << 16) | (1ULL << 17); // RF and VM
  const RegisterWidth width = instruction.stack_width;
  llvm::Value* value = builder_.CreateAnd(
      builder_.CreateOr(readFlags(), builder_.getInt64(1ULL << 1)),
      builder_.getInt64(~cleared), "pushfq.value");
  if (width == RegisterWidth::Bits16) {
    value = builder_.CreateTrunc(value, builder_.getInt16Ty());
  }
  llvm::Value* const top = builder_.CreateSub(
      read64(Gpr::Rsp), builder_.getInt64(static_cast<unsigned>(width) / 8), "rsp.pushfq");
  store(top, value);
  write(RegisterOperand{Gpr::Rsp, RegisterWidth::Bits64}, top);
}

void StateLifter::liftPopfq(const DecodedInstruction& instruction) {
  constexpr std::uint64_t user_writable =
      kStatusFlagMask | (1ULL << 8) | (1ULL << kDirectionFlag) |
      (1ULL << 14) | (1ULL << 18) | (1ULL << 21); // TF, DF, NT, AC, ID
  const RegisterWidth width = instruction.stack_width;
  llvm::Value* const rsp = read64(Gpr::Rsp);
  llvm::Value* const loaded = load(rsp, width);
  llvm::Value* const value = width == RegisterWidth::Bits16
                                 ? builder_.CreateZExt(loaded, builder_.getInt64Ty())
                                 : loaded;
  write(RegisterOperand{Gpr::Rsp, RegisterWidth::Bits64},
        builder_.CreateAdd(rsp, builder_.getInt64(static_cast<unsigned>(width) / 8),
                           "rsp.popfq"));

  llvm::Value* const old_flags = readFlags();
  replaceFlagBits(value, width == RegisterWidth::Bits16
                             ? user_writable & 0xffffU : user_writable);
  // User-mode POPFQ can update IF only when the existing IOPL is 3. IOPL
  // itself, RF, VM, VIF, VIP, and reserved bits remain unchanged.
  llvm::Value* const iopl_allows_if = builder_.CreateICmpEQ(
      builder_.CreateAnd(old_flags, builder_.getInt64(3ULL << 12)),
      builder_.getInt64(3ULL << 12), "popfq.if.writable");
  llvm::Value* const with_if = builder_.CreateOr(
      builder_.CreateAnd(current_.rflags, builder_.getInt64(~(1ULL << 9))),
      builder_.CreateAnd(value, builder_.getInt64(1ULL << 9)), "popfq.with.if");
  current_.rflags =
      builder_.CreateSelect(iopl_allows_if, with_if, current_.rflags, "popfq.flags");
}

void StateLifter::liftString(const DecodedInstruction& instruction) {
  const RegisterWidth width = widthOf(instruction.operands[0]);
  const bool compare = instruction.opcode == Opcode::Scas ||
                       instruction.opcode == Opcode::Cmps;
  const RegisterOperand di{Gpr::Rdi, RegisterWidth::Bits64};
  const RegisterOperand si{Gpr::Rsi, RegisterWidth::Bits64};
  const RegisterOperand count{Gpr::Rcx, RegisterWidth::Bits64};
  const RegisterOperand accumulator{Gpr::Rax, width};
  const bool repeated = instruction.repeat != DecodedInstruction::Repeat::None;
  if (repeated && !compare &&
      expansion_instructions_ != nullptr) {
    const auto* iterations = llvm::dyn_cast<llvm::ConstantInt>(read64(Gpr::Rcx));
    const auto* backwards = llvm::dyn_cast<llvm::ConstantInt>(flag(kDirectionFlag));
    if (iterations != nullptr && backwards != nullptr) {
      const std::uint64_t count_value = iterations->getZExtValue();
      const std::uint64_t extra = count_value == 0 ? 0 : count_value - 1;
      const std::uint64_t remaining_instructions =
          expansion_limits_.max_instructions - *expansion_instructions_;
      const std::uint64_t remaining_bytes =
          expansion_limits_.max_bytes - *expansion_bytes_;
      if (extra <= remaining_instructions &&
          extra <= remaining_bytes / instruction.length) {
        *expansion_instructions_ += extra;
        *expansion_bytes_ += extra * instruction.length;
        const std::uint64_t size = static_cast<unsigned>(width) / 8;
        llvm::Value* const step =
            builder_.getInt64(backwards->isZero() ? size : 0 - size);
        for (std::uint64_t index = 0; index < count_value; ++index) {
          // Both accesses in one MOVS iteration fault at the same prestate.
          // Advance the prefix only after its destination write succeeds.
          before_ = current_;
          llvm::Value* const destination = read64(Gpr::Rdi);
          if (instruction.opcode == Opcode::Movs) {
            llvm::Value* const source = read64(Gpr::Rsi);
            store(destination, load(source, width));
            write(si, builder_.CreateAdd(source, step));
          } else {
            store(destination, read(accumulator));
          }
          write(di, builder_.CreateAdd(destination, step));
          write(count, builder_.getInt64(count_value - index - 1));
        }
        return;
      }
    }
  }
  const bool track_memory_facts_before = track_memory_facts_;
  llvm::BasicBlock* loop = nullptr;
  llvm::BasicBlock* body = nullptr;
  llvm::BasicBlock* done = nullptr;
  Snapshot unchanged;
  if (repeated) {
    track_memory_facts_ = false;
    // Values may change, but ranges written earlier never become image bytes.
    std::erase_if(current_.memory_facts, [](MemoryFact& fact) {
      fact.value = nullptr;
      return fact.base != nullptr;
    });
    // A completed iteration is committed at the original instruction RIP.
    // A later callback fault then exposes precisely the completed prefix.
    storeState(current_, builder_.getInt64(instruction.address.value));
    loop = llvm::BasicBlock::Create(builder_.getContext(), "rep.check", function_);
    body = llvm::BasicBlock::Create(builder_.getContext(), "rep.body", function_);
    done = llvm::BasicBlock::Create(builder_.getContext(), "rep.done", function_);
    builder_.CreateBr(loop);
    builder_.SetInsertPoint(loop);
    // Only the count, pointers and comparison flags change per iteration. Every
    // other cached value dominates the loop and was committed above.
    unchanged = current_;
    unchanged.dirty = {};
    unchanged.xmm_dirty = {};
    unchanged.rflags_dirty = false;
    unchanged.mxcsr_dirty = false;
    for (const Gpr reg : {Gpr::Rcx, Gpr::Rsi, Gpr::Rdi}) {
      unchanged.registers[static_cast<std::size_t>(reg)] = nullptr;
    }
    if (compare) {
      unchanged.rflags = nullptr;
    }
    current_ = unchanged;
    before_ = current_;
    llvm::Value* const remaining = read64(Gpr::Rcx);
    builder_.CreateCondBr(builder_.CreateICmpNE(remaining, builder_.getInt64(0)),
                          body, done);
    builder_.SetInsertPoint(body);
    before_ = current_;
  }

  llvm::Value* const step = builder_.CreateSelect(
      flag(kDirectionFlag),
      builder_.getInt64(-(static_cast<std::uint64_t>(width) / 8)),
      builder_.getInt64(static_cast<std::uint64_t>(width) / 8));
  if (instruction.opcode == Opcode::Lods) {
    llvm::Value* const si_value = read64(Gpr::Rsi);
    write(accumulator, load(si_value, width));
    write(si, builder_.CreateAdd(si_value, step));
    return;
  }
  llvm::Value* const di_value = read64(Gpr::Rdi);
  if (instruction.opcode == Opcode::Movs) {
    llvm::Value* const si_value = read64(Gpr::Rsi);
    llvm::Value* const value = load(si_value, width);
    store(di_value, value);
    write(si, builder_.CreateAdd(si_value, step));
  } else if (instruction.opcode == Opcode::Stos) {
    store(di_value, read(accumulator));
  } else {
    llvm::Value* const si_value = instruction.opcode == Opcode::Cmps ? read64(Gpr::Rsi) : nullptr;
    llvm::Value* const lhs = si_value ? load(si_value, width) : read(accumulator);
    llvm::Value* const rhs = load(di_value, width);
    if (si_value) {
      write(si, builder_.CreateAdd(si_value, step));
    }
    const AluOutcome outcome =
        emitAluOperation(builder_, Opcode::Cmp, lhs, rhs, nullptr);
    FlagUpdate update;
    update.cf = outcome.carry;
    update.af = outcome.adjust;
    update.of = outcome.overflow;
    setResultFlags(update, outcome.result);
    updateFlags(update);
  }
  write(di, builder_.CreateAdd(di_value, step));
  if (!repeated) {
    return;
  }
  write(count, builder_.CreateSub(read64(Gpr::Rcx), builder_.getInt64(1)));
  storeState(current_, builder_.getInt64(instruction.address.value));
  if (compare) {
    llvm::Value* const equal = flag(kZeroFlag);
    builder_.CreateCondBr(
        instruction.repeat == DecodedInstruction::Repeat::Rep
            ? equal
            : builder_.CreateNot(equal),
        loop, done);
  } else {
    builder_.CreateBr(loop);
  }
  builder_.SetInsertPoint(done);
  current_ = unchanged;
  before_ = current_;
  track_memory_facts_ = track_memory_facts_before;
}

void StateLifter::liftVector(const DecodedInstruction& instruction) {
  const Operand& destination = instruction.operands[0];
  const Operand& source = instruction.operands[1];
  // Legacy-SSE m128 operands must be 16-byte aligned except for the
  // explicitly unaligned moves; a misaligned access raises #GP.
  const bool aligned =
      instruction.opcode != Opcode::Movdqu && instruction.opcode != Opcode::Movups;
  const auto checkAlignment = [&](llvm::Value* location) {
    if (aligned) {
      exitIf(builder_.CreateICmpNE(builder_.CreateAnd(location, builder_.getInt64(15)),
                                   builder_.getInt64(0)),
             LiftExitCode::MemoryFault);
    }
  };
  const auto read128 = [&](const Operand& operand) -> llvm::Value* {
    if (const auto* reg = std::get_if<VectorOperand>(&operand)) {
      return readXmm(*reg);
    }
    llvm::Value* const location = address(std::get<MemoryOperand>(operand));
    checkAlignment(location);
    return readVectorMemory(location);
  };
  // Views of an i128 XMM value as little-endian lanes, and back.
  const auto lanes = [&](llvm::Value* value, unsigned bits) {
    return builder_.CreateBitCast(
        value, llvm::FixedVectorType::get(builder_.getIntNTy(bits), 128 / bits));
  };
  const auto whole = [&](llvm::Value* value) {
    return builder_.CreateBitCast(value, builder_.getIntNTy(128));
  };
  if (instruction.opcode == Opcode::Movd) {
    if (const auto* dst_vec = std::get_if<VectorOperand>(&destination)) {
      llvm::Value* const low = readOperand(source, RegisterWidth::Bits32);
      writeXmm(*dst_vec, builder_.CreateZExt(low, builder_.getIntNTy(128)));
    } else {
      llvm::Value* const low =
          builder_.CreateTrunc(readXmm(std::get<VectorOperand>(source)), builder_.getInt32Ty());
      writeOperand(destination, low);
    }
    return;
  }
  if (instruction.opcode == Opcode::Movq) {
    if (const auto* dst_vec = std::get_if<VectorOperand>(&destination)) {
      llvm::Value* const low =
          std::holds_alternative<VectorOperand>(source)
              ? builder_.CreateTrunc(readXmm(std::get<VectorOperand>(source)),
                                     builder_.getInt64Ty())
              : readOperand(source, RegisterWidth::Bits64);
      writeXmm(*dst_vec, builder_.CreateZExt(low, builder_.getIntNTy(128)));
    } else {
      llvm::Value* const low = builder_.CreateTrunc(
          readXmm(std::get<VectorOperand>(source)), builder_.getInt64Ty());
      writeOperand(destination, low);
    }
    return;
  }
  const Opcode opcode = instruction.opcode;
  if (shapeOf(opcode) == Shape::VectorPartial) {
    const unsigned bits = opcode == Opcode::Movss ? 32 : 64;
    llvm::Type* const type = builder_.getIntNTy(bits);
    llvm::Type* const xmm_type = builder_.getInt128Ty();
    const unsigned dst_shift = opcode == Opcode::Movhps || opcode == Opcode::Movlhps ? 64 : 0;
    const unsigned src_shift = opcode == Opcode::Movhlps ? 64 : 0;
    const auto* src_reg = std::get_if<VectorOperand>(&source);
    if (const auto* dst_reg = std::get_if<VectorOperand>(&destination)) {
      llvm::Value* const low = src_reg
          ? builder_.CreateTrunc(builder_.CreateLShr(readXmm(*src_reg), src_shift), type)
          : readOperand(source, static_cast<RegisterWidth>(bits));
      llvm::Value* result = builder_.CreateShl(builder_.CreateZExt(low, xmm_type), dst_shift);
      if (src_reg || (opcode != Opcode::Movss && opcode != Opcode::Movsd)) {
        const llvm::APInt keep = ~llvm::APInt::getBitsSet(128, dst_shift, dst_shift + bits);
        result = builder_.CreateOr(result,
                                   builder_.CreateAnd(readXmm(*dst_reg),
                                                      llvm::ConstantInt::get(xmm_type, keep)));
      }
      writeXmm(*dst_reg, result);
    } else {
      llvm::Value* const value = builder_.CreateLShr(readXmm(*src_reg),
                                                    opcode == Opcode::Movhps ? 64 : 0);
      writeOperand(destination, builder_.CreateTrunc(value, type));
    }
    return;
  }
  if (shapeOf(opcode) == Shape::VectorMask) {
    const unsigned bits = opcode == Opcode::Pmovmskb ? 8 : opcode == Opcode::Movmskps ? 32 : 64;
    llvm::Value* const lanes_value = lanes(read128(source), bits);
    llvm::Value* const signs = builder_.CreateICmpSLT(
        lanes_value, llvm::Constant::getNullValue(lanes_value->getType()));
    llvm::Value* const packed = builder_.CreateBitCast(signs, builder_.getIntNTy(128 / bits));
    write(std::get<RegisterOperand>(destination), builder_.CreateZExt(packed, builder_.getInt32Ty()));
    return;
  }
  if (shapeOf(opcode) == Shape::VectorShift) {
    const auto& dst = std::get<VectorOperand>(destination);
    llvm::Value* const lhs = readXmm(dst);
    const auto* immediate = std::get_if<ImmediateOperand>(&source);
    const bool left = opcode == Opcode::Pslldq || opcode == Opcode::Psllw ||
                      opcode == Opcode::Pslld || opcode == Opcode::Psllq;
    if (opcode == Opcode::Pslldq || opcode == Opcode::Psrldq) {
      const std::uint64_t bytes = immediate->value;
      writeXmm(dst, bytes >= 16 ? llvm::ConstantInt::get(lhs->getType(), 0)
                               : left ? builder_.CreateShl(lhs, 8 * bytes)
                                      : builder_.CreateLShr(lhs, 8 * bytes));
      return;
    }
    const unsigned bits = opcode == Opcode::Psllw || opcode == Opcode::Psrlw ||
                                  opcode == Opcode::Psraw ? 16
                          : opcode == Opcode::Pslld || opcode == Opcode::Psrld ||
                                  opcode == Opcode::Psrad ? 32 : 64;
    const bool arithmetic = opcode == Opcode::Psraw || opcode == Opcode::Psrad;
    llvm::Value* const count = immediate
        ? builder_.getInt64(immediate->value)
        : builder_.CreateTrunc(read128(source), builder_.getInt64Ty());
    llvm::Value* const too_far = builder_.CreateICmpUGE(count, builder_.getInt64(bits));
    llvm::Value* const safe = builder_.CreateSelect(too_far, builder_.getInt64(bits - 1), count);
    llvm::Value* const counts = builder_.CreateVectorSplat(
        128 / bits, builder_.CreateTruncOrBitCast(safe, builder_.getIntNTy(bits)));
    llvm::Value* const elements = lanes(lhs, bits);
    llvm::Value* const shifted =
        whole(left ? builder_.CreateShl(elements, counts)
                   : arithmetic ? builder_.CreateAShr(elements, counts)
                                : builder_.CreateLShr(elements, counts));
    writeXmm(dst, arithmetic ? shifted : builder_.CreateSelect(
        too_far, llvm::ConstantInt::get(lhs->getType(), 0), shifted));
    return;
  }
  llvm::Value* const rhs = read128(source);
  if (instruction.opcode == Opcode::Movdqa || instruction.opcode == Opcode::Movdqu ||
      instruction.opcode == Opcode::Movaps || instruction.opcode == Opcode::Movups) {
    if (const auto* dst_vec = std::get_if<VectorOperand>(&destination)) {
      writeXmm(*dst_vec, rhs);
    } else {
      llvm::Value* const location = address(std::get<MemoryOperand>(destination));
      checkAlignment(location);
      writeVectorMemory(location, rhs);
    }
    return;
  }
  const auto& dst_vec = std::get<VectorOperand>(destination);
  if (instruction.opcode == Opcode::Pshufd || instruction.opcode == Opcode::Pshuflw) {
    // Each 2-bit field of the order selects the source lane for one
    // destination lane; PSHUFLW shuffles the low four words only.
    const std::uint64_t order = std::get<ImmediateOperand>(instruction.operands[2]).value;
    const bool dwords = instruction.opcode == Opcode::Pshufd;
    llvm::SmallVector<int, 8> mask;
    for (unsigned lane = 0; lane < 4; ++lane) {
      mask.push_back(static_cast<int>((order >> (2 * lane)) & 3));
    }
    if (!dwords) {
      for (int lane = 4; lane < 8; ++lane) {
        mask.push_back(lane);
      }
    }
    writeXmm(dst_vec, whole(builder_.CreateShuffleVector(lanes(rhs, dwords ? 32 : 16), mask)));
    return;
  }
  llvm::Value* const lhs = readXmm(dst_vec);
  // PUNPCK*: interleave matching halves, lane i of lhs then lane i of rhs.
  const auto interleave = [&](unsigned bits, bool high = false) {
    const int count = static_cast<int>(128 / bits);
    const int start = high ? count / 2 : 0;
    llvm::SmallVector<int, 16> mask;
    for (int lane = start; lane < start + count / 2; ++lane) {
      mask.push_back(lane);
      mask.push_back(lane + count);
    }
    return whole(builder_.CreateShuffleVector(lanes(lhs, bits), lanes(rhs, bits), mask));
  };
  llvm::Value* result = nullptr;
  switch (instruction.opcode) {
  case Opcode::Pand: result = builder_.CreateAnd(lhs, rhs); break;
  case Opcode::Pandn: result = builder_.CreateAnd(builder_.CreateNot(lhs), rhs); break;
  case Opcode::Por: result = builder_.CreateOr(lhs, rhs); break;
  case Opcode::Pxor: result = builder_.CreateXor(lhs, rhs); break;
  case Opcode::Punpcklqdq:
    result = builder_.CreateOr(
        builder_.CreateZExt(builder_.CreateTrunc(lhs, builder_.getInt64Ty()),
                            builder_.getIntNTy(128)),
        builder_.CreateShl(rhs, 64));
    break;
  case Opcode::Punpcklbw: result = interleave(8); break;
  case Opcode::Punpcklwd: result = interleave(16); break;
  case Opcode::Punpckldq: result = interleave(32); break;
  case Opcode::Punpckhbw: result = interleave(8, true); break;
  case Opcode::Punpckhwd: result = interleave(16, true); break;
  case Opcode::Punpckhdq: result = interleave(32, true); break;
  case Opcode::Punpckhqdq: result = interleave(64, true); break;
  case Opcode::Paddw:
    result = whole(builder_.CreateAdd(lanes(lhs, 16), lanes(rhs, 16)));
    break;
  case Opcode::Psubb:
    result = whole(builder_.CreateSub(lanes(lhs, 8), lanes(rhs, 8)));
    break;
  case Opcode::Psubw:
    result = whole(builder_.CreateSub(lanes(lhs, 16), lanes(rhs, 16)));
    break;
  case Opcode::Pmullw:
    result = whole(builder_.CreateMul(lanes(lhs, 16), lanes(rhs, 16)));
    break;
  case Opcode::Paddb:
    result = whole(builder_.CreateAdd(lanes(lhs, 8), lanes(rhs, 8)));
    break;
  case Opcode::Paddd:
    result = whole(builder_.CreateAdd(lanes(lhs, 32), lanes(rhs, 32)));
    break;
  case Opcode::Paddq:
    result = whole(builder_.CreateAdd(lanes(lhs, 64), lanes(rhs, 64)));
    break;
  case Opcode::Psubd:
    result = whole(builder_.CreateSub(lanes(lhs, 32), lanes(rhs, 32)));
    break;
  case Opcode::Psubq:
    result = whole(builder_.CreateSub(lanes(lhs, 64), lanes(rhs, 64)));
    break;
  case Opcode::Pmuludq: {
    // Unsigned 32x32->64 products of the even dword lanes (0 and 2).
    llvm::Value* const low32 =
        llvm::ConstantInt::get(lanes(lhs, 64)->getType(), 0xffffffffULL);
    result = whole(builder_.CreateMul(builder_.CreateAnd(lanes(lhs, 64), low32),
                                      builder_.CreateAnd(lanes(rhs, 64), low32)));
    break;
  }
  case Opcode::Pcmpgtb:
  case Opcode::Pcmpgtw:
  case Opcode::Pcmpgtd:
  case Opcode::Pcmpeqb:
  case Opcode::Pcmpeqw:
  case Opcode::Pcmpeqd: {
    const unsigned bits = opcode == Opcode::Pcmpgtb || opcode == Opcode::Pcmpeqb ? 8
                          : opcode == Opcode::Pcmpgtw || opcode == Opcode::Pcmpeqw ? 16 : 32;
    const bool equal = opcode == Opcode::Pcmpeqb || opcode == Opcode::Pcmpeqw ||
                       opcode == Opcode::Pcmpeqd;
    llvm::Value* const a = lanes(lhs, bits);
    llvm::Value* const b = lanes(rhs, bits);
    result = whole(builder_.CreateSExt(equal ? builder_.CreateICmpEQ(a, b)
                                             : builder_.CreateICmpSGT(a, b), a->getType()));
    break;
  }
  case Opcode::Pmaxub:
  case Opcode::Pminub:
  case Opcode::Pmaxsw:
  case Opcode::Pminsw: {
    const bool bytes = opcode == Opcode::Pmaxub || opcode == Opcode::Pminub;
    llvm::Value* const a = lanes(lhs, bytes ? 8 : 16);
    llvm::Value* const b = lanes(rhs, bytes ? 8 : 16);
    llvm::Value* const greater = bytes ? builder_.CreateICmpUGT(a, b) : builder_.CreateICmpSGT(a, b);
    const bool max = opcode == Opcode::Pmaxub || opcode == Opcode::Pmaxsw;
    result = whole(builder_.CreateSelect(greater, max ? a : b, max ? b : a));
    break;
  }
  case Opcode::Shufps: {
    const auto order = std::get<ImmediateOperand>(instruction.operands[2]).value;
    const int mask[] = {static_cast<int>(order & 3), static_cast<int>((order >> 2) & 3),
                        4 + static_cast<int>((order >> 4) & 3),
                        4 + static_cast<int>((order >> 6) & 3)};
    result = whole(builder_.CreateShuffleVector(lanes(lhs, 32), lanes(rhs, 32), mask));
    break;
  }
  case Opcode::Packuswb:
  case Opcode::Packssdw: {
    const bool bytes = opcode == Opcode::Packuswb;
    const unsigned bits = bytes ? 16 : 32;
    const unsigned count = 128 / bits;
    llvm::Type* const narrowed = llvm::FixedVectorType::get(builder_.getIntNTy(bits / 2), count);
    const auto saturate = [&](llvm::Value* value) {
      value = lanes(value, bits);
      auto* const lo = llvm::ConstantInt::get(value->getType(), bytes ? 0 : 0xffff8000U);
      auto* const hi = llvm::ConstantInt::get(value->getType(), bytes ? 255 : 32767);
      value = builder_.CreateSelect(builder_.CreateICmpSLT(value, lo), lo, value);
      value = builder_.CreateSelect(builder_.CreateICmpSGT(value, hi), hi, value);
      return builder_.CreateTrunc(value, narrowed);
    };
    llvm::SmallVector<int, 16> mask;
    for (unsigned lane = 0; lane < 2 * count; ++lane) {
      mask.push_back(static_cast<int>(lane));
    }
    result = whole(builder_.CreateShuffleVector(saturate(lhs), saturate(rhs), mask));
    break;
  }
  default: llvm_unreachable("validated SSE2 opcode lacks semantics");
  }
  writeXmm(dst_vec, result);
}

// Scalar SSE floating point under MXCSR (ADR 0007). LLVM's fadd/fmul/fptrunc
// round to nearest in the IEEE default environment. Directed rounding, DAZ,
// FTZ, and every exception flag are derived from an exact error term (TwoSum
// for ADDSD; the exact double product for MULSS; the exact 106-bit integer
// significand product for MULSD), so no host MXCSR state is observed and the
// IR stays target-independent.
void StateLifter::liftScalarFp(const DecodedInstruction& instruction) {
  constexpr unsigned kInvalid = 0;
  constexpr unsigned kDenormal = 1;
  constexpr unsigned kOverflow = 3;
  constexpr unsigned kUnderflow = 4;
  constexpr unsigned kPrecision = 5;
  const Operand& destination = instruction.operands[0];
  const Operand& source = instruction.operands[1];
  const Opcode opcode = instruction.opcode;
  const bool is_double = opcode == Opcode::Addsd || opcode == Opcode::Subsd ||
                         opcode == Opcode::Mulsd || opcode == Opcode::Cvttsd2si ||
                         opcode == Opcode::Cvtsi2sd || opcode == Opcode::Cvtsd2ss ||
                         opcode == Opcode::Comisd || opcode == Opcode::Ucomisd ||
                         opcode == Opcode::Minsd || opcode == Opcode::Maxsd ||
                         opcode == Opcode::Divsd || opcode == Opcode::Sqrtsd;
  const bool is_add = instruction.opcode == Opcode::Addsd || instruction.opcode == Opcode::Addss;
  const bool is_sub = instruction.opcode == Opcode::Subsd || instruction.opcode == Opcode::Subss;
  const bool is_add_sub = is_add || is_sub;
  const unsigned bits = is_double ? 64 : 32;
  const unsigned mantissa = is_double ? 52 : 23;
  llvm::Type* const int_type = builder_.getIntNTy(bits);
  llvm::Type* const fp_type = is_double ? builder_.getDoubleTy() : builder_.getFloatTy();
  llvm::Type* const wide_type = builder_.getDoubleTy();
  const std::uint64_t all_bits = bits == 64 ? ~std::uint64_t{0} : (std::uint64_t{1} << bits) - 1;
  const std::uint64_t sign_bit = std::uint64_t{1} << (bits - 1);
  const std::uint64_t fraction_mask = (std::uint64_t{1} << mantissa) - 1;
  const std::uint64_t exponent_mask = (sign_bit - 1) & ~fraction_mask;
  const std::uint64_t quiet_bit = std::uint64_t{1} << (mantissa - 1);
  const std::uint64_t max_finite = exponent_mask - 1;
  const auto constant = [&](std::uint64_t value) { return builder_.getIntN(bits, value & all_bits); };
  const auto wideConstant = [&](double value) { return llvm::ConstantFP::get(wide_type, value); };

  llvm::Value* const mxcsr = readMxcsr();
  const auto mxcsrBit = [&](unsigned position) {
    return builder_.CreateICmpNE(builder_.CreateAnd(mxcsr, builder_.getInt32(1U << position)),
                                 builder_.getInt32(0));
  };
  const auto unmasked = [&](unsigned exception) {
    return builder_.CreateNot(mxcsrBit(7 + exception));
  };
  const auto flagIf = [&](llvm::Value* condition, unsigned exception) {
    return builder_.CreateSelect(condition, builder_.getInt32(1U << exception),
                                 builder_.getInt32(0));
  };
  llvm::Value* const daz = mxcsrBit(6);
  llvm::Value* const ftz = mxcsrBit(15);
  llvm::Value* const rounding = builder_.CreateAnd(builder_.CreateLShr(mxcsr, 13), 3);
  llvm::Value* const round_nearest = builder_.CreateICmpEQ(rounding, builder_.getInt32(0));
  llvm::Value* const round_down = builder_.CreateICmpEQ(rounding, builder_.getInt32(1));
  llvm::Value* const round_up = builder_.CreateICmpEQ(rounding, builder_.getInt32(2));
  llvm::Value* const round_zero = builder_.CreateICmpEQ(rounding, builder_.getInt32(3));

  const auto magnitude = [&](llvm::Value* x) {
    return builder_.CreateAnd(x, constant(~sign_bit));
  };
  const auto isNan = [&](llvm::Value* x) {
    return builder_.CreateICmpUGT(magnitude(x), constant(exponent_mask));
  };
  const auto isSignalingNan = [&](llvm::Value* x) {
    return builder_.CreateAnd(
        isNan(x), builder_.CreateICmpEQ(builder_.CreateAnd(x, constant(quiet_bit)), constant(0)));
  };
  const auto isInf = [&](llvm::Value* x) {
    return builder_.CreateICmpEQ(magnitude(x), constant(exponent_mask));
  };
  const auto isZero = [&](llvm::Value* x) {
    return builder_.CreateICmpEQ(magnitude(x), constant(0));
  };
  const auto isDenormal = [&](llvm::Value* x) {
    return builder_.CreateAnd(
        builder_.CreateICmpEQ(builder_.CreateAnd(x, constant(exponent_mask)), constant(0)),
        builder_.CreateICmpNE(builder_.CreateAnd(x, constant(fraction_mask)), constant(0)));
  };
  // DAZ replaces denormal sources by a zero of the same sign.
  const auto flushSource = [&](llvm::Value* x) {
    return builder_.CreateSelect(builder_.CreateAnd(daz, isDenormal(x)),
                                 builder_.CreateAnd(x, constant(sign_bit)), x);
  };
  // #XM when any exception in `raised` is unmasked: MXCSR records the flags
  // and every other architectural effect of the instruction is discarded.
  const auto trapUnmasked = [&](llvm::Value* raised) {
    llvm::Value* const masks = builder_.CreateAnd(builder_.CreateLShr(mxcsr, 7), 0x3f);
    llvm::Value* const trap = builder_.CreateICmpNE(
        builder_.CreateAnd(raised, builder_.CreateNot(masks)), builder_.getInt32(0));
    Snapshot faulted = before_;
    faulted.mxcsr = builder_.CreateOr(mxcsr, raised);
    faulted.mxcsr_dirty = true;
    exitIf(trap, LiftExitCode::SimdFloatingPointException, faulted);
  };

  const auto writeScalar = [&](llvm::Value* value, llvm::Value* raised) {
    const auto& dst = std::get<VectorOperand>(destination);
    const unsigned out_bits = value->getType()->getIntegerBitWidth();
    llvm::Type* const xmm_type = builder_.getInt128Ty();
    const auto keep = llvm::APInt::getHighBitsSet(128, 128 - out_bits);
    writeXmm(dst,
             builder_.CreateOr(builder_.CreateAnd(readXmm(dst), llvm::ConstantInt::get(xmm_type, keep)),
                               builder_.CreateZExt(value, xmm_type)));
    writeMxcsr(builder_.CreateOr(mxcsr, raised));
  };

  if (opcode == Opcode::Cvtsi2sd || opcode == Opcode::Cvtsi2ss) {
    llvm::Value* const integer =
        builder_.CreateSExtOrBitCast(readOperand(source, widthOf(source)), builder_.getInt64Ty());
    llvm::Value* const negative = builder_.CreateICmpSLT(integer, builder_.getInt64(0));
    llvm::Value* const absolute = builder_.CreateSelect(negative, builder_.CreateNeg(integer), integer);
    llvm::Value* const zero = builder_.CreateICmpEQ(absolute, builder_.getInt64(0));
    llvm::Value* const clz = builder_.CreateIntrinsic(llvm::Intrinsic::ctlz, {builder_.getInt64Ty()},
                                                     {absolute, builder_.getFalse()});
    llvm::Value* const top = builder_.CreateSelect(
        zero, builder_.getInt64(0), builder_.CreateSub(builder_.getInt64(63), clz));
    llvm::Value* const wide = builder_.CreateICmpUGT(top, builder_.getInt64(mantissa));
    llvm::Value* const drop = builder_.CreateSelect(
        wide, builder_.CreateSub(top, builder_.getInt64(mantissa)), builder_.getInt64(0));
    llvm::Value* const pad = builder_.CreateSelect(
        wide, builder_.getInt64(0), builder_.CreateSub(builder_.getInt64(mantissa), top));
    llvm::Value* const scale = builder_.CreateShl(builder_.getInt64(1), drop);
    llvm::Value* const kept = builder_.CreateShl(builder_.CreateLShr(absolute, drop), pad);
    llvm::Value* const remainder =
        builder_.CreateAnd(absolute, builder_.CreateSub(scale, builder_.getInt64(1)));
    llvm::Value* const inexact = builder_.CreateICmpNE(remainder, builder_.getInt64(0));
    llvm::Value* const twice = builder_.CreateShl(remainder, 1);
    llvm::Value* const odd = builder_.CreateICmpNE(builder_.CreateAnd(kept, 1), builder_.getInt64(0));
    llvm::Value* const ties_even = builder_.CreateOr(
        builder_.CreateICmpUGT(twice, scale),
        builder_.CreateAnd(builder_.CreateICmpEQ(twice, scale), odd));
    llvm::Value* const increment = builder_.CreateSelect(
        round_nearest, ties_even,
        builder_.CreateAnd(inexact, builder_.CreateSelect(negative, round_down, round_up)));
    llvm::Value* const exponent = builder_.CreateShl(
        builder_.CreateAdd(top, builder_.getInt64(is_double ? 1022 : 126)), mantissa);
    llvm::Value* const rounded = builder_.CreateAdd(
        builder_.CreateAdd(exponent, kept), builder_.CreateZExt(increment, builder_.getInt64Ty()));
    llvm::Value* const encoded = builder_.CreateOr(
        builder_.CreateTruncOrBitCast(rounded, int_type),
        builder_.CreateSelect(negative, constant(sign_bit), constant(0)));
    llvm::Value* const raised = flagIf(inexact, kPrecision);
    trapUnmasked(raised);
    writeScalar(builder_.CreateSelect(zero, constant(0), encoded), raised);
    return;
  }

  llvm::Value* const b_raw =
      std::holds_alternative<VectorOperand>(source)
          ? builder_.CreateTrunc(readXmm(std::get<VectorOperand>(source)), int_type)
          : readOperand(source, static_cast<RegisterWidth>(bits));

  if (instruction.opcode == Opcode::Cvttsd2si ||
      instruction.opcode == Opcode::Cvttss2si) {
    // Truncating conversion: NaN or out-of-range sources produce the integer
    // indefinite value and #I; a discarded fraction is #P.
    const unsigned out_bits = static_cast<unsigned>(widthOf(destination));
    llvm::Value* const source_fp = builder_.CreateBitCast(flushSource(b_raw), fp_type);
    llvm::Value* const x = is_double ? source_fp : builder_.CreateFPExt(source_fp, wide_type);
    llvm::Value* const in_range =
        out_bits == 32
            ? builder_.CreateAnd(builder_.CreateFCmpOGT(x, wideConstant(-2147483649.0)),
                                 builder_.CreateFCmpOLT(x, wideConstant(2147483648.0)))
            : builder_.CreateAnd(
                  builder_.CreateFCmpOGE(x, wideConstant(-9223372036854775808.0)),
                  builder_.CreateFCmpOLT(x, wideConstant(9223372036854775808.0)));
    llvm::Value* const truncated = builder_.CreateUnaryIntrinsic(llvm::Intrinsic::trunc, x);
    llvm::Value* const inexact =
        builder_.CreateAnd(in_range, builder_.CreateFCmpONE(truncated, x));
    llvm::Value* const raised = builder_.CreateOr(flagIf(builder_.CreateNot(in_range), kInvalid),
                                                  flagIf(inexact, kPrecision));
    trapUnmasked(raised);
    llvm::Type* const out_type = builder_.getIntNTy(out_bits);
    writeOperand(destination,
                 builder_.CreateSelect(in_range, builder_.CreateFPToSI(x, out_type),
                                       builder_.getIntN(out_bits, std::uint64_t{1}
                                                                      << (out_bits - 1))));
    writeMxcsr(builder_.CreateOr(mxcsr, raised));
    return;
  }

  if (opcode == Opcode::Cvtss2sd || opcode == Opcode::Cvtsd2ss) {
    llvm::Value* const source_bits = flushSource(b_raw);
    llvm::Value* const nan = isNan(source_bits);
    llvm::Value* const pre = builder_.CreateOr(
        flagIf(isSignalingNan(source_bits), kInvalid),
        flagIf(isDenormal(source_bits), kDenormal));
    trapUnmasked(pre);
    llvm::Value* const value = builder_.CreateBitCast(source_bits, fp_type);
    if (opcode == Opcode::Cvtss2sd) {
      llvm::Value* const extended = builder_.CreateBitCast(
          builder_.CreateFPExt(value, wide_type), builder_.getInt64Ty());
      llvm::Value* const sign = builder_.CreateAnd(source_bits, constant(sign_bit));
      llvm::Value* const payload = builder_.CreateAnd(source_bits, constant(fraction_mask));
      llvm::Value* const quiet_nan = builder_.CreateOr(
          builder_.CreateOr(builder_.CreateShl(builder_.CreateZExt(sign, builder_.getInt64Ty()), 32),
                            builder_.CreateShl(builder_.CreateZExt(payload, builder_.getInt64Ty()), 29)),
          builder_.getInt64(0x7ff8000000000000ULL));
      writeScalar(builder_.CreateSelect(nan, quiet_nan, extended), pre);
      return;
    }
    llvm::Value* const nearest = builder_.CreateFPTrunc(value, builder_.getFloatTy());
    llvm::Value* const nearest_bits = builder_.CreateBitCast(nearest, builder_.getInt32Ty());
    llvm::Value* const nearest_wide = builder_.CreateFPExt(nearest, wide_type);
    llvm::Value* const negative = builder_.CreateICmpNE(
        builder_.CreateAnd(source_bits, constant(sign_bit)), constant(0));
    llvm::Value* const abs_nearest = builder_.CreateAnd(nearest_bits, 0x7fffffff);
    llvm::Value* const away = builder_.CreateSelect(negative, round_down, round_up);
    llvm::Value* const finite = builder_.CreateNot(builder_.CreateOr(nan, isInf(source_bits)));
    llvm::Value* const more_magnitude = builder_.CreateFCmpOGT(
        builder_.CreateUnaryIntrinsic(llvm::Intrinsic::fabs, value),
        builder_.CreateUnaryIntrinsic(llvm::Intrinsic::fabs, nearest_wide));
    llvm::Value* const inexact = builder_.CreateFCmpONE(value, nearest_wide);
    llvm::Value* const rounded = builder_.CreateSelect(
        builder_.CreateOr(round_nearest, builder_.CreateNot(inexact)), abs_nearest,
        builder_.CreateSelect(away,
            builder_.CreateAdd(abs_nearest, builder_.CreateZExt(more_magnitude, builder_.getInt32Ty())),
            builder_.CreateSub(abs_nearest, builder_.CreateZExt(builder_.CreateNot(more_magnitude),
                                                               builder_.getInt32Ty()))));
    llvm::Value* const abs_value = builder_.CreateUnaryIntrinsic(llvm::Intrinsic::fabs, value);
    llvm::Value* const overflow = builder_.CreateAnd(finite, builder_.CreateOr(
        builder_.CreateICmpEQ(rounded, builder_.getInt32(0x7f800000)),
        builder_.CreateFCmpOGE(abs_value, wideConstant(0x1p128))));
    constexpr double min_normal = 0x1p-126;
    constexpr double subnormal_grid = 0x1p-150;
    llvm::Value* const reaches_normal = builder_.CreateSelect(
        round_nearest,
        builder_.CreateFCmpOGE(abs_value, wideConstant(min_normal - subnormal_grid / 2)),
        builder_.CreateAnd(away,
                           builder_.CreateFCmpOGT(abs_value, wideConstant(min_normal - subnormal_grid))));
    llvm::Value* const tiny = builder_.CreateAnd(
        builder_.CreateAnd(builder_.CreateFCmpOLT(abs_value, wideConstant(min_normal)),
                           builder_.CreateFCmpONE(abs_value, wideConstant(0))),
        builder_.CreateNot(reaches_normal));
    llvm::Value* const underflow_masked = builder_.CreateNot(unmasked(kUnderflow));
    llvm::Value* const flush = builder_.CreateAnd(builder_.CreateAnd(ftz, underflow_masked), tiny);
    llvm::Value* const underflow = builder_.CreateOr(flush, builder_.CreateAnd(
        tiny, builder_.CreateOr(inexact, builder_.CreateNot(underflow_masked))));
    llvm::Value* const range_trap = builder_.CreateOr(
        builder_.CreateAnd(overflow, unmasked(kOverflow)),
        builder_.CreateAnd(underflow, unmasked(kUnderflow)));
    llvm::Value* unbounded_inexact = builder_.CreateICmpNE(
        builder_.CreateAnd(source_bits, constant((std::uint64_t{1} << 29) - 1)), constant(0));
    // With DAZ disabled, a binary64 subnormal can have fewer than 24
    // significant bits even when those bits are in the low payload field.
    llvm::Value* const fraction = builder_.CreateAnd(source_bits, constant(fraction_mask));
    llvm::Value* const leading = builder_.CreateIntrinsic(llvm::Intrinsic::ctlz, {int_type},
                                                         {fraction, builder_.getFalse()});
    llvm::Value* const normalized = builder_.CreateShl(
        fraction, builder_.CreateAnd(builder_.CreateSub(leading, constant(11)), constant(63)));
    unbounded_inexact = builder_.CreateSelect(
        isDenormal(source_bits),
        builder_.CreateICmpNE(builder_.CreateAnd(normalized, constant((1ULL << 29) - 1)),
                             constant(0)),
        unbounded_inexact);
    llvm::Value* const precision = builder_.CreateSelect(
        range_trap, unbounded_inexact, builder_.CreateOr(inexact, flush));
    llvm::Value* const raised = builder_.CreateOr(pre, builder_.CreateOr(
        flagIf(overflow, kOverflow),
        builder_.CreateOr(flagIf(underflow, kUnderflow), flagIf(precision, kPrecision))));
    trapUnmasked(raised);
    llvm::Value* const sign = builder_.CreateSelect(negative, builder_.getInt32(0x80000000),
                                                   builder_.getInt32(0));
    llvm::Value* const payload = builder_.CreateTrunc(
        builder_.CreateLShr(builder_.CreateAnd(source_bits, constant(fraction_mask)), 29),
        builder_.getInt32Ty());
    llvm::Value* const encoded = builder_.CreateSelect(
        nan, builder_.CreateOr(payload, 0x7fc00000),
        builder_.CreateSelect(flush, builder_.getInt32(0), rounded));
    writeScalar(builder_.CreateOr(sign, encoded), raised);
    return;
  }

  const auto& dst_vec = std::get<VectorOperand>(destination);
  llvm::Value* const dst_xmm = readXmm(dst_vec);
  llvm::Value* const a_raw = builder_.CreateTrunc(dst_xmm, int_type);
  llvm::Value* const a = flushSource(a_raw);
  llvm::Value* const b_source = flushSource(b_raw);
  llvm::Value* const b = is_sub ? builder_.CreateXor(b_source, constant(sign_bit)) : b_source;

  // Pre-computation exceptions: #I and #D.
  llvm::Value* const any_nan = builder_.CreateOr(isNan(a), isNan(b));
  const bool compare = opcode == Opcode::Comisd || opcode == Opcode::Comiss ||
                       opcode == Opcode::Ucomisd || opcode == Opcode::Ucomiss;
  const bool minimum = opcode == Opcode::Minsd || opcode == Opcode::Minss;
  const bool maximum = opcode == Opcode::Maxsd || opcode == Opcode::Maxss;
  if (compare || minimum || maximum) {
    const bool quiet = opcode == Opcode::Ucomisd || opcode == Opcode::Ucomiss;
    llvm::Value* const invalid = quiet
        ? builder_.CreateOr(isSignalingNan(a), isSignalingNan(b)) : any_nan;
    llvm::Value* const denormal = builder_.CreateAnd(
        builder_.CreateNot(any_nan), builder_.CreateOr(isDenormal(a), isDenormal(b)));
    llvm::Value* const raised =
        builder_.CreateOr(flagIf(invalid, kInvalid), flagIf(denormal, kDenormal));
    trapUnmasked(raised);
    llvm::Value* const lhs = builder_.CreateBitCast(a, fp_type);
    llvm::Value* const rhs = builder_.CreateBitCast(b, fp_type);
    if (compare) {
      FlagUpdate flags;
      flags.zf = builder_.CreateFCmpUEQ(lhs, rhs);
      flags.cf = builder_.CreateFCmpULT(lhs, rhs);
      flags.pf = any_nan;
      flags.of = flags.sf = flags.af = builder_.getFalse();
      updateFlags(flags);
      writeMxcsr(builder_.CreateOr(mxcsr, raised));
    } else {
      llvm::Value* const take_left = minimum ? builder_.CreateFCmpOLT(lhs, rhs)
                                             : builder_.CreateFCmpOGT(lhs, rhs);
      writeScalar(builder_.CreateSelect(take_left, a, b), raised);
    }
    return;
  }
  const bool division = opcode == Opcode::Divsd || opcode == Opcode::Divss;
  const bool square_root = opcode == Opcode::Sqrtsd || opcode == Opcode::Sqrtss;
  if (division || square_root) {
    constexpr unsigned kZeroDivide = 2;
    const auto sign = [&](llvm::Value* x) {
      return builder_.CreateAnd(x, constant(sign_bit));
    };
    llvm::Value* const lhs_negative = builder_.CreateICmpNE(sign(a), constant(0));
    llvm::Value* const rhs_negative = builder_.CreateICmpNE(sign(b), constant(0));
    llvm::Value* const negative = division ? builder_.CreateXor(lhs_negative, rhs_negative)
                                           : rhs_negative;
    llvm::Value* const used_nan = division ? any_nan : isNan(b);
    llvm::Value* const invalid_operation = division
        ? builder_.CreateOr(builder_.CreateAnd(isZero(a), isZero(b)),
                            builder_.CreateAnd(isInf(a), isInf(b)))
        : builder_.CreateAnd(rhs_negative, builder_.CreateNot(builder_.CreateOr(isZero(b), isNan(b))));
    llvm::Value* const signaling = division
        ? builder_.CreateOr(isSignalingNan(a), isSignalingNan(b)) : isSignalingNan(b);
    llvm::Value* const invalid = builder_.CreateOr(invalid_operation, signaling);
    llvm::Value* const divide_zero = division
        ? builder_.CreateAnd(isZero(b), builder_.CreateNot(builder_.CreateOr(isZero(a),
                                                                              builder_.CreateOr(isInf(a), isNan(a)))))
        : builder_.getFalse();
    llvm::Value* const denormal_input =
        division ? builder_.CreateOr(isDenormal(a), isDenormal(b)) : isDenormal(b);
    llvm::Value* const denormal = builder_.CreateAnd(denormal_input, builder_.CreateNot(
        builder_.CreateOr(builder_.CreateOr(invalid, used_nan), divide_zero)));
    const auto pre = builder_.CreateOr(flagIf(invalid, kInvalid),
        builder_.CreateOr(flagIf(denormal, kDenormal), flagIf(divide_zero, kZeroDivide)));
    trapUnmasked(pre);

    llvm::Value* const rhs_fp = builder_.CreateBitCast(b, fp_type);
    llvm::Value* const nearest = division
        ? builder_.CreateFDiv(builder_.CreateBitCast(a, fp_type), rhs_fp)
        : builder_.CreateUnaryIntrinsic(llvm::Intrinsic::sqrt, rhs_fp);
    llvm::Value* const nearest_abs = magnitude(builder_.CreateBitCast(nearest, int_type));

    // Compare a normalized exact numerator against a product. Integer
    // significands fit in 54 bits even at a rounding midpoint, and their
    // products fit in 108; comparing exponents first avoids huge shifts.
    struct Normalized {
      llvm::Value* significand;
      llvm::Value* exponent;
    };
    const auto normalize = [&](llvm::Value* x) -> Normalized {
      const auto i32 = [&](int n) { return builder_.getInt32(static_cast<std::uint32_t>(n)); };
      llvm::Value* const fraction = builder_.CreateAnd(x, constant(fraction_mask));
      llvm::Value* const field = builder_.CreateTruncOrBitCast(
          builder_.CreateLShr(magnitude(x), mantissa), builder_.getInt32Ty());
      llvm::Value* const subnormal = builder_.CreateICmpEQ(field, i32(0));
      llvm::Value* const lz = builder_.CreateIntrinsic(llvm::Intrinsic::ctlz, {int_type},
                                                      {fraction, builder_.getFalse()});
      llvm::Value* const shift = builder_.CreateSub(lz, constant(bits - mantissa - 1));
      llvm::Value* const significand = builder_.CreateSelect(
          subnormal, builder_.CreateShl(fraction, shift),
          builder_.CreateOr(fraction, constant(fraction_mask + 1)));
      llvm::Value* const exponent = builder_.CreateSub(
          builder_.CreateSub(builder_.CreateSelect(subnormal, i32(1), field),
                             i32(is_double ? 1023 : 127)),
          builder_.CreateSelect(subnormal, builder_.CreateTruncOrBitCast(shift, builder_.getInt32Ty()),
                                i32(0)));
      return {significand, exponent};
    };
    const auto numerator = normalize(division ? a : b);
    const auto divisor = normalize(division ? b : nearest_abs);
    const auto estimate = division ? normalize(nearest_abs) : divisor;
    const auto compareProduct = [&](Normalized candidate, unsigned sig_mantissa,
                                    bool greater, bool or_equal = false) {
      llvm::Type* const wide = builder_.getInt128Ty();
      llvm::Value* const product = builder_.CreateMul(
          builder_.CreateZExt(candidate.significand, wide),
          builder_.CreateZExt(divisor.significand, wide));
      // Nonzero products have a leading bit at the sum of the two
      // significand widths, or one bit above it.
      const unsigned top = sig_mantissa + mantissa;
      llvm::Value* const high = builder_.CreateICmpUGE(
          product, llvm::ConstantInt::get(wide, llvm::APInt::getOneBitSet(128, top + 1)));
      llvm::Value* const product_exponent = builder_.CreateAdd(
          builder_.CreateAdd(candidate.exponent, divisor.exponent),
          builder_.CreateZExt(high, builder_.getInt32Ty()));
      llvm::Value* const target = builder_.CreateShl(
          builder_.CreateZExt(numerator.significand, wide), sig_mantissa + 1);
      llvm::Value* const normalized = builder_.CreateSelect(high, product, builder_.CreateShl(product, 1));
      llvm::Value* const exponent_diff = greater
          ? builder_.CreateICmpSGT(numerator.exponent, product_exponent)
          : builder_.CreateICmpSLT(numerator.exponent, product_exponent);
      llvm::Value* const mantissa_diff = greater
          ? (or_equal ? builder_.CreateICmpUGE(target, normalized)
                      : builder_.CreateICmpUGT(target, normalized))
          : builder_.CreateICmpULT(target, normalized);
      return builder_.CreateOr(exponent_diff, builder_.CreateAnd(
          builder_.CreateICmpEQ(numerator.exponent, product_exponent), mantissa_diff));
    };
    llvm::Value* const nearest_zero = isZero(nearest_abs);
    llvm::Value* const nearest_infinite = isInf(nearest_abs);
    llvm::Value* const above = builder_.CreateAnd(builder_.CreateNot(nearest_infinite),
        builder_.CreateOr(nearest_zero, compareProduct(estimate, mantissa, true)));
    llvm::Value* const below = builder_.CreateAnd(builder_.CreateNot(nearest_zero),
        builder_.CreateOr(nearest_infinite, compareProduct(estimate, mantissa, false)));
    llvm::Value* const finite = division
        ? builder_.CreateNot(builder_.CreateOr(
            builder_.CreateOr(builder_.CreateOr(isZero(a), isZero(b)), builder_.CreateOr(isInf(a), isInf(b))),
            used_nan))
        : builder_.CreateNot(builder_.CreateOr(
            builder_.CreateOr(isZero(b), isInf(b)), builder_.CreateOr(rhs_negative, used_nan)));
    llvm::Value* const away = builder_.CreateSelect(negative, round_down, round_up);
    llvm::Value* const directed = builder_.CreateSelect(away,
        builder_.CreateAdd(nearest_abs, builder_.CreateZExt(above, int_type)),
        builder_.CreateSub(nearest_abs, builder_.CreateZExt(below, int_type)));
    llvm::Value* rounded = builder_.CreateSelect(
        builder_.CreateAnd(finite, builder_.CreateNot(round_nearest)), directed, nearest_abs);
    llvm::Value* const inexact = builder_.CreateAnd(finite, builder_.CreateOr(above, below));
    llvm::Value* post = flagIf(inexact, kPrecision);
    if (division) {
      const unsigned bias = is_double ? 1023 : 127;
      const auto edge = [&](unsigned m, int exponent) -> Normalized {
        return {constant((std::uint64_t{1} << (m + 1)) - 1),
                builder_.getInt32(static_cast<std::uint32_t>(exponent))};
      };
      llvm::Value* const far_overflow = compareProduct(
          {constant(1), builder_.getInt32(bias + 1)}, 0, true, true);
      llvm::Value* const overflow = builder_.CreateAnd(
          finite, builder_.CreateOr(isInf(rounded), far_overflow));
      const int emin = 1 - static_cast<int>(bias);
      llvm::Value* const below_normal = compareProduct(
          {constant(1), builder_.getInt32(static_cast<std::uint32_t>(emin))}, 0, false);
      llvm::Value* const below_midpoint = compareProduct(edge(mantissa + 1, emin - 1), mantissa + 1, false);
      llvm::Value* const above_floor = compareProduct(edge(mantissa, emin - 1), mantissa, true);
      llvm::Value* const tiny = builder_.CreateAnd(finite, builder_.CreateSelect(
          round_nearest, below_midpoint,
          builder_.CreateAnd(below_normal, builder_.CreateNot(builder_.CreateAnd(away, above_floor)))));
      llvm::Value* const masked_underflow = builder_.CreateNot(unmasked(kUnderflow));
      llvm::Value* const flush = builder_.CreateAnd(tiny, builder_.CreateAnd(ftz, masked_underflow));
      llvm::Value* const underflow = builder_.CreateOr(flush,
          builder_.CreateAnd(tiny, builder_.CreateOr(inexact, builder_.CreateNot(masked_underflow))));
      rounded = builder_.CreateSelect(flush, constant(0), rounded);
      llvm::Value* const range_trap = builder_.CreateOr(
          builder_.CreateAnd(overflow, unmasked(kOverflow)),
          builder_.CreateAnd(underflow, unmasked(kUnderflow)));
      // After removing factors of two from the divisor significand, an
      // exact quotient exists iff the remaining odd part divides the
      // numerator significand. Guard the modulus even on nonnumeric paths.
      llvm::Value* const ctz = builder_.CreateIntrinsic(llvm::Intrinsic::cttz, {int_type},
                                                       {divisor.significand, builder_.getFalse()});
      llvm::Value* const odd = builder_.CreateOr(constant(1), builder_.CreateLShr(
          divisor.significand, builder_.CreateAnd(ctz, constant(bits - 1))));
      llvm::Value* const unbounded_inexact = builder_.CreateICmpNE(
          builder_.CreateURem(numerator.significand, odd), constant(0));
      llvm::Value* const precision = builder_.CreateSelect(
          range_trap, unbounded_inexact, builder_.CreateOr(inexact, builder_.CreateOr(overflow, flush)));
      post = builder_.CreateOr(flagIf(precision, kPrecision),
               builder_.CreateOr(flagIf(overflow, kOverflow), flagIf(underflow, kUnderflow)));
    }
    llvm::Value* const raised = builder_.CreateOr(pre, post);
    trapUnmasked(raised);
    llvm::Value* const source_nan = division
        ? builder_.CreateSelect(isNan(a), a, b) : b;
    llvm::Value* const nan_value = builder_.CreateSelect(
        used_nan, builder_.CreateOr(source_nan, constant(quiet_bit)),
        constant(sign_bit | exponent_mask | quiet_bit));
    writeScalar(builder_.CreateSelect(builder_.CreateOr(invalid, used_nan), nan_value,
        builder_.CreateOr(builder_.CreateSelect(negative, constant(sign_bit), constant(0)), rounded)),
        raised);
    return;
  }
  llvm::Value* invalid = builder_.CreateOr(isSignalingNan(a), isSignalingNan(b));
  invalid = builder_.CreateOr(
      invalid,
      is_add_sub ? builder_.CreateAnd(
                       builder_.CreateAnd(isInf(a), isInf(b)),
                       builder_.CreateICmpNE(builder_.CreateAnd(builder_.CreateXor(a, b),
                                                                constant(sign_bit)),
                                             constant(0)))
                 : builder_.CreateOr(builder_.CreateAnd(isInf(a), isZero(b)),
                                     builder_.CreateAnd(isZero(a), isInf(b))));
  llvm::Value* const denormal = builder_.CreateAnd(
      builder_.CreateAnd(builder_.CreateNot(daz),
                         builder_.CreateOr(isDenormal(a_raw), isDenormal(b_raw))),
      builder_.CreateNot(any_nan));
  llvm::Value* const pre =
      builder_.CreateOr(flagIf(invalid, kInvalid),
                        flagIf(builder_.CreateAnd(denormal, builder_.CreateNot(invalid)),
                               kDenormal));
  trapUnmasked(pre);
  // The first NaN source wins and is quieted; an invalid operation without a
  // NaN source produces the default negative QNaN.
  llvm::Value* const nan_result = builder_.CreateSelect(
      isNan(a), builder_.CreateOr(a, constant(quiet_bit)),
      builder_.CreateSelect(isNan(b_source), builder_.CreateOr(b_source, constant(quiet_bit)),
                            constant(sign_bit | exponent_mask | quiet_bit)));

  // Round-to-nearest result plus the exact rounding error (in double).
  llvm::Value* const fa = builder_.CreateBitCast(a, fp_type);
  llvm::Value* const fb = builder_.CreateBitCast(b, fp_type);
  llvm::Value* nearest = nullptr;
  llvm::Value* error = nullptr;
  llvm::Value* exact = nullptr; // MULSS only: the exact product.
  // TwoSum: the exact error of a round-to-nearest sum, valid while finite.
  const auto twoSumError = [&](llvm::Value* x, llvm::Value* y, llvm::Value* sum) {
    llvm::Value* const y_virtual = builder_.CreateFSub(sum, x);
    return builder_.CreateFAdd(builder_.CreateFSub(x, builder_.CreateFSub(sum, y_virtual)),
                               builder_.CreateFSub(y, y_virtual));
  };
  if (is_add_sub) {
    nearest = builder_.CreateFAdd(fa, fb);
    error = twoSumError(fa, fb, nearest);
  } else if (!is_double) {
    exact = builder_.CreateFMul(builder_.CreateFPExt(fa, wide_type),
                                builder_.CreateFPExt(fb, wide_type));
    nearest = builder_.CreateFPTrunc(exact, fp_type);
    error = builder_.CreateFSub(exact, builder_.CreateFPExt(nearest, wide_type));
  } else {
    // MULSD: the exact product needs 106 bits; its error sign, inexactness,
    // and tininess come from the integer significand product below.
    nearest = builder_.CreateFMul(fa, fb);
  }
  llvm::Value* const nearest_bits = builder_.CreateBitCast(nearest, int_type);
  llvm::Value* const finite_inputs =
      builder_.CreateAnd(builder_.CreateNot(isInf(a)), builder_.CreateNot(isInf(b)));
  llvm::Value* const nearest_overflow = builder_.CreateAnd(isInf(nearest_bits), finite_inputs);
  // Whether rounding with an unbounded exponent is inexact; this is the #P
  // reported alongside a trapping unmasked overflow or underflow.
  llvm::Value* unbounded_inexact = nullptr;
  if (is_add_sub) {
    // A nearest sum only overflows with two large addends, so halving them
    // is exact and keeps the sum finite.
    llvm::Value* const half = llvm::ConstantFP::get(fp_type, 0.5);
    llvm::Value* const half_a = builder_.CreateFMul(fa, half);
    llvm::Value* const half_b = builder_.CreateFMul(fb, half);
    llvm::Value* const half_error =
        twoSumError(half_a, half_b, builder_.CreateFAdd(half_a, half_b));
    unbounded_inexact = builder_.CreateSelect(
        nearest_overflow, builder_.CreateFCmpONE(half_error, llvm::ConstantFP::get(fp_type, 0.0)),
        builder_.CreateFCmpONE(error, llvm::ConstantFP::get(fp_type, 0.0)));
  } else if (!is_double) {
    // The exact product is a normal double; 24-bit precision leaves its low
    // 29 significand bits zero.
    unbounded_inexact = builder_.CreateICmpNE(
        builder_.CreateAnd(builder_.CreateBitCast(exact, builder_.getInt64Ty()),
                           builder_.getInt64((std::uint64_t{1} << 29) - 1)),
        builder_.getInt64(0));
  }
  llvm::Value* const negative = builder_.CreateICmpNE(
      builder_.CreateAnd(nearest_bits, constant(sign_bit)), constant(0));
  // Directed rounding away from zero.
  llvm::Value* const away = builder_.CreateOr(
      builder_.CreateAnd(round_up, builder_.CreateNot(negative)),
      builder_.CreateAnd(round_down, negative));
  llvm::Value* error_positive = nullptr;
  llvm::Value* error_negative = nullptr;
  llvm::Value* double_product_tiny = nullptr; // MULSD only.
  llvm::Value* double_product_overflows_unbounded = nullptr; // MULSD only.
  if (error != nullptr) {
    llvm::Value* const zero_error = llvm::ConstantFP::get(error->getType(), 0.0);
    error_positive = builder_.CreateFCmpOGT(error, zero_error);
    error_negative = builder_.CreateFCmpOLT(error, zero_error);
  } else {
    // MULSD: exact = product * 2^product_exponent, both significands shifted
    // so their leading one is bit 52, so a nonzero product is in [2^104, 2^106).
    llvm::Type* const i32 = builder_.getInt32Ty();
    llvm::Type* const i128 = builder_.getInt128Ty();
    const auto wide = [&](std::uint64_t value) { return llvm::ConstantInt::get(i128, value); };
    const auto exponentField = [&](llvm::Value* x) {
      return builder_.CreateTrunc(builder_.CreateLShr(magnitude(x), constant(mantissa)), i32);
    };
    const auto significand = [&](llvm::Value* x, llvm::Value*& exponent) {
      llvm::Value* const field = exponentField(x);
      llvm::Value* const fraction = builder_.CreateAnd(x, constant(fraction_mask));
      llvm::Value* const subnormal = builder_.CreateICmpEQ(field, builder_.getInt32(0));
      llvm::Value* const leading = builder_.CreateIntrinsic(llvm::Intrinsic::ctlz, {int_type},
                                                            {fraction, builder_.getFalse()});
      llvm::Value* const shift =
          builder_.CreateSelect(subnormal, builder_.CreateSub(leading, constant(11)), constant(0));
      exponent = builder_.CreateSub(
          builder_.CreateSub(builder_.CreateSelect(subnormal, builder_.getInt32(1), field),
                             builder_.getInt32(1075)),
          builder_.CreateTrunc(shift, i32));
      return builder_.CreateZExt(
          builder_.CreateSelect(subnormal, builder_.CreateShl(fraction, shift),
                                builder_.CreateOr(fraction, constant(fraction_mask + 1))),
          i128);
    };
    llvm::Value* a_exponent = nullptr;
    llvm::Value* b_exponent = nullptr;
    llvm::Value* const product =
        builder_.CreateMul(significand(a, a_exponent), significand(b, b_exponent));
    llvm::Value* const product_exponent = builder_.CreateAdd(a_exponent, b_exponent);
    llvm::Value* const product_high = builder_.CreateICmpUGE(
        product, llvm::ConstantInt::get(i128, llvm::APInt::getOneBitSet(128, 105)));
    // Rounding the product to a 53-bit significand drops 52 or 53 low bits.
    llvm::Value* const dropped = builder_.CreateSelect(product_high, wide(53), wide(52));
    llvm::Value* const kept = builder_.CreateLShr(product, dropped);
    llvm::Value* const remainder = builder_.CreateAnd(
        product, builder_.CreateSub(builder_.CreateShl(wide(1), dropped), wide(1)));
    llvm::Value* const half_ulp = builder_.CreateShl(wide(1), builder_.CreateSub(dropped, wide(1)));
    unbounded_inexact = builder_.CreateICmpNE(remainder, wide(0));
    llvm::Value* const nonzero_finite = builder_.CreateAnd(
        finite_inputs, builder_.CreateNot(builder_.CreateOr(isZero(a), isZero(b))));

    // Compare the exact product with the nearest result on the product's
    // grid. A finite nearest result's unit is at least 2^52 grid steps, and
    // at most ~2^54 above a normal one's, so only a zero result from far
    // below needs a shift of 128 or more.
    llvm::Value* const nearest_field = exponentField(nearest_bits);
    llvm::Value* const nearest_subnormal =
        builder_.CreateICmpEQ(nearest_field, builder_.getInt32(0));
    llvm::Value* const nearest_fraction = builder_.CreateAnd(nearest_bits, constant(fraction_mask));
    llvm::Value* const nearest_significand = builder_.CreateSelect(
        nearest_subnormal, nearest_fraction,
        builder_.CreateOr(nearest_fraction, constant(fraction_mask + 1)));
    llvm::Value* const grid_shift = builder_.CreateSub(
        builder_.CreateSub(
            builder_.CreateSelect(nearest_subnormal, builder_.getInt32(1), nearest_field),
            builder_.getInt32(1075)),
        product_exponent);
    llvm::Value* const shift_fits = builder_.CreateICmpULT(grid_shift, builder_.getInt32(128));
    llvm::Value* const nearest_on_grid = builder_.CreateSelect(
        shift_fits,
        builder_.CreateShl(builder_.CreateZExt(nearest_significand, i128),
                           builder_.CreateZExt(builder_.CreateSelect(shift_fits, grid_shift,
                                                                     builder_.getInt32(0)),
                                               i128)),
        wide(0));
    llvm::Value* const comparable =
        builder_.CreateAnd(nonzero_finite, builder_.CreateNot(nearest_overflow));
    llvm::Value* const above = builder_.CreateICmpUGT(product, nearest_on_grid);
    llvm::Value* const below = builder_.CreateICmpULT(product, nearest_on_grid);
    error_positive =
        builder_.CreateAnd(comparable, builder_.CreateSelect(negative, below, above));
    error_negative =
        builder_.CreateAnd(comparable, builder_.CreateSelect(negative, above, below));

    // Tininess after rounding to 53 bits with an unbounded exponent: the
    // exact value is in [2^top, 2^(top+1)) and only a carry out of an
    // all-ones significand from 2^-1023 reaches the normal range.
    llvm::Value* const top = builder_.CreateAdd(
        product_exponent,
        builder_.CreateSelect(product_high, builder_.getInt32(105), builder_.getInt32(104)));
    double_product_overflows_unbounded =
        builder_.CreateICmpSGE(top, builder_.getInt32(1024));
    llvm::Value* const rounds_up = builder_.CreateSelect(
        round_nearest,
        builder_.CreateOr(
            builder_.CreateICmpUGT(remainder, half_ulp),
            builder_.CreateAnd(builder_.CreateICmpEQ(remainder, half_ulp),
                               builder_.CreateICmpNE(builder_.CreateAnd(kept, wide(1)), wide(0)))),
        builder_.CreateAnd(away, unbounded_inexact));
    llvm::Value* const carries = builder_.CreateAnd(
        builder_.CreateICmpEQ(kept, wide((std::uint64_t{1} << 53) - 1)), rounds_up);
    double_product_tiny = builder_.CreateAnd(
        builder_.CreateAnd(nonzero_finite,
                           builder_.CreateICmpSLT(top, builder_.getInt32(-1022))),
        builder_.CreateNot(builder_.CreateAnd(
            builder_.CreateICmpEQ(top, builder_.getInt32(-1023)), carries)));
  }

  // Directed rounding moves one unit in the last place from the nearest
  // result when the exact value lies on the other side of it.
  llvm::Value* const zero_result = isZero(nearest_bits);
  llvm::Value* const step_up = builder_.CreateSelect(
      zero_result, constant(1),
      builder_.CreateSelect(negative, builder_.CreateSub(nearest_bits, constant(1)),
                            builder_.CreateAdd(nearest_bits, constant(1))));
  llvm::Value* const step_down = builder_.CreateSelect(
      zero_result, constant(sign_bit | 1),
      builder_.CreateSelect(negative, builder_.CreateAdd(nearest_bits, constant(1)),
                            builder_.CreateSub(nearest_bits, constant(1))));
  llvm::Value* const toward_up = builder_.CreateOr(
      builder_.CreateAnd(round_up, error_positive),
      builder_.CreateAnd(round_zero, builder_.CreateAnd(negative, error_positive)));
  llvm::Value* const toward_down = builder_.CreateOr(
      builder_.CreateAnd(round_down, error_negative),
      builder_.CreateAnd(round_zero,
                         builder_.CreateAnd(builder_.CreateNot(negative), error_negative)));
  llvm::Value* result = builder_.CreateSelect(
      toward_up, step_up, builder_.CreateSelect(toward_down, step_down, nearest_bits));
  // Overflow of the nearest result: directed modes saturate toward zero.
  llvm::Value* const overflow_result = builder_.CreateSelect(
      round_zero, builder_.CreateOr(builder_.CreateAnd(nearest_bits, constant(sign_bit)),
                                    constant(max_finite)),
      builder_.CreateSelect(
          round_up,
          builder_.CreateSelect(negative, constant(sign_bit | max_finite),
                                constant(exponent_mask)),
          builder_.CreateSelect(round_down,
                                builder_.CreateSelect(negative,
                                                      constant(sign_bit | exponent_mask),
                                                      constant(max_finite)),
                                nearest_bits)));
  result = builder_.CreateSelect(nearest_overflow, overflow_result, result);
  if (is_add_sub) {
    // An exact zero sum is -0 when rounding down unless both addends are +0.
    llvm::Value* const both_positive_zero =
        builder_.CreateAnd(builder_.CreateICmpEQ(a, constant(0)),
                           builder_.CreateICmpEQ(b, constant(0)));
    result = builder_.CreateSelect(
        builder_.CreateAnd(round_down, zero_result),
        builder_.CreateSelect(both_positive_zero, constant(0), constant(sign_bit)), result);
  }

  llvm::Value* const rounded_to_infinity =
      builder_.CreateAnd(isInf(result), finite_inputs);
  llvm::Value* overflow = builder_.CreateOr(nearest_overflow, rounded_to_infinity);
  if (instruction.opcode == Opcode::Mulsd) {
    // Directed rounding toward finite values suppresses overflow within the
    // highest binade, but not when the exact product is already beyond it.
    overflow = builder_.CreateOr(
        rounded_to_infinity,
        builder_.CreateAnd(
            nearest_overflow,
            builder_.CreateOr(round_nearest,
                              builder_.CreateOr(away, double_product_overflows_unbounded))));
  }
  llvm::Value* const inexact = builder_.CreateOr(
      overflow,
      builder_.CreateOr(builder_.CreateOr(error_positive, error_negative),
                        builder_.CreateAnd(nearest_overflow, unbounded_inexact)));
  // Tininess is detected after rounding with an unbounded exponent. Sums in
  // the subnormal range are exact, so their rounded result decides; a
  // product decides from its exact value and the 24-bit grid below 2^-126.
  llvm::Value* tiny = nullptr;
  if (is_add_sub) {
    tiny = isDenormal(result);
  } else if (is_double) {
    tiny = double_product_tiny;
  } else {
    constexpr double kMinNormal = 0x1p-126;
    constexpr double kGrid = 0x1p-150;
    llvm::Value* const abs_exact = builder_.CreateUnaryIntrinsic(llvm::Intrinsic::fabs, exact);
    llvm::Value* const reaches_normal = builder_.CreateSelect(
        round_nearest, builder_.CreateFCmpOGE(abs_exact, wideConstant(kMinNormal - kGrid / 2)),
        builder_.CreateAnd(away,
                           builder_.CreateFCmpOGT(abs_exact, wideConstant(kMinNormal - kGrid))));
    tiny = builder_.CreateAnd(
        builder_.CreateAnd(builder_.CreateFCmpOLT(abs_exact, wideConstant(kMinNormal)),
                           builder_.CreateFCmpONE(abs_exact, wideConstant(0.0))),
        builder_.CreateNot(reaches_normal));
  }
  llvm::Value* const underflow_masked = builder_.CreateNot(unmasked(kUnderflow));
  llvm::Value* const flush = builder_.CreateAnd(builder_.CreateAnd(ftz, underflow_masked), tiny);
  llvm::Value* const underflow = builder_.CreateOr(
      builder_.CreateSelect(underflow_masked, builder_.CreateAnd(tiny, inexact), tiny), flush);
  result = builder_.CreateSelect(flush, builder_.CreateAnd(result, constant(sign_bit)), result);

  // A trapping unmasked overflow or underflow reports #P only when rounding
  // with an unbounded exponent is inexact.
  llvm::Value* const range_trap = builder_.CreateOr(
      builder_.CreateAnd(overflow, unmasked(kOverflow)),
      builder_.CreateAnd(underflow, unmasked(kUnderflow)));
  llvm::Value* const precision = builder_.CreateSelect(
      range_trap, unbounded_inexact, builder_.CreateOr(inexact, flush));
  llvm::Value* const special = builder_.CreateOr(any_nan, invalid);
  llvm::Value* const post = builder_.CreateSelect(
      special, builder_.getInt32(0),
      builder_.CreateOr(flagIf(overflow, kOverflow),
                        builder_.CreateOr(flagIf(underflow, kUnderflow),
                                          flagIf(precision, kPrecision))));
  llvm::Value* const raised = builder_.CreateOr(pre, post);
  trapUnmasked(raised);
  writeScalar(builder_.CreateSelect(special, nan_result, result), raised);
}

void StateLifter::liftSystem(const DecodedInstruction& instruction) {
  if (isFaultTerminator(instruction.opcode)) {
    exitIf(builder_.getTrue(), instruction.opcode == Opcode::Ud2
                                  ? LiftExitCode::InvalidInstruction
                                  : LiftExitCode::PrivilegedInstruction);
    return;
  }
  llvm::Type* const pointer = llvm::PointerType::getUnqual(builder_.getContext());
  llvm::Value* const context =
      memoryField(offsetof(GuestMemoryV1, context), "memory.context");
  if (instruction.opcode == Opcode::Cpuid) {
    llvm::Value* const leaf = read(RegisterOperand{Gpr::Rax, RegisterWidth::Bits32});
    llvm::Value* const subleaf = read(RegisterOperand{Gpr::Rcx, RegisterWidth::Bits32});
    llvm::Value* const callback = memoryField(offsetof(GuestMemoryV1, cpuid), "memory.cpuid");
    exitIf(builder_.CreateIsNull(callback), LiftExitCode::HostUnavailable);
    llvm::IRBuilder<> entry_builder(&function_->getEntryBlock(),
                                   function_->getEntryBlock().begin());
    llvm::Value* const results = entry_builder.CreateAlloca(
        builder_.getInt32Ty(), builder_.getInt32(4), "cpuid.results");
    auto resultAt = [&](unsigned index) {
      return builder_.CreateInBoundsGEP(builder_.getInt32Ty(), results,
                                       builder_.getInt32(index));
    };
    llvm::FunctionType* const callback_type =
        llvm::FunctionType::get(builder_.getInt32Ty(),
                                {pointer, builder_.getInt32Ty(), builder_.getInt32Ty(),
                                 pointer, pointer, pointer, pointer}, false);
    llvm::Value* const status = builder_.CreateCall(
        callback_type, callback,
        {context, leaf, subleaf, resultAt(0), resultAt(1), resultAt(2), resultAt(3)},
        "cpuid.status");
    exitIf(builder_.CreateICmpNE(status, builder_.getInt32(0)), LiftExitCode::HostUnavailable);
    constexpr Gpr destinations[] = {Gpr::Rax, Gpr::Rbx, Gpr::Rcx, Gpr::Rdx};
    for (unsigned index = 0; index < 4; ++index) {
      write(RegisterOperand{destinations[index], RegisterWidth::Bits32},
            builder_.CreateAlignedLoad(builder_.getInt32Ty(), resultAt(index),
                                       llvm::Align(4)));
    }
    return;
  }

  llvm::Value* const slot = readSlot();
  if (instruction.opcode == Opcode::Rdtsc) {
    llvm::Value* const callback = memoryField(offsetof(GuestMemoryV1, rdtsc), "memory.rdtsc");
    exitIf(builder_.CreateIsNull(callback), LiftExitCode::HostUnavailable);
    llvm::FunctionType* const callback_type =
        llvm::FunctionType::get(builder_.getInt32Ty(), {pointer, pointer}, false);
    llvm::Value* const status =
        builder_.CreateCall(callback_type, callback, {context, slot}, "rdtsc.status");
    exitIf(builder_.CreateICmpNE(status, builder_.getInt32(0)), LiftExitCode::HostUnavailable);
  } else {
    llvm::Value* const index = read(RegisterOperand{Gpr::Rcx, RegisterWidth::Bits32});
    llvm::Value* const callback = memoryField(offsetof(GuestMemoryV1, xgetbv), "memory.xgetbv");
    exitIf(builder_.CreateIsNull(callback), LiftExitCode::HostUnavailable);
    llvm::FunctionType* const callback_type =
        llvm::FunctionType::get(builder_.getInt32Ty(),
                                {pointer, builder_.getInt32Ty(), pointer}, false);
    llvm::Value* const status =
        builder_.CreateCall(callback_type, callback, {context, index, slot}, "xgetbv.status");
    exitIf(builder_.CreateICmpNE(status, builder_.getInt32(0)), LiftExitCode::HostUnavailable);
  }
  llvm::Value* const value =
      builder_.CreateAlignedLoad(builder_.getInt64Ty(), slot, llvm::Align(8));
  write(RegisterOperand{Gpr::Rax, RegisterWidth::Bits32},
        builder_.CreateTrunc(value, builder_.getInt32Ty()));
  write(RegisterOperand{Gpr::Rdx, RegisterWidth::Bits32},
        builder_.CreateTrunc(builder_.CreateLShr(value, 32), builder_.getInt32Ty()));
}

llvm::Value* StateLifter::depositExtract(llvm::Value* source, llvm::Value* mask,
                                         bool deposit) {
  const auto* const constant_source = llvm::dyn_cast<llvm::ConstantInt>(source);
  const auto* const constant_mask = llvm::dyn_cast<llvm::ConstantInt>(mask);
  if (constant_source != nullptr && constant_mask != nullptr) {
    const llvm::APInt& bits = constant_source->getValue();
    llvm::APInt result(bits.getBitWidth(), 0);
    unsigned rank = 0;
    for (unsigned position = 0; position < bits.getBitWidth(); ++position) {
      if (constant_mask->getValue()[position]) {
        if (bits[deposit ? rank : position]) {
          result.setBit(deposit ? position : rank);
        }
        ++rank;
      }
    }
    return llvm::ConstantInt::get(source->getType(), result);
  }
  llvm::BasicBlock* const origin = builder_.GetInsertBlock();
  llvm::BasicBlock* const iterate =
      llvm::BasicBlock::Create(builder_.getContext(), "bit.iterate", function_);
  llvm::BasicBlock* const body =
      llvm::BasicBlock::Create(builder_.getContext(), "bit.transfer", function_);
  llvm::BasicBlock* const done =
      llvm::BasicBlock::Create(builder_.getContext(), "bit.done", function_);
  llvm::Type* const type = source->getType();
  builder_.CreateBr(iterate);
  builder_.SetInsertPoint(iterate);
  auto* const remaining = builder_.CreatePHI(type, 2, "bit.remaining");
  auto* const accumulated = builder_.CreatePHI(type, 2, "bit.accumulated");
  auto* const rank = builder_.CreatePHI(type, 2, "bit.rank");
  remaining->addIncoming(mask, origin);
  accumulated->addIncoming(llvm::ConstantInt::get(type, 0), origin);
  rank->addIncoming(llvm::ConstantInt::get(type, 0), origin);
  builder_.CreateCondBr(
      builder_.CreateICmpNE(remaining, llvm::ConstantInt::get(type, 0)), body, done);

  builder_.SetInsertPoint(body);
  llvm::Value* const lowest = builder_.CreateAnd(
      remaining, builder_.CreateNeg(remaining), "bit.lowest");
  llvm::Value* const rank_bit = builder_.CreateShl(
      llvm::ConstantInt::get(type, 1), rank);
  llvm::Value* const input_bit = deposit ? rank_bit : lowest;
  llvm::Value* const output_bit = deposit ? lowest : rank_bit;
  llvm::Value* const transfer = builder_.CreateSelect(
      builder_.CreateICmpNE(builder_.CreateAnd(source, input_bit),
                            llvm::ConstantInt::get(type, 0)),
      output_bit, llvm::ConstantInt::get(type, 0));
  remaining->addIncoming(
      builder_.CreateAnd(remaining, builder_.CreateSub(remaining,
                                                       llvm::ConstantInt::get(type, 1))), body);
  accumulated->addIncoming(builder_.CreateOr(accumulated, transfer), body);
  rank->addIncoming(builder_.CreateAdd(rank, llvm::ConstantInt::get(type, 1)), body);
  builder_.CreateBr(iterate);
  builder_.SetInsertPoint(done);
  return accumulated;
}

void StateLifter::liftBmi(const DecodedInstruction& instruction) {
  const auto& destination = std::get<RegisterOperand>(instruction.operands[0]);
  const RegisterWidth width = destination.width;
  const unsigned bits = static_cast<unsigned>(width);
  llvm::Type* const type = typeOf(width);
  auto* const zero = llvm::ConstantInt::get(type, 0);
  auto* const one = llvm::ConstantInt::get(type, 1);
  const Opcode opcode = instruction.opcode;
  if (opcode == Opcode::Mulx) {
    llvm::Type* const wide = intType(2 * bits);
    llvm::Value* const multiplier = readOperand(instruction.operands[2], width);
    llvm::Value* const multiplicand = read(RegisterOperand{Gpr::Rdx, width});
    llvm::Value* const product = builder_.CreateMul(builder_.CreateZExt(multiplier, wide),
                                                    builder_.CreateZExt(multiplicand, wide));
    write(std::get<RegisterOperand>(instruction.operands[1]), builder_.CreateTrunc(product, type));
    write(destination, builder_.CreateTrunc(builder_.CreateLShr(product, bits), type));
    return;
  }
  llvm::Value* const source = readOperand(instruction.operands[1], width);
  if (opcode == Opcode::Shlx || opcode == Opcode::Shrx ||
      opcode == Opcode::Sarx || opcode == Opcode::Rorx) {
    llvm::Value* const count = builder_.CreateAnd(
        readOperand(instruction.operands[2], width), llvm::ConstantInt::get(type, bits - 1));
    llvm::Value* const result =
        opcode == Opcode::Shlx ? builder_.CreateShl(source, count)
        : opcode == Opcode::Shrx ? builder_.CreateLShr(source, count)
        : opcode == Opcode::Sarx ? builder_.CreateAShr(source, count)
        : pureIntrinsic(llvm::Intrinsic::fshr, {source, source, count});
    write(destination, result);
    return;
  }
  llvm::Value* result = nullptr;
  FlagUpdate update;
  switch (instruction.opcode) {
  case Opcode::Andn:
  case Opcode::Pext:
  case Opcode::Pdep: {
    llvm::Value* const mask = readOperand(instruction.operands[2], width);
    result = instruction.opcode == Opcode::Andn
                 ? builder_.CreateAnd(builder_.CreateNot(source), mask, "andn")
                 : depositExtract(source, mask, instruction.opcode == Opcode::Pdep);
    if (instruction.opcode == Opcode::Andn) {
      update.cf = builder_.getFalse();
      update.of = builder_.getFalse();
      update.zf = builder_.CreateICmpEQ(result, zero);
      update.sf = msb(result);
    }
    break;
  }
  case Opcode::Bextr:
  case Opcode::Bzhi: {
    llvm::Value* const control = read(std::get<RegisterOperand>(instruction.operands[2]));
    llvm::Value* const position = builder_.CreateAnd(control, llvm::ConstantInt::get(type, 255));
    llvm::Value* const in_range =
        builder_.CreateICmpULT(position, llvm::ConstantInt::get(type, bits));
    if (instruction.opcode == Opcode::Bextr) {
      llvm::Value* const length = builder_.CreateAnd(
          builder_.CreateLShr(control, 8), llvm::ConstantInt::get(type, 255));
      llvm::Value* const length_mask = builder_.CreateSelect(
          builder_.CreateICmpUGE(length, llvm::ConstantInt::get(type, bits)),
          llvm::ConstantInt::getAllOnesValue(type),
          builder_.CreateSub(builder_.CreateShl(one, length), one));
      result = builder_.CreateSelect(
          in_range, builder_.CreateAnd(builder_.CreateLShr(source, position), length_mask),
          zero, "bextr");
      update.cf = builder_.getFalse();
      update.of = builder_.getFalse();
      update.zf = builder_.CreateICmpEQ(result, zero);
    } else {
      llvm::Value* const lower = builder_.CreateSub(
          builder_.CreateShl(one, position), one);
      result = builder_.CreateAnd(source, builder_.CreateSelect(
          in_range, lower, llvm::ConstantInt::getAllOnesValue(type)), "bzhi");
      update.cf = builder_.CreateNot(in_range);
      update.of = builder_.getFalse();
      update.zf = builder_.CreateICmpEQ(result, zero);
      update.sf = msb(result);
    }
    break;
  }
  case Opcode::Blsi:
    result = builder_.CreateAnd(source, builder_.CreateNeg(source), "blsi");
    update.cf = builder_.CreateICmpNE(source, zero);
    break;
  case Opcode::Blsr:
    result = builder_.CreateAnd(source, builder_.CreateSub(source, one), "blsr");
    update.cf = builder_.CreateICmpEQ(source, zero);
    break;
  case Opcode::Blsmsk:
    result = builder_.CreateXor(source, builder_.CreateSub(source, one), "blsmsk");
    update.cf = builder_.CreateICmpEQ(source, zero);
    break;
  default:
    llvm_unreachable("validated BMI opcode lacks semantics");
  }
  if (instruction.opcode == Opcode::Blsi || instruction.opcode == Opcode::Blsr ||
      instruction.opcode == Opcode::Blsmsk) {
    update.of = builder_.getFalse();
    update.zf = instruction.opcode == Opcode::Blsmsk
                    ? builder_.getFalse()
                    : builder_.CreateICmpEQ(result, zero);
    update.sf = msb(result);
  }
  write(destination, result);
  if (update.cf || update.zf || update.sf || update.of) {
    updateFlags(update);
  }
}

void StateLifter::lift(const DecodedInstruction& instruction) {
  instruction_ = &instruction;
  before_ = current_;

  if (instruction.opcode >= Opcode::CmovO && instruction.opcode <= Opcode::CmovG) {
    liftCmov(instruction);
    return;
  }
  if (instruction.opcode >= Opcode::SetO && instruction.opcode <= Opcode::SetG) {
    liftSetcc(instruction);
    return;
  }

  switch (instruction.opcode) {
  case Opcode::Nop:
  case Opcode::Ret:
  case Opcode::Pause:
    return;
  case Opcode::Int:
    finishInterrupt(instruction.address);
    return;
  case Opcode::Clc:
  case Opcode::Stc:
  case Opcode::Cmc: {
    FlagUpdate update;
    update.cf = instruction.opcode == Opcode::Cmc
                    ? builder_.CreateNot(flag(kCarryFlag))
                    : builder_.getInt1(instruction.opcode == Opcode::Stc);
    updateFlags(update);
    return;
  }
  case Opcode::Lahf: {
    llvm::Value* const value = builder_.CreateOr(
        builder_.CreateAnd(builder_.CreateTrunc(readFlags(), builder_.getInt8Ty()),
                           builder_.getInt8(0xd5)),
        builder_.getInt8(2), "lahf");
    write(RegisterOperand{Gpr::Rax, RegisterWidth::Bits8, true}, value);
    return;
  }
  case Opcode::Sahf: {
    llvm::Value* const value = builder_.CreateZExt(
        read(RegisterOperand{Gpr::Rax, RegisterWidth::Bits8, true}),
        builder_.getInt64Ty());
    replaceFlagBits(value, 0xd5);
    return;
  }
  case Opcode::Std:
  case Opcode::Cld:
    replaceFlagBits(
        builder_.getInt64(instruction.opcode == Opcode::Std
                              ? 1ULL << kDirectionFlag
                              : 0),
        1ULL << kDirectionFlag);
    return;
  case Opcode::Pushfq:
    liftPushfq(instruction);
    return;
  case Opcode::Popfq:
    liftPopfq(instruction);
    return;
  case Opcode::Cli:
  case Opcode::Ud2:
  case Opcode::Rdtsc:
  case Opcode::Cpuid:
  case Opcode::Xgetbv:
    liftSystem(instruction);
    return;
  case Opcode::Movs:
  case Opcode::Stos:
  case Opcode::Scas:
  case Opcode::Lods:
  case Opcode::Cmps:
    liftString(instruction);
    return;
  case Opcode::Mov:
  case Opcode::Movbe: {
    const Operand& destination = instruction.operands[0];
    llvm::Value* value = readOperand(instruction.operands[1], widthOf(destination));
    if (instruction.opcode == Opcode::Movbe) {
      value = pureIntrinsic(llvm::Intrinsic::bswap, {value});
    }
    writeOperand(destination, value);
    return;
  }
  case Opcode::Movzx:
  case Opcode::Movsx:
    liftExtend(instruction);
    return;
  case Opcode::Movd:
  case Opcode::Movdqa:
  case Opcode::Movq:
  case Opcode::Punpcklqdq:
  case Opcode::Pand:
  case Opcode::Por:
  case Opcode::Pxor:
  case Opcode::Movdqu:
  case Opcode::Movaps:
  case Opcode::Movups:
  case Opcode::Paddb:
  case Opcode::Paddd:
  case Opcode::Paddq:
  case Opcode::Psubd:
  case Opcode::Psubq:
  case Opcode::Pmuludq:
  case Opcode::Pcmpgtd:
  case Opcode::Punpcklbw:
  case Opcode::Punpcklwd:
  case Opcode::Punpckldq:
  case Opcode::Pshufd:
  case Opcode::Pshuflw:
  case Opcode::Pandn:
  case Opcode::Pcmpeqb:
  case Opcode::Pcmpeqw:
  case Opcode::Pcmpeqd:
  case Opcode::Pcmpgtb:
  case Opcode::Pcmpgtw:
  case Opcode::Paddw:
  case Opcode::Psubb:
  case Opcode::Psubw:
  case Opcode::Pmullw:
  case Opcode::Punpckhbw:
  case Opcode::Punpckhwd:
  case Opcode::Punpckhdq:
  case Opcode::Punpckhqdq:
  case Opcode::Pmaxub:
  case Opcode::Pminub:
  case Opcode::Pmaxsw:
  case Opcode::Pminsw:
  case Opcode::Packuswb:
  case Opcode::Packssdw:
  case Opcode::Shufps:
  case Opcode::Pslldq:
  case Opcode::Psrldq:
  case Opcode::Psllw:
  case Opcode::Pslld:
  case Opcode::Psllq:
  case Opcode::Psrlw:
  case Opcode::Psrld:
  case Opcode::Psrlq:
  case Opcode::Psraw:
  case Opcode::Psrad:
  case Opcode::Pmovmskb:
  case Opcode::Movmskps:
  case Opcode::Movmskpd:
  case Opcode::Movss:
  case Opcode::Movsd:
  case Opcode::Movhps:
  case Opcode::Movlps:
  case Opcode::Movhlps:
  case Opcode::Movlhps:
    liftVector(instruction);
    return;
  case Opcode::Addsd:
  case Opcode::Addss:
  case Opcode::Subsd:
  case Opcode::Subss:
  case Opcode::Mulsd:
  case Opcode::Mulss:
  case Opcode::Cvttsd2si:
  case Opcode::Cvttss2si:
  case Opcode::Cvtss2sd:
  case Opcode::Cvtsd2ss:
  case Opcode::Ucomisd:
  case Opcode::Ucomiss:
  case Opcode::Comisd:
  case Opcode::Comiss:
  case Opcode::Minsd:
  case Opcode::Minss:
  case Opcode::Maxsd:
  case Opcode::Maxss:
  case Opcode::Divsd:
  case Opcode::Divss:
  case Opcode::Sqrtsd:
  case Opcode::Sqrtss:
  case Opcode::Cvtsi2sd:
  case Opcode::Cvtsi2ss:
    liftScalarFp(instruction);
    return;
  case Opcode::Popcnt:
  case Opcode::Lzcnt:
  case Opcode::Tzcnt:
  case Opcode::Bsf:
  case Opcode::Bsr:
    liftBitScan(instruction);
    return;
  case Opcode::Shld:
  case Opcode::Shrd:
    liftDoubleShift(instruction);
    return;
  case Opcode::Bt:
  case Opcode::Btr:
  case Opcode::Bts:
  case Opcode::Btc:
    liftBitTest(instruction);
    return;
  case Opcode::Xadd:
  case Opcode::LockedXadd:
    liftXadd(instruction);
    return;
  case Opcode::Cmpxchg:
    liftCmpxchg(instruction);
    return;
  case Opcode::Mul:
  case Opcode::ImulWide:
    liftWideMultiply(instruction);
    return;
  case Opcode::Div:
  case Opcode::Idiv:
    liftDivide(instruction);
    return;
  case Opcode::Imul:
    liftImul(instruction);
    return;
  case Opcode::Xchg: {
    const Operand& first = instruction.operands[0];
    const auto& second = std::get<RegisterOperand>(instruction.operands[1]);
    llvm::Value* const second_value = read(second);
    if (const auto* memory = std::get_if<MemoryOperand>(&first)) {
      write(second, atomicMemory(address(*memory), second.width,
                                 GuestAtomicMemoryOperation::Exchange, second_value,
                                 llvm::ConstantInt::get(typeOf(second.width), 0)));
    } else {
      llvm::Value* const first_value = read(std::get<RegisterOperand>(first));
      write(std::get<RegisterOperand>(first), second_value);
      write(second, first_value);
    }
    return;
  }
  case Opcode::Movsxd:
    write(std::get<RegisterOperand>(instruction.operands[0]),
          builder_.CreateSExt(readOperand(instruction.operands[1], RegisterWidth::Bits32),
                              builder_.getInt64Ty(), "movsxd"));
    return;
  case Opcode::Lea: {
    const auto& destination = std::get<RegisterOperand>(instruction.operands[0]);
    llvm::Value* const effective = address(std::get<MemoryOperand>(instruction.operands[1]));
    write(destination, destination.width == RegisterWidth::Bits64
                           ? effective
                           : builder_.CreateTrunc(effective, typeOf(destination.width)));
    return;
  }
  case Opcode::Push:
    liftPush(instruction);
    return;
  case Opcode::Pop:
    liftPop(instruction);
    return;
  case Opcode::Leave: {
    llvm::Value* const frame = read64(Gpr::Rbp);
    llvm::Value* const previous_frame = load(frame, RegisterWidth::Bits64);
    write(RegisterOperand{Gpr::Rsp, RegisterWidth::Bits64},
          builder_.CreateAdd(frame, builder_.getInt64(8), "rsp.leave"));
    write(RegisterOperand{Gpr::Rbp, RegisterWidth::Bits64}, previous_frame);
    return;
  }
  case Opcode::Cdqe: {
    // CBW: AX = sext(AL); CWDE: EAX = sext(AX); CDQE: RAX = sext(EAX).
    const RegisterWidth width = widthOf(instruction.operands[0]);
    const unsigned half = static_cast<unsigned>(width) / 2;
    llvm::Value* const low = builder_.CreateTrunc(read64(Gpr::Rax), intType(half));
    write(RegisterOperand{Gpr::Rax, width},
          builder_.CreateSExt(low, typeOf(width), "cdqe"));
    return;
  }
  case Opcode::Cqo: {
    // CWD: DX = sign(AX); CDQ: EDX = sign(EAX); CQO: RDX = sign(RAX).
    const RegisterWidth width = widthOf(instruction.operands[0]);
    llvm::Value* const accumulator = read(RegisterOperand{Gpr::Rax, width});
    write(RegisterOperand{Gpr::Rdx, width},
          builder_.CreateAShr(accumulator, static_cast<std::uint64_t>(width) - 1, "cqo"));
    return;
  }
  case Opcode::Add:
  case Opcode::Or:
  case Opcode::Adc:
  case Opcode::Sbb:
  case Opcode::And:
  case Opcode::Sub:
  case Opcode::LockedSub:
  case Opcode::LockedAdd:
  case Opcode::LockedAdc:
  case Opcode::Xor:
  case Opcode::Cmp:
  case Opcode::Test:
    liftAlu(instruction);
    return;
  case Opcode::Rol:
  case Opcode::Ror:
  case Opcode::Rcl:
  case Opcode::Rcr:
  case Opcode::Shl:
  case Opcode::Shr:
  case Opcode::Sar:
    liftShift(instruction);
    return;
  case Opcode::Andn:
  case Opcode::Pext:
  case Opcode::Pdep:
  case Opcode::Bextr:
  case Opcode::Bzhi:
  case Opcode::Blsi:
  case Opcode::Blsr:
  case Opcode::Blsmsk:
  case Opcode::Shlx:
  case Opcode::Shrx:
  case Opcode::Sarx:
  case Opcode::Rorx:
  case Opcode::Mulx:
    liftBmi(instruction);
    return;
  case Opcode::Not:
  case Opcode::Neg:
  case Opcode::Inc:
  case Opcode::Dec:
  case Opcode::LockedInc:
  case Opcode::LockedDec:
  case Opcode::Bswap:
    liftUnary(instruction);
    return;
  default:
    llvm_unreachable("validated opcode lacks emitter semantics");
  }
}

void StateLifter::finish(Va return_address) {
  storeState(current_, builder_.getInt64(return_address.value));
  builder_.CreateRet(
      builder_.getInt32(static_cast<std::uint32_t>(LiftExitCode::ReturnPending)));
  event("handoff", RecoveryEvidence::Unknown, std::nullopt, LiftExitCode::ReturnPending);
}

void StateLifter::finishInterrupt(Va address) {
  storeState(current_, builder_.getInt64(address.value));
  builder_.CreateRet(
      builder_.getInt32(static_cast<std::uint32_t>(LiftExitCode::InterruptPending)));
  event("interrupt", RecoveryEvidence::Proven, std::nullopt, LiftExitCode::InterruptPending);
}

llvm::BasicBlock* StateLifter::makeBlock(Va address) {
  return llvm::BasicBlock::Create(builder_.getContext(),
                                  "va." + std::to_string(address.value), function_);
}

void StateLifter::enter(llvm::BasicBlock* block, bool first) {
  if (first) {
    builder_.CreateBr(block);
  }
  builder_.SetInsertPoint(block);
  const bool image_memory_unknown = !first && current_.image_memory_unknown;
  const bool static_image_after_join = !first && current_.static_image_after_join;
  current_ = {};
  current_.image_memory_unknown = image_memory_unknown;
  current_.static_image_after_join = static_image_after_join;
  before_ = current_;
  hints_.resume(hints_.snapshot());
}

void StateLifter::branch(llvm::BasicBlock* target, Va address) {
  storeState(current_, builder_.getInt64(address.value));
  builder_.CreateBr(target);
}

llvm::Value* StateLifter::branchPredicate(const DecodedInstruction& instruction) {
  if (instruction.opcode == Opcode::Jrcxz) {
    return builder_.CreateICmpEQ(read64(Gpr::Rcx), builder_.getInt64(0));
  }
  llvm::Value* predicate = nullptr;
  if (instruction.opcode >= Opcode::JccO && instruction.opcode <= Opcode::JccG) {
    predicate = condition(static_cast<unsigned>(instruction.opcode) -
                          static_cast<unsigned>(Opcode::JccO));
  } else {
    const RegisterOperand counter{Gpr::Rcx, RegisterWidth::Bits64};
    llvm::Value* next = builder_.CreateSub(read(counter), builder_.getInt64(1));
    write(counter, next);
    predicate = builder_.CreateICmpNE(next, builder_.getInt64(0));
    if (instruction.opcode == Opcode::Loope) {
      predicate = builder_.CreateAnd(predicate, flag(kZeroFlag));
    } else if (instruction.opcode == Opcode::Loopne) {
      predicate = builder_.CreateAnd(predicate, builder_.CreateNot(flag(kZeroFlag)));
    }
  }
  return predicate;
}

void StateLifter::branchIf(llvm::BasicBlock* taken, llvm::BasicBlock* fallthrough,
                           const DecodedInstruction& instruction) {
  branchOn(branchPredicate(instruction), taken, fallthrough, instruction.address);
}

void StateLifter::prepareCalls() {
  call_depth_ = builder_.CreateAlloca(builder_.getInt32Ty(), nullptr, "call.depth");
  call_stack_ = builder_.CreateAlloca(
      llvm::ArrayType::get(builder_.getInt64Ty(), max_call_depth), nullptr,
      "call.continuations");
  builder_.CreateAlignedStore(builder_.getInt32(0), call_depth_, llvm::Align(4));
}

void StateLifter::pushCall(const DecodedInstruction& instruction, bool track_shadow) {
  instruction_ = &instruction;
  before_ = current_;
  llvm::Value* depth = nullptr;
  if (track_shadow) {
    depth = builder_.CreateAlignedLoad(builder_.getInt32Ty(), call_depth_, llvm::Align(4));
    exitIf(builder_.CreateICmpUGE(depth, builder_.getInt32(max_call_depth)),
           LiftExitCode::CallDepthExceeded);
  }
  const std::uint64_t next_va = instruction.address.value + instruction.length;
  llvm::Value* const top =
      builder_.CreateSub(read64(Gpr::Rsp), builder_.getInt64(8), "rsp.call");
  store(top, builder_.getInt64(next_va));
  if (track_shadow) {
    llvm::Value* const slot = builder_.CreateInBoundsGEP(
        llvm::ArrayType::get(builder_.getInt64Ty(), max_call_depth), call_stack_,
        {builder_.getInt32(0), depth});
    builder_.CreateAlignedStore(builder_.getInt64(next_va), slot, llvm::Align(8));
    builder_.CreateAlignedStore(builder_.CreateAdd(depth, builder_.getInt32(1)),
                                call_depth_, llvm::Align(4));
  }
  write(RegisterOperand{Gpr::Rsp, RegisterWidth::Bits64}, top);
}

void StateLifter::returnFromCall(
    const DecodedInstruction& instruction,
    const std::map<std::uint64_t, llvm::BasicBlock*>& continuations,
    ReturnDispatch* advisory) {
  instruction_ = &instruction;
  if (advisory != nullptr) {
    clearMemoryFacts();
  }
  before_ = current_;
  llvm::Value* const depth =
      builder_.CreateAlignedLoad(builder_.getInt32Ty(), call_depth_, llvm::Align(4));
  llvm::BasicBlock* const pending =
      llvm::BasicBlock::Create(builder_.getContext(), "return.pending", function_);
  llvm::BasicBlock* const nested =
      llvm::BasicBlock::Create(builder_.getContext(), "return.nested", function_);
  builder_.CreateCondBr(builder_.CreateICmpEQ(depth, builder_.getInt32(0)), pending, nested);
  builder_.SetInsertPoint(pending);
  finish(instruction.address);
  builder_.SetInsertPoint(nested);
  llvm::Value* const old_rsp = read64(Gpr::Rsp);
  // A guarded nested RET mismatch is a consumed runtime transfer, not a
  // failed memory prediction against a header's certified stack bytes.
  llvm::Value* const guest_return =
      load(old_rsp, RegisterWidth::Bits64, options_.mode == LiftMode::Static);
  llvm::Value* const next_depth = builder_.CreateSub(depth, builder_.getInt32(1));
  llvm::Value* const slot = builder_.CreateInBoundsGEP(
      llvm::ArrayType::get(builder_.getInt64Ty(), 1024), call_stack_,
      {builder_.getInt32(0), next_depth});
  llvm::Value* const expected = builder_.CreateAlignedLoad(
      builder_.getInt64Ty(), slot, llvm::Align(8));
  const Snapshot return_state = current_;
  llvm::BasicBlock* const transfer =
      llvm::BasicBlock::Create(builder_.getContext(), "return.transfer", function_);
  llvm::BasicBlock* const matched =
      llvm::BasicBlock::Create(builder_.getContext(), "return.matched", function_);
  builder_.CreateCondBr(builder_.CreateICmpEQ(guest_return, expected), matched, transfer);
  event("return_target", RecoveryEvidence::RuntimeGuarded);
  builder_.SetInsertPoint(transfer);
  current_ = return_state;
  write(RegisterOperand{Gpr::Rsp, RegisterWidth::Bits64},
        builder_.CreateAdd(old_rsp, builder_.getInt64(returnPopBytes(instruction))));
  if (advisory != nullptr) {
    advisory->target = guest_return;
    advisory->pending = transfer;
    advisory->source = current_;
  }
  storeState(current_, guest_return);
  builder_.CreateRet(builder_.getInt32(
      static_cast<std::uint32_t>(LiftExitCode::ReturnTargetPending)));
  event("handoff", RecoveryEvidence::Unknown, std::nullopt, LiftExitCode::ReturnTargetPending);
  builder_.SetInsertPoint(matched);
  current_ = return_state;
  write(RegisterOperand{Gpr::Rsp, RegisterWidth::Bits64},
        builder_.CreateAdd(old_rsp, builder_.getInt64(returnPopBytes(instruction))));
  builder_.CreateAlignedStore(next_depth, call_depth_, llvm::Align(4));
  storeState(current_, guest_return);
  llvm::BasicBlock* const unknown =
      llvm::BasicBlock::Create(builder_.getContext(), "return.unknown", function_);
  auto* dispatch = builder_.CreateSwitch(guest_return, unknown, continuations.size());
  for (const auto& [va, destination] : continuations) {
    dispatch->addCase(builder_.getInt64(va), destination);
    event("return_target", RecoveryEvidence::RuntimeGuarded, Va{va});
  }
  builder_.SetInsertPoint(unknown);
  builder_.CreateRet(builder_.getInt32(
      static_cast<std::uint32_t>(LiftExitCode::ReturnAddressMismatch)));
  event("handoff", RecoveryEvidence::Unknown, std::nullopt, LiftExitCode::ReturnAddressMismatch);
}

void StateLifter::returnToAncestor(const DecodedInstruction& instruction,
                                   Va continuation, std::uint32_t call_depth,
                                   llvm::BasicBlock* target) {
  instruction_ = &instruction;
  before_ = current_;
  llvm::Value* const old_rsp = read64(Gpr::Rsp);
  llvm::Value* const guest_return = load(old_rsp, RegisterWidth::Bits64);
  exitIf(builder_.CreateICmpNE(guest_return, builder_.getInt64(continuation.value)),
         LiftExitCode::ReturnAddressMismatch);
  write(RegisterOperand{Gpr::Rsp, RegisterWidth::Bits64},
        builder_.CreateAdd(old_rsp, builder_.getInt64(returnPopBytes(instruction))));
  builder_.CreateAlignedStore(builder_.getInt32(call_depth), call_depth_,
                              llvm::Align(4));
  storeState(current_, builder_.getInt64(continuation.value));
  builder_.CreateBr(target);
  event("return_target", RecoveryEvidence::Proven, continuation);
}

// Commits an indirect JMP/CALL whose target was read by indirectTarget().
// before_ still holds the pre-instruction state, so a faulting CALL push
// exits without effects.
void StateLifter::commitIndirectTransfer(const DecodedInstruction& instruction,
                                         llvm::Value* target) {
  instruction_ = &instruction;
  if (instruction.flow == FlowKind::IndirectCall) {
    llvm::Value* const top =
        builder_.CreateSub(read64(Gpr::Rsp), builder_.getInt64(8), "rsp.call");
    store(top, builder_.getInt64(instruction.address.value + instruction.length));
    write(RegisterOperand{Gpr::Rsp, RegisterWidth::Bits64}, top);
  }
  storeState(current_, builder_.CreateZExtOrTrunc(target, builder_.getInt64Ty()));
}

void StateLifter::indirectHandoff(const DecodedInstruction& instruction,
                                  llvm::Value* target) {
  commitIndirectTransfer(instruction, target);
  builder_.CreateRet(builder_.getInt32(
      static_cast<std::uint32_t>(LiftExitCode::IndirectTargetPending)));
  event("handoff", RecoveryEvidence::Unknown, std::nullopt, LiftExitCode::IndirectTargetPending);
  event("indirect_target", RecoveryEvidence::Unknown);
}

llvm::Value* StateLifter::invokeHost(LiftExitCode pending_exit, llvm::Value* target) {
  if (host_call_frame_ == nullptr) {
    llvm::BasicBlock& entry = function_->getEntryBlock();
    llvm::IRBuilder<> entry_builder(&entry, entry.begin());
    host_call_frame_ = entry_builder.CreateAlloca(
        llvm::ArrayType::get(builder_.getInt8Ty(), sizeof(GuestCpuStateV1)), nullptr,
        "host.call.frame");
    llvm::cast<llvm::AllocaInst>(host_call_frame_)->setAlignment(llvm::Align(16));
  }

  llvm::LLVMContext& context = builder_.getContext();
  llvm::BasicBlock* const pending =
      llvm::BasicBlock::Create(context, "host.call.pending", function_);
  llvm::BasicBlock* const invoke =
      llvm::BasicBlock::Create(context, "host.call.invoke", function_);
  llvm::BasicBlock* const completed =
      llvm::BasicBlock::Create(context, "host.call.completed", function_);
  llvm::Value* const callback =
      memoryField(offsetof(GuestMemoryV1, host_call), "memory.host.call");
  builder_.CreateCondBr(builder_.CreateIsNull(callback), pending, invoke);
  builder_.SetInsertPoint(invoke);
  builder_.CreateMemCpy(host_call_frame_, llvm::Align(16), state_base_, llvm::Align(8),
                        sizeof(GuestCpuStateV1));
  llvm::Type* const pointer = llvm::PointerType::getUnqual(context);
  llvm::FunctionType* const callback_type =
      llvm::FunctionType::get(builder_.getInt32Ty(), {pointer, pointer}, false);
  llvm::CallInst* const status = builder_.CreateCall(
      callback_type, callback,
      {memoryField(offsetof(GuestMemoryV1, context), "memory.context"), host_call_frame_},
      "host.call.status");
  event("host_call", RecoveryEvidence::Unknown);
  if (const auto found = import_loads_.find(target); found != import_loads_.end()) {
    const PeImport& import = *found->second;
    llvm::Metadata* const identity = import.ordinal
        ? static_cast<llvm::Metadata*>(llvm::ConstantAsMetadata::get(
              builder_.getInt16(*import.ordinal)))
        : static_cast<llvm::Metadata*>(llvm::MDString::get(context, import.name));
    status->setMetadata("mergen.iat.slot", llvm::MDNode::get(
        context, {llvm::ConstantAsMetadata::get(builder_.getInt64(import.slot.value)),
                  llvm::MDString::get(context, import.dll), identity}));
  }
  builder_.CreateCondBr(
      builder_.CreateICmpEQ(
          status, builder_.getInt32(static_cast<std::uint32_t>(GuestHostCallStatus::Completed))),
      completed, pending);
  builder_.SetInsertPoint(completed);
  // Only architectural CPU effects return; reserved and guest GS stay immutable.
  builder_.CreateMemCpy(state_base_, llvm::Align(8), host_call_frame_, llvm::Align(16),
                        offsetof(GuestCpuStateV1, reserved));
  llvm::Value* const rip = builder_.CreateAlignedLoad(
      builder_.getInt64Ty(), stateAddress(offsetof(GuestCpuStateV1, rip), "rip.ptr"),
      llvm::Align(8), "host.call.rip");
  builder_.SetInsertPoint(pending);
  // State is already committed, including a completed host's off-continuation
  // effects. Never re-spill pre-callback SSA values on these exits.
  builder_.CreateRet(builder_.getInt32(
      static_cast<std::uint32_t>(pending_exit)));
  event("handoff", RecoveryEvidence::Unknown, std::nullopt, pending_exit);
  builder_.SetInsertPoint(completed);
  current_ = {};
  current_.image_memory_unknown = true;
  hints_.clear();
  before_ = current_;
  return rip;
}

void StateLifter::hostCall(const DecodedInstruction& instruction, llvm::Value* target,
                           HintStep* preferred_push) {
  event("indirect_target", RecoveryEvidence::Unknown);
  if (preferred_push != nullptr) {
    captureHintStep(preferred_push);
  }
  commitIndirectTransfer(instruction, target);
  if (preferred_push != nullptr) {
    captureHintStep(nullptr);
  }
  llvm::Value* const rip = invokeHost(LiftExitCode::IndirectTargetPending, target);
  llvm::BasicBlock* const next =
      llvm::BasicBlock::Create(builder_.getContext(), "host.call.continue", function_);
  llvm::BasicBlock* const pending =
      llvm::BasicBlock::Create(builder_.getContext(), "host.call.off.continuation", function_);
  builder_.CreateCondBr(
      builder_.CreateICmpEQ(
          rip, builder_.getInt64(instruction.address.value + instruction.length)),
      next, pending);
  event("host_continuation", RecoveryEvidence::RuntimeGuarded,
        Va{instruction.address.value + instruction.length});
  builder_.SetInsertPoint(pending);
  builder_.CreateRet(builder_.getInt32(
      static_cast<std::uint32_t>(LiftExitCode::IndirectTargetPending)));
  event("handoff", RecoveryEvidence::Unknown, std::nullopt, LiftExitCode::IndirectTargetPending);
  builder_.SetInsertPoint(next);
}

llvm::Value* StateLifter::hostReturn() {
  // The guest RET target and popped RSP are already committed. The backend
  // alone executes the foreign callee and that callee's RET.
  return invokeHost(LiftExitCode::ReturnTargetPending);
}

Result<EmittedIr> finishEmission(EmittedIr emitted, Va entry) {
  std::string verification_message;
  llvm::raw_string_ostream verification_stream(verification_message);
  if (llvm::verifyModule(*emitted.module, &verification_stream)) {
    verification_stream.flush();
    return Result<EmittedIr>::failure(irError(
        DiagnosticCode::IrVerificationFailed, entry,
        "LLVM verifier rejected emitted module: " + verification_message));
  }
  llvm::raw_string_ostream output(emitted.text);
  emitted.module->print(output, nullptr);
  output.flush();
  return Result<EmittedIr>::success(std::move(emitted));
}

} // namespace

EmittedIr::EmittedIr()
    : context(std::make_unique<llvm::LLVMContext>()),
      module(std::make_unique<llvm::Module>("mergen.v2", *context)) {
  module->setSourceFileName("mergen.v2");
}

EmittedIr::EmittedIr(EmittedIr&&) noexcept = default;

EmittedIr& EmittedIr::operator=(EmittedIr&& other) noexcept {
  text = std::move(other.text);
  used_image_bytes = other.used_image_bytes;
  module = std::move(other.module);
  context = std::move(other.context);
  return *this;
}

EmittedIr::~EmittedIr() = default;

Result<EmittedIr> IrEmitter::emit(std::span<const DecodedInstruction> instructions, Va entry,
                                  const LiftOptions& options) const {
  if (!options.dispatch_targets.empty()) {
    return Result<EmittedIr>::failure(irError(
        DiagnosticCode::IrInvalidInstruction, entry,
        "dispatch profiles require image-backed path lifting"));
  }
  const bool has_branches = std::any_of(
      instructions.begin(), instructions.end(),
      [](const DecodedInstruction& instruction) {
        return instruction.flow == FlowKind::DirectBranch ||
               instruction.flow == FlowKind::ConditionalBranch ||
               instruction.flow == FlowKind::Call;
      });
  auto valid = has_branches ? validateGraph(instructions, entry)
                            : validateSequence(instructions, entry);
  if (!valid) {
    return Result<EmittedIr>::failure(std::move(valid).error());
  }

  EmittedIr emitted;
  StateLifter lifter(*emitted.context, *emitted.module, options);
  if (has_branches) {
    std::map<std::uint64_t, llvm::BasicBlock*> blocks;
    std::map<std::uint64_t, llvm::BasicBlock*> continuations;
    std::set<std::uint64_t> pops;
    for (const auto& instruction : instructions) {
      blocks.emplace(instruction.address.value, lifter.makeBlock(instruction.address));
      if (instruction.opcode == Opcode::Pop) {
        pops.insert(instruction.address.value);
      }
    }
    // CALL to a POP at its own continuation reads the program counter: the
    // return address is consumed as data and no frame remains.
    const auto pushes_address = [&](const DecodedInstruction& instruction) {
      const std::uint64_t next = instruction.address.value + instruction.length;
      return instruction.flow == FlowKind::Call && instruction.target->value == next &&
             pops.contains(next);
    };
    for (const auto& instruction : instructions) {
      if (instruction.flow == FlowKind::Call && !pushes_address(instruction)) {
        const auto continuation = instruction.address.value + instruction.length;
        continuations.emplace(continuation, blocks.at(continuation));
      }
    }
    if (!continuations.empty()) {
      lifter.prepareCalls();
    }
    bool first = true;
    for (const auto& instruction : instructions) {
      lifter.enter(blocks.at(instruction.address.value), first);
      first = false;
      auto provenance = lifter.guest(instruction);
      if (instruction.flow == FlowKind::Return) {
        if (continuations.empty()) {
          lifter.finish(instruction.address);
        } else {
          lifter.returnFromCall(instruction, continuations, nullptr);
        }
      } else if (instruction.flow == FlowKind::Interrupt) {
        lifter.finishInterrupt(instruction.address);
      } else if (isFaultTerminator(instruction.opcode)) {
        lifter.lift(instruction);
        lifter.unreachable();
      } else if (instruction.flow == FlowKind::DirectBranch) {
        lifter.branch(blocks.at(instruction.target->value), instruction.address);
        lifter.event("direct_branch", RecoveryEvidence::Proven, instruction.target);
      } else if (instruction.flow == FlowKind::ConditionalBranch) {
        lifter.branchIf(blocks.at(instruction.target->value),
                       blocks.at(instruction.address.value + instruction.length),
                       instruction);
        lifter.event("conditional_branch", RecoveryEvidence::Proven, instruction.target);
        lifter.event("conditional_branch", RecoveryEvidence::Proven,
                     Va{instruction.address.value + instruction.length});
      } else if (instruction.flow == FlowKind::Call) {
        lifter.pushCall(instruction, !pushes_address(instruction));
        lifter.branch(blocks.at(instruction.target->value), instruction.address);
        lifter.event("direct_call", RecoveryEvidence::Proven, instruction.target);
      } else {
        lifter.lift(instruction);
        lifter.branch(blocks.at(instruction.address.value + instruction.length),
                     instruction.address);
      }
    }
  } else {
    for (const DecodedInstruction& instruction : instructions.first(instructions.size() - 1)) {
      auto provenance = lifter.guest(instruction);
      lifter.lift(instruction);
    }
    auto provenance = lifter.guest(instructions.back());
    if (instructions.back().flow == FlowKind::Interrupt) {
      lifter.finishInterrupt(instructions.back().address);
    } else if (isFaultTerminator(instructions.back().opcode)) {
      lifter.lift(instructions.back());
      lifter.unreachable();
    } else {
      lifter.finish(instructions.back().address);
    }
  }
  lifter.publishLiveState();
  return finishEmission(std::move(emitted), entry);
}

namespace {

enum class LoopJoins { Disabled, CycleLocal, RuntimeParent };

// Instructions reached from an address without entering calls, as stored in the
// file. Node 0 stands for every path that leaves this region, node 1 is the root.
struct StaticGraph {
  static constexpr std::size_t exit = 0;
  static constexpr std::size_t root = 1;
  std::vector<std::uint64_t> addresses{0};
  std::vector<std::vector<std::size_t>> successors{{}};
  std::vector<std::size_t> divisions; // Nodes that can fault on every execution.
};

StaticGraph decodeAhead(const PeImage& image, const Decoder& decoder, Va start) {
  constexpr std::size_t max_nodes = 32768;
  constexpr std::size_t exit = StaticGraph::exit;
  StaticGraph graph;
  auto& [addresses, successors, divisions] = graph;
  std::unordered_map<std::uint64_t, std::size_t> index;
  const auto nodeAt = [&](std::uint64_t address) {
    if (const auto found = index.find(address); found != index.end()) {
      return found->second;
    }
    if (addresses.size() == max_nodes) {
      return exit;
    }
    index.emplace(address, addresses.size());
    addresses.push_back(address);
    successors.emplace_back();
    return addresses.size() - 1;
  };
  nodeAt(start.value);
  for (std::size_t node = StaticGraph::root; node < addresses.size(); ++node) { // Breadth first.
    const Va address{addresses[node]};
    const auto bytes = image.bytesFromVa(address, Decoder::maximumInstructionLength);
    std::vector<std::size_t> next{exit};
    if (bytes && image.readCodeVa(address, 1)) {
      if (const auto decoded = decoder.decode(bytes.value(), address)) {
        const DecodedInstruction& instruction = decoded.value();
        const std::uint64_t following = address.value + instruction.length;
        if (instruction.flow == FlowKind::Fallthrough &&
            !isFaultTerminator(instruction.opcode)) {
          next = {nodeAt(following)};
          if (instruction.opcode == Opcode::Div || instruction.opcode == Opcode::Idiv) {
            divisions.push_back(node);
          }
        } else if (instruction.flow == FlowKind::DirectBranch) {
          next = {nodeAt(instruction.target->value)};
        } else if (instruction.flow == FlowKind::ConditionalBranch) {
          next = {nodeAt(instruction.target->value), nodeAt(following)};
        }
      }
    }
    successors[node] = std::move(next);
  }
  return graph;
}

std::vector<std::vector<std::size_t>> predecessorsOf(const StaticGraph& graph) {
  std::vector<std::vector<std::size_t>> predecessors(graph.addresses.size());
  for (std::size_t node = StaticGraph::root; node < graph.successors.size(); ++node) {
    for (const std::size_t next : graph.successors[node]) {
      predecessors[next].push_back(node);
    }
  }
  return predecessors;
}

// The fewest instructions a path from each address executes before it can end.
// Holds while the code in the image is unmodified.
std::unordered_map<std::uint64_t, std::uint64_t> exitDistances(const PeImage& image,
                                                               const Decoder& decoder,
                                                               Va entry) {
  const StaticGraph graph = decodeAhead(image, decoder, entry);
  auto predecessors = predecessorsOf(graph);
  std::vector<std::size_t>& exits = predecessors[StaticGraph::exit];
  exits.insert(exits.end(), graph.divisions.begin(), graph.divisions.end());
  std::unordered_map<std::uint64_t, std::uint64_t> distances;
  std::vector<std::size_t> reached{StaticGraph::exit};
  std::uint64_t distance = 0;
  while (!reached.empty()) {
    ++distance;
    std::vector<std::size_t> next;
    for (const std::size_t node : reached) {
      for (const std::size_t previous : predecessors[node]) {
        if (distances.emplace(graph.addresses[previous], distance).second) {
          next.push_back(previous);
        }
      }
    }
    reached = std::move(next);
  }
  return distances;
}

// The first address every path from both arms of a conditional branch reaches,
// found by decoding ahead: its immediate post-dominator. Only a hint for where
// to merge, so code that changes at runtime cannot make the lift wrong.
std::optional<Va> rejoinAddress(const PeImage& image, const Decoder& decoder,
                                const DecodedInstruction& branch) {
  constexpr std::size_t exit = StaticGraph::exit;
  constexpr std::size_t root = StaticGraph::root;
  constexpr std::size_t undefined = std::numeric_limits<std::size_t>::max();
  const StaticGraph graph = decodeAhead(image, decoder, branch.address);
  const auto& addresses = graph.addresses;
  const auto& successors = graph.successors;

  // Dominators of the reversed graph, rooted at `exit`.
  const auto predecessors = predecessorsOf(graph);
  std::vector<std::size_t> postorder;
  std::vector<std::size_t> number(addresses.size(), undefined);
  std::vector<std::pair<std::size_t, std::size_t>> stack{{exit, 0}};
  std::vector<bool> visited(addresses.size());
  visited[exit] = true;
  while (!stack.empty()) {
    auto& [node, edge] = stack.back();
    if (edge < predecessors[node].size()) {
      const std::size_t previous = predecessors[node][edge++];
      if (!visited[previous]) {
        visited[previous] = true;
        stack.push_back({previous, 0});
      }
      continue;
    }
    number[node] = postorder.size();
    postorder.push_back(node);
    stack.pop_back();
  }
  std::vector<std::size_t> immediate(addresses.size(), undefined);
  immediate[exit] = exit;
  for (bool changed = true; changed;) {
    changed = false;
    for (auto item = std::next(postorder.rbegin()); item != postorder.rend(); ++item) {
      std::size_t common = undefined;
      for (std::size_t next : successors[*item]) {
        if (immediate[next] == undefined) {
          continue;
        }
        for (; common != undefined && common != next;) {
          if (number[common] < number[next]) {
            common = immediate[common];
          } else {
            next = immediate[next];
          }
        }
        common = next;
      }
      if (common != undefined && immediate[*item] != common) {
        immediate[*item] = common;
        changed = true;
      }
    }
  }
  if (immediate[root] == undefined || immediate[root] == exit) {
    return std::nullopt;
  }
  return Va{addresses[immediate[root]]};
}

Result<EmittedIr> emitPathsAttempt(const PeImage& image, Va entry, LiftLimits limits,
                                   const LiftOptions& options, LoopJoins joins,
                                   const JumpTargets& known_jumps, bool route_returns,
                                   bool stop_when_certain) {
  const bool runtime_joins = joins != LoopJoins::Disabled;
  const bool profiled = !options.dispatch_targets.empty();
  if (limits.max_instructions == std::numeric_limits<std::uint64_t>::max() ||
      limits.max_bytes == std::numeric_limits<std::uint64_t>::max()) {
    return Result<EmittedIr>::failure(irError(
        DiagnosticCode::IrInvalidInstruction, entry,
        "symbolic lifting requires finite instruction and byte limits"));
  }

  EmittedIr emitted;
  llvm::LLVMContext& context = *emitted.context;
  llvm::Module& module = *emitted.module;
  StateLifter lifter(context, module, options);
  lifter.speculateFrom(image);
  if (!profiled) {
    lifter.prepareCalls();
  }
  lifter.captureEntryStack();

  constexpr std::size_t no_history = std::numeric_limits<std::size_t>::max();
  struct History {
    Va address;
    std::size_t return_context;
    std::size_t runtime_edges;
    std::size_t parent;
    std::size_t hint_seed = no_history;
    std::size_t hint_context = 0;
    std::size_t header_key = 0;
    bool static_image_after_join = false;
  };
  struct RuntimeRegion {
    llvm::BasicBlock* block;
    std::size_t parent;
  };
  struct Successor {
    llvm::BasicBlock* block;
    bool enqueue;
    bool runtime_header;
    std::size_t region = no_history;
    std::size_t hint_seed = no_history;
    std::size_t hint_context = 0;
    bool generic = false;
    std::uint64_t call_continuation = 0;
    std::size_t constant_context = 0;
    std::size_t header_key = 0;
    bool static_image_after_join = false;
  };
  struct Visit {
    Va address;
    llvm::BasicBlock* block;
    StateLifter::Snapshot state;
    std::vector<Va> returns;
    std::vector<std::pair<llvm::Value*, bool>> constraints;
    std::size_t history = no_history;
    std::size_t runtime_edges = 0;
    std::size_t region = no_history;
    DispatchHints::State hints;
    std::size_t hint_context = 0;
    bool generic = false;
    std::size_t generic_return_context = 0;
    std::uint64_t generic_entry = 0;
    std::uint64_t generic_call_continuation = 0;
    std::size_t generic_constant_context = 0;
    std::size_t header_key = 0;
    std::uint64_t exit_distance = 0; // Visits this path needs at least, if known.
  };
  ConditionNumbers condition_numbers;
  std::vector<Visit> pending;
  pending.push_back({entry, lifter.makeBlock(entry), lifter.snapshot(), {}, {}});
  lifter.enter(pending.back().block, true);
  pending.back().hints = lifter.hintSnapshot();
  std::vector<History> history;
  std::map<std::vector<Va>, std::size_t> return_contexts;
  std::vector<const std::vector<Va>*> canonical_returns;
  std::vector<RuntimeRegion> runtime_regions;
  struct HeaderFamily {
    std::uint64_t address;
    std::size_t returns;
    std::size_t hints;
    // Only Static mode can carry immutable-image trust across a join.
    bool static_image_after_join;
    auto operator<=>(const HeaderFamily&) const = default;
  };
  using HeaderKey = StateLifter::HeaderBindings;
  constexpr std::size_t max_specialized_keys_per_header_family = 16;
  // Ordinal zero is Generic. Literal values, never predecessor SSA identities,
  // encode all specialized keys; map nodes keep canonical bindings stable.
  std::map<HeaderKey, std::size_t> header_keys;
  std::vector<const HeaderKey*> canonical_header_keys{nullptr};
  std::map<HeaderFamily, std::set<std::size_t>> family_keys;
  std::map<HeaderFamily, std::size_t> family_partial;
  const auto emptyBindings = [](const HeaderKey& bindings) {
    return bindings.stack.empty() &&
           std::none_of(bindings.registers.begin(), bindings.registers.end(),
                        [](const auto& value) { return value.has_value(); });
  };
  const auto meetBindings = [](HeaderKey& common, const HeaderKey& incoming) {
    for (std::size_t index = 0; index < common.registers.size(); ++index) {
      if (common.registers[index] != incoming.registers[index]) {
        common.registers[index].reset();
      }
    }
    std::erase_if(common.stack, [&](const auto& byte) {
      return !std::binary_search(incoming.stack.begin(), incoming.stack.end(), byte);
    });
  };
  std::map<std::pair<HeaderFamily, std::size_t>, std::size_t> runtime_headers;
  const auto headerKey = [&](const HeaderFamily& family,
                             std::uint64_t rsp_delta = 0) -> std::size_t {
    if (joins != LoopJoins::CycleLocal) {
      return 0;
    }
    auto bindings = lifter.headerBindings(rsp_delta);
    if (!bindings || emptyBindings(*bindings)) {
      return 0;
    }
    auto& admitted = family_keys[family];
    const auto found = header_keys.find(*bindings);
    if (found != header_keys.end() && admitted.contains(found->second)) {
      return found->second;
    }
    const bool saturated = admitted.size() >= max_specialized_keys_per_header_family;
    if (saturated) {
      HeaderKey common;
      if (const auto partial = family_partial.find(family); partial != family_partial.end()) {
        common = *canonical_header_keys[partial->second];
      } else {
        common = *canonical_header_keys[*admitted.begin()];
        for (const std::size_t ordinal : admitted) {
          meetBindings(common, *canonical_header_keys[ordinal]);
        }
      }
      // Certify every incoming edge, including missing bindings. Interned
      // headers never change: later edges can only select a weaker version.
      meetBindings(common, *bindings);
      if (emptyBindings(common)) {
        return 0;
      }
      *bindings = std::move(common);
    }
    const auto [key, inserted] =
        header_keys.try_emplace(std::move(*bindings), canonical_header_keys.size());
    if (inserted) {
      canonical_header_keys.push_back(&key->first);
    }
    if (saturated) {
      family_partial[family] = key->second;
    } else {
      admitted.insert(key->second);
    }
    return key->second;
  };
  std::map<StateLifter::ConcreteRegisters, std::size_t> concrete_contexts;
  std::vector<const StateLifter::ConcreteRegisters*> canonical_concrete;
  const auto concreteContext = [&]() -> std::size_t {
    const auto bindings = lifter.concreteRegisters();
    const auto [found, inserted] =
        concrete_contexts.try_emplace(bindings, concrete_contexts.size());
    if (inserted) {
      canonical_concrete.push_back(&found->first);
    }
    return found->second;
  };
  const auto returnContext = [&](const std::vector<Va>& returns) {
    auto found = return_contexts.find(returns);
    if (found == return_contexts.end()) {
      found = return_contexts.emplace(returns, return_contexts.size()).first;
      if (options.recover_dispatch || profiled) {
        canonical_returns.push_back(&found->first);
      }
    }
    return found->second;
  };

  struct GenericKey {
    std::uint64_t address;
    std::size_t returns;
    std::uint64_t entry;
    std::uint64_t call_continuation = 0;
    std::size_t constant_context = 0;
    auto operator<=>(const GenericKey&) const = default;
  };
  struct GenericCase {
    GenericKey target;
    HintStep push;
  };
  struct GenericBody;
  struct GenericRegion {
    GenericBody* exit = nullptr;
  };
  struct GenericBody {
    GenericKey prototype{};
    GenericRegion* region = nullptr;
    llvm::BasicBlock* block = nullptr;
    llvm::SwitchInst* context_exit = nullptr;
    StateLifter::Snapshot source;
    HintStep prefix;
    DecodedInstruction instruction;
    llvm::Value* predicate = nullptr;
    bool ready = false;
  };
  struct GenericNode {
    llvm::BasicBlock* block = nullptr;
    GenericBody* body = nullptr;
    llvm::BasicBlock* entry = nullptr;
    const HintStep* shared_step = nullptr;
    bool ready = false;
    FlowKind flow = FlowKind::Fallthrough;
    std::size_t incoming = 0;
    HintStep step;
    llvm::SmallVector<GenericKey, 2> edges;
    llvm::Value* predicate = nullptr;
    llvm::Value* target = nullptr;
    llvm::SwitchInst* dispatch = nullptr;
    llvm::BasicBlock* return_pending = nullptr;
    llvm::BasicBlock* return_unmatched = nullptr;
    llvm::SwitchInst* host_return_dispatch = nullptr;
    bool advisory = false;
    std::optional<GenericKey> host_continuation;
    HintStep host_push;
    StateLifter::Snapshot source;
    DecodedInstruction instruction;
    const std::vector<Va>* returns = nullptr;
    std::map<std::uint64_t, GenericCase> cases;
    std::map<std::uint64_t, GenericCase> host_return_cases;
  };
  struct HintWork {
    GenericKey key;
    DispatchHints::State state;
    std::size_t parent = no_history;
  };
  struct HintHistory {
    GenericKey key;
    std::size_t seed;
    std::size_t parent;
  };
  std::map<GenericKey, GenericNode> generic_nodes;
  std::map<std::tuple<std::uint64_t, std::uint64_t, std::uint64_t, std::size_t>,
           GenericBody> generic_bodies;
  struct GuardedVariant {
    GenericNode node;
    DispatchHints::State hints;
  };
  std::vector<GuardedVariant> guarded_variants;
  std::map<std::tuple<std::uint64_t, std::uint64_t, std::size_t>,
           GenericRegion> generic_regions;
  std::vector<GenericKey> context_pending;
  std::vector<HintWork> hint_pending;
  // Further trips of loops the witnesses cannot decide, oldest first. Each trip
  // yields new witnesses, so such a loop would use up the whole allowance if it
  // ran while other code still waits.
  std::deque<HintWork> hint_repeats;
  std::vector<HintHistory> hint_history;
  std::set<std::tuple<std::uint64_t, std::size_t, std::uint64_t,
                      std::uint64_t, std::size_t, std::size_t>> hint_seen;
  std::uint64_t hint_expansions = 0;
  std::uint64_t visits = 0;
  std::uint64_t decoded_bytes = 0;
  lifter.setExpansionBudget(limits, visits, decoded_bytes);
  std::optional<Diagnostic> context_limit;
  llvm::BasicBlock* context_failure = nullptr;
  const auto chargeContext = [&](Va address, std::uint64_t bytes) {
    if (context_limit) {
      return false;
    }
    if (visits >= limits.max_instructions) {
      context_limit = makeError(
          DiagnosticStage::LiftService, DiagnosticCode::LiftInstructionLimitExceeded,
          address, "context expansion reached the configured instruction limit");
      return false;
    }
    if (bytes > limits.max_bytes - decoded_bytes) {
      context_limit = makeError(
          DiagnosticStage::LiftService, DiagnosticCode::LiftByteLimitExceeded,
          address, "context epilogue exceeds the configured byte limit");
      return false;
    }
    ++visits;
    decoded_bytes += bytes;
    return true;
  };
  const auto failedContext = [&](Va address) {
    if (context_failure == nullptr) {
      // This fixed-size sink only lets the current compiler operation unwind.
      // The typed resource diagnostic aborts before any module is published.
      context_failure = lifter.makeBlock(address);
      llvm::IRBuilder<> failed(context_failure);
      failed.CreateUnreachable();
    }
    return Successor{context_failure, false, false};
  };
  const auto genericKey = [&](Va destination, const std::vector<Va>& returns,
                              std::uint64_t call_continuation = 0,
                              std::size_t constant_context = 0) {
    return GenericKey{destination.value, returnContext(returns), destination.value,
                      call_continuation, constant_context};
  };
  const auto genericSuccessor = [&](Va destination, const std::vector<Va>& returns,
                                    bool install_context = true,
                                    std::uint64_t call_continuation = 0) {
    if (context_limit) {
      return failedContext(destination);
    }
    const std::size_t constant_context =
        call_continuation == 0 ? 0 : concreteContext() + 1;
    const GenericKey key =
        genericKey(destination, returns, call_continuation, constant_context);
    auto [found, inserted] = generic_nodes.try_emplace(key);
    if (inserted) {
      GenericNode& node = found->second;
      node.returns = canonical_returns[key.returns];
      auto [body, new_body] = generic_bodies.try_emplace(
          std::tuple{key.address, key.entry, key.call_continuation, key.constant_context});
      node.body = &body->second;
      if (new_body) {
        node.body->region =
            &generic_regions.try_emplace(
                std::tuple{key.entry, key.call_continuation, key.constant_context})
                 .first->second;
        node.body->prototype = key;
        node.body->block = lifter.makeBlock(destination);
        StateLifter::Snapshot state;
        if (key.constant_context != 0) {
          const auto& bindings = *canonical_concrete[key.constant_context - 1];
          for (std::size_t index = 0; index < bindings.size(); ++index) {
            state.registers[index] = bindings[index];
          }
        }
        state.image_memory_unknown = true;
        pending.push_back({destination, node.body->block, std::move(state), {}, {},
                           no_history, 0, no_history, {}, 0, true, key.returns, key.entry,
                           key.call_continuation, key.constant_context});
      } else {
        context_pending.push_back(key);
      }
      node.block = node.body->block;
    }
    GenericNode& node = found->second;
    if (install_context && node.entry == nullptr) {
      if (!chargeContext(destination, 0)) {
        return failedContext(destination);
      }
      node.entry = lifter.contextEntry(node.block, key.returns);
    }
    ++node.incoming;
    // Same-context edges already carry this exact private selector. A wrapper
    // is needed only when an actual entrance changes or initializes it.
    return Successor{install_context ? node.entry : node.block,
                     false, true, no_history, no_history, 0, true,
                     key.call_continuation, key.constant_context};
  };
  const auto queueHint = [&](GenericKey key, DispatchHints::State state,
                             std::size_t parent) {
    if (state && hint_expansions < limits.max_instructions) {
      hint_pending.push_back({key, std::move(state), parent});
    }
  };
  const auto addGenericCase = [&](GenericNode& node, Va candidate,
                                  bool host_return = false,
                                  bool enter_context = false) -> GenericCase& {
    auto& cases = host_return ? node.host_return_cases : node.cases;
    auto [found, inserted] = cases.try_emplace(candidate.value);
    if (inserted) {
      auto provenance = lifter.guest(node.instruction);
      GenericCase& arm = found->second;
      llvm::BasicBlock* const matched = lifter.makeBlock(candidate);
      llvm::SwitchInst* const dispatch =
          host_return ? node.host_return_dispatch : node.dispatch;
      dispatch->addCase(
          llvm::ConstantInt::get(
              llvm::cast<llvm::IntegerType>(dispatch->getCondition()->getType()),
              candidate.value), matched);
      lifter.event(host_return ? "host_continuation"
                              : node.instruction.flow == FlowKind::Return
                                    ? "return_target" : "indirect_target",
                   host_return || node.advisory ? RecoveryEvidence::RuntimeGuarded
                                               : RecoveryEvidence::Proven,
                   candidate, std::nullopt, dispatch);
      StateLifter::Snapshot source = host_return ? StateLifter::Snapshot{} : node.source;
      if (host_return) {
        source.image_memory_unknown = true;
      }
      lifter.resume(matched, source, {});
      lifter.captureHintStep(&arm.push);
      std::vector<Va> called_returns;
      const std::vector<Va>* returns = node.returns;
      if (node.instruction.flow == FlowKind::IndirectCall) {
        lifter.pushCall(node.instruction, !profiled);
        if (!profiled) {
          called_returns = *returns;
          called_returns.push_back(Va{node.instruction.address.value + node.instruction.length});
          returns = &called_returns;
        }
      }
      if (node.instruction.flow == FlowKind::Return) {
        if (host_return && !returns->empty() && returns->back() == candidate) {
          called_returns.assign(returns->begin(), returns->end() - 1);
          lifter.unwindReturn(static_cast<std::uint32_t>(called_returns.size()));
          returns = &called_returns;
        } else {
          for (std::size_t index = 0; index + 1 < returns->size(); ++index) {
            if ((*returns)[index] == candidate) {
              called_returns.assign(returns->begin(), returns->begin() + index);
              lifter.unwindReturn(static_cast<std::uint32_t>(index));
              returns = &called_returns;
              break;
            }
          }
        }
      }
      lifter.captureHintStep(nullptr);
      const std::uint64_t call_continuation =
          !profiled && options.mode == LiftMode::Static &&
                  node.instruction.flow == FlowKind::IndirectCall
              ? node.instruction.address.value + node.instruction.length : 0;
      const Successor edge = genericSuccessor(
          candidate, *returns, enter_context || returns != node.returns, call_continuation);
      arm.target =
          genericKey(candidate, *returns, call_continuation, edge.constant_context);
      lifter.branch(edge.block, node.instruction.address);
    }
    return found->second;
  };
  const auto activateReturn = [&](GenericNode& node) {
    auto provenance = lifter.guest(node.instruction);
    lifter.erasePendingExit(node.return_pending);
    lifter.resume(node.return_pending, node.source, {});
    if (node.returns->empty()) {
      lifter.clearMemoryFacts();
      node.step = {};
      lifter.captureHintStep(&node.step);
      node.target = lifter.popTrackedStackReturn(node.instruction);
      lifter.captureHintStep(nullptr);
      node.source = lifter.snapshot();
    }
    llvm::BasicBlock* const unmatched = lifter.makeBlock(node.instruction.address);
    node.return_unmatched = unmatched;
    node.dispatch = lifter.dispatchSwitch(node.target, unmatched);
    node.advisory = true;
    lifter.resume(unmatched, node.source, {});
    lifter.finishReturnTarget(node.target);
  };
  const auto activateHostReturn = [&](GenericNode& node) {
    auto provenance = lifter.guest(node.instruction);
    if (node.dispatch == nullptr) {
      activateReturn(node);
    }
    lifter.erasePendingExit(node.return_unmatched);
    lifter.resume(node.return_unmatched, node.source, {});
    llvm::Value* const rip = lifter.hostReturn();
    llvm::BasicBlock* const unmatched = lifter.makeBlock(node.instruction.address);
    node.host_return_dispatch = lifter.dispatchSwitch(rip, unmatched);
    lifter.resume(unmatched, lifter.snapshot(), {});
    lifter.finishReturnTarget(rip);
  };
  const auto aliasBody = [&](GenericKey key, GenericNode& node) {
    const GenericNode& prototype = generic_nodes.at(node.body->prototype);
    node.flow = prototype.flow;
    node.predicate = prototype.predicate;
    node.shared_step = &prototype.step;
    for (GenericKey destination : prototype.edges) {
      destination.returns = key.returns;
      node.edges.push_back(destination);
    }
    if (GenericBody* exit = node.body->region->exit) {
      const GenericKey exit_key{exit->prototype.address, key.returns, key.entry,
                                 key.call_continuation, key.constant_context};
      auto [found, inserted] = generic_nodes.try_emplace(exit_key);
      if (inserted) {
        GenericNode& epilogue = found->second;
        epilogue.body = exit;
        epilogue.block = exit->block;
        epilogue.returns = node.returns;
        context_pending.push_back(exit_key);
      }
    }
    node.ready = true;
  };
  const auto advanceHint = [&] {
    HintWork work = std::move(hint_pending.back());
    hint_pending.pop_back();
    if (hint_expansions >= limits.max_instructions) {
      return;
    }
    const HintStep empty;
    work.state = lifter.replayHintStep(empty, std::move(work.state), image);
    if (!work.state ||
        !hint_seen.emplace(work.key.address, work.key.returns, work.key.entry,
                           work.key.call_continuation, work.key.constant_context,
                           lifter.hintContext()).second) {
      return;
    }
    ++hint_expansions;
    const std::size_t parent = hint_history.size();
    hint_history.push_back({work.key, lifter.hintLoopSeed(), work.parent});
    const auto send = [&](GenericKey destination, DispatchHints::State state,
                          bool undecided = false) {
      if (!state) {
        return;
      }
      state = lifter.replayHintStep(empty, std::move(state), image);
      for (std::size_t ancestor = parent; ancestor != no_history;
           ancestor = hint_history[ancestor].parent) {
        if (hint_history[ancestor].key == destination) {
          state = lifter.loopHint(hint_history[ancestor].seed, image);
          if (undecided && state) {
            hint_repeats.push_back({destination, std::move(state), parent});
            return;
          }
          break;
        }
      }
      queueHint(destination, std::move(state), parent);
    };
    for (;;) {
      auto found = generic_nodes.find(work.key);
      if (found == generic_nodes.end()) {
        auto [created, inserted] = generic_nodes.try_emplace(work.key);
        found = created;
        GenericNode& alias = found->second;
        alias.body = &generic_bodies.at(
            {work.key.address, work.key.entry, work.key.call_continuation,
             work.key.constant_context});
        alias.block = alias.body->block;
        alias.returns = canonical_returns[work.key.returns];
        if (alias.body->context_exit == nullptr) {
          aliasBody(work.key, alias);
        } else {
          context_pending.push_back(work.key);
        }
      }
      if (!found->second.ready) {
        send(work.key, std::move(work.state));
        return;
      }
      GenericNode& node = found->second;
      if (work.key != hint_history[parent].key && node.incoming > 1) {
        send(work.key, std::move(work.state));
        return;
      }
      // Reuse a single witness scope across the actual acyclic linear region.
      // Canonical entries, shadow changes and forks still end the segment.
      if (node.flow == FlowKind::Return) {
        if (route_returns && node.target == nullptr && !node.step.unsupported &&
            (lifter.hasHintReturnCandidate(image) ||
             (options.host_calls &&
              !lifter.hintReturnCandidates(
                  image, returnPopBytes(node.instruction)).empty()))) {
          activateReturn(node);
        }
      }
      work.state = lifter.replayHintStep(node.step, std::move(work.state), image,
                                        node.shared_step, true);
      if (!work.state) {
        return;
      }
      if (node.flow == FlowKind::Return) {
        if (node.target == nullptr) {
          return;
        }
        const auto candidates = lifter.advisoryTargets(node.target, image);
        const auto host_candidates = options.host_calls && route_returns
            ? lifter.hintReturnCandidates(image) : std::vector<Va>{};
        const auto state = work.state;
        for (Va candidate : candidates) {
          if (!node.returns->empty() && candidate == node.returns->back()) {
            send(node.edges.front(), state);
            continue;
          }
          if (node.dispatch == nullptr) {
            activateReturn(node);
          }
          GenericCase& arm = addGenericCase(node, candidate);
          auto transferred = lifter.replayHintStep(arm.push, state, image);
          send(arm.target, std::move(transferred));
        }
        if (!host_candidates.empty()) {
          if (node.host_return_dispatch == nullptr) {
            activateHostReturn(node);
          }
          auto completed = lifter.replayHostReturnHint(state, image);
          for (Va candidate : host_candidates) {
            GenericCase& arm = addGenericCase(node, candidate, true);
            auto transferred = lifter.replayHintStep(arm.push, completed, image);
            send(arm.target, std::move(transferred));
          }
        }
        if (candidates.empty() && host_candidates.empty() && !node.returns->empty()) {
          send(node.edges.front(), state);
        }
        return;
      }
      if (node.dispatch != nullptr) {
        const auto candidates = lifter.advisoryTargets(node.target, image);
        const auto state = work.state;
        for (Va candidate : candidates) {
          if (!node.advisory && !node.cases.contains(candidate.value)) {
            continue;
          }
          GenericCase& arm = addGenericCase(node, candidate);
          auto transferred = lifter.replayHintStep(arm.push, state, image);
          send(arm.target, std::move(transferred));
        }
        if (candidates.empty() && node.host_continuation) {
          // A host may clobber every architectural fact. Retained historical
          // values are only optional predictions behind later target guards.
          auto completed = lifter.replayHostHint(node.host_push, state, image);
          send(*node.host_continuation, std::move(completed));
        }
        return;
      }
      if (node.edges.empty()) {
        return;
      }
      if (node.edges.size() == 2) {
        const auto selected = lifter.hintPredicate(node.predicate);
        const auto state = work.state;
        if (!selected || !*selected) {
          send(node.edges[1], state, !selected);
        }
        if (!selected || *selected) {
          send(node.edges[0], state, !selected);
        }
        return;
      }
      const GenericKey next_key = node.edges.front();
      if (next_key.entry != work.key.entry || next_key.returns != work.key.returns ||
          next_key.call_continuation != work.key.call_continuation ||
          next_key.constant_context != work.key.constant_context ||
          next_key.address == next_key.entry) {
        send(next_key, std::move(work.state));
        return;
      }
      // linear() only adds unseen physical VAs inside an entry variant. A
      // backedge necessarily targets a canonical entry and is deduplicated
      // above; following these CPU-proven single edges cannot hide a cycle.
      work.key = next_key;
    }
  };
  const auto shareGuardedTargets = [&] {
    // CALL targets stay within one return context. JMP targets are shared by
    // every context: two calls of a function can take different cases of its
    // switch, and witnesses may find each case in only one of them.
    using Site = std::pair<std::uint64_t, std::optional<std::size_t>>;
    std::map<Site, std::set<std::uint64_t>> candidates;
    const auto site = [&](const GenericNode& node) {
      return Site{node.instruction.address.value,
                  node.flow == FlowKind::IndirectBranch
                      ? std::nullopt
                      : std::optional{returnContext(*node.returns)}};
    };
    for (const auto& [jump, targets] : known_jumps) {
      for (const Va target : targets) {
        candidates[{jump.value, std::nullopt}].insert(target.value);
      }
    }
    const auto collect = [&](const GenericNode& node) {
      if (node.ready && node.advisory && node.dispatch != nullptr &&
          (node.flow == FlowKind::IndirectBranch ||
           node.flow == FlowKind::IndirectCall)) {
        for (const auto& [target, arm] : node.cases) {
          candidates[site(node)].insert(target);
        }
      }
    };
    for (const auto& [key, node] : generic_nodes) {
      collect(node);
    }
    for (const auto& variant : guarded_variants) {
      collect(variant.node);
    }
    // Share addresses, never witness state. Each variant retains its actual
    // target comparison and its own runtime CPU/shadow-continuation source.
    const auto extend = [&](GenericNode& node, const DispatchHints::State& hints,
                            bool enter_context) {
      if (!node.ready || !node.advisory || node.dispatch == nullptr ||
          (node.flow != FlowKind::IndirectBranch &&
           node.flow != FlowKind::IndirectCall)) {
        return;
      }
      const auto found = candidates.find(site(node));
      if (found != candidates.end()) {
        for (const std::uint64_t target : found->second) {
          if (!node.cases.contains(target)) {
            auto& arm = addGenericCase(node, Va{target}, false, enter_context);
            if (hints) {
              queueHint(arm.target, lifter.replayHintStep(arm.push, hints, image), no_history);
            }
          }
        }
      }
    };
    for (auto& [key, node] : generic_nodes) {
      extend(node, {}, false);
    }
    for (auto& variant : guarded_variants) {
      extend(variant.node, variant.hints, true);
    }
    return !pending.empty() || !context_pending.empty() || !hint_pending.empty();
  };


  Decoder decoder;
  // Without joins every pending path is lifted to its own end, so the sum of
  // their shortest ways out is work this attempt cannot avoid.
  std::unordered_map<std::uint64_t, std::uint64_t> exit_distances;
  if (stop_when_certain) {
    exit_distances = exitDistances(image, decoder, entry);
  }
  std::uint64_t unavoidable_visits = 0; // Sum of exit_distance over `pending`.
  std::map<std::uint64_t, std::uint8_t> decoded_ranges;
  bool has_return = false;
  if (profiled) {
    pending.clear();
    const auto successor = genericSuccessor(entry, {});
    lifter.branch(successor.block, entry);
  }

  while (!pending.empty() || !context_pending.empty() || !hint_pending.empty() ||
         shareGuardedTargets()) {
    if (context_limit) {
      return Result<EmittedIr>::failure(std::move(*context_limit));
    }
    Visit visit;
    bool context_reuse = false;
    DecodedInstruction instruction;
    if (pending.empty() && !context_pending.empty()) {
      const GenericKey key = context_pending.back();
      context_pending.pop_back();
      GenericNode& node = generic_nodes.at(key);
      GenericBody& body = *node.body;
      if (body.context_exit == nullptr) {
        // Register only the region's exact-context epilogue eagerly. Per-opcode
        // witness aliases are demand-created, never copies of the CPU body.
        aliasBody(key, node);
        continue;
      }
      // Common scalar roots dominate this separately budgeted epilogue.
      if (!chargeContext(Va{key.address}, body.instruction.length)) {
        return Result<EmittedIr>::failure(std::move(*context_limit));
      }
      llvm::BasicBlock* const epilogue = lifter.makeBlock(Va{key.address});
      body.context_exit->addCase(
          llvm::ConstantInt::get(llvm::Type::getInt64Ty(context), key.returns),
          epilogue);
      node.shared_step = &body.prefix;
      node.predicate = body.predicate;
      instruction = body.instruction;
      visit = {Va{key.address}, epilogue, body.source, {}, {},
               no_history, 0, no_history, {}, 0, true, key.returns, key.entry,
               key.call_continuation, key.constant_context};
      context_reuse = true;
    } else if (pending.empty()) {
      advanceHint();
      if (hint_pending.empty() && !hint_repeats.empty()) {
        hint_pending.push_back(std::move(hint_repeats.front()));
        hint_repeats.pop_front();
      }
      continue;
    } else {
      visit = std::move(pending.back());
      pending.pop_back();
      // Paths may run code they have stored, which the distances do not cover.
      if (visits + unavoidable_visits > limits.max_instructions &&
          lifter.absoluteWrites().empty()) {
        return Result<EmittedIr>::failure(makeError(
            DiagnosticStage::LiftService, DiagnosticCode::LiftInstructionLimitExceeded,
            visit.address, "remaining paths cannot finish within the configured instruction limit"));
      }
      unavoidable_visits -= visit.exit_distance;
    }
    const Va address = visit.address;
    if (!context_reuse) {
    if (visits >= limits.max_instructions) {
      return Result<EmittedIr>::failure(makeError(
          DiagnosticStage::LiftService, DiagnosticCode::LiftInstructionLimitExceeded, address,
          "symbolic traversal reached the configured instruction limit"));
    }
    if (decoded_bytes >= limits.max_bytes) {
      return Result<EmittedIr>::failure(makeError(
          DiagnosticStage::LiftService, DiagnosticCode::LiftByteLimitExceeded, address,
          "symbolic traversal reached the configured byte limit"));
    }

    std::array<std::uint8_t, Decoder::maximumInstructionLength> decode_window{};
    std::size_t decode_window_size = 0;
    for (; decode_window_size < decode_window.size(); ++decode_window_size) {
      if (decode_window_size > std::numeric_limits<std::uint64_t>::max() - address.value) {
        break;
      }
      auto byte = image.readCodeVa(Va{address.value + decode_window_size}, 1);
      if (!byte) {
        if (decode_window_size == 0) {
          return Result<EmittedIr>::failure(std::move(byte).error());
        }
        break;
      }
      decode_window[decode_window_size] = byte.value().front();
    }
    // Code this path has overwritten executes as written, not as in the file.
    std::size_t known_code_bytes = decode_window_size;
    for (const auto& fact : visit.state.memory_facts) {
      if (fact.base != nullptr) {
        continue;
      }
      const auto* const written = llvm::dyn_cast_or_null<llvm::ConstantInt>(fact.value);
      for (unsigned index = 0; index < fact.size; ++index) {
        const std::uint64_t position = fact.offset + index - address.value;
        if (position >= decode_window_size) {
          continue;
        }
        if (written != nullptr) {
          decode_window[position] =
              static_cast<std::uint8_t>(written->getValue().extractBitsAsZExtValue(8, index * 8));
        } else {
          known_code_bytes = std::min<std::size_t>(known_code_bytes, position);
        }
      }
    }
    auto decoded = decoder.decode(
        std::span<const std::uint8_t>(decode_window.data(), decode_window_size), address);
    if (!decoded) {
      return Result<EmittedIr>::failure(std::move(decoded).error());
    }
    instruction = std::move(decoded).value();
    if (instruction.length > known_code_bytes) {
      return Result<EmittedIr>::failure(irError(
          DiagnosticCode::IrUnsupportedInstruction, address,
          "instruction bytes were overwritten with a value the lift cannot determine"));
    }
    if (instruction.length == 0 || instruction.length > Decoder::maximumInstructionLength ||
        address.value > std::numeric_limits<std::uint64_t>::max() - instruction.length) {
      return Result<EmittedIr>::failure(makeError(
          DiagnosticStage::LiftService, DiagnosticCode::LiftAddressOverflow, address,
          "decoded instruction does not have a valid end address"));
    }
    if (instruction.length > limits.max_bytes - decoded_bytes) {
      return Result<EmittedIr>::failure(makeError(
          DiagnosticStage::LiftService, DiagnosticCode::LiftByteLimitExceeded, address,
          "decoded instruction exceeds the configured byte limit"));
    }
    ++visits;
    decoded_bytes += instruction.length;

    auto range = decoded_ranges.lower_bound(address.value);
    if ((range != decoded_ranges.end() && range->first != address.value &&
         range->first < address.value + instruction.length) ||
        (range != decoded_ranges.begin() &&
         std::prev(range)->first + std::prev(range)->second > address.value) ||
        (range != decoded_ranges.end() && range->first == address.value &&
         range->second != instruction.length)) {
      return Result<EmittedIr>::failure(irError(
          DiagnosticCode::IrInvalidInstruction, address, "reachable instructions overlap"));
    }
    decoded_ranges.emplace(address.value, instruction.length);
    }

    if (!knownOpcode(instruction.opcode)) {
      return Result<EmittedIr>::failure(irError(
          DiagnosticCode::IrUnsupportedInstruction, address,
          "decoded opcode has no emitter semantics"));
    }
    const bool direct = instruction.opcode == Opcode::Call ||
                        instruction.opcode == Opcode::Jmp ||
                        (instruction.opcode >= Opcode::JccO &&
                         instruction.opcode <= Opcode::JccG) ||
                        instruction.opcode == Opcode::Loop ||
                        instruction.opcode == Opcode::Loope ||
                        instruction.opcode == Opcode::Loopne ||
                        instruction.opcode == Opcode::Jrcxz;
    const bool indirect = instruction.opcode == Opcode::IndirectCall ||
                          instruction.opcode == Opcode::IndirectJmp;
    if (instruction.opcode == Opcode::Ret) {
      if (instruction.flow != FlowKind::Return || instruction.target ||
          !operandsMatch(instruction)) {
        return Result<EmittedIr>::failure(irError(
            DiagnosticCode::IrInvalidInstruction, address, "invalid RET instruction"));
      }
    } else if (instruction.opcode == Opcode::Int) {
      if (instruction.flow != FlowKind::Interrupt || instruction.target ||
          !operandsMatch(instruction)) {
        return Result<EmittedIr>::failure(irError(
            DiagnosticCode::IrInvalidInstruction, address, "invalid interrupt instruction"));
      }
    } else if (direct) {
      const FlowKind expected = instruction.opcode == Opcode::Jmp
                                    ? FlowKind::DirectBranch
                                : instruction.opcode == Opcode::Call
                                    ? FlowKind::Call
                                    : FlowKind::ConditionalBranch;
      if (instruction.flow != expected || !instruction.target ||
          !instruction.operands.empty()) {
        return Result<EmittedIr>::failure(irError(
            DiagnosticCode::IrInvalidInstruction, address,
            "invalid direct control-flow instruction"));
      }
    } else if (indirect) {
      const FlowKind expected = instruction.opcode == Opcode::IndirectCall
                                    ? FlowKind::IndirectCall
                                    : FlowKind::IndirectBranch;
      if (instruction.flow != expected || instruction.target ||
          !operandsMatch(instruction)) {
        return Result<EmittedIr>::failure(irError(
            DiagnosticCode::IrInvalidInstruction, address,
            "invalid indirect control-flow instruction"));
      }
    } else if (instruction.flow != FlowKind::Fallthrough || instruction.target ||
               !operandsMatch(instruction)) {
      return Result<EmittedIr>::failure(irError(
          DiagnosticCode::IrInvalidInstruction, address,
          "instruction operands or flow are invalid"));
    }

    lifter.resume(visit.block, visit.state, std::move(visit.hints));
    lifter.setConstraints(visit.generic ? PathConstraints{} : PathConstraints{visit.constraints});
    if (visit.header_key != 0) {
      lifter.seedHeaderStack(canonical_header_keys[visit.header_key]->stack);
    }
    auto provenance = lifter.guest(instruction);
    if (visit.generic) {
      const GenericKey key{address.value, visit.generic_return_context,
                           visit.generic_entry, visit.generic_call_continuation,
                           visit.generic_constant_context};
      GenericNode& node = generic_nodes.at(key);
      GenericBody& body = *node.body;
      const std::vector<Va>& returns = *node.returns;
      if (!context_reuse && address.value == key.entry && key.call_continuation != 0) {
        // Every entrance to this version has committed the same CALL push.
        // Non-CALL edges and other call sites have distinct body identities.
        lifter.seedPushedCallReturn(key.call_continuation);
      }
      const Va next{address.value + instruction.length};
      lifter.captureHintStep(&node.step);
      node.flow = instruction.flow;
      node.instruction = instruction;
      node.step.unsupported = instruction.repeat != DecodedInstruction::Repeat::None;
      const auto edge = [&](Va destination, const std::vector<Va>& returns,
                            std::uint64_t call_continuation = 0) {
        const bool changed_context = returns != *node.returns;
        const Successor target =
            genericSuccessor(destination, returns, changed_context, call_continuation);
        node.edges.push_back(
            genericKey(destination, returns, call_continuation, target.constant_context));
        return target.block;
      };
      const auto contextExit = [&] {
        if (context_reuse) {
          return;
        }
        if (!chargeContext(address, instruction.length)) {
          return;
        }
        lifter.captureHintStep(nullptr);
        body.prefix = std::move(node.step);
        body.source = lifter.snapshot();
        body.instruction = instruction;
        body.predicate = node.predicate;
        body.context_exit = lifter.contextExit();
        body.region->exit = &body;
        llvm::BasicBlock* const epilogue = lifter.makeBlock(address);
        body.context_exit->addCase(
            llvm::ConstantInt::get(llvm::Type::getInt64Ty(context), key.returns),
            epilogue);
        node.shared_step = &body.prefix;
        node.step = {};
        lifter.resume(epilogue, body.source);
        lifter.captureHintStep(&node.step);
      };
      const auto linear = [&](Va destination) {
        const GenericKey following{destination.value, key.returns, key.entry,
                                    key.call_continuation, key.constant_context};
        if (context_reuse ||
            (key.call_continuation == 0 &&
             generic_bodies.contains({destination.value, destination.value, 0, 0})) ||
            generic_bodies.contains({destination.value, key.entry, key.call_continuation,
                                     key.constant_context})) {
          contextExit();
          lifter.branch(edge(destination, returns), address);
          return;
        }
        auto found = generic_nodes.try_emplace(following).first;
        GenericNode& continuation = found->second;
        continuation.block = lifter.currentBlock();
        continuation.returns = node.returns;
        auto [following_body, inserted_body] = generic_bodies.try_emplace(
            std::tuple{following.address, following.entry, following.call_continuation,
                        following.constant_context});
        continuation.body = &following_body->second;
        continuation.body->region = body.region;
        continuation.body->prototype = following;
        continuation.body->block = continuation.block;
        ++continuation.incoming;
        node.edges.push_back(following);
        pending.push_back({destination, continuation.block, lifter.linearContinuation(), {}, {},
                           no_history, 0, no_history, {}, 0, true, key.returns, key.entry,
                           key.call_continuation, key.constant_context});
      };
      if (instruction.flow == FlowKind::Interrupt) {
        lifter.finishInterrupt(address);
        has_return = true;
      } else if (isFaultTerminator(instruction.opcode)) {
        lifter.lift(instruction);
        lifter.unreachable();
        has_return = true;
      } else if (instruction.flow == FlowKind::Return) {
        contextExit();
        if (profiled) {
          node.source = lifter.snapshot();
          node.return_pending = lifter.currentBlock();
          lifter.finish(address);
          activateReturn(node);
          if (const auto observed = options.dispatch_targets.find(address);
              observed != options.dispatch_targets.end()) {
            for (Va target : observed->second) {
              addGenericCase(node, target);
            }
          }
          has_return = true;
        } else if (returns.empty()) {
          lifter.clearMemoryFacts();
          node.source = lifter.snapshot();
          node.return_pending = lifter.currentBlock();
          lifter.finish(address);
          has_return = true;
        } else {
          const Va continuation = returns.back();
          auto remaining = returns;
          remaining.pop_back();
          llvm::BasicBlock* const target = edge(continuation, remaining);
          StateLifter::ReturnDispatch site;
          lifter.returnFromCall(instruction, {{continuation.value, target}}, &site);
          node.target = site.target;
          node.return_pending = site.pending;
          node.source = std::move(site.source);
        }
        node.instruction = std::move(instruction);
      } else if (instruction.flow == FlowKind::Fallthrough) {
        if (!context_reuse) {
          lifter.lift(instruction);
        }
        linear(next);
      } else if (instruction.flow == FlowKind::ConditionalBranch) {
        const auto observed = options.dispatch_targets.find(address);
        if (profiled && observed != options.dispatch_targets.end()) {
          for (Va destination : observed->second) {
            if (destination != next && destination != *instruction.target) {
              return Result<EmittedIr>::failure(irError(
                  DiagnosticCode::IrInvalidInstruction, address,
                  "conditional profile target is neither the branch target nor fallthrough"));
            }
          }
        }
        const auto listed = [&](Va destination) {
          return observed != options.dispatch_targets.end() &&
                 std::find(observed->second.begin(), observed->second.end(), destination) !=
                     observed->second.end();
        };
        if (!context_reuse) {
          node.predicate = lifter.branchPredicate(instruction);
        }
        if (auto* predicate_instruction = llvm::dyn_cast<llvm::Instruction>(node.predicate)) {
          const llvm::SimplifyQuery query(module.getDataLayout(), predicate_instruction);
          if (llvm::Value* simplified = llvm::simplifyInstruction(predicate_instruction, query)) {
            if (llvm::isa<llvm::ConstantInt>(simplified)) {
              node.predicate = simplified;
            }
          }
        }
        if (!llvm::isa<llvm::ConstantInt>(node.predicate)) {
          const llvm::KnownBits known = llvm::computeKnownBits(node.predicate, module.getDataLayout());
          if (known.isConstant()) {
            node.predicate = llvm::ConstantInt::get(node.predicate->getType(), known.getConstant());
          }
        }
        if (const auto* constant = llvm::dyn_cast<llvm::ConstantInt>(node.predicate)) {
          const Va destination = constant->isZero() ? next : *instruction.target;
          linear(destination);
          lifter.event("conditional_branch", RecoveryEvidence::Proven, destination);
          if (profiled && !listed(destination)) {
            lifter.event("unprofiled_branch", RecoveryEvidence::Proven, destination);
          }
        } else {
          contextExit();
          const auto branch_state = lifter.snapshot();
          llvm::BasicBlock* const branch_block = lifter.currentBlock();
          const auto arm = [&](Va destination) {
            if (profiled) {
              lifter.resume(branch_block, branch_state);
            }
            if (!profiled || listed(destination)) {
              lifter.event("conditional_branch", RecoveryEvidence::Proven, destination);
              return edge(destination, returns);
            }
            llvm::BasicBlock* const missing = lifter.makeBlock(destination);
            lifter.resume(missing, branch_state);
            lifter.indirectHandoff(instruction, llvm::ConstantInt::get(
                llvm::Type::getInt64Ty(context), destination.value));
            has_return = true;
            return missing;
          };
          llvm::BasicBlock* const taken = arm(*instruction.target);
          llvm::BasicBlock* const other = arm(next);
          if (profiled) {
            lifter.resume(branch_block, branch_state);
          }
          lifter.branchOn(node.predicate, taken, other, address);
        }
      } else if (!indirect) {
        if (instruction.flow == FlowKind::Call) {
          contextExit();
          if (returns.size() >= StateLifter::max_call_depth) {
            lifter.finishCallDepth(address);
            node.step.unsupported = true;
            lifter.captureHintStep(nullptr);
            node.ready = body.ready = true;
            has_return = true;
            continue;
          }
          lifter.pushCall(instruction, !profiled);
          auto called = returns;
          if (!profiled) {
            called.push_back(next);
          }
          lifter.branch(
              edge(*instruction.target, called,
                   !profiled && options.mode == LiftMode::Static ? next.value : 0),
              address);
          lifter.event("direct_call", RecoveryEvidence::Proven, instruction.target);
        } else {
          linear(*instruction.target);
          lifter.event("direct_branch", RecoveryEvidence::Proven, instruction.target);
        }
      } else {
        contextExit();
        lifter.clearMemoryFacts();
        node.target = lifter.indirectTarget(instruction);
        if (node.target == nullptr) {
          return Result<EmittedIr>::failure(irError(
              DiagnosticCode::IrUnresolvedIndirectTarget, address,
              "indirect target operand has no readable value"));
        }
        if (instruction.flow == FlowKind::IndirectCall &&
            returns.size() >= StateLifter::max_call_depth) {
          lifter.finishCallDepth(address);
          node.step.unsupported = true;
          lifter.captureHintStep(nullptr);
          node.ready = body.ready = true;
          has_return = true;
          continue;
        }
        lifter.captureHintStep(nullptr);
        node.source = lifter.snapshot();
        node.instruction = std::move(instruction);
        const auto bounded = profiled ? std::nullopt : finiteValues(node.target);
        if (bounded && bounded->empty()) {
          return Result<EmittedIr>::failure(irError(
              DiagnosticCode::IrUnresolvedIndirectTarget, address,
              "indirect target value set is empty or wider than a virtual address"));
        }
        node.advisory = profiled || !bounded;
        llvm::BasicBlock* const fallback = lifter.makeBlock(address);
        node.dispatch = lifter.dispatchSwitch(node.target, fallback);
        lifter.resume(fallback, node.source);
        if (profiled) {
          lifter.indirectHandoff(node.instruction, node.target);
          has_return = true;
          if (const auto observed = options.dispatch_targets.find(address);
              observed != options.dispatch_targets.end()) {
            for (Va target : observed->second) {
              addGenericCase(node, target);
            }
          }
        } else if (bounded) {
          lifter.unreachable();
          for (const llvm::APInt& value : *bounded) {
            if (value.getBitWidth() > 64) {
              return Result<EmittedIr>::failure(irError(
                  DiagnosticCode::IrUnresolvedIndirectTarget, address,
                  "indirect target value set is wider than a virtual address"));
            }
            addGenericCase(node, Va{value.getZExtValue()});
          }
        } else if (options.host_calls && node.instruction.flow == FlowKind::IndirectCall) {
          lifter.hostCall(node.instruction, node.target, &node.host_push);
          node.host_continuation = genericKey(next, returns);
          const Successor continuation = genericSuccessor(next, returns, false);
          lifter.branch(continuation.block, next);
          has_return = true;
        } else {
          lifter.indirectHandoff(node.instruction, node.target);
          has_return = true;
        }
      }
      lifter.captureHintStep(nullptr);
      node.ready = true;
      body.ready = true;
      continue;
    }
    const Va next{address.value + instruction.length};
    std::size_t runtime_edges = visit.runtime_edges;
    std::size_t current_history = no_history;
    if (runtime_joins) {
      const bool static_image_after_join =
          options.mode == LiftMode::Static && lifter.canRetainStaticImage();
      current_history = history.size();
      history.push_back({address, returnContext(visit.returns), runtime_edges, visit.history,
                         lifter.hintLoopSeed(), visit.hint_context,
                         headerKey({address.value, returnContext(visit.returns),
                                    visit.hint_context, static_image_after_join}),
                         static_image_after_join});
    }
    const auto successor = [&](Va destination, const std::vector<Va>& returns,
                               bool advisory = false, std::uint64_t rsp_delta = 0) {
      if (advisory && options.recover_dispatch) {
        return genericSuccessor(destination, returns);
      }
      if (!runtime_joins) {
        return Successor{lifter.makeBlock(destination), true, false};
      }
      const std::size_t return_context = returnContext(returns);
      const std::size_t hint_context = advisory ? lifter.hintContext() : visit.hint_context;
      const HeaderFamily family{
          destination.value, return_context, hint_context,
          options.mode == LiftMode::Static && lifter.canRetainStaticImage()};
      const std::size_t binding_key = headerKey(family, rsp_delta);
      const auto key = std::pair{family, binding_key};
      const auto found = runtime_headers.find(key);
      if (found != runtime_headers.end()) {
        // Unrelated specialized siblings must not lose their facts merely
        // because a different LIFO path already created a generic header.
        for (std::size_t region = visit.region; region != no_history;
             region = runtime_regions[region].parent) {
          if (region == found->second) {
            return Successor{runtime_regions[region].block, false, true, region,
                             no_history, hint_context};
          }
        }
      }
      bool runtime_header = false;
      std::size_t hint_seed = no_history;
      // Cycle-local joins retain finite concrete siblings. The final bounded
      // retry can also promote counted loops entered through runtime control.
      if (destination.value <= address.value) {
        const auto partial = family_partial.find(family);
        for (std::size_t ancestor = current_history; ancestor != no_history;
             ancestor = history[ancestor].parent) {
          const History& prior = history[ancestor];
          if (prior.address == destination && prior.return_context == return_context &&
              prior.hint_context == hint_context &&
              prior.static_image_after_join == family.static_image_after_join &&
              (binding_key == 0 || prior.header_key == binding_key ||
               (partial != family_partial.end() && partial->second == binding_key)) &&
              (runtime_edges > prior.runtime_edges ||
               (joins == LoopJoins::RuntimeParent &&
                (runtime_edges != 0 || visit.region != no_history)))) {
            runtime_header = true;
            hint_seed = prior.hint_seed;
            break;
          }
        }
      }
      if (runtime_header && found != runtime_headers.end()) {
        const std::size_t region = found->second;
        return Successor{runtime_regions[region].block, false, true, region,
                         no_history, hint_context};
      }
      if (runtime_header && options.recover_dispatch &&
          joins == LoopJoins::RuntimeParent) {
        // The legacy header already requires empty architectural state. Reuse
        // the physical CPU body instead of a second specialized-visit plane.
        Successor edge = genericSuccessor(destination, returns);
        edge.hint_seed = hint_seed;
        return edge;
      }
      llvm::BasicBlock* const block = lifter.makeBlock(destination);
      if (runtime_header) {
        block->setName("runtime.loop." + std::to_string(destination.value) +
                       (binding_key == 0 ? ".generic"
                                         : ".specialized." + std::to_string(binding_key)));
        const std::size_t region = runtime_regions.size();
        runtime_regions.push_back({block, visit.region});
        runtime_headers.emplace(key, region);
        Successor edge{block, true, true, region, hint_seed, hint_context};
        edge.header_key = binding_key;
        edge.static_image_after_join = family.static_image_after_join;
        return edge;
      }
      return Successor{block, true, false, no_history, no_history, hint_context};
    };
    const auto enqueue = [&](Va destination, const Successor& edge,
                             std::vector<Va> returns,
                             std::vector<std::pair<llvm::Value*, bool>> constraints) {
      if (edge.generic) {
        auto hints = edge.hint_seed == no_history
                         ? lifter.hintSnapshot()
                         : lifter.loopHint(edge.hint_seed, image);
        queueHint(genericKey(destination, returns, edge.call_continuation,
                             edge.constant_context),
                  std::move(hints), no_history);
        return;
      }
      if (!edge.enqueue) {
        return;
      }
      if (edge.runtime_header) {
        StateLifter::Snapshot state;
        state.image_memory_unknown = true;
        state.static_image_after_join = edge.static_image_after_join;
        if (edge.header_key != 0) {
          const auto& bindings = *canonical_header_keys[edge.header_key];
          for (std::size_t index = 0; index < bindings.registers.size(); ++index) {
            if (bindings.registers[index]) {
              state.registers[index] = llvm::ConstantInt::get(
                  llvm::Type::getInt64Ty(context), *bindings.registers[index]);
            }
          }
        }
        auto hints = lifter.loopHint(edge.hint_seed, image);
        pending.push_back({destination, edge.block, std::move(state), std::move(returns), {},
                           no_history, 0, edge.region, std::move(hints), edge.hint_context,
                           false, 0, 0, 0, 0, edge.header_key});
      } else {
        pending.push_back({destination, edge.block, lifter.snapshot(), std::move(returns),
                           std::move(constraints), current_history, runtime_edges, visit.region,
                           lifter.hintSnapshot(), edge.hint_context});
        if (stop_when_certain) {
          const auto known = exit_distances.find(destination.value);
          pending.back().exit_distance = known == exit_distances.end() ? 1 : known->second;
          unavoidable_visits += pending.back().exit_distance;
        }
      }
    };
    if (instruction.flow == FlowKind::Interrupt) {
      has_return = true;
      lifter.finishInterrupt(address);
      continue;
    }
    if (isFaultTerminator(instruction.opcode)) {
      lifter.lift(instruction);
      lifter.unreachable();
      has_return = true;
      continue;
    }
    if (instruction.flow == FlowKind::Return) {
      if (options.recover_dispatch && options.host_calls && route_returns &&
          !lifter.hintReturnCandidates(image, returnPopBytes(instruction)).empty()) {
        // Reuse the same architectural RET bridge for specialized callers.
        // Only this eligible boundary loses precision; its actual state is
        // committed normally and no preferred value enters the new header.
        auto hints = lifter.hintSnapshot();
        const Successor edge = genericSuccessor(address, visit.returns);
        lifter.branch(edge.block, address);
        queueHint(genericKey(address, visit.returns), std::move(hints), no_history);
        continue;
      }
      llvm::Value* const tracked_value = lifter.trackedStackReturn();
      const auto* tracked_return = llvm::dyn_cast_or_null<llvm::ConstantInt>(tracked_value);
      // A bounded non-constant slot is routed only when every candidate is
      // file-backed code and none is a shadow continuation; otherwise the RET
      // keeps ordinary shadow-stack or host-handoff behavior.
      std::vector<Va> return_candidates;
      if (tracked_return == nullptr && tracked_value != nullptr) {
        if (const auto values = finiteValues(tracked_value)) {
          // The slot is a 64-bit fact, so every candidate fits a VA.
          for (const llvm::APInt& value : *values) {
            const Va candidate{value.getZExtValue()};
            if (!image.readCodeVa(candidate, 1) ||
                std::find(visit.returns.begin(), visit.returns.end(), candidate) !=
                    visit.returns.end()) {
              return_candidates.clear();
              break;
            }
            return_candidates.push_back(candidate);
          }
        }
      }
      if (tracked_return != nullptr &&
          (visit.returns.empty() ||
           tracked_return->getZExtValue() != visit.returns.back().value)) {
        const Va destination{tracked_return->getZExtValue()};
        if (!image.readCodeVa(destination, 1)) {
          has_return = true;
          lifter.finish(address);
        } else {
          std::size_t ancestor = visit.returns.size();
          for (std::size_t index = 0; index + 1 < visit.returns.size(); ++index) {
            if (tracked_return->getZExtValue() == visit.returns[index].value) {
              ancestor = index;
              break;
            }
          }
          if (ancestor < visit.returns.size()) {
            std::vector<Va> remaining_returns(visit.returns.begin(),
                                              visit.returns.begin() + ancestor);
            const Successor edge = successor(destination, remaining_returns, false,
                                             returnPopBytes(instruction));
            lifter.returnToAncestor(instruction, destination,
                                    static_cast<std::uint32_t>(ancestor), edge.block);
            enqueue(destination, edge, std::move(remaining_returns),
                    std::move(visit.constraints));
          } else {
            const Successor edge = successor(destination, visit.returns, false,
                                             returnPopBytes(instruction));
            (void)lifter.popTrackedStackReturn(instruction);
            lifter.branch(edge.block, address);
            lifter.event("return_target", RecoveryEvidence::Proven, destination);
            enqueue(destination, edge, std::move(visit.returns),
                    std::move(visit.constraints));
          }
        }
      } else if (!return_candidates.empty()) {
        if (runtime_joins && return_candidates.size() > 1) {
          ++runtime_edges;
        }
        llvm::Value* const target = lifter.popTrackedStackReturn(instruction);
        const auto state = lifter.snapshot();
        const auto hints = lifter.hintSnapshot();
        for (const Va candidate : return_candidates) {
          llvm::BasicBlock* const matched = lifter.makeBlock(candidate);
          llvm::BasicBlock* const unmatched = lifter.makeBlock(address);
          lifter.branchOn(lifter.equals(target, candidate), matched, unmatched, address);
          lifter.resume(matched, state, hints);
          const Successor edge = successor(candidate, visit.returns);
          lifter.branch(edge.block, address);
          lifter.event("return_target", RecoveryEvidence::Proven, candidate);
          enqueue(candidate, edge, visit.returns, visit.constraints);
          lifter.resume(unmatched, state, hints);
        }
        lifter.unreachable();
      } else if (visit.returns.empty() ||
                 (tracked_value == nullptr && lifter.atEntryStack())) {
        has_return = true;
        lifter.finish(address);
      } else {
        const Va continuation = visit.returns.back();
        visit.returns.pop_back();
        const Successor edge = successor(continuation, visit.returns, false,
                                         returnPopBytes(instruction));
        lifter.returnFromCall(instruction, {{continuation.value, edge.block}}, nullptr);
        enqueue(continuation, edge, std::move(visit.returns), std::move(visit.constraints));
      }
      continue;
    }
    if (instruction.flow == FlowKind::Fallthrough) {
      lifter.lift(instruction);
      if (lifter.alwaysFaults()) {
        lifter.unreachable();
        has_return = true;
        continue;
      }
      const Successor edge = successor(next, visit.returns);
      lifter.branch(edge.block, address);
      enqueue(next, edge, std::move(visit.returns), std::move(visit.constraints));
      continue;
    }
    if (instruction.flow == FlowKind::ConditionalBranch) {
      llvm::Value* predicate = lifter.branchPredicate(instruction);
      for (auto constraint = visit.constraints.rbegin(); constraint != visit.constraints.rend();
           ++constraint) {
        if (condition_numbers.same(constraint->first, predicate)) {
          predicate = llvm::ConstantInt::get(predicate->getType(), constraint->second ? 1 : 0);
          break;
        }
      }
      if (auto* predicate_instruction = llvm::dyn_cast<llvm::Instruction>(predicate)) {
        const llvm::SimplifyQuery query(module.getDataLayout(), predicate_instruction);
        if (llvm::Value* simplified = llvm::simplifyInstruction(predicate_instruction, query)) {
          if (llvm::isa<llvm::ConstantInt>(simplified)) {
            predicate = simplified;
          }
        }
      }
      if (!llvm::isa<llvm::ConstantInt>(predicate)) {
        const llvm::KnownBits known = llvm::computeKnownBits(predicate, module.getDataLayout());
        if (known.isConstant()) {
          predicate = llvm::ConstantInt::get(predicate->getType(), known.getConstant());
        }
      }
      if (!llvm::isa<llvm::ConstantInt>(predicate)) {
        if (const auto decided = decidePredicate(predicate, visit.constraints)) {
          predicate = llvm::ConstantInt::get(predicate->getType(), *decided ? 1 : 0);
        }
      }
      if (const auto* constant = llvm::dyn_cast<llvm::ConstantInt>(predicate)) {
        const Va destination = constant->isZero() ? next : *instruction.target;
        const Successor edge = successor(destination, visit.returns);
        lifter.branch(edge.block, address);
        lifter.event("conditional_branch", RecoveryEvidence::Proven, destination);
        enqueue(destination, edge, std::move(visit.returns), std::move(visit.constraints));
      } else {
        if (runtime_joins) {
          ++runtime_edges;
        }
        const Successor taken = successor(*instruction.target, visit.returns);
        const Successor other = successor(next, visit.returns);
        lifter.branchOn(predicate, taken.block, other.block, address);
        lifter.event("conditional_branch", RecoveryEvidence::Proven, instruction.target);
        lifter.event("conditional_branch", RecoveryEvidence::Proven, next);
        auto other_constraints = visit.constraints;
        other_constraints.emplace_back(predicate, false);
        enqueue(next, other, visit.returns, std::move(other_constraints));
        visit.constraints.emplace_back(predicate, true);
        enqueue(*instruction.target, taken, std::move(visit.returns),
                std::move(visit.constraints));
      }
      continue;
    }

    llvm::Value* selector = nullptr;
    llvm::Value* target_expression = nullptr;
    Va target;
    Va alternative;
    std::vector<Va> indirect_candidates;
    bool advisory_candidates = false;
    if (indirect) {
      target_expression = lifter.indirectTarget(instruction);
      auto* const select = llvm::dyn_cast_or_null<llvm::SelectInst>(target_expression);
      const auto* const yes =
          select == nullptr ? nullptr : llvm::dyn_cast<llvm::ConstantInt>(select->getTrueValue());
      const auto* const no =
          select == nullptr ? nullptr : llvm::dyn_cast<llvm::ConstantInt>(select->getFalseValue());
      if (const auto* constant =
              llvm::dyn_cast_or_null<llvm::ConstantInt>(target_expression)) {
        target = Va{constant->getZExtValue()};
      } else if (yes != nullptr && no != nullptr && !lifter.tableTarget(target_expression)) {
        target = Va{yes->getZExtValue()};
        alternative = Va{no->getZExtValue()};
        selector = select->getCondition();
      } else if (const auto values = boundedValues(target_expression, visit.constraints)) {
        for (const llvm::APInt& value : *values) {
          if (value.getBitWidth() > 64) {
            indirect_candidates.clear();
            break;
          }
          indirect_candidates.emplace_back(value.getZExtValue());
        }
        if (indirect_candidates.empty()) {
          return Result<EmittedIr>::failure(irError(
              DiagnosticCode::IrUnresolvedIndirectTarget, address,
              "indirect target value set is empty or wider than a virtual address"));
        }
        std::sort(indirect_candidates.begin(), indirect_candidates.end(),
                  [](Va left, Va right) { return left.value < right.value; });
        indirect_candidates.erase(
            std::unique(indirect_candidates.begin(), indirect_candidates.end()),
            indirect_candidates.end());
        // Guarded table reads supply runtime-checked recovery targets. Static
        // image expectations retain their authoritative immutable-byte contract.
        advisory_candidates = options.mode == LiftMode::Guarded &&
                              lifter.tableTarget(target_expression);
      } else if (target_expression != nullptr) {
        indirect_candidates = lifter.advisoryTargets(target_expression, image);
        advisory_candidates = true;
      } else {
        return Result<EmittedIr>::failure(irError(
            DiagnosticCode::IrUnresolvedIndirectTarget, address,
            "indirect target operand has no readable value"));
      }
    } else {
      target = *instruction.target;
    }

    if (selector != nullptr) {
      for (const auto& [condition, value] : visit.constraints) {
        if (condition_numbers.same(condition, selector)) {
          target = value ? target : alternative;
          selector = nullptr;
          break;
        }
      }
    }

    const bool is_call = instruction.flow == FlowKind::Call ||
                         instruction.flow == FlowKind::IndirectCall;
    const auto route = [&](Va destination, std::vector<Va> returns,
                           std::vector<std::pair<llvm::Value*, bool>> constraints) {
      if (is_call) {
        returns.push_back(next);
        lifter.pushCall(instruction);
      }
      // Share runtime CALL regions, not the concrete acyclic prefix: losing
      // startup arguments there can expose infeasible callee paths. Static
      // versions still retain the pushed continuation for POP-as-data thunks.
      const bool shared_call = options.recover_dispatch &&
                               joins == LoopJoins::RuntimeParent &&
                               instruction.flow == FlowKind::Call &&
                               (runtime_edges != 0 || visit.region != no_history);
      const Successor edge = shared_call
                                 ? genericSuccessor(
                                       destination, returns, true,
                                       options.mode == LiftMode::Static ? next.value : 0)
                                 : successor(destination, returns, advisory_candidates);
      lifter.branch(edge.block, address);
      lifter.event(indirect ? "indirect_target" : is_call ? "direct_call" : "direct_branch",
                   advisory_candidates ? RecoveryEvidence::RuntimeGuarded
                                       : RecoveryEvidence::Proven,
                   destination);
      enqueue(destination, edge, std::move(returns), std::move(constraints));
    };
    const auto handoff = [&] {
      has_return = true;
      if (options.host_calls && instruction.flow == FlowKind::IndirectCall) {
        lifter.hostCall(instruction, target_expression, nullptr);
        if (runtime_joins) {
          // The host decides what the continuation observes, so a loop around
          // the call is a runtime loop even without a conditional branch.
          ++runtime_edges;
        }
        const Successor edge = successor(next, visit.returns);
        lifter.branch(edge.block, next);
        enqueue(next, edge, visit.returns, {});
      } else {
        lifter.indirectHandoff(instruction, target_expression);
      }
    };
    if (advisory_candidates && options.recover_dispatch) {
      auto& variant = guarded_variants.emplace_back();
      auto& node = variant.node;
      node.ready = true;
      node.flow = instruction.flow;
      node.advisory = true;
      node.instruction = instruction;
      node.source = lifter.snapshot();
      variant.hints = lifter.hintSnapshot();
      node.returns = canonical_returns[returnContext(visit.returns)];
      llvm::BasicBlock* const fallback = lifter.makeBlock(address);
      node.dispatch = lifter.dispatchSwitch(target_expression, fallback);
      for (const Va candidate : indirect_candidates) {
        auto& arm = addGenericCase(node, candidate, false, true);
        queueHint(arm.target, lifter.replayHintStep(arm.push, variant.hints, image),
                  no_history);
      }
      lifter.resume(fallback, node.source, variant.hints);
      handoff();
      continue;
    }
    if (advisory_candidates && indirect_candidates.empty()) {
      handoff();
      continue;
    }
    if (!indirect_candidates.empty()) {
      if (runtime_joins && (advisory_candidates || indirect_candidates.size() > 1)) {
        ++runtime_edges;
      }
      const auto state = lifter.snapshot();
      const auto hints = lifter.hintSnapshot();
      for (const Va candidate : indirect_candidates) {
        llvm::BasicBlock* const matched = lifter.makeBlock(candidate);
        llvm::BasicBlock* const unmatched = lifter.makeBlock(address);
        lifter.branchOn(lifter.equals(target_expression, candidate), matched, unmatched,
                        address);
        lifter.resume(matched, state, hints);
        route(candidate, visit.returns, visit.constraints);
        lifter.resume(unmatched, state, hints);
      }
      if (advisory_candidates) {
        // A witness is not exhaustive: the once-read ACTUAL target decides.
        // A miss retains the existing once-push handoff/host-call contract.
        handoff();
      } else {
        lifter.unreachable();
      }
      continue;
    }
    if (selector != nullptr && target != alternative) {
      if (runtime_joins && !llvm::isa<llvm::ConstantInt>(selector)) {
        ++runtime_edges;
      }
      llvm::BasicBlock* const chosen = lifter.makeBlock(address);
      llvm::BasicBlock* const alternate = lifter.makeBlock(address);
      lifter.branchOn(selector, chosen, alternate, address);
      auto state = lifter.snapshot();
      const auto hints = lifter.hintSnapshot();
      lifter.resume(alternate, state, hints);
      auto alternate_constraints = visit.constraints;
      alternate_constraints.emplace_back(selector, false);
      route(alternative, visit.returns, std::move(alternate_constraints));
      lifter.resume(chosen, state, hints);
      visit.constraints.emplace_back(selector, true);
      route(target, std::move(visit.returns), std::move(visit.constraints));
    } else {
      route(target, std::move(visit.returns), std::move(visit.constraints));
    }
  }
  if (context_limit) {
    return Result<EmittedIr>::failure(std::move(*context_limit));
  }
  if (!has_return) {
    return Result<EmittedIr>::failure(irError(
        DiagnosticCode::IrMissingReturn, entry,
        "reachable symbolic paths contain no top-level RET, interrupt, or privilege exit"));
  }
  if (runtime_joins || profiled) {
    // A join forgets stores, so code after it was decoded from file bytes.
    for (const auto& [written, size] : lifter.absoluteWrites()) {
      const auto following = decoded_ranges.lower_bound(written + size);
      if (following != decoded_ranges.begin() &&
          std::prev(following)->first + std::prev(following)->second > written) {
        return Result<EmittedIr>::failure(irError(
            DiagnosticCode::IrUnsupportedInstruction, Va{std::prev(following)->first},
            "lifted code is modified inside a runtime loop"));
      }
    }
  }
  lifter.publishLiveState();
  emitted.used_image_bytes = lifter.usedImageBytes();
  return finishEmission(std::move(emitted), entry);
}

} // namespace

Result<EmittedIr> IrEmitter::emitPaths(const PeImage& image, Va entry,
                                     LiftLimits limits, const LiftOptions& options,
                                     bool allow_runtime_joins) const {
  if (!options.dispatch_targets.empty()) {
    if (options.recover_dispatch) {
      return Result<EmittedIr>::failure(irError(
          DiagnosticCode::IrInvalidInstruction, entry,
          "dispatch profiles and heuristic dispatch recovery are separate modes"));
    }
    for (const auto& [source, targets] : options.dispatch_targets) {
      if (targets.empty()) {
        return Result<EmittedIr>::failure(irError(
            DiagnosticCode::IrInvalidInstruction, source,
            "a dispatch profile source must have at least one target"));
      }
      if (auto checked = image.readCodeVa(source, 1); !checked) {
        return Result<EmittedIr>::failure(std::move(checked).error());
      }
      for (Va target : targets) {
        if (auto checked = image.readCodeVa(target, 1); !checked) {
          return Result<EmittedIr>::failure(std::move(checked).error());
        }
      }
    }
  }
  const auto exhausted = [](const Result<EmittedIr>& result) {
    return !result && (result.error().code == DiagnosticCode::LiftInstructionLimitExceeded ||
                       result.error().code == DiagnosticCode::LiftByteLimitExceeded);
  };
  const auto attempt = [&](LoopJoins joins) {
    // Stopping early can report the limit where lifting on would have met another
    // error, so it is used only when no other strategy depends on which it was.
    const bool stop_when_certain = joins == LoopJoins::Disabled && !allow_runtime_joins &&
                                   options.dispatch_targets.empty();
    return emitPathsAttempt(image, entry, limits, options, joins, known_jumps_,
                            !automatic_retry_, stop_when_certain);
  };
  if (!allow_runtime_joins || !automatic_retry_) {
    auto separate = attempt(LoopJoins::Disabled);
    if (!allow_runtime_joins || !exhausted(separate)) {
      return separate;
    }
  }
  // Preserve complete specialization and then complete cycle-local joins.
  // Only resource exhaustion permits a broader runtime-parent retry; every
  // stage keeps the same limits and returns no partial IR.
  auto result = attempt(LoopJoins::CycleLocal);
  if (!exhausted(result)) {
    return result;
  }
  return attempt(LoopJoins::RuntimeParent);
}

namespace {

std::optional<std::uint64_t> metadataInteger(const llvm::MDNode& node,
                                           unsigned operand, unsigned bits) {
  if (operand >= node.getNumOperands()) {
    return std::nullopt;
  }
  const auto* metadata = llvm::dyn_cast_or_null<llvm::ConstantAsMetadata>(
      node.getOperand(operand).get());
  const auto* value = metadata == nullptr
                          ? nullptr : llvm::dyn_cast<llvm::ConstantInt>(metadata->getValue());
  if (value == nullptr || value->getBitWidth() != bits) {
    return std::nullopt;
  }
  return value->getZExtValue();
}

bool readGuestMetadata(const llvm::MDNode& node, GuestAddressMapping& mapping) {
  if (node.getNumOperands() != 3) {
    return false;
  }
  const auto address = metadataInteger(node, 0, 64);
  const auto length = metadataInteger(node, 1, 8);
  const auto flow = metadataInteger(node, 2, 8);
  if (!address || !length || !flow || *length == 0 ||
      *length > Decoder::maximumInstructionLength ||
      *flow > static_cast<unsigned>(FlowKind::Interrupt) ||
      *address > std::numeric_limits<std::uint64_t>::max() - *length) {
    return false;
  }
  mapping.address = Va{*address};
  mapping.length = static_cast<std::uint8_t>(*length);
  mapping.flow = static_cast<FlowKind>(*flow);
  return true;
}

bool readEventMetadata(const llvm::MDNode& node, RecoveryEvent& event) {
  if (node.getNumOperands() != 7) {
    return false;
  }
  const auto source = metadataInteger(node, 0, 64);
  const auto* kind = llvm::dyn_cast_or_null<llvm::MDString>(node.getOperand(1).get());
  const auto evidence = metadataInteger(node, 2, 8);
  const auto has_target = metadataInteger(node, 3, 1);
  const auto target = metadataInteger(node, 4, 64);
  const auto has_exit = metadataInteger(node, 5, 1);
  const auto exit = metadataInteger(node, 6, 32);
  if (!source || kind == nullptr || !evidence || !has_target || !target ||
      !has_exit || !exit || *evidence > static_cast<unsigned>(RecoveryEvidence::Unknown) ||
      (!*has_target && *target != 0) || (!*has_exit && *exit != 0)) {
    return false;
  }
  constexpr std::array<llvm::StringLiteral, 10> kinds = {
      "direct_branch", "conditional_branch", "direct_call", "indirect_target",
      "return_target", "host_call", "host_continuation", "handoff", "interrupt",
      "unprofiled_branch"};
  if (std::find(kinds.begin(), kinds.end(), kind->getString()) == kinds.end()) {
    return false;
  }
  event.source = Va{*source};
  event.kind = kind->getString().str();
  event.evidence = static_cast<RecoveryEvidence>(*evidence);
  if (*has_target) {
    event.target = Va{*target};
  }
  if (*has_exit) {
    event.exit_code = static_cast<std::uint32_t>(*exit);
  }
  return true;
}

bool readReportMetadata(llvm::Module& module, RecoveryReport& report) {
  if (const llvm::NamedMDNode* options = module.getNamedMetadata("mergen.options")) {
    if (options->getNumOperands() != 1 || options->getOperand(0)->getNumOperands() != 9) {
      return false;
    }
    const llvm::MDNode& node = *options->getOperand(0);
    constexpr std::array<unsigned, 9> widths = {8, 8, 16, 1, 1, 1, 1, 1, 1};
    std::array<std::uint64_t, 9> values{};
    for (unsigned index = 0; index < values.size(); ++index) {
      const auto value = metadataInteger(node, index, widths[index]);
      if (!value) {
        return false;
      }
      values[index] = *value;
    }
    if (values[0] > static_cast<unsigned>(LiftMode::Static) ||
        values[1] > static_cast<unsigned>(MemoryModel::Flat)) {
      return false;
    }
    report.options.mode = static_cast<LiftMode>(values[0]);
    report.options.memory = static_cast<MemoryModel>(values[1]);
    report.options.live = {static_cast<std::uint16_t>(values[2]), values[3] != 0,
                           values[4] != 0, values[5] != 0, values[6] != 0};
    report.options.host_calls = values[7] != 0;
    report.options.recover_dispatch = values[8] != 0;
  }
  if (const llvm::NamedMDNode* profile = module.getNamedMetadata("mergen.dispatch_targets")) {
    for (const llvm::MDNode* pair : profile->operands()) {
      if (pair->getNumOperands() != 2) {
        return false;
      }
      const auto source = metadataInteger(*pair, 0, 64);
      const auto target = metadataInteger(*pair, 1, 64);
      if (!source || !target) {
        return false;
      }
      report.options.dispatch_targets[Va{*source}].push_back(Va{*target});
    }
  }
  std::map<std::uint64_t, GuestAddressMapping> catalog;
  if (const llvm::NamedMDNode* instructions = module.getNamedMetadata("mergen.instructions")) {
    for (const llvm::MDNode* node : instructions->operands()) {
      GuestAddressMapping mapping;
      if (!readGuestMetadata(*node, mapping)) {
        return false;
      }
      auto [found, inserted] = catalog.try_emplace(mapping.address.value, mapping);
      if (!inserted && (found->second.length != mapping.length ||
                        found->second.flow != mapping.flow)) {
        return false;
      }
    }
  }
  report.instructions.reserve(catalog.size());
  for (auto& [address, mapping] : catalog) {
    report.instructions.push_back(std::move(mapping));
  }
  const auto addEvent = [&](const llvm::MDNode* node) {
    RecoveryEvent event;
    if (node == nullptr || !readEventMetadata(*node, event) ||
        !catalog.contains(event.source.value)) {
      return false;
    }
    report.events.push_back(std::move(event));
    return true;
  };
  if (const llvm::NamedMDNode* events = module.getNamedMetadata("mergen.events")) {
    for (const llvm::MDNode* node : events->operands()) {
      if (!addEvent(node)) {
        return false;
      }
    }
  }
  for (const llvm::Function& function : module) {
    for (const llvm::BasicBlock& block : function) {
      for (const llvm::Instruction& instruction : block) {
        if (const llvm::MDNode* events = instruction.getMetadata("mergen.recovery")) {
          for (const llvm::MDOperand& operand : events->operands()) {
            if (!addEvent(llvm::dyn_cast_or_null<llvm::MDNode>(operand.get()))) {
              return false;
            }
          }
        }
      }
    }
  }
  const auto key = [](const RecoveryEvent& event) {
    return std::tie(event.source, event.kind, event.evidence, event.target, event.exit_code);
  };
  std::sort(report.events.begin(), report.events.end(),
            [&](const RecoveryEvent& left, const RecoveryEvent& right) {
              return key(left) < key(right);
            });
  report.events.erase(std::unique(report.events.begin(), report.events.end(),
                                 [&](const RecoveryEvent& left, const RecoveryEvent& right) {
                                   return key(left) == key(right);
                                 }), report.events.end());
  return true;
}

bool collectGuestBlocks(llvm::Module& module, RecoveryReport& report, bool optimized) {
  llvm::DenseMap<const llvm::MDNode*, std::size_t> nodes;
  llvm::ModuleSlotTracker slots(&module);
  for (const llvm::Function& function : module) {
    slots.incorporateFunction(function);
    for (const llvm::BasicBlock& block : function) {
      std::string label;
      for (const llvm::Instruction& instruction : block) {
        const llvm::MDNode* node = instruction.getMetadata("mergen.guest");
        if (node == nullptr) {
          continue;
        }
        auto found = nodes.find(node);
        if (found == nodes.end()) {
          GuestAddressMapping mapping;
          if (!readGuestMetadata(*node, mapping)) {
            return false;
          }
          const auto address = std::lower_bound(
              report.instructions.begin(), report.instructions.end(), mapping.address,
              [](const GuestAddressMapping& item, Va value) { return item.address < value; });
          if (address == report.instructions.end() || address->address != mapping.address) {
            return false;
          }
          const GuestAddressMapping& catalog = *address;
          if (mapping.length != catalog.length || mapping.flow != catalog.flow) {
            return false;
          }
          found = nodes.try_emplace(node, static_cast<std::size_t>(
              address - report.instructions.begin())).first;
        }
        if (label.empty()) {
          if (block.hasName()) {
            label = block.getName().str();
          } else {
            llvm::raw_string_ostream stream(label);
            block.printAsOperand(stream, false, slots);
            stream.flush();
            if (label.empty() || label.front() != '%') {
              return false;
            }
            label.erase(label.begin());
          }
        }
        auto& blocks = optimized ? report.instructions[found->second].optimized_blocks
                                 : report.instructions[found->second].raw_blocks;
        if (blocks.empty() || blocks.back() != label) {
          blocks.push_back(label);
        }
      }
    }
  }
  for (GuestAddressMapping& mapping : report.instructions) {
    auto& blocks = optimized ? mapping.optimized_blocks : mapping.raw_blocks;
    std::sort(blocks.begin(), blocks.end());
    blocks.erase(std::unique(blocks.begin(), blocks.end()), blocks.end());
  }
  return true;
}

// Flat-memory host pointers are emitted as inttoptr of guest address sums
// (ADR 0014). Rewrite inttoptr(X + C) as a byte GEP from one inttoptr(X) per
// base so alias analysis can separate constant-offset guest slots, e.g. a
// frame's locals from its return-address slot. The address bits are
// unchanged: a non-inbounds GEP wraps exactly like the 64-bit sum.
bool rebaseHostAddresses(llvm::Function& function) {
  struct Conversion {
    llvm::IntToPtrInst* instruction;
    llvm::Value* base;
    llvm::APInt offset;
  };
  llvm::SmallVector<Conversion, 64> conversions;
  llvm::SmallPtrSet<llvm::Value*, 32> offset_bases;
  for (llvm::BasicBlock& block : function) {
    for (llvm::Instruction& instruction : block) {
      auto* conversion = llvm::dyn_cast<llvm::IntToPtrInst>(&instruction);
      if (conversion == nullptr || !conversion->getOperand(0)->getType()->isIntegerTy(64)) {
        continue;
      }
      llvm::Value* base = conversion->getOperand(0);
      llvm::APInt offset(base->getType()->getIntegerBitWidth(), 0);
      while (auto* sum = llvm::dyn_cast<llvm::BinaryOperator>(base)) {
        auto* constant = llvm::dyn_cast<llvm::ConstantInt>(sum->getOperand(1));
        if (sum->getOpcode() != llvm::Instruction::Add || constant == nullptr) {
          break;
        }
        offset += constant->getValue();
        base = sum->getOperand(0);
      }
      if (llvm::isa<llvm::Constant>(base)) {
        continue;
      }
      if (!offset.isZero()) {
        offset_bases.insert(base);
      }
      conversions.push_back({conversion, base, std::move(offset)});
    }
  }
  llvm::DenseMap<llvm::Value*, llvm::IntToPtrInst*> canonicals;
  bool changed = false;
  for (Conversion& item : conversions) {
    if (!offset_bases.contains(item.base)) {
      continue;
    }
    llvm::IntToPtrInst*& canonical = canonicals[item.base];
    if (canonical == nullptr) {
      // A fresh conversion directly after the base dominates every user.
      llvm::BasicBlock::iterator position;
      if (auto* definition = llvm::dyn_cast<llvm::Instruction>(item.base)) {
        position = llvm::isa<llvm::PHINode>(definition)
                       ? definition->getParent()->getFirstInsertionPt()
                       : std::next(definition->getIterator());
      } else {
        position = function.getEntryBlock().getFirstInsertionPt();
      }
      canonical = new llvm::IntToPtrInst(item.base, item.instruction->getType(),
                                         item.base->getName() + ".host", &*position);
    }
    llvm::Value* replacement = canonical;
    if (!item.offset.isZero()) {
      auto* address = llvm::GetElementPtrInst::Create(
          llvm::Type::getInt8Ty(function.getContext()), canonical,
          {llvm::ConstantInt::get(function.getContext(), item.offset)}, "", item.instruction);
      address->copyMetadata(*item.instruction);
      replacement = address;
    }
    replacement->takeName(item.instruction);
    item.instruction->replaceAllUsesWith(replacement);
    item.instruction->eraseFromParent();
    changed = true;
  }
  return changed;
}

Result<OptimizedIr> optimizeModule(llvm::Module& module, Va entry,
                                   const OptimizePreview& abandon = {}) {
  RecoveryReport recovery;
  recovery.entry = entry;
  if (!readReportMetadata(module, recovery) || !collectGuestBlocks(module, recovery, false)) {
    return Result<OptimizedIr>::failure(irError(
        DiagnosticCode::IrVerificationFailed, entry, "invalid emitted recovery metadata"));
  }
  if (abandon && abandon(recovery, 0)) {
    return Result<OptimizedIr>::success(OptimizedIr{{}, std::move(recovery), 0});
  }

  llvm::LoopAnalysisManager loop_analyses;
  llvm::FunctionAnalysisManager function_analyses;
  llvm::CGSCCAnalysisManager cgscc_analyses;
  llvm::ModuleAnalysisManager module_analyses;
  llvm::PassBuilder pass_builder;
  pass_builder.registerModuleAnalyses(module_analyses);
  pass_builder.registerCGSCCAnalyses(cgscc_analyses);
  pass_builder.registerFunctionAnalyses(function_analyses);
  pass_builder.registerLoopAnalyses(loop_analyses);
  pass_builder.crossRegisterProxies(loop_analyses, function_analyses,
                                    cgscc_analyses, module_analyses);
  const auto recover = [&module](bool simplify_mba) {
    bool changed = false;
    for (llvm::Function& function : module) {
      if (simplify_mba) {
        changed |= simplifyMbaExpressions(function);
      }
      changed |= threadFiniteStateDispatchers(function);
    }
    return changed;
  };
  const auto scalar_cleanup = [&module, &module_analyses](bool forward_memory) {
    module_analyses.invalidate(module, llvm::PreservedAnalyses::none());
    llvm::FunctionPassManager cleanup;
    if (forward_memory) {
      cleanup.addPass(llvm::SROAPass(llvm::SROAOptions::ModifyCFG));
      cleanup.addPass(llvm::EarlyCSEPass(true));
      cleanup.addPass(llvm::InstCombinePass());
      cleanup.addPass(llvm::SimplifyCFGPass());
      cleanup.addPass(llvm::GVNPass());
    }
    cleanup.addPass(llvm::SCCPPass());
    cleanup.addPass(llvm::InstCombinePass());
    cleanup.addPass(llvm::ADCEPass());
    cleanup.addPass(llvm::SimplifyCFGPass());
    llvm::ModulePassManager cleanup_pipeline;
    cleanup_pipeline.addPass(llvm::createModuleToFunctionPassAdaptor(std::move(cleanup)));
    cleanup_pipeline.run(module, module_analyses);
  };
  const auto rebase = [&module]() {
    bool changed = false;
    for (llvm::Function& function : module) {
      changed |= rebaseHostAddresses(function);
    }
    return changed;
  };
  // Promote the private CPU copy first so guest addresses become SSA sums,
  // then rebase flat host pointers and forward memory through them. Thread
  // finite-state dispatchers before O2's loop canonicalization can hoist state
  // selects into nested loop headers. MBA recovery waits for O2 so InstCombine
  // does not re-canonicalize the recovered subtraction.
  scalar_cleanup(true);
  if (rebase()) {
    scalar_cleanup(true);
  }
  // Separate paths are still separate here, while unrolled constant work is
  // gone. The remaining passes have been seen to shrink this up to 2.6 times.
  constexpr unsigned kRemainingShrink = 3;
  if (abandon && abandon(recovery, module.getInstructionCount() / kRemainingShrink)) {
    return Result<OptimizedIr>::success(OptimizedIr{{}, std::move(recovery), 0});
  }
  recover(false);
  module_analyses.invalidate(module, llvm::PreservedAnalyses::none());
  auto pipeline = pass_builder.buildPerModuleDefaultPipeline(llvm::OptimizationLevel::O2);
  pipeline.run(module, module_analyses);
  // O2 can expose new address sums and constant-state edges; cleanup can also
  // merge a forwarding block into a dispatcher header. Retry a bounded number
  // of rounds, forwarding memory again only after a rebasing change.
  bool forward_memory = rebase();
  for (unsigned round = 0; round < 3; ++round) {
    const bool recovered = recover(true);
    if (!recovered && !forward_memory) {
      break;
    }
    scalar_cleanup(forward_memory);
    forward_memory = rebase();
  }

  std::string verification_message;
  llvm::raw_string_ostream verification_stream(verification_message);
  if (llvm::verifyModule(module, &verification_stream)) {
    verification_stream.flush();
    return Result<OptimizedIr>::failure(irError(
        DiagnosticCode::IrVerificationFailed, entry,
        "LLVM verifier rejected optimized module: " + verification_message));
  }
  if (!collectGuestBlocks(module, recovery, true)) {
    return Result<OptimizedIr>::failure(irError(
        DiagnosticCode::IrVerificationFailed, entry, "invalid optimized guest metadata"));
  }
  std::string optimized;
  llvm::raw_string_ostream output(optimized);
  module.print(output, nullptr);
  output.flush();
  return Result<OptimizedIr>::success(
      OptimizedIr{std::move(optimized), std::move(recovery), module.getInstructionCount()});
}

} // namespace

Result<OptimizedIr> IrEmitter::optimize(EmittedIr emitted, Va entry,
                                        const OptimizePreview& abandon) const {
  return optimizeModule(*emitted.module, entry, abandon);
}

Result<OptimizedIr> IrEmitter::optimize(std::string_view raw_ir, Va entry) const {
  llvm::LLVMContext context;
  llvm::SMDiagnostic parse_error;
  auto module = llvm::parseAssemblyString(llvm::StringRef(raw_ir.data(), raw_ir.size()),
                                          parse_error, context);
  if (!module) {
    std::string message;
    llvm::raw_string_ostream stream(message);
    parse_error.print("mergen_v2", stream);
    stream.flush();
    return Result<OptimizedIr>::failure(irError(
        DiagnosticCode::IrVerificationFailed, entry, "unable to parse emitted IR: " + message));
  }
  return optimizeModule(*module, entry);
}

} // namespace mergen::v2
