#include "MbaSimplification.hpp"

#include <llvm/ADT/APInt.h>
#include <llvm/ADT/SmallVector.h>
#include <llvm/Analysis/ValueTracking.h>
#include <llvm/IR/Constants.h>
#include <llvm/IR/Dominators.h>
#include <llvm/IR/Function.h>
#include <llvm/IR/IRBuilder.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/Module.h>
#include <llvm/Support/KnownBits.h>

#include <algorithm>
#include <cstdint>
#include <optional>
#include <utility>

namespace mergen::v2 {
namespace {

constexpr unsigned max_width = 128;
constexpr unsigned max_nodes = 256;
constexpr unsigned max_terms = 64;
constexpr unsigned max_atoms = 6;
constexpr unsigned max_function_work = 1000000;

struct Budget {
  unsigned& work;
  unsigned nodes = 0;

  bool step() {
    if (work == 0 || nodes == max_nodes) {
      return false;
    }
    --work;
    ++nodes;
    return true;
  }
};

bool undefined(const llvm::Value* value) {
  return llvm::isa<llvm::UndefValue, llvm::PoisonValue>(value);
}

struct Atom {
  unsigned opcode = 0;
  llvm::Value* left = nullptr;
  llvm::Value* right = nullptr;
  llvm::Value* original = nullptr;

  bool operator==(const Atom& other) const {
    return opcode == other.opcode &&
           ((left == other.left && right == other.right) ||
            (opcode != 0 && left == other.right && right == other.left));
  }
};

Atom bitwiseAtom(unsigned opcode, llvm::Value* left, llvm::Value* right,
                 llvm::Value* original = nullptr) {
  return {opcode, left, right, original};
}

Atom atom(llvm::Value* value) {
  if (auto* binary = llvm::dyn_cast<llvm::BinaryOperator>(value)) {
    const auto opcode = binary->getOpcode();
    if (opcode == llvm::Instruction::And || opcode == llvm::Instruction::Or ||
        opcode == llvm::Instruction::Xor) {
      return bitwiseAtom(opcode, binary->getOperand(0), binary->getOperand(1), value);
    }
  }
  return {0, value, nullptr, value};
}

struct Term {
  Atom atom;
  llvm::APInt coefficient;
};

struct LinearForm {
  unsigned width;
  llvm::APInt constant;
  llvm::SmallVector<Term, 16> terms;
  bool changed = false;
  unsigned constants = 0;

  explicit LinearForm(unsigned width) : width(width), constant(width, 0) {}

  bool insert(Atom atom, const llvm::APInt& coefficient) {
    if (coefficient.isZero()) {
      changed = true;
      return true;
    }
    for (auto& term : terms) {
      if (term.atom == atom) {
        term.coefficient += coefficient;
        changed = true;
        return true;
      }
    }
    if (terms.size() == max_terms) {
      return false;
    }
    terms.push_back({atom, coefficient});
    return true;
  }
};

// Arithmetic is collected modulo the demanded width. Unsupported producers
// remain distinct SSA leaves; in particular no address-based load equality exists.
bool collect(llvm::Value* value, const llvm::APInt& coefficient,
             LinearForm& form, Budget& budget) {
  if (!budget.step() || undefined(value) || !value->getType()->isIntegerTy()) {
    return false;
  }
  if (auto* constant = llvm::dyn_cast<llvm::ConstantInt>(value)) {
    form.constant += coefficient * constant->getValue().zextOrTrunc(form.width);
    form.changed |= ++form.constants > 1;
    return true;
  }
  if (!llvm::isa<llvm::Instruction, llvm::Argument>(value)) {
    return false;
  }
  auto* binary = llvm::dyn_cast<llvm::BinaryOperator>(value);
  if (!binary) {
    return form.insert(atom(value), coefficient);
  }
  auto* left = binary->getOperand(0);
  auto* right = binary->getOperand(1);
  if (undefined(left) || undefined(right)) {
    return false;
  }
  switch (binary->getOpcode()) {
  case llvm::Instruction::Add:
    return collect(left, coefficient, form, budget) &&
           collect(right, coefficient, form, budget);
  case llvm::Instruction::Sub:
    return collect(left, coefficient, form, budget) &&
           collect(right, -coefficient, form, budget);
  case llvm::Instruction::Mul: {
    auto* constant = llvm::dyn_cast<llvm::ConstantInt>(right);
    if (!constant) {
      constant = llvm::dyn_cast<llvm::ConstantInt>(left);
      std::swap(left, right);
    }
    if (constant) {
      form.changed |= !coefficient.isOne() && !coefficient.isAllOnes();
      return collect(left, coefficient * constant->getValue().zextOrTrunc(form.width),
                     form, budget);
    }
    break;
  }
  case llvm::Instruction::Shl:
    if (auto* shift = llvm::dyn_cast<llvm::ConstantInt>(right)) {
      const auto source_width = value->getType()->getIntegerBitWidth();
      if (shift->getValue().ult(source_width)) {
        form.changed |= !coefficient.isOne() && !coefficient.isAllOnes();
        const auto amount = static_cast<unsigned>(shift->getZExtValue());
        const auto factor = amount < form.width ? llvm::APInt(form.width, 1).shl(amount)
                                               : llvm::APInt(form.width, 0);
        return collect(left, coefficient * factor, form, budget);
      }
    }
    break;
  case llvm::Instruction::Xor: {
    auto* complement = llvm::dyn_cast<llvm::ConstantInt>(right);
    if (!complement || !complement->isMinusOne()) {
      complement = llvm::dyn_cast<llvm::ConstantInt>(left);
      std::swap(left, right);
    }
    if (complement && complement->isMinusOne()) {
      form.constant -= coefficient;
      form.changed |= ++form.constants > 1;
      return collect(left, -coefficient, form, budget);
    }
    break;
  }
  default:
    break;
  }
  return form.insert(atom(value), coefficient);
}

struct XorConstant {
  llvm::Value* base;
  llvm::APInt mask;
};

std::optional<XorConstant> xorConstant(llvm::Value* value, unsigned width, Budget& budget) {
  llvm::APInt mask(width, 0);
  while (true) {
    if (!budget.step() || undefined(value) ||
        !llvm::isa<llvm::Instruction, llvm::Argument, llvm::ConstantInt>(value)) {
      return std::nullopt;
    }
    auto* binary = llvm::dyn_cast<llvm::BinaryOperator>(value);
    if (!binary || binary->getOpcode() != llvm::Instruction::Xor) {
      return XorConstant{value, std::move(mask)};
    }
    if (undefined(binary->getOperand(0)) || undefined(binary->getOperand(1))) {
      return std::nullopt;
    }
    auto* base = binary->getOperand(0);
    auto* constant = llvm::dyn_cast<llvm::ConstantInt>(binary->getOperand(1));
    if (!constant) {
      constant = llvm::dyn_cast<llvm::ConstantInt>(binary->getOperand(0));
      base = binary->getOperand(1);
    }
    if (!constant) {
      return XorConstant{value, std::move(mask)};
    }
    mask ^= constant->getValue().zextOrTrunc(width);
    value = base;
  }
}

bool complements(llvm::Value* left, llvm::Value* right, unsigned width,
                 unsigned& work) {
  if (width == 0) {
    return false;
  }
  Budget xor_budget{work};
  auto left_xor = xorConstant(left, width, xor_budget);
  auto right_xor = xorConstant(right, width, xor_budget);
  if (left_xor && right_xor && left_xor->base == right_xor->base &&
      (left_xor->mask ^ right_xor->mask).isAllOnes()) {
    return true;
  }
  LinearForm proof(width);
  Budget budget{work};
  const llvm::APInt one(width, 1);
  if (!collect(left, one, proof, budget) || !collect(right, one, proof, budget)) {
    return false;
  }
  return (proof.constant + one).isZero() &&
         std::all_of(proof.terms.begin(), proof.terms.end(),
                     [](const Term& term) { return term.coefficient.isZero(); });
}

// In (A & S) only the bits S may set matter. When S has known-zero high bits,
// a complement proof for A need only cover its possibly-set low bits.
unsigned demandedComplementWidth(llvm::Value* shared, unsigned width) {
  const llvm::Module* module = nullptr;
  if (const auto* instruction = llvm::dyn_cast<llvm::Instruction>(shared)) {
    module = instruction->getModule();
  } else if (const auto* argument = llvm::dyn_cast<llvm::Argument>(shared)) {
    module = argument->getParent()->getParent();
  }
  if (module == nullptr || shared->getType()->getIntegerBitWidth() < width) {
    return width;
  }
  const llvm::KnownBits known = llvm::computeKnownBits(shared, module->getDataLayout());
  return std::min(width, known.getMaxValue().getActiveBits());
}

bool cancelComplementOffset(LinearForm& form) {
  if (!form.changed || form.constant.isZero()) {
    return true;
  }
  for (unsigned index = 0; index < form.terms.size(); ++index) {
    const auto term = form.terms[index];
    if (term.coefficient != form.constant || term.atom.opcode != llvm::Instruction::Xor) {
      continue;
    }
    auto* base = term.atom.left;
    auto* constant = llvm::dyn_cast<llvm::ConstantInt>(term.atom.right);
    if (!constant) {
      constant = llvm::dyn_cast<llvm::ConstantInt>(term.atom.left);
      base = term.atom.right;
    }
    if (!constant) {
      continue;
    }
    // C*(X xor K) + C = -C*(X xor ~K). Build the representative
    // from the same dominating base, not a flagged definition elsewhere.
    auto* inverse = llvm::ConstantInt::get(constant->getType(), ~constant->getValue());
    form.terms[index].coefficient.clearAllBits();
    form.constant -= term.coefficient;
    return form.insert(bitwiseAtom(llvm::Instruction::Xor, base, inverse), -term.coefficient);
  }
  return true;
}

bool normalize(LinearForm& form, Budget& budget) {
  for (unsigned iteration = 0; iteration < max_terms; ++iteration) {
    bool matched = false;
    for (unsigned first = 0; first < form.terms.size() && !matched; ++first) {
      const auto first_atom = form.terms[first].atom;
      const auto coefficient = form.terms[first].coefficient;
      if (coefficient.isZero() ||
          (first_atom.opcode != llvm::Instruction::Xor &&
           first_atom.opcode != llvm::Instruction::Or)) {
        continue;
      }
      for (unsigned second = 0; second < form.terms.size(); ++second) {
        if (!budget.step()) {
          return false;
        }
        const auto second_atom = form.terms[second].atom;
        const auto& other = form.terms[second].coefficient;
        if (other.isZero() || second_atom.opcode != llvm::Instruction::And) {
          continue;
        }
        auto* left = first_atom.left;
        auto* right = first_atom.right;
        const bool same = (left == second_atom.left && right == second_atom.right) ||
                          (left == second_atom.right && right == second_atom.left);
        const bool xor_sum = first_atom.opcode == llvm::Instruction::Xor &&
                             same && other == coefficient * 2;
        const bool or_sum = first_atom.opcode == llvm::Instruction::Or &&
                            same && other == coefficient;
        const bool xor_result = first_atom.opcode == llvm::Instruction::Or &&
                                same && other == -coefficient;
        const bool or_result = first_atom.opcode == llvm::Instruction::Xor &&
                               same && other == coefficient;
        bool difference = false;
        if (first_atom.opcode == llvm::Instruction::Xor &&
            other == -(coefficient * 2) && form.width > 1) {
          // Multiplication by two demands only W-1 bits of the complement.
          // Both orientations are needed: (~A & B) and (A & ~B).
          for (unsigned orientation = 0; orientation < 2 && !difference; ++orientation) {
            auto* candidate = orientation == 0 ? second_atom.left : second_atom.right;
            auto* shared = orientation == 0 ? second_atom.right : second_atom.left;
            const unsigned demanded =
                demandedComplementWidth(shared, form.width - 1);
            if (shared == right &&
                complements(left, candidate, demanded, budget.work)) {
              difference = true;
            } else if (shared == left &&
                       complements(right, candidate, demanded, budget.work)) {
              std::swap(left, right);
              difference = true;
            }
          }
        }
        if (!xor_sum && !or_sum && !xor_result && !or_result && !difference) {
          continue;
        }
        form.terms[first].coefficient.clearAllBits();
        form.terms[second].coefficient.clearAllBits();
        form.changed = true;
        if (xor_result || or_result) {
          const auto opcode = xor_result ? llvm::Instruction::Xor : llvm::Instruction::Or;
          if (!form.insert(bitwiseAtom(opcode, left, right), coefficient)) {
            return false;
          }
        } else if (!collect(left, coefficient, form, budget) ||
                   !collect(right, difference ? -coefficient : coefficient, form, budget)) {
          return false;
        }
        matched = true;
        break;
      }
    }
    if (!matched) {
      return cancelComplementOffset(form);
    }
  }
  return false;
}

llvm::Value* emit(const LinearForm& form, llvm::IRBuilder<>& builder) {
  auto* type = llvm::IntegerType::get(builder.getContext(), form.width);
  llvm::Value* result = nullptr;
  for (const auto& term : form.terms) {
    if (term.coefficient.isZero() || term.coefficient.isAllOnes()) {
      continue;
    }
    auto* value = term.atom.original;
    if (!value) {
      value = builder.CreateBinOp(static_cast<llvm::Instruction::BinaryOps>(term.atom.opcode),
                                  term.atom.left, term.atom.right, "mba.bitwise");
    }
    if (!term.coefficient.isOne()) {
      value = builder.CreateMul(value, llvm::ConstantInt::get(type, term.coefficient),
                                "mba.scale");
    }
    result = result ? builder.CreateAdd(result, value, "mba.add") : value;
  }
  for (const auto& term : form.terms) {
    if (!term.coefficient.isAllOnes()) {
      continue;
    }
    auto* value = term.atom.original;
    if (!value) {
      value = builder.CreateBinOp(static_cast<llvm::Instruction::BinaryOps>(term.atom.opcode),
                                  term.atom.left, term.atom.right, "mba.bitwise");
    }
    result = result ? builder.CreateSub(result, value, "mba.sub")
                    : builder.CreateNeg(value, "mba.neg");
  }
  if (!form.constant.isZero() || !result) {
    auto* constant = llvm::ConstantInt::get(type, form.constant);
    result = result ? builder.CreateAdd(result, constant, "mba.offset") : constant;
  }
  return result;
}

struct LowBitProof {
  Budget budget;
  llvm::SmallVector<llvm::Value*, max_atoms> atoms;
  llvm::SmallVector<std::pair<llvm::Value*, std::uint64_t>, 32> cache;

  std::optional<std::uint64_t> evaluate(llvm::Value* value) {
    if (!budget.step() || undefined(value) || !value->getType()->isIntegerTy() ||
        value->getType()->getIntegerBitWidth() > max_width) {
      return std::nullopt;
    }
    if (auto* constant = llvm::dyn_cast<llvm::ConstantInt>(value)) {
      return constant->getValue()[0] ? ~std::uint64_t{0} : std::uint64_t{0};
    }
    if (!llvm::isa<llvm::Instruction, llvm::Argument>(value)) {
      return std::nullopt;
    }
    for (const auto& [cached, truth] : cache) {
      if (cached == value) {
        return truth;
      }
    }
    std::optional<std::uint64_t> result;
    if (auto* cast = llvm::dyn_cast<llvm::CastInst>(value);
        cast && (cast->getOpcode() == llvm::Instruction::Trunc ||
                 cast->getOpcode() == llvm::Instruction::ZExt ||
                 cast->getOpcode() == llvm::Instruction::SExt)) {
      result = evaluate(cast->getOperand(0));
    } else if (auto* binary = llvm::dyn_cast<llvm::BinaryOperator>(value)) {
      const auto opcode = binary->getOpcode();
      if (undefined(binary->getOperand(0)) || undefined(binary->getOperand(1))) {
        return std::nullopt;
      }
      if (opcode == llvm::Instruction::Add || opcode == llvm::Instruction::Sub ||
          opcode == llvm::Instruction::Xor || opcode == llvm::Instruction::Mul ||
          opcode == llvm::Instruction::And || opcode == llvm::Instruction::Or) {
        auto left = evaluate(binary->getOperand(0));
        auto right = evaluate(binary->getOperand(1));
        if (!left || !right) {
          return std::nullopt;
        }
        if (opcode == llvm::Instruction::Mul || opcode == llvm::Instruction::And) {
          result = *left & *right;
        } else if (opcode == llvm::Instruction::Or) {
          result = *left | *right;
        } else {
          result = *left ^ *right;
        }
      } else if (opcode == llvm::Instruction::Shl) {
        if (auto* shift = llvm::dyn_cast<llvm::ConstantInt>(binary->getOperand(1));
            shift && shift->getValue().ult(value->getType()->getIntegerBitWidth())) {
          auto input = evaluate(binary->getOperand(0));
          if (!input) {
            return std::nullopt;
          }
          result = shift->isZero() ? *input : 0;
        }
      }
    }
    if (!result) {
      auto found = std::find(atoms.begin(), atoms.end(), value);
      unsigned index = static_cast<unsigned>(found - atoms.begin());
      if (found == atoms.end()) {
        if (atoms.size() == max_atoms) {
          return std::nullopt;
        }
        atoms.push_back(value);
      }
      std::uint64_t truth = 0;
      for (unsigned assignment = 0; assignment < 64; ++assignment) {
        if ((assignment >> index) & 1) {
          truth |= std::uint64_t{1} << assignment;
        }
      }
      result = truth;
    }
    cache.emplace_back(value, *result);
    return result;
  }
};

llvm::Value* lowBitConstant(llvm::BinaryOperator& root, unsigned& work) {
  if (root.getOpcode() != llvm::Instruction::And) {
    return nullptr;
  }
  auto* expression = root.getOperand(0);
  auto* mask = llvm::dyn_cast<llvm::ConstantInt>(root.getOperand(1));
  if (!mask) {
    mask = llvm::dyn_cast<llvm::ConstantInt>(root.getOperand(0));
    expression = root.getOperand(1);
  }
  if (!mask || !mask->isOne()) {
    return nullptr;
  }
  LowBitProof proof{{work}};
  auto truth = proof.evaluate(expression);
  if (!truth || (*truth != 0 && *truth != ~std::uint64_t{0})) {
    return nullptr;
  }
  return llvm::ConstantInt::get(root.getType(), *truth == 0 ? 0 : 1);
}

} // namespace

bool simplifyMbaExpressions(llvm::Function& function) {
  if (function.isDeclaration()) {
    return false;
  }
  llvm::DominatorTree dominators(function);
  llvm::SmallVector<llvm::BinaryOperator*, 64> candidates;
  for (auto& block : function) {
    if (!dominators.isReachableFromEntry(&block)) {
      continue;
    }
    for (auto& instruction : block) {
      auto* binary = llvm::dyn_cast<llvm::BinaryOperator>(&instruction);
      if (binary && binary->getType()->isIntegerTy() &&
          binary->getType()->getIntegerBitWidth() <= max_width) {
        candidates.push_back(binary);
      }
    }
  }
  bool changed = false;
  unsigned work = max_function_work;
  // Definitions first keeps an enclosing constant multiply factored after
  // its MBA operand has become a plain sum/difference. Shared uses stay exact.
  for (auto iterator = candidates.begin(); iterator != candidates.end() && work != 0;
       ++iterator) {
    auto& root = **iterator;
    if (root.use_empty()) {
      continue;
    }
    auto* replacement = lowBitConstant(root, work);
    if (!replacement && (root.getOpcode() == llvm::Instruction::Add ||
                         root.getOpcode() == llvm::Instruction::Sub ||
                         root.getOpcode() == llvm::Instruction::Mul ||
                         root.getOpcode() == llvm::Instruction::Shl)) {
      LinearForm form(root.getType()->getIntegerBitWidth());
      Budget budget{work};
      if (collect(&root, llvm::APInt(form.width, 1), form, budget) &&
          normalize(form, budget) && form.changed) {
        auto* previous = root.getPrevNode();
        llvm::IRBuilder<> builder(&root);
        builder.SetCurrentDebugLocation(root.getDebugLoc());
        replacement = emit(form, builder);
        if (auto* instruction = llvm::dyn_cast<llvm::Instruction>(replacement);
            instruction && instruction != previous && instruction->getNextNode() == &root) {
          instruction->copyMetadata(root);
        }
      }
    }
    if (replacement && replacement != &root) {
      root.replaceAllUsesWith(replacement);
      root.eraseFromParent();
      changed = true;
    }
  }
  return changed;
}

} // namespace mergen::v2
