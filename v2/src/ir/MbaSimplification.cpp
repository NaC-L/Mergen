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
#include <array>
#include <bit>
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
  if (opcode == llvm::Instruction::And && llvm::isa<llvm::ConstantInt>(left)) {
    std::swap(left, right);
  }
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
  if (form.constant.isZero()) {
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

// After collecting a sum the fields need not be adjacent. With a common
// scale, disjoint fields add without carrying and a subset subtracts without
// borrowing. In either case the surviving bits are the XOR of the masks.
void mergeMaskedFields(LinearForm& form, Budget& budget) {
  for (auto& field : form.terms) {
    if (field.coefficient.isZero() || field.atom.opcode != llvm::Instruction::And) {
      continue;
    }
    auto* mask = llvm::dyn_cast<llvm::ConstantInt>(field.atom.right);
    if (!mask) {
      continue;
    }
    for (auto& other : form.terms) {
      if (!budget.step()) {
        return;
      }
      if (&field == &other || other.coefficient.isZero() ||
          other.atom.opcode != llvm::Instruction::And || field.atom.left != other.atom.left) {
        continue;
      }
      const auto* other_mask = llvm::dyn_cast<llvm::ConstantInt>(other.atom.right);
      if (!other_mask) {
        continue;
      }
      const auto& a = mask->getValue();
      const auto& b = other_mask->getValue();
      if (!(field.coefficient == other.coefficient && !a.intersects(b)) &&
          !(field.coefficient == -other.coefficient && b.isSubsetOf(a))) {
        continue;
      }
      form.changed = true;
      other.coefficient.clearAllBits();
      const auto bits = a ^ b;
      if (bits.isZero()) {
        field.coefficient.clearAllBits();
        break;
      }
      if (bits.isAllOnes()) {
        field.atom = atom(field.atom.left);
        break;
      }
      mask = llvm::ConstantInt::get(mask->getContext(), bits);
      field.atom = bitwiseAtom(llvm::Instruction::And, field.atom.left, mask);
    }
  }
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
      mergeMaskedFields(form, budget);
      return true;
    }
  }
  return false;
}

llvm::Value* emit(LinearForm& form, llvm::IRBuilder<>& builder) {
  // Both signature synthesis and arithmetic normalization can leave an offset.
  if (!cancelComplementOffset(form)) {
    return nullptr;
  }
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

constexpr unsigned signature_leaves = 3;
constexpr unsigned signature_size = 1 << signature_leaves;
using Truth = std::uint8_t;

struct BitwiseSignature {
  Budget budget;
  unsigned width;
  llvm::SmallVector<llvm::Value*, signature_leaves> leaves;
  llvm::SmallVector<std::pair<llvm::Value*, Truth>, 16> cache;

  static Truth variable(unsigned index) {
    return std::array<Truth, signature_leaves>{0xaa, 0xcc, 0xf0}[index];
  }

  std::optional<Truth> evaluate(llvm::Value* value) {
    if (!budget.step() || undefined(value) || !value->getType()->isIntegerTy(width)) {
      return std::nullopt;
    }
    for (const auto& [cached, truth] : cache) {
      if (cached == value) {
        return truth;
      }
    }
    const auto* constant = llvm::dyn_cast<llvm::ConstantInt>(value);
    if (constant) {
      if (constant->isZero() || constant->isMinusOne()) {
        return constant->isZero() ? Truth{0} : Truth{0xff};
      }
    } else if (!llvm::isa<llvm::Instruction, llvm::Argument>(value)) {
      return std::nullopt;
    }
    const Atom expression = atom(value);
    if (expression.opcode != 0) {
      const auto left = evaluate(expression.left);
      const auto right = evaluate(expression.right);
      if (!left || !right) {
        return std::nullopt;
      }
      const Truth result = apply(expression.opcode, *left, *right);
      cache.emplace_back(value, result);
      return result;
    }
    if (auto* instruction = llvm::dyn_cast<llvm::Instruction>(value);
        instruction && std::any_of(instruction->op_begin(), instruction->op_end(),
                                   [](const llvm::Use& use) { return undefined(use.get()); })) {
      return std::nullopt;
    }
    for (unsigned i = 0; i < leaves.size(); ++i) {
      if (leaves[i] == value) {
        return variable(i);
      }
      // A nonuniform mask is a symbolic input: an identity valid for either
      // bit holds at every position. Its exact complement uses the same input.
      if (constant) {
        const auto* mask = llvm::dyn_cast<llvm::ConstantInt>(leaves[i]);
        if (mask && mask->getValue() == ~constant->getValue()) {
          return static_cast<Truth>(~variable(i));
        }
      }
    }
    if (leaves.size() == signature_leaves) {
      return std::nullopt;
    }
    leaves.push_back(value);
    return variable(leaves.size() - 1);
  }

  static Truth apply(unsigned opcode, Truth left, Truth right) {
    if (opcode == llvm::Instruction::And) {
      return left & right;
    }
    if (opcode == llvm::Instruction::Or) {
      return left | right;
    }
    return left ^ right;
  }

  std::optional<Truth> evaluate(const Atom& expression) {
    if (expression.original) {
      return evaluate(expression.original);
    }
    const auto left = evaluate(expression.left);
    const auto right = evaluate(expression.right);
    if (!left || !right) {
      return std::nullopt;
    }
    return apply(expression.opcode, *left, *right);
  }
};

// Count only operations known to disappear: a shared instruction may still
// be needed elsewhere. Values reused by the candidate may keep their inputs.
unsigned removable(llvm::Value* value, const LinearForm& retained, Budget& budget,
                   bool root = true) {
  auto* binary = llvm::dyn_cast<llvm::BinaryOperator>(value);
  if (!binary || (!root && !binary->hasOneUse()) ||
      std::any_of(retained.terms.begin(), retained.terms.end(), [&](const Term& term) {
        return term.atom.left == value || term.atom.right == value;
      }) || !budget.step()) {
    return 0;
  }
  return 1 + removable(binary->getOperand(0), retained, budget, false) +
         removable(binary->getOperand(1), retained, budget, false);
}

std::optional<LinearForm> simplifySignature(llvm::BinaryOperator& root,
                                            const LinearForm& original, unsigned& work) {
  BitwiseSignature proof{{work}, original.width};
  std::array<llvm::APInt, signature_size> signature;
  for (auto& coefficient : signature) {
    coefficient = llvm::APInt(original.width, 0);
  }
  for (const auto& term : original.terms) {
    // Also visit canceled atoms: an explicit undef/poison is not a leaf.
    const auto truth = proof.evaluate(term.atom);
    if (!truth) {
      return std::nullopt;
    }
    for (unsigned row = 0; row < signature_size; ++row) {
      if ((*truth >> row) & 1) {
        signature[row] += term.coefficient;
      }
    }
  }
  // A single bitwise operation on two distinct inputs is already minimal.
  if (proof.leaves.size() == 2 && proof.cache.size() == 1 && proof.cache.front().first == &root) {
    return std::nullopt;
  }
  // The all-one word is -1. Subtracting the row-zero coefficient from
  // every row moves the uniform bitwise contribution into the offset.
  const auto offset = original.constant - signature[0];
  const auto zero_row = signature[0];
  for (auto& coefficient : signature) {
    coefficient -= zero_row;
  }
  const unsigned rows = 1u << proof.leaves.size();
  if (std::all_of(signature.begin(), signature.begin() + rows,
                  [](const llvm::APInt& entry) { return entry.isZero(); })) {
    LinearForm result(original.width);
    result.constant = offset;
    return result;
  }

  struct Basis {
    Atom atom;
    Truth truth;
  };
  llvm::SmallVector<Basis, 16> basis;
  for (unsigned i = 0; i < proof.leaves.size(); ++i) {
    auto* leaf = proof.leaves[i];
    basis.push_back({{0, leaf, nullptr, leaf}, BitwiseSignature::variable(i)});
  }
  for (unsigned i = 0; i < proof.leaves.size(); ++i) {
    for (unsigned j = i + 1; j < proof.leaves.size(); ++j) {
      for (const auto opcode : {llvm::Instruction::And, llvm::Instruction::Or,
                                llvm::Instruction::Xor}) {
        basis.push_back({bitwiseAtom(opcode, proof.leaves[i], proof.leaves[j]),
                         BitwiseSignature::apply(opcode, BitwiseSignature::variable(i),
                                                 BitwiseSignature::variable(j))});
      }
    }
  }

  std::optional<LinearForm> best;
  unsigned best_cost = 5; // synthesis only considers short replacements
  const auto matches = [&](const Basis& a, const llvm::APInt& ca, const Basis* b,
                           const llvm::APInt& cb) {
    for (unsigned row = 0; row < rows; ++row) {
      llvm::APInt expected(original.width, 0);
      if ((a.truth >> row) & 1) {
        expected += ca;
      }
      if (b && ((b->truth >> row) & 1)) {
        expected += cb;
      }
      if (expected != signature[row]) {
        return false;
      }
    }
    return true;
  };
  const auto consider = [&](const Basis& a, const llvm::APInt& ca, const Basis* b,
                            const llvm::APInt& cb) {
    const auto one = llvm::APInt(original.width, 1);
    const auto adjusted = [&](const Basis& input, bool inverted) {
      if (!inverted) {
        return input.atom;
      }
      return bitwiseAtom(llvm::Instruction::Xor, input.atom.left,
                         llvm::ConstantInt::get(root.getType(), -one));
    };
    for (unsigned flags = 0; flags < (b ? 4u : 2u); ++flags) {
      const bool invert_a = (flags & 1) != 0;
      const bool invert_b = (flags & 2) != 0;
      if ((invert_a && a.atom.opcode != 0) ||
          (invert_b && b->atom.opcode != 0)) {
        continue;
      }
      LinearForm candidate(original.width);
      candidate.constant = offset;
      if (invert_a) {
        candidate.constant -= ca;
      }
      if (invert_b) {
        candidate.constant -= cb;
      }
      candidate.insert(adjusted(a, invert_a), invert_a ? -ca : ca);
      if (b) {
        candidate.insert(adjusted(*b, invert_b), invert_b ? -cb : cb);
      }
      unsigned cost = b != nullptr;
      bool positive = false;
      for (const auto& term : candidate.terms) {
        cost += (term.atom.opcode != 0) +
                (!term.coefficient.isOne() && !term.coefficient.isAllOnes());
        positive |= !term.coefficient.isAllOnes();
      }
      cost += !positive;
      cost += !candidate.constant.isZero();
      if (cost < best_cost && cost < removable(&root, candidate, proof.budget)) {
        best_cost = cost;
        best = std::move(candidate);
      }
    }
  };
  const llvm::APInt zero(original.width, 0);
  for (unsigned first = 0; first < basis.size(); ++first) {
    if (!proof.budget.step()) {
      return best;
    }
    const auto& a = basis[first];
    unsigned a_row = 0;
    while (((a.truth >> a_row) & 1) == 0) {
      ++a_row;
    }
    if (matches(a, signature[a_row], nullptr, zero)) {
      consider(a, signature[a_row], nullptr, zero);
      if (best_cost <= 1) {
        return best;
      }
    }
    for (unsigned second = first + 1; second < basis.size(); ++second) {
      if (best_cost <= 1 || !proof.budget.step()) {
        return best;
      }
      const auto& b = basis[second];
      const unsigned only_a = a.truth & ~b.truth;
      const unsigned only_b = b.truth & ~a.truth;
      const unsigned both = a.truth & b.truth;
      llvm::APInt ca(original.width, 0);
      llvm::APInt cb(original.width, 0);
      if (only_a) {
        ca = signature[std::countr_zero(only_a)];
      }
      if (only_b) {
        cb = signature[std::countr_zero(only_b)];
      }
      if (!only_a) {
        ca = signature[std::countr_zero(both)] - cb;
      } else if (!only_b) {
        cb = signature[std::countr_zero(both)] - ca;
      }
      if (!ca.isZero() && !cb.isZero() && matches(a, ca, &b, cb)) {
        consider(a, ca, &b, cb);
      }
    }
  }
  return best;
}

std::optional<std::pair<llvm::Value*, llvm::Value*>>
simplifyProducts(const LinearForm& form, unsigned& work) {
  if (!form.constant.isZero()) {
    return std::nullopt;
  }
  BitwiseSignature proof{{work}, form.width};
  struct Product {
    Truth left;
    Truth right;
    const llvm::APInt* coefficient;
  };
  llvm::SmallVector<Product, 8> products;
  for (const auto& term : form.terms) {
    auto* mul = llvm::dyn_cast_or_null<llvm::BinaryOperator>(term.atom.original);
    if (!mul || mul->getOpcode() != llvm::Instruction::Mul) {
      return std::nullopt;
    }
    const auto left = proof.evaluate(mul->getOperand(0));
    const auto right = proof.evaluate(mul->getOperand(1));
    if (!left || !right) {
      return std::nullopt;
    }
    if (!term.coefficient.isZero()) {
      products.push_back({*left, *right, &term.coefficient});
    }
  }
  if (products.size() < 2) {
    return std::nullopt;
  }
  // Each truth-table row identifies a word mask containing all positions
  // with that assignment. A bitwise atom sums its disjoint row masks.
  // Compare the coefficients of their *formal products*, not their values
  // on all-zero/all-one word assignments (which miss mixed-row products).
  const auto monomial = [](Truth a, Truth b, unsigned p, unsigned q) {
    const auto bit = [](Truth truth, unsigned row) { return (truth >> row) & 1; };
    return bit(a, p) * bit(b, q) + (p != q ? bit(a, q) * bit(b, p) : 0);
  };
  std::array<std::array<llvm::APInt, signature_size>, signature_size> coefficients;
  const unsigned rows = 1u << proof.leaves.size();
  for (unsigned p = 0; p < rows; ++p) {
    for (unsigned q = p; q < rows; ++q) {
      auto& coefficient = coefficients[p][q];
      coefficient = llvm::APInt(form.width, 0);
      for (const auto& product : products) {
        if (!proof.budget.step()) {
          return std::nullopt;
        }
        coefficient += *product.coefficient * monomial(product.left, product.right, p, q);
      }
    }
  }
  for (unsigned i = 0; i < proof.leaves.size(); ++i) {
    for (unsigned j = i; j < proof.leaves.size(); ++j) {
      bool same = true;
      for (unsigned p = 0; p < rows && same; ++p) {
        for (unsigned q = p; q < rows && same; ++q) {
          if (!proof.budget.step()) {
            return std::nullopt;
          }
          same = coefficients[p][q] ==
                 monomial(BitwiseSignature::variable(i), BitwiseSignature::variable(j), p, q);
        }
      }
      if (same) {
        return std::pair{proof.leaves[i], proof.leaves[j]};
      }
    }
  }
  return std::nullopt;
}

struct ResidueProof {
  using Residues = std::array<std::uint8_t, 64>; // at most two leaves modulo eight
  Budget budget;
  unsigned bits;
  llvm::SmallVector<llvm::Value*, 2> leaves;
  llvm::SmallVector<std::pair<llvm::Value*, Residues>, 16> cache;

  std::optional<Residues> evaluate(llvm::Value* value) {
    if (!budget.step() || undefined(value) || !value->getType()->isIntegerTy()) {
      return std::nullopt;
    }
    const unsigned modulus = 1u << bits;
    Residues result;
    if (auto* constant = llvm::dyn_cast<llvm::ConstantInt>(value)) {
      result.fill(static_cast<std::uint8_t>(constant->getValue().getLoBits(bits).getZExtValue()));
      return result;
    }
    if (!llvm::isa<llvm::Instruction, llvm::Argument>(value)) {
      return std::nullopt;
    }
    for (const auto& [cached, residues] : cache) {
      if (cached == value) {
        return residues;
      }
    }
    if (auto* cast = llvm::dyn_cast<llvm::CastInst>(value);
        cast && (cast->getOpcode() == llvm::Instruction::Trunc ||
                 cast->getOpcode() == llvm::Instruction::ZExt ||
                 cast->getOpcode() == llvm::Instruction::SExt) &&
        cast->getSrcTy()->isIntegerTy() &&
        cast->getSrcTy()->getIntegerBitWidth() >= bits) {
      return evaluate(cast->getOperand(0));
    }
    if (auto* binary = llvm::dyn_cast<llvm::BinaryOperator>(value)) {
      const auto opcode = binary->getOpcode();
      if (undefined(binary->getOperand(0)) || undefined(binary->getOperand(1))) {
        return std::nullopt;
      }
      if (opcode == llvm::Instruction::Add || opcode == llvm::Instruction::Sub ||
          opcode == llvm::Instruction::Mul || opcode == llvm::Instruction::Shl) {
        auto* shift = opcode == llvm::Instruction::Shl
                          ? llvm::dyn_cast<llvm::ConstantInt>(binary->getOperand(1))
                          : nullptr;
        if (opcode != llvm::Instruction::Shl ||
            (shift && shift->getValue().ult(value->getType()->getIntegerBitWidth()))) {
          const auto left = evaluate(binary->getOperand(0));
          const auto right = evaluate(binary->getOperand(1));
          if (!left || !right) {
            return std::nullopt;
          }
          for (unsigned row = 0; row < modulus * modulus; ++row) {
            const unsigned a = (*left)[row];
            const unsigned b = (*right)[row];
            const unsigned residue = opcode == llvm::Instruction::Add ? a + b
                                    : opcode == llvm::Instruction::Sub ? a - b
                                    : opcode == llvm::Instruction::Mul ? a * b
                                    : shift->getValue().ult(bits) ? a << b : 0;
            result[row] = static_cast<std::uint8_t>(residue & (modulus - 1));
          }
          cache.emplace_back(value, result);
          return result;
        }
      }
    }
    const auto found = std::find(leaves.begin(), leaves.end(), value);
    const auto index = static_cast<unsigned>(found - leaves.begin());
    if (found == leaves.end()) {
      if (leaves.size() == 2) {
        return std::nullopt;
      }
      leaves.push_back(value);
    }
    for (unsigned row = 0; row < modulus * modulus; ++row) {
      result[row] = static_cast<std::uint8_t>((row >> (index * bits)) & (modulus - 1));
    }
    return result;
  }
};

llvm::Value* residueConstant(llvm::ICmpInst& root, unsigned& work) {
  auto* type = llvm::dyn_cast<llvm::IntegerType>(root.getOperand(0)->getType());
  if (!root.isEquality() || !type || type->getBitWidth() < 3) {
    return nullptr;
  }
  ResidueProof proof{{work}, 3};
  const auto left = proof.evaluate(root.getOperand(0));
  const auto right = proof.evaluate(root.getOperand(1));
  if (!left || !right) {
    return nullptr;
  }
  const unsigned rows = 1u << (proof.bits * proof.leaves.size());
  for (unsigned row = 0; row < rows; ++row) {
    if ((*left)[row] == (*right)[row]) {
      return nullptr;
    }
  }
  // Equality at the full width would imply equality modulo eight.
  return llvm::ConstantInt::get(root.getType(), root.getPredicate() == llvm::CmpInst::ICMP_NE);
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
  llvm::SmallVector<llvm::Instruction*, 64> candidates;
  for (auto& block : function) {
    if (!dominators.isReachableFromEntry(&block)) {
      continue;
    }
    for (auto& instruction : block) {
      auto* binary = llvm::dyn_cast<llvm::BinaryOperator>(&instruction);
      if (binary && binary->getType()->isIntegerTy() &&
          binary->getType()->getIntegerBitWidth() <= max_width) {
        candidates.push_back(binary);
      } else if (auto* compare = llvm::dyn_cast<llvm::ICmpInst>(&instruction);
                 compare && compare->isEquality()) {
        candidates.push_back(compare);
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
    llvm::Value* replacement = nullptr;
    if (auto* compare = llvm::dyn_cast<llvm::ICmpInst>(&root)) {
      replacement = residueConstant(*compare, work);
    } else {
      auto& binary = llvm::cast<llvm::BinaryOperator>(root);
      replacement = lowBitConstant(binary, work);
      const auto opcode = binary.getOpcode();
      const bool sum = opcode == llvm::Instruction::Add || opcode == llvm::Instruction::Sub;
      const bool bitwise = opcode == llvm::Instruction::And || opcode == llvm::Instruction::Or ||
                           opcode == llvm::Instruction::Xor;
      if (!replacement && (sum || bitwise || opcode == llvm::Instruction::Mul ||
                           opcode == llvm::Instruction::Shl)) {
        LinearForm form(root.getType()->getIntegerBitWidth());
        Budget budget{work};
        if (collect(&root, llvm::APInt(form.width, 1), form, budget)) {
          auto* previous = root.getPrevNode();
          llvm::IRBuilder<> builder(&root);
          builder.SetCurrentDebugLocation(root.getDebugLoc());
          if (sum || bitwise) {
            if (auto simpler = simplifySignature(binary, form, work)) {
              replacement = emit(*simpler, builder);
            } else if (sum) {
              if (const auto product = simplifyProducts(form, work)) {
                replacement = builder.CreateMul(product->first, product->second, "mba.product");
              }
            }
          }
          if (!replacement && !bitwise && normalize(form, budget) && form.changed) {
            replacement = emit(form, builder);
          }
          if (auto* instruction = llvm::dyn_cast_or_null<llvm::Instruction>(replacement);
              instruction && instruction != previous && instruction->getNextNode() == &root) {
            instruction->copyMetadata(root);
          }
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
