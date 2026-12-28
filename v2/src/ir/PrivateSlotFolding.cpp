#include "PrivateSlotFolding.hpp"

#include <llvm/ADT/APInt.h>
#include <llvm/ADT/ArrayRef.h>
#include <llvm/ADT/BitVector.h>
#include <llvm/ADT/DenseMap.h>
#include <llvm/ADT/MapVector.h>
#include <llvm/ADT/PostOrderIterator.h>
#include <llvm/ADT/SetVector.h>
#include <llvm/ADT/SmallPtrSet.h>
#include <llvm/ADT/STLFunctionalExtras.h>
#include <llvm/ADT/SmallVector.h>
#include <llvm/Analysis/ConstantFolding.h>
#include <llvm/Analysis/LoopInfo.h>
#include <llvm/Analysis/ValueTracking.h>
#include <llvm/IR/CFG.h>
#include <llvm/IR/ConstantRange.h>
#include <llvm/IR/Dominators.h>
#include <llvm/IR/Function.h>
#include <llvm/IR/IRBuilder.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/IntrinsicInst.h>
#include <llvm/IR/Module.h>
#include <llvm/IR/PatternMatch.h>
#include <llvm/IR/ValueHandle.h>
#include <llvm/Passes/PassBuilder.h>
#include <llvm/Support/KnownBits.h>
#include <llvm/Transforms/InstCombine/InstCombine.h>
#include <llvm/Transforms/Scalar/EarlyCSE.h>
#include <llvm/Transforms/Scalar/GVN.h>
#include <llvm/Transforms/Scalar/SROA.h>
#include <llvm/Transforms/Scalar/SimplifyCFG.h>
#include <llvm/Transforms/Utils/Cloning.h>
#include <llvm/Transforms/Utils/Local.h>
#include <llvm/Transforms/Utils/LowerSwitch.h>

#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <tuple>
#include <utility>
#include <vector>

namespace mergen::v2 {
namespace {

using namespace llvm;
using PatternMatch::m_Zero;
using PatternMatch::match;
using Path = unsigned;
constexpr Path never = 0;
constexpr Path always = 1;

// A reduced ordered decision diagram shares reconverging paths without
// enumerating all histories. Unproved comparisons are independent atoms.
class Paths {
public:
  Path atom() {
    if (atoms_ == 16384) {
      failed = true;
      return never;
    }
    return node(++atoms_, never, always);
  }

  Path negate(Path path) {
    if (path <= always) {
      return path ^ 1;
    }
    if (const auto found = negations_.find(path); found != negations_.end()) {
      return found->second;
    }
    const auto [atom, no, yes] = nodes_[path];
    const Path result = node(atom, negate(no), negate(yes));
    negations_[path] = result;
    return result;
  }

  Path both(Path left, Path right) { return combine(left, right, false); }
  Path either(Path left, Path right) { return combine(left, right, true); }
  Path without(Path left, Path right) { return both(left, negate(right)); }
  // The number of the newest atom.
  unsigned atoms() const { return atoms_; }
  // Where `path` holds for some outcome of the atoms that `dropped` names.
  Path forget(Path path, function_ref<bool(unsigned)> dropped, DenseMap<Path, Path>& known) {
    if (path <= always || failed) {
      return path;
    }
    if (const auto found = known.find(path); found != known.end()) {
      return found->second;
    }
    const auto [atom, no, yes] = nodes_[path];
    const Path low = forget(no, dropped, known);
    const Path high = forget(yes, dropped, known);
    const Path result = dropped(atom) ? either(low, high) : node(atom, low, high);
    known[path] = result;
    return result;
  }
  bool failed = false;

private:
  using Node = std::tuple<unsigned, Path, Path>;
  static constexpr std::size_t max_nodes = 4'000'000;
  static constexpr std::size_t max_applications = 16'000'000;

  Path node(unsigned atom, Path no, Path yes) {
    if (no == yes) {
      return no;
    }
    if (nodes_.size() == max_nodes) {
      failed = true;
      return never;
    }
    const auto [found, inserted] = unique_.try_emplace({atom, no, yes}, nodes_.size());
    if (inserted) {
      nodes_.emplace_back(atom, no, yes);
    }
    return found->second;
  }

  Path combine(Path left, Path right, bool disjunction) {
    if (left > right) {
      std::swap(left, right);
    }
    if (left == right) {
      return left;
    }
    if (left <= always) {
      return left == static_cast<Path>(!disjunction) ? right : left;
    }
    const auto key = std::tuple{left, right, disjunction};
    if (const auto found = applications_.find(key); found != applications_.end()) {
      return found->second;
    }
    if (failed || applications_.size() == max_applications) {
      failed = true;
      return never;
    }
    const auto [a, lo, hi] = nodes_[left];
    const auto [b, low, high] = nodes_[right];
    // A recent branch usually gates an already shared older history.
    const unsigned atom = std::max(a, b);
    const Path no = combine(a == atom ? lo : left, b == atom ? low : right, disjunction);
    const Path yes = combine(a == atom ? hi : left, b == atom ? high : right, disjunction);
    if (applications_.size() >= max_applications) {
      failed = true;
      return never;
    }
    const Path result = node(atom, no, yes);
    applications_.emplace(key, result);
    return result;
  }

  unsigned atoms_ = 0;
  std::vector<Node> nodes_{2};
  std::map<Node, Path> unique_;
  DenseMap<Path, Path> negations_;
  std::map<std::tuple<Path, Path, bool>, Path> applications_;
};

template <typename T> struct Choice {
  T value;
  Path path;
};

template <typename T> using Choices = std::vector<Choice<T>>;

struct Rotation {
  Value* input;
  unsigned left;
};

std::optional<Rotation> rotation(Value* value) {
  auto* const op = dyn_cast<IntrinsicInst>(value);
  if (op == nullptr || !op->getType()->isIntegerTy() ||
      (op->getIntrinsicID() != Intrinsic::fshl && op->getIntrinsicID() != Intrinsic::fshr) ||
      op->getArgOperand(0) != op->getArgOperand(1)) {
    return std::nullopt;
  }
  const auto* const amount = dyn_cast<ConstantInt>(op->getArgOperand(2));
  if (amount == nullptr || amount->getBitWidth() > 64) {
    return std::nullopt;
  }
  const unsigned bits = amount->getBitWidth();
  const unsigned shift = static_cast<unsigned>(amount->getZExtValue() % bits);
  return Rotation{op->getArgOperand(0),
                  op->getIntrinsicID() == Intrinsic::fshl ? shift : (bits - shift) % bits};
}

struct Key {
  Value* base;
  unsigned zero_extended_from;
  std::uint64_t scale;
};

// The actual multiplier and source width are part of the equality proof.
Key keyShape(Value* value, bool negative) {
  const unsigned bits = value->getType()->getIntegerBitWidth();
  APInt scale(bits, 1);
  if (auto* const op = dyn_cast<BinaryOperator>(value); op && op->getOpcode() == Instruction::Mul) {
    for (unsigned i : {0u, 1u}) {
      if (const auto* constant = dyn_cast<ConstantInt>(op->getOperand(i))) {
        scale = constant->getValue();
        value = op->getOperand(1 - i);
        break;
      }
    }
  } else if (op && (op->getOpcode() == Instruction::Add ||
                    (isa<PossiblyDisjointInst>(op) && cast<PossiblyDisjointInst>(op)->isDisjoint()))) {
    // InstCombine writes some multiples as x + (x << n).
    for (unsigned i : {0u, 1u}) {
      const auto* const shift = dyn_cast<BinaryOperator>(op->getOperand(i));
      const auto* const amount = shift && shift->getOpcode() == Instruction::Shl &&
                                         shift->getOperand(0) == op->getOperand(1 - i)
                                     ? dyn_cast<ConstantInt>(shift->getOperand(1))
                                     : nullptr;
      if (amount && amount->getValue().ult(bits)) {
        scale += APInt::getOneBitSet(bits, static_cast<unsigned>(amount->getZExtValue()));
        value = op->getOperand(1 - i);
        break;
      }
    }
  }
  if (negative) {
    scale.negate();
  }
  if (auto* const extend = dyn_cast<ZExtInst>(value)) {
    value = extend->getOperand(0);
  }
  return {value, value->getType()->getIntegerBitWidth(), scale.getZExtValue()};
}

// A zero-extended value as the low bits of another one. The same low bits can be
// written as a truncation, a mask, or both.
std::pair<Value*, unsigned> lowBits(Value* value) {
  unsigned bits = value->getType()->getIntegerBitWidth();
  while (auto* const op = dyn_cast<Instruction>(value)) {
    if (isa<TruncInst, ZExtInst>(op) && op->getOperand(0)->getType()->isIntegerTy()) {
      bits = std::min(bits, op->getOperand(0)->getType()->getIntegerBitWidth());
    } else {
      const auto* const mask = op->getOpcode() == Instruction::And
                                   ? dyn_cast<ConstantInt>(op->getOperand(1))
                                   : nullptr;
      if (mask == nullptr || !mask->getValue().isMask()) {
        break;
      }
      bits = std::min(bits, mask->getValue().countr_one());
    }
    value = op->getOperand(0);
  }
  return {value, bits};
}

// A key is added or XORed, and the result is rotated or not. Subtracting is
// adding a negative multiple.
struct Encoding {
  Value* plain;
  Key key;
  bool xors;
  bool rotates;
  unsigned left;
  bool zero = false; // Adding a key to zero and XORing it are the same.
};

std::optional<Encoding> encode(Value* expression, unsigned plain_operand) {
  const auto rotate = rotation(expression);
  auto* const op = dyn_cast<BinaryOperator>(rotate ? rotate->input : expression);
  const bool xors = op != nullptr && op->getOpcode() == Instruction::Xor;
  const bool subtracts =
      op != nullptr && op->getOpcode() == Instruction::Sub && plain_operand == 0;
  if (!xors && !subtracts && (op == nullptr || op->getOpcode() != Instruction::Add)) {
    if (!rotate || plain_operand != 0) {
      return std::nullopt;
    }
    // LLVM drops an operation with zero, so a rotated key alone encodes that.
    return Encoding{ConstantInt::get(expression->getType(), 0), keyShape(rotate->input, false),
                    true, true, rotate->left, true};
  }
  Value* const plain = op->getOperand(plain_operand);
  return Encoding{plain, keyShape(op->getOperand(1 - plain_operand), subtracts), xors,
                  rotate.has_value(), rotate ? rotate->left : 0, match(plain, m_Zero())};
}

struct Inverse {
  Value* data; // A load, a choice between loads, or an encoded value.
  Key key;     // Of the encoding that this undoes.
  bool xors;
  bool rotates;
  unsigned left;
};

bool isMergedRead(const Value* value) {
  return isa<PHINode, SelectInst>(value) &&
         any_of(cast<Instruction>(value)->operands(),
                [](const Use& arm) { return isa<LoadInst>(arm); });
}

// The values that encryptions store. LLVM can forward one past its slot.
using Encoded = SmallPtrSet<const Value*, 32>;

// Whether a value can be encoded data. A key can be a choice too, so callers
// try the likelier kinds first.
bool isData(const Value* value, unsigned kind, const Encoded& encoded) {
  return kind == 0 ? isa<LoadInst>(value) : kind == 1 ? isMergedRead(value) : encoded.contains(value);
}

bool isData(const Value* value, const Encoded& encoded) {
  return isa<LoadInst>(value) || isMergedRead(value) || encoded.contains(value);
}

std::optional<Inverse> decode(Value* expression, const Encoded& encoded) {
  auto* const op = dyn_cast<BinaryOperator>(expression);
  if (op == nullptr) {
    return std::nullopt;
  }
  const bool xors = op->getOpcode() == Instruction::Xor;
  const bool adds = op->getOpcode() == Instruction::Add;
  for (const unsigned kind : {0u, 1u, 2u}) {
    for (const bool rotates : {true, false}) {
      for (unsigned i : {0u, 1u}) {
        if (!xors && !adds && (op->getOpcode() != Instruction::Sub || i != 0)) {
          continue;
        }
        Value* const data = op->getOperand(i);
        const auto rotate = rotates ? rotation(data) : Rotation{data, 0};
        if (rotate && isData(rotate->input, kind, encoded)) {
          return Inverse{rotate->input, keyShape(op->getOperand(1 - i), adds), xors, rotates,
                         rotate->left};
        }
      }
    }
  }
  return std::nullopt;
}

// An operation that decodes data given by an arm of its operand i.
std::optional<Inverse> decodeArm(const BinaryOperator& op, unsigned i, Value* arm, const Key& key,
                                 const Encoded& encoded) {
  const bool xors = op.getOpcode() == Instruction::Xor;
  if (!xors && op.getOpcode() != Instruction::Add &&
      (op.getOpcode() != Instruction::Sub || i != 0)) {
    return std::nullopt;
  }
  const auto rotate = rotation(arm);
  Value* const data = rotate ? rotate->input : arm;
  if (!isData(data, encoded)) {
    return std::nullopt;
  }
  return Inverse{data, key, xors, rotate.has_value(), rotate ? rotate->left : 0};
}

// x + key == key only tests whether x is zero, and so does x ^ key == key.
std::optional<Inverse> decodeZeroTest(Instruction& expression, const Encoded& encoded) {
  auto* const cmp = dyn_cast<ICmpInst>(&expression);
  if (cmp == nullptr || !cmp->isEquality() || !cmp->getOperand(0)->getType()->isIntegerTy()) {
    return std::nullopt;
  }
  for (const unsigned kind : {0u, 1u, 2u}) {
    for (unsigned i : {0u, 1u}) {
      if (isData(cmp->getOperand(i), kind, encoded)) {
        return Inverse{cmp->getOperand(i), keyShape(cmp->getOperand(1 - i), false), false, false, 0};
      }
    }
  }
  return std::nullopt;
}

// An operation that decodes only the low bits of data, given by its operand i or
// by an arm of that. They depend on no higher bits of the data or the key.
std::optional<Inverse> decodeLowBits(const BinaryOperator& op, unsigned i, Value* low,
                                     const Encoded& encoded) {
  Value* const key = op.getOperand(1 - i);
  auto* const trunc = dyn_cast<TruncInst>(low);
  if (trunc == nullptr || !trunc->getSrcTy()->isIntegerTy()) {
    return std::nullopt;
  }
  const unsigned bits = trunc->getSrcTy()->getIntegerBitWidth();
  if (bits > 64) {
    return std::nullopt;
  }
  const bool xors = op.getOpcode() == Instruction::Xor;
  const bool adds = op.getOpcode() == Instruction::Add;
  if (!xors && !adds && (op.getOpcode() != Instruction::Sub || i != 0)) {
    return std::nullopt;
  }
  auto* const input = trunc->getOperand(0);
  if (const auto rotate = rotation(input); rotate && isData(rotate->input, encoded)) {
    return Inverse{rotate->input, keyShape(key, adds), xors, true, rotate->left};
  }
  if (auto* const shift = dyn_cast<BinaryOperator>(input);
      shift && shift->getOpcode() == Instruction::LShr) {
    Value* const data = shift->getOperand(0);
    const auto* const amount = dyn_cast<ConstantInt>(shift->getOperand(1));
    if (isData(data, encoded) && amount &&
        amount->getZExtValue() <= bits - trunc->getDestTy()->getIntegerBitWidth()) {
      return Inverse{data, keyShape(key, adds), xors, true,
                     (bits - static_cast<unsigned>(amount->getZExtValue())) % bits};
    }
  }
  return isData(input, encoded) ? std::optional(Inverse{input, keyShape(key, adds), xors, false, 0})
                                : std::nullopt;
}

// InstCombine can move truncation across an inverse, and replace a truncated
// right rotation by a logical shift when none of the wrapped bits are read.
std::optional<Inverse> decodeProjection(Instruction& expression, const Encoded& encoded) {
  if (auto* const trunc = dyn_cast<TruncInst>(&expression)) {
    if (trunc->getSrcTy()->isIntegerTy() && trunc->getSrcTy()->getIntegerBitWidth() <= 64) {
      return decode(trunc->getOperand(0), encoded);
    }
  }
  auto* const op = dyn_cast<BinaryOperator>(&expression);
  if (op == nullptr) {
    return std::nullopt;
  }
  for (unsigned i : {0u, 1u}) {
    if (const auto inverse = decodeLowBits(*op, i, op->getOperand(i), encoded)) {
      return inverse;
    }
  }
  return std::nullopt;
}

// Proves which reads of a private array only undo an encoding, and gives the
// array a second copy that holds the plain values. The original keeps every
// access, so a read without a proof still sees what it always saw. Accesses that
// no result depends on are erased, which can leave the original without any.
//
// Loops are cut at their back edges, so the proof is about one arbitrary pass and
// a value still has one instance. What a slot holds when a pass starts is one of
// the encodings carried into the header, and a decoding has to undo all that are
// possible there.
class SlotProof {
public:
  SlotProof(Function& function, AllocaInst& allocation)
      : function_(function), allocation_(allocation), layout_(function.getParent()->getDataLayout()) {}

  // Later rounds only have to erase what the first one left without a use.
  bool run(bool first);

private:
  struct Origin {
    unsigned source; // In sources_.
    std::uint64_t offset;
    bool operator==(const Origin&) const = default;
  };
  // What wrote encoded bytes: a store of this pass, or something before it.
  struct Source {
    StoreInst* store;
    std::uint64_t bytes;
    Choices<Encoding> encodings; // Only without a store. All of them hold.
  };
  // What a slot can hold when a pass of a loop starts.
  struct Carried {
    std::uint64_t offset;
    std::uint64_t bytes;
    bool plain;                  // Not encoded, or by nothing that is tracked.
    std::vector<Encoding> keys;  // Ways to describe the encoding; none if unknown.
    Path possible;               // In terms of what is the same on every pass.
    Path chosen;                 // Tells it apart from others that are possible.
    unsigned source;
  };
  struct Read {
    Choices<Origin> origins;
    Path encrypted = never;
  };
  // An expression that decodes `data`, and the value it yields if only one can.
  struct Observation {
    Instruction* expression;
    Value* plain;
    Value* data; // Null when the decoded arms read different data.
    bool zero_test;
    Path proven; // Where the expression is known to yield that.
  };

  template <typename T> void add(Choices<T>& choices, T value, Path path) {
    if (path == never || paths_.failed) {
      return;
    }
    if (const auto found = std::find_if(choices.begin(), choices.end(),
                                       [&](const auto& i) { return i.value == value; });
        found != choices.end()) {
      found->path = paths_.either(found->path, path);
    } else if (choices.size() == 256) {
      paths_.failed = true;
    } else {
      choices.push_back({value, path});
    }
  }

  Path edge(const BasicBlock* from, const BasicBlock* to) const {
    return edges_.lookup(from).first == to ? edges_.lookup(from).second
                                         : other_edges_.lookup(from).second;
  }
  const Choices<Value*>& values(Value* value, unsigned depth = 0);
  Path condition(Value* value, unsigned depth = 0);
  Value* representative(Value* value);
  Path bitSet(Value* value, unsigned bit, unsigned depth = 0);
  Path equal(Value* left, Value* right);
  Path compare(ICmpInst& cmp, Value* left, Value* right);
  Choices<APInt> constants(Value* value, unsigned depth);
  Choices<std::uint64_t> offsets(Value* pointer, unsigned depth = 0,
                                 const AllocaInst* array = nullptr);
  bool collectAccesses(AllocaInst& array, SmallPtrSetImpl<Instruction*>& accesses);
  void trackOtherArrays();
  void collectSplitEncodings();
  bool analyze(Instruction& instruction, Choices<Origin>& memory, Path reach);
  Path makeAtom(Value* left, Value* right = nullptr);
  static bool isInvariant(Value* value, const Loop& loop, unsigned depth = 0);
  bool isHeaderPhi(const Value* value) const {
    const auto* const phi = dyn_cast<PHINode>(value);
    return phi != nullptr && loops_.isLoopHeader(phi->getParent());
  }
  const Choices<Encoding>& encodingsOf(const Origin& origin) const {
    const Source& source = sources_[origin.source];
    return source.store ? encodings_.find(source.store)->second : source.encodings;
  }
  bool carry(BasicBlock* from, BasicBlock* header, const Choices<Origin>& memory);
  bool enterPass(BasicBlock* header, Choices<Origin>& memory, Path reach);
  bool analyzeBlocks(ArrayRef<BasicBlock*> order, bool& changed);
  bool foldInverse(StoreInst& store, const Choices<Value*>& arms,
                   const Choices<std::uint64_t>& offsets, Choices<Origin>& memory, Path reach);
  Choices<Inverse> inverses(Value* value);
  Choices<Key> keyChoices(Value* value, bool negative);
  void observeInverse(Instruction& instruction);
  Path matchInverse(const Inverse& inverse, const Encoding& encoding, unsigned result_bits);
  Path usedOn(const Use& use, bool by_inverses, unsigned depth = 0);
  void copyPlainValues();
  Value* plainPointer(Value* pointer);
  Value* plainValue(Value* value);
  void eraseUnobserved(ArrayRef<BasicBlock*> order);
  void removeImpossibleEdges();
  Value* encryption(StoreInst& store, const Choices<Value*>& arms);
  Path sameKey(const Key& left, const Key& right, unsigned bits);
  std::uint64_t width(Instruction* access) const {
    return layout_.getTypeStoreSize(getLoadStoreType(access)).getFixedValue();
  }
  static bool overlaps(std::uint64_t a, std::uint64_t n, std::uint64_t b, std::uint64_t m) {
    return a < b + m && b < a + n;
  }
  bool budget(unsigned depth = 0) {
    if (depth > 128 || work_ == 2'000'000) {
      paths_.failed = true;
    } else {
      ++work_;
    }
    return !paths_.failed;
  }

  Function& function_;
  AllocaInst& allocation_;
  const DataLayout& layout_;
  std::uint64_t size_ = 0;
  unsigned work_ = 0;
  Paths paths_;
  static constexpr std::uint64_t max_size = 131072;
  SmallPtrSet<Instruction*, 32> accesses_;
  DenseMap<Instruction*, unsigned> others_; // Accesses to other arrays, numbered from 2.
  std::vector<std::uint64_t> sizes_;        // Of all arrays, by number.
  DenseMap<const BasicBlock*, std::pair<const BasicBlock*, Path>> edges_, other_edges_;
  DenseMap<Value*, Choices<Value*>> alternatives_;
  DenseMap<Value*, Path> conditions_;
  DenseMap<Value*, unsigned> numbers_;
  std::map<std::tuple<unsigned, Type*, Value*, Value*>, Value*> operations_;
  DenseMap<std::pair<unsigned, unsigned>, Path> equalities_;
  DenseMap<std::pair<Value*, unsigned>, Path> bits_;
  std::map<std::pair<BasicBlock*, std::vector<Path>>, Path> merged_bits_;
  DenseMap<BasicBlock*, Choices<Origin>> memories_;
  DenseMap<BasicBlock*, Path> reached_;
  DominatorTree dominators_;
  LoopInfo loops_;
  std::vector<std::pair<Value*, Value*>> atom_values_{{nullptr, nullptr}}; // From one.
  std::vector<Source> sources_;
  DenseMap<StoreInst*, unsigned> store_sources_;
  DenseMap<BasicBlock*, std::vector<Carried>> carried_;
  DenseMap<StoreInst*, Choices<Encoding>> encodings_;
  DenseMap<StoreInst*, Encoding> split_encodings_;
  Encoded encoded_;
  DenseMap<LoadInst*, Read> reads_;
  DenseMap<Instruction*, Choices<std::uint64_t>> addresses_;
  // What encryptions encode. Null for an inverse, whose plain value is there.
  DenseMap<StoreInst*, Value*> plain_stores_;
  std::vector<Instruction*> ordered_; // The accesses that execution can get to.
  std::vector<Observation> observations_;
  AllocaInst* copy_ = nullptr;
  DenseMap<Value*, Value*> plain_pointers_, plain_values_;
  DenseMap<Instruction*, Instruction*> copied_; // From the plain copy's accesses.
};

const Choices<Value*>& SlotProof::values(Value* value, unsigned depth) {
  if (const auto found = alternatives_.find(value); found != alternatives_.end()) {
    return found->second;
  }
  Choices<Value*> result;
  if (budget(depth)) {
    if (auto* const phi = dyn_cast<PHINode>(value); phi && !isHeaderPhi(phi)) {
      for (unsigned i = 0; i < phi->getNumIncomingValues(); ++i) {
        const Path incoming = edge(phi->getIncomingBlock(i), phi->getParent());
        if (incoming != never) {
          for (const auto& arm : values(phi->getIncomingValue(i), depth + 1)) {
            add(result, arm.value, paths_.both(incoming, arm.path));
          }
        }
      }
    } else if (auto* const select = dyn_cast<SelectInst>(value)) {
      const Path yes = condition(select->getCondition(), depth + 1);
      const Path no = paths_.negate(yes);
      for (const auto& arm : values(select->getTrueValue(), depth + 1)) {
        add(result, arm.value, paths_.both(yes, arm.path));
      }
      for (const auto& arm : values(select->getFalseValue(), depth + 1)) {
        add(result, arm.value, paths_.both(no, arm.path));
      }
    } else if (auto* const cast = dyn_cast<CastInst>(value);
               cast && isa<ZExtInst, SExtInst, TruncInst>(cast)) {
      if (cast->getSrcTy()->isIntegerTy(1)) {
        const Path yes = condition(cast->getOperand(0), depth + 1);
        auto* const type = cast->getDestTy();
        add<Value*>(result, ConstantInt::get(type, 0), paths_.negate(yes));
        add<Value*>(result, isa<SExtInst>(cast) ? ConstantInt::getAllOnesValue(type)
                                               : ConstantInt::get(type, 1), yes);
      } else {
        for (const auto& arm : values(cast->getOperand(0), depth + 1)) {
          if (const auto* constant = dyn_cast<ConstantInt>(arm.value)) {
            const unsigned bits = cast->getType()->getIntegerBitWidth();
            const APInt x = isa<SExtInst>(cast) ? constant->getValue().sextOrTrunc(bits)
                                              : constant->getValue().zextOrTrunc(bits);
            add<Value*>(result, ConstantInt::get(cast->getContext(), x), arm.path);
          } else {
            add(result, value, arm.path);
          }
        }
      }
    } else if (isa<UndefValue>(value)) {
      // Each use may see another value, so it cannot stand for one in a proof.
      paths_.failed = true;
    } else {
      add(result, value, always);
    }
  }
  return alternatives_.try_emplace(value, std::move(result)).first->second;
}

// One of the operations that compute the same from the same operands. Blocks
// that do not dominate each other can each have their own.
Value* SlotProof::representative(Value* value) {
  auto* const op = dyn_cast<Instruction>(value);
  if (op == nullptr || !isa<BinaryOperator, CastInst>(op)) {
    return value;
  }
  Value* const second = op->getNumOperands() > 1 ? op->getOperand(1) : nullptr;
  return operations_
      .try_emplace({op->getOpcode(), op->getType(), op->getOperand(0), second}, value)
      .first->second;
}

// Whether a bit is set. The same bit is often tested masked, narrowed or shifted.
Path SlotProof::bitSet(Value* value, unsigned bit, unsigned depth) {
  bool inverted = false;
  while (auto* const op = dyn_cast<Instruction>(value)) {
    if (isa<TruncInst, ZExtInst>(op)) {
      if (!op->getOperand(0)->getType()->isIntegerTy() ||
          bit >= op->getOperand(0)->getType()->getIntegerBitWidth()) {
        break;
      }
    } else {
      const auto* const constant =
          isa<BinaryOperator>(op) ? dyn_cast<ConstantInt>(op->getOperand(1)) : nullptr;
      if (constant == nullptr) {
        break;
      }
      const APInt& operand = constant->getValue();
      const unsigned bits = operand.getBitWidth();
      if (op->getOpcode() == Instruction::Xor ||
          (op->getOpcode() == Instruction::Add && operand.countr_zero() >= bit)) {
        inverted ^= operand[bit]; // No carry gets to this bit of a sum.
      } else if (op->getOpcode() == Instruction::LShr && operand.ult(bits - bit)) {
        bit += static_cast<unsigned>(operand.getZExtValue());
      } else if (op->getOpcode() == Instruction::Shl && operand.ule(bit)) {
        bit -= static_cast<unsigned>(operand.getZExtValue());
      } else if (!(op->getOpcode() == Instruction::And && operand[bit]) &&
                 !(op->getOpcode() == Instruction::Or && !operand[bit])) {
        break;
      }
    }
    value = op->getOperand(0);
  }
  value = representative(value);
  Path set = never;
  if (const auto* const constant = dyn_cast<ConstantInt>(value)) {
    set = constant->getValue()[bit] ? always : never;
  } else if (isa<UndefValue>(value)) {
    paths_.failed = true; // Each use may see another bit.
  } else if (const auto found = bits_.find({value, bit}); found != bits_.end()) {
    set = found->second;
  } else {
    constexpr unsigned max_depth = 64;
    if (auto* const phi = dyn_cast<PHINode>(value);
        phi && !isHeaderPhi(phi) && depth < max_depth) {
      // Merges of one value in different forms have no operand in common, but
      // the bit is the same on every edge. Expanding the arms would cost more.
      SmallVector<std::pair<BasicBlock*, Path>, 4> arms;
      for (unsigned i = 0; i < phi->getNumIncomingValues(); ++i) {
        arms.emplace_back(phi->getIncomingBlock(i),
                          bitSet(phi->getIncomingValue(i), bit, depth + 1));
      }
      llvm::sort(arms);
      std::vector<Path> key;
      for (const auto& arm : arms) {
        key.push_back(arm.second);
      }
      const auto [known, inserted] =
          merged_bits_.try_emplace({phi->getParent(), std::move(key)}, never);
      if (inserted) {
        known->second = makeAtom(phi);
      }
      set = known->second;
    } else {
      set = makeAtom(value);
    }
    bits_[{value, bit}] = set;
  }
  return inverted ? paths_.negate(set) : set;
}

Path SlotProof::equal(Value* left, Value* right) {
  left = representative(left);
  right = representative(right);
  if (left == right) {
    return always;
  }
  if (isa<ConstantInt>(left)) {
    std::swap(left, right);
  }
  if (const auto* constant = dyn_cast<ConstantInt>(right)) {
    if (isa<ConstantInt>(left)) {
      return never;
    }
    const KnownBits known = computeKnownBits(left, layout_);
    if (known.Zero.intersects(constant->getValue()) ||
        known.One.intersects(~constant->getValue())) {
      return never;
    }
    if (known.isConstant()) {
      return always;
    }
    // When exactly one bit is unknown, its two possible values are complements
    // of the same predicate, not independent choices.
    if (const APInt unknown = ~(known.Zero | known.One); unknown.isPowerOf2()) {
      const unsigned bit = unknown.logBase2();
      const Path set = bitSet(left, bit);
      return constant->getValue()[bit] ? set : paths_.negate(set);
    }
  }
  unsigned a = numbers_.try_emplace(left, numbers_.size()).first->second;
  unsigned b = numbers_.try_emplace(right, numbers_.size()).first->second;
  if (a > b) {
    std::swap(a, b);
  }
  const auto [found, inserted] = equalities_.try_emplace({a, b}, never);
  if (inserted) {
    found->second = makeAtom(left, right);
  }
  return found->second;
}

Path SlotProof::compare(ICmpInst& cmp, Value* left, Value* right) {
  auto predicate = cmp.getPredicate();
  if (cmp.isEquality()) {
    const Path same = equal(left, right);
    return predicate == ICmpInst::ICMP_EQ ? same : paths_.negate(same);
  }
  if (left == right) {
    return ICmpInst::isTrueWhenEqual(predicate) ? always : never;
  }
  if (isa<ConstantInt>(left)) {
    std::swap(left, right);
    predicate = ICmpInst::getSwappedPredicate(predicate);
  }
  if (const auto* constant = dyn_cast<ConstantInt>(right)) {
    const auto known = computeKnownBits(left, layout_);
    const auto range = ConstantRange::fromKnownBits(known, ICmpInst::isSigned(predicate));
    const auto accepted = ConstantRange::makeExactICmpRegion(predicate, constant->getValue());
    if (accepted.contains(range)) {
      return always;
    }
    if (range.intersectWith(accepted).isEmptySet()) {
      return never;
    }
    // With one unknown bit, the test accepts one of the two possible values.
    if (const APInt unknown = ~(known.Zero | known.One); unknown.isPowerOf2()) {
      const APInt other = known.One | unknown;
      const bool low = accepted.contains(known.One);
      if (low == accepted.contains(other)) {
        return low ? always : never;
      }
      return equal(left, ConstantInt::get(left->getContext(), low ? known.One : other));
    }
  }
  return equal(&cmp, ConstantInt::getTrue(cmp.getContext()));
}

Path SlotProof::condition(Value* value, unsigned depth) {
  if (const auto found = conditions_.find(value); found != conditions_.end()) {
    return found->second;
  }
  Path yes = never;
  // InstCombine joins two tests: (a & b) == -1 and (a | b) == 0 hold only when
  // they hold for both a and b.
  const auto joined = [&]() -> BinaryOperator* {
    auto* const cmp = dyn_cast<ICmpInst>(value);
    auto* const both = cmp ? dyn_cast<BinaryOperator>(cmp->getOperand(0)) : nullptr;
    const auto* const constant = both ? dyn_cast<ConstantInt>(cmp->getOperand(1)) : nullptr;
    return constant && cmp->isEquality() &&
                   ((both->getOpcode() == Instruction::And && constant->isMinusOne()) ||
                    (both->getOpcode() == Instruction::Or && constant->isZero()))
               ? both
               : nullptr;
  }();
  if (budget(depth)) {
    if (joined != nullptr) {
      auto* const cmp = cast<ICmpInst>(value);
      yes = always;
      for (Value* const part : joined->operands()) {
        const ArrayRef<Choice<Value*>> arms = values(part, depth + 1);
        Path same = never;
        for (const auto& arm : arms) {
          same = paths_.either(same, paths_.both(arm.path, equal(arm.value, cmp->getOperand(1))));
        }
        yes = paths_.both(yes, same);
      }
      if (cmp->getPredicate() == ICmpInst::ICMP_NE) {
        yes = paths_.negate(yes);
      }
    } else if (auto* const cmp = dyn_cast<ICmpInst>(value);
        cmp && cmp->getOperand(0)->getType()->isIntegerTy()) {
      // Copy the short partitions: evaluating the other side can grow the map.
      const auto left = values(cmp->getOperand(0), depth + 1);
      const auto& right = values(cmp->getOperand(1), depth + 1);
      for (const auto& a : left) {
        for (const auto& b : right) {
          if (!budget()) {
            return never;
          }
          yes = paths_.either(yes, paths_.both(paths_.both(a.path, b.path),
                                               compare(*cmp, a.value, b.value)));
        }
      }
    } else if (auto* const binary = dyn_cast<BinaryOperator>(value);
               binary && binary->getType()->isIntegerTy(1) &&
               (binary->getOpcode() == Instruction::And || binary->getOpcode() == Instruction::Or ||
                binary->getOpcode() == Instruction::Xor)) {
      const Path left = condition(binary->getOperand(0), depth + 1);
      const Path right = condition(binary->getOperand(1), depth + 1);
      if (binary->getOpcode() == Instruction::And) {
        yes = paths_.both(left, right);
      } else if (binary->getOpcode() == Instruction::Or) {
        yes = paths_.either(left, right);
      } else {
        yes = paths_.either(paths_.without(left, right), paths_.without(right, left));
      }
    } else if (isa<PHINode, SelectInst>(value) && !isHeaderPhi(value)) {
      const auto arms = values(value, depth + 1);
      for (const auto& arm : arms) {
        yes = paths_.either(yes, paths_.both(arm.path, condition(arm.value, depth + 1)));
      }
    } else if (const auto* constant = dyn_cast<ConstantInt>(value)) {
      yes = constant->isZero() ? never : always;
    } else if (isa<UndefValue, PoisonValue>(value)) {
      paths_.failed = true;
    } else {
      yes = equal(value, ConstantInt::getTrue(value->getContext()));
    }
  }
  conditions_[value] = yes;
  return yes;
}

// The numbers a value can be, or nothing when there is no short list. LLVM
// computes some choices from the bit that makes them instead of merging
// constants. Bits are the last resort: terms with a common operand must not look
// independent.
Choices<APInt> SlotProof::constants(Value* value, unsigned depth) {
  constexpr unsigned max_unknown_bits = 3;
  Choices<APInt> result;
  if (!budget(depth)) {
    return result;
  }
  const Choices<Value*> arms = values(value, depth); // Copied: the map can grow.
  for (const auto& arm : arms) {
    if (const auto* const constant = dyn_cast<ConstantInt>(arm.value)) {
      add(result, constant->getValue(), arm.path);
      continue;
    }
    auto* const op = dyn_cast<Instruction>(arm.value);
    if (op == nullptr || !op->getType()->isIntegerTy()) {
      return {};
    }
    Choices<APInt> numbers;
    if (isa<BinaryOperator>(op)) {
      const auto left = constants(op->getOperand(0), depth + 1);
      const auto right = left.empty() ? left : constants(op->getOperand(1), depth + 1);
      for (const auto& a : left) {
        for (const auto& b : right) {
          const Path both = paths_.both(arm.path, paths_.both(a.path, b.path));
          if (both == never || !budget()) {
            continue;
          }
          const auto* const folded = dyn_cast_or_null<ConstantInt>(ConstantFoldBinaryOpOperands(
              op->getOpcode(), ConstantInt::get(op->getContext(), a.value),
              ConstantInt::get(op->getContext(), b.value), layout_));
          if (folded == nullptr) {
            return {};
          }
          add(numbers, folded->getValue(), both);
        }
      }
    } else if (isa<TruncInst, ZExtInst, SExtInst>(op)) {
      const unsigned bits = op->getType()->getIntegerBitWidth();
      for (const auto& part : constants(op->getOperand(0), depth + 1)) {
        add(numbers,
            isa<SExtInst>(op) ? part.value.sextOrTrunc(bits) : part.value.zextOrTrunc(bits),
            paths_.both(arm.path, part.path));
      }
    }
    if (numbers.empty()) {
      const KnownBits known = computeKnownBits(op, layout_);
      const APInt unknown = ~(known.Zero | known.One);
      if (unknown.popcount() > max_unknown_bits) {
        return {};
      }
      numbers = {{known.One, arm.path}};
      for (unsigned bit = 0; bit < unknown.getBitWidth(); ++bit) {
        if (!unknown[bit]) {
          continue;
        }
        const Path set = bitSet(op, bit);
        for (std::size_t i = numbers.size(); i-- != 0;) {
          const auto [number, path] = numbers[i];
          numbers[i].path = paths_.without(path, set);
          numbers.push_back({number, paths_.both(path, set)});
          numbers.back().value.setBit(bit);
        }
      }
    }
    for (const auto& number : numbers) {
      add(result, number.value, number.path);
    }
  }
  return result;
}

Choices<std::uint64_t> SlotProof::offsets(Value* pointer, unsigned depth,
                                            const AllocaInst* array) {
  Choices<std::uint64_t> result;
  if (!budget(depth)) {
    return result;
  }
  if (pointer == (array ? array : &allocation_)) {
    return {{0, always}};
  }
  if (auto* const gep = dyn_cast<GetElementPtrInst>(pointer)) {
    const auto base = offsets(gep->getPointerOperand(), depth + 1, array);
    APInt offset(64, 0);
    if (gep->accumulateConstantOffset(layout_, offset)) {
      for (const auto& part : base) {
        add(result, part.value + offset.getZExtValue(), part.path);
      }
    } else if (gep->getNumIndices() == 1 && gep->getSourceElementType()->isIntegerTy(8)) {
      const auto indexes = constants(gep->getOperand(1), depth + 1);
      for (const auto& index : indexes) {
        for (const auto& part : base) {
          add(result, part.value + index.value.sextOrTrunc(64).getZExtValue(),
              paths_.both(part.path, index.path));
        }
      }
    } else {
      paths_.failed = true;
    }
  } else if (isa<PHINode, SelectInst>(pointer) && !isHeaderPhi(pointer)) {
    const auto arms = values(pointer, depth + 1);
    for (const auto& arm : arms) {
      for (const auto& part : offsets(arm.value, depth + 1, array)) {
        add(result, part.value, paths_.both(arm.path, part.path));
      }
    }
  } else {
    paths_.failed = true;
  }
  return result;
}

Path SlotProof::sameKey(const Key& left, const Key& right, unsigned bits) {
  if (APInt(bits, left.scale) != APInt(bits, right.scale)) {
    return never;
  }
  const auto same = [&](Value* a, Value* b) {
    const auto [first, first_bits] = lowBits(a);
    const auto [second, second_bits] = lowBits(b);
    return first == second && std::min(first_bits, bits) == std::min(second_bits, bits);
  };
  if (same(left.base, right.base)) {
    return always;
  }
  const auto l = values(left.base);
  const auto& r = values(right.base);
  Path match = never;
  for (const auto& a : l) {
    for (const auto& b : r) {
      if (!budget()) {
        return never;
      }
      if (same(a.value, b.value)) {
        match = paths_.either(match, paths_.both(a.path, b.path));
      }
    }
  }
  return match;
}

bool SlotProof::collectAccesses(AllocaInst& array, SmallPtrSetImpl<Instruction*>& accesses) {
  std::vector<Value*> pending{&array};
  SmallPtrSet<Value*, 32> seen;
  seen.insert(&array);
  while (!pending.empty()) {
    Value* const pointer = pending.back();
    pending.pop_back();
    for (Use& use : pointer->uses()) {
      if (!budget()) {
        return false;
      }
      auto* const instruction = dyn_cast<Instruction>(use.getUser());
      if (instruction == nullptr) {
        return false;
      }
      if ((isa<GetElementPtrInst>(instruction) && use.getOperandNo() == 0) ||
          isa<PHINode>(instruction) || (isa<SelectInst>(instruction) && use.getOperandNo() != 0)) {
        if (seen.insert(instruction).second) {
          pending.push_back(instruction);
        }
        continue;
      }
      if (auto* const load = dyn_cast<LoadInst>(instruction); load && load->isSimple()) {
        accesses.insert(load);
      } else if (auto* const store = dyn_cast<StoreInst>(instruction);
                 store && store->isSimple() && use.getOperandNo() == StoreInst::getPointerOperandIndex()) {
        accesses.insert(store);
      } else if (auto* const copy = dyn_cast<MemCpyInst>(instruction);
                 copy && !copy->isVolatile() && copy->getRawDest() == &array &&
                 &use == &copy->getArgOperandUse(0) && isa<ConstantInt>(copy->getLength()) &&
                 copy->getParent() == &function_.getEntryBlock()) {
        accesses.insert(copy);
      } else {
        return false;
      }
    }
  }
  return !accesses.empty();
}

// Rounds before this one can have left arrays too. A write to one of them only
// matters to a read of it, like one to the arrays of this round.
void SlotProof::trackOtherArrays() {
  sizes_ = {size_, size_};
  for (Instruction& instruction : function_.getEntryBlock()) {
    auto* const array = dyn_cast<AllocaInst>(&instruction);
    if (array == nullptr || array == &allocation_ || array == copy_ || array->isArrayAllocation()) {
      continue;
    }
    const std::uint64_t size = layout_.getTypeAllocSize(array->getAllocatedType()).getFixedValue();
    SmallPtrSet<Instruction*, 32> accesses;
    if (size == 0 || size > max_size || !collectAccesses(*array, accesses)) {
      continue;
    }
    DenseMap<Instruction*, Choices<std::uint64_t>> addresses;
    const bool known = all_of(accesses, [&](Instruction* access) {
      if (auto* const copy = dyn_cast<MemCpyInst>(access)) {
        addresses[access] = {{0, always}};
        return cast<ConstantInt>(copy->getLength())->getValue().ule(size);
      }
      const Path reach = reached_.lookup(access->getParent());
      Path accessed = never;
      Choices<std::uint64_t> address = offsets(getLoadStorePointerOperand(access), 0, array);
      std::erase_if(address,
                    [&](const auto& dest) { return paths_.both(reach, dest.path) == never; });
      for (const auto& dest : address) {
        if (width(access) > size || dest.value > size - width(access)) {
          return false;
        }
        accessed = paths_.either(accessed, dest.path);
      }
      addresses[access] = std::move(address);
      return paths_.without(reach, accessed) == never;
    });
    if (!known || paths_.failed) {
      continue;
    }
    for (Instruction* const access : accesses) {
      others_[access] = static_cast<unsigned>(sizes_.size());
      addresses_[access] = std::move(addresses[access]);
    }
    sizes_.push_back(size);
  }
}

void SlotProof::collectSplitEncodings() {
  // A diamond may keep a store in each arm instead of joining the values.
  // Require both forms of the same value and key at one fixed offset before
  // treating either single-mode store as an encoding candidate.
  using Pair = std::tuple<std::uint64_t, Value*, Value*, unsigned, std::uint64_t>;
  std::map<Pair, unsigned> modes;
  struct Candidate {
    StoreInst* store;
    Encoding encoding;
    Pair pair;
  };
  std::vector<Candidate> candidates;
  for (BasicBlock& block : function_) {
    for (Instruction& instruction : block) {
      auto* const store = dyn_cast<StoreInst>(&instruction);
      if (store == nullptr || !accesses_.contains(store)) {
        continue;
      }
      Value* const value = store->getValueOperand();
      if (!value->getType()->isIntegerTy() || value->getType()->getIntegerBitWidth() > 64) {
        continue;
      }
      APInt offset(64, 0);
      if (store->getPointerOperand()->stripAndAccumulateConstantOffsets(layout_, offset, true) !=
          &allocation_) {
        continue;
      }
      for (unsigned i : {0u, 1u}) {
        const auto encoding = encode(value, i);
        if (!encoding || isa<UndefValue, PoisonValue>(encoding->plain)) {
          continue;
        }
        const auto& key = encoding->key;
        const Pair pair{offset.getZExtValue(), encoding->plain, key.base, key.zero_extended_from,
                        std::min(key.scale, -key.scale)};
        modes[pair] |= encoding->rotates ? 2 : 1;
        candidates.push_back({store, *encoding, pair});
      }
    }
  }
  // Where the mode is known only one form is left. It is a candidate when some
  // read is decoded in that mode with a key that can be this one.
  using Mode = std::tuple<const Value*, std::uint64_t, bool, unsigned>;
  std::set<Mode> decoded[2]; // By addition and by XOR.
  for (BasicBlock& block : function_) {
    for (Instruction& instruction : block) {
      const auto inverse = decode(&instruction, encoded_);
      if (!inverse) {
        continue;
      }
      constexpr unsigned max_keys = 256;
      SmallSetVector<Value*, 16> keys;
      keys.insert(inverse->key.base);
      for (unsigned i = 0; i < keys.size() && i < max_keys; ++i) {
        if (auto* const phi = dyn_cast<PHINode>(keys[i])) {
          keys.insert(phi->op_begin(), phi->op_end());
        } else if (auto* const select = dyn_cast<SelectInst>(keys[i])) {
          keys.insert(select->getTrueValue());
          keys.insert(select->getFalseValue());
        } else {
          const unsigned bits = instruction.getType()->getIntegerBitWidth();
          decoded[inverse->xors].insert({lowBits(keys[i]).first, inverse->key.scale,
                                         inverse->rotates, (bits - inverse->left) % bits});
        }
      }
    }
  }
  for (BasicBlock& block : function_) {
    for (Instruction& instruction : block) {
      auto* const store = dyn_cast<StoreInst>(&instruction);
      if (store == nullptr || !accesses_.contains(store) ||
          !store->getValueOperand()->getType()->isIntegerTy(64)) {
        continue;
      }
      Value* const value = store->getValueOperand();
      for (unsigned i : {0u, 1u}) {
        const auto encoding = encode(value, i);
        // An XOR undoes itself, so one with a read can as well be the decoding.
        if (!encoding || isa<UndefValue>(encoding->plain) ||
            (encoding->xors && !encoding->rotates && decode(value, encoded_))) {
          continue;
        }
        const Mode mode{lowBits(encoding->key.base).first, encoding->key.scale,
                        encoding->rotates, encoding->left};
        if (decoded[encoding->xors].contains(mode) ||
            (encoding->zero && decoded[!encoding->xors].contains(mode))) {
          split_encodings_.try_emplace(store, *encoding);
          break;
        }
      }
    }
  }
  for (const auto& candidate : candidates) {
    if (modes.find(candidate.pair)->second == 3) {
      const auto [found, inserted] = split_encodings_.try_emplace(candidate.store,
                                                                 candidate.encoding);
      if (!inserted && found->second.key.scale == 1 && candidate.encoding.key.scale != 1) {
        found->second = candidate.encoding;
      }
    }
  }
}

Value* SlotProof::encryption(StoreInst& store, const Choices<Value*>& arms) {
  if (arms.size() < 2) {
    const auto found = split_encodings_.find(&store);
    if (found == split_encodings_.end()) {
      return nullptr;
    }
    encodings_[&store] = {{found->second, always}};
    return found->second.plain;
  }
  // Both modes must explicitly use that same plain SSA value. Prefer the
  // operand with a recognized widening or scaling operation as the key.
  const auto first = encode(arms.front().value, 0);
  const auto second = encode(arms.front().value, 1);
  if (!first) {
    return nullptr;
  }
  const auto score = [&](const std::optional<Encoding>& e) {
    return !e ? -1
              : (e->key.scale != 1) + (e->key.zero_extended_from !=
                                       store.getValueOperand()->getType()->getIntegerBitWidth());
  };
  const unsigned preferred = score(second) > score(first) ? 1 : 0;
  for (unsigned operand : {preferred, 1 - preferred}) {
    if (operand == 1 && !second) {
      continue; // The key of a subtraction is not what it encodes.
    }
    Value* const plain = operand == 0 ? first->plain : second->plain;
    if (isa<UndefValue, PoisonValue>(plain)) {
      continue;
    }
    Choices<Encoding> encodings;
    bool stays = false;
    bool rotates = false;
    for (const auto& arm : arms) {
      auto item = encode(arm.value, 0);
      if (item && item->plain != plain) {
        item = encode(arm.value, 1);
      }
      if (!item || item->plain != plain) {
        break;
      }
      rotates |= item->rotates;
      stays |= !item->rotates;
      encodings.push_back({*item, arm.path});
    }
    if (encodings.size() == arms.size() && stays && rotates) {
      encodings_[&store] = std::move(encodings);
      return plain;
    }
  }
  return nullptr;
}

Path SlotProof::matchInverse(const Inverse& inverse, const Encoding& encoding,
                             unsigned result_bits) {
  const unsigned bits = inverse.data->getType()->getIntegerBitWidth();
  // Complementary rotations cancel, and then the two uses of the key do.
  if ((inverse.xors != encoding.xors && !encoding.zero) ||
      inverse.rotates != encoding.rotates || (inverse.left + encoding.left) % bits != 0) {
    return never;
  }
  return sameKey(encoding.key, inverse.key, result_bits);
}

// The shapes of a key whose multiplier can be a choice between constants.
Choices<Key> SlotProof::keyChoices(Value* value, bool negative) {
  auto* const op = dyn_cast<BinaryOperator>(value);
  if (op != nullptr && op->getOpcode() == Instruction::Mul) {
    for (unsigned i : {0u, 1u}) {
      if (!isa<PHINode, SelectInst>(op->getOperand(i))) {
        continue;
      }
      const Choices<Value*> factors = values(op->getOperand(i));
      if (!all_of(factors, [](const auto& factor) { return isa<ConstantInt>(factor.value); })) {
        continue;
      }
      Choices<Key> result;
      for (const auto& factor : factors) {
        Key key = keyShape(op->getOperand(1 - i), negative);
        key.scale *= cast<ConstantInt>(factor.value)->getZExtValue();
        result.push_back({key, factor.path});
      }
      return result;
    }
  }
  return {{keyShape(value, negative), always}};
}

// The ways a value decodes data, or nothing when it does not on some path.
Choices<Inverse> SlotProof::inverses(Value* value) {
  // SimplifyCFG sinks the operation when only one arm has to rotate.
  if (auto* const op = dyn_cast<BinaryOperator>(value)) {
    for (unsigned i : {0u, 1u}) {
      if (!isa<PHINode, SelectInst>(op->getOperand(i)) ||
          none_of(cast<Instruction>(op->getOperand(i))->operands(),
                  [](const Use& arm) { return rotation(arm).has_value(); })) {
        continue;
      }
      Choices<Inverse> result;
      const Choices<Value*> arms = values(op->getOperand(i));
      const Choices<Key> keys =
          keyChoices(op->getOperand(1 - i), op->getOpcode() == Instruction::Add);
      const bool decodes = all_of(arms, [&](const auto& arm) {
        return all_of(keys, [&](const auto& key) {
          const auto inverse = decodeArm(*op, i, arm.value, key.value, encoded_);
          const Path both = paths_.both(arm.path, key.path);
          if (inverse && both != never) {
            result.push_back({*inverse, both});
          }
          return inverse.has_value();
        });
      });
      if (decodes && !result.empty()) {
        return result;
      }
    }
  }
  if (const auto inverse = decode(value, encoded_)) {
    return {{*inverse, always}};
  }
  auto* const instruction = dyn_cast<Instruction>(value);
  if (instruction == nullptr) {
    return {};
  }
  if (const auto inverse = decodeProjection(*instruction, encoded_)) {
    return {{*inverse, always}};
  }
  auto* const op = dyn_cast<BinaryOperator>(instruction);
  if (op == nullptr) {
    return {};
  }
  // The low bits can also be merged before the key is applied.
  for (unsigned i : {0u, 1u}) {
    if (!isa<PHINode, SelectInst>(op->getOperand(i)) ||
        none_of(cast<Instruction>(op->getOperand(i))->operands(),
                [](const Use& arm) { return isa<TruncInst>(arm); })) {
      continue;
    }
    Choices<Inverse> result;
    const ArrayRef<Choice<Value*>> arms = values(op->getOperand(i));
    for (const auto& arm : arms) {
      const auto inverse = decodeLowBits(*op, i, arm.value, encoded_);
      if (!inverse) {
        result.clear();
        break;
      }
      result.push_back({*inverse, arm.path});
    }
    if (!result.empty()) {
      return result;
    }
  }
  return {};
}

void SlotProof::observeInverse(Instruction& instruction) {
  if (!instruction.getType()->isIntegerTy() || instruction.getType()->getIntegerBitWidth() > 64) {
    return;
  }
  const auto zero_test = decodeZeroTest(instruction, encoded_);
  const Choice<Value*> direct{&instruction, always};
  // Cached partitions are immutable, even if proving a key adds other entries.
  const ArrayRef<Choice<Value*>> arms = isa<SelectInst, PHINode>(instruction)
                                          ? ArrayRef<Choice<Value*>>(values(&instruction))
                                          : ArrayRef<Choice<Value*>>(direct);
  const unsigned bits = (zero_test ? zero_test->data : &instruction)->getType()->getIntegerBitWidth();
  Path used = never;
  for (const Use& use : instruction.uses()) {
    used = paths_.either(used, usedOn(use, false));
  }
  if (used == never) {
    return;
  }
  Value* plain = nullptr;
  Value* data = nullptr;
  bool matched = false;
  bool same_plain = true;
  bool same_data = true;
  for (const auto& arm : arms) {
    const Path needed = paths_.both(used, arm.path);
    if (needed == never) {
      continue;
    }
    auto ways = zero_test ? Choices<Inverse>{{*zero_test, always}} : inverses(arm.value);
    if (zero_test) {
      ways.push_back(ways.front());
      ways.back().value.xors = true;
    }
    if (ways.empty()) {
      return;
    }
    Path covered = never;
    const auto match = [&](const Inverse& inverse, const Encoding& encoding, Path active) {
      const Path path = paths_.both(active, matchInverse(inverse, encoding, bits));
      if (path != never) {
        // What an earlier pass encoded is only left in the plain copy.
        same_plain &= encoding.plain != nullptr && (!matched || plain == encoding.plain);
        plain = encoding.plain;
        matched = true;
        covered = paths_.either(covered, path);
      }
    };
    for (const auto& [inverse, taken] : ways) {
      same_data &= data == nullptr || data == inverse.data;
      data = inverse.data;
      const ArrayRef<Choice<Value*>> sources = values(inverse.data);
      for (const auto& source : sources) {
        const Path read_there = paths_.both(paths_.both(needed, taken), source.path);
        if (read_there == never) {
          continue;
        }
        const auto found = reads_.find(dyn_cast<LoadInst>(source.value));
        if (found == reads_.end()) {
          // An encoded value needs no slot, but has no place in the plain copy.
          same_data = false;
          for (unsigned i : {0u, 1u}) {
            const auto encoding = encode(source.value, i);
            if (encoding && !isa<UndefValue>(encoding->plain) && budget()) {
              match(inverse, *encoding, read_there);
            }
          }
          continue;
        }
        for (const auto& origin : found->second.origins) {
          for (const auto& encoding : encodingsOf(origin.value)) {
            if (!budget()) {
              return;
            }
            match(inverse, encoding.value,
                  paths_.both(read_there, paths_.both(origin.path, encoding.path)));
          }
        }
      }
    }
    if (paths_.without(needed, covered) != never) {
      return;
    }
  }
  // When the origin varies, the same read of the plain copy yields the value;
  // there is no need to reconstruct its address choices.
  if (matched && (same_plain || same_data) && !paths_.failed) {
    observations_.push_back(
        {&instruction, same_plain ? plain : nullptr, same_data ? data : nullptr,
         zero_test.has_value(), used});
  }
}

bool SlotProof::foldInverse(StoreInst& store, const Choices<Value*>& arms,
                            const Choices<std::uint64_t>& address, Choices<Origin>& memory,
                            Path reach) {
  // Each way to decode, on the paths where it is the one.
  Choices<Inverse> ways;
  for (const auto& arm : arms) {
    const Path active = paths_.both(arm.path, reach);
    if (active == never) {
      continue;
    }
    const auto decoded = inverses(arm.value);
    if (decoded.empty()) {
      return false;
    }
    for (const auto& way : decoded) {
      ways.push_back({way.value, paths_.both(active, way.path)});
    }
  }
  Path proved = never;
  for (const auto& [inverse, active] : ways) {
    if (active == never) {
      continue;
    }
    if (inverse.data->getType() != store.getValueOperand()->getType()) {
      return false;
    }
    Choices<Origin> origins;
    const ArrayRef<Choice<Value*>> sources = values(inverse.data);
    for (const auto& source : sources) {
      const auto read = reads_.find(dyn_cast<LoadInst>(source.value));
      if (read == reads_.end()) {
        if (paths_.both(active, source.path) != never) {
          return false;
        }
        continue;
      }
      for (const auto& seen : read->second.origins) {
        add(origins, seen.value, paths_.both(source.path, seen.path));
      }
    }
    Path covered = never;
    for (const auto& dest : address) {
      for (const auto& seen : origins) {
        if (!budget()) {
          return false;
        }
        if (dest.value != seen.value.offset) {
          continue;
        }
        // The load and the store must see the same last writer. In particular
        // an intervening alias cannot turn this into an overwrite of new data.
        const auto current = std::find_if(memory.begin(), memory.end(),
            [&](const auto& item) { return item.value == seen.value; });
        if (current == memory.end()) {
          continue;
        }
        const Path on_path = paths_.both(paths_.both(active, dest.path),
                                         paths_.both(seen.path, current->path));
        if (on_path == never) {
          continue;
        }
        for (const auto& encoding : encodingsOf(seen.value)) {
          const Path same = matchInverse(inverse, encoding.value,
                                         inverse.data->getType()->getIntegerBitWidth());
          covered = paths_.either(covered, paths_.both(on_path, paths_.both(encoding.path, same)));
        }
      }
    }
    if (paths_.without(active, covered) != never) {
      return false;
    }
    proved = paths_.either(proved, covered);
  }
  if (proved == never || paths_.without(reach, proved) != never || paths_.failed) {
    return false;
  }
  plain_stores_[&store] = nullptr;
  return true;
}

bool SlotProof::analyze(Instruction& instruction, Choices<Origin>& memory, Path reach) {
  ordered_.push_back(&instruction);
  if (auto* const copy = dyn_cast<MemCpyInst>(&instruction)) {
    addresses_[copy] = {{0, always}};
    return memory.empty() && cast<ConstantInt>(copy->getLength())->getValue().ule(size_);
  }
  Type* const type = getLoadStoreType(&instruction);
  if (!type->isIntegerTy() || type->getIntegerBitWidth() > 64 ||
      type->getIntegerBitWidth() % 8 != 0) {
    return false;
  }
  auto* const load = dyn_cast<LoadInst>(&instruction);
  auto* const store = dyn_cast<StoreInst>(&instruction);
  auto address = offsets(load ? load->getPointerOperand() : store->getPointerOperand());
  const auto bytes = width(&instruction);
  Path accessed = never;
  for (auto& dest : address) {
    dest.path = paths_.both(reach, dest.path);
    if (dest.path != never && (bytes > size_ || dest.value > size_ - bytes)) {
      return false;
    }
    accessed = paths_.either(accessed, dest.path);
  }
  if (paths_.without(reach, accessed) != never || paths_.failed) {
    return false;
  }
  std::erase_if(address, [](const auto& dest) { return dest.path == never; });
  addresses_[&instruction] = address;
  if (load != nullptr) {
    Read read;
    for (const auto& dest : address) {
      for (const auto& item : memory) {
        if (!budget()) {
          return false;
        }
        const auto n = sources_[item.value.source].bytes;
        if (overlaps(dest.value, bytes, item.value.offset, n)) {
          const Path path = paths_.both(dest.path, item.path);
          read.encrypted = paths_.either(read.encrypted, path);
          if (dest.value == item.value.offset && bytes == n) {
            add(read.origins, item.value, path);
          }
        }
      }
    }
    reads_[load] = std::move(read);
    return !paths_.failed;
  }
  const auto arms = values(store->getValueOperand());
  Value* const plain = encryption(*store, arms);
  if (plain) {
    encoded_.insert(store->getValueOperand());
    plain_stores_[store] = plain;
  } else {
    foldInverse(*store, arms, address, memory, reach);
  }
  for (const auto& dest : address) {
    for (auto& item : memory) {
      if (!budget()) {
        return false;
      }
      const auto n = sources_[item.value.source].bytes;
      if (overlaps(dest.value, bytes, item.value.offset, n)) {
        if ((dest.value > item.value.offset || dest.value + bytes < item.value.offset + n) &&
            paths_.both(dest.path, item.path) != never) {
          return false; // Cannot forget bytes left encrypted by a partial overwrite.
        }
        item.path = paths_.without(item.path, dest.path);
      }
    }
  }
  std::erase_if(memory, [](const auto& item) { return item.path == never; });
  if (plain != nullptr) {
    const auto [source, inserted] =
        store_sources_.try_emplace(store, static_cast<unsigned>(sources_.size()));
    if (inserted) {
      sources_.push_back({store, bytes, {}});
    }
    for (const auto& dest : address) {
      add(memory, Origin{source->second, dest.value}, dest.path);
    }
  }
  return !paths_.failed;
}

// The same place in the plain copy.
Value* SlotProof::plainPointer(Value* pointer) {
  if (const auto found = plain_pointers_.find(pointer); found != plain_pointers_.end()) {
    return found->second;
  }
  auto* const original = cast<Instruction>(pointer);
  Instruction* const same = original->clone();
  same->insertBefore(original);
  plain_pointers_[pointer] = same;
  for (Use& operand : same->operands()) {
    if (operand->getType()->isPointerTy() && !isa<Constant>(operand)) {
      operand.set(plainPointer(operand));
    }
  }
  return same;
}

// What a read, or a choice between reads, yields from the plain copy.
Value* SlotProof::plainValue(Value* value) {
  if (const auto found = plain_values_.find(value); found != plain_values_.end()) {
    return found->second;
  }
  auto* const original = dyn_cast<Instruction>(value);
  auto* const load = dyn_cast<LoadInst>(value);
  if (original == nullptr || (load ? !reads_.contains(load) : !isMergedRead(value)) ||
      reached_.lookup(original->getParent()) == never) {
    return value;
  }
  Instruction* const same = original->clone();
  same->insertBefore(original);
  plain_values_[value] = same;
  if (load != nullptr) {
    same->setOperand(LoadInst::getPointerOperandIndex(), plainPointer(load->getPointerOperand()));
    copied_[same] = load;
    return same;
  }
  for (unsigned i = isa<SelectInst>(same) ? 1 : 0; i < same->getNumOperands(); ++i) {
    same->setOperand(i, plainValue(original->getOperand(i)));
  }
  return same;
}

// The paths on which an operand can matter. LLVM reads early and selects later,
// so what an operation computes can be for some of its paths only. Inverse
// writes matter to the encoded array alone.
Path SlotProof::usedOn(const Use& use, bool by_inverses, unsigned depth) {
  auto* const user = cast<Instruction>(use.getUser());
  const Path reached = reached_.lookup(user->getParent());
  if (auto* const store = dyn_cast<StoreInst>(user); store && !by_inverses) {
    const auto known = plain_stores_.find(store);
    return known != plain_stores_.end() && known->second == nullptr ? never : reached;
  }
  Path taken = reached;
  if (auto* const phi = dyn_cast<PHINode>(user)) {
    taken = edge(phi->getIncomingBlock(use), phi->getParent());
    if (isHeaderPhi(phi)) {
      return taken; // Conditions of a later pass say nothing about this one.
    }
  } else if (auto* const select = dyn_cast<SelectInst>(user)) {
    if (use.getOperandNo() != 0) {
      const Path yes = condition(select->getCondition());
      taken = paths_.both(reached, use.getOperandNo() == 1 ? yes : paths_.negate(yes));
    }
  } else if (!isa<CastInst, BinaryOperator>(user) || !isSafeToSpeculativelyExecute(user)) {
    return reached;
  }
  if (depth == 4) {
    return taken;
  }
  // The result itself can be for some paths only.
  Path used = never;
  for (const Use& next : user->uses()) {
    used = paths_.either(used, usedOn(next, by_inverses, depth + 1));
  }
  return paths_.both(taken, used);
}

void SlotProof::copyPlainValues() {
  // What was encoded or decoded can be a read itself, which has moved already.
  const auto moved = [&](Value* value) {
    const auto read = reads_.find(dyn_cast<LoadInst>(value));
    return read != reads_.end() && read->second.encrypted == never ? plainValue(value) : value;
  };
  copy_ = cast<AllocaInst>(allocation_.clone());
  copy_->insertBefore(&allocation_);
  plain_pointers_[&allocation_] = copy_;
  for (Instruction* const access : ordered_) {
    auto* const load = dyn_cast<LoadInst>(access);
    if (load == nullptr) {
      auto* const store = dyn_cast<StoreInst>(access);
      const auto known = store ? plain_stores_.find(store) : plain_stores_.end();
      if (known != plain_stores_.end() && known->second == nullptr) {
        continue;
      }
      Instruction* const same = access->clone();
      same->insertBefore(access);
      copied_[same] = access;
      if (store == nullptr) {
        cast<MemCpyInst>(same)->setDest(copy_);
        continue;
      }
      same->setOperand(StoreInst::getPointerOperandIndex(),
                       plainPointer(store->getPointerOperand()));
      if (known != plain_stores_.end()) {
        same->setOperand(0, moved(known->second));
      }
      continue;
    }
    // A read may feed a plain use in one arm and an inverse in another.
    const Path encrypted = reads_.find(load)->second.encrypted;
    for (Use& use : make_early_inc_range(load->uses())) {
      if (usedOn(use, false) != never && paths_.both(encrypted, usedOn(use, true)) == never &&
          !paths_.failed) {
        use.set(plainValue(load));
      }
    }
  }
  // In reverse, so that what decodes to another decoded value follows it.
  for (auto it = observations_.rbegin(); it != observations_.rend(); ++it) {
    const auto& [expression, plain, data, zero_test, proven] = *it;
    Value* value = plain ? moved(plain) : plainValue(data);
    if (zero_test || value->getType() != expression->getType()) {
      IRBuilder<> builder(isa<PHINode>(expression)
                              ? &*expression->getParent()->getFirstInsertionPt()
                              : expression);
      value = zero_test ? builder.CreateICmp(cast<ICmpInst>(expression)->getPredicate(), value,
                                             ConstantInt::get(value->getType(), 0))
                        : builder.CreateTrunc(value, expression->getType());
    }
    for (Use& use : make_early_inc_range(expression->uses())) {
      if (usedOn(use, false) != never && paths_.without(usedOn(use, true), proven) == never) {
        use.set(value);
      }
    }
  }
}

// Erases everything that no result depends on, by value, by the bytes it reads
// or by the branches that lead to it. LLVM keeps writes to an array while any
// read of it is left, even one that only feeds such writes.
void SlotProof::eraseUnobserved(ArrayRef<BasicBlock*> order) {
  const auto exit = static_cast<unsigned>(order.size());
  DenseMap<const BasicBlock*, unsigned> index;
  for (unsigned i = 0; i < exit; ++i) {
    index[order[i]] = i;
  }
  // Without back edges every edge leads to a higher index, so one pass finds the
  // post-dominators. A back edge leads out: only up to there is a pass acyclic.
  BitVector latches(exit);
  std::vector<unsigned> after(exit, exit);
  std::vector<std::vector<unsigned>> deciders(exit);
  for (unsigned i = exit; i-- != 0;) {
    SmallVector<unsigned, 2> next;
    for (const BasicBlock* const target : successors(order[i])) {
      if (edge(order[i], target) == never) {
        continue;
      }
      unsigned to = index.lookup(target);
      if (to <= i) {
        latches.set(i);
        to = exit;
      }
      if (!is_contained(next, to)) {
        next.push_back(to);
      }
    }
    if (next.empty()) {
      continue;
    }
    unsigned meet = next[0];
    for (unsigned other : next) {
      while (meet != other) {
        unsigned& lower = meet < other ? meet : other;
        lower = after[lower];
      }
    }
    after[i] = meet;
    if (next.size() > 1) {
      for (unsigned block : next) {
        for (; block != meet; block = after[block]) {
          deciders[block].push_back(i);
        }
      }
    }
  }

  SmallPtrSet<Instruction*, 32> needed;
  SmallVector<Instruction*, 64> pending;
  const auto need = [&](Value* value) {
    auto* const instruction = dyn_cast<Instruction>(value);
    if (instruction && index.contains(instruction->getParent()) &&
        needed.insert(instruction).second) {
      pending.push_back(instruction);
    }
  };
  BitVector needed_blocks(exit);
  const auto needBlock = [&](const BasicBlock* block) {
    const unsigned i = index.lookup(block);
    if (!needed_blocks.test(i)) {
      needed_blocks.set(i);
      for (const unsigned decider : deciders[i]) {
        need(order[decider]->getTerminator());
      }
    }
  };
  // Which array an access belongs to, and the original access it stands for.
  const auto arrayOf = [&](Instruction* access) -> std::pair<int, Instruction*> {
    if (const auto found = copied_.find(access); found != copied_.end()) {
      return {1, found->second};
    }
    if (const auto found = others_.find(access); found != others_.end()) {
      return {static_cast<int>(found->second), access};
    }
    return {accesses_.contains(access) ? 0 : -1, access};
  };
  const auto eachByte = [&](Instruction* original, auto&& visit) {
    auto* const copy = dyn_cast<MemCpyInst>(original);
    const auto bytes =
        copy ? cast<ConstantInt>(copy->getLength())->getZExtValue() : width(original);
    for (const auto& dest : addresses_.find(original)->second) {
      for (std::uint64_t i = 0; i < bytes; ++i) {
        visit(static_cast<unsigned>(dest.value + i));
      }
    }
  };
  std::vector<std::vector<Instruction*>> writes(sizes_.size());
  for (BasicBlock* const block : order) {
    for (Instruction& instruction : *block) {
      const int array = arrayOf(&instruction).first;
      if (array >= 0 && !isa<LoadInst>(instruction)) {
        writes[array].push_back(&instruction);
      } else if (array < 0 && (instruction.mayHaveSideEffects() ||
                               (instruction.isTerminator() && succ_empty(block)))) {
        need(&instruction);
      }
    }
  }
  for (const unsigned latch : latches.set_bits()) {
    need(order[latch]->getTerminator()); // How often a loop runs always matters.
  }
  std::vector<BitVector> needed_bytes;
  for (const std::uint64_t size : sizes_) {
    needed_bytes.emplace_back(static_cast<unsigned>(size));
  }
  while (!pending.empty()) {
    Instruction* const instruction = pending.pop_back_val();
    needBlock(instruction->getParent());
    if (auto* const phi = dyn_cast<PHINode>(instruction)) {
      for (unsigned i = 0; i < phi->getNumIncomingValues(); ++i) {
        if (edge(phi->getIncomingBlock(i), phi->getParent()) != never) {
          need(phi->getIncomingValue(i));
          needBlock(phi->getIncomingBlock(i));
        }
      }
      continue;
    }
    for (Value* const operand : instruction->operands()) {
      need(operand);
    }
    const auto [array, original] = arrayOf(instruction);
    if (array < 0 || !isa<LoadInst>(instruction)) {
      continue;
    }
    bool grew = false;
    eachByte(original, [&](unsigned byte) {
      grew |= !needed_bytes[array].test(byte);
      needed_bytes[array].set(byte);
    });
    if (grew) {
      for (Instruction* const write : writes[array]) {
        bool read = false;
        eachByte(arrayOf(write).second,
                 [&](unsigned byte) { read |= needed_bytes[array].test(byte); });
        if (read) {
          need(write);
        }
      }
    }
  }

  // Nothing between a branch that is not needed and the block where its ways
  // meet matters, so it can go either way.
  for (BasicBlock* const block : order) {
    for (Instruction& instruction : make_early_inc_range(*block)) {
      if (needed.contains(&instruction)) {
        continue;
      }
      if (auto* const branch = dyn_cast<BranchInst>(&instruction)) {
        if (branch->isConditional() && edge(block, branch->getSuccessor(0)) != never &&
            edge(block, branch->getSuccessor(1)) != never) {
          branch->setCondition(ConstantInt::getTrue(branch->getContext()));
        }
      } else if (!instruction.isTerminator()) {
        if (!instruction.use_empty()) {
          instruction.replaceAllUsesWith(PoisonValue::get(instruction.getType()));
        }
        instruction.eraseFromParent();
      }
    }
  }
}

// The proof skips blocks that only contradictory branch outcomes reach. Their
// accesses would still keep every slot they may name alive.
void SlotProof::removeImpossibleEdges() {
  for (BasicBlock& block : function_) {
    auto* const branch = dyn_cast<BranchInst>(block.getTerminator());
    if (branch == nullptr || !branch->isConditional() ||
        branch->getSuccessor(0) == branch->getSuccessor(1) || reached_.lookup(&block) == never) {
      continue;
    }
    for (const unsigned index : {0u, 1u}) {
      BasicBlock* const target = branch->getSuccessor(index);
      if (edge(&block, target) == never) {
        target->removePredecessor(&block, true);
        IRBuilder<>(branch).CreateBr(branch->getSuccessor(1 - index));
        branch->eraseFromParent();
        break;
      }
    }
  }
  removeUnreachableBlocks(function_);
}

Path SlotProof::makeAtom(Value* left, Value* right) {
  const Path path = paths_.atom();
  if (!paths_.failed) {
    atom_values_.emplace_back(left, right);
  }
  return path;
}

// Whether a value is the same on every pass of a loop.
bool SlotProof::isInvariant(Value* value, const Loop& loop, unsigned depth) {
  constexpr unsigned max_depth = 8;
  auto* const instruction = dyn_cast<Instruction>(value);
  if (instruction == nullptr || !loop.contains(instruction)) {
    return true;
  }
  return depth < max_depth && isa<BinaryOperator, CastInst, ICmpInst, SelectInst>(instruction) &&
         all_of(instruction->operands(),
                [&](Value* operand) { return isInvariant(operand, loop, depth + 1); });
}

// Adds what `memory` holds on an edge to what a pass can start with. Returns
// whether that is more than before.
bool SlotProof::carry(BasicBlock* from, BasicBlock* header, const Choices<Origin>& memory) {
  const Path taken = edge(from, header);
  if (taken == never) {
    return false;
  }
  const Loop& loop = *loops_.getLoopFor(header);
  std::vector<Carried>& carried = carried_[header];
  bool changed = false;
  DenseMap<Path, Path> forgotten;
  const auto varies = [&](unsigned atom) {
    const auto [left, right] = atom_values_[atom];
    return !isInvariant(left, loop) || (right != nullptr && !isInvariant(right, loop));
  };
  const auto record = [&](std::uint64_t offset, std::uint64_t bytes, bool plain,
                          std::vector<Encoding> keys, Path path) {
    path = paths_.forget(path, varies, forgotten);
    if (path == never) {
      return;
    }
    const auto same = [](const Encoding& a, const Encoding& b) {
      return a.key.base == b.key.base && a.key.zero_extended_from == b.key.zero_extended_from &&
             a.key.scale == b.key.scale && a.xors == b.xors && a.rotates == b.rotates &&
             a.left == b.left && a.zero == b.zero;
    };
    const auto found = find_if(carried, [&](const Carried& item) {
      return item.offset == offset && item.bytes == bytes && item.plain == plain &&
             std::equal(item.keys.begin(), item.keys.end(), keys.begin(), keys.end(), same);
    });
    if (found != carried.end()) {
      const Path possible = paths_.either(found->possible, path);
      changed |= possible != found->possible;
      found->possible = possible;
      return;
    }
    changed = true;
    Choices<Encoding> encodings;
    for (const Encoding& key : keys) {
      encodings.push_back({key, always});
    }
    carried.push_back({offset, bytes, plain, std::move(keys), path,
                       makeAtom(header->getTerminator()),
                       static_cast<unsigned>(sources_.size())});
    sources_.push_back({nullptr, bytes, std::move(encodings)});
  };
  // The same key as the next pass sees it.
  const auto describe = [&](Encoding encoding, std::vector<Encoding>& keys) {
    encoding.plain = nullptr;
    Value* const base = encoding.key.base;
    if (isInvariant(base, loop)) {
      keys.push_back(encoding);
    }
    for (PHINode& phi : header->phis()) {
      if (phi.getIncomingValueForBlock(from) == base) {
        keys.push_back(encoding);
        keys.back().key.base = &phi;
      }
    }
  };
  for (const auto& item : memory) {
    const Path path = paths_.both(taken, item.path);
    const bool stored = sources_[item.value.source].store != nullptr;
    const auto bytes = sources_[item.value.source].bytes;
    const Choices<Encoding> encodings = encodingsOf(item.value); // Copied: sources_ grows.
    std::vector<Encoding> keys;
    Path known = never;
    for (const auto& encoding : encodings) {
      describe(encoding.value, keys);
      if (stored) {
        record(item.value.offset, bytes, false, std::exchange(keys, {}),
               paths_.both(path, encoding.path));
        known = paths_.either(known, encoding.path);
      }
    }
    record(item.value.offset, bytes, false, std::move(keys), paths_.without(path, known));
  }
  // A slot that is encoded on one edge can be plain on another.
  for (std::size_t i = 0; i < carried.size(); ++i) {
    const auto [offset, bytes] = std::pair{carried[i].offset, carried[i].bytes};
    if (any_of(ArrayRef(carried).take_front(i), [&](const Carried& item) {
          return item.offset == offset && item.bytes == bytes;
        })) {
      continue;
    }
    Path encoded = never;
    for (const auto& item : memory) {
      if (item.value.offset == offset && sources_[item.value.source].bytes == bytes) {
        encoded = paths_.either(encoded, item.path);
      }
    }
    record(offset, bytes, true, {}, paths_.without(taken, encoded));
  }
  return changed;
}

// What the slots hold when a pass starts: exactly one of what can be there.
bool SlotProof::enterPass(BasicBlock* header, Choices<Origin>& memory, Path reach) {
  const std::vector<Carried>& carried = carried_[header];
  for (std::size_t i = 0; i < carried.size(); ++i) {
    const Carried& item = carried[i];
    Path possible = paths_.both(reach, item.possible);
    Path later = never;
    for (std::size_t j = 0; j < carried.size(); ++j) {
      const Carried& other = carried[j];
      if (i == j || !overlaps(item.offset, item.bytes, other.offset, other.bytes)) {
        continue;
      }
      if (item.offset != other.offset || item.bytes != other.bytes) {
        if (!item.plain && !other.plain && paths_.both(possible, other.possible) != never) {
          return false;
        }
        continue;
      }
      if (j > i) {
        later = paths_.either(later, other.possible);
      } else {
        // Not where an earlier one was chosen, or was the only one left.
        Path rest = never;
        for (std::size_t k = j + 1; k < carried.size(); ++k) {
          if (carried[k].offset == other.offset && carried[k].bytes == other.bytes) {
            rest = paths_.either(rest, carried[k].possible);
          }
        }
        possible = paths_.without(
            possible, paths_.both(other.possible,
                                  paths_.either(other.chosen, paths_.negate(rest))));
      }
    }
    possible = paths_.both(possible, paths_.either(item.chosen, paths_.negate(later)));
    if (!item.plain) {
      add(memory, Origin{item.source, item.offset}, possible);
    }
  }
  return !paths_.failed;
}

bool SlotProof::analyzeBlocks(ArrayRef<BasicBlock*> order, bool& changed) {
  memories_.clear();
  reached_.clear();
  encodings_.clear();
  encoded_.clear();
  reads_.clear();
  addresses_.clear();
  plain_stores_.clear();
  ordered_.clear();
  for (BasicBlock* block : order) {
    const Loop* const loop = loops_.isLoopHeader(block) ? loops_.getLoopFor(block) : nullptr;
    Choices<Origin> memory;
    Path reach = block == &function_.getEntryBlock() ? always : never;
    for (BasicBlock* pred : predecessors(block)) {
      const auto it = memories_.find(pred);
      if (it == memories_.end() || (loop != nullptr && loop->contains(pred))) {
        continue; // Not reached, or the end of an earlier pass.
      }
      const Path incoming = edge(pred, block);
      reach = paths_.either(reach, incoming);
      if (loop != nullptr) {
        changed |= carry(pred, block, it->second);
        continue;
      }
      for (const auto& part : it->second) {
        add(memory, part.value, paths_.both(incoming, part.path));
      }
    }
    if (reach == never) {
      continue;
    }
    if (loop != nullptr && !enterPass(block, memory, reach)) {
      return false;
    }
    reached_[block] = reach;
    for (Instruction& instruction : *block) {
      if (accesses_.contains(&instruction) && !analyze(instruction, memory, reach)) {
        return false;
      }
    }
    if (auto* const branch = dyn_cast<BranchInst>(block->getTerminator())) {
      Path yes = reach;
      if (branch->isConditional() && branch->getSuccessor(0) != branch->getSuccessor(1)) {
        const Path guard = condition(branch->getCondition());
        yes = paths_.both(reach, guard);
        other_edges_[block] = {branch->getSuccessor(1), paths_.without(reach, guard)};
      }
      edges_[block] = {branch->getSuccessor(0), yes};
    } else if (block->getTerminator()->getNumSuccessors() != 0) {
      return false;
    }
    for (BasicBlock* const next : successors(block)) {
      if (loops_.isLoopHeader(next) && loops_.getLoopFor(next)->contains(block)) {
        changed |= carry(block, next, memory);
      }
    }
    if (paths_.failed) {
      return false;
    }
    memories_.try_emplace(block, std::move(memory));
  }
  return true;
}

bool SlotProof::run(bool first) {
  size_ = layout_.getTypeAllocSize(allocation_.getAllocatedType()).getFixedValue();
  if (size_ == 0 || size_ > max_size || !collectAccesses(allocation_, accesses_)) {
    return false;
  }
  collectSplitEncodings();
  dominators_.recalculate(function_);
  loops_.analyze(dominators_);
  const ReversePostOrderTraversal<Function*> order(&function_);
  DenseMap<const BasicBlock*, unsigned> ranks;
  for (const BasicBlock* block : order) {
    ranks.try_emplace(block, ranks.size());
  }
  if (ranks.size() != function_.size()) {
    return false;
  }
  // Everything that leads back has to be the back edge of a natural loop.
  for (BasicBlock* block : order) {
    for (const BasicBlock* next : successors(block)) {
      if (ranks.lookup(next) <= ranks.lookup(block) &&
          !(loops_.isLoopHeader(next) && loops_.getLoopFor(next)->contains(block))) {
        return false;
      }
    }
  }
  // What a pass leaves behind can add to what the next one starts with.
  constexpr unsigned max_passes = 32;
  const std::vector<BasicBlock*> blocks(order.begin(), order.end());
  bool changed = true;
  for (unsigned pass = 0; changed; ++pass) {
    changed = false;
    if (pass == max_passes || !analyzeBlocks(blocks, changed)) {
      return false;
    }
  }
  std::vector<BasicBlock*> executed;
  for (BasicBlock* block : order) {
    if (reached_.lookup(block) != never) {
      executed.push_back(block);
    }
  }
  // Where a result is used depends on later branches, so this comes last.
  for (BasicBlock* block : executed) {
    for (Instruction& instruction : *block) {
      if (!accesses_.contains(&instruction)) {
        observeInverse(instruction);
      }
    }
  }
  if (paths_.failed) {
    return false;
  }
  if (first && observations_.empty() && none_of(plain_stores_, [](const auto& item) {
        return item.second == nullptr;
      })) {
    return false;
  }
  // Replacing a phi of encodings must not bring an arm-local SSA value out of
  // its defining block. Validate every change before touching the IR.
  const DominatorTree& dom = dominators_;
  if (any_of(plain_stores_, [&](const auto& item) {
        return item.second != nullptr && !dom.dominates(item.second, item.first);
      })) {
    return false;
  }
  for (auto& observation : observations_) {
    if (observation.plain && !dom.dominates(observation.plain, observation.expression)) {
      observation.plain = nullptr;
    }
  }
  std::erase_if(observations_, [](const Observation& observation) {
    return observation.plain == nullptr && observation.data == nullptr;
  });
  copyPlainValues();
  trackOtherArrays();
  if (paths_.failed) {
    return false;
  }
  eraseUnobserved(executed);
  removeImpossibleEdges();
  return true;
}

// Whether two values are the same operations on the same operands.
bool sameTree(const Value* left, const Value* right, unsigned depth = 0) {
  constexpr unsigned max_depth = 6;
  if (left == right) {
    return true;
  }
  const auto* const a = dyn_cast<Instruction>(left);
  const auto* const b = dyn_cast<Instruction>(right);
  if (depth == max_depth || a == nullptr || b == nullptr ||
      !isa<BinaryOperator, CastInst, ICmpInst, SelectInst>(a) || !a->isSameOperationAs(b)) {
    return false;
  }
  for (unsigned i = 0; i < a->getNumOperands(); ++i) {
    if (!sameTree(a->getOperand(i), b->getOperand(i), depth + 1)) {
      return false;
    }
  }
  return true;
}

// Computes what all arms of a phi compute once, where they meet. SimplifyCFG
// only sinks instructions that line up at the ends of all arms.
void mergeEqualArms(Function& function) {
  const DominatorTree dom(function);
  const ReversePostOrderTraversal<Function*> order(&function);
  for (BasicBlock* const block : order) {
    for (PHINode& phi : make_early_inc_range(block->phis())) {
      Value* const first = phi.getIncomingValue(0);
      if (!all_of(phi.incoming_values(),
                  [&](const Use& arm) { return sameTree(first, arm); })) {
        continue;
      }
      Instruction* const place = &*block->getFirstInsertionPt();
      // Where the arms share an operand, it is available here too.
      const auto rebuild = [&](const auto& self, Value* value) -> Value* {
        auto* const original = dyn_cast<Instruction>(value);
        if (original == nullptr || dom.properlyDominates(original->getParent(), block)) {
          return value;
        }
        Instruction* const same = original->clone();
        same->dropPoisonGeneratingFlags(); // The arms can have different ones.
        for (Use& operand : same->operands()) {
          operand.set(self(self, operand));
        }
        same->insertBefore(place);
        return same;
      };
      phi.replaceAllUsesWith(rebuild(rebuild, first));
      phi.eraseFromParent();
    }
  }
}

// Terms with their factors, and a constant.
struct Sum {
  MapVector<Value*, APInt> terms;
  APInt constant;
};

// Adds `factor` times a value to a sum. False when that has too many terms. Terms
// can be wider than the sum if casts are looked through; only low bits count.
bool addTerms(Value* value, const APInt& factor, Sum& sum, bool through_casts = false,
              unsigned depth = 0) {
  constexpr unsigned max_depth = 12;
  constexpr unsigned max_terms = 32;
  if (const auto* const constant = dyn_cast<ConstantInt>(value)) {
    sum.constant += factor * constant->getValue().zextOrTrunc(factor.getBitWidth());
    return true;
  }
  if (auto* const cast = dyn_cast<CastInst>(value);
      cast && through_casts && depth < max_depth && isa<TruncInst, ZExtInst, SExtInst>(cast) &&
      cast->getSrcTy()->isIntegerTy() &&
      cast->getSrcTy()->getIntegerBitWidth() >= factor.getBitWidth()) {
    return addTerms(cast->getOperand(0), factor, sum, through_casts, depth + 1);
  }
  auto* const op = dyn_cast<BinaryOperator>(value);
  if (op != nullptr && depth < max_depth) {
    const auto* const scale = dyn_cast<ConstantInt>(op->getOperand(1));
    switch (op->getOpcode()) {
    case Instruction::Add:
      return addTerms(op->getOperand(0), factor, sum, through_casts, depth + 1) &&
             addTerms(op->getOperand(1), factor, sum, through_casts, depth + 1);
    case Instruction::Sub:
      return addTerms(op->getOperand(0), factor, sum, through_casts, depth + 1) &&
             addTerms(op->getOperand(1), -factor, sum, through_casts, depth + 1);
    case Instruction::Mul:
      if (scale != nullptr) {
        return addTerms(op->getOperand(0),
                        factor * scale->getValue().zextOrTrunc(factor.getBitWidth()), sum,
                        through_casts, depth + 1);
      }
      break;
    case Instruction::Shl:
      if (scale != nullptr && scale->getValue().ult(factor.getBitWidth())) {
        return addTerms(op->getOperand(0),
                        factor.shl(static_cast<unsigned>(scale->getZExtValue())), sum,
                        through_casts, depth + 1);
      }
      break;
    case Instruction::Xor:
      if (scale != nullptr && scale->isMinusOne()) { // ~x = -x - 1
        sum.constant -= factor;
        return addTerms(op->getOperand(0), -factor, sum, through_casts, depth + 1);
      }
      break;
    default:
      break;
    }
  }
  const auto found = sum.terms.insert({value, APInt::getZero(factor.getBitWidth())}).first;
  found->second += factor;
  return sum.terms.size() <= max_terms;
}

// Whether an AND is that of `narrow` and `factor` times `other`. LLVM drops what
// the high zeros of the narrow side make irrelevant.
bool isAndOf(const BinaryOperator& both, Value* narrow, Value* other, const APInt& factor) {
  const DataLayout& layout = both.getModule()->getDataLayout();
  const auto bounded = [&](Value* value) {
    const auto [source, bits] = lowBits(value);
    return std::pair{source, std::min(bits, computeKnownBits(value, layout).countMaxActiveBits())};
  };
  const auto [first, first_bits] = bounded(narrow);
  const auto [second, second_bits] = bounded(other);
  if (factor.getLoBits(first_bits) != 1) {
    return false; // The low bits of the product are not those of `other`.
  }
  const auto [left, left_bits] = bounded(both.getOperand(0));
  const auto [right, right_bits] = bounded(both.getOperand(1));
  return ((left == first && right == second) || (left == second && right == first)) &&
         std::min(left_bits, right_bits) == std::min(first_bits, second_bits);
}

// Whether a value is the complement of `factor` times `term`, except for the top
// bit.
bool isComplementOf(Value* value, Value* term, const APInt& factor) {
  const unsigned bits = factor.getBitWidth();
  Sum difference{{}, APInt(bits, 1)};
  return addTerms(value, APInt(bits, 1), difference) && addTerms(term, factor, difference) &&
         none_of(difference.terms, [](const auto& left) { return !left.second.isZero(); }) &&
         difference.constant.shl(1).isZero();
}

// a + b - 2 * (a & b) is a ^ b, however its terms are grouped, and so is
// a + b + 2 * (~a | ~b) + 2. Encodings are only recognized by that operation.
void restoreXors(Function& function) {
  const ReversePostOrderTraversal<Function*> order(&function);
  for (BasicBlock* const block : order) {
    for (Instruction& instruction : make_early_inc_range(*block)) {
      if (!instruction.getType()->isIntegerTy() ||
          (instruction.getOpcode() != Instruction::Add &&
           instruction.getOpcode() != Instruction::Sub)) {
        continue;
      }
      const unsigned bits = instruction.getType()->getIntegerBitWidth();
      const APInt one(bits, 1);
      Sum sum{{}, APInt::getZero(bits)};
      if (bits < 2 || !addTerms(&instruction, one, sum)) {
        continue;
      }
      for (const auto& [term, factor] : sum.terms) {
        auto* const both = dyn_cast<BinaryOperator>(term);
        const bool either = both != nullptr && both->getOpcode() == Instruction::Or && factor == 2;
        if (!either && (both == nullptr || both->getOpcode() != Instruction::And ||
                        factor + 2 != 0)) {
          continue;
        }
        Sum rest = sum;
        rest.terms[both] -= factor;
        rest.constant -= either ? 2 : 0;
        rest.terms.remove_if([](const auto& left) { return left.second.isZero(); });
        Value* left = nullptr;
        Value* right = nullptr;
        if (rest.terms.size() == 2 && rest.constant.isZero()) {
          for (unsigned i : {0u, 1u}) {
            const auto& [narrow, once] = rest.terms.begin()[i];
            const auto& [other, times] = rest.terms.begin()[1 - i];
            if (once.isOne() &&
                (either ? isComplementOf(both->getOperand(0), narrow, once) &&
                              isComplementOf(both->getOperand(1), other, times) ||
                          isComplementOf(both->getOperand(1), narrow, once) &&
                              isComplementOf(both->getOperand(0), other, times)
                        : isAndOf(*both, narrow, other, times))) {
              left = narrow;
              right = times.isOne() ? other
                                    : BinaryOperator::CreateMul(
                                          other, ConstantInt::get(other->getType(), times), "",
                                          &instruction);
              break;
            }
          }
        }
        if (left == nullptr) {
          if (either || !addTerms(both->getOperand(0), -one, rest) ||
              !addTerms(both->getOperand(1), -one, rest) || !rest.constant.isZero() ||
              any_of(rest.terms, [](const auto& term) { return !term.second.isZero(); })) {
            continue;
          }
          left = both->getOperand(0);
          right = both->getOperand(1);
        }
        auto* const restored = BinaryOperator::CreateXor(left, right, "", &instruction);
        restored->takeName(&instruction);
        instruction.replaceAllUsesWith(restored);
        instruction.eraseFromParent();
        break;
      }
    }
  }
}

// Drops what a sum adds and subtracts again. InstCombine does not see that when
// the terms meet in different widths, as in a sum that also gives a carry.
void cancelTerms(Function& function) {
  for (BasicBlock& block : function) {
    for (Instruction& instruction : make_early_inc_range(block)) {
      const unsigned opcode = instruction.getOpcode();
      if (!instruction.getType()->isIntegerTy() ||
          (opcode != Instruction::Add && opcode != Instruction::Sub &&
           opcode != Instruction::Trunc)) {
        continue;
      }
      const unsigned bits = instruction.getType()->getIntegerBitWidth();
      Sum sum{{}, APInt::getZero(bits)};
      if (!addTerms(&instruction, APInt(bits, 1), sum, true) ||
          none_of(sum.terms, [](const auto& term) { return term.second.isZero(); })) {
        continue;
      }
      IRBuilder<> builder(&instruction);
      Value* result = ConstantInt::get(instruction.getType(), sum.constant);
      for (const auto& [term, factor] : sum.terms) {
        if (!factor.isZero()) {
          result = builder.CreateAdd(
              result, builder.CreateMul(builder.CreateZExtOrTrunc(term, instruction.getType()),
                                        builder.getInt(factor)));
        }
      }
      instruction.replaceAllUsesWith(result);
      instruction.eraseFromParent();
    }
  }
}

// Turns the plain copy into values and merges branch arms that compute the same,
// so that a result no longer depends on the branch that led to it.
void simplify(Function& function, bool split_arrays) {
  LoopAnalysisManager loops;
  FunctionAnalysisManager functions;
  CGSCCAnalysisManager components;
  ModuleAnalysisManager modules;
  PassBuilder builder;
  builder.registerModuleAnalyses(modules);
  builder.registerCGSCCAnalyses(components);
  builder.registerFunctionAnalyses(functions);
  builder.registerLoopAnalyses(loops);
  builder.crossRegisterProxies(loops, functions, components, modules);
  cancelTerms(function);
  restoreXors(function);
  FunctionPassManager passes;
  if (split_arrays) {
    passes.addPass(SROAPass(SROAOptions::PreserveCFG));
  }
  passes.addPass(EarlyCSEPass(true));
  passes.addPass(InstCombinePass());
  // PRE would move shared computations into the arms of irrelevant branches.
  passes.addPass(GVNPass(GVNOptions().setPRE(false).setLoadPRE(false)));
  passes.run(function, functions);
  mergeEqualArms(function);
  functions.invalidate(function, PreservedAnalyses::none());
  passes = FunctionPassManager();
  passes.addPass(
      // Switches would be lowered again, but leave their value frozen.
      SimplifyCFGPass(SimplifyCFGOptions()
                          .hoistCommonInsts(true)
                          .sinkCommonInsts(true)
                          .setSimplifyCondBranch(false)));
  passes.addPass(InstCombinePass());
  passes.addPass(LowerSwitchPass()); // SlotProof only follows branches.
  passes.run(function, functions);
  removeUnreachableBlocks(function); // Lowering leaves those of impossible cases.
}

// Changes `function` only when nothing in it needs the encoded array afterwards.
bool foldSlots(Function& function, AllocaInst& allocation) {
  ValueToValueMapTy copies;
  Function* const attempt = CloneFunction(&function, copies);
  // What one round proves can show that a branch did not matter, and with it
  // the encoded bytes that decided it.
  constexpr unsigned max_rounds = 4;
  WeakVH encoded(copies[&allocation]);
  simplify(*attempt, false);
  bool folded = false;
  for (unsigned round = 0; encoded && !folded && round < max_rounds; ++round) {
    if (!SlotProof(*attempt, *cast<AllocaInst>(encoded)).run(round == 0)) {
      break;
    }
    folded = !encoded;
    if (!folded) {
      simplify(*attempt, true); // Can split the array, which leaves its values encoded.
    }
  }
  if (folded) {
    for (BasicBlock& block : function) {
      block.dropAllReferences();
    }
    while (!function.empty()) {
      function.begin()->eraseFromParent();
    }
    function.splice(function.begin(), attempt);
    for (auto [from, to] : zip_equal(attempt->args(), function.args())) {
      from.replaceAllUsesWith(&to);
    }
  }
  attempt->eraseFromParent();
  return folded;
}

} // namespace

bool foldPrivateSlots(llvm::Function& function) {
  if (function.isDeclaration() || function.size() > 8192 ||
      function.getInstructionCount() > 131072 ||
      function.getParent()->getDataLayout().getIndexSizeInBits(0) != 64) {
    return false;
  }
  // The proof handles only static, nonescaping byte arrays, independently of
  // how they were named or where the original bytes came from.
  const auto foldOne = [&] {
    for (Instruction& instruction : function.getEntryBlock()) {
      auto* const allocation = dyn_cast<AllocaInst>(&instruction);
      if (allocation && allocation->isStaticAlloca() && !allocation->isArrayAllocation() &&
          allocation->getAddressSpace() == 0 && allocation->getAllocatedType()->isArrayTy() &&
          cast<ArrayType>(allocation->getAllocatedType())->getElementType()->isIntegerTy(8) &&
          foldSlots(function, *allocation)) {
        return true; // The function has a new body.
      }
    }
    return false;
  };
  constexpr unsigned max_arrays = 4;
  unsigned folded = 0;
  while (folded < max_arrays && foldOne()) {
    ++folded;
  }
  return folded != 0;
}

} // namespace mergen::v2
