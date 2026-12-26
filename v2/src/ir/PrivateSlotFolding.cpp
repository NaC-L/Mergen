#include "PrivateSlotFolding.hpp"

#include <llvm/ADT/APInt.h>
#include <llvm/ADT/ArrayRef.h>
#include <llvm/ADT/DenseMap.h>
#include <llvm/ADT/PostOrderIterator.h>
#include <llvm/ADT/SmallPtrSet.h>
#include <llvm/ADT/SmallVector.h>
#include <llvm/Analysis/ValueTracking.h>
#include <llvm/IR/CFG.h>
#include <llvm/IR/ConstantRange.h>
#include <llvm/IR/Dominators.h>
#include <llvm/IR/Function.h>
#include <llvm/IR/IRBuilder.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/IntrinsicInst.h>
#include <llvm/IR/Module.h>
#include <llvm/IR/ValueHandle.h>
#include <llvm/Support/KnownBits.h>
#include <llvm/Transforms/Utils/Local.h>

#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <tuple>
#include <utility>
#include <vector>

namespace mergen::v2 {
namespace {

using namespace llvm;
using Path = unsigned;
constexpr Path never = 0;
constexpr Path always = 1;

// A reduced ordered decision diagram shares reconverging paths without
// enumerating all histories. Unproved comparisons are independent atoms.
class Paths {
public:
  Path atom() {
    if (atoms_ == 512) {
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
  bool failed = false;

private:
  using Node = std::tuple<unsigned, Path, Path>;

  Path node(unsigned atom, Path no, Path yes) {
    if (no == yes) {
      return no;
    }
    if (nodes_.size() == 32768) {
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
    if (failed || applications_.size() == 131072) {
      failed = true;
      return never;
    }
    const auto [a, lo, hi] = nodes_[left];
    const auto [b, low, high] = nodes_[right];
    // A recent branch usually gates an already shared older history.
    const unsigned atom = std::max(a, b);
    const Path no = combine(a == atom ? lo : left, b == atom ? low : right, disjunction);
    const Path yes = combine(a == atom ? hi : left, b == atom ? high : right, disjunction);
    if (applications_.size() >= 131072) {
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
  }
  if (negative) {
    scale.negate();
  }
  if (auto* const extend = dyn_cast<ZExtInst>(value)) {
    value = extend->getOperand(0);
  }
  return {value, value->getType()->getIntegerBitWidth(), scale.getZExtValue()};
}

struct Encoding {
  Value* plain;
  Key key;
  bool rotates;
  unsigned left;
};

std::optional<Encoding> encode(Value* expression, unsigned plain_operand) {
  const auto rotate = rotation(expression);
  auto* const op = dyn_cast<BinaryOperator>(rotate ? rotate->input : expression);
  if (op == nullptr || op->getOpcode() != (rotate ? Instruction::Xor : Instruction::Add)) {
    return std::nullopt;
  }
  return Encoding{op->getOperand(plain_operand), keyShape(op->getOperand(1 - plain_operand), false),
                  rotate.has_value(), rotate ? rotate->left : 0};
}

struct Inverse {
  LoadInst* load;
  Key key;
  bool rotates;
  unsigned left;
};

std::optional<Inverse> decode(Value* expression) {
  auto* const op = dyn_cast<BinaryOperator>(expression);
  if (op == nullptr) {
    return std::nullopt;
  }
  for (unsigned i : {0u, 1u}) {
    Value* const data = op->getOperand(i);
    Value* const key = op->getOperand(1 - i);
    if (op->getOpcode() == Instruction::Xor) {
      const auto rotate = rotation(data);
      if (rotate) {
        if (auto* const load = dyn_cast<LoadInst>(rotate->input)) {
          return Inverse{load, keyShape(key, false), true, rotate->left};
        }
      }
    } else if ((op->getOpcode() == Instruction::Sub && i == 0) ||
               op->getOpcode() == Instruction::Add) {
      if (auto* const load = dyn_cast<LoadInst>(data)) {
        return Inverse{load, keyShape(key, op->getOpcode() == Instruction::Add), false, 0};
      }
    }
  }
  return std::nullopt;
}

// InstCombine can move truncation across an inverse, and replace a truncated
// right rotation by a logical shift when none of the wrapped bits are read.
std::optional<Inverse> decodeProjection(Instruction& expression) {
  if (auto* const trunc = dyn_cast<TruncInst>(&expression)) {
    if (trunc->getSrcTy()->isIntegerTy() && trunc->getSrcTy()->getIntegerBitWidth() <= 64) {
      return decode(trunc->getOperand(0));
    }
  }
  auto* const op = dyn_cast<BinaryOperator>(&expression);
  if (op == nullptr || op->getOpcode() != Instruction::Xor) {
    return std::nullopt;
  }
  for (unsigned i : {0u, 1u}) {
    auto* const trunc = dyn_cast<TruncInst>(op->getOperand(i));
    if (trunc == nullptr || !trunc->getSrcTy()->isIntegerTy()) {
      continue;
    }
    const unsigned bits = trunc->getSrcTy()->getIntegerBitWidth();
    if (bits > 64) {
      continue;
    }
    auto* const input = trunc->getOperand(0);
    if (const auto rotate = rotation(input)) {
      if (auto* load = dyn_cast<LoadInst>(rotate->input)) {
        return Inverse{load, keyShape(op->getOperand(1 - i), false), true, rotate->left};
      }
    } else if (auto* const shift = dyn_cast<BinaryOperator>(input);
               shift && shift->getOpcode() == Instruction::LShr) {
      auto* const load = dyn_cast<LoadInst>(shift->getOperand(0));
      const auto* const amount = dyn_cast<ConstantInt>(shift->getOperand(1));
      if (load && amount && amount->getZExtValue() <=
                                bits - trunc->getDestTy()->getIntegerBitWidth()) {
        return Inverse{load, keyShape(op->getOperand(1 - i), false), true,
                       (bits - static_cast<unsigned>(amount->getZExtValue())) % bits};
      }
    }
  }
  return std::nullopt;
}

class SlotProof {
public:
  SlotProof(Function& function, AllocaInst& allocation)
      : function_(function), allocation_(allocation), layout_(function.getParent()->getDataLayout()) {}

  bool run();

private:
  struct Origin {
    StoreInst* store;
    std::uint64_t offset;
    bool operator==(const Origin&) const = default;
  };
  struct Read {
    Choices<Origin> origins;
    Path encrypted = never;
    Path covered = never;
  };
  struct Rewrite {
    StoreInst* store;
    Value* plain; // Null removes a proved inverse.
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
  Path equal(Value* left, Value* right);
  Path compare(ICmpInst& cmp, Value* left, Value* right);
  Choices<std::uint64_t> offsets(Value* pointer, unsigned depth = 0);
  bool collectAccesses();
  void collectSplitEncodings();
  bool analyze(Instruction& instruction, Choices<Origin>& memory, Path reach);
  bool foldInverse(StoreInst& store, const Choices<Value*>& arms,
                   const Choices<std::uint64_t>& offsets, Choices<Origin>& memory, Path reach);
  void observeInverse(Instruction& instruction, Path reach);
  Path matchInverse(const Inverse& inverse, const Encoding& encoding, unsigned result_bits);
  bool onlyRewrittenUses(Instruction* value, Path encrypted, unsigned depth = 0);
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
    if (depth > 128 || work_ == 262144) {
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
  SmallPtrSet<Instruction*, 32> accesses_;
  DenseMap<const BasicBlock*, std::pair<const BasicBlock*, Path>> edges_, other_edges_;
  DenseMap<Value*, Choices<Value*>> alternatives_;
  DenseMap<Value*, Path> conditions_;
  DenseMap<Value*, unsigned> numbers_;
  DenseMap<std::pair<unsigned, unsigned>, Path> equalities_;
  DenseMap<BasicBlock*, Choices<Origin>> memories_;
  DenseMap<BasicBlock*, Path> reached_;
  DenseMap<StoreInst*, Choices<Encoding>> encodings_;
  DenseMap<StoreInst*, Encoding> split_encodings_;
  DenseMap<LoadInst*, Read> reads_;
  SmallPtrSet<StoreInst*, 32> removed_;
  SmallPtrSet<Instruction*, 32> observed_;
  DenseMap<Instruction*, Path> proved_users_;
  std::vector<LoadInst*> loads_;
  std::vector<Rewrite> rewrites_;
  std::vector<std::pair<Instruction*, Value*>> observations_;
};

const Choices<Value*>& SlotProof::values(Value* value, unsigned depth) {
  if (const auto found = alternatives_.find(value); found != alternatives_.end()) {
    return found->second;
  }
  Choices<Value*> result;
  if (budget(depth)) {
    if (auto* const phi = dyn_cast<PHINode>(value)) {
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

Path SlotProof::equal(Value* left, Value* right) {
  if (left == right) {
    return always;
  }
  if (isa<ConstantInt>(left)) {
    std::swap(left, right);
  }
  bool invert = false;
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
    const APInt unknown = ~(known.Zero | known.One);
    if (unknown.isPowerOf2() && constant->getValue() != known.One) {
      invert = true;
      right = ConstantInt::get(left->getContext(), known.One);
    }
  }
  unsigned a = numbers_.try_emplace(left, numbers_.size()).first->second;
  unsigned b = numbers_.try_emplace(right, numbers_.size()).first->second;
  if (a > b) {
    std::swap(a, b);
  }
  const auto [found, inserted] = equalities_.try_emplace({a, b}, never);
  if (inserted) {
    found->second = paths_.atom();
  }
  return invert ? paths_.negate(found->second) : found->second;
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
  }
  return equal(&cmp, ConstantInt::getTrue(cmp.getContext()));
}

Path SlotProof::condition(Value* value, unsigned depth) {
  if (const auto found = conditions_.find(value); found != conditions_.end()) {
    return found->second;
  }
  Path yes = never;
  if (budget(depth)) {
    if (auto* const cmp = dyn_cast<ICmpInst>(value);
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
    } else if (isa<PHINode, SelectInst>(value)) {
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

Choices<std::uint64_t> SlotProof::offsets(Value* pointer, unsigned depth) {
  Choices<std::uint64_t> result;
  if (!budget(depth)) {
    return result;
  }
  if (pointer == &allocation_) {
    return {{0, always}};
  }
  if (auto* const gep = dyn_cast<GetElementPtrInst>(pointer)) {
    const auto base = offsets(gep->getPointerOperand(), depth + 1);
    APInt offset(64, 0);
    if (gep->accumulateConstantOffset(layout_, offset)) {
      for (const auto& part : base) {
        add(result, part.value + offset.getZExtValue(), part.path);
      }
    } else if (gep->getNumIndices() == 1 && gep->getSourceElementType()->isIntegerTy(8)) {
      for (const auto& index : values(gep->getOperand(1), depth + 1)) {
        const auto* constant = dyn_cast<ConstantInt>(index.value);
        if (constant == nullptr) {
          paths_.failed = true;
          break;
        }
        for (const auto& part : base) {
          add(result, part.value + constant->getValue().sextOrTrunc(64).getZExtValue(),
              paths_.both(part.path, index.path));
        }
      }
    } else {
      paths_.failed = true;
    }
  } else if (isa<PHINode, SelectInst>(pointer)) {
    const auto arms = values(pointer, depth + 1);
    for (const auto& arm : arms) {
      for (const auto& part : offsets(arm.value, depth + 1)) {
        add(result, part.value, paths_.both(arm.path, part.path));
      }
    }
  } else {
    paths_.failed = true;
  }
  return result;
}

Path SlotProof::sameKey(const Key& left, const Key& right, unsigned bits) {
  if (std::min(left.zero_extended_from, bits) != std::min(right.zero_extended_from, bits) ||
      APInt(bits, left.scale) != APInt(bits, right.scale)) {
    return never;
  }
  if (left.base == right.base) {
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
      if (a.value == b.value) {
        match = paths_.either(match, paths_.both(a.path, b.path));
      }
    }
  }
  return match;
}

bool SlotProof::collectAccesses() {
  std::vector<Value*> pending{&allocation_};
  SmallPtrSet<Value*, 32> seen;
  seen.insert(&allocation_);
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
        accesses_.insert(load);
      } else if (auto* const store = dyn_cast<StoreInst>(instruction);
                 store && store->isSimple() && use.getOperandNo() == StoreInst::getPointerOperandIndex()) {
        accesses_.insert(store);
      } else if (auto* const copy = dyn_cast<MemCpyInst>(instruction);
                 copy && !copy->isVolatile() && copy->getRawDest() == &allocation_ &&
                 &use == &copy->getArgOperandUse(0) && isa<ConstantInt>(copy->getLength()) &&
                 copy->getParent() == &function_.getEntryBlock()) {
        accesses_.insert(copy);
      } else {
        return false;
      }
    }
  }
  return !accesses_.empty();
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
                        key.scale};
        modes[pair] |= encoding->rotates ? 2 : 1;
        candidates.push_back({store, *encoding, pair});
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
  if (!first || !second) {
    return nullptr;
  }
  const auto score = [&](const Encoding& e) {
    return (e.key.scale != 1) +
           (e.key.zero_extended_from != store.getValueOperand()->getType()->getIntegerBitWidth());
  };
  const unsigned preferred = score(*second) > score(*first) ? 1 : 0;
  for (unsigned operand : {preferred, 1 - preferred}) {
    Value* const plain = operand == 0 ? first->plain : second->plain;
    if (isa<UndefValue, PoisonValue>(plain)) {
      continue;
    }
    Choices<Encoding> encodings;
    bool adds = false;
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
      adds |= !item->rotates;
      encodings.push_back({*item, arm.path});
    }
    if (encodings.size() == arms.size() && adds && rotates) {
      encodings_[&store] = std::move(encodings);
      return plain;
    }
  }
  return nullptr;
}

Path SlotProof::matchInverse(const Inverse& inverse, const Encoding& encoding,
                             unsigned result_bits) {
  const unsigned bits = inverse.load->getType()->getIntegerBitWidth();
  // Subtraction cancels addition modulo the result width. For the other
  // mode, complementary rotates cancel before the two XORs cancel.
  if (inverse.rotates != encoding.rotates || (inverse.left + encoding.left) % bits != 0) {
    return never;
  }
  return sameKey(encoding.key, inverse.key, result_bits);
}

void SlotProof::observeInverse(Instruction& instruction, Path reach) {
  if (!instruction.getType()->isIntegerTy() || instruction.getType()->getIntegerBitWidth() > 64) {
    return;
  }
  const Choice<Value*> direct{&instruction, always};
  // Cached partitions are immutable, even if proving a key adds other entries.
  const ArrayRef<Choice<Value*>> arms = isa<SelectInst, PHINode>(instruction)
                                          ? ArrayRef<Choice<Value*>>(values(&instruction))
                                          : ArrayRef<Choice<Value*>>(direct);
  const unsigned bits = instruction.getType()->getIntegerBitWidth();
  Value* plain = nullptr;
  LoadInst* loaded = nullptr;
  bool same_plain = true;
  bool same_load = true;
  Path total = never;
  SmallVector<std::pair<Read*, Path>, 2> proved;
  for (const auto& arm : arms) {
    const Path needed = paths_.both(reach, arm.path);
    if (needed == never) {
      continue;
    }
    auto inverse = decode(arm.value);
    if (!inverse) {
      auto* const op = dyn_cast<Instruction>(arm.value);
      inverse = op ? decodeProjection(*op) : std::nullopt;
      if (!inverse) {
        return;
      }
    }
    const auto found = reads_.find(inverse->load);
    if (found == reads_.end()) {
      return;
    }
    Read& read = found->second;
    same_load &= loaded == nullptr || loaded == inverse->load;
    loaded = inverse->load;
    Path covered = never;
    for (const auto& origin : read.origins) {
      for (const auto& encoding : encodings_.find(origin.value.store)->second) {
        if (!budget()) {
          return;
        }
        const Path active = paths_.both(needed, paths_.both(origin.path, encoding.path));
        const Path path = paths_.both(active, matchInverse(*inverse, encoding.value, bits));
        if (path == never) {
          continue;
        }
        same_plain &= plain == nullptr || plain == encoding.value.plain;
        plain = encoding.value.plain;
        covered = paths_.either(covered, path);
      }
    }
    if (paths_.without(needed, covered) != never) {
      return;
    }
    total = paths_.either(total, covered);
    proved.emplace_back(&read, covered);
  }
  // When the origin varies, the same load will read the plain representation
  // after this rewrite; there is no need to reconstruct its address choices.
  Value* const replacement = same_plain ? plain : (same_load ? loaded : nullptr);
  if (replacement && paths_.without(reach, total) == never && !paths_.failed) {
    for (const auto& [read, path] : proved) {
      read->covered = paths_.either(read->covered, path);
    }
    observations_.emplace_back(&instruction, replacement);
    observed_.insert(&instruction);
  }
}

bool SlotProof::foldInverse(StoreInst& store, const Choices<Value*>& arms,
                            const Choices<std::uint64_t>& address, Choices<Origin>& memory,
                            Path reach) {
  Path proved = never;
  std::vector<std::pair<LoadInst*, Path>> consumed;
  for (const auto& arm : arms) {
    const Path active = paths_.both(arm.path, reach);
    if (active == never) {
      continue;
    }
    const auto inverse = decode(arm.value);
    if (!inverse || inverse->load->getType() != store.getValueOperand()->getType()) {
      return false;
    }
    const auto read = reads_.find(inverse->load);
    if (read == reads_.end()) {
      return false;
    }
    Path covered = never;
    for (const auto& dest : address) {
      for (const auto& seen : read->second.origins) {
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
        for (const auto& encoding : encodings_.find(seen.value.store)->second) {
          const Path same = matchInverse(*inverse, encoding.value,
                                         inverse->load->getType()->getIntegerBitWidth());
          covered = paths_.either(covered, paths_.both(on_path, paths_.both(encoding.path, same)));
        }
      }
    }
    if (paths_.without(active, covered) != never) {
      return false;
    }
    consumed.emplace_back(inverse->load, covered);
    proved = paths_.either(proved, covered);
  }
  if (proved == never || paths_.without(reach, proved) != never || paths_.failed) {
    return false;
  }
  for (const auto& [load, path] : consumed) {
    auto& read = reads_.find(load)->second;
    read.covered = paths_.either(read.covered, path);
  }
  removed_.insert(&store);
  rewrites_.push_back({&store, nullptr});
  return true;
}

bool SlotProof::analyze(Instruction& instruction, Choices<Origin>& memory, Path reach) {
  if (auto* const copy = dyn_cast<MemCpyInst>(&instruction)) {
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
  if (load != nullptr) {
    Read read;
    for (const auto& dest : address) {
      for (const auto& item : memory) {
        if (!budget()) {
          return false;
        }
        const auto n = width(item.value.store);
        if (overlaps(dest.value, bytes, item.value.offset, n)) {
          const Path path = paths_.both(dest.path, item.path);
          read.encrypted = paths_.either(read.encrypted, path);
          if (dest.value == item.value.offset && bytes == n) {
            add(read.origins, item.value, path);
          }
        }
      }
    }
    loads_.push_back(load);
    reads_[load] = std::move(read);
    return !paths_.failed;
  }
  const auto arms = values(store->getValueOperand());
  Value* const plain = encryption(*store, arms);
  if (plain) {
    rewrites_.push_back({store, plain});
  } else {
    foldInverse(*store, arms, address, memory, reach);
  }
  for (const auto& dest : address) {
    for (auto& item : memory) {
      if (!budget()) {
        return false;
      }
      const auto n = width(item.value.store);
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
    for (const auto& dest : address) {
      add(memory, Origin{store, dest.value}, dest.path);
    }
  }
  return !paths_.failed;
}

bool SlotProof::onlyRewrittenUses(Instruction* value, Path encrypted, unsigned depth) {
  if (!budget(depth)) {
    return false;
  }
  const Path proved = proved_users_.lookup(value);
  const Path remaining = paths_.without(encrypted, proved);
  if (remaining == never) {
    return !paths_.failed;
  }
  for (Use& use : value->uses()) {
    auto* const next = dyn_cast<Instruction>(use.getUser());
    if (next == nullptr) {
      return false;
    }
    if (auto* const store = dyn_cast<StoreInst>(next); store && removed_.contains(store)) {
      continue;
    }
    if (observed_.contains(next)) {
      continue;
    }
    // A read may feed a plain use in one arm and an inverse in another.
    Path used = reached_.lookup(next->getParent());
    if (auto* const phi = dyn_cast<PHINode>(next)) {
      used = edge(phi->getIncomingBlock(use), phi->getParent());
    } else if (auto* const select = dyn_cast<SelectInst>(next); select && use.getOperandNo() != 0) {
      const Path yes = condition(select->getCondition());
      used = paths_.both(used, use.getOperandNo() == 1 ? yes : paths_.negate(yes));
    }
    const Path part = paths_.both(remaining, used);
    if (part != never && (next->mayHaveSideEffects() || next->isTerminator() ||
                          !onlyRewrittenUses(next, part, depth + 1))) {
      return false;
    }
  }
  proved_users_[value] = paths_.either(proved, remaining);
  return !paths_.failed;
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

bool SlotProof::run() {
  size_ = layout_.getTypeAllocSize(allocation_.getAllocatedType()).getFixedValue();
  if (size_ == 0 || size_ > 4096 || !collectAccesses()) {
    return false;
  }
  collectSplitEncodings();
  const ReversePostOrderTraversal<Function*> order(&function_);
  DenseMap<const BasicBlock*, unsigned> ranks;
  for (const BasicBlock* block : order) {
    ranks.try_emplace(block, ranks.size());
  }
  if (ranks.size() != function_.size()) {
    return false;
  }
  // A phi has one value per execution only in the acyclic region we model.
  for (BasicBlock* block : order) {
    for (const BasicBlock* next : successors(block)) {
      if (ranks.lookup(next) <= ranks.lookup(block)) {
        return false;
      }
    }
  }
  for (BasicBlock* block : order) {
    Choices<Origin> memory;
    Path reach = block == &function_.getEntryBlock() ? always : never;
    for (BasicBlock* pred : predecessors(block)) {
      const Path incoming = edge(pred, block);
      reach = paths_.either(reach, incoming);
      const auto it = memories_.find(pred);
      if (it != memories_.end()) {
        for (const auto& part : it->second) {
          add(memory, part.value, paths_.both(incoming, part.path));
        }
      }
    }
    if (reach == never) {
      continue;
    }
    reached_[block] = reach;
    for (Instruction& instruction : *block) {
      if (accesses_.contains(&instruction)) {
        if (!analyze(instruction, memory, reach)) {
          return false;
        }
      } else {
        observeInverse(instruction, reach);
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
    if (paths_.failed) {
      return false;
    }
    memories_.try_emplace(block, std::move(memory));
  }
  if (removed_.empty() && observations_.empty()) {
    return false;
  }
  for (LoadInst* load : loads_) {
    const auto& read = reads_.find(load)->second;
    if (read.encrypted != never && (paths_.without(read.encrypted, read.covered) != never ||
                                   !onlyRewrittenUses(load, read.encrypted))) {
      return false;
    }
  }
  if (paths_.failed) {
    return false;
  }
  // Replacing a phi of encodings must not bring an arm-local SSA value out of
  // its defining block. Validate every change before touching the IR.
  DominatorTree dom(function_);
  for (const auto& rewrite : rewrites_) {
    if (rewrite.plain && !dom.dominates(rewrite.plain, rewrite.store)) {
      return false;
    }
  }
  for (const auto& [expression, plain] : observations_) {
    if (!dom.dominates(plain, expression)) {
      return false;
    }
  }
  SmallVector<WeakTrackingVH, 32> dead;
  for (const auto& rewrite : rewrites_) {
    dead.emplace_back(rewrite.store->getValueOperand());
    if (rewrite.plain) {
      rewrite.store->setOperand(0, rewrite.plain);
    } else {
      dead.emplace_back(rewrite.store->getPointerOperand());
      rewrite.store->eraseFromParent();
    }
  }
  // Reverse order lets an earlier replacement update the newly inserted
  // users of that value as well.
  for (auto it = observations_.rbegin(); it != observations_.rend(); ++it) {
    const auto [expression, plain] = *it;
    IRBuilder<> builder(isa<PHINode>(expression) ? expression->getParent()->getFirstNonPHI()
                                                : expression);
    expression->replaceAllUsesWith(plain->getType() == expression->getType()
                                       ? plain
                                       : builder.CreateTrunc(plain, expression->getType()));
    dead.emplace_back(expression);
  }
  RecursivelyDeleteTriviallyDeadInstructionsPermissive(dead);
  removeImpossibleEdges();
  return true;
}

} // namespace

bool foldPrivateSlots(llvm::Function& function) {
  if (function.isDeclaration() || function.size() > 2048 ||
      function.getInstructionCount() > 16384 ||
      function.getParent()->getDataLayout().getIndexSizeInBits(0) != 64) {
    return false;
  }
  bool changed = false;
  // The proof handles only static, nonescaping byte arrays, independently of
  // how they were named or where the original bytes came from.
  for (Instruction& instruction : function.getEntryBlock()) {
    auto* const allocation = dyn_cast<AllocaInst>(&instruction);
    if (allocation && allocation->isStaticAlloca() && !allocation->isArrayAllocation() &&
        allocation->getAddressSpace() == 0 && allocation->getAllocatedType()->isArrayTy() &&
        cast<ArrayType>(allocation->getAllocatedType())->getElementType()->isIntegerTy(8)) {
      changed |= SlotProof(function, *allocation).run();
    }
  }
  return changed;
}

} // namespace mergen::v2
