#pragma once

#include "mergen/v2/PeImage.hpp"

#include <llvm/ADT/APInt.h>
#include <llvm/ADT/SmallVector.h>
#include <llvm/ADT/DenseMap.h>
#include <llvm/Analysis/InstructionSimplify.h>
#include <llvm/IR/Constants.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/IntrinsicInst.h>
#include <llvm/IR/Module.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <vector>

namespace mergen::v2 {
namespace {

// Pure LLVM integer semantics, shared by authoritative constant folding and
// advisory evaluation. No witness state or memory facts enter this function.
std::optional<llvm::APInt> evaluatePureIntrinsic(
    llvm::Intrinsic::ID id, const llvm::APInt& first,
    const llvm::APInt* second = nullptr, const llvm::APInt* amount = nullptr) {
  if (id == llvm::Intrinsic::ctpop) {
    return llvm::APInt(first.getBitWidth(), first.popcount());
  }
  if (id == llvm::Intrinsic::bswap) {
    return first.getBitWidth() % 16 == 0
               ? std::optional<llvm::APInt>{first.byteSwap()} : std::nullopt;
  }
  if ((id != llvm::Intrinsic::fshl && id != llvm::Intrinsic::fshr) ||
      second == nullptr || amount == nullptr ||
      first.getBitWidth() != second->getBitWidth()) {
    return std::nullopt;
  }
  const unsigned width = first.getBitWidth();
  const unsigned shift = static_cast<unsigned>(amount->urem(width));
  if (shift == 0) {
    return id == llvm::Intrinsic::fshl ? first : *second;
  }
  return id == llvm::Intrinsic::fshl
             ? first.shl(shift) | second->lshr(width - shift)
             : second->lshr(shift) | first.shl(width - shift);
}

// A low-byte/word AND preserves the other register bits. Recognize its
// recombination as the same exact alignment as a full-width AND.
std::optional<std::pair<llvm::Value*, std::uint64_t>> alignedSource(
    const llvm::Value* value) {
  if (value == nullptr || !value->getType()->isIntegerTy(64)) {
    return std::nullopt;
  }
  const auto masked = [](const llvm::Value* input, const llvm::ConstantInt*& mask)
      -> llvm::Value* {
    const auto* binary = llvm::dyn_cast<llvm::BinaryOperator>(input);
    if (binary == nullptr || binary->getOpcode() != llvm::Instruction::And) {
      return nullptr;
    }
    for (unsigned side = 0; side < 2; ++side) {
      mask = llvm::dyn_cast<llvm::ConstantInt>(binary->getOperand(side));
      if (mask != nullptr) {
        return binary->getOperand(1 - side);
      }
    }
    return nullptr;
  };
  const auto powerOfTwo = [](std::uint64_t number) {
    return number != 0 && (number & (number - 1)) == 0;
  };
  const llvm::ConstantInt* mask = nullptr;
  if (llvm::Value* source = masked(value, mask)) {
    const std::uint64_t alignment = 0 - mask->getZExtValue();
    if (powerOfTwo(alignment)) {
      return std::pair{source, alignment};
    }
  }
  const auto* combine = llvm::dyn_cast<llvm::BinaryOperator>(value);
  if (combine == nullptr || combine->getOpcode() != llvm::Instruction::Or) {
    return std::nullopt;
  }
  for (unsigned side = 0; side < 2; ++side) {
    llvm::Value* source = masked(combine->getOperand(side), mask);
    const auto* low = llvm::dyn_cast<llvm::ZExtInst>(combine->getOperand(1 - side));
    if (source == nullptr || low == nullptr) {
      continue;
    }
    const unsigned bits = low->getSrcTy()->getIntegerBitWidth();
    if ((bits != 8 && bits != 16) ||
        mask->getZExtValue() != ~((std::uint64_t{1} << bits) - 1)) {
      continue;
    }
    const llvm::ConstantInt* low_mask = nullptr;
    llvm::Value* field = masked(low->getOperand(0), low_mask);
    const auto* truncate = llvm::dyn_cast_or_null<llvm::TruncInst>(field);
    if (truncate == nullptr || truncate->getOperand(0) != source) {
      continue;
    }
    const std::uint64_t low_bits = (std::uint64_t{1} << bits) - 1;
    const std::uint64_t low_value = low_mask->getZExtValue();
    const std::uint64_t alignment =
        low_value == 0 ? low_bits + 1 : (0 - low_value) & low_bits;
    if (powerOfTwo(alignment)) {
      return std::pair{source, alignment};
    }
  }
  return std::nullopt;
}

// Advisory metadata only. None of these values is returned to emitted guest
// arithmetic, memory expectations, branch pruning, or exhaustive value proofs.
struct HintAddress {
  bool stack = false;
  std::uint64_t offset = 0;
  bool operator==(const HintAddress&) const = default;
  bool operator<(const HintAddress& other) const {
    return stack != other.stack ? stack < other.stack : offset < other.offset;
  }
};

struct HintAtom {
  llvm::APInt value;
  bool stack = false;
  std::optional<HintAddress> source;
  std::uint64_t source_value = 0;
};
using HintValue = llvm::SmallVector<HintAtom, 1>;

struct HintStore {
  std::uint64_t sequence = 0;
  std::optional<HintAddress> address;
  unsigned size = 0;
  HintValue value;
};
struct HintRegion {
  std::uint64_t start = 0;
  std::uint64_t count = 0;
  std::uint64_t addend = 0;
};
struct HintMemory {
  std::vector<HintStore> stores;
  std::vector<HintStore> recent_stores;
  std::vector<HintRegion> regions;
  std::uint64_t store_sequence = 0;
};
struct HintState {
  std::array<HintValue, 16> registers;
  std::array<std::uint64_t, 16> register_known{};
  std::array<std::uint64_t, 16> register_bits{};
  std::uint64_t flags_known = 0;
  std::uint64_t flags_bits = 0;
  std::shared_ptr<HintMemory> memory = std::make_shared<HintMemory>();
};
struct HintLoopSeed {
  // Only finite qword registers can be the pointer/counter recurrence.
  std::array<std::optional<std::uint64_t>, 16> registers;
  std::uint64_t store_sequence = 0;
};

// Ordered observations of the produced LLVM scalar DAG, never an ISA interpreter.
enum class HintEffectKind { Bind, Field, Write, Load, Store, Flags, Flag, SetFlag, ReplaceFlags };
struct HintEffect {
  HintEffectKind kind;
  llvm::Value* value = nullptr;
  llvm::Value* other = nullptr;
  llvm::Value* field = nullptr;
  unsigned reg = 0;
  unsigned bits = 0;
  unsigned shift = 0;
  std::uint64_t mask = 0;
  llvm::SmallVector<llvm::Value*, 2> guards;
};
struct HintStep {
  llvm::SmallVector<HintEffect, 4> effects;
  bool unsupported = false;
};

class DispatchHints {
public:
  using State = std::shared_ptr<HintState>;
  explicit DispatchHints(bool enabled) {
    if (enabled) {
      state_ = std::make_shared<HintState>();
      state_->registers[4].push_back({llvm::APInt(64, 0), true, {}, 0});
    }
  }
  [[nodiscard]] State snapshot() const { return state_; }
  void capture(HintStep* step) {
    capture_ = step;
    guards_.clear();
  }
  void guard(llvm::Value* condition) {
    if (capture_ != nullptr) {
      guards_.push_back(condition);
    }
  }
  void unguard() {
    if (capture_ != nullptr) {
      guards_.pop_back();
    }
  }
  [[nodiscard]] std::optional<bool> predicate(llvm::Value* value) {
    const HintValue hint = evaluate(value);
    if (hint.empty()) {
      return {};
    }
    const bool result = !hint.front().value.isZero();
    for (const HintAtom& atom : hint) {
      if (atom.stack || atom.value.getBitWidth() != 1 ||
          !atom.value.isZero() != result) {
        return {};
      }
    }
    return result;
  }
  [[nodiscard]] State replay(const HintStep& step, State state, const PeImage& image,
                             const HintStep* prefix = nullptr,
                             bool retain_annotations = false) {
    capture(nullptr);
    if (!state || step.unsupported) {
      return {};
    }
    if (prefix != nullptr) {
      state = replay(*prefix, std::move(state), image, nullptr, retain_annotations);
      if (!state) {
        return {};
      }
      // A shared body's prefix and its selected epilogue form one instruction
      // observation. Keep their LLVM bindings in the same replay scope.
      state_ = std::move(state);
    } else if (retain_annotations) {
      // Only the caller's acyclic entry/shadow witness segment may retain
      // bindings. New work, joins and transfers enter through resume().
      state_ = std::move(state);
    } else {
      resume(std::move(state));
    }
    for (const HintEffect& effect : step.effects) {
      bool take = true;
      bool uncertain = false;
      for (llvm::Value* condition : effect.guards) {
        const auto selected = predicate(condition);
        if (!selected) {
          uncertain = true;
          continue;
        }
        take &= *selected;
      }
      if (!take) {
        continue;
      }
      if (uncertain) {
        if (effect.kind != HintEffectKind::Store) {
          return {};
        }
        // A conditional write may change this range, not the entire witness.
        // Never invent its value or retain an earlier overlapping store.
        store(effect.other, effect.bits, nullptr);
        continue;
      }
      switch (effect.kind) {
      case HintEffectKind::Bind: bind(effect.value, effect.reg); break;
      case HintEffectKind::Field: readField(effect.value, effect.reg, effect.bits, effect.shift); break;
      case HintEffectKind::Write:
        write(effect.value, effect.reg, effect.field, effect.bits, effect.shift);
        break;
      case HintEffectKind::Load:
        load(effect.value, effect.other, effect.bits, &image);
        break;
      case HintEffectKind::Store:
        store(effect.other, effect.bits, effect.value);
        break;
      case HintEffectKind::Flags: bindFlags(effect.value); break;
      case HintEffectKind::Flag: readFlag(effect.value, effect.reg); break;
      case HintEffectKind::SetFlag: setFlag(effect.value, effect.reg, effect.other); break;
      case HintEffectKind::ReplaceFlags: replaceFlags(effect.value, effect.mask); break;
      }
    }
    return state_;
  }
  [[nodiscard]] State replayHostPush(const HintStep& step, State state,
                                     const PeImage& image) {
    if (!state) {
      return {};
    }
    HintValue rsp = state->registers[4];
    const std::uint64_t known = state->register_known[4];
    const std::uint64_t bits = state->register_bits[4];
    if (!replay(step, std::move(state), image)) {
      return {};
    }
    HintState& completed = mutate();
    completed.registers[4] = std::move(rsp);
    completed.register_known[4] = known;
    completed.register_bits[4] = bits;
    clearAnnotations();
    return state_;
  }
  [[nodiscard]] State replayHostReturn(State state, const PeImage& image) {
    const HintStep empty;
    if (!replay(empty, std::move(state), image)) {
      return {};
    }
    HintState& completed = mutate();
    for (HintAtom& rsp : completed.registers[4]) {
      rsp.value += llvm::APInt(rsp.value.getBitWidth(), 8);
      rsp.source.reset();
    }
    completed.register_known[4] = 0;
    completed.register_bits[4] = 0;
    if (const auto rsp = constant(completed.registers[4])) {
      completed.register_known[4] = UINT64_MAX;
      completed.register_bits[4] = *rsp;
    }
    clearAnnotations();
    return state_;
  }
  void bindFlags(llvm::Value* value) {
    if (value == nullptr) {
      return;
    }
    if (capture_ != nullptr) {
      record({HintEffectKind::Flags, value});
    }
    if (!state_) {
      return;
    }
    if (state_->flags_known == UINT64_MAX) {
      annotate(value, {{llvm::APInt(64, state_->flags_bits), false, {}, 0}});
    }
  }
  void readFlag(llvm::Value* value, unsigned position) {
    if (capture_ != nullptr) {
      record({HintEffectKind::Flag, value, nullptr, nullptr, position});
    }
    if (!state_) {
      return;
    }
    const std::uint64_t mask = 1ULL << position;
    if (state_->flags_known & mask) {
      annotate(value, {{llvm::APInt(1, (state_->flags_bits & mask) != 0), false, {}, 0}});
    }
  }
  void setFlag(llvm::Value* value, unsigned position, llvm::Value* keep_old) {
    if (value == nullptr) {
      return;
    }
    if (capture_ != nullptr) {
      record({HintEffectKind::SetFlag, value, keep_old, nullptr, position});
    }
    if (!state_) {
      return;
    }
    const auto next = predicate(value);
    const auto keep = keep_old == nullptr ? std::optional<bool>{false} : predicate(keep_old);
    if (keep && *keep) {
      return;
    }
    const std::uint64_t mask = 1ULL << position;
    const bool unchanged = next && (state_->flags_known & mask) &&
                           ((state_->flags_bits & mask) != 0) == *next;
    HintState& state = mutate();
    state.flags_known &= ~mask;
    if (next && (keep || unchanged)) {
      state.flags_known |= mask;
      state.flags_bits = (state.flags_bits & ~mask) | (*next ? mask : 0);
    }
  }
  void replaceFlags(llvm::Value* value, std::uint64_t mask) {
    if (capture_ != nullptr) {
      HintEffect effect{HintEffectKind::ReplaceFlags, value};
      effect.mask = mask;
      record(std::move(effect));
    }
    if (!state_) {
      return;
    }
    const HintValue values = evaluate(value);
    std::uint64_t known = mask;
    std::uint64_t bits = 0;
    bool first = true;
    for (const HintAtom& atom : values) {
      if (atom.stack || atom.value.getBitWidth() != 64) {
        known = 0;
        break;
      }
      const std::uint64_t next = atom.value.getZExtValue();
      if (first) {
        bits = next;
        first = false;
      } else {
        known &= ~(bits ^ next);
      }
    }
    if (first) {
      known = 0;
    }
    HintState& state = mutate();
    state.flags_known = (state.flags_known & ~mask) | known;
    state.flags_bits = (state.flags_bits & ~mask) | (bits & known);
  }
  [[nodiscard]] std::size_t loopSeed() {
    if (!state_) {
      return SIZE_MAX;
    }
    HintLoopSeed seed;
    for (unsigned reg = 0; reg < 16; ++reg) {
      seed.registers[reg] = constant(state_->registers[reg]);
    }
    seed.store_sequence = state_->memory->store_sequence;
    loop_seeds_.push_back(std::move(seed));
    return loop_seeds_.size() - 1;
  }
  [[nodiscard]] std::size_t context(const State& state) {
    if (!state) {
      return 0;
    }
    return contexts_.try_emplace(state, contexts_.size() + 1).first->second;
  }
  [[nodiscard]] std::size_t context() { return context(state_); }
  void resume(State state) {
    state_ = std::move(state);
    clearAnnotations();
  }
  void bind(llvm::Value* value, unsigned reg) {
    if (value != nullptr) {
      if (capture_ != nullptr) {
        record({HintEffectKind::Bind, value, nullptr, nullptr, reg});
      }
      if (state_) {
        annotate(value, state_->registers[reg]);
        if (!state_->registers[reg].empty()) {
          // LLVM-equivalent aliases share this instruction's preferred value.
          // This recovers older scalar roots hidden by a cancelled PUSH/POP,
          // without carrying SSA annotations across a header or witness.
          llvm::Value* alias = value;
          for (unsigned depth = 0; depth < max_depth; ++depth) {
            auto* instruction = llvm::dyn_cast<llvm::Instruction>(alias);
            if (instruction == nullptr) {
              break;
            }
            const llvm::SimplifyQuery query(instruction->getModule()->getDataLayout(),
                                            instruction);
            llvm::Value* simplified = llvm::simplifyInstruction(instruction, query);
            if (simplified == nullptr || simplified == alias) {
              break;
            }
            annotate(simplified, state_->registers[reg]);
            alias = simplified;
          }
        }
      }
    }
  }
  void write(llvm::Value* value, unsigned reg, llvm::Value* field = nullptr,
             unsigned bits = 64, unsigned shift = 0) {
    if (capture_ != nullptr) {
      record({HintEffectKind::Write, value, nullptr, field, reg, bits, shift});
    }
    if (!state_) {
      return;
    }
    HintValue hint = evaluate(value);
    HintValue field_value;
    if (field != nullptr && field != value) {
      field_value = evaluate(field);
    }
    const HintValue& inserted = field == nullptr || field == value ? hint : field_value;
    HintState& state = mutate();
    const std::uint64_t field_mask = bits == 64 ? UINT64_MAX : ((1ULL << bits) - 1) << shift;
    if (bits >= 32) {
      state.register_known[reg] = bits == 32 ? 0xffffffff00000000ULL : 0;
      state.register_bits[reg] = 0;
    } else {
      state.register_known[reg] &= ~field_mask;
      state.register_bits[reg] &= ~field_mask;
    }
    if (inserted.size() == 1 && !inserted.front().stack &&
        inserted.front().value.getActiveBits() <= 64) {
      state.register_known[reg] |= field_mask;
      state.register_bits[reg] |= (inserted.front().value.getZExtValue() << shift) & field_mask;
    }
    if (hint.empty() && state.register_known[reg] == UINT64_MAX) {
      hint = {{llvm::APInt(64, state.register_bits[reg]), false, {}, 0}};
    }
    state.registers[reg] = std::move(hint);
  }
  void readField(llvm::Value* value, unsigned reg, unsigned bits, unsigned shift) {
    if (bits == 64) {
      return;
    }
    if (capture_ != nullptr) {
      record({HintEffectKind::Field, value, nullptr, nullptr, reg, bits, shift});
    }
    if (!state_) {
      return;
    }
    const std::uint64_t mask = ((1ULL << bits) - 1) << shift;
    if ((state_->register_known[reg] & mask) == mask) {
      annotate(value, {{llvm::APInt(bits, (state_->register_bits[reg] & mask) >> shift),
                         false, {}, 0}});
    }
  }
  void clear() {
    if (state_) {
      state_ = std::make_shared<HintState>();
      clearAnnotations();
    }
  }
  void load(llvm::Value* result, llvm::Value* address, unsigned size,
            const PeImage* image) {
    if (image == nullptr) {
      return;
    }
    if (capture_ != nullptr) {
      record({HintEffectKind::Load, result, address, nullptr, 0, size});
    }
    if (!state_) {
      return;
    }
    HintValue values;
    const HintValue addresses = evaluate(address);
    for (const HintAtom& atom : addresses) {
      if (atom.value.getBitWidth() != 64) {
        continue;
      }
      HintValue loaded = read({atom.stack, atom.value.getZExtValue()}, size, *image);
      if (values.size() + loaded.size() > max_values) {
        values.clear();
        break;
      }
      values.insert(values.end(), loaded.begin(), loaded.end());
    }
    deduplicate(values);
    annotate(result, std::move(values));
  }
  void store(llvm::Value* address, unsigned size, llvm::Value* value) {
    if (capture_ != nullptr) {
      record({HintEffectKind::Store, value, address, nullptr, 0, size});
    }
    if (!state_) {
      return;
    }
    const HintValue addresses = evaluate(address);
    HintValue stored = evaluate(value);
    std::optional<HintAddress> location;
    if (addresses.size() == 1 && addresses.front().value.getBitWidth() == 64) {
      location = HintAddress{addresses.front().stack,
                             addresses.front().value.getZExtValue()};
    }
    HintMemory& state = mutateMemory();
    HintStore update{++state.store_sequence, location, size, std::move(stored)};
    if (state.recent_stores.size() == max_recent_stores) {
      state.recent_stores.erase(state.recent_stores.begin());
    }
    state.recent_stores.push_back(update);
    if (!location) {
      // Keep historical witnesses even when an unknown write may alias them.
      // They predict only guarded transfer targets, never architectural loads.
      return;
    }
    // Keep ranges outside this write. Overlays are reconstructed byte by byte
    // on demand; exact-slot symbolic stack values retain their affine identity.
    state.stores.erase(std::remove_if(state.stores.begin(), state.stores.end(),
                                     [&](const HintStore& old) {
      return old.address == location && old.size == size;
    }), state.stores.end());
    if (state.stores.size() == max_stores) {
      state.stores.erase(state.stores.begin());
    }
    state.stores.push_back(std::move(update));
  }
  [[nodiscard]] std::vector<Va> candidates(llvm::Value* target, const PeImage& image) {
    std::vector<Va> result;
    if (!state_) {
      return result;
    }
    const HintValue target_hint = evaluate(target);
    for (const HintAtom& atom : target_hint) {
      if (!atom.stack && atom.value.getBitWidth() <= 64) {
        const Va candidate{atom.value.getZExtValue()};
        if (image.readCodeVa(candidate, 1) &&
            std::find(result.begin(), result.end(), candidate) == result.end()) {
          result.push_back(candidate);
        }
      }
    }
    return result;
  }
  [[nodiscard]] std::vector<Va> returnCandidates(
      const PeImage& image, std::uint64_t offset = 0) const {
    std::vector<Va> result;
    if (!state_) {
      return result;
    }
    HintValue top;
    for (const HintAtom& rsp : state_->registers[4]) {
      if (rsp.value.getBitWidth() != 64) {
        continue;
      }
      HintValue loaded = read({rsp.stack, rsp.value.getZExtValue() + offset}, 8, image);
      if (top.size() + loaded.size() > max_values) {
        return {};
      }
      top.insert(top.end(), loaded.begin(), loaded.end());
    }
    for (const HintAtom& atom : top) {
      if (!atom.stack && atom.value.getBitWidth() <= 64) {
        const Va candidate{atom.value.getZExtValue()};
        if (image.readCodeVa(candidate, 1) &&
            std::find(result.begin(), result.end(), candidate) == result.end()) {
          result.push_back(candidate);
        }
      }
    }
    return result;
  }
  bool hasReturnCandidate(const PeImage& image) const {
    return !returnCandidates(image).empty();
  }

  // One reached iteration witnesses a qword pointer+8 / counter-1 recurrence
  // and an ordered affine update of that same slot. The interval is metadata,
  // never a store summary in Snapshot. Select the last iteration as the header
  // witness; the real header still reloads unknown CPU state and runs the loop.
  [[nodiscard]] State countedLoop(std::size_t seed, const PeImage& image) const {
    if (!state_ || seed >= loop_seeds_.size()) {
      return state_;
    }
    const HintLoopSeed& initial = loop_seeds_[seed];
    const HintMemory& memory = *state_->memory;
    if (memory.store_sequence <= initial.store_sequence ||
        memory.store_sequence - initial.store_sequence > max_recent_stores) {
      return state_;
    }
    for (unsigned pointer = 0; pointer < 16; ++pointer) {
      const auto start = initial.registers[pointer];
      const auto advanced = constant(state_->registers[pointer]);
      if (!start || !advanced || *start > UINT64_MAX - 8 || *advanced != *start + 8) {
        continue;
      }
      for (unsigned counter = 0; counter < 16; ++counter) {
        if (counter == pointer) {
          continue;
        }
        const auto count = initial.registers[counter];
        const auto remaining = constant(state_->registers[counter]);
        if (!count || !remaining || *count < 2 || *remaining != *count - 1 ||
            *count > (UINT64_MAX - *start) / 8) {
          continue;
        }
        const std::uint64_t bytes = *count * 8;
        bool backed = false;
        for (const PeSection& section : image.sections()) {
          const std::uint64_t base = image.imageBase().value + section.virtual_address;
          if (*start >= base && *start - base <= section.raw_size &&
              bytes <= section.raw_size - (*start - base)) {
            backed = true;
            break;
          }
        }
        if (!backed || image.isRuntimeInitialized(Va{*start}, static_cast<std::size_t>(bytes))) {
          continue;
        }
        const HintStore* last = nullptr;
        std::uint64_t expected_sequence = initial.store_sequence + 1;
        bool valid = true;
        for (const HintStore& update : memory.recent_stores) {
          if (update.sequence <= initial.store_sequence) {
            continue;
          }
          if (update.sequence != expected_sequence++) {
            valid = false;
            break;
          }
          // This records one observed affine slot witness, not a proof that
          // every loop write is disjoint or that the guest table retains it.
          // Unknown and unrelated writes may make the eventual guard miss.
          if (update.address != std::optional<HintAddress>(HintAddress{false, *start}) ||
              update.size != 8 || update.value.size() != 1 ||
              update.value.front().stack ||
              update.value.front().value.getBitWidth() != 64 ||
              update.value.front().source != update.address) {
            continue;
          }
          last = &update;
        }
        if (!valid || last == nullptr || expected_sequence != memory.store_sequence + 1) {
          continue;
        }
        auto result = std::make_shared<HintState>(*state_);
        result->memory = std::make_shared<HintMemory>(memory);
        const HintAtom& final = last->value.front();
        const std::uint64_t addend = final.value.getZExtValue() - final.source_value;
        if (result->memory->regions.size() == max_regions) {
          result->memory->regions.erase(result->memory->regions.begin());
        }
        // The last slot is left out: its witnessed body will update it once.
        result->memory->regions.push_back({*start, *count - 1, addend});
        result->registers[pointer] = {{llvm::APInt(64, *start + bytes - 8), false, {}, 0}};
        result->registers[counter] = {{llvm::APInt(64, 1), false, {}, 0}};
        result->register_known[pointer] = UINT64_MAX;
        result->register_bits[pointer] = *start + bytes - 8;
        result->register_known[counter] = UINT64_MAX;
        result->register_bits[counter] = 1;
        return result;
      }
    }
    return state_;
  }

private:
  static constexpr std::size_t max_values = 16;
  // Portable value identity excludes store counters and local LLVM annotations.
  struct WitnessLess {
    template <typename T>
    static int scalar(const T& left, const T& right) {
      return left < right ? -1 : right < left ? 1 : 0;
    }
    static int values(const HintValue& left, const HintValue& right) {
      for (std::size_t index = 0; index < std::min(left.size(), right.size()); ++index) {
        const HintAtom& a = left[index];
        const HintAtom& b = right[index];
        if (const int order = scalar(a.stack, b.stack)) return order;
        if (const int order = scalar(a.value.getBitWidth(), b.value.getBitWidth())) return order;
        if (a.value != b.value) return a.value.ult(b.value) ? -1 : 1;
        if (const int order = scalar(a.source, b.source)) return order;
        if (const int order = scalar(a.source_value, b.source_value)) return order;
      }
      return scalar(left.size(), right.size());
    }
    bool operator()(const State& left, const State& right) const {
      if (const int order = scalar(left->flags_known, right->flags_known)) return order < 0;
      if (const int order = scalar(left->flags_bits & left->flags_known,
                                   right->flags_bits & right->flags_known)) return order < 0;
      for (unsigned reg = 0; reg < 16; ++reg) {
        if (const int order = values(left->registers[reg], right->registers[reg])) return order < 0;
        if (const int order = scalar(left->register_known[reg], right->register_known[reg])) return order < 0;
        if (const int order = scalar(left->register_bits[reg] & left->register_known[reg],
                                     right->register_bits[reg] & right->register_known[reg])) return order < 0;
      }
      const HintMemory& a = *left->memory;
      const HintMemory& b = *right->memory;
      for (std::size_t index = 0; index < std::min(a.stores.size(), b.stores.size()); ++index) {
        if (const int order = scalar(a.stores[index].address, b.stores[index].address)) return order < 0;
        if (const int order = scalar(a.stores[index].size, b.stores[index].size)) return order < 0;
        if (const int order = values(a.stores[index].value, b.stores[index].value)) return order < 0;
      }
      if (const int order = scalar(a.stores.size(), b.stores.size())) return order < 0;
      for (std::size_t index = 0; index < std::min(a.regions.size(), b.regions.size()); ++index) {
        if (const int order = scalar(a.regions[index].start, b.regions[index].start)) return order < 0;
        if (const int order = scalar(a.regions[index].count, b.regions[index].count)) return order < 0;
        if (const int order = scalar(a.regions[index].addend, b.regions[index].addend)) return order < 0;
      }
      return a.regions.size() < b.regions.size();
    }
  };
  static constexpr std::size_t max_stores = 512;
  static constexpr std::size_t max_recent_stores = 64;
  static constexpr std::size_t max_regions = 16;
  static constexpr std::size_t max_annotations = 256;
  static constexpr unsigned max_depth = 48;
  static constexpr unsigned max_nodes = 256;
  void record(HintEffect effect) {
    effect.guards = guards_;
    capture_->effects.push_back(std::move(effect));
  }

  HintState& mutate() {
    if (state_.use_count() != 1) {
      state_ = std::make_shared<HintState>(*state_);
    }
    return *state_;
  }
  HintMemory& mutateMemory() {
    HintState& state = mutate();
    if (state.memory.use_count() != 1) {
      state.memory = std::make_shared<HintMemory>(*state.memory);
    }
    return *state.memory;
  }
  void clearAnnotations() {
    annotations_.clear();
    annotation_cursor_ = 0;
  }
  void annotate(const llvm::Value* value, HintValue hint) {
    if (const auto found = annotations_.find(value); found != annotations_.end()) {
      found->second = std::move(hint);
      return;
    }
    // A full segment cache must still admit new observations. Eviction loses
    // only advisory lineage; no backing CPU/memory fact depends on this map.
    if (annotations_.size() == max_annotations) {
      annotations_.erase(annotation_keys_[annotation_cursor_]);
    }
    annotation_keys_[annotation_cursor_] = value;
    annotation_cursor_ = (annotation_cursor_ + 1) % max_annotations;
    annotations_.try_emplace(value, std::move(hint));
  }
  static void deduplicate(HintValue& values) {
    for (std::size_t i = 0; i < values.size(); ++i) {
      for (std::size_t j = i + 1; j < values.size();) {
        if (values[i].stack == values[j].stack && values[i].value == values[j].value &&
            values[i].source == values[j].source &&
            values[i].source_value == values[j].source_value) {
          values.erase(values.begin() + j);
        } else {
          ++j;
        }
      }
    }
  }
  static std::optional<std::uint64_t> constant(const HintValue& value) {
    if (value.size() != 1 || value.front().stack ||
        value.front().value.getBitWidth() != 64) {
      return {};
    }
    return value.front().value.getZExtValue();
  }
  HintValue subtractionWitnesses(const llvm::BinaryOperator& subtraction, unsigned width) {
    if (width < 8 || width > 64 || sample_leaf_ != nullptr) {
      return {};
    }
    // Compiler-lowered remainders can hide a small result behind correlated
    // wide multiplies/shifts. Sample the scalar DAG, not the guest program.
    // These observations are never bounds or architectural facts.
    sample_leaf_ = subtraction.getOperand(0);
    struct Reset {
      const llvm::Value*& leaf;
      ~Reset() { leaf = nullptr; }
    } reset{sample_leaf_};
    HintValue witnesses;
    const auto sample = [&](const llvm::APInt& input) {
      sample_value_ = input;
      unsigned nodes = 0;
      const HintValue rhs = evaluate(subtraction.getOperand(1), 0, nodes);
      if (rhs.size() != 1 || rhs.front().stack) {
        return false;
      }
      witnesses.push_back({input - rhs.front().value, false, {}, 0});
      deduplicate(witnesses);
      return witnesses.size() <= max_values;
    };
    for (int input = -16; input <= 16; ++input) {
      if (!sample(llvm::APInt(width, static_cast<std::uint64_t>(input), true))) {
        return {};
      }
    }
    for (unsigned bit = 0; bit < width; ++bit) {
      const llvm::APInt power = llvm::APInt(width, 1).shl(bit);
      if (!sample(power) || !sample(-power) || !sample(power - 1) ||
          !sample(-(power - 1))) {
        return {};
      }
    }
    return witnesses;
  }

  HintValue evaluate(const llvm::Value* value) {
    unsigned nodes = 0;
    return evaluate(value, 0, nodes);
  }
  HintValue evaluate(const llvm::Value* value, unsigned depth, unsigned& nodes) {
    if (value == nullptr || depth > max_depth || ++nodes > max_nodes ||
        !value->getType()->isIntegerTy() || value->getType()->getIntegerBitWidth() > 128) {
      return {};
    }
    if (const auto* integer = llvm::dyn_cast<llvm::ConstantInt>(value)) {
      return {{integer->getValue(), false, {}, 0}};
    }
    if (sample_leaf_ == value) {
      return {{sample_value_, false, {}, 0}};
    }
    const auto* instruction = llvm::dyn_cast<llvm::Instruction>(value);
    if (const auto found = annotations_.find(value);
        sample_leaf_ == nullptr && found != annotations_.end()) {
      if (!found->second.empty()) {
        return found->second;
      }
      // A forwarded static load can name an existing pure scalar expression.
      // An absent memory witness must not hide that expression's identities.
      // Actual loads, atomics, and opaque calls still have no scalar witness.
      const auto* intrinsic = llvm::dyn_cast_or_null<llvm::IntrinsicInst>(instruction);
      const bool pure_intrinsic =
          intrinsic != nullptr &&
          (intrinsic->getIntrinsicID() == llvm::Intrinsic::ctpop ||
           intrinsic->getIntrinsicID() == llvm::Intrinsic::bswap ||
           intrinsic->getIntrinsicID() == llvm::Intrinsic::fshl ||
           intrinsic->getIntrinsicID() == llvm::Intrinsic::fshr);
      if (!llvm::isa_and_nonnull<llvm::BinaryOperator>(instruction) &&
          !llvm::isa_and_nonnull<llvm::CastInst>(instruction) &&
          !llvm::isa_and_nonnull<llvm::ICmpInst>(instruction) &&
          !llvm::isa_and_nonnull<llvm::SelectInst>(instruction) && !pure_intrinsic) {
        return {};
      }
    }
    if (instruction == nullptr || instruction->getNumOperands() == 0) {
      return {};
    }
    if (const auto aligned = alignedSource(value)) {
      HintValue result = evaluate(aligned->first, depth + 1, nodes);
      if (aligned->second == 1) {
        return result;
      }
      // Choose a consistently aligned preferred stack root. These relative
      // addresses are witnesses only; every discovered target stays guarded.
      const llvm::APInt mask(64, 0 - aligned->second);
      for (HintAtom& atom : result) {
        if (atom.value.getBitWidth() != 64) {
          return {};
        }
        atom.value &= mask;
        atom.source.reset();
        atom.source_value = 0;
      }
      deduplicate(result);
      return result;
    }
    if (const auto* intrinsic = llvm::dyn_cast<llvm::IntrinsicInst>(instruction)) {
      const auto id = intrinsic->getIntrinsicID();
      if (id != llvm::Intrinsic::ctpop && id != llvm::Intrinsic::bswap &&
          id != llvm::Intrinsic::fshl && id != llvm::Intrinsic::fshr) {
        return {};
      }
      const HintValue first = evaluate(intrinsic->getArgOperand(0), depth + 1, nodes);
      HintValue result;
      if (id == llvm::Intrinsic::ctpop || id == llvm::Intrinsic::bswap) {
        for (const HintAtom& atom : first) {
          if (atom.stack) {
            return {};
          }
          auto folded = evaluatePureIntrinsic(id, atom.value);
          if (!folded) {
            return {};
          }
          result.push_back({std::move(*folded), false, {}, 0});
        }
      } else {
        const HintValue second = evaluate(intrinsic->getArgOperand(1), depth + 1, nodes);
        const HintValue amounts = evaluate(intrinsic->getArgOperand(2), depth + 1, nodes);
        if (first.size() * second.size() * amounts.size() > max_values) {
          return {};
        }
        for (const HintAtom& lhs : first) {
          for (const HintAtom& rhs : second) {
            for (const HintAtom& amount : amounts) {
              if (lhs.stack || rhs.stack || amount.stack) {
                return {};
              }
              auto folded = evaluatePureIntrinsic(
                  id, lhs.value, &rhs.value, &amount.value);
              if (!folded) {
                return {};
              }
              result.push_back({std::move(*folded), false, {}, 0});
            }
          }
        }
      }
      deduplicate(result);
      return result;
    }
    if (const auto* outer = llvm::dyn_cast<llvm::BinaryOperator>(instruction);
        outer != nullptr && outer->getOpcode() == llvm::Instruction::Xor) {
      for (unsigned side = 0; side < 2; ++side) {
        const auto* inner = llvm::dyn_cast<llvm::BinaryOperator>(outer->getOperand(side));
        if (inner == nullptr || inner->getOpcode() != llvm::Instruction::Xor) {
          continue;
        }
        const llvm::Value* other = outer->getOperand(1 - side);
        if (inner->getOperand(0) == other) {
          return evaluate(inner->getOperand(1), depth + 1, nodes);
        }
        if (inner->getOperand(1) == other) {
          return evaluate(inner->getOperand(0), depth + 1, nodes);
        }
      }
    }
    if (const auto* compare = llvm::dyn_cast<llvm::ICmpInst>(instruction)) {
      const HintValue left = evaluate(compare->getOperand(0), depth + 1, nodes);
      const HintValue right = evaluate(compare->getOperand(1), depth + 1, nodes);
      if (left.empty() || right.empty() || left.size() * right.size() > max_values) {
        return {};
      }
      HintValue result;
      for (const HintAtom& lhs : left) {
        for (const HintAtom& rhs : right) {
          if ((lhs.stack || rhs.stack) &&
              (!lhs.stack || !rhs.stack || lhs.value != rhs.value)) {
            return {};
          }
          bool value = false;
          switch (compare->getPredicate()) {
          case llvm::CmpInst::ICMP_EQ: value = lhs.value == rhs.value; break;
          case llvm::CmpInst::ICMP_NE: value = lhs.value != rhs.value; break;
          case llvm::CmpInst::ICMP_UGT: value = lhs.value.ugt(rhs.value); break;
          case llvm::CmpInst::ICMP_UGE: value = lhs.value.uge(rhs.value); break;
          case llvm::CmpInst::ICMP_ULT: value = lhs.value.ult(rhs.value); break;
          case llvm::CmpInst::ICMP_ULE: value = lhs.value.ule(rhs.value); break;
          case llvm::CmpInst::ICMP_SGT: value = lhs.value.sgt(rhs.value); break;
          case llvm::CmpInst::ICMP_SGE: value = lhs.value.sge(rhs.value); break;
          case llvm::CmpInst::ICMP_SLT: value = lhs.value.slt(rhs.value); break;
          case llvm::CmpInst::ICMP_SLE: value = lhs.value.sle(rhs.value); break;
          default: return {};
          }
          result.push_back({llvm::APInt(1, value), false, {}, 0});
        }
      }
      deduplicate(result);
      return result;
    }
    const unsigned width = value->getType()->getIntegerBitWidth();
    HintValue left = evaluate(instruction->getOperand(0), depth + 1, nodes);
    if (instruction->getOpcode() == llvm::Instruction::Select) {
      // Do not seed unknown inputs. A known selector or two produced witnesses
      // may suggest candidates, but neither is an architectural branch proof.
      if (left.size() == 1 && !left.front().stack) {
        return evaluate(instruction->getOperand(left.front().value.isZero() ? 2 : 1),
                        depth + 1, nodes);
      }
      HintValue yes = evaluate(instruction->getOperand(1), depth + 1, nodes);
      HintValue no = evaluate(instruction->getOperand(2), depth + 1, nodes);
      if (yes.size() + no.size() > max_values) {
        return {};
      }
      yes.insert(yes.end(), no.begin(), no.end());
      deduplicate(yes);
      return yes;
    }
    if (const auto* cast = llvm::dyn_cast<llvm::CastInst>(instruction)) {
      for (HintAtom& atom : left) {
        if (cast->getOpcode() == llvm::Instruction::ZExt) {
          atom.value = atom.value.zext(width);
        } else if (cast->getOpcode() == llvm::Instruction::SExt && !atom.stack) {
          atom.value = atom.value.sext(width);
        } else if (cast->getOpcode() == llvm::Instruction::Trunc) {
          if (atom.stack && width < 64) {
            return {};
          }
          atom.value = atom.value.trunc(width);
        } else {
          return {};
        }
        if (width < 64) {
          atom.source.reset();
        }
      }
      return left;
    }
    const auto* binary = llvm::dyn_cast<llvm::BinaryOperator>(instruction);
    if (binary == nullptr) {
      return {};
    }
    HintValue right = evaluate(binary->getOperand(1), depth + 1, nodes);
    if (binary->getOpcode() == llvm::Instruction::And &&
        (left.empty() || right.empty() ||
         std::any_of(left.begin(), left.end(), [](const HintAtom& atom) { return atom.stack; }) ||
         std::any_of(right.begin(), right.end(), [](const HintAtom& atom) { return atom.stack; }))) {
      const auto* mask = llvm::dyn_cast<llvm::ConstantInt>(binary->getOperand(0));
      if (mask == nullptr) {
        mask = llvm::dyn_cast<llvm::ConstantInt>(binary->getOperand(1));
      }
      if (mask != nullptr) {
        // Unknown input or symbolic stack base still has a bounded masked result.
        // These witnesses only feed actual-target guards, never CPU facts.
        HintValue values{{llvm::APInt(width, 0), false, {}, 0}};
        for (unsigned bit = 0; bit < width; ++bit) {
          if (!mask->getValue()[bit]) {
            continue;
          }
          if (values.size() > max_values / 2) {
            return {};
          }
          const std::size_t count = values.size();
          for (std::size_t index = 0; index < count; ++index) {
            llvm::APInt with_bit = values[index].value;
            with_bit.setBit(bit);
            values.push_back({std::move(with_bit), false, {}, 0});
          }
        }
        return values;
      }
    }
    if (binary->getOpcode() == llvm::Instruction::Sub && sample_leaf_ == nullptr &&
        left.empty() && right.empty()) {
      HintValue witnesses = subtractionWitnesses(*binary, width);
      if (!witnesses.empty()) {
        annotate(value, witnesses);
        return witnesses;
      }
    }
    if (left.empty() || right.empty() || left.size() * right.size() > max_values) {
      return {};
    }
    HintValue result;
    for (const HintAtom& lhs : left) {
      for (const HintAtom& rhs : right) {
        HintAtom out{llvm::APInt(width, 0), false, {}, 0};
        if (lhs.stack || rhs.stack) {
          if (binary->getOpcode() == llvm::Instruction::Add && lhs.stack != rhs.stack) {
            out.value = lhs.value + rhs.value;
            out.stack = true;
          } else if (binary->getOpcode() == llvm::Instruction::Sub && lhs.stack) {
            out.value = lhs.value - rhs.value;
            out.stack = !rhs.stack;
          } else if (binary->getOpcode() == llvm::Instruction::Mul &&
                     lhs.stack != rhs.stack &&
                     (lhs.stack ? rhs.value : lhs.value).isOne()) {
            out = lhs.stack ? lhs : rhs;
          } else if (binary->getOpcode() == llvm::Instruction::Xor && lhs.stack &&
                     rhs.stack && lhs.value == rhs.value) {
            out.value = llvm::APInt(width, 0);
          } else {
            return {};
          }
        } else {
          switch (binary->getOpcode()) {
          case llvm::Instruction::Add:
            out.value = lhs.value + rhs.value;
            if (lhs.source && !rhs.source) {
              out.source = lhs.source;
              out.source_value = lhs.source_value;
            } else if (rhs.source && !lhs.source) {
              out.source = rhs.source;
              out.source_value = rhs.source_value;
            }
            break;
          case llvm::Instruction::Sub:
            out.value = lhs.value - rhs.value;
            if (lhs.source && !rhs.source) {
              out.source = lhs.source;
              out.source_value = lhs.source_value;
            }
            break;
          case llvm::Instruction::Mul: out.value = lhs.value * rhs.value; break;
          case llvm::Instruction::And: out.value = lhs.value & rhs.value; break;
          case llvm::Instruction::Or: out.value = lhs.value | rhs.value; break;
          case llvm::Instruction::Xor: out.value = lhs.value ^ rhs.value; break;
          case llvm::Instruction::Shl:
          case llvm::Instruction::LShr:
          case llvm::Instruction::AShr:
            if (rhs.value.uge(lhs.value.getBitWidth())) {
              return {};
            }
            out.value = binary->getOpcode() == llvm::Instruction::Shl
                            ? lhs.value.shl(static_cast<unsigned>(rhs.value.getZExtValue()))
                        : binary->getOpcode() == llvm::Instruction::LShr
                            ? lhs.value.lshr(static_cast<unsigned>(rhs.value.getZExtValue()))
                            : lhs.value.ashr(static_cast<unsigned>(rhs.value.getZExtValue()));
            break;
          default: return {};
          }
        }
        result.push_back(std::move(out));
      }
    }
    deduplicate(result);
    return result;
  }

  HintValue read(HintAddress location, unsigned size, const PeImage& image) const {
    if (size == 0 || size > 8 || (!location.stack && location.offset > UINT64_MAX - (size - 1))) {
      return {};
    }
    bool overlapping = false;
    for (auto store = state_->memory->stores.rbegin(); store != state_->memory->stores.rend(); ++store) {
      if (!store->address || store->address->stack != location.stack) {
        continue;
      }
      const std::uint64_t offset = store->address->offset;
      if (location.offset - offset < store->size || offset - location.offset < size) {
        overlapping = true;
        if (offset == location.offset && store->size == size) {
          return store->value;
        }
        break;
      }
    }
    if (overlapping) {
      std::uint64_t composed = 0;
      for (unsigned byte = 0; byte < size; ++byte) {
        bool found = false;
        for (auto store = state_->memory->stores.rbegin(); store != state_->memory->stores.rend(); ++store) {
          if (!store->address || store->address->stack != location.stack) {
            continue;
          }
          const std::uint64_t delta = location.offset + byte - store->address->offset;
          if (delta >= store->size) {
            continue;
          }
          if (store->value.size() != 1 || store->value.front().stack ||
              store->value.front().value.getBitWidth() < (delta + 1) * 8) {
            return {};
          }
          const llvm::APInt piece = store->value.front().value.lshr(static_cast<unsigned>(delta) * 8);
          composed |= piece.zextOrTrunc(8).getZExtValue() << (byte * 8);
          found = true;
          break;
        }
        if (!found) {
          return {};
        }
      }
      return {{llvm::APInt(size * 8, composed), false, {}, 0}};
    }
    if (location.stack || image.isRuntimeInitialized(Va{location.offset}, size)) {
      return {};
    }
    const auto bytes = image.readVa(Va{location.offset}, size);
    if (!bytes) {
      return {};
    }
    std::uint64_t value = 0;
    for (unsigned byte = 0; byte < size; ++byte) {
      value |= static_cast<std::uint64_t>(bytes.value()[byte]) << (byte * 8);
    }
    const std::uint64_t original = value;
    if (size == 8) {
      for (const HintRegion& region : state_->memory->regions) {
        const std::uint64_t delta = location.offset - region.start;
        if (location.offset >= region.start && delta % 8 == 0 && delta / 8 < region.count) {
          value += region.addend;
        }
      }
    }
    return {{llvm::APInt(size * 8, value), false,
             size == 8 ? std::optional<HintAddress>(location) : std::nullopt, original}};
  }

  State state_;
  HintStep* capture_ = nullptr;
  llvm::SmallVector<llvm::Value*, 2> guards_;
  std::vector<HintLoopSeed> loop_seeds_;
  std::map<State, std::size_t, WitnessLess> contexts_;
  // SSA bindings live only inside one acyclic entry/full-shadow witness segment.
  // Pure copied values, never LLVM SSA identities, enter a HintState/header.
  llvm::DenseMap<const llvm::Value*, HintValue> annotations_;
  const llvm::Value* sample_leaf_ = nullptr;
  llvm::APInt sample_value_{64, 0};
  // Each slot is written before eviction reads it; clearing needs no array fill.
  std::array<const llvm::Value*, max_annotations> annotation_keys_;
  std::size_t annotation_cursor_ = 0;
};

} // namespace
} // namespace mergen::v2
