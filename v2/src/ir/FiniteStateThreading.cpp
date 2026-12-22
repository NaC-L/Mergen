#include "FiniteStateThreading.hpp"

#include <llvm/ADT/DenseMap.h>
#include <llvm/ADT/MapVector.h>
#include <llvm/ADT/SmallPtrSet.h>
#include <llvm/ADT/SmallVector.h>
#include <llvm/Analysis/InstructionSimplify.h>
#include <llvm/IR/CFG.h>
#include <llvm/IR/Constants.h>
#include <llvm/IR/Dominators.h>
#include <llvm/IR/Function.h>
#include <llvm/IR/IRBuilder.h>
#include <llvm/IR/IntrinsicInst.h>
#include <llvm/IR/Module.h>
#include <llvm/IR/ValueHandle.h>
#include <llvm/Transforms/Utils/Local.h>
#include <llvm/Transforms/Utils/SSAUpdater.h>

#include <algorithm>
#include <optional>
#include <utility>
#include <vector>

namespace mergen::v2 {
namespace {

constexpr unsigned max_states = 32;
constexpr unsigned max_analysis_nodes = 512;
constexpr unsigned max_routing_blocks = 32;
constexpr unsigned max_new_blocks = 256;
constexpr unsigned max_new_instructions = 8192;
constexpr unsigned max_repair_phis = 65536;
using Domain = llvm::SmallVector<llvm::ConstantInt*, 8>;
using ValueMap = llvm::DenseMap<llvm::Value*, llvm::Value*>;

bool appendValue(Domain& domain, llvm::ConstantInt* value) {
  if (std::find(domain.begin(), domain.end(), value) == domain.end()) {
    if (domain.size() == max_states) {
      return false;
    }
    domain.push_back(value);
  }
  return true;
}

bool stateCast(const llvm::Instruction* instruction) {
  return llvm::isa<llvm::TruncInst, llvm::ZExtInst, llvm::SExtInst>(instruction);
}

// The sole permitted recurrence is a reference back to this particular PHI.
// Other cycles, including mutually recursive state PHIs, are deliberately rejected.
std::optional<Domain> evaluateDomain(
    llvm::Value* value, llvm::PHINode& root, const Domain& current,
    llvm::SmallPtrSetImpl<llvm::Value*>& active, unsigned& nodes) {
  if (++nodes > max_analysis_nodes || !value->getType()->isIntegerTy()) {
    return std::nullopt;
  }
  if (value == &root) {
    return current;
  }
  if (auto* constant = llvm::dyn_cast<llvm::ConstantInt>(value)) {
    return Domain{constant};
  }
  auto* instruction = llvm::dyn_cast<llvm::Instruction>(value);
  if (!instruction || !active.insert(value).second) {
    return std::nullopt;
  }
  Domain result;
  auto merge = [&](llvm::Value* operand) {
    auto values = evaluateDomain(operand, root, current, active, nodes);
    if (!values) {
      return false;
    }
    for (auto* constant : *values) {
      if (!appendValue(result, constant)) {
        return false;
      }
    }
    return true;
  };
  bool valid = false;
  if (auto* phi = llvm::dyn_cast<llvm::PHINode>(instruction)) {
    valid = true;
    for (llvm::Value* incoming : phi->incoming_values()) {
      if (!merge(incoming)) {
        valid = false;
        break;
      }
    }
  } else if (auto* select = llvm::dyn_cast<llvm::SelectInst>(instruction)) {
    valid = merge(select->getTrueValue()) && merge(select->getFalseValue());
  } else if (stateCast(instruction)) {
    auto values = evaluateDomain(instruction->getOperand(0), root, current, active, nodes);
    valid = values.has_value();
    if (values) {
      for (auto* constant : *values) {
        auto* cast = llvm::dyn_cast<llvm::ConstantInt>(llvm::ConstantExpr::getCast(
            instruction->getOpcode(), constant, instruction->getType()));
        if (!cast || !appendValue(result, cast)) {
          valid = false;
          break;
        }
      }
    }
  }
  active.erase(value);
  return valid ? std::optional<Domain>(std::move(result)) : std::nullopt;
}

std::optional<Domain> stateDomain(llvm::PHINode& root) {
  Domain domain;
  for (unsigned iteration = 0; iteration <= max_states; ++iteration) {
    Domain next = domain;
    unsigned nodes = 0;
    llvm::SmallPtrSet<llvm::Value*, 32> active;
    for (llvm::Value* incoming : root.incoming_values()) {
      auto values = evaluateDomain(incoming, root, domain, active, nodes);
      if (!values) {
        return std::nullopt;
      }
      for (auto* value : *values) {
        if (!appendValue(next, value)) {
          return std::nullopt;
        }
      }
    }
    if (next.size() == domain.size()) {
      return domain.empty() ? std::nullopt : std::optional<Domain>(std::move(domain));
    }
    domain = std::move(next);
  }
  return std::nullopt;
}

llvm::Value* mapped(llvm::Value* value, const ValueMap& values) {
  auto found = values.find(value);
  return found == values.end() ? value : found->second;
}

llvm::Value* simplify(llvm::Instruction& instruction, const ValueMap& values) {
  if (instruction.mayWriteToMemory() || instruction.getType()->isVoidTy()) {
    return nullptr;
  }
  llvm::SmallVector<llvm::Value*, 8> operands;
  for (llvm::Value* operand : instruction.operands()) {
    operands.push_back(mapped(operand, values));
  }
  return llvm::simplifyInstructionWithOperands(
      &instruction, operands,
      llvm::SimplifyQuery(instruction.getModule()->getDataLayout(), &instruction));
}

// A route can enter the block of an instruction whose previous value it still
// carries. One SSA name would then stand for both, so a carried value must not
// be an instruction of the original graph.
bool sameOnEveryIteration(const llvm::Value* value) {
  return !llvm::isa<llvm::Instruction>(value);
}

bool ordinaryBlock(const llvm::BasicBlock& block) {
  return !block.isEHPad() && !block.hasAddressTaken() &&
         (llvm::isa<llvm::BranchInst>(block.getTerminator()) ||
          llvm::isa<llvm::SwitchInst>(block.getTerminator()));
}

// Routing blocks are duplicated onto each threaded edge, exactly as jump
// threading does: every path still executes each instruction once, in the
// original order. Plain loads and stores may therefore be copied; ordered or
// atomic memory operations, non-intrinsic calls, and allocas may not.
bool duplicableRoutingBlock(const llvm::BasicBlock& block) {
  if (!ordinaryBlock(block)) {
    return false;
  }
  for (const llvm::Instruction& instruction : block) {
    if (instruction.isTerminator() || llvm::isa<llvm::PHINode>(instruction)) {
      continue;
    }
    if (const auto* call = llvm::dyn_cast<llvm::CallBase>(&instruction)) {
      if (!llvm::isa<llvm::IntrinsicInst>(call) || !call->doesNotAccessMemory() ||
          !call->doesNotThrow() || !call->hasFnAttr(llvm::Attribute::WillReturn) ||
          call->cannotDuplicate() || call->isConvergent() || call->hasOperandBundles()) {
        return false;
      }
    } else if (const auto* load = llvm::dyn_cast<llvm::LoadInst>(&instruction)) {
      if (!load->isSimple()) {
        return false;
      }
    } else if (const auto* store = llvm::dyn_cast<llvm::StoreInst>(&instruction)) {
      if (!store->isSimple()) {
        return false;
      }
    } else if (instruction.mayReadOrWriteMemory() || instruction.mayHaveSideEffects() ||
               instruction.getType()->isTokenTy() || llvm::isa<llvm::AllocaInst>(instruction)) {
      return false;
    }
  }
  return true;
}

llvm::Value* decision(llvm::BasicBlock& block) {
  if (auto* branch = llvm::dyn_cast<llvm::BranchInst>(block.getTerminator())) {
    return branch->isConditional() ? branch->getCondition() : nullptr;
  }
  if (auto* dispatch = llvm::dyn_cast<llvm::SwitchInst>(block.getTerminator())) {
    return dispatch->getCondition();
  }
  return nullptr;
}

llvm::BasicBlock* selectedSuccessor(llvm::BasicBlock& block, llvm::ConstantInt& value) {
  if (auto* branch = llvm::dyn_cast<llvm::BranchInst>(block.getTerminator())) {
    return branch->getSuccessor(value.isZero() ? 1 : 0);
  }
  auto* dispatch = llvm::cast<llvm::SwitchInst>(block.getTerminator());
  return dispatch->findCaseValue(&value)->getCaseSuccessor();
}

struct Route {
  llvm::ConstantInt* state;
  llvm::SmallVector<llvm::BasicBlock*, 8> blocks;
  llvm::BasicBlock* destination;
};

// A root-latch copy only exposes literal edges for later routing. A finite
// PHI used only for flags or stores must not duplicate the real dispatcher.
bool controlsDecision(llvm::PHINode& root) {
  llvm::SmallVector<llvm::Instruction*, 32> pending{&root};
  llvm::SmallPtrSet<llvm::Instruction*, 32> visited{&root};
  for (unsigned nodes = 0; !pending.empty();) {
    llvm::Instruction* value = pending.pop_back_val();
    if (++nodes > max_analysis_nodes) {
      return false;
    }
    for (llvm::User* user : value->users()) {
      auto* instruction = llvm::dyn_cast<llvm::Instruction>(user);
      if (!instruction) {
        continue;
      }
      if (llvm::isa<llvm::BranchInst, llvm::SwitchInst>(instruction)) {
        return true;
      }
      if (!instruction->getType()->isVoidTy() && visited.insert(instruction).second) {
        pending.push_back(instruction);
      }
    }
  }
  return false;
}

// Analyze without changing the CFG. An unresolved data predicate ends routing;
// a non-identity state update also ends this iteration at the original header.
// Do not carry the old bound state through that transition into a new iteration.
std::optional<Route> planRoute(llvm::PHINode& root, llvm::ConstantInt* state) {
  Route route{state, {}, nullptr};
  ValueMap values;
  values[&root] = state;
  llvm::SmallPtrSet<llvm::Value*, 32> state_dependent;
  state_dependent.insert(&root);
  llvm::SmallPtrSet<llvm::BasicBlock*, 32> visited;
  llvm::BasicBlock* previous = nullptr;
  llvm::BasicBlock* block = root.getParent();
  unsigned analyzed_instructions = 0;
  while (duplicableRoutingBlock(*block) && decision(*block)) {
    if (route.blocks.size() == max_routing_blocks || !visited.insert(block).second) {
      return std::nullopt;
    }
    analyzed_instructions += static_cast<unsigned>(block->size());
    if (analyzed_instructions > max_new_instructions) {
      return std::nullopt;
    }
    llvm::SmallVector<std::pair<llvm::PHINode*, llvm::Value*>, 8> phi_bindings;
    llvm::SmallVector<llvm::PHINode*, 8> dependent_phis;
    for (llvm::PHINode& phi : block->phis()) {
      if (previous) {
        const int index = phi.getBasicBlockIndex(previous);
        if (index < 0) {
          return std::nullopt;
        }
        llvm::Value* incoming = phi.getIncomingValue(index);
        if (llvm::Value* bound = mapped(incoming, values); sameOnEveryIteration(bound)) {
          phi_bindings.emplace_back(&phi, bound);
        }
        if (state_dependent.contains(incoming)) {
          dependent_phis.push_back(&phi);
        }
      }
    }
    // PHIs assign simultaneously, including when this corridor enters an
    // outer block whose incoming tuple swaps two of that block's old PHIs.
    for (auto& binding : phi_bindings) {
      values[binding.first] = binding.second;
    }
    for (llvm::PHINode* phi : dependent_phis) {
      state_dependent.insert(phi);
    }
    for (llvm::Instruction& instruction : *block) {
      if (instruction.isTerminator() || llvm::isa<llvm::PHINode>(instruction)) {
        continue;
      }
      for (llvm::Value* operand : instruction.operands()) {
        if (state_dependent.contains(operand)) {
          state_dependent.insert(&instruction);
        }
      }
      if (llvm::Value* folded = simplify(instruction, values);
          folded && sameOnEveryIteration(folded)) {
        values[&instruction] = folded;
      }
    }
    llvm::Value* condition = decision(*block);
    auto* constant = llvm::dyn_cast<llvm::ConstantInt>(mapped(condition, values));
    if (!constant) {
      if (state_dependent.contains(condition)) {
        return std::nullopt;
      }
      if (route.blocks.empty()) {
        // A finite PHI can enter the dispatcher through a real data-dependent
        // latch. Expose its literal edges by copying this one block, retaining
        // both runtime successors and every predecessor effect.
        if (!controlsDecision(root)) {
          return std::nullopt;
        }
        route.blocks.push_back(block);
        return route;
      }
      break;
    }
    route.blocks.push_back(block);
    previous = block;
    block = selectedSuccessor(*block, *constant);
    if (block == root.getParent()) {
      llvm::Value* next_state = root.getIncomingValueForBlock(previous);
      if (next_state == &root || mapped(next_state, values) == state) {
        return std::nullopt;
      }
      break;
    }
  }
  if (route.blocks.empty() || !ordinaryBlock(*block)) {
    // Return blocks are valid handler boundaries, exceptional control is not.
    if (route.blocks.empty() || block->isEHPad() || block->hasAddressTaken() ||
        !llvm::isa<llvm::ReturnInst>(block->getTerminator())) {
      return std::nullopt;
    }
  }
  route.destination = block;
  return route;
}

// Find a select below a chain of integer casts, retaining the exact cast order.
llvm::SelectInst* stateSelect(llvm::Value* value,
                             llvm::SmallVectorImpl<llvm::Instruction*>& casts) {
  while (auto* instruction = llvm::dyn_cast<llvm::Instruction>(value)) {
    if (auto* select = llvm::dyn_cast<llvm::SelectInst>(instruction)) {
      return select;
    }
    if (!stateCast(instruction)) {
      break;
    }
    casts.push_back(instruction);
    value = instruction->getOperand(0);
  }
  return nullptr;
}

struct ExpansionCost {
  unsigned entrances = 0;
  unsigned blocks = 0;
  unsigned instructions = 0;
  unsigned nodes = 0;
};

bool estimateExpansion(llvm::Value* value, llvm::PHINode& root,
                       unsigned casts, ExpansionCost& cost) {
  if (++cost.nodes > max_analysis_nodes) {
    return false;
  }
  if (value == &root || llvm::isa<llvm::ConstantInt>(value)) {
    return ++cost.entrances <= max_new_blocks;
  }
  auto* instruction = llvm::dyn_cast<llvm::Instruction>(value);
  if (!instruction) {
    return false;
  }
  if (auto* phi = llvm::dyn_cast<llvm::PHINode>(instruction)) {
    for (llvm::Value* incoming : phi->incoming_values()) {
      if (!estimateExpansion(incoming, root, casts, cost)) {
        return false;
      }
    }
    return true;
  }
  if (auto* select = llvm::dyn_cast<llvm::SelectInst>(instruction)) {
    cost.blocks += 2;
    cost.instructions += 2 * casts + 4;
    return estimateExpansion(select->getTrueValue(), root, casts, cost) &&
           estimateExpansion(select->getFalseValue(), root, casts, cost);
  }
  return stateCast(instruction) &&
         estimateExpansion(instruction->getOperand(0), root, casts + 1, cost);
}

// Splitting occurs at the existing terminator, after all observable effects.
// The original select and all architectural stores remain in place.
bool expandSelectEdges(llvm::PHINode& root, unsigned& blocks_left,
                       unsigned& instructions_left) {
  bool changed = false;
  llvm::SmallVector<llvm::BasicBlock*, 32> pending(llvm::predecessors(root.getParent()));
  while (!pending.empty() && blocks_left >= 2) {
    llvm::BasicBlock* predecessor = pending.pop_back_val();
    auto* branch = llvm::dyn_cast<llvm::BranchInst>(predecessor->getTerminator());
    if (!ordinaryBlock(*predecessor) || !branch || !branch->isUnconditional() ||
        branch->getSuccessor(0) != root.getParent()) {
      continue;
    }
    llvm::SmallVector<llvm::Instruction*, 4> casts;
    auto* select = stateSelect(root.getIncomingValueForBlock(predecessor), casts);
    if (!select) {
      continue;
    }
    const unsigned instruction_cost = 2 * static_cast<unsigned>(casts.size()) + 4;
    if (instruction_cost > instructions_left) {
      continue;
    }
    llvm::BasicBlock* arms[2];
    for (unsigned arm = 0; arm != 2; ++arm) {
      arms[arm] = llvm::BasicBlock::Create(root.getContext(), "state.edge",
                                          root.getFunction(), root.getParent());
      llvm::IRBuilder<> builder(arms[arm]);
      llvm::Value* value = arm == 0 ? select->getTrueValue() : select->getFalseValue();
      for (auto cast = casts.rbegin(); cast != casts.rend(); ++cast) {
        value = builder.CreateCast(static_cast<llvm::Instruction::CastOps>((*cast)->getOpcode()),
                                   value, (*cast)->getType());
      }
      builder.CreateBr(root.getParent());
      for (llvm::PHINode& phi : root.getParent()->phis()) {
        phi.addIncoming(&phi == &root ? value : phi.getIncomingValueForBlock(predecessor),
                        arms[arm]);
      }
      pending.push_back(arms[arm]);
    }
    llvm::IRBuilder<> builder(branch);
    llvm::Value* condition = builder.CreateFreeze(select->getCondition(), "state.condition");
    builder.CreateCondBr(condition, arms[0], arms[1]);
    branch->eraseFromParent();
    for (llvm::PHINode& phi : root.getParent()->phis()) {
      phi.removeIncomingValue(predecessor, false);
    }
    blocks_left -= 2;
    instructions_left -= instruction_cost;
    changed = true;
  }
  return changed;
}

// Insertion-ordered: repairEscapingValues creates PHIs while iterating, so
// pointer order would make the emitted IR differ from run to run.
using Definitions = llvm::MapVector<llvm::Instruction*,
    llvm::SmallVector<std::pair<llvm::BasicBlock*, llvm::Value*>, 8>>;

void createRouteBranch(llvm::BasicBlock* destination, llvm::BasicBlock* block,
                       llvm::Instruction& original) {
  auto* branch = llvm::BranchInst::Create(destination, block);
  branch->setDebugLoc(original.getDebugLoc());
  // Retain guest attribution, not conditional weights or path-specific
  // recovery evidence on the newly unconditional edge.
  branch->setMetadata("mergen.guest", original.getMetadata("mergen.guest"));
}

// The header's PHI tuple for each original predecessor. Routes are planned
// before any edge moves, and one route may end on another route's predecessor
// after that predecessor's own header entries are gone.
using HeaderInputs = llvm::DenseMap<std::pair<llvm::PHINode*, llvm::BasicBlock*>, llvm::Value*>;

HeaderInputs headerInputs(llvm::BasicBlock& header) {
  HeaderInputs inputs;
  for (llvm::PHINode& phi : header.phis()) {
    for (unsigned index = 0; index < phi.getNumIncomingValues(); ++index) {
      inputs[{&phi, phi.getIncomingBlock(index)}] = phi.getIncomingValue(index);
    }
  }
  return inputs;
}

void cloneRoute(llvm::PHINode& root, llvm::BasicBlock& predecessor,
                const Route& route, const HeaderInputs& header_inputs,
                Definitions& definitions) {
  ValueMap values;
  llvm::SmallPtrSet<llvm::Value*, 32> cloned;
  llvm::BasicBlock* incoming_block = &predecessor;
  llvm::BasicBlock* original_previous = nullptr;
  llvm::BasicBlock* first_clone = nullptr;
  for (llvm::BasicBlock* original : route.blocks) {
    auto* clone = llvm::BasicBlock::Create(root.getContext(), "state.route",
                                          root.getFunction(), root.getParent());
    if (!first_clone) {
      first_clone = clone;
    } else {
      createRouteBranch(clone, incoming_block, *original_previous->getTerminator());
    }
    llvm::SmallVector<std::pair<llvm::PHINode*, llvm::Value*>, 8> phi_bindings;
    for (llvm::PHINode& phi : original->phis()) {
      llvm::Value* value = nullptr;
      if (&phi == &root) {
        value = route.state;
      } else {
        llvm::Value* incoming = phi.getIncomingValueForBlock(
            original_previous ? original_previous : &predecessor);
        auto* edge_phi = llvm::PHINode::Create(phi.getType(), 1,
                                              phi.getName() + ".edge", clone);
        edge_phi->copyMetadata(phi);
        edge_phi->addIncoming(original_previous ? mapped(incoming, values) : incoming,
                              incoming_block);
        cloned.insert(edge_phi);
        value = edge_phi;
      }
      phi_bindings.emplace_back(&phi, value);
    }
    for (auto& binding : phi_bindings) {
      values[binding.first] = binding.second;
      definitions[binding.first].emplace_back(clone, binding.second);
    }
    for (llvm::Instruction& instruction : *original) {
      if (instruction.isTerminator() || llvm::isa<llvm::PHINode>(instruction)) {
        continue;
      }
      llvm::Value* value = simplify(instruction, values);
      if (!value || (!sameOnEveryIteration(value) && !cloned.contains(value))) {
        llvm::Instruction* copy = instruction.clone();
        for (llvm::Use& operand : copy->operands()) {
          operand.set(mapped(operand.get(), values));
        }
        if (!copy->getType()->isVoidTy()) {
          copy->setName(instruction.getName() + ".route");
        }
        copy->insertInto(clone, clone->end());
        cloned.insert(copy);
        value = copy;
      }
      values[&instruction] = value;
      if (!instruction.getType()->isVoidTy()) {
        definitions[&instruction].emplace_back(clone, value);
      }
    }
    incoming_block = clone;
    original_previous = original;
  }
  if (route.destination) {
    createRouteBranch(route.destination, incoming_block, *original_previous->getTerminator());
    for (llvm::PHINode& phi : route.destination->phis()) {
      llvm::Value* const incoming =
          route.destination == root.getParent()
              ? header_inputs.lookup({&phi, original_previous})
              : phi.getIncomingValueForBlock(original_previous);
      phi.addIncoming(mapped(incoming, values), incoming_block);
    }
  } else {
    llvm::Instruction* terminator = original_previous->getTerminator()->clone();
    for (llvm::Use& operand : terminator->operands()) {
      operand.set(mapped(operand.get(), values));
    }
    terminator->insertInto(incoming_block, incoming_block->end());
    for (llvm::BasicBlock* successor : llvm::successors(original_previous)) {
      for (llvm::PHINode& phi : successor->phis()) {
        phi.addIncoming(mapped(phi.getIncomingValueForBlock(original_previous), values), incoming_block);
      }
    }
  }
  llvm::Instruction* terminator = predecessor.getTerminator();
  for (unsigned index = 0; index != terminator->getNumSuccessors(); ++index) {
    if (terminator->getSuccessor(index) == root.getParent()) {
      terminator->setSuccessor(index, first_clone);
    }
  }
  for (llvm::PHINode& phi : root.getParent()->phis()) {
    phi.removeIncomingValue(&predecessor, false);
  }
}

void repairEscapingValues(Definitions& definitions) {
  for (auto& family : definitions) {
    llvm::Instruction* original = family.first;
    llvm::SSAUpdater updater;
    updater.Initialize(original->getType(), original->getName());
    updater.AddAvailableValue(original->getParent(), original);
    for (auto& available : family.second) {
      updater.AddAvailableValue(available.first, available.second);
    }
    llvm::SmallVector<llvm::Use*, 32> uses;
    for (llvm::Use& use : original->uses()) {
      auto* user = llvm::dyn_cast<llvm::Instruction>(use.getUser());
      // A PHI operand is used on its predecessor edge, even when the PHI is
      // in the original definition's block or is a newly created edge PHI.
      if (user && (llvm::isa<llvm::PHINode>(user) ||
                   user->getParent() != original->getParent())) {
        uses.push_back(&use);
      }
    }
    for (llvm::Use* use : uses) {
      updater.RewriteUse(*use);
    }
  }
}

// A PHI-only outer forwarder can have live values used after an inner header.
// Carry those values through the inner backedges before retrying LLVM's
// ordinary forwarding helper; do not weaken its legality checks.
bool forwardEscapingPhis(llvm::BasicBlock& predecessor, llvm::BasicBlock& header,
                          unsigned& instructions_left, unsigned& repair_phis_left) {
  auto* branch = llvm::dyn_cast<llvm::BranchInst>(predecessor.getTerminator());
  if (&predecessor == &header || predecessor.isEntryBlock() ||
      !ordinaryBlock(predecessor) || !ordinaryBlock(header) || !branch ||
      !branch->isUnconditional() || branch->getSuccessor(0) != &header ||
      predecessor.getFirstNonPHI() != branch) {
    return false;
  }
  llvm::DominatorTree dominators(*header.getParent());
  if (!dominators.isReachableFromEntry(&header) ||
      !dominators.dominates(&predecessor, &header)) {
    return false;
  }
  unsigned predecessor_count = 0;
  for (llvm::BasicBlock* incoming : llvm::predecessors(&header)) {
    ++predecessor_count;
    if (incoming != &predecessor && dominators.isReachableFromEntry(incoming) &&
        !dominators.dominates(&header, incoming)) {
      return false;
    }
  }
  for (llvm::BasicBlock* incoming : llvm::predecessors(&predecessor)) {
    for (llvm::BasicBlock* successor : llvm::successors(incoming)) {
      if (successor == &header) {
        return false;
      }
    }
  }
  struct Carry {
    llvm::PHINode* original;
    llvm::SmallVector<llvm::Use*, 8> escaping_uses;
    llvm::PHINode* replacement = nullptr;
  };
  llvm::SmallVector<Carry, 8> carries;
  for (llvm::PHINode& phi : predecessor.phis()) {
    Carry carry{&phi, {}, nullptr};
    for (llvm::Use& use : phi.uses()) {
      auto* user = llvm::dyn_cast<llvm::Instruction>(use.getUser());
      auto* user_phi = llvm::dyn_cast_or_null<llvm::PHINode>(user);
      if (user_phi && user_phi->getParent() == &header &&
          user_phi->getIncomingBlock(use) == &predecessor) {
        continue;
      }
      if (!user || !dominators.dominates(&header, use)) {
        return false;
      }
      carry.escaping_uses.push_back(&use);
    }
    if (!carry.escaping_uses.empty()) {
      carries.push_back(std::move(carry));
    }
  }
  if (carries.empty() || carries.size() > instructions_left ||
      carries.size() > repair_phis_left) {
    return false;
  }
  // Snapshot all uses above and construct the complete parallel tuple before
  // rewriting anything, so the new [original, predecessor] seeds stay intact.
  for (Carry& carry : carries) {
    carry.replacement = llvm::PHINode::Create(
        carry.original->getType(), predecessor_count,
        carry.original->getName() + ".forward", header.getFirstNonPHI());
    carry.replacement->copyMetadata(*carry.original);
    for (llvm::BasicBlock* incoming : llvm::predecessors(&header)) {
      carry.replacement->addIncoming(
          incoming == &predecessor ? carry.original : carry.replacement, incoming);
    }
  }
  for (Carry& carry : carries) {
    for (llvm::Use* use : carry.escaping_uses) {
      use->set(carry.replacement);
    }
  }
  instructions_left -= static_cast<unsigned>(carries.size());
  repair_phis_left -= static_cast<unsigned>(carries.size());
  llvm::TryToSimplifyUncondBranchFromEmptyBlock(&predecessor);
  // The helper can delete predecessor and its PHIs. Even if it declines,
  // inserting the proved carries is a CFG-preserving change to report.
  return true;
}

bool threadCandidate(llvm::PHINode& root, unsigned& blocks_left,
                     unsigned& instructions_left, unsigned& repair_phis_left) {
  std::vector<Route> routes;
  unsigned largest_route = 0;
  unsigned largest_instructions = 0;
  llvm::SmallPtrSet<llvm::Instruction*, 32> families;
  auto plan = [&]() {
    routes.clear();
    families.clear();
    largest_route = 0;
    largest_instructions = 0;
    auto domain = stateDomain(root);
    if (!domain || !duplicableRoutingBlock(*root.getParent()) || !decision(*root.getParent())) {
      return false;
    }
    routes.reserve(domain->size());
    for (auto* state : *domain) {
      auto route = planRoute(root, state);
      if (!route) {
        return false;
      }
      unsigned instructions = 0;
      for (llvm::BasicBlock* block : route->blocks) {
        instructions += static_cast<unsigned>(block->size());
        for (llvm::Instruction& instruction : *block) {
          if (!instruction.isTerminator() && !instruction.getType()->isVoidTy()) {
            families.insert(&instruction);
          }
        }
      }
      largest_route = std::max(largest_route, static_cast<unsigned>(route->blocks.size()));
      largest_instructions = std::max(largest_instructions, instructions);
      routes.push_back(std::move(*route));
    }
    return true;
  };
  auto reserve = [&]() -> std::optional<std::size_t> {
    // Overestimate sharing and reserve before mutating a candidate.
    ExpansionCost expansion;
    for (llvm::Value* incoming : root.incoming_values()) {
      if (!estimateExpansion(incoming, root, 0, expansion)) {
        return std::nullopt;
      }
    }
    if (expansion.blocks + expansion.entrances * largest_route > blocks_left ||
        expansion.instructions + expansion.entrances * largest_instructions > instructions_left) {
      return std::nullopt;
    }
    const std::size_t repair_bound = families.size() *
        (root.getFunction()->size() + expansion.blocks + expansion.entrances * largest_route);
    return repair_bound <= repair_phis_left ? std::optional<std::size_t>(repair_bound)
                                           : std::nullopt;
  };
  if (!plan()) {
    return false;
  }
  auto repair_bound = reserve();
  if (!repair_bound) {
    return false;
  }
  // Empty-block forwarding may delete a planned destination or fold a PHI.
  // No route or instruction pointer from this preflight survives normalization.
  routes.clear();
  families.clear();
  llvm::WeakTrackingVH root_handle(&root);
  bool changed = false;
  llvm::SmallVector<llvm::BasicBlock*, 32> latches(llvm::predecessors(root.getParent()));
  for (llvm::BasicBlock* latch : latches) {
    if (latch != root.getParent() && ordinaryBlock(*latch)) {
      auto* branch = llvm::dyn_cast<llvm::BranchInst>(latch->getTerminator());
      if (branch && branch->isUnconditional() &&
          latch->getFirstNonPHI() == branch && !latch->isEntryBlock()) {
        const bool forwarded = llvm::TryToSimplifyUncondBranchFromEmptyBlock(latch);
        changed |= forwarded;
        if (!forwarded) {
          changed |= forwardEscapingPhis(*latch, *root.getParent(),
                                         instructions_left, repair_phis_left);
        }
        llvm::Value* current_root = root_handle;
        if (current_root != &root) {
          return changed;
        }
      }
    }
  }
  changed |= expandSelectEdges(root, blocks_left, instructions_left);
  if (!plan()) {
    return changed;
  }
  repair_bound = reserve();
  if (!repair_bound) {
    return changed;
  }
  llvm::SmallVector<llvm::BasicBlock*, 32> predecessors(llvm::predecessors(root.getParent()));
  const HeaderInputs header_inputs = headerInputs(*root.getParent());
  Definitions definitions;
  llvm::SmallPtrSet<llvm::BasicBlock*, 32> seen;
  for (llvm::BasicBlock* predecessor : predecessors) {
    if (!seen.insert(predecessor).second || predecessor == root.getParent() ||
        !ordinaryBlock(*predecessor)) {
      continue;
    }
    // Multiple CFG edges require matching duplicate PHI entries; do not
    // partially specialize such an edge using a single incoming value.
    unsigned edges = 0;
    for (llvm::BasicBlock* successor : llvm::successors(predecessor)) {
      edges += successor == root.getParent();
    }
    if (edges != 1) {
      continue;
    }
    auto* state = llvm::dyn_cast<llvm::ConstantInt>(root.getIncomingValueForBlock(predecessor));
    auto route = std::find_if(routes.begin(), routes.end(),
                              [state](const Route& item) { return item.state == state; });
    if (route == routes.end()) {
      continue;
    }
    unsigned instructions = 0;
    for (llvm::BasicBlock* block : route->blocks) {
      instructions += static_cast<unsigned>(block->size());
    }
    if (route->blocks.size() > blocks_left || instructions > instructions_left) {
      break;
    }
    cloneRoute(root, *predecessor, *route, header_inputs, definitions);
    blocks_left -= static_cast<unsigned>(route->blocks.size());
    instructions_left -= instructions;
    changed = true;
  }
  if (changed) {
    repairEscapingValues(definitions);
    repair_phis_left -= static_cast<unsigned>(*repair_bound);
  }
  return changed;
}

} // namespace

bool threadFiniteStateDispatchers(llvm::Function& function) {
  if (function.isDeclaration() || function.size() > 2048) {
    return false;
  }
  unsigned blocks_left = max_new_blocks;
  unsigned instructions_left = max_new_instructions;
  unsigned repair_phis_left = max_repair_phis;
  llvm::SmallVector<llvm::BasicBlock*, 32> headers;
  for (llvm::BasicBlock& block : function) {
    if (!block.phis().empty() && decision(block)) {
      headers.push_back(&block);
    }
  }
  bool changed = false;
  for (llvm::BasicBlock* header : headers) {
    for (llvm::PHINode& phi : header->phis()) {
      llvm::WeakTrackingVH candidate(&phi);
      if (phi.getType()->isIntegerTy() &&
          threadCandidate(phi, blocks_left, instructions_left, repair_phis_left)) {
        // A cloned transition can expose another select-valued header edge.
        // Normalize and specialize those edges with the same total budgets;
        // each round still binds only the structurally proved control state.
        for (unsigned round = 1; round < max_states; ++round) {
          auto* current = llvm::dyn_cast_or_null<llvm::PHINode>(
              static_cast<llvm::Value*>(candidate));
          if (!current ||
              !threadCandidate(*current, blocks_left, instructions_left, repair_phis_left)) {
            break;
          }
        }
        changed = true;
        break;
      }
    }
  }
  return changed;
}

} // namespace mergen::v2
