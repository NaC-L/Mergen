#pragma once

namespace llvm {
class Function;
}

namespace mergen::v2 {

// Recover only closed, structurally proved finite SSA dispatch recurrences.
bool threadFiniteStateDispatchers(llvm::Function& function);

} // namespace mergen::v2
