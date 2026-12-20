#pragma once

namespace llvm {
class Function;
}

namespace mergen::v2 {

// Simplify bounded, pure modular identities without changing architectural effects.
bool simplifyMbaExpressions(llvm::Function& function);

} // namespace mergen::v2
