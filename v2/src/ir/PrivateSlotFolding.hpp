#pragma once

namespace llvm {
class Function;
}

namespace mergen::v2 {

// Fold inverse writes to a nonescaping private allocation, only when every
// read of a changed byte is accounted for.
bool foldPrivateSlots(llvm::Function& function);

} // namespace mergen::v2
