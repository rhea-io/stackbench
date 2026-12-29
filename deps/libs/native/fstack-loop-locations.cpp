// Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
// Clang adds loop IDs for line tables alone. In kvprintf they change SimplifyCFG.
// Detach only those IDs, keeping instruction locations and every loop with hints.
#include "llvm/Config/llvm-config.h"
#include "llvm/IR/DebugInfoMetadata.h"
#include "llvm/IR/Module.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Passes/PassPlugin.h"

using namespace llvm;
static_assert(LLVM_VERSION_MAJOR == 19 && LLVM_VERSION_MINOR == 1 && LLVM_VERSION_PATCH == 7);

namespace {
bool locationOnly(const MDNode *ID) {
  if (!ID || ID->getNumOperands() < 2 || ID->getOperand(0).get() != ID)
    return false;
  for (unsigned I = 1; I < ID->getNumOperands(); ++I) {
    auto *Op = ID->getOperand(I).get();
    if (!Op || !isa<DILocation>(Op))
      return false;
  }
  return true;
}

struct DropLocationLoops : PassInfoMixin<DropLocationLoops> {
  PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
    bool Changed = false;
    for (auto &F : M)
      for (auto &BB : F) {
        auto *Term = BB.getTerminator();
        if (locationOnly(Term->getMetadata(LLVMContext::MD_loop))) {
          Term->setMetadata(LLVMContext::MD_loop, nullptr);
          Changed = true;
        }
      }
    return Changed ? PreservedAnalyses::none() : PreservedAnalyses::all();
  }
};
} // namespace

extern "C" LLVM_ATTRIBUTE_WEAK PassPluginLibraryInfo llvmGetPassPluginInfo() {
  return {LLVM_PLUGIN_API_VERSION, "DropLocationLoops", LLVM_VERSION_STRING,
          [](PassBuilder &PB) {
            PB.registerPipelineStartEPCallback([](ModulePassManager &MPM, OptimizationLevel) {
              MPM.addPass(DropLocationLoops());
            });
          }};
}
