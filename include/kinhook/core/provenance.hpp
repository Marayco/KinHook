#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace kinhook::provenance {

struct ModuleSpan {
  uintptr_t base{0};
  uintptr_t end{0};
  std::string name;
};

// Snapshot-backed module span table for fast, allocation-free _ReturnAddress()
// caller-module filtering on hot hook paths.
class ModuleTable {
 public:
  void Refresh();
  bool Find(uintptr_t address, ModuleSpan* out) const noexcept;
  bool IsInModule(uintptr_t address, uintptr_t module_base) const noexcept;
  size_t Count() const noexcept;

 private:
  // Snapshot stored internally via shared_ptr atomic load in provenance.cpp.
  struct Impl;
  Impl* impl_{nullptr};
};

// Global shared module provenance table (safe to query from hot hooks).
ModuleTable& GlobalModuleTable();

enum class ForeignPatchKind : uint8_t {
  None,
  Rel32Jump,      // E9 rel32
  ShortJump,      // EB rel8
  RipIndirectJmp, // FF 25 disp32 (x64) / FF 25 imm32 (x86)
  MovRegJmp,      // 48 B8 imm64 FF E0 (x64)
  PushRet,        // 68 imm32 C3 (x86)
};

inline const char* ForeignPatchKindName(ForeignPatchKind k) noexcept {
  switch (k) {
    case ForeignPatchKind::None: return "none";
    case ForeignPatchKind::Rel32Jump: return "rel32_jmp";
    case ForeignPatchKind::ShortJump: return "short_jmp";
    case ForeignPatchKind::RipIndirectJmp: return "indirect_jmp";
    case ForeignPatchKind::MovRegJmp: return "mov_rax_jmp";
    case ForeignPatchKind::PushRet: return "push_ret";
  }
  return "unknown";
}

struct ForeignPatchInfo {
  bool detected{false};
  bool intra_module{false};
  ForeignPatchKind kind{ForeignPatchKind::None};
  uintptr_t target{0};
  uintptr_t destination{0};
  std::string owner_module;
  uintptr_t owner_base{0};
  uintptr_t owner_rva{0};
};

// Inspects target prologue bytes to detect and attribute pre-existing hooks
// installed by overlays (Ubisoft Connect, Steam, RTSS, ReShade) or other mods
// (IHHook, ACUFixes, etc.).
ForeignPatchInfo InspectTargetPrologue(uintptr_t target);

}  // namespace kinhook::provenance
