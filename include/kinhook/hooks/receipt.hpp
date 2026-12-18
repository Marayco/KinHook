#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "kinhook/core/provenance.hpp"
#include "kinhook/core/types.hpp"

namespace kinhook::hooks {

enum class HookKind : uint8_t {
  InlineDetour,
  MidFunction,
  ShadowVTable,
  Iat,
};

inline const char* HookKindName(HookKind kind) noexcept {
  switch (kind) {
    case HookKind::InlineDetour: return "inline_detour";
    case HookKind::MidFunction: return "mid_function";
    case HookKind::ShadowVTable: return "shadow_vtable";
    case HookKind::Iat: return "iat";
  }
  return "unknown";
}

// Backend-agnostic tamper-evident receipt emitted for every installed hook.
// Callers can re-verify runtime integrity at any time without coupling to
// internal trampoline layouts or hardcoded instruction lengths.
struct HookReceipt {
  std::string name;
  HookKind kind{HookKind::InlineDetour};
  OwnerToken owner{};
  uintptr_t target{0};
  uintptr_t detour{0};
  uintptr_t trampoline{0};
  uintptr_t relay{0};
  size_t stolen_bytes{0};
  bool sealed{false};
  bool active{false};
  std::vector<uint8_t> original_bytes;
  std::vector<uint8_t> patched_bytes;
  std::vector<uint8_t> trampoline_bytes;
  provenance::ForeignPatchInfo foreign_before;
  Status last_status;

  // Re-reads target (and trampoline/relay when applicable) from live memory
  // and returns Ok only if every sealed byte matches expectations.
  Status VerifyIntegrity() const;

  // Emits a stable machine-readable JSON representation for diagnostics,
  // status pipes, and coding-agent consumption.
  std::string ToJson() const;
};

}  // namespace kinhook::hooks
