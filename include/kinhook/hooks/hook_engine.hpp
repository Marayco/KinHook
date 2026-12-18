#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "kinhook/core/target.hpp"
#include "kinhook/core/types.hpp"
#include "kinhook/hooks/receipt.hpp"
#include "kinhook/lifecycle/rundown.hpp"

namespace kinhook::hooks {

struct InlineHookConfig {
  std::string name;
  uintptr_t target{0};
  uintptr_t detour{0};
  OwnerToken owner{};
  ForeignHookPolicy foreign_policy{ForeignHookPolicy::FailClosed};
  std::vector<target::PreimageCheck> preimages;
  bool suspend_threads{true};
  // On x64, permit a 14-byte absolute jump if no nearby page is available.
  // The caller must verify that the longer displaced span has no alternate entry points.
  bool allow_far_patch{false};
};

// Architecture-neutral inline function-entry detour backed by Zydis
// instruction decoding/relocation (Windows x86 and x64).
// Supports preimage validation, foreign-hook detection/attribution,
// tamper-evident receipts, and callback rundown integration.
class InlineHook {
 public:
  InlineHook();
  ~InlineHook();

  InlineHook(const InlineHook&) = delete;
  InlineHook& operator=(const InlineHook&) = delete;
  InlineHook(InlineHook&& other) noexcept;
  InlineHook& operator=(InlineHook&& other) noexcept;

  // Validates target/preimages, builds relocated trampoline, and installs patch.
  // Fails closed on unsupported relocation or policy-rejected foreign hooks.
  Status Install(const InlineHookConfig& config);

  // Restores original target bytes, flushes instruction cache, optionally
  // retires/drains attached rundown, and releases trampoline storage.
  // If a later writer changed the patch, ForeignHookDetected leaves this
  // hook active. Keep it alive and retry after the later owner detaches.
  Status Remove(uint32_t drain_timeout_ms = 5000);

  bool installed() const noexcept;
  uintptr_t target() const noexcept;
  // Available from the first detour callback, including during Install.
  // Cleared when Remove reclaims the trampoline.
  uintptr_t trampoline() const noexcept;

  template <typename Fn>
  Fn Original() const noexcept {
    return reinterpret_cast<Fn>(trampoline());
  }

  const HookReceipt& Receipt() const noexcept;
  Status VerifyIntegrity() const;

  // Optional callback rundown associated with this hook for safe retirement.
  lifecycle::CallbackRundown& Rundown() noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// Waits (up to timeout_ms) until no other thread in the current process has its
// instruction pointer inside [range_start, range_end). Used before freeing
// executable trampolines or mid-hook stubs to prevent hot-path UAF crashes.
bool WaitUntilNoThreadInRange(uintptr_t range_start, uintptr_t range_end,
                              uint32_t timeout_ms = 2000);

}  // namespace kinhook::hooks
