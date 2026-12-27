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
  // On Timeout the original bytes are back but a callback is still inside: call Remove again
  // to finish. Until that returns Ok, Install refuses and the module must stay loaded.
  Status Remove(uint32_t drain_timeout_ms = 5000);

  // False after a Timeout too. Only Remove returning Ok means that the removal is finished.
  bool installed() const noexcept;
  uintptr_t target() const noexcept;
  // Available from the first detour callback, including during Install.
  // Cleared when Remove reclaims the trampoline.
  uintptr_t trampoline() const noexcept;

  template <typename Fn>
  Fn Original() const noexcept {
    return reinterpret_cast<Fn>(trampoline());
  }

  // One call through the detour. It converts to true while the hook is on. `original` is what
  // to call either way: the trampoline, which Remove then keeps until `guard` is gone, or the
  // target itself once its own bytes are back.
  template <typename Fn>
  struct Call {
    lifecycle::CallbackRundown::Guard guard;
    Fn original{nullptr};
    bool admitted{false};
    explicit operator bool() const noexcept { return admitted; }
  };

  // Call this first in the detour and use the result's `original` in either case. A thread
  // that gets here after Remove would find Original() cleared or its trampoline freed.
  // This hook object still has to exist, and so does the module with the detour.
  template <typename Fn>
  Call<Fn> Enter() noexcept {
    Call<Fn> call;
    call.original = reinterpret_cast<Fn>(EnterDetour(&call.guard, &call.admitted));
    return call;
  }

  const HookReceipt& Receipt() const noexcept;
  Status VerifyIntegrity() const;

  // Optional callback rundown associated with this hook for safe retirement.
  lifecycle::CallbackRundown& Rundown() noexcept;

 private:
  friend class HookGroup;
  friend class MidHook;

  // Generated code between the patch and the trampoline. A thread that has left the
  // stub for the callback still returns into both pages, so its IP alone does not show
  // that they are in use; in_flight counts those threads.
  struct EntryStub {
    uintptr_t start{0};
    uintptr_t end{0};
    const volatile long* in_flight{nullptr};
  };

  // Lets Enter pass calls on to the target before the first Install.
  void SetTarget(uintptr_t target);
  uintptr_t EnterDetour(lifecycle::CallbackRundown::Guard* guard, bool* admitted) noexcept;
  void Discard() noexcept;
  Status RemoveBehindStub(uint32_t drain_timeout_ms, const EntryStub& stub);

  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// Waits (up to timeout_ms) until no other thread in the current process has its
// instruction pointer inside [range_start, range_end). Used before freeing
// executable trampolines or mid-hook stubs to prevent hot-path UAF crashes.
bool WaitUntilNoThreadInRange(uintptr_t range_start, uintptr_t range_end,
                              uint32_t timeout_ms = 2000);

// As above for two ranges at once, and also until *in_flight is zero. All three are
// read while the other threads are stopped, so no thread can move between them unseen.
// A null range or counter is skipped.
bool WaitUntilIdle(uintptr_t first_start, uintptr_t first_end, uintptr_t second_start,
                   uintptr_t second_end, const volatile long* in_flight, uint32_t timeout_ms);

}  // namespace kinhook::hooks
