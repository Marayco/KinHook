#pragma once

#include <atomic>
#include <cstdint>
#include <string>

#include "kinhook/core/types.hpp"
#include "kinhook/hooks/receipt.hpp"

namespace kinhook::hooks {

struct IatHookConfig {
  std::string name;
  uintptr_t module_base{0};       // 0 = main process executable
  std::string import_dll;         // e.g. "kernel32.dll", "uplay_r1_loader64.dll"
  std::string import_function;    // e.g. "CreateFileW", "UPLAY_SAVE_Open"
  uintptr_t detour{0};
  OwnerToken owner{};
  // When true, resolves the real export from GetProcAddress(import_dll, import_function)
  // as the original target rather than the currently patched IAT entry. Prevents
  // infinite recursion when handing off from an early-boot proxy DLL gate.
  bool resolve_real_export_on_handoff{false};
};

// Loader-Lock-safe PE Import Address Table hook.
// Suitable for early-boot save-profile isolation before WinMain or unpacked
// game code execution.
class IatHook {
 public:
  IatHook() = default;
  ~IatHook();

  IatHook(const IatHook&) = delete;
  IatHook& operator=(const IatHook&) = delete;
  IatHook(IatHook&& other) noexcept;
  IatHook& operator=(IatHook&& other) noexcept;

  Status Install(const IatHookConfig& config);
  // Restores the previous slot only while it still points to this detour.
  // On ForeignHookDetected, keep this owner alive and retry in reverse order.
  Status Remove();

  bool installed() const noexcept { return installed_; }
  // Available from the first detour callback, including during Install, and kept after
  // Remove for a call that is still inside the detour.
  uintptr_t original() const noexcept { return original_.load(std::memory_order_acquire); }
  uintptr_t slot_address() const noexcept { return slot_address_; }

  template <typename Fn>
  Fn Original() const noexcept {
    return reinterpret_cast<Fn>(original());
  }

  const HookReceipt& Receipt() const noexcept { return receipt_; }

 private:
  bool installed_{false};
  uintptr_t slot_address_{0};
  std::atomic<uintptr_t> original_{0};
  uintptr_t previous_slot_value_{0};
  HookReceipt receipt_;
};

}  // namespace kinhook::hooks
