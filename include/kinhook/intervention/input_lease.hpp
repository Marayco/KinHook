#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "kinhook/core/types.hpp"
#include "kinhook/hooks/hook_group.hpp"
#include "kinhook/intervention/demand_lease.hpp"

namespace kinhook::intervention {

// Provenance filter policy for InputIsolationController.
enum class InputFilterMode : uint8_t {
  // Suppress input API calls whose return address belongs to any registered
  // suppressed module span (default: the main game executable). Calls from
  // tool DLLs, ImGui, and OS dialogs pass through untouched.
  SuppressTargetModules,
  // Suppress input API calls from every module EXCEPT explicitly exempted
  // module spans (and threads inside ScopedInputBypass).
  SuppressExceptExempt,
};

struct InputIsolationConfig {
  InputFilterMode filter_mode{InputFilterMode::SuppressTargetModules};
  bool hook_raw_input{true};       // user32!GetRawInputData, GetRawInputBuffer
  bool hook_key_state{true};       // user32!GetAsyncKeyState, GetKeyState, GetKeyboardState
  bool hook_xinput{true};          // XInputGetState across loaded xinput1_4 / 1_3 / 9_1_0 DLLs
  bool allow_key_releases{true};   // Allow RawInput key/button UP events so held keys don't stick
  OwnerToken owner{500, 1};
  std::vector<uintptr_t> target_module_bases;  // Empty => auto-register main process module
  std::vector<uintptr_t> exempt_module_bases;  // Modules never suppressed (e.g., tool plugin DLL)
};

struct InputIsolationStats {
  bool installed{false};
  bool isolated{false};
  size_t active_leases{0};
  uint64_t raw_input_suppressed{0};
  uint64_t key_state_suppressed{0};
  uint64_t xinput_suppressed{0};
  uint64_t synth_raw_delivered{0};
  uint64_t raw_input_calls{0};
  uint64_t key_state_calls{0};
  uint64_t xinput_calls{0};
  uint64_t vk_pulse_hits{0};
  size_t hook_count{0};
};

// SCIC Input Isolation Lease Controller (Windows x86 and x64).
//
// Coordinates multi-owner input suppression via DemandRegistry("input_isolation")
// while modifying ZERO bytes inside the target game's executable image (only
// external OS DLLs: user32.dll and loaded xinput*.dll are hooked).
//
// Caller provenance is checked via lock-free, allocation-free module-span range
// comparison against _ReturnAddress(), ensuring tool hotkeys, FreeCam flight,
// and ImGui continue reading authentic hardware state while the game receives
// clean neutral input (preserving key/button release transitions and truthful
// XInput connectivity so controllers never trigger disconnect modals).
class InputIsolationController {
 public:
  using TransitionFn = DemandRegistry::TransitionFn;

  Status Install(const InputIsolationConfig& cfg = {});
  // If a hook cannot be taken out, for example because another tool hooked over it, this
  // returns the reason and all calls pass. Call it again later; Install refuses until then.
  Status Shutdown(uint32_t drain_timeout_ms = 2000);

  // Dynamically register additional module bases (e.g., engine input DLLs or
  // late-loaded tool modules) without reallocating on hot hook paths.
  bool AddTargetModule(uintptr_t module_base);
  bool AddExemptModule(uintptr_t module_base);

  // Register an optional 0->1 / 1->0 edge callback (e.g., to toggle COM
  // DirectInput8 device suppression in a dinput8.dll proxy).
  void SetTransitionCallback(TransitionFn fn);

  // Cooperative multi-owner Demand Lease API.
  OwnerToken Acquire(uint64_t owner_id, ScopeKind scope = ScopeKind::Session,
                     std::string label = {});
  bool Release(OwnerToken token);
  size_t ReleaseOwner(uint64_t owner_id);

  // Injects a transient virtual-key down state into target modules for
  // automated menu/boot navigation (when NOT isolated). Pass duration_ms=0
  // to clear immediately.
  void PulseVirtualKey(int vkey, uint32_t duration_ms);

  // Posts a synthetic WM_INPUT RAWKEYBOARD packet to `hwnd` backed by an
  // in-process ring slot serviced by our GetRawInputData detour.
  bool PostSyntheticRawKey(void* hwnd, uint16_t make_code, uint16_t vkey, bool key_up);

  bool IsInstalled() const noexcept;
  bool IsIsolated() const noexcept;
  InputIsolationStats SnapshotStats() const;
  const hooks::HookGroup* Hooks() const noexcept;
  std::string ToJson() const;

  // Thread-local RAII bypass so tool code (or unit tests running inside the
  // main executable) can read real hardware input even while isolated.
  class ScopedBypass {
   public:
    ScopedBypass() noexcept;
    ~ScopedBypass() noexcept;
    ScopedBypass(const ScopedBypass&) = delete;
    ScopedBypass& operator=(const ScopedBypass&) = delete;
  };

 private:
  InputIsolationController() = default;
  friend InputIsolationController& GlobalInputIsolation();
};

// Process-wide InputIsolationController singleton.
InputIsolationController& GlobalInputIsolation();

// Move-only RAII handle bound to GlobalInputIsolation().
class ScopedInputIsolationLease {
 public:
  ScopedInputIsolationLease() = default;
  ScopedInputIsolationLease(uint64_t owner_id, ScopeKind scope = ScopeKind::Session,
                            std::string label = {})
      : token_(GlobalInputIsolation().Acquire(owner_id, scope, std::move(label))) {}
  ~ScopedInputIsolationLease() { Release(); }

  ScopedInputIsolationLease(const ScopedInputIsolationLease&) = delete;
  ScopedInputIsolationLease& operator=(const ScopedInputIsolationLease&) = delete;
  ScopedInputIsolationLease(ScopedInputIsolationLease&& other) noexcept : token_(other.token_) {
    other.token_ = {};
  }
  ScopedInputIsolationLease& operator=(ScopedInputIsolationLease&& other) noexcept {
    if (this != &other) {
      Release();
      token_ = other.token_;
      other.token_ = {};
    }
    return *this;
  }

  void Release() {
    if (token_.valid()) {
      GlobalInputIsolation().Release(token_);
      token_ = {};
    }
  }

  bool active() const noexcept { return token_.valid(); }
  OwnerToken token() const noexcept { return token_; }

 private:
  OwnerToken token_{};
};

}  // namespace kinhook::intervention
