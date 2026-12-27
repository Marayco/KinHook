#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "kinhook/core/types.hpp"
#include "kinhook/hooks/hook_group.hpp"
#include "kinhook/intervention/demand_lease.hpp"

namespace kinhook::intervention {

// Provenance filter policy for CursorLeaseController.
enum class CursorFilterMode : uint8_t {
  SuppressTargetModules,
  SuppressExceptExempt,
};

struct CursorLeaseConfig {
  CursorFilterMode filter_mode{CursorFilterMode::SuppressTargetModules};
  OwnerToken owner{200, 1};
  std::vector<uintptr_t> target_module_bases;  // Empty => auto-register main process module
  std::vector<uintptr_t> exempt_module_bases;  // Modules never suppressed (e.g., tool DLL)
};

struct CursorLeaseStats {
  bool installed{false};
  bool demanded{false};
  size_t active_leases{0};
  uint64_t suppressed_calls{0};
  int32_t show_bumps{0};
  size_t hook_count{0};
};

// SCIC Editor Cursor Lease Controller (Windows x86 and x64).
//
// Coordinates multi-owner cursor visibility & unlock demands via
// DemandRegistry("editor_cursor") while modifying ZERO bytes inside the target
// game executable (hooks user32!SetCursorPos, ClipCursor, SetCursor, ShowCursor).
//
// Important Win32 thread-affinity rule:
// Win32 maintains ShowCursor display counts per thread and delivers WM_SETCURSOR
// to the window's owning thread. Render threads (e.g., DX11 Present) must marshal
// SyncOnWindowThread() to the target HWND's thread (e.g., via PostMessage) and call
// HandleWmSetCursor() on WM_SETCURSOR while demanded.
class CursorLeaseController {
 public:
  Status Install(const CursorLeaseConfig& cfg = {});
  // If a hook cannot be taken out, for example because another tool hooked over it, this
  // returns the reason and all calls pass. Call it again later; Install refuses until then.
  Status Shutdown(uint32_t drain_timeout_ms = 2000);

  bool AddTargetModule(uintptr_t module_base);
  bool AddExemptModule(uintptr_t module_base);

  OwnerToken Acquire(uint64_t owner_id, ScopeKind scope = ScopeKind::Session,
                     std::string label = {});
  bool Release(OwnerToken token);
  size_t ReleaseOwner(uint64_t owner_id);

  // Must be invoked on the target window's owning thread.
  // When force_visible=true, clears ClipCursor, balances ShowCursor display count
  // to >= 0 (recording exact net delta), and sets preferred_hcursor (default IDC_ARROW).
  // When force_visible=false, restores the exact recorded ShowCursor display count.
  void SyncOnWindowThread(bool force_visible, void* preferred_hcursor = nullptr);

  // Invoke from a subclassed WndProc on WM_SETCURSOR while demanded.
  // Returns true when LOWORD(lparam) == HTCLIENT and cursor was applied.
  bool HandleWmSetCursor(void* hwnd, uintptr_t lparam, void* preferred_hcursor = nullptr);

  bool IsInstalled() const noexcept;
  bool IsDemanded() const noexcept;
  CursorLeaseStats SnapshotStats() const;
  const hooks::HookGroup* Hooks() const noexcept;
  std::string ToJson() const;

  class ScopedBypass {
   public:
    ScopedBypass() noexcept;
    ~ScopedBypass() noexcept;
    ScopedBypass(const ScopedBypass&) = delete;
    ScopedBypass& operator=(const ScopedBypass&) = delete;
  };

 private:
  CursorLeaseController() = default;
  friend CursorLeaseController& GlobalCursorLease();
};

CursorLeaseController& GlobalCursorLease();

class ScopedCursorLease {
 public:
  ScopedCursorLease() = default;
  ScopedCursorLease(uint64_t owner_id, ScopeKind scope = ScopeKind::Session,
                    std::string label = {})
      : token_(GlobalCursorLease().Acquire(owner_id, scope, std::move(label))) {}
  ~ScopedCursorLease() { Release(); }

  ScopedCursorLease(const ScopedCursorLease&) = delete;
  ScopedCursorLease& operator=(const ScopedCursorLease&) = delete;
  ScopedCursorLease(ScopedCursorLease&& other) noexcept : token_(other.token_) {
    other.token_ = {};
  }
  ScopedCursorLease& operator=(ScopedCursorLease&& other) noexcept {
    if (this != &other) {
      Release();
      token_ = other.token_;
      other.token_ = {};
    }
    return *this;
  }

  void Release() {
    if (token_.valid()) {
      GlobalCursorLease().Release(token_);
      token_ = {};
    }
  }

  bool active() const noexcept { return token_.valid(); }
  OwnerToken token() const noexcept { return token_; }

 private:
  OwnerToken token_{};
};

}  // namespace kinhook::intervention
