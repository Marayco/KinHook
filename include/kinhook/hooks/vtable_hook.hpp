#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "kinhook/core/types.hpp"
#include "kinhook/hooks/receipt.hpp"

namespace kinhook::hooks {

// COM-safe per-instance Shadow VTable hook.
// Clones a COM/C++ object's vtable along with optional negative-offset prefix
// slots (e.g., prefix_slots=1 preserves vtable[-1] RTTI CompleteObjectLocator
// pointers). Provides ScopedNativeVTable + AbandonInstance() so IUnknown::Release()
// wrappers never recurse or touch destroyed objects.
//
// CAUTION: COM objects whose methods enforce strict static vtable pointer
// identity (such as Windows System32\dinput8.dll hresPvVtbl checks against
// &c_vtblDirectInput8W / &c_vtblCDIDevW) reject cloned lpVtbl pointers with
// E_INVALIDARG! For those COM classes, leave instance->lpVtbl untouched and use
// kinhook::hooks::InlineHook on the native vtable method targets instead.
class ShadowVTableHook {
 public:
  ShadowVTableHook() = default;
  ~ShadowVTableHook();

  ShadowVTableHook(const ShadowVTableHook&) = delete;
  ShadowVTableHook& operator=(const ShadowVTableHook&) = delete;
  ShadowVTableHook(ShadowVTableHook&& other) noexcept;
  ShadowVTableHook& operator=(ShadowVTableHook&& other) noexcept;

  // Attaches a shadow table of `method_count` slots to `instance`, preserving
  // `prefix_slots` pointers immediately before vtable[0].
  Status Attach(void* instance, size_t method_count, size_t prefix_slots = 1,
                std::string name = {}, OwnerToken owner = {});

  Status HookSlot(size_t index, void* detour, void** original_out);
  Status UnhookSlot(size_t index);
  Status Detach();
  // Disarms without reading or writing `instance_` — call when the wrapped COM/C++
  // object has already been destroyed (e.g., IUnknown::Release() returned 0).
  void AbandonInstance() noexcept;

  bool attached() const noexcept { return instance_ != nullptr; }
  void* instance() const noexcept { return instance_; }
  void** original_vtable() const noexcept { return original_vtable_; }
  void** shadow_vtable() const noexcept { return shadow_vtable_; }

  // Temporarily restores the genuine native vtable on the instance while
  // forwarding IUnknown::Release() (preventing recursion inside COM delegators).
  class ScopedNativeVTable {
   public:
    explicit ScopedNativeVTable(ShadowVTableHook& hook) noexcept : hook_(&hook) {
      if (hook_->instance_ && hook_->original_vtable_) {
        *reinterpret_cast<void***>(hook_->instance_) = hook_->original_vtable_;
      }
    }
    ~ScopedNativeVTable() {
      if (restore_ && hook_ && hook_->instance_ && hook_->shadow_vtable_) {
        *reinterpret_cast<void***>(hook_->instance_) = hook_->shadow_vtable_;
      }
    }
    // Call when Release() returned refcount == 0 so the destroyed object is never touched again.
    void DismissRestore() noexcept {
      restore_ = false;
      if (hook_) hook_->AbandonInstance();
    }

    ScopedNativeVTable(const ScopedNativeVTable&) = delete;
    ScopedNativeVTable& operator=(const ScopedNativeVTable&) = delete;

   private:
    ShadowVTableHook* hook_{nullptr};
    bool restore_{true};
  };

  const HookReceipt& Receipt() const noexcept { return receipt_; }

 private:
  void* instance_{nullptr};
  void** original_vtable_{nullptr};
  void** shadow_vtable_{nullptr};
  std::unique_ptr<void*[]> storage_;
  size_t method_count_{0};
  size_t prefix_slots_{0};
  HookReceipt receipt_;
};

}  // namespace kinhook::hooks
