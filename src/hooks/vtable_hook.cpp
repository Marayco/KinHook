#include "kinhook/hooks/vtable_hook.hpp"

#include <cstring>

#include "kinhook/core/memory.hpp"

namespace kinhook::hooks {

ShadowVTableHook::~ShadowVTableHook() { Detach(); }

ShadowVTableHook::ShadowVTableHook(ShadowVTableHook&& other) noexcept
    : instance_(other.instance_),
      original_vtable_(other.original_vtable_),
      shadow_vtable_(other.shadow_vtable_),
      storage_(std::move(other.storage_)),
      method_count_(other.method_count_),
      prefix_slots_(other.prefix_slots_),
      receipt_(std::move(other.receipt_)) {
  other.instance_ = nullptr;
  other.original_vtable_ = nullptr;
  other.shadow_vtable_ = nullptr;
  other.method_count_ = 0;
  other.prefix_slots_ = 0;
}

ShadowVTableHook& ShadowVTableHook::operator=(ShadowVTableHook&& other) noexcept {
  if (this != &other) {
    Detach();
    instance_ = other.instance_;
    original_vtable_ = other.original_vtable_;
    shadow_vtable_ = other.shadow_vtable_;
    storage_ = std::move(other.storage_);
    method_count_ = other.method_count_;
    prefix_slots_ = other.prefix_slots_;
    receipt_ = std::move(other.receipt_);
    other.instance_ = nullptr;
    other.original_vtable_ = nullptr;
    other.shadow_vtable_ = nullptr;
    other.method_count_ = 0;
    other.prefix_slots_ = 0;
  }
  return *this;
}

Status ShadowVTableHook::Attach(void* instance, size_t method_count, size_t prefix_slots,
                                std::string name, OwnerToken owner) {
  if (instance_) {
    return Status::Error(StatusCode::AlreadyHooked, "ShadowVTableHook already attached");
  }
  if (!instance || method_count == 0 || method_count > 1024 || prefix_slots > 16) {
    return Status::Error(StatusCode::InvalidArgument, "Invalid ShadowVTableHook parameters");
  }

  void** native_vtable = nullptr;
  if (!memory::ReadValue(reinterpret_cast<uintptr_t>(instance), &native_vtable) ||
      !native_vtable) {
    return Status::Error(StatusCode::PreimageMismatch, "Cannot read instance vtable pointer");
  }

  const size_t total_slots = prefix_slots + method_count;
  const uintptr_t copy_start =
      reinterpret_cast<uintptr_t>(native_vtable) - prefix_slots * sizeof(void*);
  auto storage = std::make_unique<void*[]>(total_slots);
  if (!memory::ReadSafe(copy_start, storage.get(), total_slots * sizeof(void*))) {
    // Retry without prefix if negative slots are unmapped.
    if (prefix_slots > 0 &&
        memory::ReadSafe(reinterpret_cast<uintptr_t>(native_vtable),
                         storage.get() + prefix_slots, method_count * sizeof(void*))) {
      for (size_t i = 0; i < prefix_slots; ++i) storage[i] = nullptr;
    } else {
      return Status::Error(StatusCode::PreimageMismatch, "Cannot read native vtable slots");
    }
  }

  void** shadow = storage.get() + prefix_slots;
  if (!memory::WriteValue(reinterpret_cast<uintptr_t>(instance), shadow)) {
    return Status::Error(StatusCode::MemoryProtectionFailed,
                         "Cannot write shadow vtable pointer into instance");
  }

  instance_ = instance;
  original_vtable_ = native_vtable;
  shadow_vtable_ = shadow;
  storage_ = std::move(storage);
  method_count_ = method_count;
  prefix_slots_ = prefix_slots;

  receipt_ = HookReceipt{};
  receipt_.name = name.empty() ? "shadow_vtable" : std::move(name);
  receipt_.kind = HookKind::ShadowVTable;
  receipt_.owner = owner;
  receipt_.target = reinterpret_cast<uintptr_t>(instance_);
  receipt_.trampoline = reinterpret_cast<uintptr_t>(original_vtable_);
  receipt_.relay = reinterpret_cast<uintptr_t>(shadow_vtable_);
  receipt_.sealed = true;
  receipt_.active = true;
  receipt_.last_status = Status::Ok("Shadow VTable attached");
  return receipt_.last_status;
}

Status ShadowVTableHook::HookSlot(size_t index, void* detour, void** original_out) {
  if (!instance_ || !shadow_vtable_ || !original_vtable_) {
    return Status::Error(StatusCode::NotHooked, "ShadowVTableHook not attached");
  }
  if (index >= method_count_ || !detour) {
    return Status::Error(StatusCode::InvalidArgument, "Invalid vtable slot index or detour");
  }
  if (original_out) *original_out = original_vtable_[index];
  shadow_vtable_[index] = detour;
  receipt_.detour = reinterpret_cast<uintptr_t>(detour);
  return Status::Ok();
}

Status ShadowVTableHook::UnhookSlot(size_t index) {
  if (!instance_ || !shadow_vtable_ || !original_vtable_) {
    return Status::Error(StatusCode::NotHooked, "ShadowVTableHook not attached");
  }
  if (index >= method_count_) {
    return Status::Error(StatusCode::InvalidArgument, "Invalid vtable slot index");
  }
  shadow_vtable_[index] = original_vtable_[index];
  return Status::Ok();
}

Status ShadowVTableHook::Detach() {
  if (!instance_) return Status::Ok();
  void** current = nullptr;
  if (memory::ReadValue(reinterpret_cast<uintptr_t>(instance_), &current) &&
      current == shadow_vtable_) {
    memory::WriteValue(reinterpret_cast<uintptr_t>(instance_), original_vtable_);
  }
  instance_ = nullptr;
  original_vtable_ = nullptr;
  shadow_vtable_ = nullptr;
  storage_.reset();
  method_count_ = 0;
  prefix_slots_ = 0;
  receipt_.active = false;
  receipt_.last_status = Status::Ok("Shadow VTable detached");
  return receipt_.last_status;
}

void ShadowVTableHook::AbandonInstance() noexcept {
  instance_ = nullptr;
  original_vtable_ = nullptr;
  shadow_vtable_ = nullptr;
  storage_.reset();
  method_count_ = 0;
  prefix_slots_ = 0;
  receipt_.active = false;
  receipt_.last_status = Status::Ok("Shadow VTable abandoned after object destruction");
}

}  // namespace kinhook::hooks
