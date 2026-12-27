#include "kinhook/hooks/iat_hook.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstring>

#include "patch_lock.hpp"

namespace kinhook::hooks {
namespace {

void** FindIatSlot(uintptr_t module_base, const std::string& import_dll,
                   const std::string& import_function) {
  auto* base = reinterpret_cast<uint8_t*>(
      module_base ? module_base : reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr)));
  if (!base) return nullptr;

  auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
  if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
  auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
  if (nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;

  const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
  if (!dir.VirtualAddress || dir.VirtualAddress >= nt->OptionalHeader.SizeOfImage) {
    return nullptr;
  }

  auto* desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(base + dir.VirtualAddress);
  for (; desc->Name != 0; ++desc) {
    const char* dll_name = reinterpret_cast<const char*>(base + desc->Name);
    if (_stricmp(dll_name, import_dll.c_str()) != 0) continue;
    if (!desc->OriginalFirstThunk || !desc->FirstThunk) continue;

    auto* names = reinterpret_cast<const IMAGE_THUNK_DATA*>(base + desc->OriginalFirstThunk);
    auto* funcs = reinterpret_cast<IMAGE_THUNK_DATA*>(base + desc->FirstThunk);
    for (size_t i = 0; names[i].u1.AddressOfData != 0; ++i) {
      if (IMAGE_SNAP_BY_ORDINAL(names[i].u1.Ordinal)) continue;
      auto* by_name =
          reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(base + names[i].u1.AddressOfData);
      if (std::strcmp(reinterpret_cast<const char*>(by_name->Name), import_function.c_str()) == 0) {
        return reinterpret_cast<void**>(&funcs[i].u1.Function);
      }
    }
  }
  return nullptr;
}

}  // namespace

IatHook::~IatHook() { Remove(); }

IatHook::IatHook(IatHook&& other) noexcept
    : installed_(other.installed_),
      slot_address_(other.slot_address_),
      original_(other.original()),
      previous_slot_value_(other.previous_slot_value_),
      receipt_(std::move(other.receipt_)) {
  other.installed_ = false;
  other.slot_address_ = 0;
  other.original_.store(0, std::memory_order_release);
  other.previous_slot_value_ = 0;
}

IatHook& IatHook::operator=(IatHook&& other) noexcept {
  if (this != &other) {
    Remove();
    installed_ = other.installed_;
    slot_address_ = other.slot_address_;
    original_.store(other.original(), std::memory_order_release);
    previous_slot_value_ = other.previous_slot_value_;
    receipt_ = std::move(other.receipt_);
    other.installed_ = false;
    other.slot_address_ = 0;
    other.original_.store(0, std::memory_order_release);
    other.previous_slot_value_ = 0;
  }
  return *this;
}

Status IatHook::Install(const IatHookConfig& config) {
  if (installed_) {
    return Status::Error(StatusCode::AlreadyHooked, "IAT hook already installed: " + config.name);
  }
  if (!config.detour || config.import_dll.empty() || config.import_function.empty()) {
    return Status::Error(StatusCode::InvalidArgument, "Invalid IAT hook configuration");
  }

  void** slot = FindIatSlot(config.module_base, config.import_dll, config.import_function);
  if (!slot) {
    return Status::Error(StatusCode::TargetNotFound,
                         "IAT entry not found: " + config.import_dll + "!" +
                             config.import_function);
  }

  uintptr_t real_export = 0;
  if (config.resolve_real_export_on_handoff) {
    if (HMODULE dll = GetModuleHandleA(config.import_dll.c_str())) {
      real_export =
          reinterpret_cast<uintptr_t>(GetProcAddress(dll, config.import_function.c_str()));
    }
  }

  PatchLock lock;
  DWORD old_protect = 0;
  if (!VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old_protect)) {
    return Status::Error(StatusCode::MemoryProtectionFailed,
                         "VirtualProtect failed on IAT slot", GetLastError());
  }

  // The detour can run as soon as the slot holds it, so the original is stored first. If
  // the slot changes in between, take the new value and try again.
  void* previous = InterlockedCompareExchangePointer(slot, nullptr, nullptr);
  for (;;) {
    original_.store(real_export ? real_export : reinterpret_cast<uintptr_t>(previous),
                    std::memory_order_release);
    void* observed = InterlockedCompareExchangePointer(
        slot, reinterpret_cast<void*>(config.detour), previous);
    if (observed == previous) break;
    previous = observed;
  }
  DWORD ignored = 0;
  VirtualProtect(slot, sizeof(void*), old_protect, &ignored);

  previous_slot_value_ = reinterpret_cast<uintptr_t>(previous);
  slot_address_ = reinterpret_cast<uintptr_t>(slot);
  installed_ = true;

  receipt_ = HookReceipt{};
  receipt_.name = config.name.empty()
                      ? (config.import_dll + "!" + config.import_function)
                      : config.name;
  receipt_.kind = HookKind::Iat;
  receipt_.owner = config.owner;
  receipt_.target = slot_address_;
  receipt_.detour = config.detour;
  receipt_.trampoline = original();
  receipt_.sealed = true;
  receipt_.active = true;
  receipt_.last_status = Status::Ok("IAT hook installed");
  return receipt_.last_status;
}

Status IatHook::Remove() {
  if (!installed_ || !slot_address_) return Status::Ok();
  auto** slot = reinterpret_cast<void**>(slot_address_);
  PatchLock lock;
  DWORD old_protect = 0;
  if (!VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old_protect)) {
    return Status::Error(StatusCode::MemoryProtectionFailed,
                         "VirtualProtect failed restoring IAT slot", GetLastError());
  }
  // A newer hook may still call through us. A separate read and write could
  // overwrite it even if the caller verified the receipt just before Remove.
  void* expected = reinterpret_cast<void*>(receipt_.detour);
  void* observed = InterlockedCompareExchangePointer(
      slot, reinterpret_cast<void*>(previous_slot_value_), expected);
  DWORD ignored = 0;
  VirtualProtect(slot, sizeof(void*), old_protect, &ignored);

  if (observed != expected) {
    receipt_.last_status = Status::Error(StatusCode::ForeignHookDetected,
                                        "IAT slot changed before removal of " + receipt_.name);
    return receipt_.last_status;
  }
  installed_ = false;
  receipt_.active = false;
  receipt_.last_status = Status::Ok("IAT hook removed");
  return receipt_.last_status;
}

}  // namespace kinhook::hooks
