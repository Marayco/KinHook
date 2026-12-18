#include "kinhook/lifecycle/rundown.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

namespace kinhook::lifecycle {

size_t CallbackRundown::CurrentStripe() noexcept {
  // Fast integer hash of Win32 TID into cache-line-aligned stripes.
  uint32_t tid = GetCurrentThreadId();
  tid ^= tid >> 16;
  tid *= 0x7FEB352Du;
  tid ^= tid >> 15;
  return static_cast<size_t>(tid & (kStripeCount - 1));
}

bool ProcessPinRegistry::PinCurrentModule(const std::string& reason) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!pinned_.load(std::memory_order_relaxed)) {
    HMODULE mod = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                GET_MODULE_HANDLE_EX_FLAG_PIN,
                            reinterpret_cast<LPCWSTR>(&GlobalPinRegistry), &mod)) {
      return false;
    }
    pinned_.store(true, std::memory_order_release);
  }
  reasons_.push_back(reason);
  return true;
}

std::vector<std::string> ProcessPinRegistry::Reasons() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return reasons_;
}

ProcessPinRegistry& GlobalPinRegistry() {
  static ProcessPinRegistry reg;
  return reg;
}

}  // namespace kinhook::lifecycle
