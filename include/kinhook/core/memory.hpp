#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>

namespace kinhook::memory {

struct ReadSpan {
  uintptr_t address{0};
  void* destination{nullptr};
  size_t size{0};
};

// Page permission preflight (fresh query, no stale permission caching).
bool IsReadableAddress(uintptr_t address, size_t size = 1) noexcept;
bool IsWritableAddress(uintptr_t address, size_t size = 1) noexcept;
bool IsExecutableAddress(uintptr_t address, size_t size = 1) noexcept;

// Fault-contained SEH leaf read/write usable from /EHsc C++ callers.
// Uses QueryWorkingSetEx page preflight on resident spans to avoid slow
// VirtualQuery walks over large engine heaps.
bool ReadSafe(uintptr_t address, void* out, size_t size) noexcept;
bool WriteSafe(uintptr_t address, const void* in, size_t size) noexcept;

// Batched preflight + guarded read across up to 512 spans in a single
// QueryWorkingSetEx syscall.
bool ReadBatchSafe(const ReadSpan* spans, size_t count) noexcept;

template <typename T>
inline bool ReadValue(uintptr_t address, T* out) noexcept {
  static_assert(std::is_trivially_copyable_v<T>, "T must be trivially copyable");
  return out && ReadSafe(address, out, sizeof(T));
}

template <typename T>
inline bool WriteValue(uintptr_t address, const T& value) noexcept {
  static_assert(std::is_trivially_copyable_v<T>, "T must be trivially copyable");
  return WriteSafe(address, &value, sizeof(T));
}

// TOCTOU-resistant double-read: reads a value, executes an identity/predicate
// check, then re-reads and verifies the value did not change concurrently.
template <typename T, typename Pred>
inline bool ReadVerified(uintptr_t address, T* out, Pred&& predicate) noexcept {
  static_assert(std::is_trivially_copyable_v<T>, "T must be trivially copyable");
  T first{};
  if (!out || !ReadValue(address, &first)) return false;
  if (!predicate(first)) return false;
  T second{};
  if (!ReadValue(address, &second)) return false;
  if (std::memcmp(&first, &second, sizeof(T)) != 0) return false;
  *out = first;
  return true;
}

}  // namespace kinhook::memory
