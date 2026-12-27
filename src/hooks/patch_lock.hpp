#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <atomic>

namespace kinhook::hooks {

// One patch in the process at a time. Changes of page protection cover the whole page, so two
// patches in one page would close it under each other, and two threads that stop all others
// would stop each other. A stopped thread can hold the loader or the heap lock: take nothing
// but this lock while threads are stopped, and do not wait for a callback while holding it.
inline SRWLOCK g_patch_lock = SRWLOCK_INIT;
inline std::atomic<DWORD> g_patch_owner{0};  // The thread that holds it.

inline bool ProcessIsEnding() noexcept {
  const auto in_progress = reinterpret_cast<BOOLEAN(NTAPI*)()>(
      GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlDllShutdownInProgress"));
  return in_progress && in_progress();
}

class PatchLock {
 public:
  PatchLock() noexcept {
    // A detour of VirtualProtect may install or remove another hook in the middle of a patch.
    // The thread then has the lock already, and the outermost PatchLock releases it.
    const DWORD self = GetCurrentThreadId();
    if (g_patch_owner.load(std::memory_order_relaxed) == self) return;
    if (!TryAcquireSRWLockExclusive(&g_patch_lock)) {
      // At process exit this is the only thread left, and one that was killed may have held
      // the lock. Waiting for it would end the process on the spot.
      if (ProcessIsEnding()) return;
      AcquireSRWLockExclusive(&g_patch_lock);
    }
    g_patch_owner.store(self, std::memory_order_relaxed);
    held_ = true;
  }
  ~PatchLock() {
    if (!held_) return;
    g_patch_owner.store(0, std::memory_order_relaxed);
    ReleaseSRWLockExclusive(&g_patch_lock);
  }

  PatchLock(const PatchLock&) = delete;
  PatchLock& operator=(const PatchLock&) = delete;

 private:
  bool held_{false};
};

}  // namespace kinhook::hooks
