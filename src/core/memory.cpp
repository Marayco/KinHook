#include "kinhook/core/memory.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <psapi.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>

namespace kinhook::memory {
namespace {

int FaultFilter(DWORD code) noexcept {
  return (code == EXCEPTION_ACCESS_VIOLATION || code == EXCEPTION_IN_PAGE_ERROR)
             ? EXCEPTION_EXECUTE_HANDLER
             : EXCEPTION_CONTINUE_SEARCH;
}

// Keep SEH inside a no-RAII leaf function so /EHsc C++ callers can retain
// normal locks and RAII guards without MSVC C2712 errors.
__declspec(noinline) bool GuardedCopy(void* dst, const void* src, size_t size) noexcept {
  __try {
    std::memcpy(dst, src, size);
    return true;
  } __except (FaultFilter(GetExceptionCode())) {
    return false;
  }
}

bool IsReadableProtect(DWORD protect) noexcept {
  if (protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
  switch (protect & 0xFFu) {
    case PAGE_READONLY:
    case PAGE_READWRITE:
    case PAGE_WRITECOPY:
    case PAGE_EXECUTE_READ:
    case PAGE_EXECUTE_READWRITE:
    case PAGE_EXECUTE_WRITECOPY:
      return true;
    default:
      return false;
  }
}

bool IsWritableProtect(DWORD protect) noexcept {
  if (protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
  switch (protect & 0xFFu) {
    case PAGE_READWRITE:
    case PAGE_WRITECOPY:
    case PAGE_EXECUTE_READWRITE:
    case PAGE_EXECUTE_WRITECOPY:
      return true;
    default:
      return false;
  }
}

bool IsExecutableProtect(DWORD protect) noexcept {
  if (protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
  switch (protect & 0xFFu) {
    case PAGE_EXECUTE:
    case PAGE_EXECUTE_READ:
    case PAGE_EXECUTE_READWRITE:
    case PAGE_EXECUTE_WRITECOPY:
      return true;
    default:
      return false;
  }
}

template <typename Pred>
bool CheckRegion(uintptr_t address, size_t size, Pred&& pred) noexcept {
  if (!address || !size || size - 1 > (std::numeric_limits<uintptr_t>::max)() - address) {
    return false;
  }
  const uintptr_t last = address + size - 1;
  for (uintptr_t cursor = address;;) {
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<const void*>(cursor), &mbi, sizeof(mbi)) != sizeof(mbi) ||
        mbi.State != MEM_COMMIT || !pred(mbi.Protect)) {
      return false;
    }
    const auto begin = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
    if (cursor < begin || cursor - begin >= mbi.RegionSize) return false;
    const size_t remaining = mbi.RegionSize - (cursor - begin);
    if (remaining > last - cursor) return true;
    cursor += remaining;
  }
}

// Fast page preflight using QueryWorkingSetEx to avoid slow VirtualQuery region
// walks across large (>100 MB) game engine heaps. Falls back to VirtualQuery
// for non-resident pages or large spans.
bool ReadableSpanFast(uintptr_t address, size_t size) noexcept {
  if (!address || !size || size - 1 > (std::numeric_limits<uintptr_t>::max)() - address) {
    return false;
  }
  constexpr uintptr_t kPageSize = 4096;
  constexpr size_t kFastPageLimit = 16;
  const uintptr_t first = address & ~(kPageSize - 1);
  const uintptr_t last = (address + size - 1) & ~(kPageSize - 1);
  const size_t count = static_cast<size_t>((last - first) / kPageSize + 1);
  if (count > kFastPageLimit) {
    return CheckRegion(address, size, IsReadableProtect);
  }
  std::array<PSAPI_WORKING_SET_EX_INFORMATION, kFastPageLimit> pages{};
  for (size_t i = 0; i < count; ++i) {
    pages[i].VirtualAddress = reinterpret_cast<void*>(first + i * kPageSize);
  }
  if (!QueryWorkingSetEx(GetCurrentProcess(), pages.data(),
                         static_cast<DWORD>(count * sizeof(pages[0])))) {
    return CheckRegion(address, size, IsReadableProtect);
  }
  for (size_t i = 0; i < count; ++i) {
    const auto& attr = pages[i].VirtualAttributes;
    if (!attr.Valid) return CheckRegion(address, size, IsReadableProtect);
    if (attr.Bad || !IsReadableProtect(static_cast<DWORD>(attr.Win32Protection))) {
      return false;
    }
  }
  return true;
}

}  // namespace

bool IsReadableAddress(uintptr_t address, size_t size) noexcept {
  return ReadableSpanFast(address, size);
}

bool IsWritableAddress(uintptr_t address, size_t size) noexcept {
  return CheckRegion(address, size, IsWritableProtect);
}

bool IsExecutableAddress(uintptr_t address, size_t size) noexcept {
  return CheckRegion(address, size, IsExecutableProtect);
}

bool ReadSafe(uintptr_t address, void* out, size_t size) noexcept {
  const auto dst = reinterpret_cast<uintptr_t>(out);
  if (!dst || !size || size - 1 > (std::numeric_limits<uintptr_t>::max)() - dst) {
    return false;
  }
  if (!ReadableSpanFast(address, size)) return false;
  return GuardedCopy(out, reinterpret_cast<const void*>(address), size);
}

bool WriteSafe(uintptr_t address, const void* in, size_t size) noexcept {
  const auto src = reinterpret_cast<uintptr_t>(in);
  if (!src || !size || size - 1 > (std::numeric_limits<uintptr_t>::max)() - src) {
    return false;
  }
  if (!CheckRegion(address, size, IsWritableProtect)) return false;
  return GuardedCopy(reinterpret_cast<void*>(address), in, size);
}

bool ReadBatchSafe(const ReadSpan* spans, size_t count) noexcept {
  constexpr size_t kMaxSpans = 512;
  constexpr size_t kMaxPages = 2048;
  constexpr uintptr_t kPageSize = 4096;
  if (!spans || !count || count > kMaxSpans) return false;

  const auto max_ptr = (std::numeric_limits<uintptr_t>::max)();
  std::array<PSAPI_WORKING_SET_EX_INFORMATION, kMaxPages> pages{};
  size_t used = 0;
  bool pages_overflow = false;

  for (size_t i = 0; i < count; ++i) {
    const auto& s = spans[i];
    const auto dst = reinterpret_cast<uintptr_t>(s.destination);
    if (!s.address || !dst || !s.size || s.size - 1 > max_ptr - s.address ||
        s.size - 1 > max_ptr - dst) {
      return false;
    }
    if (!pages_overflow) {
      const uintptr_t first = s.address & ~(kPageSize - 1);
      const uintptr_t last = (s.address + s.size - 1) & ~(kPageSize - 1);
      const size_t n = static_cast<size_t>((last - first) / kPageSize + 1);
      if (n > kMaxPages - used) {
        pages_overflow = true;
      } else {
        for (size_t j = 0; j < n; ++j) {
          pages[used++].VirtualAddress = reinterpret_cast<void*>(first + j * kPageSize);
        }
      }
    }
  }

  bool preflight_ok = false;
  if (!pages_overflow && used > 0) {
    std::sort(pages.begin(), pages.begin() + used, [](const auto& a, const auto& b) {
      return reinterpret_cast<uintptr_t>(a.VirtualAddress) <
             reinterpret_cast<uintptr_t>(b.VirtualAddress);
    });
    used = static_cast<size_t>(
        std::unique(pages.begin(), pages.begin() + used,
                    [](const auto& a, const auto& b) {
                      return a.VirtualAddress == b.VirtualAddress;
                    }) -
        pages.begin());
    if (QueryWorkingSetEx(GetCurrentProcess(), pages.data(),
                          static_cast<DWORD>(used * sizeof(pages[0])))) {
      preflight_ok = true;
      for (size_t i = 0; i < used; ++i) {
        const auto& attr = pages[i].VirtualAttributes;
        if (!attr.Valid) {
          if (!CheckRegion(reinterpret_cast<uintptr_t>(pages[i].VirtualAddress), kPageSize,
                           IsReadableProtect)) {
            return false;
          }
        } else if (attr.Bad || !IsReadableProtect(static_cast<DWORD>(attr.Win32Protection))) {
          return false;
        }
      }
    }
  }

  if (!preflight_ok) {
    for (size_t i = 0; i < count; ++i) {
      if (!CheckRegion(spans[i].address, spans[i].size, IsReadableProtect)) return false;
    }
  }

  for (size_t i = 0; i < count; ++i) {
    if (!GuardedCopy(spans[i].destination, reinterpret_cast<const void*>(spans[i].address),
                     spans[i].size)) {
      return false;
    }
  }
  return true;
}

}  // namespace kinhook::memory
