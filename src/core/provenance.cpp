#include "kinhook/core/provenance.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <psapi.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <memory>
#include <mutex>

#include "kinhook/core/memory.hpp"
#include "kinhook/core/target.hpp"

namespace kinhook::provenance {

namespace {

std::string NarrowModuleName(HMODULE mod) {
  wchar_t path[MAX_PATH * 2]{};
  const DWORD len = GetModuleFileNameW(mod, path, static_cast<DWORD>(std::size(path)));
  if (len == 0 || len >= std::size(path)) return "<unknown>";
  std::wstring w(path, len);
  const size_t slash = w.find_last_of(L"\\/");
  if (slash != std::wstring::npos) w = w.substr(slash + 1);
  std::string out;
  out.reserve(w.size());
  for (wchar_t c : w) out.push_back(c < 128 ? static_cast<char>(c) : '?');
  return out;
}

}  // namespace

struct ModuleTable::Impl {
  std::shared_ptr<const std::vector<ModuleSpan>> snapshot{
      std::make_shared<const std::vector<ModuleSpan>>()};
  std::mutex refresh_mutex;
};

void ModuleTable::Refresh() {
  if (!impl_) impl_ = new Impl();
  auto& imp = *impl_;
  std::lock_guard<std::mutex> lock(imp.refresh_mutex);

  std::vector<HMODULE> mods(256);
  DWORD needed = 0;
  for (;;) {
    if (!EnumProcessModules(GetCurrentProcess(), mods.data(),
                            static_cast<DWORD>(mods.size() * sizeof(HMODULE)), &needed)) {
      return;
    }
    const size_t count = needed / sizeof(HMODULE);
    if (count <= mods.size()) {
      mods.resize(count);
      break;
    }
    mods.resize(count + 32);
  }

  auto next = std::make_shared<std::vector<ModuleSpan>>();
  next->reserve(mods.size());
  for (HMODULE m : mods) {
    MODULEINFO mi{};
    if (!GetModuleInformation(GetCurrentProcess(), m, &mi, sizeof(mi))) continue;
    const auto base = reinterpret_cast<uintptr_t>(mi.lpBaseOfDll);
    if (!base || mi.SizeOfImage == 0) continue;
    next->push_back({base, base + mi.SizeOfImage, NarrowModuleName(m)});
  }
  std::sort(next->begin(), next->end(),
            [](const ModuleSpan& a, const ModuleSpan& b) { return a.base < b.base; });
  std::atomic_store_explicit(&imp.snapshot,
                             std::shared_ptr<const std::vector<ModuleSpan>>(std::move(next)),
                             std::memory_order_release);
}

bool ModuleTable::Find(uintptr_t address, ModuleSpan* out) const noexcept {
  if (!impl_ || !address) return false;
  auto snap = std::atomic_load_explicit(&impl_->snapshot, std::memory_order_acquire);
  if (!snap || snap->empty()) return false;
  auto it = std::upper_bound(snap->begin(), snap->end(), address,
                             [](uintptr_t addr, const ModuleSpan& s) { return addr < s.base; });
  if (it == snap->begin()) return false;
  --it;
  if (address >= it->base && address < it->end) {
    if (out) *out = *it;
    return true;
  }
  return false;
}

bool ModuleTable::IsInModule(uintptr_t address, uintptr_t module_base) const noexcept {
  if (!impl_ || !address || !module_base) return false;
  auto snap = std::atomic_load_explicit(&impl_->snapshot, std::memory_order_acquire);
  if (!snap || snap->empty()) return false;
  auto it = std::upper_bound(snap->begin(), snap->end(), address,
                             [](uintptr_t addr, const ModuleSpan& s) { return addr < s.base; });
  if (it == snap->begin()) return false;
  --it;
  return it->base == module_base && address >= it->base && address < it->end;
}

size_t ModuleTable::Count() const noexcept {
  if (!impl_) return 0;
  auto snap = std::atomic_load_explicit(&impl_->snapshot, std::memory_order_acquire);
  return snap ? snap->size() : 0;
}

ModuleTable& GlobalModuleTable() {
  static ModuleTable table;
  if (table.Count() == 0) table.Refresh();
  return table;
}

ForeignPatchInfo InspectTargetPrologue(uintptr_t target) {
  ForeignPatchInfo info;
  info.target = target;
  uint8_t bytes[16]{};
  if (!target || !memory::ReadSafe(target, bytes, sizeof(bytes))) return info;

  uintptr_t dest = 0;
  if (bytes[0] == 0xE9) {
    info.detected = true;
    info.kind = ForeignPatchKind::Rel32Jump;
    int32_t disp = 0;
    std::memcpy(&disp, bytes + 1, sizeof(disp));
    dest = static_cast<uintptr_t>(static_cast<int64_t>(target + 5) + disp);
  } else if (bytes[0] == 0xEB) {
    info.detected = true;
    info.kind = ForeignPatchKind::ShortJump;
    const auto disp = static_cast<int8_t>(bytes[1]);
    dest = static_cast<uintptr_t>(static_cast<int64_t>(target + 2) + disp);
  } else if (bytes[0] == 0xFF && bytes[1] == 0x25) {
    info.detected = true;
    info.kind = ForeignPatchKind::RipIndirectJmp;
#if defined(_M_X64) || defined(__x86_64__)
    int32_t disp = 0;
    std::memcpy(&disp, bytes + 2, sizeof(disp));
    const auto slot = static_cast<uintptr_t>(static_cast<int64_t>(target + 6) + disp);
    memory::ReadValue(slot, &dest);
#else
    uint32_t slot = 0;
    std::memcpy(&slot, bytes + 2, sizeof(slot));
    memory::ReadValue(static_cast<uintptr_t>(slot), &dest);
#endif
  } else if (bytes[0] == 0x48 && bytes[1] == 0xB8 && bytes[10] == 0xFF && bytes[11] == 0xE0) {
    info.detected = true;
    info.kind = ForeignPatchKind::MovRegJmp;
    std::memcpy(&dest, bytes + 2, sizeof(dest));
  } else if (bytes[0] == 0x68 && bytes[5] == 0xC3) {
    info.detected = true;
    info.kind = ForeignPatchKind::PushRet;
    uint32_t imm = 0;
    std::memcpy(&imm, bytes + 1, sizeof(imm));
    dest = imm;
  }

  // Follow one hop if destination is a relay jump (e.g., MinHook/Detours/overlay relay).
  if (info.detected && dest != 0) {
    info.destination = dest;
    uint8_t hop[16]{};
    if (memory::ReadSafe(dest, hop, sizeof(hop)) && hop[0] == 0xFF && hop[1] == 0x25) {
#if defined(_M_X64) || defined(__x86_64__)
      int32_t disp = 0;
      std::memcpy(&disp, hop + 2, sizeof(disp));
      uintptr_t final_dest = 0;
      const auto slot = static_cast<uintptr_t>(static_cast<int64_t>(dest + 6) + disp);
      if (memory::ReadValue(slot, &final_dest) && final_dest != 0) {
        info.destination = final_dest;
      }
#endif
    }
    target::ModuleInfo mod;
    target::ModuleInfo target_mod;
    const bool has_target_mod = target::QueryModuleByAddress(target, &target_mod);
    if (target::QueryModuleByAddress(info.destination, &mod)) {
      info.owner_module = mod.name;
      info.owner_base = mod.base;
      info.owner_rva = info.destination - mod.base;
      // Mark whether the jump destination stays within the same PE module
      // (e.g. compiler tail-call thunk or same-module hook) vs cross-module.
      if (has_target_mod && target_mod.base != 0 && mod.base == target_mod.base) {
        info.intra_module = true;
      }
    } else {
      info.owner_module = "<dynamic_memory>";
    }
  }
  return info;
}

}  // namespace kinhook::provenance
