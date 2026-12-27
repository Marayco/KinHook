#include "kinhook/intervention/cursor_lease.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <intrin.h>

#include <atomic>
#include <memory>
#include <mutex>

#include "kinhook/core/target.hpp"
#include "kinhook/hooks/hook_engine.hpp"
#include "kinhook/lifecycle/call_scope.hpp"

namespace kinhook::intervention {
namespace {

struct CursorReentrancyTag {};

constexpr size_t kMaxSpans = 16;

struct AtomicRange {
  std::atomic<uintptr_t> base{0};
  std::atomic<uintptr_t> end{0};
};

thread_local int t_cursor_bypass = 0;

std::mutex g_cursor_mutex;
std::unique_ptr<hooks::HookGroup> g_group;
DemandRegistry g_demand("editor_cursor");

std::atomic<bool> g_installed{false};
std::atomic<uint8_t> g_filter_mode{static_cast<uint8_t>(CursorFilterMode::SuppressTargetModules)};
std::atomic<uint64_t> g_suppressed_calls{0};
std::atomic<int32_t> g_show_bumps{0};

AtomicRange g_target_spans[kMaxSpans];
std::atomic<size_t> g_target_count{0};
AtomicRange g_exempt_spans[kMaxSpans];
std::atomic<size_t> g_exempt_count{0};

hooks::InlineHook* g_set_cursor_pos = nullptr;
hooks::InlineHook* g_clip_cursor = nullptr;
hooks::InlineHook* g_set_cursor = nullptr;
hooks::InlineHook* g_show_cursor = nullptr;

using SetCursorPosFn = BOOL(WINAPI*)(int, int);
using ClipCursorFn = BOOL(WINAPI*)(const RECT*);
using SetCursorFn = HCURSOR(WINAPI*)(HCURSOR);
using ShowCursorFn = int(WINAPI*)(BOOL);

bool AddRangeToList(AtomicRange* spans, std::atomic<size_t>& count_atom,
                    uintptr_t module_base) {
  if (!module_base) return false;
  target::ModuleInfo info{};
  if (!target::QueryModuleByAddress(module_base, &info) || !info.base || info.size_of_image == 0) {
    return false;
  }
  const uintptr_t base = info.base;
  const uintptr_t end = info.base + info.size_of_image;
  const size_t n = count_atom.load(std::memory_order_acquire);
  for (size_t i = 0; i < n; ++i) {
    if (spans[i].base.load(std::memory_order_relaxed) == base) return true;
  }
  if (n >= kMaxSpans) return false;
  spans[n].base.store(base, std::memory_order_relaxed);
  spans[n].end.store(end, std::memory_order_relaxed);
  count_atom.store(n + 1, std::memory_order_release);
  return true;
}

bool AddrInList(const AtomicRange* spans, const std::atomic<size_t>& count_atom,
                uintptr_t addr) noexcept {
  const size_t n = count_atom.load(std::memory_order_acquire);
  for (size_t i = 0; i < n; ++i) {
    const uintptr_t b = spans[i].base.load(std::memory_order_relaxed);
    const uintptr_t e = spans[i].end.load(std::memory_order_relaxed);
    if (addr >= b && addr < e) return true;
  }
  return false;
}

bool ShouldSuppressCaller(void* ret_addr) noexcept {
  // After a Shutdown that could not take the hooks out, every call passes.
  if (!g_installed.load(std::memory_order_acquire)) return false;
  if (!g_demand.IsDemanded() || t_cursor_bypass > 0 || !ret_addr) return false;
  const auto addr = reinterpret_cast<uintptr_t>(ret_addr);
  if (AddrInList(g_exempt_spans, g_exempt_count, addr)) return false;
  const auto mode = static_cast<CursorFilterMode>(g_filter_mode.load(std::memory_order_relaxed));
  if (mode == CursorFilterMode::SuppressExceptExempt) return true;
  return AddrInList(g_target_spans, g_target_count, addr);
}

BOOL WINAPI DetourSetCursorPos(int x, int y) {
  auto orig = g_set_cursor_pos->Original<SetCursorPosFn>();
  auto r = g_set_cursor_pos->Rundown().TryEnter();
  lifecycle::ReentrancyGuard<CursorReentrancyTag> guard;
  if (r && guard && ShouldSuppressCaller(_ReturnAddress())) {
    g_suppressed_calls.fetch_add(1, std::memory_order_relaxed);
    return TRUE;
  }
  return orig(x, y);
}

BOOL WINAPI DetourClipCursor(const RECT* rect) {
  auto orig = g_clip_cursor->Original<ClipCursorFn>();
  auto r = g_clip_cursor->Rundown().TryEnter();
  lifecycle::ReentrancyGuard<CursorReentrancyTag> guard;
  if (r && guard && rect && ShouldSuppressCaller(_ReturnAddress())) {
    g_suppressed_calls.fetch_add(1, std::memory_order_relaxed);
    return TRUE;
  }
  return orig(rect);
}

HCURSOR WINAPI DetourSetCursor(HCURSOR h) {
  auto orig = g_set_cursor->Original<SetCursorFn>();
  auto r = g_set_cursor->Rundown().TryEnter();
  lifecycle::ReentrancyGuard<CursorReentrancyTag> guard;
  if (r && guard && ShouldSuppressCaller(_ReturnAddress())) {
    g_suppressed_calls.fetch_add(1, std::memory_order_relaxed);
    return GetCursor();
  }
  return orig(h);
}

int WINAPI DetourShowCursor(BOOL show) {
  auto orig = g_show_cursor->Original<ShowCursorFn>();
  auto r = g_show_cursor->Rundown().TryEnter();
  lifecycle::ReentrancyGuard<CursorReentrancyTag> guard;
  if (r && guard && ShouldSuppressCaller(_ReturnAddress())) {
    g_suppressed_calls.fetch_add(1, std::memory_order_relaxed);
    // Return terminating sign so game hide/show loops never spin forever.
    return show ? 0 : -1;
  }
  return orig(show);
}

HCURSOR ResolveCursorHandle(void* preferred_hcursor) noexcept {
  return preferred_hcursor ? reinterpret_cast<HCURSOR>(preferred_hcursor)
                           : LoadCursor(nullptr, IDC_ARROW);
}

int CallOrigShowCursor(BOOL show) noexcept {
  if (g_show_cursor && g_show_cursor->installed()) {
    return g_show_cursor->Original<ShowCursorFn>()(show);
  }
  return ShowCursor(show);
}

void CallOrigClipCursor(const RECT* rc) noexcept {
  if (g_clip_cursor && g_clip_cursor->installed()) {
    g_clip_cursor->Original<ClipCursorFn>()(rc);
  } else {
    ClipCursor(rc);
  }
}

void CallOrigSetCursor(HCURSOR h) noexcept {
  if (g_set_cursor && g_set_cursor->installed()) {
    g_set_cursor->Original<SetCursorFn>()(h);
  } else {
    SetCursor(h);
  }
}

// If a hook cannot be taken out, calls still reach the detours, so all of them stay and pass
// the calls on until a later attempt succeeds. Needs g_cursor_mutex.
Status RemoveHooks(uint32_t drain_timeout_ms) {
  if (!g_group) return Status::Ok();
  const Status st = g_group->Rollback(drain_timeout_ms);
  if (!st) return st;
  g_group.reset();
  g_set_cursor_pos = nullptr;
  g_clip_cursor = nullptr;
  g_set_cursor = nullptr;
  g_show_cursor = nullptr;
  return st;
}

}  // namespace

CursorLeaseController::ScopedBypass::ScopedBypass() noexcept { ++t_cursor_bypass; }
CursorLeaseController::ScopedBypass::~ScopedBypass() noexcept { --t_cursor_bypass; }

Status CursorLeaseController::Install(const CursorLeaseConfig& cfg) {
  std::lock_guard<std::mutex> lk(g_cursor_mutex);
  if (g_installed.load(std::memory_order_acquire)) {
    return Status::Ok("CursorLeaseController already installed");
  }
  if (const Status left = RemoveHooks(2000); !left) return left;

  g_filter_mode.store(static_cast<uint8_t>(cfg.filter_mode), std::memory_order_relaxed);
  g_target_count.store(0, std::memory_order_release);
  g_exempt_count.store(0, std::memory_order_release);
  g_show_bumps.store(0, std::memory_order_release);

  if (cfg.target_module_bases.empty()) {
    target::ModuleInfo main_mod{};
    if (target::QueryMainModule(&main_mod) && main_mod.base) {
      AddRangeToList(g_target_spans, g_target_count, main_mod.base);
    }
  } else {
    for (uintptr_t b : cfg.target_module_bases) {
      AddRangeToList(g_target_spans, g_target_count, b);
    }
  }
  for (uintptr_t b : cfg.exempt_module_bases) {
    AddRangeToList(g_exempt_spans, g_exempt_count, b);
  }

  HMODULE user32 = GetModuleHandleW(L"user32.dll");
  if (!user32) return Status::Error(StatusCode::DependencyUnavailable, "user32.dll not loaded");

  g_group = std::make_unique<hooks::HookGroup>("CursorLease");
  auto add_api = [&](const char* sym, void* detour) -> hooks::InlineHook* {
    FARPROC proc = GetProcAddress(user32, sym);
    if (!proc) return nullptr;
    hooks::InlineHookConfig hc;
    hc.name = std::string("user32!") + sym;
    hc.target = reinterpret_cast<uintptr_t>(proc);
    hc.detour = reinterpret_cast<uintptr_t>(detour);
    hc.owner = cfg.owner;
    hc.foreign_policy = ForeignHookPolicy::ChainOver;
    return g_group->AddInline(hc);
  };

  g_set_cursor_pos = add_api("SetCursorPos", reinterpret_cast<void*>(&DetourSetCursorPos));
  g_clip_cursor = add_api("ClipCursor", reinterpret_cast<void*>(&DetourClipCursor));
  g_set_cursor = add_api("SetCursor", reinterpret_cast<void*>(&DetourSetCursor));
  g_show_cursor = add_api("ShowCursor", reinterpret_cast<void*>(&DetourShowCursor));

  // On 0->1 transition, release any pre-existing game cursor clip.
  g_demand.SetTransitionCallback([](bool active) {
    if (active) {
      CallOrigClipCursor(nullptr);
    }
  });

  const Status st = g_group->Commit();
  if (!st) {
    RemoveHooks(0);
    return st;
  }

  g_installed.store(true, std::memory_order_release);
  return Status::Ok("CursorLeaseController installed");
}

Status CursorLeaseController::Shutdown(uint32_t drain_timeout_ms) {
  std::lock_guard<std::mutex> lk(g_cursor_mutex);
  if (!g_installed.exchange(false, std::memory_order_acq_rel) && !g_group) {
    return Status::Ok("CursorLeaseController already stopped");
  }
  g_demand.SetTransitionCallback({});
  return RemoveHooks(drain_timeout_ms);
}

bool CursorLeaseController::AddTargetModule(uintptr_t module_base) {
  std::lock_guard<std::mutex> lk(g_cursor_mutex);
  return AddRangeToList(g_target_spans, g_target_count, module_base);
}

bool CursorLeaseController::AddExemptModule(uintptr_t module_base) {
  std::lock_guard<std::mutex> lk(g_cursor_mutex);
  return AddRangeToList(g_exempt_spans, g_exempt_count, module_base);
}

OwnerToken CursorLeaseController::Acquire(uint64_t owner_id, ScopeKind scope,
                                          std::string label) {
  return g_demand.Acquire(owner_id, scope, std::move(label));
}

bool CursorLeaseController::Release(OwnerToken token) {
  return g_demand.Release(token);
}

size_t CursorLeaseController::ReleaseOwner(uint64_t owner_id) {
  return g_demand.ReleaseOwner(owner_id);
}

void CursorLeaseController::SyncOnWindowThread(bool force_visible, void* preferred_hcursor) {
  ScopedBypass bypass;
  if (force_visible) {
    CallOrigClipCursor(nullptr);
    int cur = CallOrigShowCursor(TRUE);
    if (cur > 0) {
      // Cursor was already visible (>= 0); restore exact prior display count.
      CallOrigShowCursor(FALSE);
    } else {
      int32_t delta = 1;
      for (int i = 0; i < 15 && cur < 0; ++i) {
        cur = CallOrigShowCursor(TRUE);
        ++delta;
      }
      g_show_bumps.fetch_add(delta, std::memory_order_acq_rel);
    }
    CallOrigSetCursor(ResolveCursorHandle(preferred_hcursor));
  } else {
    const int32_t bumps = g_show_bumps.exchange(0, std::memory_order_acq_rel);
    for (int32_t i = 0; i < bumps; ++i) {
      CallOrigShowCursor(FALSE);
    }
  }
}

bool CursorLeaseController::HandleWmSetCursor(void* hwnd, uintptr_t lparam,
                                              void* preferred_hcursor) {
  (void)hwnd;
  if (!g_demand.IsDemanded() || LOWORD(lparam) != HTCLIENT) return false;
  SyncOnWindowThread(true, preferred_hcursor);
  return true;
}

bool CursorLeaseController::IsInstalled() const noexcept {
  return g_installed.load(std::memory_order_acquire);
}

bool CursorLeaseController::IsDemanded() const noexcept {
  return g_demand.IsDemanded();
}

CursorLeaseStats CursorLeaseController::SnapshotStats() const {
  CursorLeaseStats s;
  s.installed = g_installed.load(std::memory_order_acquire);
  s.demanded = g_demand.IsDemanded();
  s.active_leases = g_demand.DemandCount();
  s.suppressed_calls = g_suppressed_calls.load(std::memory_order_relaxed);
  s.show_bumps = g_show_bumps.load(std::memory_order_relaxed);
  std::lock_guard<std::mutex> lk(g_cursor_mutex);
  s.hook_count = g_group ? g_group->Receipts().size() : 0;
  return s;
}

const hooks::HookGroup* CursorLeaseController::Hooks() const noexcept {
  return g_group.get();
}

std::string CursorLeaseController::ToJson() const {
  const auto st = SnapshotStats();
  return "{\"installed\":" + std::string(st.installed ? "true" : "false") +
         ",\"demanded\":" + std::string(st.demanded ? "true" : "false") +
         ",\"active_leases\":" + std::to_string(st.active_leases) +
         ",\"suppressed_calls\":" + std::to_string(st.suppressed_calls) +
         ",\"show_bumps\":" + std::to_string(st.show_bumps) +
         ",\"hook_count\":" + std::to_string(st.hook_count) +
         ",\"demand\":" + g_demand.ToJson() + "}";
}

CursorLeaseController& GlobalCursorLease() {
  static CursorLeaseController instance;
  return instance;
}

}  // namespace kinhook::intervention
