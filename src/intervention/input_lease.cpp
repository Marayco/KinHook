#include "kinhook/intervention/input_lease.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <intrin.h>

#include <atomic>
#include <cstddef>
#include <cstring>
#include <memory>
#include <mutex>

#include "kinhook/core/target.hpp"
#include "kinhook/hooks/hook_engine.hpp"
#include "kinhook/lifecycle/call_scope.hpp"

namespace kinhook::intervention {
namespace {

struct InputReentrancyTag {};

constexpr size_t kMaxSpans = 16;
constexpr size_t kMaxXInputDlls = 4;

struct AtomicRange {
  std::atomic<uintptr_t> base{0};
  std::atomic<uintptr_t> end{0};
};

// Binary-ABI-exact XINPUT_STATE layout (avoids requiring xinput.lib at link time).
struct XInputGamepadAbi {
  uint16_t wButtons;
  uint8_t bLeftTrigger;
  uint8_t bRightTrigger;
  int16_t sThumbLX;
  int16_t sThumbLY;
  int16_t sThumbRX;
  int16_t sThumbRY;
};

struct XInputStateAbi {
  uint32_t dwPacketNumber;
  XInputGamepadAbi Gamepad;
};

static_assert(sizeof(XInputGamepadAbi) == 12, "XInputGamepadAbi layout mismatch");
static_assert(sizeof(XInputStateAbi) == 16, "XInputStateAbi layout mismatch");

thread_local int t_bypass_depth = 0;

std::mutex g_ctrl_mutex;
std::unique_ptr<hooks::HookGroup> g_group;
DemandRegistry g_demand("input_isolation");
DemandRegistry::TransitionFn g_user_transition;

std::atomic<bool> g_installed{false};
std::atomic<uint8_t> g_filter_mode{static_cast<uint8_t>(InputFilterMode::SuppressTargetModules)};
std::atomic<bool> g_allow_key_releases{true};
std::atomic<uint32_t> g_transition_epoch{0};
std::atomic<int> g_pulse_vkey{0};
std::atomic<ULONGLONG> g_pulse_until_ms{0};

AtomicRange g_target_spans[kMaxSpans];
std::atomic<size_t> g_target_count{0};
AtomicRange g_exempt_spans[kMaxSpans];
std::atomic<size_t> g_exempt_count{0};

hooks::InlineHook* g_get_raw_input_data = nullptr;
hooks::InlineHook* g_get_raw_input_buffer = nullptr;
hooks::InlineHook* g_get_async_key_state = nullptr;
hooks::InlineHook* g_get_key_state = nullptr;
hooks::InlineHook* g_get_keyboard_state = nullptr;
hooks::InlineHook* g_xinput_hooks[kMaxXInputDlls]{};

std::atomic<uint64_t> g_raw_input_suppressed{0};
std::atomic<uint64_t> g_key_state_suppressed{0};
std::atomic<uint64_t> g_xinput_suppressed{0};
std::atomic<uint64_t> g_synth_raw_delivered{0};
std::atomic<uint64_t> g_raw_input_calls{0};
std::atomic<uint64_t> g_key_state_calls{0};
std::atomic<uint64_t> g_xinput_calls{0};
std::atomic<uint64_t> g_vk_pulse_hits{0};

constexpr size_t kSynthRawRingSize = 16;
RAWINPUT g_synth_raw_ring[kSynthRawRingSize]{};
std::atomic<uint32_t> g_synth_raw_cursor{0};

HANDLE GetCachedKeyboardRawDevice() noexcept {
  static std::atomic<HANDLE> cached{nullptr};
  HANDLE h = cached.load(std::memory_order_acquire);
  if (h != nullptr) return h;

  UINT count = 0;
  if (GetRawInputDeviceList(nullptr, &count, sizeof(RAWINPUTDEVICELIST)) == 0 && count > 0) {
    if (count > 64) count = 64;
    RAWINPUTDEVICELIST list[64]{};
    const UINT got = GetRawInputDeviceList(list, &count, sizeof(RAWINPUTDEVICELIST));
    if (got != static_cast<UINT>(-1)) {
      for (UINT i = 0; i < got; ++i) {
        if (list[i].dwType == RIM_TYPEKEYBOARD && list[i].hDevice != nullptr) {
          cached.store(list[i].hDevice, std::memory_order_release);
          return list[i].hDevice;
        }
      }
    }
  }
  HANDLE fallback = reinterpret_cast<HANDLE>(static_cast<uintptr_t>(1));
  cached.store(fallback, std::memory_order_release);
  return fallback;
}

using GetRawInputDataFn = UINT(WINAPI*)(HRAWINPUT, UINT, LPVOID, PUINT, UINT);
using GetRawInputBufferFn = UINT(WINAPI*)(PRAWINPUT, PUINT, UINT);
using GetAsyncKeyStateFn = SHORT(WINAPI*)(int);
using GetKeyStateFn = SHORT(WINAPI*)(int);
using GetKeyboardStateFn = BOOL(WINAPI*)(PBYTE);
using XInputGetStateFn = DWORD(WINAPI*)(DWORD, XInputStateAbi*);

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

// Lock-free, zero-allocation hot-path caller provenance filter.
bool IsTargetModuleCaller(void* ret_addr) noexcept {
  // After a Shutdown that could not take the hooks out, every call passes.
  if (!g_installed.load(std::memory_order_acquire)) return false;
  if (t_bypass_depth > 0 || !ret_addr) return false;
  const auto addr = reinterpret_cast<uintptr_t>(ret_addr);
  if (AddrInList(g_exempt_spans, g_exempt_count, addr)) return false;

  const auto mode = static_cast<InputFilterMode>(g_filter_mode.load(std::memory_order_relaxed));
  if (mode == InputFilterMode::SuppressExceptExempt) return true;
  return AddrInList(g_target_spans, g_target_count, addr);
}

bool ShouldSuppressCaller(void* ret_addr) noexcept {
  return g_demand.IsDemanded() && IsTargetModuleCaller(ret_addr);
}

bool IsPulseActiveForTargetCaller(int* out_vkey) noexcept {
  if (g_demand.IsDemanded()) return false;
  const ULONGLONG until = g_pulse_until_ms.load(std::memory_order_acquire);
  if (until == 0 || GetTickCount64() >= until) return false;
  const int vk = g_pulse_vkey.load(std::memory_order_relaxed);
  if (vk <= 0 || vk >= 256) return false;
  if (out_vkey) *out_vkey = vk;
  return true;
}

UINT WINAPI DetourGetRawInputData(HRAWINPUT hRawInput, UINT uiCommand, LPVOID pData,
                                  PUINT pcbSize, UINT cbSizeHeader) {
  auto orig = g_get_raw_input_data->Original<GetRawInputDataFn>();
  auto r = g_get_raw_input_data->Rundown().TryEnter();
  lifecycle::ReentrancyGuard<InputReentrancyTag> guard;

  // Service synthetic in-process WM_INPUT packets before delegating to user32!
  const auto hraw_addr = reinterpret_cast<uintptr_t>(hRawInput);
  const auto ring_begin = reinterpret_cast<uintptr_t>(&g_synth_raw_ring[0]);
  const auto ring_end = reinterpret_cast<uintptr_t>(&g_synth_raw_ring[kSynthRawRingSize]);
  if (r && guard && hraw_addr >= ring_begin && hraw_addr < ring_end &&
      ((hraw_addr - ring_begin) % sizeof(RAWINPUT)) == 0 &&
      (uiCommand == RID_INPUT || uiCommand == RID_HEADER)) {
    if (!pcbSize || cbSizeHeader != sizeof(RAWINPUTHEADER)) {
      SetLastError(ERROR_INVALID_PARAMETER);
      return static_cast<UINT>(-1);
    }
    const UINT need = (uiCommand == RID_HEADER)
                          ? static_cast<UINT>(sizeof(RAWINPUTHEADER))
                          : static_cast<UINT>(sizeof(RAWINPUTHEADER) + sizeof(RAWKEYBOARD));
    if (!pData) {
      *pcbSize = need;
      return 0;
    }
    if (*pcbSize < need) {
      *pcbSize = need;
      SetLastError(ERROR_INSUFFICIENT_BUFFER);
      return static_cast<UINT>(-1);
    }
    std::memcpy(pData, reinterpret_cast<const void*>(hraw_addr), need);
    *pcbSize = need;
    if (uiCommand == RID_INPUT) {
      g_synth_raw_delivered.fetch_add(1, std::memory_order_relaxed);
    }
    return need;
  }

  const UINT ret = orig(hRawInput, uiCommand, pData, pcbSize, cbSizeHeader);
  if (!r || !guard) return ret;

  void* ret_addr = _ReturnAddress();
  const bool is_target = IsTargetModuleCaller(ret_addr);
  if (uiCommand == RID_INPUT && is_target) {
    g_raw_input_calls.fetch_add(1, std::memory_order_relaxed);
  }
  if (!is_target || !pData || uiCommand != RID_INPUT ||
      ret == static_cast<UINT>(-1) || ret < sizeof(RAWINPUTHEADER) ||
      !g_demand.IsDemanded()) {
    return ret;
  }

  auto* raw = reinterpret_cast<RAWINPUT*>(pData);
  const bool allow_up = g_allow_key_releases.load(std::memory_order_relaxed);
  if (raw->header.dwType == RIM_TYPEMOUSE &&
      ret >= offsetof(RAWINPUT, data) + sizeof(RAWMOUSE)) {
    constexpr USHORT kMouseUpMask = RI_MOUSE_LEFT_BUTTON_UP | RI_MOUSE_RIGHT_BUTTON_UP |
                                    RI_MOUSE_MIDDLE_BUTTON_UP | RI_MOUSE_BUTTON_4_UP |
                                    RI_MOUSE_BUTTON_5_UP;
    raw->data.mouse.lLastX = 0;
    raw->data.mouse.lLastY = 0;
    raw->data.mouse.usButtonData = 0;
    raw->data.mouse.ulRawButtons = 0;
    raw->data.mouse.usButtonFlags =
        allow_up ? static_cast<USHORT>(raw->data.mouse.usButtonFlags & kMouseUpMask) : 0;
    g_raw_input_suppressed.fetch_add(1, std::memory_order_relaxed);
  } else if (raw->header.dwType == RIM_TYPEKEYBOARD &&
             ret >= offsetof(RAWINPUT, data) + sizeof(RAWKEYBOARD)) {
    const bool is_break = (raw->data.keyboard.Flags & RI_KEY_BREAK) != 0;
    if (!allow_up || !is_break) {
      raw->data.keyboard.MakeCode = 0;
      raw->data.keyboard.Flags = 0;
      raw->data.keyboard.VKey = 0;
      raw->data.keyboard.Message = 0;
      raw->data.keyboard.ExtraInformation = 0;
      g_raw_input_suppressed.fetch_add(1, std::memory_order_relaxed);
    }
  } else if (raw->header.dwType == RIM_TYPEHID &&
             ret >= offsetof(RAWINPUT, data) + offsetof(RAWHID, bRawData)) {
    raw->data.hid.dwCount = 0;
    const size_t data_off = offsetof(RAWINPUT, data) + offsetof(RAWHID, bRawData);
    if (ret > data_off) {
      std::memset(raw->data.hid.bRawData, 0, ret - data_off);
    }
    g_raw_input_suppressed.fetch_add(1, std::memory_order_relaxed);
  }
  return ret;
}

UINT WINAPI DetourGetRawInputBuffer(PRAWINPUT pData, PUINT pcbSize, UINT cbSizeHeader) {
  auto orig = g_get_raw_input_buffer->Original<GetRawInputBufferFn>();
  auto r = g_get_raw_input_buffer->Rundown().TryEnter();
  lifecycle::ReentrancyGuard<InputReentrancyTag> guard;
  const UINT ret = orig(pData, pcbSize, cbSizeHeader);
  if (r && guard && ret != static_cast<UINT>(-1) && ret > 0 &&
      IsTargetModuleCaller(_ReturnAddress())) {
    g_raw_input_calls.fetch_add(1, std::memory_order_relaxed);
    if (pData && g_demand.IsDemanded()) {
      g_raw_input_suppressed.fetch_add(ret, std::memory_order_relaxed);
      return 0;
    }
  }
  return ret;
}

SHORT WINAPI DetourGetAsyncKeyState(int vKey) {
  auto orig = g_get_async_key_state->Original<GetAsyncKeyStateFn>();
  auto r = g_get_async_key_state->Rundown().TryEnter();
  lifecycle::ReentrancyGuard<InputReentrancyTag> guard;
  if (r && guard) {
    void* ret_addr = _ReturnAddress();
    if (IsTargetModuleCaller(ret_addr)) {
      g_key_state_calls.fetch_add(1, std::memory_order_relaxed);
      if (g_demand.IsDemanded()) {
        g_key_state_suppressed.fetch_add(1, std::memory_order_relaxed);
        return 0;
      }
      int pv = 0;
      if (IsPulseActiveForTargetCaller(&pv) && pv == vKey) {
        g_vk_pulse_hits.fetch_add(1, std::memory_order_relaxed);
        return static_cast<SHORT>(0x8001);
      }
    }
  }
  return orig(vKey);
}

SHORT WINAPI DetourGetKeyState(int nVirtKey) {
  auto orig = g_get_key_state->Original<GetKeyStateFn>();
  auto r = g_get_key_state->Rundown().TryEnter();
  lifecycle::ReentrancyGuard<InputReentrancyTag> guard;
  if (r && guard) {
    void* ret_addr = _ReturnAddress();
    if (IsTargetModuleCaller(ret_addr)) {
      g_key_state_calls.fetch_add(1, std::memory_order_relaxed);
      if (g_demand.IsDemanded()) {
        g_key_state_suppressed.fetch_add(1, std::memory_order_relaxed);
        return 0;
      }
      int pv = 0;
      if (IsPulseActiveForTargetCaller(&pv) && pv == nVirtKey) {
        g_vk_pulse_hits.fetch_add(1, std::memory_order_relaxed);
        return static_cast<SHORT>(0x8000);
      }
    }
  }
  return orig(nVirtKey);
}

BOOL WINAPI DetourGetKeyboardState(PBYTE lpKeyState) {
  auto orig = g_get_keyboard_state->Original<GetKeyboardStateFn>();
  auto r = g_get_keyboard_state->Rundown().TryEnter();
  lifecycle::ReentrancyGuard<InputReentrancyTag> guard;
  if (r && guard && lpKeyState) {
    void* ret_addr = _ReturnAddress();
    if (IsTargetModuleCaller(ret_addr)) {
      g_key_state_calls.fetch_add(1, std::memory_order_relaxed);
      if (g_demand.IsDemanded()) {
        std::memset(lpKeyState, 0, 256);
        g_key_state_suppressed.fetch_add(1, std::memory_order_relaxed);
        return TRUE;
      }
      const BOOL ok = orig(lpKeyState);
      int pv = 0;
      if (ok && IsPulseActiveForTargetCaller(&pv) && pv >= 0 && pv < 256) {
        lpKeyState[pv] |= 0x80;
        g_vk_pulse_hits.fetch_add(1, std::memory_order_relaxed);
      }
      return ok;
    }
  }
  return orig(lpKeyState);
}

template <size_t Slot>
DWORD WINAPI DetourXInputGetState(DWORD dwUserIndex, XInputStateAbi* pState) {
  auto orig = g_xinput_hooks[Slot]->Original<XInputGetStateFn>();
  auto r = g_xinput_hooks[Slot]->Rundown().TryEnter();
  lifecycle::ReentrancyGuard<InputReentrancyTag> guard;
  const DWORD ret = orig(dwUserIndex, pState);
  if (r && guard && IsTargetModuleCaller(_ReturnAddress())) {
    g_xinput_calls.fetch_add(1, std::memory_order_relaxed);
    if (ret == ERROR_SUCCESS && pState && g_demand.IsDemanded()) {
      std::memset(&pState->Gamepad, 0, sizeof(pState->Gamepad));
      pState->dwPacketNumber += g_transition_epoch.load(std::memory_order_relaxed);
      g_xinput_suppressed.fetch_add(1, std::memory_order_relaxed);
    }
  }
  return ret;
}

void* XInputDetourForSlot(size_t slot) noexcept {
  switch (slot) {
    case 0: return reinterpret_cast<void*>(&DetourXInputGetState<0>);
    case 1: return reinterpret_cast<void*>(&DetourXInputGetState<1>);
    case 2: return reinterpret_cast<void*>(&DetourXInputGetState<2>);
    case 3: return reinterpret_cast<void*>(&DetourXInputGetState<3>);
    default: return nullptr;
  }
}

// If a hook cannot be taken out, calls still reach the detours, so all of them stay and pass
// the calls on until a later attempt succeeds. Needs g_ctrl_mutex.
Status RemoveHooks(uint32_t drain_timeout_ms) {
  if (!g_group) return Status::Ok();
  const Status st = g_group->Rollback(drain_timeout_ms);
  if (!st) return st;
  g_group.reset();
  g_get_raw_input_data = nullptr;
  g_get_raw_input_buffer = nullptr;
  g_get_async_key_state = nullptr;
  g_get_key_state = nullptr;
  g_get_keyboard_state = nullptr;
  for (auto*& h : g_xinput_hooks) h = nullptr;
  return st;
}

}  // namespace

InputIsolationController::ScopedBypass::ScopedBypass() noexcept { ++t_bypass_depth; }
InputIsolationController::ScopedBypass::~ScopedBypass() noexcept { --t_bypass_depth; }

Status InputIsolationController::Install(const InputIsolationConfig& cfg) {
  std::lock_guard<std::mutex> lk(g_ctrl_mutex);
  if (g_installed.load(std::memory_order_acquire)) {
    return Status::Ok("InputIsolationController already installed");
  }
  if (const Status left = RemoveHooks(2000); !left) return left;

  g_filter_mode.store(static_cast<uint8_t>(cfg.filter_mode), std::memory_order_relaxed);
  g_allow_key_releases.store(cfg.allow_key_releases, std::memory_order_relaxed);
  g_target_count.store(0, std::memory_order_release);
  g_exempt_count.store(0, std::memory_order_release);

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

  g_group = std::make_unique<hooks::HookGroup>("InputIsolationLease");

  auto add_api = [&](HMODULE mod, const char* sym, void* detour,
                     const std::string& label) -> hooks::InlineHook* {
    if (!mod || !detour) return nullptr;
    FARPROC proc = GetProcAddress(mod, sym);
    if (!proc) return nullptr;
    hooks::InlineHookConfig hc;
    hc.name = label;
    hc.target = reinterpret_cast<uintptr_t>(proc);
    hc.detour = reinterpret_cast<uintptr_t>(detour);
    hc.owner = cfg.owner;
    hc.foreign_policy = ForeignHookPolicy::ChainOver;
    return g_group->AddInline(hc);
  };

  if (HMODULE user32 = GetModuleHandleW(L"user32.dll")) {
    if (cfg.hook_raw_input) {
      g_get_raw_input_data =
          add_api(user32, "GetRawInputData", reinterpret_cast<void*>(&DetourGetRawInputData),
                  "user32!GetRawInputData");
      g_get_raw_input_buffer =
          add_api(user32, "GetRawInputBuffer", reinterpret_cast<void*>(&DetourGetRawInputBuffer),
                  "user32!GetRawInputBuffer");
    }
    if (cfg.hook_key_state) {
      g_get_async_key_state =
          add_api(user32, "GetAsyncKeyState", reinterpret_cast<void*>(&DetourGetAsyncKeyState),
                  "user32!GetAsyncKeyState");
      g_get_key_state =
          add_api(user32, "GetKeyState", reinterpret_cast<void*>(&DetourGetKeyState),
                  "user32!GetKeyState");
      g_get_keyboard_state =
          add_api(user32, "GetKeyboardState", reinterpret_cast<void*>(&DetourGetKeyboardState),
                  "user32!GetKeyboardState");
    }
  }

  if (cfg.hook_xinput) {
    static constexpr struct {
      const wchar_t* wname;
      const char* label;
    } kXInputDlls[kMaxXInputDlls] = {
        {L"xinput1_4.dll", "xinput1_4!XInputGetState"},
        {L"xinput1_3.dll", "xinput1_3!XInputGetState"},
        {L"xinput9_1_0.dll", "xinput9_1_0!XInputGetState"},
        {L"xinputuap.dll", "xinputuap!XInputGetState"},
    };
    uintptr_t seen_targets[kMaxXInputDlls]{};
    size_t seen_count = 0;
    size_t slot = 0;
    for (const auto& entry : kXInputDlls) {
      if (slot >= kMaxXInputDlls) break;
      HMODULE mod = GetModuleHandleW(entry.wname);
      if (!mod) continue;
      FARPROC proc = GetProcAddress(mod, "XInputGetState");
      if (!proc) continue;
      const auto addr = reinterpret_cast<uintptr_t>(proc);
      bool dup = false;
      for (size_t i = 0; i < seen_count; ++i) {
        if (seen_targets[i] == addr) {
          dup = true;
          break;
        }
      }
      if (dup) continue;
      seen_targets[seen_count++] = addr;
      g_xinput_hooks[slot] = add_api(mod, "XInputGetState", XInputDetourForSlot(slot), entry.label);
      ++slot;
    }
  }

  g_demand.SetTransitionCallback([](bool active) {
    g_transition_epoch.fetch_add(1, std::memory_order_relaxed);
    DemandRegistry::TransitionFn fn;
    {
      std::lock_guard<std::mutex> lock(g_ctrl_mutex);
      fn = g_user_transition;
    }
    if (fn) fn(active);
  });

  const Status st = g_group->Commit();
  if (!st) {
    RemoveHooks(0);
    return st;
  }

  g_installed.store(true, std::memory_order_release);
  return Status::Ok("InputIsolationController installed");
}

Status InputIsolationController::Shutdown(uint32_t drain_timeout_ms) {
  std::lock_guard<std::mutex> lk(g_ctrl_mutex);
  if (!g_installed.exchange(false, std::memory_order_acq_rel) && !g_group) {
    return Status::Ok("InputIsolationController already stopped");
  }
  g_user_transition = {};
  g_demand.SetTransitionCallback({});
  return RemoveHooks(drain_timeout_ms);
}

bool InputIsolationController::AddTargetModule(uintptr_t module_base) {
  std::lock_guard<std::mutex> lk(g_ctrl_mutex);
  return AddRangeToList(g_target_spans, g_target_count, module_base);
}

bool InputIsolationController::AddExemptModule(uintptr_t module_base) {
  std::lock_guard<std::mutex> lk(g_ctrl_mutex);
  return AddRangeToList(g_exempt_spans, g_exempt_count, module_base);
}

void InputIsolationController::SetTransitionCallback(TransitionFn fn) {
  bool currently_active = false;
  {
    std::lock_guard<std::mutex> lk(g_ctrl_mutex);
    g_user_transition = std::move(fn);
    currently_active = g_demand.IsDemanded();
  }
  if (currently_active) {
    TransitionFn cb;
    {
      std::lock_guard<std::mutex> lk(g_ctrl_mutex);
      cb = g_user_transition;
    }
    if (cb) cb(true);
  }
}

OwnerToken InputIsolationController::Acquire(uint64_t owner_id, ScopeKind scope,
                                             std::string label) {
  return g_demand.Acquire(owner_id, scope, std::move(label));
}

bool InputIsolationController::Release(OwnerToken token) {
  return g_demand.Release(token);
}

size_t InputIsolationController::ReleaseOwner(uint64_t owner_id) {
  return g_demand.ReleaseOwner(owner_id);
}

void InputIsolationController::PulseVirtualKey(int vkey, uint32_t duration_ms) {
  if (vkey <= 0 || vkey >= 256 || duration_ms == 0) {
    g_pulse_until_ms.store(0, std::memory_order_release);
    g_pulse_vkey.store(0, std::memory_order_relaxed);
    return;
  }
  g_pulse_vkey.store(vkey, std::memory_order_relaxed);
  g_pulse_until_ms.store(GetTickCount64() + duration_ms, std::memory_order_release);
}

bool InputIsolationController::PostSyntheticRawKey(void* hwnd_raw, uint16_t make_code,
                                                   uint16_t vkey, bool key_up) {
  if (!g_installed.load(std::memory_order_acquire) || !hwnd_raw) return false;
  const uint32_t slot =
      g_synth_raw_cursor.fetch_add(1, std::memory_order_acq_rel) & (kSynthRawRingSize - 1u);
  RAWINPUT& pkt = g_synth_raw_ring[slot];
  std::memset(&pkt, 0, sizeof(pkt));
  pkt.header.dwType = RIM_TYPEKEYBOARD;
  pkt.header.dwSize = static_cast<DWORD>(sizeof(RAWINPUTHEADER) + sizeof(RAWKEYBOARD));
  pkt.header.hDevice = GetCachedKeyboardRawDevice();
  pkt.header.wParam = RIM_INPUT;
  pkt.data.keyboard.MakeCode = make_code;
  pkt.data.keyboard.Flags = key_up ? RI_KEY_BREAK : RI_KEY_MAKE;
  pkt.data.keyboard.Reserved = 0;
  pkt.data.keyboard.VKey = vkey;
  pkt.data.keyboard.Message = key_up ? WM_KEYUP : WM_KEYDOWN;
  pkt.data.keyboard.ExtraInformation = 0;
  return PostMessageW(reinterpret_cast<HWND>(hwnd_raw), WM_INPUT, RIM_INPUT,
                      reinterpret_cast<LPARAM>(&pkt)) != FALSE;
}

bool InputIsolationController::IsInstalled() const noexcept {
  return g_installed.load(std::memory_order_acquire);
}

bool InputIsolationController::IsIsolated() const noexcept {
  return g_demand.IsDemanded();
}

InputIsolationStats InputIsolationController::SnapshotStats() const {
  InputIsolationStats s;
  s.installed = g_installed.load(std::memory_order_acquire);
  s.isolated = g_demand.IsDemanded();
  s.active_leases = g_demand.DemandCount();
  s.raw_input_suppressed = g_raw_input_suppressed.load(std::memory_order_relaxed);
  s.key_state_suppressed = g_key_state_suppressed.load(std::memory_order_relaxed);
  s.xinput_suppressed = g_xinput_suppressed.load(std::memory_order_relaxed);
  s.synth_raw_delivered = g_synth_raw_delivered.load(std::memory_order_relaxed);
  s.raw_input_calls = g_raw_input_calls.load(std::memory_order_relaxed);
  s.key_state_calls = g_key_state_calls.load(std::memory_order_relaxed);
  s.xinput_calls = g_xinput_calls.load(std::memory_order_relaxed);
  s.vk_pulse_hits = g_vk_pulse_hits.load(std::memory_order_relaxed);
  std::lock_guard<std::mutex> lk(g_ctrl_mutex);
  s.hook_count = g_group ? g_group->Receipts().size() : 0;
  return s;
}

const hooks::HookGroup* InputIsolationController::Hooks() const noexcept {
  return g_group.get();
}

std::string InputIsolationController::ToJson() const {
  const auto st = SnapshotStats();
  return "{\"installed\":" + std::string(st.installed ? "true" : "false") +
         ",\"isolated\":" + std::string(st.isolated ? "true" : "false") +
         ",\"active_leases\":" + std::to_string(st.active_leases) +
         ",\"raw_input_suppressed\":" + std::to_string(st.raw_input_suppressed) +
         ",\"key_state_suppressed\":" + std::to_string(st.key_state_suppressed) +
         ",\"xinput_suppressed\":" + std::to_string(st.xinput_suppressed) +
         ",\"synth_raw_delivered\":" + std::to_string(st.synth_raw_delivered) +
         ",\"raw_input_calls\":" + std::to_string(st.raw_input_calls) +
         ",\"key_state_calls\":" + std::to_string(st.key_state_calls) +
         ",\"xinput_calls\":" + std::to_string(st.xinput_calls) +
         ",\"vk_pulse_hits\":" + std::to_string(st.vk_pulse_hits) +
         ",\"hook_count\":" + std::to_string(st.hook_count) +
         ",\"demand\":" + g_demand.ToJson() + "}";
}

InputIsolationController& GlobalInputIsolation() {
  static InputIsolationController instance;
  return instance;
}

}  // namespace kinhook::intervention
