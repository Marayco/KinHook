// Tests DemandLease, ObservationLease, CallScopeStack, SafePointQueue,
// SampleBarrier, SafeMemory batch reads, and ProvenanceCache.
#include <cstdio>
#include <cstring>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include "kinhook/kinhook.hpp"

using namespace kinhook;

namespace {

int g_checks = 0;
int g_failures = 0;

#define CHECK(expr)                                                           \
  do {                                                                        \
    ++g_checks;                                                               \
    if (!(expr)) {                                                            \
      ++g_failures;                                                           \
      std::fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #expr);  \
    }                                                                         \
  } while (0)

void TestDemandLease() {
  int on_count = 0, off_count = 0;
  intervention::DemandRegistry streaming("zone_streaming", [&](bool active) {
    if (active) ++on_count;
    else ++off_count;
  });

  CHECK(!streaming.IsDemanded());
  auto t1 = streaming.Acquire(10, ScopeKind::Session, "camera_tool");
  CHECK(streaming.IsDemanded() && on_count == 1 && off_count == 0);

  {
    intervention::ScopedDemandLease scoped(streaming, 20, ScopeKind::Level, "cinematic_tool");
    CHECK(streaming.DemandCount() == 2 && on_count == 1);
    CHECK(streaming.Release(t1));
    // Releasing owner 10 MUST preserve owner 20's demand!
    CHECK(streaming.IsDemanded() && off_count == 0);
  }
  // Scoped lease destructor drops last demand -> 1->0 edge fires!
  CHECK(!streaming.IsDemanded() && off_count == 1);
}

// The last Release is still delivering `false` when another thread's Acquire makes
// the registry demanded again. A consumer that keeps the last value it was given
// (a flag, a device mode) must end up with `true`, not the late `false`.
void TestDemandLeaseEdgeOrderAcrossThreads() {
  HANDLE in_off = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  HANDLE go_off = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  std::mutex seen_mutex;
  std::vector<bool> seen;
  intervention::DemandRegistry reg("edge_order", [&](bool active) {
    if (!active) {
      SetEvent(in_off);
      WaitForSingleObject(go_off, 5000);
    }
    std::lock_guard<std::mutex> lock(seen_mutex);
    seen.push_back(active);
  });

  const OwnerToken first = reg.Acquire(1, ScopeKind::Session, "first");
  std::thread releaser([&] { reg.Release(first); });
  CHECK(WaitForSingleObject(in_off, 5000) == WAIT_OBJECT_0);  // releaser is inside cb(false)

  OwnerToken second{};
  std::thread acquirer([&] { second = reg.Acquire(2, ScopeKind::Session, "second"); });
  acquirer.join();
  CHECK(reg.IsDemanded());
  SetEvent(go_off);
  releaser.join();

  {
    std::lock_guard<std::mutex> lock(seen_mutex);
    CHECK(seen == std::vector<bool>({true, false, true}));
    CHECK(!seen.empty() && seen.back() == reg.IsDemanded());
  }

  // A callback that changes its own registry neither deadlocks nor loses the edge.
  CHECK(reg.Release(second));
  intervention::DemandRegistry self_release("self_release");
  std::vector<bool> own_seen;
  self_release.SetTransitionCallback([&](bool active) {
    own_seen.push_back(active);
    if (active) self_release.ReleaseOwner(3);
  });
  self_release.Acquire(3, ScopeKind::Session, "own");
  CHECK(!self_release.IsDemanded());
  CHECK(own_seen == std::vector<bool>({true, false}));

  // A callback that throws reaches the caller and does not stop later edges.
  std::vector<bool> thrown_seen;
  intervention::DemandRegistry throwing("throwing", [&](bool active) {
    thrown_seen.push_back(active);
    if (thrown_seen.size() == 1) throw std::runtime_error("transition callback failed");
  });
  bool caught = false;
  try {
    throwing.Acquire(4, ScopeKind::Session, "throws");
  } catch (const std::runtime_error&) {
    caught = true;
  }
  CHECK(caught && throwing.IsDemanded());
  CHECK(throwing.ReleaseOwner(4) == 1);
  CHECK(thrown_seen == std::vector<bool>({true, false}));

  CloseHandle(go_off);
  CloseHandle(in_off);
}

void TestObservationLease() {
  intervention::ObservationChannel<16> ch("camera_calls");
  CHECK(!ch.IsActive());
  CHECK(!ch.Record({1, 1, 0, 0x1000, 0, 0, 0, 0}));

  auto sub = ch.Subscribe(1, 1);
  CHECK(ch.IsActive());
  for (int i = 0; i < 20; ++i) {
    ch.Record({uint64_t(i), 100, 1,
               (i % 3 == 0) ? uintptr_t(0x2000) : uintptr_t(0x3000),
               uintptr_t(i), 0, 0, 0});
  }
  const auto st = ch.SnapshotStats();
  CHECK(st.recorded == 20 && st.dropped == 4);
  const auto hist = ch.CallerHistogram();
  CHECK(hist.size() == 2);
  CHECK(ch.ToJson().find("\"channel\":\"camera_calls\"") != std::string::npos);
  CHECK(ch.Unsubscribe(sub));
  CHECK(!ch.IsActive());
}

void TestSampleBarrier() {
  constexpr uint32_t kCamera = 1, kActors = 2, kPresent = 4;
  intervention::SampleBarrier barrier;
  CHECK(barrier.Begin(7, kCamera | kActors | kPresent, 0.0));
  intervention::SampleBarrier::Token tok{};
  CHECK(barrier.CurrentToken(&tok));
  CHECK(barrier.Observe(kCamera, tok));
  CHECK(!barrier.State().ready);
  CHECK(barrier.State().missing_mask == (kActors | kPresent));

  CHECK(barrier.Observe(kActors, tok));
  CHECK(barrier.Observe(kPresent, tok));
  CHECK(barrier.State().ready);

  // Withdraw revokes completion cleanly!
  CHECK(barrier.Withdraw(kActors, tok));
  CHECK(!barrier.State().ready);
  barrier.RecordDecline(1, 0x04);
  CHECK(barrier.DeclineBits(1) == 0x04 && barrier.DeclineCount(1) == 1);

  CHECK(barrier.AdvanceEpoch(1.0 / 60.0));
  CHECK(barrier.State().observed_mask == 0);
  barrier.End();
}

void TestCallScopeAndSafeQueue() {
  struct ClockScope { int delta_ms{0}; };
  lifecycle::CallScopeStack<ClockScope, 4> stack;
  CHECK(!stack.Active());
  {
    auto s1 = stack.Enter({16});
    CHECK(s1 && stack.Depth() == 1 && stack.Top()->delta_ms == 16);
    {
      auto s2 = stack.Enter({33});
      CHECK(s2 && stack.Depth() == 2 && stack.Top()->delta_ms == 33);
    }
    CHECK(stack.Depth() == 1 && stack.Top()->delta_ms == 16);
  }
  CHECK(!stack.Active());

  lifecycle::SafePointQueue<int, 4> q;
  q.BindConsumerThread(42);
  CHECK(q.Enqueue(10) && q.Enqueue(20) && q.Enqueue(30) && q.Enqueue(40));
  CHECK(!q.Enqueue(50));  // bounded drop!
  int sum = 0;
  CHECK(q.Drain(99, 4, [&](int v) { sum += v; }) == 0);  // wrong thread rejected!
  CHECK(q.Drain(42, 4, [&](int v) { sum += v; }) == 4);
  CHECK(sum == 100 && q.SnapshotStats().dropped == 1 && q.SnapshotStats().wrong_thread_rejects == 1);
}

void TestSafeMemoryAndProvenance() {
  int a = 111, b = 222, out_a = 0, out_b = 0;
  memory::ReadSpan spans[2] = {
      {reinterpret_cast<uintptr_t>(&a), &out_a, sizeof(a)},
      {reinterpret_cast<uintptr_t>(&b), &out_b, sizeof(b)},
  };
  CHECK(memory::ReadBatchSafe(spans, 2));
  CHECK(out_a == 111 && out_b == 222);

  // Unmapped address MUST fail closed without crashing!
  int junk = 0;
  CHECK(!memory::ReadValue(static_cast<uintptr_t>(0x1000), &junk));

  // Provenance table locates this executable for a local function address.
  auto& pt = provenance::GlobalModuleTable();
  pt.Refresh();
  provenance::ModuleSpan span;
  CHECK(pt.Find(reinterpret_cast<uintptr_t>(&TestSafeMemoryAndProvenance), &span));
  CHECK(!span.name.empty());
  CHECK(pt.IsInModule(reinterpret_cast<uintptr_t>(&TestSafeMemoryAndProvenance), span.base));
}

void TestInputIsolationLease() {
  // Ensure user32 is loaded so InputIsolationController attaches all 5 user32 hooks.
  HMODULE u32 = LoadLibraryW(L"user32.dll");
  CHECK(u32 != nullptr);

  auto& ctrl = intervention::GlobalInputIsolation();
  int edge_on = 0, edge_off = 0;
  ctrl.SetTransitionCallback([&](bool active) {
    if (active) ++edge_on;
    else ++edge_off;
  });

  intervention::InputIsolationConfig cfg;
  cfg.filter_mode = intervention::InputFilterMode::SuppressTargetModules;
  const Status st = ctrl.Install(cfg);
  CHECK(st.ok());
  CHECK(ctrl.IsInstalled());
  CHECK(!ctrl.IsIsolated());
  CHECK(ctrl.SnapshotStats().hook_count >= 5);

  // Multi-owner cooperative demand lease: releasing owner 1 keeps isolation active for owner 2!
  auto tok1 = ctrl.Acquire(101, ScopeKind::Session, "freecam");
  CHECK(ctrl.IsIsolated() && edge_on == 1 && edge_off == 0);

  {
    intervention::ScopedInputIsolationLease tok2(202, ScopeKind::Session, "studio_ui");
    CHECK(ctrl.SnapshotStats().active_leases == 2 && edge_on == 1);

    // Calling GetKeyboardState from inside this target exe MUST be suppressed & zeroed!
    BYTE ks[256];
    std::memset(ks, 0xAA, sizeof(ks));
    CHECK(GetKeyboardState(ks) == TRUE);
    bool all_zero = true;
    for (BYTE b : ks) {
      if (b != 0) { all_zero = false; break; }
    }
    CHECK(all_zero);
    CHECK(GetAsyncKeyState(VK_SHIFT) == 0);
    CHECK(GetKeyState(VK_SHIFT) == 0);
    const uint64_t suppressed_before = ctrl.SnapshotStats().key_state_suppressed;
    CHECK(suppressed_before >= 3);

    // Inside ScopedBypass, tool calls pass through WITHOUT incrementing suppression count!
    {
      intervention::InputIsolationController::ScopedBypass bypass;
      (void)GetAsyncKeyState(VK_SHIFT);
      (void)GetKeyState(VK_SHIFT);
    }
    CHECK(ctrl.SnapshotStats().key_state_suppressed == suppressed_before);

    // Dropping owner 101 must keep isolation active for owner 202.
    CHECK(ctrl.Release(tok1));
    CHECK(ctrl.IsIsolated() && edge_off == 0);
  }

  // Last lease dropped -> 1->0 edge fires!
  CHECK(!ctrl.IsIsolated() && edge_off == 1);
  CHECK(ctrl.ToJson().find("\"isolated\":false") != std::string::npos);

  // When not isolated, PulseVirtualKey injects transient key state for menu navigation!
  const uint64_t calls_before_pulse = ctrl.SnapshotStats().key_state_calls;
  const uint64_t hits_before_pulse = ctrl.SnapshotStats().vk_pulse_hits;
  ctrl.PulseVirtualKey(VK_RETURN, 500);
  CHECK((GetAsyncKeyState(VK_RETURN) & 0x8000) != 0);
  BYTE pks[256]{};
  CHECK(GetKeyboardState(pks) == TRUE);
  CHECK((pks[VK_RETURN] & 0x80) != 0);
  CHECK(ctrl.SnapshotStats().key_state_calls >= calls_before_pulse + 2);
  CHECK(ctrl.SnapshotStats().vk_pulse_hits >= hits_before_pulse + 2);
  ctrl.PulseVirtualKey(0, 0);
  const std::string json_now = ctrl.ToJson();
  CHECK(json_now.find("\"raw_input_calls\":") != std::string::npos);
  CHECK(json_now.find("\"key_state_calls\":") != std::string::npos);
  CHECK(json_now.find("\"xinput_calls\":") != std::string::npos);
  CHECK(json_now.find("\"vk_pulse_hits\":") != std::string::npos);

  // Synthetic RawInput key delivery via WM_INPUT + GetRawInputData detour!
  HWND msg_hwnd = CreateWindowExW(0, L"STATIC", L"kinhook_raw_test", 0, 0, 0, 0, 0,
                                  HWND_MESSAGE, nullptr, GetModuleHandleW(nullptr), nullptr);
  CHECK(msg_hwnd != nullptr);
  if (msg_hwnd) {
    const uint64_t before_synth = ctrl.SnapshotStats().synth_raw_delivered;
    CHECK(ctrl.PostSyntheticRawKey(msg_hwnd, 0x1C, VK_RETURN, false));
    MSG msg{};
    CHECK(PeekMessageW(&msg, msg_hwnd, WM_INPUT, WM_INPUT, PM_REMOVE) == TRUE);
    UINT sz = 0;
    CHECK(GetRawInputData(reinterpret_cast<HRAWINPUT>(msg.lParam), RID_INPUT, nullptr, &sz,
                          sizeof(RAWINPUTHEADER)) == 0);
    CHECK(sz == sizeof(RAWINPUTHEADER) + sizeof(RAWKEYBOARD));
    alignas(8) uint8_t raw_buf[sizeof(RAWINPUT)]{};
    UINT got = sizeof(raw_buf);
    const UINT rbytes = GetRawInputData(reinterpret_cast<HRAWINPUT>(msg.lParam), RID_INPUT,
                                        raw_buf, &got, sizeof(RAWINPUTHEADER));
    CHECK(rbytes == sizeof(RAWINPUTHEADER) + sizeof(RAWKEYBOARD));
    const auto* raw = reinterpret_cast<const RAWINPUT*>(raw_buf);
    CHECK(raw->header.dwType == RIM_TYPEKEYBOARD);
    CHECK(raw->data.keyboard.MakeCode == 0x1C);
    CHECK(raw->data.keyboard.VKey == VK_RETURN);
    CHECK(raw->data.keyboard.Flags == RI_KEY_MAKE);
    CHECK(ctrl.SnapshotStats().synth_raw_delivered >= before_synth + 1);
    DestroyWindow(msg_hwnd);
  }

  const Status shut = ctrl.Shutdown(2000);
  CHECK(shut.ok());
  CHECK(!ctrl.IsInstalled());
}

hooks::InlineHook g_later_key_state;
int g_later_key_state_calls = 0;
SHORT WINAPI LaterKeyState(int vkey) {
  ++g_later_key_state_calls;
  return g_later_key_state.Original<SHORT(WINAPI*)(int)>()(vkey);
}

hooks::InlineHook g_later_set_cursor;
int g_later_set_cursor_calls = 0;
HCURSOR WINAPI LaterSetCursor(HCURSOR cursor) {
  ++g_later_set_cursor_calls;
  return g_later_set_cursor.Original<HCURSOR(WINAPI*)(HCURSOR)>()(cursor);
}

// Another tool hooks the same function after the lease, so Shutdown cannot take the lease's
// hook out. Calls still come through it and must pass, and a later Shutdown finishes.
template <typename Controller, typename Config>
void CheckShutdownUnderLaterHook(Controller& ctrl, const char* function, hooks::InlineHook& later,
                                 void* detour, bool (*call_is_suppressed)()) {
  CHECK(ctrl.Install(Config{}).ok());
  const OwnerToken lease = ctrl.Acquire(301, ScopeKind::Session, "left_over");
  hooks::InlineHookConfig cfg;
  cfg.name = function;
  cfg.target = reinterpret_cast<uintptr_t>(GetProcAddress(GetModuleHandleW(L"user32.dll"), function));
  cfg.detour = reinterpret_cast<uintptr_t>(detour);
  cfg.foreign_policy = ForeignHookPolicy::ChainOver;
  CHECK(later.Install(cfg).ok());

  CHECK(ctrl.Shutdown(2000).code == StatusCode::ForeignHookDetected);
  CHECK(!ctrl.IsInstalled());
  CHECK(!call_is_suppressed());
  CHECK(ctrl.Shutdown(2000).code == StatusCode::ForeignHookDetected);
  CHECK(ctrl.Install(Config{}).code == StatusCode::ForeignHookDetected);

  CHECK(later.Remove().ok());
  CHECK(ctrl.Shutdown(2000).ok());
  CHECK(ctrl.Hooks() == nullptr);
  CHECK(ctrl.Release(lease));
  CHECK(!call_is_suppressed());
  CHECK(ctrl.Install(Config{}).ok());
  CHECK(ctrl.Shutdown(2000).ok());
}

void TestLeaseShutdownUnderLaterHook() {
  CheckShutdownUnderLaterHook<intervention::InputIsolationController,
                              intervention::InputIsolationConfig>(
      intervention::GlobalInputIsolation(), "GetAsyncKeyState", g_later_key_state,
      reinterpret_cast<void*>(&LaterKeyState), [] {
        auto& ctrl = intervention::GlobalInputIsolation();
        const uint64_t before = ctrl.SnapshotStats().key_state_suppressed;
        (void)GetAsyncKeyState(VK_SHIFT);
        return ctrl.SnapshotStats().key_state_suppressed != before;
      });
  CHECK(g_later_key_state_calls == 1);
  CheckShutdownUnderLaterHook<intervention::CursorLeaseController,
                              intervention::CursorLeaseConfig>(
      intervention::GlobalCursorLease(), "SetCursor", g_later_set_cursor,
      reinterpret_cast<void*>(&LaterSetCursor), [] {
        auto& ctrl = intervention::GlobalCursorLease();
        const uint64_t before = ctrl.SnapshotStats().suppressed_calls;
        (void)SetCursor(GetCursor());
        return ctrl.SnapshotStats().suppressed_calls != before;
      });
  CHECK(g_later_set_cursor_calls == 1);
}

hooks::IatHook g_protect_hook;
void (*g_late_call)() = nullptr;
int g_late_calls = 0;

BOOL WINAPI DetourProtect(LPVOID address, SIZE_T size, DWORD protect, PDWORD old) {
  if (const auto late_call = g_late_call) {
    g_late_call = nullptr;
    late_call();
    ++g_late_calls;
  }
  return g_protect_hook.Original<BOOL(WINAPI*)(LPVOID, SIZE_T, DWORD, PDWORD)>()(address, size,
                                                                                protect, old);
}

uintptr_t g_late_detour = 0;

// A call that was on its way into a detour when the lease was shut down arrives while the lease
// is being installed again, before that function is hooked. It must reach the function.
template <typename Controller, typename Config>
void CheckLateCallDuringInstall(Controller& ctrl, const char* function, void (*late_call)()) {
  CHECK(ctrl.Install(Config{}).ok());
  const auto target =
      reinterpret_cast<uintptr_t>(GetProcAddress(GetModuleHandleW(L"user32.dll"), function));
  g_late_detour = 0;
  for (const auto* receipt : ctrl.Hooks()->Receipts()) {
    if (receipt->target == target) g_late_detour = receipt->detour;
  }
  CHECK(g_late_detour != 0);
  CHECK(ctrl.Shutdown(2000).ok());
  if (!g_late_detour) return;

  hooks::IatHookConfig cfg;
  cfg.import_dll = "kernel32.dll";
  cfg.import_function = "VirtualProtect";
  cfg.detour = reinterpret_cast<uintptr_t>(&DetourProtect);
  CHECK(g_protect_hook.Install(cfg).ok());
  g_late_calls = 0;
  g_late_call = late_call;
  CHECK(ctrl.Install(Config{}).ok());
  CHECK(g_late_calls == 1);
  CHECK(g_protect_hook.Remove().ok());
  CHECK(ctrl.Shutdown(2000).ok());
}

void TestLateCallDuringLeaseInstall() {
  CheckLateCallDuringInstall<intervention::InputIsolationController,
                             intervention::InputIsolationConfig>(
      intervention::GlobalInputIsolation(), "GetAsyncKeyState",
      [] { reinterpret_cast<decltype(&GetAsyncKeyState)>(g_late_detour)(VK_SHIFT); });
  CheckLateCallDuringInstall<intervention::CursorLeaseController,
                             intervention::CursorLeaseConfig>(
      intervention::GlobalCursorLease(), "SetCursor",
      [] { reinterpret_cast<decltype(&SetCursor)>(g_late_detour)(GetCursor()); });
}

hooks::InlineHook g_earlier_cursor;
bool g_shutdown_next = false;
StatusCode g_shutdown_inside = StatusCode::Ok;

template <typename Result, typename Arg>
Result WINAPI EarlierCursorCall(Arg arg) {
  if (g_shutdown_next) {
    g_shutdown_next = false;
    g_shutdown_inside = intervention::GlobalCursorLease().Shutdown(30).code;
  }
  return g_earlier_cursor.Original<Result(WINAPI*)(Arg)>()(arg);
}

// The lease calls the original cursor functions itself. A Shutdown that comes in the middle of
// such a call has to wait for it, like for a call from outside.
void CheckShutdownInsideOwnCall(const char* function, void* earlier) {
  hooks::InlineHookConfig cfg;
  cfg.name = function;
  const HMODULE user32 = GetModuleHandleW(L"user32.dll");
  cfg.target = reinterpret_cast<uintptr_t>(GetProcAddress(user32, function));
  cfg.detour = reinterpret_cast<uintptr_t>(earlier);
  cfg.foreign_policy = ForeignHookPolicy::ChainOver;
  CHECK(g_earlier_cursor.Install(cfg).ok());
  auto& ctrl = intervention::GlobalCursorLease();
  CHECK(ctrl.Install({}).ok());
  g_shutdown_inside = StatusCode::Ok;
  g_shutdown_next = true;
  ctrl.SyncOnWindowThread(true, nullptr);
  CHECK(g_shutdown_inside == StatusCode::Timeout);
  CHECK(ctrl.Shutdown(2000).ok());
  ctrl.SyncOnWindowThread(false, nullptr);
  CHECK(g_earlier_cursor.Remove().ok());
}

void TestCursorShutdownInsideOwnCall() {
  CheckShutdownInsideOwnCall("ClipCursor",
                             reinterpret_cast<void*>(&EarlierCursorCall<BOOL, const RECT*>));
  CheckShutdownInsideOwnCall("ShowCursor", reinterpret_cast<void*>(&EarlierCursorCall<int, BOOL>));
  CheckShutdownInsideOwnCall("SetCursor",
                             reinterpret_cast<void*>(&EarlierCursorCall<HCURSOR, HCURSOR>));
}

void TestCursorLease() {
  HMODULE u32 = LoadLibraryW(L"user32.dll");
  CHECK(u32 != nullptr);

  auto& ctrl = intervention::GlobalCursorLease();
  intervention::CursorLeaseConfig cfg;
  const Status st = ctrl.Install(cfg);
  CHECK(st.ok());
  CHECK(ctrl.IsInstalled());
  CHECK(!ctrl.IsDemanded());
  CHECK(ctrl.SnapshotStats().hook_count == 4);

  auto tok1 = ctrl.Acquire(201, ScopeKind::Session, "studio_ui");
  CHECK(ctrl.IsDemanded());
  {
    intervention::ScopedCursorLease tok2(202, ScopeKind::Session, "picker");
    CHECK(ctrl.SnapshotStats().active_leases == 2);

    const uint64_t sup_before = ctrl.SnapshotStats().suppressed_calls;
    CHECK(ShowCursor(FALSE) == -1);
    CHECK(ShowCursor(TRUE) == 0);
    (void)SetCursor(nullptr);
    RECT clip{0, 0, 10, 10};
    CHECK(ClipCursor(&clip) == TRUE);
    CHECK(ctrl.SnapshotStats().suppressed_calls >= sup_before + 4);

    CHECK(ctrl.HandleWmSetCursor(nullptr, HTCLIENT, nullptr));
    CHECK(!ctrl.HandleWmSetCursor(nullptr, HTCAPTION, nullptr));

    // Inside ScopedBypass, verify window-thread ShowCursor counter balancing is exact.
    {
      intervention::CursorLeaseController::ScopedBypass bypass;
      const int c0 = ShowCursor(TRUE);
      ShowCursor(FALSE);
      (void)c0;
      ShowCursor(FALSE);
      ShowCursor(FALSE);
      ctrl.SyncOnWindowThread(true, nullptr);
      CHECK(ctrl.SnapshotStats().show_bumps >= 2);
      ctrl.SyncOnWindowThread(false, nullptr);
      CHECK(ctrl.SnapshotStats().show_bumps == 0);
      ShowCursor(TRUE);
      ShowCursor(TRUE);
    }

    CHECK(ctrl.Release(tok1));
    CHECK(ctrl.IsDemanded());
  }
  CHECK(!ctrl.IsDemanded());
  CHECK(ctrl.ToJson().find("\"demanded\":false") != std::string::npos);

  const Status shut = ctrl.Shutdown(2000);
  CHECK(shut.ok());
  CHECK(!ctrl.IsInstalled());
}

}  // namespace

int main() {
  TestDemandLease();
  TestDemandLeaseEdgeOrderAcrossThreads();
  TestObservationLease();
  TestSampleBarrier();
  TestCallScopeAndSafeQueue();
  TestSafeMemoryAndProvenance();
  TestInputIsolationLease();
  TestCursorLease();
  TestLeaseShutdownUnderLaterHook();
  TestLateCallDuringLeaseInstall();
  TestCursorShutdownInsideOwnCall();
  std::printf("test_interventions: %d checks, %d failures\n", g_checks, g_failures);
  return g_failures == 0 ? 0 : 1;
}
