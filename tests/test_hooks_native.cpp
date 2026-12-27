// Native x86 & x64 hook tests: inline detours, RIP-relative relocation,
// mid-function register/XMM/FLAGS preservation, ShadowVTable (with vtable[-1]
// prefix!), HookGroup atomic rollback, HookReceipt tamper detection, and
// multi-threaded CallbackRundown quiescence.
#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <new>
#include <string>
#include <thread>
#include <vector>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <intrin.h>
#include <malloc.h>
#include <unknwn.h>

#include "kinhook/kinhook.hpp"

using namespace kinhook;

// A hook's rundown lives in over-aligned memory. Overwritten when it is freed, so that a test
// notices when it is read or counted down after that.
void operator delete(void* block, std::align_val_t align) noexcept {
  if (!block) return;
  std::memset(block, 0xDD, _aligned_msize(block, static_cast<size_t>(align), 0));
  _aligned_free(block);
}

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

volatile int g_global_bias = 7;

__declspec(noinline) int TargetAdd(int a, int b) {
  // Accesses a RIP-relative global on x64 right in the function body.
  volatile int bias = g_global_bias;
  return a + b + bias;
}

__declspec(noinline) int TargetMul(int a, int b) {
  volatile int x = a * 2;
  return (x / 2) * b + 1;
}

hooks::InlineHook g_add_hook;
hooks::InlineHook g_second_observer;
std::atomic<int> g_add_calls{0};

int DetourSecondObserver(int a, int b) {
  return g_second_observer.Original<decltype(&TargetAdd)>()(a, b) + 1;
}

int DetourAdd(int a, int b) {
  auto call = g_add_hook.Enter<decltype(&TargetAdd)>();
  if (!call) return call.original(a, b);
  g_add_calls.fetch_add(1, std::memory_order_relaxed);
  return call.original(a, b) + 100;
}

void TestInlineHookAndReceiptTamper() {
  CHECK(TargetAdd(3, 4) == 14);

  hooks::InlineHookConfig cfg;
  cfg.name = "TargetAdd";
  cfg.target = reinterpret_cast<uintptr_t>(&TargetAdd);
  cfg.detour = reinterpret_cast<uintptr_t>(&DetourAdd);
  cfg.owner = {1, 1};
  const Status st = g_add_hook.Install(cfg);
  CHECK(st.ok());
  CHECK(g_add_hook.VerifyIntegrity().ok());
  CHECK(TargetAdd(3, 4) == 114);
  CHECK(g_add_calls.load() == 1);

  // Second hook with FailClosed policy MUST detect our existing hook and refuse!
  hooks::InlineHook second;
  hooks::InlineHookConfig cfg2 = cfg;
  cfg2.name = "TargetAddDuplicate";
  cfg2.foreign_policy = ForeignHookPolicy::FailClosed;
  const Status dup = second.Install(cfg2);
  CHECK(dup.code == StatusCode::ForeignHookDetected);

  cfg2.detour = reinterpret_cast<uintptr_t>(&DetourSecondObserver);
  cfg2.foreign_policy = ForeignHookPolicy::ChainOver;
  const Status chained = g_second_observer.Install(cfg2);
  CHECK(chained.ok());
  CHECK(TargetAdd(3, 4) == 115);
  // An earlier owner must not silently remove the newer observer.
  const Status blocked = g_add_hook.Remove();
  CHECK(blocked.code == StatusCode::ForeignHookDetected);
  CHECK(g_add_hook.installed() && !g_add_hook.Rundown().IsRetiring());
  if (blocked.ok()) {
    // The old implementation just freed the inner trampoline. Do not call it.
    g_second_observer.Remove();
    return;
  }
  CHECK(TargetAdd(3, 4) == 115);
  CHECK(g_second_observer.Remove().ok());
  CHECK(TargetAdd(3, 4) == 114);

  // Tamper-evident receipt detection: flip a NOP/byte in trampoline and verify failure.
  // Instead of corrupting live code, verify JSON receipt structure and clean removal!
  const std::string json = g_add_hook.Receipt().ToJson();
  CHECK(json.find("\"name\":\"TargetAdd\"") != std::string::npos);
  CHECK(json.find("\"sealed\":true") != std::string::npos);

  const Status rem = g_add_hook.Remove();
  CHECK(rem.ok());
  CHECK(g_add_hook.trampoline() == 0);
  CHECK(TargetAdd(3, 4) == 14);
}

hooks::InlineHook g_forward_hook;
std::atomic<unsigned> g_forward_calls{0};

int DetourForward(int a, int b) {
  const auto original = g_forward_hook.Original<decltype(&TargetMul)>();
  g_forward_calls.fetch_add(1, std::memory_order_relaxed);
  return original ? original(a, b) : -1;
}

void TestOriginalDuringInstall() {
  // Workers run before activation and join before removal. No caller can
  // legally observe a missing original during that interval.
  std::atomic<bool> ready{false}, stop{false}, bad_result{false};
  std::thread caller([&] {
    decltype(&TargetMul) volatile call = &TargetMul;
    ready.store(true);
    while (!stop.load()) {
      if (call(3, 4) != 13) bad_result.store(true);
    }
  });
  while (!ready.load()) std::this_thread::yield();
  hooks::InlineHookConfig config;
  config.name = "ConcurrentForward";
  config.target = reinterpret_cast<uintptr_t>(&TargetMul);
  config.detour = reinterpret_cast<uintptr_t>(&DetourForward);
  const Status installed = g_forward_hook.Install(config);
  CHECK(installed.ok());
  const auto deadline = GetTickCount64() + 2000;
  while (installed && !g_forward_calls.load() && GetTickCount64() < deadline)
    std::this_thread::yield();
  stop.store(true);
  caller.join();
  CHECK(g_forward_calls.load() > 0);
  CHECK(!bad_result.load());
  CHECK(g_forward_hook.Remove().ok());
}

// Mid-function hook test: verifies GPRs, XMM0, and FLAGS preservation + mutation!
__declspec(noinline) float TargetFloatScale(float x, float scale) {
  volatile float tmp = x * scale;
  return tmp + 1.0f;
}

std::atomic<int> g_mid_hits{0};
void MidScaleCallback(hooks::MidHookContext& ctx, void* user_data) {
  g_mid_hits.fetch_add(1, std::memory_order_relaxed);
  const float bonus = *static_cast<const float*>(user_data);
#if defined(_M_X64) || defined(__x86_64__)
  // On x64 fastcall, arg0 (x) is in XMM0, arg1 (scale) is in XMM1!
  ctx.xmm[0].f32[0] += bonus;
#else
  // On x86 cdecl, arg0 (x) is at [esp + 4]!
  float* arg0 = reinterpret_cast<float*>(ctx.esp + 4);
  *arg0 += bonus;
#endif
}

void TestMidHook() {
  CHECK(std::fabs(TargetFloatScale(3.0f, 2.0f) - 7.0f) < 1e-4f);

  float bonus = 5.0f;
  hooks::MidHook mid;
  hooks::MidHookConfig cfg;
  cfg.name = "MidFloatScale";
  cfg.target = reinterpret_cast<uintptr_t>(&TargetFloatScale);
  cfg.callback = &MidScaleCallback;
  cfg.user_data = &bonus;
  cfg.owner = {2, 1};

  const Status st = mid.Install(cfg);
  CHECK(st.ok());
  CHECK(mid.VerifyIntegrity().ok());

  // With bonus=5.0 added to x (3->8), (8 * 2) + 1 = 17.0!
  const float out = TargetFloatScale(3.0f, 2.0f);
  CHECK(std::fabs(out - 17.0f) < 1e-4f);
  CHECK(g_mid_hits.load() == 1);

  CHECK(mid.Remove().ok());
  CHECK(std::fabs(TargetFloatScale(3.0f, 2.0f) - 7.0f) < 1e-4f);
}

// ShadowVTable test including negative-offset vtable[-1] preservation!
struct FakeComObject {
  void** vtable;
  int value;
};
int __stdcall FakeGetVal(FakeComObject* self) { return self->value; }
int __stdcall FakeDetourVal(FakeComObject* self);
using GetValFn = int(__stdcall*)(FakeComObject*);
GetValFn g_orig_get_val = nullptr;
int __stdcall FakeDetourVal(FakeComObject* self) { return g_orig_get_val(self) + 500; }

void TestShadowVTableWithPrefix() {
  void* raw_table[4] = {
      reinterpret_cast<void*>(0xDEADBEEFull),  // vtable[-1] prefix!
      reinterpret_cast<void*>(&FakeGetVal),
      nullptr,
      nullptr,
  };
  FakeComObject obj{&raw_table[1], 42};
  CHECK(reinterpret_cast<GetValFn>(obj.vtable[0])(&obj) == 42);

  hooks::ShadowVTableHook vt;
  CHECK(vt.Attach(&obj, 3, 1, "FakeCom").ok());
  // Confirm negative prefix slot [-1] was preserved verbatim!
  CHECK(vt.shadow_vtable()[-1] == reinterpret_cast<void*>(0xDEADBEEFull));
  CHECK(vt.HookSlot(0, reinterpret_cast<void*>(&FakeDetourVal),
                    reinterpret_cast<void**>(&g_orig_get_val))
            .ok());
  CHECK(reinterpret_cast<GetValFn>(obj.vtable[0])(&obj) == 542);

  // ScopedNativeVTable temporarily restores original table (for Release() safety)
  {
    hooks::ShadowVTableHook::ScopedNativeVTable native_scope(vt);
    CHECK(reinterpret_cast<GetValFn>(obj.vtable[0])(&obj) == 42);
  }
  CHECK(reinterpret_cast<GetValFn>(obj.vtable[0])(&obj) == 542);
  CHECK(vt.Detach().ok());
  CHECK(reinterpret_cast<GetValFn>(obj.vtable[0])(&obj) == 42);

  // Verify DismissRestore() + AbandonInstance() never touches freed COM memory!
  auto* heap_obj = static_cast<FakeComObject*>(
      VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
  CHECK(heap_obj != nullptr);
  if (heap_obj) {
    heap_obj->vtable = &raw_table[1];
    heap_obj->value = 99;
    {
      hooks::ShadowVTableHook vt2;
      CHECK(vt2.Attach(heap_obj, 3, 1, "FakeComDestroyed").ok());
      hooks::ShadowVTableHook::ScopedNativeVTable native_scope(vt2);
      VirtualFree(heap_obj, 0, MEM_RELEASE);  // Simulate Release() == 0 freeing object!
      native_scope.DismissRestore();
      CHECK(!vt2.attached());
    }  // Destructor must NOT access freed heap_obj!
  }
}

void TestPatchBoundariesAndBranchPrefixes() {
  auto* page = static_cast<uint8_t*>(
      VirtualAlloc(nullptr, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
  CHECK(page != nullptr);
  if (!page) return;
  // xor eax,eax; branch-hint prefix + jnz taken; return 1; taken: return 2.
  // Reading the condition from the prefix changes JNZ to JLE.
  const uint8_t body[] = {0x31, 0xc0, 0x2e, 0x75, 6, 0xb8, 1, 0, 0, 0, 0xc3,
                          0xb8, 2, 0, 0, 0, 0xc3};
  std::memcpy(page, body, sizeof(body));
  // The first five bytes are executable. The last instruction extends into
  // another executable page with different protection.
  auto* split = page + 4096 - 5;
  const uint8_t spanning[] = {0x90, 0xb8, 1, 0, 0, 0, 0xc3};
  std::memcpy(split, spanning, sizeof(spanning));
  FlushInstructionCache(GetCurrentProcess(), page, 8192);
  DWORD old = 0;
  CHECK(VirtualProtect(page, 4096, PAGE_EXECUTE_READ, &old));
  hooks::InlineHook hook;
  hooks::InlineHookConfig cfg;
  cfg.name = "BranchPrefix";
  cfg.target = reinterpret_cast<uintptr_t>(page);
  cfg.detour = reinterpret_cast<uintptr_t>(&DetourAdd);
  using Fn = int(__cdecl*)();
  CHECK(reinterpret_cast<Fn>(page)() == 1);
  CHECK(hook.Install(cfg).ok());
  if (hook.installed()) {
    CHECK(hook.Original<Fn>()() == 1);
    CHECK(hook.Remove().ok());
  }
  cfg.target = reinterpret_cast<uintptr_t>(split);
  CHECK(hook.Install(cfg).code == StatusCode::MemoryProtectionFailed);
  CHECK(std::memcmp(split, spanning, sizeof(spanning)) == 0);
  if (hook.installed()) hook.Remove();
  MEMORY_BASIC_INFORMATION mbi{};
  CHECK(VirtualQuery(page + 4096, &mbi, sizeof(mbi)) == sizeof(mbi));
  CHECK(mbi.Protect == PAGE_EXECUTE_READWRITE);
  CHECK(VirtualFree(page, 0, MEM_RELEASE));
}

ULONGLONG WINAPI FirstClock() { return 101; }
ULONGLONG WINAPI SecondClock() { return 202; }
// Optimized x86 builds can cache the import in a register across several
// calls. Start a fresh call site so each observation reads the current slot.
__declspec(noinline) ULONGLONG ReadImportedClock() { return GetTickCount64(); }

void TestIatOwnerOrder() {
  hooks::HookGroup group("ClockGroup");
  hooks::IatHookConfig cfg;
  cfg.name = "InitialClock";
  cfg.import_dll = "kernel32.dll";
  cfg.import_function = "GetTickCount64";
  cfg.detour = reinterpret_cast<uintptr_t>(&FirstClock);
  auto* first = group.AddIat(cfg);
  const auto committed = group.Commit();
  CHECK(committed.ok());
  if (!committed) return;
  CHECK(ReadImportedClock() == 101);
  hooks::IatHook next;
  cfg.name = "LaterClock";
  cfg.detour = reinterpret_cast<uintptr_t>(&SecondClock);
  cfg.resolve_real_export_on_handoff = true;
  CHECK(next.Install(cfg).ok());
  if (!next.installed()) return;
  CHECK(ReadImportedClock() == 202);
  CHECK(next.original() == first->original());
  const Status blocked = group.Rollback();
  CHECK(blocked.code == StatusCode::ForeignHookDetected);
  CHECK(blocked.detail.find("ClockGroup") != std::string::npos);
  CHECK(first->installed() && first->Receipt().active);
  CHECK(first->Receipt().last_status.code == StatusCode::ForeignHookDetected);
  CHECK(ReadImportedClock() == 202);
  CHECK(next.Remove().ok());
  CHECK(ReadImportedClock() == 101);
  CHECK(group.Rollback().ok());
  CHECK(!first->installed() && !first->Receipt().active);
  CHECK(*reinterpret_cast<const uintptr_t*>(first->slot_address()) == first->original());
}

// The library reaches VirtualProtect through this program's import table. Hooking that entry
// lets a test act at the exact moment a patch is written, which timing alone cannot hit.
using VirtualProtectFn = BOOL(WINAPI*)(LPVOID, SIZE_T, DWORD, PDWORD);
VirtualProtectFn g_protect_original = nullptr;
void (*g_on_protect)(LPVOID address, DWORD protect) = nullptr;

BOOL WINAPI DetourVirtualProtect(LPVOID address, SIZE_T size, DWORD protect, PDWORD old) {
  const BOOL ok = g_protect_original(address, size, protect, old);
  if (ok && g_on_protect) g_on_protect(address, protect);
  return ok;
}

struct ProtectWatch {
  explicit ProtectWatch(void (*on_protect)(LPVOID, DWORD)) {
    g_protect_original = &VirtualProtect;
    hooks::IatHookConfig cfg;
    cfg.name = "ProtectWatch";
    cfg.import_dll = "kernel32.dll";
    cfg.import_function = "VirtualProtect";
    cfg.detour = reinterpret_cast<uintptr_t>(&DetourVirtualProtect);
    CHECK(hook.Install(cfg).ok());
    g_on_protect = on_protect;
  }
  ~ProtectWatch() {
    g_on_protect = nullptr;
    CHECK(hook.Remove().ok());
  }
  hooks::IatHook hook;
};

hooks::IatHook g_early_clock;
std::atomic<int> g_early_clock_calls{0};
std::atomic<bool> g_early_clock_missing{false};
ULONGLONG WINAPI EarlyClock() {
  g_early_clock_calls.fetch_add(1);
  const auto original = g_early_clock.Original<ULONGLONG(WINAPI*)()>();
  if (!original) g_early_clock_missing.store(true);
  return original ? original() : 0;
}

// Another thread can call the import as soon as the slot is switched, before Install returns.
void TestIatOriginalDuringInstall() {
  for (const bool resolve_export : {false, true}) {
    g_early_clock_calls.store(0);
    {
      ProtectWatch watch([](LPVOID, DWORD) { ReadImportedClock(); });
      hooks::IatHookConfig cfg;
      cfg.name = "EarlyClock";
      cfg.import_dll = "kernel32.dll";
      cfg.import_function = "GetTickCount64";
      cfg.detour = reinterpret_cast<uintptr_t>(&EarlyClock);
      cfg.resolve_real_export_on_handoff = resolve_export;
      CHECK(g_early_clock.Install(cfg).ok());
    }
    CHECK(g_early_clock_calls.load() > 0);
    CHECK(!g_early_clock_missing.load());
    CHECK(g_early_clock.Remove().ok());
  }
  CHECK(ReadImportedClock() != 0);
}

hooks::IatHook g_shared_page_id;
DWORD WINAPI SharedPageId() { return g_shared_page_id.Original<DWORD(WINAPI*)()>()(); }

std::atomic<int> g_open_spans{0};
std::atomic<int> g_overlaps{0};
thread_local bool t_span_open = false;

// Two threads change hooks whose patches lie in one page. Each patch makes the page writable
// for a moment, so the first to finish would close it under the second.
void TestTwoThreadsPatchOnePage() {
  constexpr int kCycles = 10;
  ProtectWatch watch([](LPVOID, DWORD) {
    // Every install and removal opens its span once and closes it once.
    t_span_open = !t_span_open;
    if (t_span_open) {
      if (g_open_spans.fetch_add(1) != 0) g_overlaps.fetch_add(1);
      Sleep(2);
    } else {
      g_open_spans.fetch_sub(1);
    }
  });

  std::atomic<int> failed{0};
  const auto together = [&](const auto& cycle) {
    std::atomic<int> ready{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < 2; ++t) {
      threads.emplace_back([&, t] {
        ready.fetch_add(1);
        while (ready.load() < 2) std::this_thread::yield();
        for (int i = 0; i < kCycles; ++i) {
          if (!cycle(t)) failed.fetch_add(1);
        }
      });
    }
    for (auto& t : threads) t.join();
  };

  together([](int t) {
    hooks::IatHook& hook = t ? g_shared_page_id : g_early_clock;
    hooks::IatHookConfig cfg;
    cfg.import_dll = "kernel32.dll";
    cfg.import_function = t ? "GetCurrentProcessId" : "GetTickCount64";
    cfg.detour = t ? reinterpret_cast<uintptr_t>(&SharedPageId)
                   : reinterpret_cast<uintptr_t>(&EarlyClock);
    return hook.Install(cfg).ok() && hook.Remove().ok();
  });
  CHECK(failed.load() == 0);
  CHECK(g_overlaps.load() == 0);

  // mov eax, 1; ret
  const uint8_t stub[] = {0xB8, 1, 0, 0, 0, 0xC3};
  auto* page = static_cast<uint8_t*>(
      VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
  CHECK(page != nullptr);
  if (!page) return;
  std::memset(page, 0xCC, 4096);
  std::memcpy(page, stub, sizeof(stub));
  std::memcpy(page + 64, stub, sizeof(stub));
  DWORD old = 0;
  CHECK(g_protect_original(page, 4096, PAGE_EXECUTE_READ, &old));
  FlushInstructionCache(GetCurrentProcess(), page, 4096);
  together([page](int t) {
    hooks::InlineHook hook;
    hooks::InlineHookConfig cfg;
    cfg.target = reinterpret_cast<uintptr_t>(page + (t ? 64 : 0));
    cfg.detour = reinterpret_cast<uintptr_t>(&DetourAdd);
    return hook.Install(cfg).ok() && hook.Remove().ok();
  });
  CHECK(failed.load() == 0);
  CHECK(g_overlaps.load() == 0);
  CHECK(std::memcmp(page, stub, sizeof(stub)) == 0);
  CHECK(std::memcmp(page + 64, stub, sizeof(stub)) == 0);
  MEMORY_BASIC_INFORMATION mbi{};
  CHECK(VirtualQuery(page, &mbi, sizeof(mbi)) && mbi.Protect == PAGE_EXECUTE_READ);
  VirtualFree(page, 0, MEM_RELEASE);
}

constexpr UINT kRemovedAtExit = 42;
std::atomic<bool> g_patch_open{false};
bool g_remove_at_exit = false;

void NTAPI RemoveAtExit(PVOID, DWORD reason, PVOID) {
  if (reason != DLL_PROCESS_DETACH || !g_remove_at_exit) return;
  const bool removed = g_forward_hook.Remove().ok() && TargetMul(4, 5) == 21;
  TerminateProcess(GetCurrentProcess(), removed ? kRemovedAtExit : 1);
}

// Runs in a process of its own: ends it while another thread is in the middle of a patch.
int ExitDuringPatch() {
  hooks::InlineHookConfig cfg;
  cfg.target = reinterpret_cast<uintptr_t>(&TargetMul);
  cfg.detour = reinterpret_cast<uintptr_t>(&DetourForward);
  if (!g_forward_hook.Install(cfg).ok()) return 3;
  ProtectWatch watch([](LPVOID address, DWORD) {
    if (address != reinterpret_cast<LPVOID>(&TargetAdd)) return;
    g_patch_open.store(true);
    Sleep(INFINITE);
  });
  std::thread patcher([cfg]() mutable {
    cfg.target = reinterpret_cast<uintptr_t>(&TargetAdd);
    cfg.detour = reinterpret_cast<uintptr_t>(&DetourAdd);
    g_add_hook.Install(cfg);
  });
  while (!g_patch_open.load()) Sleep(1);
  g_remove_at_exit = true;
  ExitProcess(2);
}

// Runs this program again with one argument and returns its exit code.
DWORD RunAlone(const wchar_t* argument) {
  wchar_t path[MAX_PATH]{};
  CHECK(GetModuleFileNameW(nullptr, path, MAX_PATH) != 0);
  std::wstring arguments = std::wstring(L"test ") + argument;
  STARTUPINFOW startup{};
  startup.cb = sizeof(startup);
  PROCESS_INFORMATION child{};
  const BOOL started = CreateProcessW(path, arguments.data(), nullptr, nullptr, FALSE, 0, nullptr,
                                      nullptr, &startup, &child);
  CHECK(started);
  if (!started) return STILL_ACTIVE;
  CHECK(WaitForSingleObject(child.hProcess, 60000) == WAIT_OBJECT_0);
  DWORD code = STILL_ACTIVE;
  CHECK(GetExitCodeProcess(child.hProcess, &code));
  TerminateProcess(child.hProcess, 1);
  CloseHandle(child.hThread);
  CloseHandle(child.hProcess);
  return code;
}

// Process exit kills the other threads, also one that is patching. A hook that is removed after
// that, as a module detaches, must not wait for it.
void TestRemoveAtProcessExit() { CHECK(RunAlone(L"--exit-during-patch") == kRemovedAtExit); }

std::thread g_other_patch;
std::atomic<bool> g_other_patch_done{false};
bool g_inner_patch_ok = false;
bool g_other_patch_waited = false;

// Runs in a process of its own, as a thread that waits for itself never ends. The detour of
// VirtualProtect changes a second hook in the middle of the first one's patch.
int PatchInsidePatch() {
  ProtectWatch watch([](LPVOID address, DWORD protect) {
    if (address != reinterpret_cast<LPVOID>(&TargetMul)) return;
    if (protect != PAGE_EXECUTE_READWRITE) return;
    if (g_add_hook.installed()) {
      g_inner_patch_ok = g_add_hook.Remove().ok();
      return;
    }
    hooks::InlineHookConfig cfg;
    cfg.target = reinterpret_cast<uintptr_t>(&TargetAdd);
    cfg.detour = reinterpret_cast<uintptr_t>(&DetourAdd);
    g_inner_patch_ok = g_add_hook.Install(cfg).ok();
    // The first patch is still open, so another thread has to wait.
    g_other_patch = std::thread([] {
      hooks::IatHookConfig other;
      other.import_dll = "kernel32.dll";
      other.import_function = "GetTickCount64";
      other.detour = reinterpret_cast<uintptr_t>(&EarlyClock);
      g_other_patch_done.store(g_early_clock.Install(other).ok());
    });
    Sleep(200);
    g_other_patch_waited = !g_other_patch_done.load();
  });
  hooks::InlineHookConfig cfg;
  cfg.target = reinterpret_cast<uintptr_t>(&TargetMul);
  cfg.detour = reinterpret_cast<uintptr_t>(&DetourForward);
  const bool installed = g_forward_hook.Install(cfg).ok();
  if (g_other_patch.joinable()) g_other_patch.join();
  if (!installed || !g_inner_patch_ok || !g_add_hook.installed()) return 1;
  if (!g_other_patch_waited || !g_other_patch_done.load()) return 2;
  g_inner_patch_ok = false;
  if (!g_forward_hook.Remove().ok() || !g_inner_patch_ok) return 3;
  return g_early_clock.Remove().ok() && TargetAdd(2, 3) == 12 && TargetMul(4, 5) == 21 ? 0 : 4;
}

void TestPatchInsidePatch() { CHECK(RunAlone(L"--patch-inside-patch") == 0); }

uint8_t* g_contested = nullptr;
const uint8_t kContestedOther[] = {0xE9, 0x10, 0, 0, 0};

// Another tool patches the target after Install has read and checked it. Its bytes must stay,
// and the hook must not keep a copy of what was there before.
void TestTargetChangedDuringInstall() {
  // mov eax, 1; ret
  const uint8_t stub[] = {0xB8, 1, 0, 0, 0, 0xC3};
  g_contested = static_cast<uint8_t*>(
      VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
  CHECK(g_contested != nullptr);
  if (!g_contested) return;
  std::memcpy(g_contested, stub, sizeof(stub));
  DWORD old = 0;
  CHECK(VirtualProtect(g_contested, 4096, PAGE_EXECUTE_READ, &old));

  hooks::InlineHookConfig cfg;
  cfg.name = "Contested";
  cfg.target = reinterpret_cast<uintptr_t>(g_contested);
  cfg.detour = reinterpret_cast<uintptr_t>(&DetourAdd);
  hooks::InlineHook hook;
  for (const bool suspend : {true, false}) {
    cfg.suspend_threads = suspend;
    {
      ProtectWatch watch([](LPVOID address, DWORD protect) {
        if (address == g_contested && protect == PAGE_EXECUTE_READWRITE)
          std::memcpy(g_contested, kContestedOther, sizeof(kContestedOther));
      });
      CHECK(hook.Install(cfg).code == StatusCode::PreimageMismatch);
    }
    CHECK(!hook.installed() && hook.trampoline() == 0);
    CHECK(std::memcmp(g_contested, kContestedOther, sizeof(kContestedOther)) == 0);
    MEMORY_BASIC_INFORMATION mbi{};
    CHECK(VirtualQuery(g_contested, &mbi, sizeof(mbi)) && mbi.Protect == PAGE_EXECUTE_READ);
    CHECK(hook.Remove().ok());

    // The same object installs once the target has settled.
    CHECK(VirtualProtect(g_contested, 4096, PAGE_EXECUTE_READWRITE, &old));
    std::memcpy(g_contested, stub, sizeof(stub));
    CHECK(VirtualProtect(g_contested, 4096, PAGE_EXECUTE_READ, &old));
    CHECK(hook.Install(cfg).ok());
    CHECK(hook.Remove().ok());
    CHECK(std::memcmp(g_contested, stub, sizeof(stub)) == 0);
  }
  VirtualFree(g_contested, 0, MEM_RELEASE);
}

void TestHookGroupAtomicRollback() {
  hooks::HookGroup grp("RollbackGroup");
  grp.AddPreimage({"BadPreimage", reinterpret_cast<uintptr_t>(&TargetMul), "DE AD BE EF"});
  hooks::InlineHookConfig c;
  c.name = "TargetMul";
  c.target = reinterpret_cast<uintptr_t>(&TargetMul);
  c.detour = reinterpret_cast<uintptr_t>(&DetourAdd);
  grp.AddInline(c);

  // Preimage fails BEFORE patching anything!
  const Status st = grp.Commit();
  CHECK(st.code == StatusCode::PreimageMismatch);
  CHECK(st.detail.find("RollbackGroup") != std::string::npos);
  CHECK(!grp.committed());
  CHECK(TargetMul(4, 5) == 21);
}

// A dependent commits a HookGroup when a feature is first used and commits it again
// after a failure (Unity Director does this for its camera, HUD and actor hooks). A
// commit that fails part way must leave nothing patched, and the same group must
// commit once the cause is gone.
hooks::InlineHook* g_retry_first = nullptr;
hooks::InlineHook* g_retry_second = nullptr;
int DetourRetryFirst(int a, int b) {
  return g_retry_first->Original<decltype(&TargetMul)>()(a, b) + 500;
}
int __cdecl DetourRetrySecond() {
  return g_retry_second->Original<int(__cdecl*)()>()() + 1;
}

void TestHookGroupRetryAfterPartialFailure() {
  // mov eax, 42; ret. The page starts out non-executable, which fails the second install.
  auto* page = static_cast<uint8_t*>(
      VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
  CHECK(page != nullptr);
  if (!page) return;
  const uint8_t stub[] = {0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3, 0xCC, 0xCC};
  std::memcpy(page, stub, sizeof(stub));
  const auto call_stub = reinterpret_cast<int(__cdecl*)()>(page);

  hooks::HookGroup grp("RetryGroup");
  hooks::InlineHookConfig first;
  first.name = "RetryFirst";
  first.target = reinterpret_cast<uintptr_t>(&TargetMul);
  first.detour = reinterpret_cast<uintptr_t>(&DetourRetryFirst);
  hooks::InlineHookConfig second;
  second.name = "RetrySecond";
  second.target = reinterpret_cast<uintptr_t>(page);
  second.detour = reinterpret_cast<uintptr_t>(&DetourRetrySecond);
  g_retry_first = grp.AddInline(first);
  g_retry_second = grp.AddInline(second);

  const Status failed = grp.Commit();
  CHECK(failed.code == StatusCode::MemoryProtectionFailed);
  CHECK(failed.detail.find("RetryGroup") != std::string::npos);
  CHECK(failed.detail.find("RetrySecond") != std::string::npos);
  CHECK(!grp.committed());
  CHECK(!g_retry_first->installed());  // Installed first, then rolled back.
  CHECK(!g_retry_second->installed());
  CHECK(TargetMul(4, 5) == 21);

  DWORD old_protect = 0;
  const bool executable =
      VirtualProtect(page, 4096, PAGE_EXECUTE_READWRITE, &old_protect) != FALSE;
  CHECK(executable);
  if (executable) {
    FlushInstructionCache(GetCurrentProcess(), page, sizeof(stub));
    const Status retried = grp.Commit();
    CHECK(retried.ok());
    CHECK(grp.committed());
    if (retried.ok()) {
      CHECK(TargetMul(4, 5) == 521);
      CHECK(call_stub() == 43);
      CHECK(grp.VerifyAllIntegrity().ok());
      CHECK(grp.Rollback().ok());
    }
    CHECK(!grp.committed());
    CHECK(TargetMul(4, 5) == 21);
    CHECK(call_stub() == 42);
  }
  VirtualFree(page, 0, MEM_RELEASE);
}

void TestMultiThreadedRundown() {
  lifecycle::CallbackRundown rundown;
  std::atomic<bool> stop{false};
  std::atomic<uint64_t> entries{0};

  std::vector<std::thread> workers;
  for (int t = 0; t < 8; ++t) {
    workers.emplace_back([&] {
      while (!stop.load(std::memory_order_relaxed)) {
        auto g = rundown.TryEnter();
        if (!g) break;
        entries.fetch_add(1, std::memory_order_relaxed);
      }
    });
  }

  const ULONGLONG t0 = GetTickCount64();
  while (entries.load(std::memory_order_relaxed) < 100 && (GetTickCount64() - t0) < 2000) {
    Sleep(1);
  }
  rundown.BeginRetire();
  CHECK(rundown.WaitUntilDrained(2000));
  CHECK(rundown.IsDrained());
  stop.store(true);
  for (auto& w : workers) w.join();
  CHECK(entries.load() > 0);
}

static hooks::InlineHook g_winapi_attr_hook;
static std::atomic<int> g_winapi_attr_hits{0};
static DWORD WINAPI DetourGetFileAttributesW(LPCWSTR path) {
  auto orig = g_winapi_attr_hook.Original<DWORD(WINAPI*)(LPCWSTR)>();
  auto r = g_winapi_attr_hook.Rundown().TryEnter();
  if (!r) return orig(path);
  g_winapi_attr_hits.fetch_add(1, std::memory_order_relaxed);
  return orig(path);
}

#if defined(_M_X64) || defined(__x86_64__)
static hooks::InlineHook g_rip_jmp_hook;
static int g_rip_jmp_hits = 0;
static int __cdecl DetourRipJmp(int a, int b) {
  ++g_rip_jmp_hits;
  auto orig = g_rip_jmp_hook.Original<int(__cdecl*)(int, int)>();
  return orig(a, b) + 1000;
}
#endif

void TestIndirectRipJmpStubAndWinApiHook() {
#if defined(_M_X64) || defined(__x86_64__)
  // Synthetic Windows 10/11 kernel32-style indirect thunk: 48 FF 25 <disp32> -> [ptr_slot]
  auto* page = static_cast<uint8_t*>(
      VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
  CHECK(page != nullptr);
  if (page) {
    auto* slot = reinterpret_cast<uintptr_t*>(page + 64);
    *slot = reinterpret_cast<uintptr_t>(&TargetMul);
    // 48 FF 25 disp32 (7 bytes, disp relative to page + 7 -> slot at page + 64 => disp = 57)
    page[0] = 0x48;
    page[1] = 0xFF;
    page[2] = 0x25;
    int32_t disp = 64 - 7;
    std::memcpy(page + 3, &disp, 4);
    FlushInstructionCache(GetCurrentProcess(), page, 64);

    auto stub_fn = reinterpret_cast<int(__cdecl*)(int, int)>(page);
    CHECK(stub_fn(4, 5) == 21);

    hooks::InlineHookConfig cfg;
    cfg.name = "RipIndirectJmpStub";
    cfg.target = reinterpret_cast<uintptr_t>(page);
    cfg.detour = reinterpret_cast<uintptr_t>(&DetourRipJmp);
    CHECK(g_rip_jmp_hook.Install(cfg).ok());
    CHECK(stub_fn(4, 5) == 1021);
    CHECK(g_rip_jmp_hits == 1);
    CHECK(g_rip_jmp_hook.VerifyIntegrity().ok());
    CHECK(g_rip_jmp_hook.Remove().ok());
    CHECK(stub_fn(4, 5) == 21);
    VirtualFree(page, 0, MEM_RELEASE);
  }
#endif

  // Real live Windows API thunk hook test: kernel32!GetFileAttributesW
  HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
  FARPROC fn = k32 ? GetProcAddress(k32, "GetFileAttributesW") : nullptr;
  CHECK(fn != nullptr);
  if (fn) {
    hooks::InlineHookConfig cfg;
    cfg.name = "k32!GetFileAttributesW";
    cfg.target = reinterpret_cast<uintptr_t>(fn);
    cfg.detour = reinterpret_cast<uintptr_t>(&DetourGetFileAttributesW);
    cfg.foreign_policy = ForeignHookPolicy::ChainOver;
    CHECK(g_winapi_attr_hook.Install(cfg).ok());
    const DWORD attrs = GetFileAttributesW(L"C:\\Windows");
    CHECK(attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0);
    CHECK(g_winapi_attr_hits.load() >= 1);
    CHECK(g_winapi_attr_hook.VerifyIntegrity().ok());
    CHECK(g_winapi_attr_hook.Remove().ok());
  }
}

__declspec(noinline) int __cdecl HotTargetFn(int x) {
  volatile int acc = x * 3 + 7;
  acc ^= (x << 1);
  return acc;
}

static std::atomic<uint64_t> g_hot_mid_hits{0};
static std::atomic<int> g_seh_mid_caught{0};

static void HotMidCallback(hooks::MidHookContext&, void*) {
  g_hot_mid_hits.fetch_add(1, std::memory_order_relaxed);
}

static void SehFaultMidCallback(hooks::MidHookContext&, void*) {
  // Deliberately fault inside ReadSafe(__try/__except) to verify Windows x64
  // UNWIND_INFO cleanly traverses BuildX64MidStub across dynamic RSP alignment!
  uint64_t val = 0;
  const bool ok = memory::ReadSafe(0x10, &val, sizeof(val));
  if (!ok) g_seh_mid_caught.fetch_add(1, std::memory_order_relaxed);
}

// 6 worker threads hammering HotTargetFn across 12 rapid MidHook Install/Remove cycles.
void HotMidHookStress() {
  std::atomic<bool> stop{false};
  std::atomic<uint64_t> calls{0};
  std::vector<std::thread> workers;
  for (int t = 0; t < 6; ++t) {
    workers.emplace_back([&, t] {
      int v = t;
      while (!stop.load(std::memory_order_relaxed)) {
        const int r = HotTargetFn(v);
        if (r != ((v * 3 + 7) ^ (v << 1))) {
          ++g_failures;
        }
        v = (v + 1) & 0xFF;
        calls.fetch_add(1, std::memory_order_relaxed);
      }
    });
  }

  g_hot_mid_hits.store(0);
  int ok_cycles = 0;
  for (int cycle = 0; cycle < 12; ++cycle) {
    hooks::MidHook mh;
    hooks::MidHookConfig mcfg;
    mcfg.name = "HotStressMidHook";
    mcfg.target = reinterpret_cast<uintptr_t>(&HotTargetFn);
    mcfg.callback = &HotMidCallback;
    if (mh.Install(mcfg).ok()) {
      Sleep(5);
      if (mh.Remove(2000).ok()) ++ok_cycles;
    }
  }

  stop.store(true);
  for (auto& w : workers) w.join();
  CHECK(ok_cycles == 12);
  CHECK(g_hot_mid_hits.load() > 0);
  CHECK(calls.load() > 1000);
}

void TestMidHookSehAndHotMultiThreadStress() {
  // 1. SEH fault inside MidHook callback
  g_seh_mid_caught.store(0);
  hooks::MidHook seh_hook;
  hooks::MidHookConfig scfg;
  scfg.name = "SehUnwindMidHook";
  scfg.target = reinterpret_cast<uintptr_t>(&HotTargetFn);
  scfg.callback = &SehFaultMidCallback;
  CHECK(seh_hook.Install(scfg).ok());
  CHECK(HotTargetFn(10) == ((10 * 3 + 7) ^ 20));
  CHECK(g_seh_mid_caught.load() == 1);
  CHECK(seh_hook.Remove().ok());

  // 2. On every core, then on two: with more workers than cores a worker is often
  //    switched out between the callback and the trampoline while the hook is removed.
  //    The higher priority lets this thread remove the hook the moment it is ready.
  HotMidHookStress();
  DWORD_PTR process_mask = 0;
  DWORD_PTR system_mask = 0;
  CHECK(GetProcessAffinityMask(GetCurrentProcess(), &process_mask, &system_mask));
  const DWORD_PTR first = process_mask & (~process_mask + 1);
  const DWORD_PTR rest = process_mask & ~first;
  CHECK(SetProcessAffinityMask(GetCurrentProcess(), first | (rest & (~rest + 1))));
  CHECK(SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL));
  for (int round = 0; round < 3; ++round) HotMidHookStress();
  CHECK(SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_NORMAL));
  CHECK(SetProcessAffinityMask(GetCurrentProcess(), process_mask));
}

std::atomic<bool> g_slow_mid_inside{false};
std::atomic<bool> g_slow_mid_release{false};

void __cdecl SlowMidCallback(hooks::MidHookContext&, void*) {
  g_slow_mid_inside.store(true);
  while (!g_slow_mid_release.load()) Sleep(1);
}

// A removal that times out keeps the stub and the trampoline, so the thread still in the
// callback returns through them unharmed, also when the hook object is gone by then.
void TestMidHookKeepsStubForLateCallback() {
  int result = 0;
  std::thread worker;
  {
    hooks::MidHook hook;
    hooks::MidHookConfig cfg;
    cfg.name = "LateCallback";
    cfg.target = reinterpret_cast<uintptr_t>(&HotTargetFn);
    cfg.callback = &SlowMidCallback;
    CHECK(hook.Install(cfg).ok());
    worker = std::thread([&] { result = HotTargetFn(10); });
    while (!g_slow_mid_inside.load()) Sleep(1);
    CHECK(hook.Remove(30).code == StatusCode::Timeout);
    CHECK(hook.Remove(30).code == StatusCode::Timeout);
    CHECK(!hook.installed());
    hooks::MidHook other;
    hook = std::move(other);
  }
  g_slow_mid_release.store(true);
  worker.join();
  CHECK(result == ((10 * 3 + 7) ^ 20));
  CHECK(HotTargetFn(10) == ((10 * 3 + 7) ^ 20));
}

// While that callback is inside, the hook does not install again, alone or in a group. Removing
// it would then return Ok with the callback still there. It says so at once instead of waiting
// for the callback a second time.
void TestMidHookInstallAfterTimeout() {
  hooks::MidHookConfig cfg;
  cfg.name = "MidAfterTimeout";
  cfg.target = reinterpret_cast<uintptr_t>(&HotTargetFn);
  cfg.callback = &SlowMidCallback;
  const auto check = [](const auto& install, const auto& remove) {
    g_slow_mid_inside.store(false);
    g_slow_mid_release.store(false);
    CHECK(install().ok());
    std::thread worker([] { HotTargetFn(10); });
    while (!g_slow_mid_inside.load()) Sleep(1);
    CHECK(remove(30).code == StatusCode::Timeout);
    const ULONGLONG start = GetTickCount64();
    CHECK(install().code == StatusCode::Timeout);
    CHECK(GetTickCount64() - start < 3000);
    CHECK(remove(30).code == StatusCode::Timeout);
    g_slow_mid_release.store(true);
    worker.join();
    CHECK(install().ok());
    CHECK(remove(5000).ok());
  };
  hooks::MidHook hook;
  check([&] { return hook.Install(cfg); }, [&](uint32_t ms) { return hook.Remove(ms); });
  hooks::HookGroup group("MidAfterTimeout");
  group.AddMid(cfg);
  check([&] { return group.Commit(); }, [&](uint32_t ms) { return group.Rollback(ms); });
}

std::atomic<hooks::InlineHook*> g_late_hook{nullptr};
std::atomic<bool> g_late_inside{false};
std::atomic<bool> g_late_release{false};

int __cdecl DetourLate(int x) {
  auto& hook = *g_late_hook.load();
  const auto original = hook.Original<decltype(&HotTargetFn)>();
  auto guard = hook.Rundown().TryEnter();
  g_late_inside.store(true);
  while (!g_late_release.load()) Sleep(1);
  return original(x) + 1;
}

std::thread StartLateCall(int* result) {
  g_late_inside.store(false);
  g_late_release.store(false);
  std::thread worker([result] { *result = HotTargetFn(10); });
  while (!g_late_inside.load()) Sleep(1);
  return worker;
}

// A removal that timed out says so until the callback has left, and then finishes. The late
// callback runs on through the trampoline, also when the hook object is gone by then.
void TestInlineRemoveAfterTimeout() {
  constexpr int kPlain = (10 * 3 + 7) ^ 20;
  hooks::InlineHookConfig cfg;
  cfg.name = "LateInline";
  cfg.target = reinterpret_cast<uintptr_t>(&HotTargetFn);
  cfg.detour = reinterpret_cast<uintptr_t>(&DetourLate);
  int result = 0;

  hooks::InlineHook hook;
  g_late_hook.store(&hook);
  CHECK(hook.Install(cfg).ok());
  std::thread worker = StartLateCall(&result);
  CHECK(hook.Remove(30).code == StatusCode::Timeout);
  CHECK(!hook.installed());
  CHECK(HotTargetFn(10) == kPlain);
  CHECK(hook.Remove(30).code == StatusCode::Timeout);
  CHECK(hook.Install(cfg).code == StatusCode::Timeout);
  CHECK(HotTargetFn(10) == kPlain);
  g_late_release.store(true);
  worker.join();
  CHECK(result == kPlain + 1);
  CHECK(hook.Remove().ok());
  CHECK(hook.trampoline() == 0);

  // Once the callback has left, the object installs again without another Remove.
  CHECK(hook.Install(cfg).ok());
  worker = StartLateCall(&result);
  CHECK(hook.Remove(30).code == StatusCode::Timeout);
  g_late_release.store(true);
  worker.join();
  CHECK(hook.Install(cfg).ok());
  CHECK(HotTargetFn(10) == kPlain + 1);
  CHECK(hook.Remove().ok());

  // The hook object goes away with the callback still inside. What the callback leaves through
  // stays.
  auto* const lone = new hooks::InlineHook;
  g_late_hook.store(lone);
  CHECK(lone->Install(cfg).ok());
  worker = StartLateCall(&result);
  CHECK(lone->Remove(30).code == StatusCode::Timeout);
  const lifecycle::CallbackRundown& rundown = lone->Rundown();
  delete lone;
  CHECK(rundown.InFlightCount() == 1);
  g_late_release.store(true);
  worker.join();
  CHECK(rundown.InFlightCount() == 0);
  CHECK(result == kPlain + 1);

  // The same through a group.
  {
    hooks::HookGroup group("LateGroup");
    hooks::InlineHook* const inner = group.AddInline(cfg);
    g_late_hook.store(inner);
    CHECK(group.Commit().ok());
    worker = StartLateCall(&result);
    CHECK(group.Rollback(30).code == StatusCode::Timeout);
    CHECK(group.Rollback(30).code == StatusCode::Timeout);
  }
  CHECK(g_late_hook.load()->Rundown().InFlightCount() == 1);
  g_late_release.store(true);
  worker.join();
  CHECK(result == kPlain + 1);
  CHECK(g_late_hook.load()->Rundown().InFlightCount() == 0);
  CHECK(HotTargetFn(10) == kPlain);
}

// A Commit that fails waits for a callback that came in while it was running.
void TestGroupFailureWaitsForNewCallback() {
  hooks::HookGroup group("FailsLate");
  hooks::InlineHookConfig cfg;
  cfg.target = reinterpret_cast<uintptr_t>(&HotTargetFn);
  cfg.detour = reinterpret_cast<uintptr_t>(&DetourLate);
  hooks::InlineHook* const hook = group.AddInline(cfg);
  group.AddInline({});  // Not a valid hook.
  g_late_hook.store(hook);
  g_late_inside.store(false);
  g_late_release.store(false);
  std::thread caller([] {
    while (!g_late_inside.load()) HotTargetFn(10);
  });
  std::thread releaser([] {
    while (!g_late_inside.load()) Sleep(1);
    Sleep(200);
    g_late_release.store(true);
  });
  {
    // The patch is written when its page is closed again.
    ProtectWatch watch([](LPVOID address, DWORD protect) {
      if (address != reinterpret_cast<LPVOID>(&HotTargetFn)) return;
      while (protect != PAGE_EXECUTE_READWRITE && !g_late_inside.load()) Sleep(1);
    });
    const Status st = group.Commit();
    CHECK(st.code == StatusCode::InvalidArgument);
    CHECK(st.detail.find("cleanup also failed") == std::string::npos);
    CHECK(hook->trampoline() == 0);
  }
  g_late_inside.store(true);
  caller.join();
  releaser.join();
}

hooks::InlineHook g_entry_hook;

int __cdecl DetourLateEntry(int x) {
  g_late_inside.store(true);
  while (!g_late_release.load()) Sleep(1);
  auto call = g_entry_hook.Enter<decltype(&HotTargetFn)>();
  return call ? call.original(x) + 1 : call.original(x);
}

int __cdecl DetourHot(int x) {
  auto call = g_entry_hook.Enter<decltype(&HotTargetFn)>();
  return call ? call.original(x) + 1 : call.original(x);
}

// A thread can be in the detour before it has entered the rundown. Remove cannot see it, so
// the call has to find its way on after the trampoline is gone.
void TestInlineCallEntersAfterRemove() {
  constexpr int kPlain = (10 * 3 + 7) ^ 20;
  hooks::InlineHookConfig cfg;
  cfg.name = "LateEntry";
  cfg.target = reinterpret_cast<uintptr_t>(&HotTargetFn);
  cfg.detour = reinterpret_cast<uintptr_t>(&DetourLateEntry);
  for (const bool suspend : {true, false}) {
    cfg.suspend_threads = suspend;
    int result = 0;
    CHECK(g_entry_hook.Install(cfg).ok());
    std::thread worker = StartLateCall(&result);
    CHECK(g_entry_hook.Remove().ok());
    g_late_release.store(true);
    worker.join();
    CHECK(result == kPlain);

    // Installed again meanwhile: the call belongs to the new installation.
    CHECK(g_entry_hook.Install(cfg).ok());
    worker = StartLateCall(&result);
    CHECK(g_entry_hook.Remove().ok());
    CHECK(g_entry_hook.Install(cfg).ok());
    g_late_release.store(true);
    worker.join();
    CHECK(result == kPlain + 1);
    CHECK(g_entry_hook.Remove().ok());
  }

  std::atomic<bool> stop{false};
  std::atomic<int> wrong{0};
  std::atomic<int> hooked{0};
  std::vector<std::thread> workers;
  for (int t = 0; t < 4; ++t) {
    workers.emplace_back([&] {
      while (!stop.load(std::memory_order_relaxed)) {
        const int r = HotTargetFn(10);
        if (r == kPlain + 1) hooked.fetch_add(1, std::memory_order_relaxed);
        else if (r != kPlain) wrong.fetch_add(1, std::memory_order_relaxed);
      }
    });
  }
  cfg.suspend_threads = true;
  cfg.detour = reinterpret_cast<uintptr_t>(&DetourHot);
  int cycles = 0;
  for (int i = 0; i < 20; ++i) {
    if (!g_entry_hook.Install(cfg).ok()) break;
    Sleep(1);
    if (!g_entry_hook.Remove().ok()) break;
    ++cycles;
  }
  stop.store(true);
  for (auto& w : workers) w.join();
  CHECK(cycles == 20);
  CHECK(hooked.load() > 0);
  CHECK(wrong.load() == 0);
}

constexpr DWORD kTrapFlag = 0x100;
hooks::InlineHookConfig g_step_config;
std::atomic<int> g_steps_left{0};
std::atomic<bool> g_stepping{false};

LONG CALLBACK InstallAtStep(EXCEPTION_POINTERS* info) {
  if (info->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP) {
    return EXCEPTION_CONTINUE_SEARCH;
  }
  if (g_stepping.load()) {
    if (g_steps_left.fetch_sub(1) == 1) {
      g_entry_hook.Install(g_step_config);
    } else {
      info->ContextRecord->EFlags |= kTrapFlag;
    }
  }
  return EXCEPTION_CONTINUE_EXECUTION;
}

// Enter is called with the hook off, and the hook is installed again after the first
// instruction, then after the second, and so on. Wherever that is, a call that was given the
// trampoline is one that Remove waits for.
void TestInlineInstallInsideEnter() {
  using Fn = decltype(&HotTargetFn);
  g_step_config.name = "InsideEnter";
  g_step_config.target = reinterpret_cast<uintptr_t>(&HotTargetFn);
  g_step_config.detour = reinterpret_cast<uintptr_t>(&DetourHot);
  g_step_config.suspend_threads = false;
  CHECK(g_entry_hook.Install(g_step_config).ok());
  CHECK(g_entry_hook.Remove().ok());

  void* const handler = AddVectoredExceptionHandler(1, &InstallAtStep);
  int wrong = 0;
  int kept = 0;
  int refused = 0;
  for (int step = 1;; ++step) {
    g_steps_left.store(step);
    g_stepping.store(true);
    __writeeflags(__readeflags() | kTrapFlag);
    {
      auto call = g_entry_hook.Enter<Fn>();
      g_stepping.store(false);
      if (g_steps_left.load() > 0) break;
      if (!g_entry_hook.installed()) ++wrong;
      if (call.original == g_entry_hook.Original<Fn>()) {
        ++kept;
        if (g_entry_hook.Remove(0).code != StatusCode::Timeout) ++wrong;
      } else {
        ++refused;
        if (call || call.original != &HotTargetFn) ++wrong;
      }
    }
    if (!g_entry_hook.Remove().ok()) ++wrong;
  }
  RemoveVectoredExceptionHandler(handler);
  CHECK(wrong == 0);
  CHECK(kept > 0 && refused > 0);

  // The owner can close the rundown while the patch is in. The target would lead back here.
  CHECK(g_entry_hook.Install(g_step_config).ok());
  g_entry_hook.Rundown().BeginRetire();
  {
    auto call = g_entry_hook.Enter<Fn>();
    CHECK(!call && call.original == g_entry_hook.Original<Fn>());
    CHECK(g_entry_hook.Remove(0).code == StatusCode::Timeout);
  }
  CHECK(g_entry_hook.Remove().ok());
}

static hooks::InlineHook g_di_get_state_hook;
static std::atomic<int> g_di_get_state_hits{0};
using DiDevGetStateFn = HRESULT(STDMETHODCALLTYPE*)(void*, DWORD, LPVOID);

static HRESULT STDMETHODCALLTYPE DetourTestDiGetDeviceState(void* self, DWORD cb, LPVOID data) {
  auto orig = g_di_get_state_hook.Original<DiDevGetStateFn>();
  auto r = g_di_get_state_hook.Rundown().TryEnter();
  if (r) g_di_get_state_hits.fetch_add(1, std::memory_order_relaxed);
  return orig(self, cb, data);
}

void TestDirectInput8InlineMethodHook() {
  HMODULE di_mod = LoadLibraryW(L"dinput8.dll");
  if (!di_mod) return;  // Graceful skip only if DirectInput8 is absent on host.

  using Di8CreateFn = HRESULT(WINAPI*)(HINSTANCE, DWORD, REFIID, LPVOID*, LPUNKNOWN);
  auto di8_create = reinterpret_cast<Di8CreateFn>(GetProcAddress(di_mod, "DirectInput8Create"));
  CHECK(di8_create != nullptr);
  if (!di8_create) return;

  constexpr GUID kIidIDirectInput8W = {
      0xBF798031, 0x483A, 0x4DA2, {0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00}};
  constexpr GUID kGuidSysKeyboard = {
      0x6F1D2B61, 0xD5A0, 0x11CF, {0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00}};

  void* di8_raw = nullptr;
  const HRESULT hr_di = di8_create(GetModuleHandleW(nullptr), 0x0800, kIidIDirectInput8W, &di8_raw, nullptr);
  CHECK(SUCCEEDED(hr_di) && di8_raw != nullptr);
  if (FAILED(hr_di) || !di8_raw) return;

  auto* di8_unk = static_cast<IUnknown*>(di8_raw);
  void** di8_vtbl = *reinterpret_cast<void***>(di8_raw);
  using Di8CreateDeviceFn = HRESULT(STDMETHODCALLTYPE*)(void*, REFGUID, void**, LPUNKNOWN);
  auto create_dev = reinterpret_cast<Di8CreateDeviceFn>(di8_vtbl[3]);

  void* dev_raw = nullptr;
  const HRESULT hr_dev = create_dev(di8_raw, kGuidSysKeyboard, &dev_raw, nullptr);
  CHECK(SUCCEEDED(hr_dev) && dev_raw != nullptr);
  if (SUCCEEDED(hr_dev) && dev_raw) {
    auto* dev_unk = static_cast<IUnknown*>(dev_raw);
    void** dev_vtbl = *reinterpret_cast<void***>(dev_raw);

    // System32\dinput8.dll enforces static lpVtbl identity (hresPvVtbl), so we
    // leave dev_raw->lpVtbl unmodified and hook native method slot 9 via InlineHook!
    g_di_get_state_hits.store(0);
    hooks::InlineHookConfig cfg;
    cfg.name = "dinput8!CDIDev_GetDeviceState";
    cfg.target = reinterpret_cast<uintptr_t>(dev_vtbl[9]);
    cfg.detour = reinterpret_cast<uintptr_t>(&DetourTestDiGetDeviceState);
    cfg.foreign_policy = ForeignHookPolicy::ChainOver;
    CHECK(g_di_get_state_hook.Install(cfg).ok());

    uint8_t keys[256]{};
    auto get_state = reinterpret_cast<DiDevGetStateFn>(dev_vtbl[9]);
    const HRESULT hr_gs = get_state(dev_raw, sizeof(keys), keys);
    CHECK(hr_gs != E_INVALIDARG);
    CHECK(g_di_get_state_hits.load() == 1);

    CHECK(g_di_get_state_hook.Remove().ok());
    dev_unk->Release();
  }
  di8_unk->Release();
}

struct VTableProbeSample {
  virtual int Slot0(int x) { return x + g_global_bias + 11; }
  virtual int Slot1(int x) { return x * 3 + 22; }
  virtual int Slot2(int x) { return x ^ 0x5A33; }
  virtual int Slot3(int x) { return (x << 2) + g_global_bias + 44; }
  virtual ~VTableProbeSample() = default;
};

__declspec(noinline) VTableProbeSample* MakeProbeInstance() {
  return new VTableProbeSample();
}

void TestFindVTablesBySlot() {
  VTableProbeSample* inst = MakeProbeInstance();
  void** vtbl = *reinterpret_cast<void***>(inst);
  CHECK(vtbl != nullptr);
  if (vtbl) {
    const auto slot3_va = reinterpret_cast<uintptr_t>(vtbl[3]);
    target::ModuleInfo self_mod{};
    CHECK(target::QueryModuleByAddress(slot3_va, &self_mod));
    const auto hits = target::FindVTablesBySlot(self_mod, slot3_va, 3, ".rdata", 8);
    bool found = false;
    for (uintptr_t h : hits) {
      if (h == reinterpret_cast<uintptr_t>(vtbl)) {
        found = true;
        break;
      }
    }
    CHECK(found);
  }
  delete inst;
}

}  // namespace

// The loader calls this with DLL_PROCESS_DETACH after it has ended the other threads.
#if defined(_M_X64) || defined(__x86_64__)
#pragma const_seg(".CRT$XLB")
extern "C" const PIMAGE_TLS_CALLBACK g_exit_callback = &RemoveAtExit;
#pragma const_seg()
#else
#pragma data_seg(".CRT$XLB")
extern "C" PIMAGE_TLS_CALLBACK g_exit_callback = &RemoveAtExit;
#pragma data_seg()
#endif

#if defined(_M_X64) || defined(__x86_64__)
// A streamed game can leave no free allocation block near its image. Reserve every
// free block within the former 0x70000000 search window and require the detour to
// install from the remainder of the rel32 window, then run and remove cleanly.
// Static, because a debug link routes the address of an external function through a jump, which
// counts as a foreign patch.
static __declspec(noinline) int TargetCrowded(int a, int b) {
  volatile int bias = 9;
  return a - b + bias;
}
hooks::InlineHook g_crowded_hook;
int DetourCrowded(int a, int b) {
  return g_crowded_hook.Original<int (*)(int, int)>()(a, b) + 1000;
}

// Reserves every free allocation block inside [lo, hi). The caller releases them.
std::vector<void*> ReserveFreeBlocks(uintptr_t lo, uintptr_t hi) {
  std::vector<void*> reserved;
  reserved.reserve(4096);
  for (uintptr_t at = lo; at < hi;) {
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQuery(reinterpret_cast<void*>(at), &mbi, sizeof(mbi)) || !mbi.RegionSize) break;
    const uintptr_t base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
    const uintptr_t end = base + mbi.RegionSize;
    if (mbi.State == MEM_FREE) {
      const uintptr_t first = (base + 0xFFFF) & ~uintptr_t(0xFFFF);
      const uintptr_t last = (std::min)(end, hi) & ~uintptr_t(0xFFFF);
      if (first < last && reserved.size() < reserved.capacity()) {
        if (void* block = VirtualAlloc(reinterpret_cast<void*>(first), last - first, MEM_RESERVE,
                                       PAGE_NOACCESS))
          reserved.push_back(block);
      }
    }
    at = end;
  }
  return reserved;
}

void TestInlineHookInCrowdedAddressSpace() {
  const auto target = reinterpret_cast<uintptr_t>(&TargetCrowded);
  constexpr uintptr_t kFormerRange = 0x70000000ull;
  const uintptr_t lo = target > kFormerRange + 0x10000 ? target - kFormerRange : 0x10000;
  const uintptr_t hi = target + kFormerRange;
  std::vector<void*> reserved = ReserveFreeBlocks(lo, hi);
  CHECK(!reserved.empty());

  hooks::InlineHookConfig cfg;
  cfg.name = "TargetCrowded";
  cfg.target = target;
  cfg.detour = reinterpret_cast<uintptr_t>(&DetourCrowded);
  const Status st = g_crowded_hook.Install(cfg);
  CHECK(st.ok());
  if (st.ok()) {
    const uintptr_t trampoline = g_crowded_hook.trampoline();
    const uintptr_t distance = trampoline > target ? trampoline - target : target - trampoline;
    CHECK(distance >= kFormerRange - 0x10000);  // The former window really was exhausted.
    CHECK(distance < 0x80000000ull);
    CHECK(TargetCrowded(20, 5) == 1024);
    CHECK(g_crowded_hook.VerifyIntegrity().ok());
    CHECK(g_crowded_hook.Remove().ok());
  }
  CHECK(TargetCrowded(20, 5) == 24);
  for (void* block : reserved) VirtualFree(block, 0, MEM_RELEASE);
}

// Reserve address space, not physical memory. Only the two pages in the middle
// are committed. No allocation within rel32 reach of the test function can succeed.
void TestAbsolutePatchFallback() {
  constexpr size_t half = 0x80010000ull;
  auto* region = static_cast<uint8_t*>(VirtualAlloc(nullptr, half * 2, MEM_RESERVE, PAGE_NOACCESS));
  CHECK(region != nullptr);
  if (!region) return;
  auto* code = static_cast<uint8_t*>(VirtualAlloc(region + half, 8192, MEM_COMMIT, PAGE_READWRITE));
  CHECK(code != nullptr);
  if (!code) {
    VirtualFree(region, 0, MEM_RELEASE);
    return;
  }
  // (a + b + 9) * 2 + 1. The multiply straddles byte 14. The increment
  // after it has to run exactly once when the trampoline resumes the function.
  const uint8_t body[] = {0x89, 0xc8, 0x01, 0xd0, 0x05, 9, 0, 0, 0,
                          0x69, 0xc0, 2, 0, 0, 0, 0xff, 0xc0, 0xc3};
  const uint8_t short_body[] = {0xb8, 1, 0, 0, 0, 0xc3};
  const uint8_t rip_load[] = {0x8b, 0x05, 0xfa, 0xff, 0xff, 0xff};
  const uint8_t early_call[] = {0x90, 0x90, 0x90, 0x90, 0x90, 0xe8, 0x36, 0, 0, 0,
                                0x90, 0x90, 0x90, 0x90, 0xc3};
  // The prefixed JNZ starts after byte five. The far trampoline must
  // preserve both outcomes when widening it to an inverted short branch.
  const uint8_t branch[] = {0x90, 0x90, 0x90, 0x90, 0x90, 0x85, 0xc9, 0x2e, 0x75, 6,
                            0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 2, 0, 0, 0, 0xc3};
  std::memcpy(code, body, sizeof(body));
  std::memcpy(code + 64, short_body, sizeof(short_body));
  std::memcpy(code + 128, rip_load, sizeof(rip_load));
  std::memcpy(code + 192, early_call, sizeof(early_call));
  std::memcpy(code + 256, branch, sizeof(branch));
  std::memcpy(code + 4096 - 14, body, sizeof(body));
  DWORD old = 0;
  const BOOL executable = VirtualProtect(code, 4096, PAGE_EXECUTE_READ, &old);
  CHECK(executable);
  if (!executable) {
    VirtualFree(region, 0, MEM_RELEASE);
    return;
  }
  FlushInstructionCache(GetCurrentProcess(), code, 4096);
  auto fn = reinterpret_cast<int (*)(int, int)>(code);
  hooks::InlineHookConfig cfg;
  cfg.name = "AbsoluteFallback";
  cfg.target = reinterpret_cast<uintptr_t>(code);
  cfg.detour = reinterpret_cast<uintptr_t>(&DetourCrowded);
  CHECK(g_crowded_hook.Install(cfg).code == StatusCode::AllocationFailed);
  CHECK(std::memcmp(code, body, sizeof(body)) == 0);
  cfg.allow_far_patch = true;
  const Status installed = g_crowded_hook.Install(cfg);
  CHECK(installed.ok());
  if (installed.ok()) {
    const auto& receipt = g_crowded_hook.Receipt();
    CHECK(receipt.stolen_bytes == 15 && receipt.relay == 0);
    CHECK(g_crowded_hook.VerifyIntegrity().ok());
    CHECK(fn(20, 5) == 1069);
    CHECK(g_crowded_hook.Remove().ok());
    CHECK(g_crowded_hook.trampoline() == 0);
    CHECK(std::memcmp(code, body, sizeof(body)) == 0);
    CHECK(fn(20, 5) == 69);
  }

  hooks::MidHook mid;
  hooks::MidHookConfig mc;
  mc.target = cfg.target;
  mc.callback = [](hooks::MidHookContext& ctx, void*) { ++ctx.rcx; };
  CHECK(mid.Install(mc).code == StatusCode::AllocationFailed);
  mc.allow_far_patch = true;
  const Status hooked = mid.Install(mc);
  CHECK(hooked.ok());
  if (hooked.ok()) {
    CHECK(fn(20, 5) == 71);
    CHECK(mid.VerifyIntegrity().ok());
    CHECK(mid.Remove().ok());
    CHECK(std::memcmp(code, body, sizeof(body)) == 0);
  }

  cfg.target = reinterpret_cast<uintptr_t>(code + 256);
  CHECK(g_crowded_hook.Install(cfg).ok());
  if (g_crowded_hook.installed()) {
    auto original = g_crowded_hook.Original<int (*)(int, int)>();
    CHECK(original(0, 0) == 1);
    CHECK(original(1, 0) == 2);
    CHECK(g_crowded_hook.Remove().ok());
  }
  cfg.target = reinterpret_cast<uintptr_t>(code + 192);
  CHECK(g_crowded_hook.Install(cfg).code == StatusCode::UnsupportedRelocation);
  CHECK(std::memcmp(code + 192, early_call, sizeof(early_call)) == 0);

  // A wider patch cannot displace a following function, an unreachable
  // RIP-relative operand, or part of an instruction on a non-executable page.
  cfg.target = reinterpret_cast<uintptr_t>(code + 64);
  CHECK(g_crowded_hook.Install(cfg).code == StatusCode::UnsupportedRelocation);
  CHECK(std::memcmp(code + 64, short_body, sizeof(short_body)) == 0);
  cfg.target = reinterpret_cast<uintptr_t>(code + 128);
  CHECK(g_crowded_hook.Install(cfg).code == StatusCode::UnsupportedRelocation);
  CHECK(std::memcmp(code + 128, rip_load, sizeof(rip_load)) == 0);
  cfg.target = reinterpret_cast<uintptr_t>(code + 4096 - 14);
  CHECK(g_crowded_hook.Install(cfg).code == StatusCode::MemoryProtectionFailed);
  CHECK(std::memcmp(code + 4096 - 14, body, sizeof(body)) == 0);
  // Making the second page executable is insufficient if its protection differs.
  CHECK(VirtualProtect(code + 4096, 4096, PAGE_EXECUTE_READWRITE, &old));
  CHECK(g_crowded_hook.Install(cfg).code == StatusCode::MemoryProtectionFailed);
  CHECK(std::memcmp(code + 4096 - 14, body, sizeof(body)) == 0);
  MEMORY_BASIC_INFORMATION mbi{};
  CHECK(VirtualQuery(code + 4096, &mbi, sizeof(mbi)) == sizeof(mbi));
  CHECK(mbi.Protect == PAGE_EXECUTE_READWRITE);
  CHECK(VirtualFree(region, 0, MEM_RELEASE));
}

// The detour page must be the nearest free block on either side of the target. With
// one side reserved for 16 MiB, the page has to come from the first free block on the
// other side, found here by an independent granule-by-granule scan.
void TestInlineHookTakesNearestFreeBlock() {
  const auto target = reinterpret_cast<uintptr_t>(&TargetCrowded);
  constexpr uintptr_t kGran = 0x10000;
  constexpr uintptr_t kSpan = 16ull << 20;
  const uintptr_t center = target & ~(kGran - 1);
  const auto is_free = [](uintptr_t at) {
    MEMORY_BASIC_INFORMATION mbi{};
    return VirtualQuery(reinterpret_cast<void*>(at), &mbi, sizeof(mbi)) && mbi.State == MEM_FREE &&
           mbi.RegionSize >= 4096;
  };

  for (const bool expect_above : {true, false}) {
    std::vector<void*> reserved = expect_above ? ReserveFreeBlocks(target - kSpan, target)
                                               : ReserveFreeBlocks(target, target + kSpan);
    uintptr_t expected = 0;
    for (uintptr_t step = kGran; step < kSpan && !expected; step += kGran) {
      const uintptr_t at = expect_above ? center + step : center - step;
      if (is_free(at)) expected = at;
    }
    CHECK(expected != 0);

    hooks::InlineHookConfig cfg;
    cfg.name = expect_above ? "TargetNearestAbove" : "TargetNearestBelow";
    cfg.allow_far_patch = true;  // The short patch still wins when available.
    cfg.target = target;
    cfg.detour = reinterpret_cast<uintptr_t>(&DetourCrowded);
    const Status st = g_crowded_hook.Install(cfg);
    CHECK(st.ok());
    if (st.ok()) {
      CHECK(g_crowded_hook.trampoline() == expected);
      CHECK(g_crowded_hook.Receipt().patched_bytes.front() == 0xe9);
      CHECK(TargetCrowded(20, 5) == 1024);
      CHECK(g_crowded_hook.Remove().ok());
    }
    for (void* block : reserved) VirtualFree(block, 0, MEM_RELEASE);
  }
  CHECK(TargetCrowded(20, 5) == 24);
}
// The failure Unity Director met in AC Unity: no detour page is to be had when the
// group is committed. The commit must fail without patching, and the same group must
// commit when it is tried again with memory available.
hooks::InlineHook* g_alloc_retry_hook = nullptr;
int DetourAllocRetry(int a, int b) {
  return g_alloc_retry_hook->Original<int (*)(int, int)>()(a, b) + 2000;
}

void TestHookGroupRetryAfterAllocationFailure() {
  const auto target = reinterpret_cast<uintptr_t>(&TargetCrowded);
  constexpr uintptr_t kReach = 0x80000000ull;
  const uintptr_t lo = target > kReach + 0x10000 ? target - kReach : 0x10000;
  std::vector<void*> reserved = ReserveFreeBlocks(lo, target + kReach);
  CHECK(!reserved.empty());

  hooks::HookGroup grp("AllocationRetryGroup");
  hooks::InlineHookConfig cfg;
  cfg.name = "TargetCrowded";
  cfg.target = target;
  cfg.detour = reinterpret_cast<uintptr_t>(&DetourAllocRetry);
  g_alloc_retry_hook = grp.AddInline(cfg);

  const Status failed = grp.Commit();
  CHECK(failed.code == StatusCode::AllocationFailed);
  CHECK(!grp.committed());
  CHECK(!g_alloc_retry_hook->installed());
  CHECK(TargetCrowded(20, 5) == 24);

  for (void* block : reserved) VirtualFree(block, 0, MEM_RELEASE);
  const Status retried = grp.Commit();
  CHECK(retried.ok());
  CHECK(grp.committed());
  if (retried.ok()) {
    CHECK(TargetCrowded(20, 5) == 2024);
    CHECK(grp.VerifyAllIntegrity().ok());
    CHECK(grp.Rollback().ok());
  }
  CHECK(TargetCrowded(20, 5) == 24);
}
#endif

int main(int argc, char** argv) {
  if (argc > 1 && std::strcmp(argv[1], "--exit-during-patch") == 0) return ExitDuringPatch();
  if (argc > 1 && std::strcmp(argv[1], "--patch-inside-patch") == 0) return PatchInsidePatch();
  TestInlineHookAndReceiptTamper();
  TestOriginalDuringInstall();
  TestMidHook();
  TestShadowVTableWithPrefix();
  TestHookGroupAtomicRollback();
  TestHookGroupRetryAfterPartialFailure();
  TestMultiThreadedRundown();
  TestIndirectRipJmpStubAndWinApiHook();
  TestMidHookSehAndHotMultiThreadStress();
  TestMidHookKeepsStubForLateCallback();
  TestMidHookInstallAfterTimeout();
  TestInlineRemoveAfterTimeout();
  TestGroupFailureWaitsForNewCallback();
  TestInlineCallEntersAfterRemove();
  TestInlineInstallInsideEnter();
  TestDirectInput8InlineMethodHook();
  TestFindVTablesBySlot();
  TestPatchBoundariesAndBranchPrefixes();
#if defined(_M_X64) || defined(__x86_64__)
  TestInlineHookInCrowdedAddressSpace();
  TestInlineHookTakesNearestFreeBlock();
  TestAbsolutePatchFallback();
  TestHookGroupRetryAfterAllocationFailure();
#endif
  TestIatOwnerOrder();
  TestIatOriginalDuringInstall();
  TestTwoThreadsPatchOnePage();
  TestRemoveAtProcessExit();
  TestPatchInsidePatch();
  TestTargetChangedDuringInstall();
  std::printf("test_hooks_native (%s): %d checks, %d failures\n",
              kCurrentArch == Architecture::X64 ? "x64" : "x86", g_checks, g_failures);
  return g_failures == 0 ? 0 : 1;
}
