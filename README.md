# KinHook

[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE) ![Platform: Windows x86 | x64](https://img.shields.io/badge/platform-Windows_x86_%7C_x64-blue.svg) ![C++17](https://img.shields.io/badge/C%2B%2B-17-00599C.svg)

A C++17 hooking library for Windows x86 and x64 that installs hooks safely next to other tools and takes them out cleanly.

It is built for tools that run inside a live game or app, including engine tooling and runtime analysis. Each hook checks the bytes before it patches them, refuses to overwrite another tool's hook, and waits for every caller to leave before it removes itself.

## Quick start

Add it to a CMake 3.24+ project and link the static library. Use the static MSVC runtime (`/MT`, or `/MTd` for Debug) in your target.

```cmake
add_subdirectory(path/to/KinHook kinhook-build)
target_link_libraries(my_tool PRIVATE kinhook::kinhook)
set_property(TARGET my_tool PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
```

Then hook a function:

```cpp
#include "kinhook/kinhook.hpp"
using namespace kinhook;

int TargetAdd(int a, int b);  // the function you want to hook

hooks::InlineHook g_hook;

int DetourAdd(int a, int b) {
  auto call = g_hook.Enter<decltype(&TargetAdd)>();  // lets Remove() wait for callers in here
  if (!call) return call.original(a, b);             // the hook has just been removed
  return call.original(a, b) + 100;
}

bool InstallAddHook() {
  hooks::InlineHookConfig cfg;
  cfg.name = "TargetAdd";
  cfg.target = reinterpret_cast<uintptr_t>(&TargetAdd);
  cfg.detour = reinterpret_cast<uintptr_t>(&DetourAdd);
  cfg.owner = {1, 1};
  return g_hook.Install(cfg).ok();  // fails if another tool already hooked TargetAdd
}

// Later: g_hook.Remove() puts the original bytes back.
```

Not using CMake? Run the build below, add `include/` to your include path, and link `build/x64-Release/kinhook.lib` (or `x86-Release`) with `psapi.lib` and `user32.lib`.

## Features

**Hooks**
- Inline detours, decoded with Zydis, including relocated RIP-relative instructions and x64 `jmp [rip]` thunks.
- Mid-function hooks that keep every register (general, XMM and flags), with x64 unwind data so exceptions still work.
- Shadow vtable hooks for COM objects, safe through `Release()` and object destruction, with `vtable[-1]` style prefixes kept.
- Import table (IAT) hooks that are safe under the loader lock.
- `HookGroup` installs several hooks as one all-or-nothing step and rolls back on failure.
- `HookReceipt` gives a tamper-evident JSON record of what each hook changed.

**Finding targets**
- Module fingerprinting, byte-pattern and string scanning, and vtable lookup by slot.
- RIP-relative and rel32 operand resolution, and byte checks at several sites before patching.
- Waits for packed sections to unpack, reads memory without crashing on bad pages, and tells which module a call came from.
- Spots hooks other tools have installed and names their owner.

**Sharing with other tools**
- Handoff leases: owners that want the same state, such as a game camera, take turns by clear rules, and engine updates made in between are kept.
- Demand leases: several tools can ask for the same thing, and it stays on while any of them needs it.
- Input and cursor leases block game input or show and free the cursor without patching any game code, across RawInput, key state and XInput.
- Observation channels for rate-limited tracing, and sample barriers that line up several hooks on the same frame.

**Safe removal**
- Callback rundown waits until no thread is inside a detour before a hook is removed or its memory is freed.
- Reentrancy guards, call scopes, safe-point queues and process pins.

## Build and test

Needs Visual Studio 2022 or 2026 with the C++ desktop tools, and Windows PowerShell 5.1 or later.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build.ps1 -Arch both -Config Release
```

This builds `kinhook.lib` for x64 and x86 and runs the three test programs on each.

<details>
<summary>What the tests cover</summary>

- `test_handoff_lease` (42 checks on x64 and x86): competing owners, all six schedules of engine writes during a handoff plus two negative controls, release ordering, release from inside a callback, stale generations and restore faults.
- `test_hooks_native` (345 checks on x64, 268 on x86): chained inline and IAT removal in both orders, prefixed branches, mixed page protection, named group failures, live detours with RIP-relative relocation and `jmp [rip]` thunks, x64 detours when all nearby memory is reserved, far patches, foreign-hook detection, mid-function register preservation under hot attach and remove, shadow vtables, `FindVTablesBySlot`, a live `dinput8` vtable hook, group rollback and retry, 8-thread rundown, patches from two threads in one page, targets that change during an install, calls that arrive during or outlast a removal, and a removal at process exit.
- `test_interventions` (174 checks on x64 and x86): demand leases including two threads crossing at once, observation channels, sample barriers, call scopes, safe-point queues, batched safe reads, module lookups, and live input and cursor leases on `user32`, also with another hook on top.

</details>

<details>
<summary>Things to know before you ship a hook</summary>

**x64 targets with no free memory nearby.** Inline and mid-function hooks use a five-byte jump by default. If no page can be found within reach, `Install` returns `AllocationFailed`. Setting `allow_far_patch = true` allows a 14-byte absolute jump in that case only (it does nothing on x86). Only turn it on after checking that all the displaced bytes belong to the target and nothing jumps into the middle of them, and cover them with a preimage check. The far patch refuses early returns, calls whose return address would land inside the patch, and RIP-relative references the trampoline cannot reach. Either patch size needs the whole displaced span inside one executable memory region.

**Removing hooks another tool also hooked.** Remove hooks in reverse order of installation. If another tool has since replaced the bytes or import slot, `Remove()` returns `ForeignHookDetected` and leaves your hook in place. Keep the hook object, its callbacks and your module alive until the other tool detaches, then try again. If a callback of an inline or mid-function hook is still inside when the wait ends, `Remove()` returns `Timeout` with the original bytes already back; call it again until it returns `Ok`. Check the result before you destroy the hook or unload. Even after `Ok` a thread can still be on the first or last instructions of an inline detour, where nothing can count it, and import hooks do not wait for their callers at all, so give them a moment or keep the hook object and the module loaded. Import slots are swapped atomically; inline and mid-function hooks compare bytes while threads are suspended (if enabled).

**Several threads.** Different hooks can be installed and removed from several threads at once; the patches wait for each other, also when they share a page. One hook object is still for one thread at a time. A tool that patches the same page through its own code, or through its own copy of KinHook, does not take part in this.

**Group failures.** `HookGroup::Commit()` reports the group, hook kind and name of the hook that failed (unnamed hooks get a 1-based position). If the rollback also fails, both errors are reported. Check `Rollback()` before releasing the group, since a failed rollback can leave hooks installed.

</details>

## License

KinHook is released under the [MIT License](LICENSE). It includes [Zydis](https://github.com/zyantific/zydis) v4.1.0 in `third_party/zydis`, which has its own MIT licence.
