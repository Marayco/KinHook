# XHook

A layered Windows x86/x64 native hooking and scoped runtime-intervention framework (C++17 public boundary, Zydis v4.1.0 instruction decoding).

> See [Founding Charter](Docs/XHook_Project_Overview_and_Founding_Charter.pdf), [Research Paper](Docs/XHook_Research_Paper_Scoped_Runtime_Interventions.pdf), [Phase 0 Handoff Lease Experiment Design](Docs/Handoff_Lease_Experiment_Design.md), and [Live ACS Validation Report](Docs/Live_Validation_ACS_Syndicate.md).

## Architecture

- **`include/xhook/core/`**: PE module fingerprinting, AOB/ASCII scanning, `.rdata` vtable slot lookup (`FindVTablesBySlot`), RIP/rel32 operand resolution, multi-site preimage verification, runtime-unpacked section readiness (`IsSectionPopulated`), SEH-isolated leaf memory I/O with `QueryWorkingSetEx` batched page preflight, allocation-free `_ReturnAddress()` module provenance, and foreign-hook inspection (including `intra_module` thunk classification).
- **`include/xhook/hooks/`**: Zydis-backed x86/x64 inline detours (including x64 `48 FF 25` indirect thunk relocation and thread-IP quiesce before page reclamation), register-preserving mid-function hooks (GPR + XMM + FLAGS + dynamic x64 `RtlAddFunctionTable` `UWOP_SET_FPREG` unwind metadata), COM-safe shadow vtable hooks (preserving negative-offset prefixes like `vtable[-1]`, `Release()` reentrancy safety, and `AbandonInstance()` post-destruction safety), loader-lock-safe IAT hooks, atomic verified `HookGroup` transactions, and tamper-evident JSON-serializable `HookReceipt`s.
- **`include/xhook/lifecycle/`**: Lock-free striped `CallbackRundown` quiescence, bounded `CallScopeStack`, `ReentrancyGuard`, `SafePointQueue`, and explicit `ProcessPinRegistry`.
- **`include/xhook/intervention/`**: Cooperative intervention contracts — `HandoffCoordinator` (deterministic arbitration, compare-and-reconcile, restoration-fault latching, safe async release completion), `DemandRegistry` (OR-aggregated shared demands), `InputIsolationController` / `ScopedInputIsolationLease` (zero-game-`.text` multi-owner OS input suppression across RawInput, Win32 key state, and XInput with release-safe filtering and `ScopedBypass`), `CursorLeaseController` / `ScopedCursorLease` (zero-game-`.text` multi-owner `user32` cursor visibility & confinement lease with owning-thread `ShowCursor` synchronization and `WM_SETCURSOR` arbitration), `ObservationChannel` (rate-bounded tracing & caller-RVA histograms), and `SampleBarrier` (multi-hook epoch consensus).

### x64 targets with no nearby allocation

`InlineHookConfig` and `MidHookConfig` default to a five-byte relative jump. If the near-page search fails, installation returns `AllocationFailed`. Setting `allow_far_patch` to `true` permits a 14-byte absolute jump in that case only. The flag has no effect on x86.

Enable this only after checking that the full span of displaced instructions belongs to the target and has no other entry points. The span can exceed 14 bytes. Cover it with a preimage check. The absolute patch rejects early returns, calls whose return address would land inside the patch, and RIP-relative references out of reach of the trampoline. Both patch sizes require the entire decoded span to fit in a single executable memory region so each page keeps its protection. Rebuild consumers with the matching headers and static library.

### Removing hooks shared with other tools

Remove hooks in reverse installation order. If another tool has replaced the target bytes or import slot, `Remove()` returns `ForeignHookDetected` and leaves the hook active. Keep the hook object, callbacks and module alive until the later owner detaches, then retry removal. Check the result explicitly before destruction or unload. Import slots use an atomic compare-and-exchange. Inline and mid-function hooks compare bytes under the configured thread suspension policy. Serialize changes to the same target even when suspension is enabled.

`HookGroup::Commit()` identifies the group, hook kind and configured name on install failure. Unnamed hooks use a one-based position within their kind. If rollback also fails, the detail includes the cleanup error and the original error code is preserved. Check `Rollback()` before releasing the group because a failed rollback can leave hooks installed.

## Build & Verify (Windows x64 and x86)

Requires Visual Studio 2022/2026 C++ Desktop Build Tools (`cl.exe`, `lib.exe`) and Windows PowerShell 5.1+.

```powershell
# Build xhook.lib and run all synthetic & native tests on BOTH x64 and x86:
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build.ps1 -Arch both -Config Release
```

### Verification Suites (Synthetic & Local Native Harness)

CMake 3.24+ consumers can build the static library from source with
`add_subdirectory(path/to/xHook xhook-build)` and link `xhook::xhook`.
Use the static MSVC runtime (/MT or /MTd) in the consuming target.

- `test_handoff_lease.exe` (42 checks on x64 & x86): competing-owner arbitration, all 6 engine-write preservation schedules + both negative controls, safe release completion ordering, in-callback release, stale-generation isolation, and restoration-fault latching.
- `test_hooks_native.exe` (192 checks on x64, 115 checks on x86): chained inline and IAT removal in both owner orders, prefixed conditional branches, mixed page protection rejection, named group failures, live inline detour + RIP-relative relocation + x64 `48 FF 25` indirect thunk, an x64 detour installed with every free block in the nearest 0x70000000 bytes reserved, x64 detour pages taken from the nearest free block on either side of the target, opt-in x64 absolute patches in an exhausted rel32 window (inline and mid-function, rejection and restoration), foreign-hook fail-closed detection, mid-function XMM/register preservation + hot attach/remove stress, shadow vtable with `vtable[-1]` prefix preservation + `AbandonInstance()`, `FindVTablesBySlot`, live `dinput8` native-vtable `InlineHook`, atomic `HookGroup` preimage rollback, `HookGroup` commit retried after a partial failure and (x64) after a failed detour-page allocation, and 8-worker `CallbackRundown` quiescence.
- `test_interventions.exe` (113 checks on x64 & x86): `DemandRegistry` (including edge delivery order when two threads cross 0/1 at once), `ObservationChannel`, `SampleBarrier`, `CallScopeStack`, `SafePointQueue`, `ReadBatchSafe`, allocation-free `ModuleTable::IsInModule`, live `InputIsolationController` / `ScopedInputIsolationLease` (`user32` hooks + `PulseVirtualKey` + `PostSyntheticRawKey` + per-channel call telemetry), and `CursorLeaseController` / `ScopedCursorLease` (`user32` cursor visibility, clipping, and reentrancy-safe `WM_SETCURSOR` handling).

## First Real-World Validation Target
- `Syndacite-Director` (`F:\Development\Projects\Syndacite-Director`) — native x64 cinematics toolkit for Assassin's Creed Syndicate (AnvilNext 2.0 / D3D11 / `.UBX1` runtime-unpacked PE, 100% zero-`.text`-byte architecture using heap `ShadowVTableHook` + `FindVTablesBySlot` + external OS/DirectInput hooks).
