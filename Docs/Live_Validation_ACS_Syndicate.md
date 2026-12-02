# XHook Live Validation Report: Assassin's Creed Syndicate (`ACS.exe` v1.51)

> This report keeps **synthetic & local native harness verification** strictly separate from **live target-process integration evidence**, per XHook verification policy.

## 1. Validation Target Profile

- **Consumer Application:** `Syndacite-Director` (`F:\Development\Projects\Syndacite-Director`)
- **Target Binary:** `ACS.exe` v1.51 (x64, AnvilNext 2.0, D3D11, `.UBX0`/`.UBX1` runtime-unpacked PE, VMProtect startup integrity check)
- **Target Image SHA-256:** `a2e6ca1504d172ca87f500d1d6cb1de97a2f6687f7ce77f661dce95e90c54e0e`

---

## 2. Upstream Improvements Discovered & Fixed in XHook

Every generalizable failure mode exposed by live `ACS.exe` testing was fixed directly inside `F:\Development\Tools\xHook` and covered with permanent x64 & x86 regression tests:

| # | Live Failure / Gap Observed | Root Cause | Upstream XHook Fix | Files Updated |
|---|---|---|---|---|
| 1 | Windows 10/11 `kernel32`/`user32` thunks (`48 FF 25 [RIP+disp32]`) misrelocated | Direct-branch relocation matched indirect memory `JMP`/`CALL` before RIP-relative memory operand handling | Require `operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE` for direct branches so indirect RIP thunks relocate cleanly | `src/hooks/hook_engine.cpp`, `tests/test_hooks_native.cpp` |
| 2 | Crash (`0xC0000409` `__fastfail(7)`) during hot `MidHook` attach/remove on `ACS.exe` | (a) `VirtualFree` / `RtlDeleteFunctionTable` freed trampoline while another thread's RIP was still in the stub; (b) dynamic `and rsp, -16` lacked `UWOP_SET_FPREG` (`RBX`) in x64 `UNWIND_INFO` | Added `WaitUntilNoThreadInRange()` thread-IP quiesce before freeing pages (retains page on timeout) + ABI-exact 18-byte `RBX` frame-pointer prolog in `UNWIND_INFO` | `src/hooks/hook_engine.cpp`, `src/hooks/mid_hook.cpp`, `tests/test_hooks_native.cpp` |
| 3 | Potential heap-lock deadlock during thread suspension | `std::vector<HANDLE>` could allocate on heap after first thread suspended | Pre-reserve `list.reserve(256)` prior to suspending any thread | `src/hooks/hook_engine.cpp` |
| 4 | Intra-module compiler tail-call thunks looked identical to foreign-mod hooks | `ForeignPatchInfo` lacked same-module vs cross-module distinction | Added `bool intra_module` metadata while preserving `detected = true` | `include/xhook/core/provenance.hpp`, `src/core/provenance.cpp` |
| 5 | Allocation on hot `_ReturnAddress()` provenance path | `ModuleTable::IsInModule` called `Find(&span)` copying `std::string name` | Implemented direct allocation-free range lookup inside `ModuleTable::IsInModule` | `src/core/provenance.cpp` |
| 6 | COM `ShadowVTableHook` destructor risked touching freed object after `Release() == 0` | `ScopedNativeVTable::DismissRestore()` skipped restore on exit but left `instance_` populated for `~ShadowVTableHook()` | Added `ShadowVTableHook::AbandonInstance()` invoked automatically by `DismissRestore()` | `include/xhook/hooks/vtable_hook.hpp`, `src/hooks/vtable_hook.cpp`, `tests/test_hooks_native.cpp` |
| 7 | FreeCam moved the player character simultaneously with camera flight | No reusable multi-owner OS input isolation lease existed in XHook | Built `xhook::intervention::InputIsolationController` & `ScopedInputIsolationLease` (SCIC `DemandRegistry`, lock-free span filter, release-safe RawInput/KeyState/XInput suppression, `PulseVirtualKey`, `ScopedBypass`, 0 bytes in game `.text`) | `include/xhook/intervention/input_lease.hpp`, `src/intervention/input_lease.cpp`, `tests/test_interventions.cpp` |
| 8 | Press Any Key froze when `dinput8_proxy` used `ShadowVTableHook` on `IDirectInput8` / `IDirectInputDevice8` | Windows `System32\dinput8.dll` enforces static `lpVtbl` pointer identity (`hresPvVtbl`), rejecting cloned vtables with `E_INVALIDARG` | Documented COM static-vtable identity rule on `ShadowVTableHook` and added live `dinput8` native vtable method `InlineHook` regression test across x64 & x86 | `include/xhook/hooks/vtable_hook.hpp`, `tests/test_hooks_native.cpp`, `Docs/Live_Validation_ACS_Syndicate.md` |
| 9 | HUD `InlineHook` at `ACS.exe+0x1D2E950` triggered background code-page verification after `Present` | Game code pages remain integrity-checked after startup | Added `xhook::target::FindVTablesBySlot` and moved HUD toggle to a data-only `ShadowVTableHook` on `UI3DPass` (`ACS.exe+0x6F22B48`, 5-slot vtable `0x142D35080`, slot 4 `+0x20` = `0x1D202D0 -> jmp 0x1D31F50`) with zero `.text` bytes modified | `include/xhook/core/target.hpp`, `src/core/target.cpp`, `tests/test_hooks_native.cpp`, `Docs/Live_Validation_ACS_Syndicate.md` |
| 10 | Automated unfocused menu advance needed clear channel attribution & hardware scan-code RawInput packets (`MakeCode`) alongside virtual-key & COM DirectInput8 polling | `InputIsolationController` lacked per-channel call counters and synthetic `WM_INPUT` delivery for RawInput consumers | Added lock-free `raw_input_calls`, `key_state_calls`, `xinput_calls`, `vk_pulse_hits` telemetry and `PostSyntheticRawKey` (`WM_INPUT` ring buffer serviced inside `GetRawInputData` detour) with x64/x86 regression tests; live telemetry (`kbd_calls: 8,521`, `pulse_hits: 696`, `raw_input_calls: 0`) also proved `ACS.exe` v1.51 advances menus via DirectInput8 `GetDeviceState(256)` when `Acquire`/`GetDeviceState` receive focus-consistent `DI_OK` | `include/xhook/intervention/input_lease.hpp`, `src/intervention/input_lease.cpp`, `tests/test_interventions.cpp` |

---

## 3. Architectural Pattern Proven: Zero-`.text`-Patch Bridge (100% Lifetime)

`ACS.exe` continuously verifies `.text` code pages both during startup initialization and asynchronously after D3D11 `Present`. Keeping zero bytes modified inside `ACS.exe .text` ensures uninterrupted stability across the full session:
1. **External OS/DLL Hooks Only at Startup:** `kernelbase` (Save Isolation + Fast Launch), `bink2w64`, `uplay_r1_loader64`, `user32` (`CursorLease` + `InputIsolationLease` with `PostSyntheticRawKey` + boot-scoped focus helpers covering `ACS.exe` and `System32\dinput8.dll`), `xinput9_1_0`, `dxgi` (`Present`/`ResizeBuffers`), and `dinput8` native-vtable-preserving `InlineHook` (`CreateDevice`/`Acquire`/`Poll`/`GetDeviceState`/`GetDeviceData`).
2. **D3D11 `Present` Deferred Readiness Gate:** Delays all `ACS.exe` memory reads and pointer resolution until `Present` fires and `.text`/`.rdata` are populated.
3. **Per-Instance `ShadowVTableHook` for Camera & HUD Handoff:** Clones the live heap `CameraInstance` vtable (slots 72 `+0x240` & 94 `+0x2F0`) AND discovers `UI3DPass` vtable (`0x142D35080`) via `FindVTablesBySlot` to clone live `UI3DPass` (`ACS.exe+0x6F22B48`, slot 4 `+0x20` -> `0x1D202D0 -> jmp 0x1D31F50`) — 0 `.text` bytes modified anywhere in `ACS.exe`.
4. **Native Data-Only Control:** World timestop/slow-mo uses native `AnvilClock` fields (`World+0x870`/`+0x920`, `scale_b` `+0x28`, `flag_b` `+0x45`, leaving `CameraClock` running); 60fps+ cloth & auto-pause use `GlobalOptions` data fields; HUD suppression toggles `GfxBaseRenderer` bucket flags (`+0x4EE`/`+0x4F4`) cleanly around `UI3DPass` slot 4.

---

## 4. Synthetic & Local Native Verification (x64 and x86)

Executed via:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File F:\Development\Tools\xHook\scripts\build.ps1 -Arch both -Config Release
```

- **`test_handoff_lease.exe`** (x64: 42/42 checks, x86: 42/42 checks): competing-owner arbitration, 6 engine-write preservation schedules + 2 negative controls, safe async release completion, in-callback release, stale-generation isolation, restoration-fault latching.
- **`test_hooks_native.exe`** (x64: 66/66 checks, x86: 58/58 checks): inline detours + RIP-relative relocation + x64 `48 FF 25` indirect thunk + live `kernel32!GetFileAttributesW`, foreign-hook fail-closed detection, mid-function XMM preservation + SEH fault unwind + 6-thread × 12-cycle hot attach/remove stress, `ShadowVTableHook` `vtable[-1]` prefix preservation + `AbandonInstance()` freed-page safety, `FindVTablesBySlot`, live `dinput8` native-vtable `InlineHook`, atomic `HookGroup` rollback, 8-worker `CallbackRundown` quiescence.
- **`test_interventions.exe`** (x64: 82/82 checks, x86: 82/82 checks): `DemandRegistry`, `ObservationChannel`, `SampleBarrier`, `CallScopeStack`, `SafePointQueue`, `ReadBatchSafe`, allocation-free `ModuleTable::IsInModule`, and live `InputIsolationController` / `ScopedInputIsolationLease` (`user32` hooks + multi-owner demand edges + `ScopedBypass` + `PulseVirtualKey` + `PostSyntheticRawKey` + lock-free per-channel call telemetry).

---

## 5. Live `ACS.exe` v1.51 Integration Evidence (Separately Reported)

Verified in full end-to-end live retail `ACS.exe` v1.51 execution (`director_status.json`, `director_log.txt`, and verified 1280×720 backbuffer PNG captures):
- **Zero Integrity Warnings / Zero Crashes (`0 .text bytes modified`):** Sustained `11,589` `Present` frames cleanly through startup, Title Screen, Main Menu, City of London loading corridor, and live Victorian London free roam.
- **Animated WPF Loader & Auto-Close (`SyndaciteDirectorLauncher.exe`):** Pressing Enter launches `ACS.exe` and smoothly fades out and exits (`elapsed=3.94s`, `loaderAutoClosed=True`).
- **Fast Launch:** 5 startup videos skipped (`Epilepsy.bk2`, `warning_disclaimer.bk2`, `PC_WarningSaving.bk2`, `UbisoftLogo.bk2`, `pc_twimtbp.bk2`).
- **Isolated 100% Free-Roam Save Profile:** Retail saves (`0x1.sav..0x4.sav`) verified byte-identical / untouched (`RetailSavesUntouched=True`), with live save I/O isolated inside `director_profile\saves\` (`save_redirects: 18`, `dlc_checks_granted: 44`).
- **Direct-to-Free-Roam Boot Automation:** Focus-scoped DirectInput8 (`kbd_calls: 8,521`, `pulse_hits: 696`, `dinput_devices: 16`) + stabilized world arrival detection (`IsInLiveLondonWorld` 2s dwell + camera proximity check) advanced cleanly through `Press Any Key` -> `CONTINUE` directly onto live Victorian London at `player_xyz = [434.10, 224.65, 12.29]` (`live_arrival.png`).
- **Connected Neutral Victorian Studio UI (`F2`):** Live-captured all 4 integrated tabs (`LENS`, `WORLD`, `STAGE`, `XHOOK`) in `London Slate` and `Victorian Brass` (`live_studio_lens.png`, `live_studio_world.png`, `live_studio_stage.png`, `live_studio_xhook.png`, `live_studio_brass.png`), showing `[OK] Anvil::CameraInstance(ShadowVTable)` and `[OK] Anvil::UI3DPass(ShadowVTable)` with smooth open/close animations.
- **FreeCam + Player Input Isolation (`ShadowVTableHook` + `InputIsolationLease`):** Attached live to `CameraInstance` (`camera_hits: 11,241`); nudging camera to `(440.60, 231.79, 18.78)` at `FOV=35°` over the River Thames while holding `W` produced `PlayerDelta=(0, 0, 0)` with `input_isolated=true` (`live_freecam_clean.png`).
- **Timestop & Zero-`.text`-Byte HUD Suppression:** `AnvilClock` timestop (`clock_updates: 411`) + `UI3DPass` slot-4 `ShadowVTableHook` (`uipass_instances: 1`, `hud_skips: 325`) removed 100% of game HUD elements (minimap, XP indicator, key prompts) while preserving the entire 3D River Thames scene (`live_hud_hidden.png`), held cleanly across 2.5s+ with zero crashes and restored cleanly afterward.
