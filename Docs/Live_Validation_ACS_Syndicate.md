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
| 11 | In-game Studio cursor stayed hidden/trapped (`DISCL_EXCLUSIVE`, thread-affine `ShowCursor`) and mouse clicks bled into camera/character controls | Cursor ownership lived downstream without reusable owning-thread `ShowCursor`/`WM_SETCURSOR` lease arbitration | Promoted `CursorLeaseController` / `ScopedCursorLease` into XHook (`user32` `SetCursorPos`/`ClipCursor`/`SetCursor`/`ShowCursor` hooks, `SyncOnWindowThread`, and `HandleWmSetCursor`); consumer paired it with DirectInput8 `SetCooperativeLevel` non-exclusive downgrade (`dinput8_proxy.cpp`) | `include/xhook/intervention/cursor_lease.hpp`, `src/intervention/cursor_lease.cpp`, `include/xhook/xhook.hpp`, `tests/test_interventions.cpp` |

---

## 3. Architectural Pattern Proven: Zero-`.text`-Patch Bridge (100% Lifetime)

`ACS.exe` continuously verifies `.text` code pages both during startup initialization and asynchronously after D3D11 `Present`. Keeping zero bytes modified inside `ACS.exe .text` ensures uninterrupted stability across the full session:
1. **External OS/DLL Hooks Only at Startup:** `kernelbase` (Save Isolation + Fast Launch), `bink2w64`, `uplay_r1_loader64`, `user32` (`SplashHijack` via `UpdateLayeredWindow`/`UpdateLayeredWindowIndirect` + `CursorLeaseController` + `InputIsolationController` with `PostSyntheticRawKey` + boot-scoped focus helpers covering `ACS.exe` and `System32\dinput8.dll`), `xinput9_1_0`, `dxgi` (`Present`/`ResizeBuffers`), and `dinput8` native-vtable-preserving `InlineHook` (`CreateDevice`/`SetCooperativeLevel`/`Acquire`/`Poll`/`GetDeviceState`/`GetDeviceData`).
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
- **`test_hooks_native.exe`** (x64: 75/75 checks, x86: 67/67 checks): inline detours + RIP-relative relocation + x64 `48 FF 25` indirect thunk + live `kernel32!GetFileAttributesW`, foreign-hook fail-closed detection, mid-function XMM preservation + SEH fault unwind + 6-thread × 12-cycle hot attach/remove stress, `ShadowVTableHook` `vtable[-1]` prefix preservation + `AbandonInstance()` freed-page safety, `FindVTablesBySlot`, live `dinput8` native-vtable `InlineHook`, atomic `HookGroup` rollback, 8-worker `CallbackRundown` quiescence.
- **`test_interventions.exe`** (x64: 103/103 checks, x86: 103/103 checks): `DemandRegistry`, `ObservationChannel`, `SampleBarrier`, `CallScopeStack`, `SafePointQueue`, `ReadBatchSafe`, allocation-free `ModuleTable::IsInModule`, live `InputIsolationController` / `ScopedInputIsolationLease` (`user32` hooks + multi-owner demand edges + `ScopedBypass` + `PulseVirtualKey` + `PostSyntheticRawKey` + lock-free per-channel call telemetry), and `CursorLeaseController` / `ScopedCursorLease` (`user32` cursor visibility/clipping + `SyncOnWindowThread` + `HandleWmSetCursor`).

---

## 5. Live `ACS.exe` v1.51 Integration Evidence (Separately Reported)

Verified in full end-to-end live retail `ACS.exe` v1.51 execution (`director_status.json`, `director_log.txt`, and scratch 1280×720 backbuffer PNG captures):
- **Zero Integrity Warnings / Zero Crashes (`0 .text bytes modified`):** Sustained `9,809` `Present` frames cleanly through startup, desktop splash, Title Screen, Main Menu, City of London loading corridor, and live Victorian London free roam.
- **Desktop Splash Screen Hijack (`SplashHijack`):** `user32!UpdateLayeredWindow` + `user32!UpdateLayeredWindowIndirect` replaced the `448×376` desktop `ScimitarSplashScreenWindow` with `director_splash.png` (`replaced_calls: 1`, `0 .text bytes modified`).
- **2-Tab Animated WPF Loader & Auto-Close (`SyndaciteDirectorLauncher.exe`):** Simplified to `01 RECENT CAPTURES` and `02 LAUNCH SETTINGS` (verified via `--capture` SoftwareOnly render), launches `ACS.exe`, fades out, and auto-closes cleanly.
- **Fast Launch:** 5 startup videos skipped (`videos_skipped: 5`: `Epilepsy.bk2`, `warning_disclaimer.bk2`, `PC_WarningSaving.bk2`, `UbisoftLogo.bk2`, `pc_twimtbp.bk2`).
- **Isolated 100% Free-Roam Save Profile:** Retail saves (`0x1.sav..0x4.sav`) verified untouched (`RetailSavesUntouched=True`), with live save I/O isolated inside `director_profile\saves\` (`save_redirects: 18`, `dlc_checks_granted: 44`).
- **Direct-to-Free-Roam Boot Automation:** Focus-scoped DirectInput8 (`kbd_calls: 7,622`, `mouse_calls: 9,810`, `pulse_hits: 664`, `autoroam_pulses: 29`) + world arrival detection (`auto_freeroam: "done"`) advanced cleanly through `Press Any Key` -> `CONTINUE` onto live Victorian London at `player_xyz = [434.10, 224.65, 12.29]`.
- **Opaque Outlined Native-Typography Unified Studio UI (`F2`):** Live-captured all 4 seamlessly connected inspector tabs (`Lens`, `World`, `Stage`, `XHook`) in `London Slate` and `Victorian Brass`, docked without gaps across Top Rail, Right Inspector (`360px`), and Bottom Timeline (`92px`), with crisp 1px button/control outlines and `[OK] Anvil::CameraInstance(ShadowVTable)` + `[OK] Anvil::UI3DPass(ShadowVTable)`.
- **Automatic Director-Mode HUD Suppression (`DemandRegistry` + `UI3DPass` ShadowVTable):** Composed multi-owner `hud_suppress` leases (`director_studio_mode`, `director_freecam`, and manual `director_hud_hide`): `ArrivalHudHidden=False` in gameplay, automatically flipped to `StudioHudHidden=True` (`hud_skips: 91 -> 758`) on entering Studio Mode (`F2`), automatically restored to `hud_hidden=False` on closing Studio (`PostStudioClose`), re-engaged cleanly during Freecam (`F3`) and Timestop (`hud_skips: 1,093`, `clock_updates: 158`), and released cleanly (`owners: []`) on exit.
- **Studio Cursor Lease & UI Click Isolation:** Opening Studio acquired `CursorLeaseController` (`hook_count: 4`, `demanded=True`, `show_bumps=1` while open; cleanly released `demanded: false, active_leases: 0` on close) paired with `ImGuiConfigFlags_NoMouseCursorChange` and `TickFrame` raw-delta gating (`UiMouseClickIsolation: PlayerDeltaSum=0 CamDeltaSum=0`). Note: during automated testing the Windows workstation desktop was locked (`Winlogon`), so Win32 `GetCursorInfo` hardware readback (`os_cursor_showing`) returned `err=5 ERROR_ACCESS_DENIED`; interactive cursor visibility on an unlocked desktop should be verified visually by the user.
- **FreeCam + Player Input Isolation (`ShadowVTableHook` + `InputIsolationController`):** Attached live to `CameraInstance` (`camera_hits: 9,503`); nudging camera over the River Thames while holding `W` produced `PlayerDelta=(0, 0, 0)` with clean HUD-free framing and clean release back to gameplay controls.

---

## 6. Studio Window Chrome, Resizing and UI Simulation (2026-12-02)

### Synthetic (no game process)

- **`test_syndicate_core.exe`** (25/25 checks), built and run by `scripts\build.ps1 -Config Release` in `F:\Development\Projects\Syndacite-Director`: aspect-locked `WM_SIZING` geometry for side and corner edges (`core/window_geometry.hpp`), fit-to-screen placement for height-bound and width-bound work areas, and `ui_inspector_width` / `ui_timeline_height` / `ui_custom_cursor` ini round-trips with clamping.

### Live `ACS.exe` v1.51 (hands-off)

The live probes drive the Studio through an in-process simulated ImGui mouse (RPC `ui-sim on|move|click|dblclick|drag|off`) and posted window messages. They never move or click the user's pointer.

- **ACS does not resize its swap chain:** `ResizeBuffers` is called once at boot (`1904×1041`) and never on window resize. The Studio lays out in client pixels and scales its draw data to the backbuffer.
- **ACS stops presenting while maximized:** the `present_calls` count stops increasing within about 0.7 s of `SW_MAXIMIZE`, both with the native frame (Studio closed) and with the Studio chrome. The chrome therefore drops `WS_MAXIMIZEBOX`, and the caption's maximize button, caption double-clicks and `SC_MAXIMIZE` all fit the window to the work area as a normal window (`client 1888×1032`, matching the synthetic expectation). A second press restores the previous rect.
- **Custom title bar:** with the Studio open, the client rect stays in place (`ClientUnchangedOnOpen=True`, `ClientRestoredOnClose=True`). `WM_NCHITTEST` returns brand=`HTCAPTION`, rail buttons=`HTCLIENT`, rail gap=`HTCAPTION`, left edge=`HTLEFT`.
- **Aspect lock:** in one earlier probe, a left-edge drag injected through the OS mouse gave a `1699×929` client (aspect 1.8288 against the backbuffer's 1.8290).
- **Splitters (simulated input):**
  - Hovering the seams selects `ResizeEW` (inspector) and `ResizeNS` (timeline).
  - The drags gave `inspector_width 360→583` and `timeline_height 92→232`.
  - Double-clicking the seams reset both to `360` / `92`.
- **Cursor:** the Studio cursor set is built from the system cursors at their native size and hotspot (1:1). It was reviewed through the `cursor-preview` RPC (rendered in-process), not by reading back the user's pointer.

## 7. Freecam Input, Studio Drag Loop, Font Density and Boot Curtain (2026-12-02)

### Synthetic (no game process)

- `test_syndicate_core`: 29 checks, 0 failures.
- The new `geometry::DragWindowRect` checks cover:
  - a caption move keeps the window size;
  - edge and corner drags keep the backbuffer aspect;
  - the left edge stops at the 960 px minimum width.

### Live `ACS.exe` v1.51 (hands-off)

All live input came from `ui-sim` or messages posted to the window. No `SetCursorPos`, `mouse_event`, `keybd_event` or `SetForegroundWindow` was used. Probes 10–11 also dropped the launcher focus call.

- **Freecam right-button look (simulated right button):**
  - A 240×60 px drag over the game image changed yaw by −33.6° and pitch by −8.4° (0.14°/px).
  - A right drag that started on the inspector left the pose unchanged.
- **Studio drag loop (posted `WM_APP+0x46`):**
  - Dragging the right edge took the client from 1904×1041 to 1364×746 with the aspect kept. About 197 frames were presented during the 1.47 s drag.
  - A caption move changed the window position only.
  - The client was restored exactly when the Studio closed.
- **Font density:**
  - The atlas was rebuilt at 1.375× for the 1364×746 client and at 1.0× after restore.
  - Backbuffer captures show sharp text at the small size.
  - The game picture itself is still stretched by DWM, because ACS never calls `ResizeBuffers`.
- **Boot curtain:**
  - The curtain was up from the first D3D frame until `auto_freeroam=done`, then the iris opened (`boot_curtain` 1 → 2 → 3).
  - Captures at 14 s, 25 s and 35 s show only the curtain.
  - The Director-branded launcher splash (a separate layered window) still shows before the first D3D frame.
- **Boot cursor guard:**
  - Probe 10 armed the guard at menu skip and saw one confined sample (t = 9 s) before the guard was active.
  - Probe 11 armed it at install: 17 of 17 clip samples were free, and 16 game cursor calls were suppressed.

## 8. Auto-Freecam RMB Hold, Campath Suite & Customizable Keybinds (2026-12-02)

### Synthetic (no game process)

- `test_syndicate_core`: **63 checks, 0 failures** (`x64-Release`), covering:
  - `CameraPath` cardinal spline tension, shortest-arc unwrapped yaw/roll splines, `EaseInOut` smoothstep, cut boundaries, `RetimeEvenSpeed`, `ScaleDuration`, `DuplicateKey`/`UpdateKeyTime`/`RemoveKey`, `.campath` file save/load round-trip, and `ProjectWorldToScreen` 3D-to-2D AnvilNext 2.0 viewport projection.
  - `DirectorConfig` customizable keybinds (`hotkey_overlay`..`hotkey_fly_slow`, dual Play/Pause defaults `Space` and `N`, flight defaults `Ctrl` descend / `Shift` speed boost), `NormalizeVkCode`, `VkCodeName`, and `.ini` persistence round-trip.

### Live `ACS.exe` v1.51 (hands-off)

All live input came strictly from `ui-sim`, RPC commands, and posted `WM_KEYDOWN` messages (zero `SetCursorPos`, `mouse_event`, `keybd_event`, or `SetForegroundWindow` calls):

- **RMB press-and-hold auto-freecam entry (`UpdateFreecamLook`):**
  - Starting with `freecam=False` (`yaw=170.98°`, `pitch=-9.53°`), simulated `ui-sim rdrag 320 340 540 290 22` over the game viewport automatically engaged Freecam (`freecam=True`, `lookSessions=1`) and rotated the camera (`dYaw=30.8°`, `dPitch=7.0°`).
- **Campath authoring, right-hand `Path` tab, 3D viewport spline & timeline cleanup:**
  - Authored 4 keyframes (`Smooth`, `Ease`, `Smooth`, `Cut`), verified `campath-save` -> `campath-clear` -> `campath-load` restored `key_count=4, duration=6.0 s`.
  - Visually confirmed `live_path_tab.png`: all 4 keyframes listed in the right-hand `Path` tab (`Go`/`Set`/`X` per row), projected 3D spline ribbon with numbered `#1..#4` diamond markers (dashed cut segment `#3 -> #4`) aligned over Victorian London, and `Add Key`/`Add Cut` removed from the bottom timeline top bar.
- **Dual Play/Pause binds (`Space` and `N`):**
  - Posted `WM_KEYDOWN` sequences proved both binds toggle playback cleanly: `Space` (`playing=True, t=0.78 s`) -> `N` (`playing=False, t=0.92 s`) -> `N` (`playing=True, t=1.63 s`) -> `Space` (`playing=False, t=1.79 s`).
- **Customizable `Keys` tab & dynamic keycaps:**
  - Rebinding `timestop` to `0x75` (`F6`) updated `overlay.hotkeys.timestop="F6"`, persisted to `syndacite_director.ini`, and dynamically updated both the `Keys` tab row and the top bar `Freeze [F6]` keycap before resetting cleanly back to `F4`.
- **Clean teardown:** `RetailSavesUntouched=True`, `RemainingACS=0`.

## 9. Timeline Speed Slider, Clean `Path` Tab & Keyframe Graph Viewer (2026-12-02)

### Synthetic (no game process)

- `test_syndicate_core`: **81 checks, 0 failures** (`x64-Release`, +18 new checks), covering:
  - `EvaluateCubicBezier` Newton-Raphson + bisection timing solver: exact endpoints (`0 -> 0`, `1 -> 1`), linear identity, Ease-In lag (`u(0.5) < 0.35`), Ease-Out lead (`u(0.5) > 0.65`), and Whip curve hold/snap behavior.
  - `CameraPath::UpdateKeyBezier` driving `CameraPath::Sample` (verified Ease-In lags linear midpoint and Ease-Out leads linear midpoint across position & FOV) and `.campath` v3 file save/load round-trip preserving custom `(cx1, cy1, cx2, cy2, custom_curve)` handles alongside playback speed.

### Live `ACS.exe` v1.51 (hands-off)

All live input came strictly from `ui-sim` and RPC commands (zero `SetCursorPos`, `mouse_event`, `keybd_event`, or `SetForegroundWindow` calls):

- **Middle-Left Sliding `Campaths` Drawer, Peeking Edge Tab & RTSLytics-Matched Clockwork Backdrop:**
  - Rebuilt `DrawLeftCampathsSidebar` as a middle-left flush-docked sliding drawer (`x = 0`, soft `11 px` rounded right corners, open left seam, directional top/right/bottom shadows) that starts **hidden by default**, smoothly slides out/retracts via a semicircular arrow handle partially tucked into the left screen edge (`x = 0..22`, fused flush onto the drawer seam when extended, with 180° animated chevron rotation and an amber tally dot when keyframes are tucked away), and **auto-opens** when placing a campath keyframe.
  - Matched `RTSLYTICS`'s `.rts-app-backdrop` + `.rts-app-atmosphere` treatment on the weathered-steel clockwork gear backdrop (`assets/director_ui_bg.png`, deployed alongside `SyndaciteDirector.dll`): pure desaturated grayscale (`grayscale(1)`), delicate `[1, 2, 1]/4` `0.5px`-style micro-blur (crisp engraved detail without heavy blurry smear), `brightness(0.42) contrast(1.08)`, `50%` opacity over the dark base, and a `0.72 -> 0.82` vertical slate veil across the Top Viewfinder Rail, Right Inspector (+ active tab), Bottom Timeline Deck, and Left Campaths Drawer — keeping inspector cards opaque (`1.0`).
  - Restored full `231 px` timeline height (`ui_timeline_height=231`) and made the timeline scrub well (`0.36`) and graph well (`0.48`) translucent over the engraved clockwork backdrop (with vertical second gridlines and sculpted keyframe clip-span ribbons) so the timeline no longer renders as a flat solid-black box.
  - Verified hands-off in `ACS.exe`: `DefaultClosed` (`open=False, btn=11,428`) -> `ui-sim click 11 428` (`open=True, btn=223,428`) -> `ui-sim click 223 428` (`open=False`) -> `campath-add` x 4 auto-opened (`open=True, keys=4`) -> `Graph` expanded cleanly -> `ui-sim click 223 428` retracted cleanly with keys preserved (`open=False, keys=4`).
  - Rebuilt the timeline header into two flush-aligned, identically spaced clusters (`28 px` height, `6 px` gaps) with `Rewind` removed: Left (`[Play] [Speed 0.25..1.0] [Loop]`) and Right (`[00:01.15 | 8.0 s | 4 keys] [Graph] [Play Cinematic]`), where `Play Cinematic` rewinds to key #1, hides Studio UI & game HUD, and starts full-screen playback.
  - Simulated click (`ui-sim click 156 827`) directly on the speed slider next to `Play` updated `director.campath.speed` from `1.00x` to `0.55x` with amber slow-motion highlight.
- **Zero-duplication right-hand `Path` tab:**
  - Removed `Keyframes (N)`, `Edit Key`, `Add Key`/`Add Cut`, `Default Transition`, `Loop playback`, `Even Speed`/`0.75x Time`/`1.25x Time`, and `Close/Customize Keyframe Graph` from the right `Path` tab, keeping only `Campath Authoring` metrics, `Spline Tension`, `Key Interval`, `Show 3D path preview`, and `Saved Campaths` (`live_path_clean.png`).
- **Valorant Director / MGSV Director Campath Graph & Preset Bar (`Graph` toggle above timeline):**
  - Toggling `Graph` ON (`campath-graph 1 0`) auto-expanded the timeline deck cleanly from `231 px` -> `276 px` (`graph_view=True, graph_channel=0`) into the default `Curves` view ported from `MGSV-Director` / `Valorant Director` (`CampathGraph`): 8 color-coded channels (`X`, `Y`, `Z`, `Yaw`, `Pitch`, `Roll` [hidden by default], `FOV`, and filled `Speed m/s` area silhouette), clickable left channel legend with live playhead readouts (`X 435.18 m`, `Y 216.64 m`, `Z 16.92 m`, `Yaw 161.6°`, `Pitch -17.2°`, `Roll -6.7°`, `FOV 38.4°`, `Speed 6.66 m/s`), Shift-constrained 2D keyframe dragging, and floating hover/drag key card (`live_graph_curves.png`).
  - Shared top preset bar matches `MGSV-MVM` / `MGSV-Director` (`SequencerRanges` + `WorkbenchCameraAuthoring`): segment ease presets (`Linear`, `Ease In / Out`, `Ease In`, `Ease Out`, `Smooth`) and path-wide chips (`Ease Ends`, `Ease All`, `Clear Eases`), active across both `Curves` and `Ease` modes.
  - Switching to `Ease` mode (`campath-graph 1 1`, `live_graph_ease.png`) opens the per-segment cubic-bezier tangent handle editor (`P1`/`P2` draggable handles + velocity derivative silhouette + live playhead sample dot).
  - Toggling `Graph` OFF (`campath-graph 0`) cleanly restored the prior timeline deck height (`276 px` -> `231 px`).
- **Clean teardown:** `RetailSavesUntouched=True`, `RemainingACS=0`, `NewRuntimeCaptures=0`.

## 10. Actor-Based Environment (Native Player Removal), Unified Pause/Freeze, Mouse 3 Binds & Timeline Fixes (2026-12-03)

### Synthetic (no game process)

- `test_syndicate_core`: **95 checks, 0 failures** (`x64-Release`, 0 compiler warnings), adding verification for `VkCodeName` on `VK_MBUTTON` (`0x04 -> "Mouse 3"`), `VK_XBUTTON1` (`0x05 -> "Mouse 4"`), `VK_XBUTTON2` (`0x06 -> "Mouse 5"`), and `.ini` save/load persistence for `hotkey_add_key=0x04`.
- `test_actor_scene`: **161 checks, 0 failures** (`x64-Release`), verifying Studio actor mark placement, movement, animation cue compatibility, and `.actorscene` file persistence.

### Live `ACS.exe` v1.51 (hands-off)

All live input came strictly from `ui-sim`, RPC commands, and posted Win32 messages (`WM_KEYDOWN`, `WM_MBUTTONDOWN`), with zero `SetCursorPos`, `mouse_event`, `keybd_event`, or `SetForegroundWindow` calls, and **0 `.text` bytes patched**:

- **Native Player Character Removal (`Entity::UpdateVisibility`, 0 `.text` bytes patched):**
  - Reverse-engineered `PlayerEntity` (`*(World + 0xE0)`) visibility propagation: setting bit 7 (`0x80`) of `[PlayerEntity + 0x98]` and invoking `PlayerEntity->vtable[43]` (`+0x158`, `RVA 0x17772E0`, read-only preimage verified `40 56 57 41 57 48 83 EC 20`) on the engine tick via `SafePointQueue` inside `DetourCameraSlotUpdate` recursively propagates bit 16 to all scene-hierarchy children and attached equipment/weapon entities (`[this + 0x172]`) and invokes `Entity::SyncRenderProxyFlags` (`0x1754460`) to suppress `[RenderEntityProxy + 0xA8]` bit 8 (`0x100`).
  - Verified on arrival in Victorian London (`ARRIVAL: player_hidden=True, player_vis_flag_set=True, hide_applies=6, freecam=True, hud_hidden=True`) and via controlled same-pose A/B captures (`player-hide 1` -> `player-hide 0` -> `player-hide 1`, `applies: 6 -> 7 -> 8`): player body, coat, gauntlet, equipment, and ground shadow vanish completely while London world streaming, NPCs, and carriages remain active.
  - Cleaned up player-centric Studio UI (`Char Lock`, `Lock character input in Freecam`, `Player X/Y/Z`, `Bring Character to Camera`, `Roof Hop`, `Sky Hop`, `At player`) in favor of `Actor Blocking`, `London Camera Stage` (`Cam X/Y/Z`, `Elevate +5m`, `Aerial +20m`), and camera-warping `Bookmarks` (with silent streaming-anchor sync).
- **Unified World Pause / Resume & Freeze (0 keyframes required):**
  - With `key_count=0`, verified `Space` (`timestop=True, campath_playing=False`) -> `N` (`timestop=False`) -> `F4` (`timestop=True`) -> Timeline `Play/Pause` button click (`timestop=False`), with zero `"Add at least 2 keyframes to play a campath"` errors.
- **Mouse 3 (`VK_MBUTTON`) Keybind Capture & Execution:**
  - Intercepted `WM_MBUTTONDOWN` / `WM_XBUTTONDOWN` before ImGui WndProc consumption and removed `VK_MBUTTON` from the closed-Studio camera-drag fallback.
  - Verified binding `add_key` to `0x04` (`overlay.hotkeys.add_key="Mouse 3"`), then posted a live `WM_MBUTTONDOWN` message to `ACS.exe` and confirmed `key_count: 0 -> 1` and `campath_drawer_open=True`.
- **1-Campath Drawer Layout Fix, Orange Tick Removal & Enlarged Timescale Slider:**
  - Fixed `DrawLeftCampathsSidebar` `list_h` (`std::max(kRowH, side_h - kBaseH)`) so `Save Path`, `Delete`, and `Clear All` render completely unclipped at `1 placed`; removed the amber left bar on `Campath 1` and amber highlight on keyframe #1.
  - Enlarged the Timeline Timescale slider (`304×36 px`, `13 px` monospace `0.25 · 0.5 · 0.75 · 1.0` stops and `14 px` readout) and wired it to `DirectorHooks::SetTimescale`; simulated click at `(191, 856)` updated live `director.timescale` from `1.00` to `0.54` (synced with `World` tab).
- **Zero-`.text`-Patch Receipts & Clean Teardown:** `Anvil::CameraInstance(ShadowVTable)` (`stolen_bytes=0, sealed=true`) and `Anvil::UI3DPass(ShadowVTable)` (`stolen_bytes=0, sealed=true`); `RemainingTargetProcs=0`, `NewRuntimeCaptures=0`, `RetailSavesUntouched=True`.

## 11. Fast Menu Boot, 1600×900 Startup, Freecam Scroll FOV / `-/+` Speed, `Actors` + `P-List`, `Settings` Tab & World Rewind Recon (2026-12-03)

### Synthetic (no game process)

- `test_syndicate_core`: **100 checks, 0 failures** (`x64-Release`, 0 compiler warnings), adding checks for empty initial `BookmarkStore` + `Remove()` and `launch_width=1600` / `launch_height=900` `DirectorConfig` INI persistence.
- `test_actor_scene`: **161 checks, 0 failures**.

### Live `ACS.exe` v1.51 (hands-off)

- **1600×900 startup resolution & 8× boot-menu fast-forward:**
  - `ApplyStartupResolutionToAcIni` (early `dinput8` bootstrap + `DirectorDeployment.ApplyStartupResolution`) booted `ACS.exe` cleanly at **`backbuffer=1600x900, client=1600x900`** windowed.
  - Native `AnvilClock` (`WorldClock0` / `WorldClock2` `scale_b = 8.0f`, 0 `.text` bytes) during boot menus plus tightened `AutoRoam` cadence (`800 ms` initial wait, `350 ms` pulse interval, `700 ms` London settle) reached live London in **`48.21 s`** and automatically restored `timescale=1.000000` on the first live London frame.
- **Freecam controls & naming:**
  - Renamed `"Dutch Roll"` -> `"Roll"` in `Lens`.
  - Posted `WM_MOUSEWHEEL` (`+120` × 2 -> `-120` × 2) over the live viewport changed FOV cleanly: **`44.59° -> 39.59° -> 44.59°`**.
  - Posted `WM_KEYDOWN` (`VK_OEM_PLUS` × 2 -> `VK_OEM_MINUS` × 2) stepped flight speed cleanly: **`12.00 -> 16.71 -> 12.00 m/s`**.
- **5-tab Studio layout (`Lens | Path | World | Actors | Settings`):**
  - Replaced `Stage` with `Actors` + dynamic **`P-List`** (hidden at `count=0`, revealed on placing actors: verified `count: 0 -> 2` with inline remove & Selected Actor transform/animation controls).
  - Consolidated `Keys` and `XHook` into `Settings` (`Keybinds | XHook` segmented switcher, verified `subtab=0 -> 1`).
- **World Rewind / Living-NPC Take Recording Recon (read-only `.rdata` + live `World` / `PlayerEntity` inspection):**
  - Confirmed AnvilNext 2.0 separates `SkeletonComponent` (`0x2B17978`, `PackedQuat24`) from `IAnimationComponent::UpdateTime` (`0x2CD4551`), `IAnimationComponent::AnimUpdateBones` (`0x2CD45D1`), `IAnimationComponent::AnimUpdateBonesAfterCamera` (`0x2CD43E1`), and `IAnimationComponent::AnimUpdateBonesFacial`.
  - Conclusion: AnvilNext 2.0 cannot run simulation backwards (`dt < 0`), **but** a **Nearby NPC/Prop Pose + Skeleton Take Recorder** (the same `MWS1` per-tick root-transform + bone-pose ring buffer used in `MGSV-MVM`) is architecturally feasible in `ACS.exe` by recording nearby `Entity` world matrices + `SkeletonComponent` bone arrays during forward playback and writing/interpolating them back during paused timeline scrubbing.
- **Clean teardown:** `RemainingACS=0`.

## 12. Living-London World Take Recorder & Frame-Accurate NPC Timeline Rewind (2026-12-03)

### Synthetic (no game process)

- `test_syndicate_core`: **117 checks, 0 failures** (`x64-Release`, 0 compiler warnings, +17 new checks), covering `WorldTakeRecorder` (`src/core/world_take_recorder.hpp`):
  - Exact 32-byte `BonePose` binary layout (`static_assert(sizeof == 32)`).
  - 360° `QuatFromRowMajorMat3x4` <-> `RowMajorMat3x4FromQuat` round-trip matching `ACS.exe` `Entity + 0x30..+0x5F`.
  - Opposite-hemisphere shortest-arc `NlerpQuat4Shortest` bone interpolation without flip glitches.
  - O(N) sorted two-pointer entity merge, forward & reverse timeline scrubbing (`t = 0.5 -> 0.0 -> 2.0`), duration clamp, and `Clear()` memory release.
- `test_actor_scene`: **161 checks, 0 failures** (`x64-Release`).

### Live `ACS.exe` v1.51 (hands-off, 0 `.text` bytes patched)

All live probes ran strictly via RPC (`director_cmd.txt`), with zero `SetCursorPos`, `mouse_event`, `keybd_event`, or `SetForegroundWindow` calls, and **0 `.text` bytes patched** (`Anvil::CameraInstance(ShadowVTable)` `stolen_bytes=0`):

- **Live AnvilNext 2.0 NPC & Skeleton Memory Layout (data-only reads/writes):**
  - `World` component bucket table at `World + 0x168` (stride `0x18`): `World + 0x3A8` (`B[24]`, ~196 animated human/crowd components), `World + 0x4B0` (`B[35]`, ~27 complex/guard/dockworker components), and `World + 0x318` (`B[18]`, ~420 crowd/skeleton components), each pointing to owner `Entity*` at `comp + 0x18` (`Entity` vtable `0x2C93950`).
  - `SkeletonComponent` (vtable `0x2B19EC0`) resolved via `Entity->CompArr[*(uint8_t*)(Entity + 0x172)]`: root transform at `+0x140/+0x150`, `LocalPose` at `+0x290`, `WorldPose` at `+0x298`, `PrevWorldPose` at `+0x2A0`, and skinning/pose dirty flags at `+0xD08` (`|= 0x80`).
  - `Pose` stores `SkeletonResource*` at `+0x170` (`*(uint16_t*)(res + 0x5A) = bone_count`, 249–313 bones for in-frustum complex NPCs, 25 bones for distant crowd LOD) and 32-byte `BonePose` arrays at `+0x178` (`float pos[4], quat[4]`).
  - Rewind writeback executes on the engine thread inside `DetourCameraSlotUpdate` under `Timestop=true`: writes row-major 3×4 rotation (`Entity + 0x30..+0x5F`), invokes native `Entity::SetWorldPosition` (`0x1C4D330`) to sync hierarchy/render-proxy/shadows/attached props, writes interpolated `LocalPose` + `WorldPose` + `PrevWorldPose` bone arrays, and flags `[SkeletonComponent + 0xD08] |= 0x80`.
- **Live Rewind Proof A (Dockside Barge Workers — Full Skeleton + Cast Shadow Rewind):**
  - Captured **48 live NPCs, 3,815 bones, 133 frames, 4.93 s** (`31.8 MB`, `bone_deltas=943`, `stolen_bytes=0`).
  - Locked close-up captures on barge worker `0xC6D764670` (286 bones, `bone_delta = 0.8713 m`) at `t = 4.78 s -> 2.39 s -> 0.10 s -> 4.78 s` visually verified smooth full-body hunch/stand reversal with synchronized tool angle and barge-deck shadow; earlier wide dockside captures (`4.63 s`, 5,060 bones) also confirmed simultaneous multi-NPC arm-raise/broom-sweep rewind (`0xC69E8FBA0` 313 bones, `0xC66C2A360` 283 bones, `0xC57DA4670` 249 bones) and `0.0000 m` deterministic position repeat error across a `5.341 m` travel span (`0xC5C868B80`).
  - Verified live `take-play 1` forward take playback (`playing=True, time=1.109 s, timestop=True, applies=642`) while live AI remains frozen.
- **Live Rewind Proof B (Victorian Cobblestone Street — Walking Pedestrian + Multi-NPC Rewind):**
  - Captured **48 live NPCs, 5,906 bones, 124 frames, 4.86 s** (`42.2 MB`).
  - Locked street-overview captures at `t = 4.71 s -> 2.36 s -> 0.10 s -> 4.71 s` visually proved walking sidewalk pedestrian `0xC6D4E0FA0` (256 bones, `travel = 1.85 m`, `bone_delta = 1.0951 m`) rewinding from off-screen past the brick corner -> mid-stride turning the corner -> back down the sunlit sidewalk, simultaneously with the sweeping Warehouse C dockworker (`0xC6B6D06A0` / `0xC6CBEB210`) and gesturing Rooks gang members, with pixel-identical return at `t = 4.71 s` repeat.
  - Known scope note: vehicle/carriage hulls (and seated drivers parented to moving carriages, e.g. `0xC63092D50` on the background horse-drawn wagon) are not in the human skeleton buckets and remain frozen at end-of-take position.
- **Studio Timeline UI & Teardown:**
  - Verified `[Record Take]` / red `[Stop X.Xs]` and `[Clear Take]` controls on the Timeline header plus the `WORLD TAKE · 4.9s · 48 NPCs · scrub to rewind` clip lane cleanly at `1600×900` (`verify_rewind_studio_final.png`).
  - Verified `take-clear` (`has_take=False`), `RetailSavesUntouched=True`, and `RemainingACS=0`.
