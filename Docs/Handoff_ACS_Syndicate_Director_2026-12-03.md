# ACS Syndicate Director: handoff (3 Dec 2026)

> **Superseded the same evening.** The project is now a git repository; the current handoff is `HANDOFF.md` on the
> `studio-history-and-binds` branch of `m4rc3lsowhat/Syndacite-Director` (locally
> `F:\Development\Projects\Syndacite-Director\HANDOFF.md`). Decisions D1 to D8 below were amended by rulings R1 to R31 in
> that repository's `dev_handoff/LEDGER.md`. State at that point: world history implemented and unit tested through the hook
> layer (2125 checks, 0 failures), a hidden live test runner with one successful hidden boot, nothing installed in the game.

Work paused partway through Phase 1 to stay inside the usage limit. **Nothing from this pass is installed in the game or verified live.**
Everything below is synthetic evidence (compiles and unit tests) unless it says otherwise. The game still runs the previous build.

The binding design is [Design_ACS_Syndicate_Director_2026-12-03.md](Design_ACS_Syndicate_Director_2026-12-03.md). Its decisions D1 to D8 are final;
do not re-litigate them when resuming.

## Where everything is

The Syndacite-Director project is **not a git repository**. Its source changes exist only on local disk. The handoff folder holds a full checkpoint.

| What | Where |
|---|---|
| Project source | `F:\Development\Projects\Syndacite-Director` |
| Handoff folder (local, durable) | `F:\Development\Projects\Syndacite-Director\dev_handoff\2026-12-03\` |
| Binding design | `dev_handoff\2026-12-03\DESIGN.md` (same text as the design doc in this repo) |
| Investigation evidence | `dev_handoff\2026-12-03\investigation\inv_<topic>_inv.json` (investigator) and `inv_<topic>_ver.json` (adversarial verifier; wins on conflicts). Topics: ui-quality, npc-mangle-bucket, keyframe-jump, mgsv-campath-ux, auto-record, camera-keybinds |
| Pre-change baseline | `dev_handoff\2026-12-03\baseline_0312\` (src, tests, scripts, launcher as of the start of this pass) |
| Checkpoint of all changes | `dev_handoff\2026-12-03\phase1_checkpoint.patch` (baseline to current, 11 files, 4,364 lines) and `snapshot_current\` (plain copies of every changed or new file) |
| Private build helpers | `dev_handoff\2026-12-03\tools\compile_plugin.ps1` (full DLL + tests into a private folder) and `compile_unit.ps1` (one test driver) |
| Workflow scripts used | `dev_handoff\2026-12-03\workflows\*.js` (investigation, Phase 1, Phase 1b) |
| Agent narratives | `dev_handoff\2026-12-03\agent_notes\` (what each implementer and reviewer did, including the stopped ones) |
| Implementer reports | `dev_handoff\2026-12-03\reports\p1_campath_report.json`, `p1_history_report.json` |

## The user's requests (3 Dec) and where each stands

| Request | Root cause (verified) | Design | Code status |
|---|---|---|---|
| A bucket floats next to a bent-over dock worker | Only skeleton entities with 12 to 320 bones in three buckets are recorded. Props and carried items are never recorded, so on rewind the worker's pose changes while the bucket stays put | D4 props: 1 to 11 bones within 3 m of a tracked actor, cap 24 | The buffer supports a prop flag (`world_history.hpp`). The engine scan is not written (Phase 2) |
| The UI looks low quality | OversampleH=3/V=2 puts glyphs off the pixel grid at 1:1; small sizes (ui 14 px is about 7.9 pt); AddText at non-atlas sizes; stacked tabs use the small font; fit-to-screen silently stretches about 1.11x | D7, D8 | Not started (Phase 3) |
| Rebind roll and the other camera keys | Only 13 bind slots. Camera keys are hard-coded in TickFrame and the overlay. The launcher rewrote the ini with only 4 hotkeys | D6 | Table, loader, saver, key-name parsing, steal-and-clear and the CamHold table are done in `director_config.hpp`. The launcher no longer writes hotkeys. Engine polling (Phase 2) and the Keybinds tab (Phase 3) are not started |
| Adding a key jumps playback to a random part of the clip | `CaptureCurrentCameraKeyEase` advances `g_campath_time` by the key step, and the shared timeline time also drives world-take sampling. Also: the timeline duration is recomputed every frame, and `SetCampathTime` always overwrites the freecam pose | D1, D2, D3 | Core helpers are done in `camera_path.hpp`: SnapToFrame, FindKeyNear, UpsertKeyPose, collision-guarded UpdateKeyTime, and a 64-deep undo stack. The engine and timeline are not started |
| Make placing keys feel like MGSV-MVM | The MGSV model is studied in `inv_mgsv-campath-ux_*`: keys go at the current tick and the playhead stays put; fixed pixels per second; scrubbing never moves a flown camera | D1 to D3 | As above |
| Record automatically from load-in and scrub backwards and forwards | The legacy take stops at 30 s or 256 MB and then freezes the world. Recording and writeback are exclusive, the engine thread overwrites the playhead, and the world pause stops recording | D4 (always-on World History) | `WorldHistoryBuffer` is done: tiers, quantized bones, budget eviction and SampleAt. Arm, sample, review and go-live in the engine are not started |
| NPCs get mangled even while paused | Writeback runs every tick while a take exists and the world is frozen. A stale take is re-applied after unfreeze and refreeze. Writes are partial. Actors that only exist in the later frame are dropped. Roster churn at the 48 cap. Non-atomic D08 writes. The capture centre is read before the handoff applies the freecam pose. ClearWorldTake leaves the world frozen | D4 writeback rules, D5 | Not started (Phase 2) |
| F8 to record named takes | Not applicable | Deferred by the user until the Studio is finished | Not started |

## Completed in this pass

### Phase 0: investigation and design
- Six investigation topics, each with an investigator and an adversarial verifier. Results are in `investigation\`.
- The lead's design (D1 to D8, plus interfaces for every later phase) is in `DESIGN.md`.

### Phase 1: core headers (pure C++, unit-tested, not yet used by the engine or overlay)
1. **`src/core/camera_path.hpp`** (D1 core).
   - `kCampathFrameS`, `SnapToFrame`, `IsCutKey`.
   - EaseInOut rests only at the path ends and at cuts.
   - Time-weighted cardinal tangents; even spacing is bit-exact with the old sampler.
   - `FindKeyNear`, `UpsertKeyPose`, snapped and collision-guarded `UpdateKeyTime`, `OffsetTimes`, `RestoreKeys`.
   - `CampathUndoStack` (64 deep).
   - The CaptureKeyEase replace branch keeps a custom curve and ease.
   - Tests: `tests/campath_mgsv_tests.inc`.
2. **`src/core/world_history.hpp`** (D4 buffer).
   - Three tiers: full rate for the newest 10 s, every 2nd frame to 60 s, every 4th frame beyond.
   - 14-byte quantized bones with a raw fallback; 768 MB default budget with eviction; a recycle pool.
   - `SampleAt` merges actors by id, uses shortest-arc nlerp and holds across epochs.
   - `DropBefore`, `Fnv1a64`.
   - Tests: `tests/world_history_tests.inc`.
3. **`src/core/director_config.hpp`** (D6).
   - `kBindDefs` table over pointer-to-members, with groups and the D6 defaults; legacy ini names kept.
   - The `_alt` keys; ini values as hex, decimal or key names (`ParseVkToken`, the inverse of `VkCodeName`).
   - `AssignBind` steals and clears; `FindBindOwner`, `IsReservedBindVk`.
   - `CamHold` plus `MakeCameraHoldTable`, `BindGroupName`.
   - New settings with clamps: wheel mode, look sensitivity, invert Y, Space rises, world history auto/budget/radius/max actors/props.
   - Tests: `tests/keybind_table_tests.inc`.
4. **Launcher and installer ini handling** (D6).
   - `launcher/DirectorDeployment.cs` `SaveSettings` merge-writes launcher-owned keys only. It never writes `hotkey_*`, keeps comments and unknown keys, and writes to a temp file before replacing.
   - `ApplyStartupResolution` is removed.
   - While the game runs, the launcher defers the write and shows "Applies next launch" (`MainWindow.xaml.cs`), then flushes once the game exits.
   - `src/launcher/launcher_main.cpp` and `scripts/install.ps1` write the ini only when it is missing.
5. **`tests/test_syndicate_core.cpp`** gains sections 10 to 12, which include the three `.inc` files.

### Review fixes applied before the stop (no final report from either reviewer)
- **campath reviewer:** six fixes in `camera_path.hpp`, each with a regression test:
  - legacy capture refuses a non-finite time;
  - `OffsetTimes` refuses a shift that would overflow;
  - save and load keep frame-grid key times exact at large world-history times. Six significant digits had moved 10234 + 26/60 s by 2 frames;
  - loading never reuses key ids, including across undo.
- **history reviewer:**
  - a finite but very wide position range that would decode past FLT_MAX is stored raw instead of decoding to inf;
  - recycled frames no longer keep a past peak's capacity. The recycle threshold is 3x. Before the fix, a 2 MiB buffer held 14 frames of a sparse scene after a 40-actor peak. It now holds 158, the same as a buffer that only ever saw sparse frames;
  - frames far apart in time no longer produce a NaN interpolation alpha.

## Verification at handoff (synthetic only)

Run on 3 Dec after all agents were stopped, against the current project files:

| Check | Command | Result |
|---|---|---|
| Full plugin build and unit tests (private output folder) | `powershell -NoProfile -ExecutionPolicy Bypass -File dev_handoff\2026-12-03\tools\compile_plugin.ps1 -OutDir <private folder>` | All 7 plugin sources compile at /W4, `SyndaciteDirector.dll` links, `test_syndicate_core: 714 checks, 0 failures` |
| Launcher | `dotnet build launcher\SyndaciteDirectorLauncher.csproj -c Release -o <private folder> --nologo` | 0 warnings, 0 errors |
| Installer script | PowerShell parser on `scripts\install.ps1` (parsed, not run) | 0 parse errors |

Not run: `scripts\build.ps1` (it writes shared outputs), `scripts\install.ps1`, and any live probe.

## Unfinished work

### Phase 1 remainder
- **Binds review:** never ran. It needs an adversarial pass over `director_config.hpp`, `keybind_table_tests.inc`, both launcher files, `launcher_main.cpp` and `install.ps1`.
- **Campath and history reviews:** stopped midway. The fixes above are in and pass, but mutation testing was unfinished. Re-run both reviews against the current files.

### Phase 2: engine (`src/plugin/director_hooks.cpp`/`.hpp`, `src/plugin/anvil_discovery.cpp`)
Run two implementers one after the other (same file), then two read-only reviewers with different lenses (engine-thread safety; spec conformance and memory safety of the writeback), then a fixer. Do not edit the overlay in Phase 2. Keep source-compatible wrappers (`SetFlightKeybinds`, the take API) so `dx11_overlay.cpp` still compiles.
- **History engine (D4, D5):**
  - modes Off, Live, Review and ExitingReview;
  - `ArmWorldHistory`, `EnterReview`, `GoLive`, `SetTimestop` routing plus a private `SetTimestopRaw`;
  - actor registry and scan with props and epoch cuts;
  - 30 Hz batched sampling with pause dedupe; the capture centre is the freecam atomic;
  - writeback only in Review, with the at-head gate, identity checks, all-or-nothing writes, snapshot and restore, and `_InterlockedOr8` on D08;
  - debug flags (`write2a0`, `clear40`, `perframe`, `gate`); telemetry and `hist-diag`;
  - Clear History swaps the buffers out under the history mutex;
  - the legacy take API wraps history;
  - delete the engine-thread playhead write (old `director_hooks.cpp` 686-690);
  - review playback uses `g_review_rate`.
- **Campath and binds (D1, D2, D6 engine side):**
  - `SetPlayheadLocked`; the placement rule in `CaptureCurrentCameraKeyEase(ease, advance=false)`; `AppendCameraKey`;
  - the follow flag;
  - undo and redo with `PushCampathUndo`; `StepPlayheadFrames`, `JumpToAdjacentKey`;
  - `CameraBinds`/`SetCameraBinds` polled through the CamHold table in TickFrame. Remove the Q-descend and Space-as-fly-up special cases, and remove the boot-config re-push of flight binds in AttachEngineHooks.
- **RPCs:**
  - `hist-*` (info, review, live, time, play, rate, clear, actors, flag, diag, diag-read);
  - `campath-add <mode> [advance|stay]`, `campath-follow`, `campath-undo`, `campath-redo`, `campath-append`;
  - `keybind-set`, `keybind-list`, `keybind-reset`;
  - map the take-* RPCs onto history;
  - status JSON gains a `history` object and `campath_follow`.

### Phase 3: overlay (`src/plugin/dx11_overlay.cpp`)
- **E, timeline and interaction:**
  - the D3 view;
  - the history band, with LIVE and REVIEW pills and Go Live;
  - play/pause routing and the K/J handler;
  - relative, snapped key drags;
  - the graph viewer on the same view;
  - sidebar changes: undo/redo, the follow toggle, the Append key button;
  - shortcuts from the bind table;
  - auto-arm when auto-free-roam reaches Done, plus the fallback.
- **F, settings and quality:**
  - a Keybinds tab built from the table, with alt keycaps, steal-and-clear toasts and right-click reset;
  - wheel mode, look sensitivity, invert Y and Space rises;
  - Alt-key hygiene, with Alt+F4 still closing the game when neither freecam nor the Studio is on;
  - middle and X button double-click routing;
  - World History settings and the game resolution selector;
  - the D7 fonts and tabs, D8 Lens cleanup, and 1:1 fit before Fill.

### Phase 4: build, install, live verification
- `scripts\build.ps1 -Config Release`: all tests must pass.
- Install with `scripts\install.ps1 -Config Release` **only while ACS is closed**.
- Live checks, hands-off: no real mouse or keyboard input, no focus stealing; drive everything through `scripts\director-cli.ps1` RPCs and in-process ui-sim.
  1. Boot to free roam and confirm `hist-info` shows Live and growing.
  2. Fly with `cam-pose` near NPCs, then run `hist-review` and `hist-time`. Take screenshots and hold, checking for drift or mangling.
  3. Run `hist-diag`, then `hist-live`.
  4. Run `campath-add <mode> stay` and confirm the playhead is unchanged.
  5. Run `keybind-list` and `keybind-set`.
  6. Check that UI text is crisp at 1:1.
  7. Check `hist-actors` for props such as the bucket.
- Add a new section to `Docs/Live_Validation_ACS_Syndicate.md` that keeps synthetic and live evidence separate.

### Future (deferred by the user)
F8 to start and stop a named take that saves a clip from the history, including what the NPCs were doing.

## Known issues and risks
1. **None of the user's reported problems are fixed in the game yet.** The Phase 1 headers are not used by the engine or the overlay. The installed DLL is the previous build.
2. **Suspected compiler bug, unconfirmed.** The binds implementer saw one keybind test fail only at /O2, through `CamHoldDefIndex`, and passing at /Od. They rewrote the hold-table code and their driver now passes at /O2 (250 checks), as does the full /O2 test build at handoff. The /Od cross-check result was not recorded. It is not established whether this was an MSVC codegen bug or undefined behaviour in the earlier code. The binds review must settle it.
3. **The launcher's deferred-save flow is new and unexercised.** It builds, but the "Applies next launch" status and the flush after the game exits have not been run in the UI.
4. **Writeback safety is design-level only.** The identity checks, the D08 handling and the 2A0 write rest on live probe 13 and the investigation. Use `hist-diag` and the `hist-flag` switches to check them live before trusting Review writeback.
5. **Memory.** The default history budget is 768 MB inside the 64-bit game process. ACS's real headroom has not been measured. The setting allows 128 to 4096 MB.
6. **No version control on the project.** The only checkpoint is `dev_handoff\2026-12-03\` (baseline, patch, snapshot). Put the project under git before Phase 2.
7. **Build leftovers.** `launcher\bin` and `launcher\obj` exist in the project from `dotnet build`. They are harmless intermediate outputs.
8. **Temporary capture folders.** Live screenshots from the earlier probes were in the session's temporary folder and were not copied. Expect them to be gone.
9. **Resolution.** `plugin_main.cpp` still applies `launch_width`/`launch_height` (1600x900 by default) at boot, which was the user's earlier request. The launcher no longer forces it. The D7 selector (Phase 3) will expose it.

## How to resume
1. Read this file and the design doc. Skim `agent_notes\` for the stopped runs.
2. Confirm the tree is unchanged since the checkpoint. Run `compile_plugin.ps1` into a private folder and expect 714 checks and 0 failures. If anything differs, compare with `snapshot_current\`.
3. Finish Phase 1. The Phase 1b script is in `workflows\director-phase1b-core-*.js`:
   - change its `SCRATCH` constant to the handoff folder (the investigation files are under `investigation\`);
   - drop the `impl:binds` step, which is done;
   - run `review:binds`, plus fresh `review:campath` and `review:history`.
4. Phase 2, then Phase 3, then Phase 4, as described above. Give each agent the hard rules from the design's "Ground rules" section and the private build helpers, so no agent touches `build\x64-Release` or the game.

## Rules that still apply
- Tests never move or click the real mouse, never send real keystrokes and never focus windows. Use ui-sim, posted messages and CLI RPCs only.
- Never kill, replace or install the DLL while the user's own ACS session is running.
- Engine-thread code never takes `g_mutex` and never blocks.
- Report synthetic results and live evidence separately.
