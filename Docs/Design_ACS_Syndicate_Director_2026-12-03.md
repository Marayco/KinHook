# Syndacite-Director: implementation design (Dec 3 2026 pass)

The project is at `F:\Development\Projects\Syndacite-Director`. It is not a git repo. A baseline copy is in
`F:\Development\Projects\Syndacite-Director\dev_handoff\2026-12-03\baseline_0312`
(src, tests, scripts, launcher). Diff against it to see what changed.

The evidence behind every decision is in `dev_handoff\2026-12-03\investigation\`, as `inv_<topic>_inv.json` (investigator) and `inv_<topic>_ver.json`
(adversarial verifier). The topics are ui-quality, npc-mangle-bucket, keyframe-jump, mgsv-campath-ux, auto-record and camera-keybinds.
Read the topics that touch your slice. Where the verifier corrected the investigator, the verifier wins.

## Ground rules (all agents)
- Do not launch, kill or inject into ACS.exe. Do not run `scripts/install.ps1`. Do not send mouse or keyboard input. Do not focus windows.
- Keep each file's existing line endings: LF in src and tests, CRLF in `third_party/imgui`. Use the Edit tool for exact replacements.
- C++17, MSVC /W4, no new third-party dependencies.
- Engine-thread code (`DetourCameraSlotUpdate`) never takes `g_mutex` and never blocks. It may only `try_lock` other mutexes. `SetTimestop` and HUD lease
  changes happen on the render thread (`TickFrame`) or the caller thread, never in the engine callback.
- Report synthetic results (unit tests, compile) only. Nothing in this pass is verified live until the lead runs the live probes.

## Decisions (made by the lead; do not re-litigate)

### D1. Keyframe placement (MGSV parity, fixes "adding a key flicks playback")
- Adding a key (K, J for a cut, a bound Mouse 3, or a timeline double-click) never moves the playhead.
- The placement time is the playhead snapped to 1/60 s.
  - While world history is Live, the playhead is the live edge, so keys are stamped at the current world time.
  - In Review, or with history off, the playhead is wherever the user left it.
- If a key already lies within half a frame of that time, **update that key's pose only**: keep its ease, Bezier curve and custom flag.
  J converts it to a Cut. Toast: "Updated key #n". Otherwise insert a new key. Toast: "Added key #n".
- Refuse with a toast while a cinematic campath plays: "Stop the cinematic to add keys". If history playback is running in Review, pause it first, then capture.
- RPC `campath-add <mode> [advance|stay]` keeps the legacy +step advance by default (`advance`), so old scripts still work. `stay` uses the new rule.
- The "Key Interval" slider becomes "Append gap". It is used only by a new explicit **Append key** action (a Path-tab button plus an unbound
  `append_key` bind): new key at `max(playhead, last_key + gap)`, after which the playhead seeks there.
- Single helper `SetPlayheadLocked(double t)` (holds `g_pose_mutex`). It writes `g_campath_time` and `g_timeline_time_atomic` together and is used
  everywhere the playhead changes. This fixes the desync in ClearCameraPath, ScaleCameraPathDuration and LoadCameraPath. ClearCameraPath leaves the
  playhead alone while history or a take exists.

### D2. Camera follow flag (scrubbing never overwrites a camera you are flying)
- `std::atomic<bool> g_campath_follow{true}`. `SetCampathTime` and the take/history-playback branch sample the path into `g_freecam_pose`
  only while follow is true.
- Follow becomes false on any flight input that changes the freecam pose in TickFrame: non-zero mouse delta, any held camera bind, wheel FOV/speed.
- Follow becomes true only on explicit "view the path" actions:
  - JumpToCameraKey (sidebar row click, graph "Go", deck key double-click, prev/next key);
  - SetCampathPlaying(true), LoadCameraPath, RPC `campath-time`;
  - the Path-tab toggle "Camera follows path".
- A single click on a deck key selects it and seeks without changing follow.

### D3. Timeline view (never rescales on its own)
- The deck and the graph viewer share one view, `{t0, span}`, and every mapping goes through `TimeToX`/`XToTime`.
- Default span is 30 s (clamped 2 s to 3600 s). Ctrl+wheel over the deck zooms around the mouse. Plain wheel pans horizontally.
  Middle-drag pans. A "Fit" button fits the content.
- Follow-live: while history is Live and the user is not interacting, the right edge tracks `hist_end + 2 s`. Scrubbing, panning or zooming turns it off.
  Go Live turns it back on.
- With history off, the view only grows: when content end + 1 s passes the right edge and no drag is active, extend to the next 5 s multiple.
  During a mouse-down in the deck or graph the view is frozen.
- Ruler steps are adaptive from {0.1, 0.25, 0.5, 1, 2, 5, 10, 15, 30, 60, 120, 300, 600} s, with labels at least 70 px apart and minor ticks at 1/5 when at
  least 8 px apart. Labels read `m:ss` (`m:ss.ff` below 1 s steps). Only the visible range is drawn.
- Key drags start only on `IsMouseDragging(0)`. They move by the delta from the press, snap to 1/60 s and are collision-guarded.
  No per-frame SetCampathTime while dragging; seek once on release.

### D4. Always-on World History (auto-record from load-in)
Code lives in `src/core/world_history.hpp` (pure, tested) and `director_hooks.cpp` (engine).

- **Buffer.** Three time-ordered tiers, all memory-budgeted:
  - full rate for the newest 10 s;
  - every 2nd frame up to 60 s old;
  - every 4th frame beyond that (by frame `seq`).
  The oldest frames are evicted when the budget (default 768 MB) is exceeded. Push never fails.
- **Bone storage.** Bones are stored quantized: 14 B per bone, with positions relative to a per-actor, per-stream origin and step, and quaternions as
  int16/32767. Fall back to raw 32 B floats for any actor stream whose `pos[3]` (w) lanes are not all identical, or whose quats are not
  finite and unit (|1 - |q|^2| > 1e-3).
- **Time axis.** World seconds since the first arm. It advances only while Live and actually sampling, by `min(wall_dt, 0.1) × timescale`.
  The QPC baseline resets whenever sampling is skipped, so there is no phantom time. It never resets on epoch cuts, so campath keys stay valid.
  It resets only on the explicit Clear History action, and that keeps the axis too: it continues from the old end.
- **Modes** (`g_hist_mode` atomic): Off, Live, Review, ExitingReview.
  - Off → Live: `ArmWorldHistory()`, called from the overlay when auto-free-roam reaches Done. Fallback: camera hook attached, world and player pointers
    non-zero and stable for at least 1 s, and the player position valid. Do not use IsInLiveLondonWorld's camera-distance test once freecam is on.
  - Live → Review: `EnterReview()` = raw timestop on, plus playhead = head = `EndTime()`. Sampling stops naturally while frozen.
  - Review → Live: `GoLive()` sets ExitingReview. The engine tick restores every snapshotted actor once (identity-checked) and acks.
    TickFrame sees the ack (or a 250 ms timeout), releases the raw timestop, resets QPC, and sets Live.
- **Freeze routing.** Public `SetTimestop(bool)` becomes freeze routing. While history is armed, `true` means EnterReview and `false` means GoLive.
  A private `SetTimestopRaw` keeps the old body. So F4, the Inspector freeze, the timescale presets and RPC `timestop` all get review semantics.
- **Writeback.** Only in Review or ExitingReview, never because "timestop and data" happen to be true.
  - **Gate:** no writes while the playhead equals the head (within 1e-4) and nothing has been written in this review session. Freezing at
    the live edge is therefore a pure engine freeze.
  - **Return to head:** if the playhead returns to the head after writes, restore the snapshots once and stop writing.
  - **Otherwise:** write every tick (per-frame stays the default; debug flag `perframe` 0 writes only when t changed, or every 10th tick).
- **Per actor, all or nothing.** First verify identity:
  - both vtables;
  - `[skel+0x18] == entity`;
  - `[[entity+0x88] + sk_idx*8] == skel`;
  - `[p290+0x170] == [p298+0x170] == skel_res`;
  - both resource bone counts equal `bone_count`.
  Then snapshot the actor's live state if this is its first write this session, then write:
  - entity rows and SetWorldPosition;
  - SK root;
  - pose roots (290, 298, and 2A0 when flag `write2a0`, default on);
  - bones (290 local, 298 model, 2A0 model when flag `write2a0`);
  - `_InterlockedOr8(D08, 0x80)`; with flag `clear40` (default off), also `_InterlockedAnd8(D08, ~0x40)`.
- **Snapshot.** A per-review map from actor_id to live state, holding:
  - Entity+0x30..0x6F (64 B);
  - SK root (32 B);
  - three pose roots (32 B each);
  - bones of 290, 298 and 2A0.
  Restore writes all of it back after the identity check and ORs 0xC0 into D08.
- **Actor registry** (engine thread only). Each entry: entity → {actor_id, skel, sk_idx, skel_res, p290, p298, bone_count, is_prop, misses}.
  A new fingerprint gets a new actor_id. An entry dies after 2 consecutive scans without it plus a failed identity check.
- **Scan** (Live, about every 0.25 s):
  - Re-read the World pointer on the engine thread. A change, or a player jump of more than 50 m between scans, is an **epoch cut**:
    DropBefore(EndTime+1), KillAll registry entries, and if reviewing abort to Live with no writes.
  - Bulk-read each bucket array with one ReadSafe. Read owners with ReadBatchSafe in chunks of 512 or fewer, sort and unique them, and skip the player.
  - Candidates use the existing vtable, matrix and skeleton checks.
  - Tracked actors (bones >= 12) use hysteresis: keep a tracked actor while it is within radius + 5 m, then fill with the nearest, up to max_actors
    (default 48).
  - Props (bones 1..11) within 3 m of any tracked actor, up to 24.
  - The capture centre is the freecam position (atomic, published by TickFrame) when freecam is on, otherwise the player position.
    Never cam+0x70 read after orig(): the handoff applies our pose after the recorder.
- **Sample** (Live, 30 Hz cadence with `next_due += interval` and a resync if more than 3 intervals behind): one ReadBatchSafe covering every tracked
  actor's matrix, SK root, b290 and b298 bone arrays, the owner link and the LOD word. On failure, fall back per actor and drop the failures.
  Encode the frame and push it. **Pause dedupe:** an FNV hash over every actor's transform plus model bones 0..7. If it is identical for 10 or more
  consecutive samples, stop pushing and stop advancing time until it changes.
- **Telemetry:** QPC averages and maxima for scan, sample and apply, published through RuntimeState and status JSON.
- **Diagnostics:** RPC `hist-diag` arms a 12-tick capture for the telemetry actor. At the start of each tick it hashes 0x290, 0x298 and 0x2A0 and
  Entity+0x60, then hashes them again after our write. It reports whether the engine changed them between ticks and whether 2A0(N+1) == 298(N).
  `hist-diag-read` returns the JSON. This exists for the lead's live A/B; it is read-only apart from the normal writes.
- **Clear History:** GoLive first if reviewing. Swap the deques out under the history mutex and free them outside the lock.
- **Legacy take API** is now a set of wrappers:
  - StartTakeRecording → ArmWorldHistory;
  - StopTakeRecording → EnterReview;
  - ClearWorldTake → ClearWorldHistory;
  - SetTakePlaying → SetReviewPlaying (enters review if needed);
  - HasWorldTake → frames >= 2;
  - TakeActorsJson → WorldHistoryJson.
  RuntimeState `take_*` fields stay filled from history for older probes.
- **Playhead in Live:** TickFrame sets the playhead to `hist_end` every frame, unless a campath cinematic is playing. Delete the engine-thread
  `g_campath_time` write (old director_hooks.cpp:686-690).
- **Playback in Review:** history playback advances the playhead by `dt × g_review_rate`. It is a new atomic; never reuse `g_timescale`. On reaching the
  head it calls GoLive automatically (DVR catch-up). Campath cinematic in Review: the campath time drives the world. Past the head, the world holds at
  the head; past StartTime it holds at the start.

### D5. NPC mangling ("mangled even while paused")
D4's gate, identity checks, all-or-nothing writes, snapshot/restore, and no-stale-take semantics remove the confirmed causes:
- writes every frame even while parked;
- re-applying a stale take after unfreeze/refreeze;
- partial writes;
- f1-only roster churn;
- the wrong capture centre;
- a non-atomic D08 read-modify-write.

Keep the 2A0 write (it is known-good in live probe 13), but restore it from the snapshot. Debug flags (`write2a0`, `clear40`, `perframe`, `gate`)
switch through RPC `hist-flag <name> 0|1` for live A/B without a rebuild.

### D6. Keybinds (every camera control rebindable)
- **Table.** One constexpr table `kBindDefs` in director_config.hpp, over named `uint32_t DirectorConfig::*` fields. Each entry is
  {id, label, group, kind Press|Repeat|Hold, ini_key, primary, def_primary, ini_alt_key, alt, def_alt}.
- **Groups and defaults:**
  - Studio: overlay F2 (alt Insert), freecam F3, timestop/freeze F4, hud F5, screenshot F8.
  - Playback & Timeline: play_pause Space / alt N, add_key K, add_cut J, append_key (none), go_live End, history_start Home,
    prev_key PgUp, next_key PgDn, frame_back `,` (0xBC), frame_fwd `.` (0xBE), delete_key Delete, undo (none), redo (none).
  - Camera Movement (Hold): forward W, back S, left A, right D, fly_up E, fly_down Ctrl / alt Q, fly_fast Shift, fly_slow Alt.
  - Camera Look & Roll (Hold): yaw_left Left, yaw_right Right, pitch_up Up, pitch_down Down, roll_left Z, roll_right X, roll_reset R.
  - Camera Lens & Speed: fov_in `[` (Hold), fov_out `]` (Hold), speed_up `=` / alt Num+ (Repeat), speed_down `-` / alt Num- (Repeat).
- **Legacy ini names stay:** hotkey_play_pause_1/_2 are play_pause primary/alt; hotkey_fly_* and hotkey_overlay..hotkey_screenshot are unchanged.
  The alt key is `hotkey_<id>_alt`. A missing key means the default; 0x00 means unbound. The loader also accepts key names (`Z`, `Ctrl`, `F4`,
  `Num+`, `Mouse 4` …) through an inverse of VkCodeName.
- **Non-key settings:**
  - freecam_wheel_mode 0=FOV (default), 1=speed, 2=off;
  - look_space_ascends true;
  - look_sensitivity 1.0 multiplier (0.25..3);
  - invert_look_y false.
- **World history settings:** world_history_auto true, world_history_budget_mb 768 (128..4096), world_history_radius_m 45 (10..120),
  world_history_max_actors 48 (8..96), world_history_record_props true.
- **Conflicts: steal-and-clear,** never swap. Assigning a key that another slot owns clears that slot and toasts
  "Z removed from Roll Left". The reserved capture keys are LWin, RWin and Apps (cannot be assigned); Esc cancels capture; Backspace clears.
  Delete is assignable (it is the delete_key default), so capture clears with Backspace only.
- **Engine.** `enum class CamHold { Fwd, Back, Left, Right, Up, Down, Fast, Slow, YawL, YawR, PitchU, PitchD, RollL, RollR, RollReset, FovIn,
  FovOut, Count }` and `MakeCameraHoldTable(cfg, uint32_t out[Count][2])` live in director_config.hpp. TickFrame polls `held(h)` = primary ||
  alt under the existing ScopedBypass. Remove the q_descend and g_space_as_fly_up special cases. Space ascends only when
  `rmb_looking && look_space_ascends`.
- **Delete** the AttachEngineHooks re-push of flight binds from the boot config. The overlay Install and every rebind push binds.
- **Launcher.**
  - Merge-write the ini: update launcher-owned keys in place and keep every other line.
  - Never write hotkey_*.
  - Never call ApplyStartupResolution; the plugin applies launch_* itself at boot.
  - Skip writing while ACS is running and say "Applies next launch".
  - Write to a temp file and replace.
  - `src/launcher/launcher_main.cpp` and `scripts/install.ps1` write the ini only when it is missing.

### D7. UI quality (crisp text at 1:1, no silent stretch)
- **Fonts:**
  - OversampleV=1 always.
  - OversampleH=1 at density 1, otherwise 2. PixelSnapH stays on.
  - Sizes +1 px over today: ui 15, bold 14.5, display 17, small 13.5, mono 14, mono_sm 12.5. Add `g_font_mono_xs` at 10.5 for graph labels.
  - Remove every AddText at a non-atlas size (timescale readout FontSize+1, graph labels min(10,…), curve labels min(12,…)): use atlas fonts at
    their native size.
  - Check fixed heights (kTabH, kCtlH, kKeycapH, keybind cards) for clipping and raise them where needed.
- **Inspector tabs:** labels in g_font_ui, ink rather than ink_muted for unselected tabs, opaque bodies, pixel-snapped icon centres, integer strokes.
- **Fit to screen:** when the backbuffer fits the work area, the rail maximize button first fits **1:1** (client = backbuffer, centred).
  Pressing it again fits **Fill** (stretched). While stretched, a quiet rail badge shows "Stretched ×1.11". Status JSON adds stretch_x/stretch_y and the
  swap chain format.
- **Settings > Display:** a "Game resolution (next launch)" selector: 1600×900 (current default), 1920×1080, or Leave unchanged.
  It writes launch_width/launch_height. Do not change the default.

### D8. Lens tab
- Delete the shortcut legend ("Scroll FOV · -/+ Speed …" and "WASD Fly · …").
- Delete the Focal / Vertical FOV / Roll readout card and show focal length inline in the FOV slider label (e.g. "50° · 39 mm").
- The freecam toast becomes "Freecam on".
- Hints that fell back to "K" now say "double-click the timeline" when add_key is unbound.

## Interfaces

### camera_path.hpp (Phase 1A)
```cpp
constexpr double kCampathFrameS = 1.0 / 60.0;
inline double SnapToFrame(double t) noexcept;                 // round(t*60)/60, clamped >= 0
int  CameraPath::FindKeyNear(double t, double tol = 0.5 * kCampathFrameS) const noexcept; // index or -1
// Insert at SnapToFrame(t), or update the pose of the key within half a frame
// (keeps ease/curve; force_cut converts it to Cut). Returns the key id.
uint32_t CameraPath::UpsertKeyPose(double t, const CameraPose& pose, KeyEase ease_if_new, bool force_cut, bool* updated_existing);
bool CameraPath::UpdateKeyTime(uint32_t id, double t);       // snaps to frame; false on collision (another key within half a frame)
void CameraPath::OffsetTimes(double delta_s);                // shift all, keeping the first key >= 0
void CameraPath::RestoreKeys(std::vector<CameraKey> keys, float tension); // keeps next_id_ > max id
class CampathUndoStack { void Push(const CameraPath&); bool Undo(CameraPath&); bool Redo(CameraPath&); bool CanUndo() const; bool CanRedo() const; void Clear(); }; // 64 deep
```
- **Spline.** Use time-weighted cardinal tangents for interior neighbours: `m1 = s*(p2-p0)*2h/(t2-t0)` and `m2 = s*(p3-p1)*2h/(t3-t1)`, where `h = t2-t1`.
  Keep the current form when a neighbour is clamped. Even spacing must give exactly the old result.
- **EaseInOut** only rests at the path start or end or at a cut boundary: apply the bezier(0.42,0,0.58,1) remap only when k1 is the first key or
  follows a cut, or when k2 is the last key or precedes a cut. Interior EaseInOut keys behave like Smooth.
- **CaptureKeyEase replace branch:** keep the custom curve and ease unless the requested ease differs.

### world_history.hpp (Phase 1B)
See D4. Public API:
```cpp
#pragma pack(push,1) struct QBone { int16_t p[3]; int16_t q[4]; }; #pragma pack(pop)   // static_assert sizeof == 14
struct HistQuant { float origin[3]; float step[3]; float w; };
enum HistActorFlags : uint8_t { kHistRawBones = 1, kHistProp = 2 };
struct HistActorRec { uint32_t actor_id; uint8_t flags; uint8_t lod; uint16_t bone_count;
  float world_pos[3]; float world_quat[4]; float sk_root_pos[4]; float sk_root_quat[4];
  HistQuant qlocal, qmodel; uint32_t payload_offset; uint8_t raw_local, raw_model; };
struct HistFrame { double time_s; uint64_t seq; uint32_t epoch; std::vector<HistActorRec> actors; std::vector<uint8_t> payload;
  void Clear() noexcept; size_t Bytes() const noexcept; /* capacity-based */ };
struct HistActorInput { uint32_t actor_id; uint8_t flags; uint8_t lod; uint16_t bone_count; float world_pos[3]; float world_quat[4];
  float sk_root_pos[4]; float sk_root_quat[4]; const BonePose* local; const BonePose* model; };
struct HistSampledActor { uint32_t actor_id; uint8_t flags; uint8_t lod; uint16_t bone_count; float world_pos[3]; float world_quat[4];
  float sk_root_pos[4]; float sk_root_quat[4]; uint32_t bone_offset; };   // into local_bones/model_bones
struct HistSample { double time_s; uint32_t epoch; std::vector<HistSampledActor> actors; std::vector<BonePose> local_bones, model_bones; void Clear() noexcept; };
struct HistoryConfig { size_t budget_bytes = 768ull<<20; double full_rate_window_s = 10.0; double mid_window_s = 60.0; uint32_t mid_keep_every = 2; uint32_t old_keep_every = 4; };
class WorldHistoryBuffer {
 public:
  void Configure(const HistoryConfig&);
  const HistoryConfig& Config() const noexcept;
  HistFrame AcquireFrame();                                  // from the recycle pool (<=8), cleared, capacity kept
  static void EncodeActor(HistFrame& f, const HistActorInput& in);
  bool Push(HistFrame&& f);   // sorts actors by id; forces time >= EndTime(); assigns seq; demotes tiers; evicts to budget (keeps >= 2 frames). false only for non-finite time.
  bool SampleAt(double t, HistSample* out) const;            // clamps t to [Start, End]; union merge by actor_id, sorted; no interpolation across epochs
  void DropBefore(double t);                                 // epoch cut
  void Clear();
  bool Empty() const noexcept; size_t FrameCount() const noexcept; double StartTime() const noexcept; double EndTime() const noexcept;
  double FullRateStartTime() const noexcept; size_t Bytes() const noexcept; size_t BudgetBytes() const noexcept;
  uint64_t EvictedFrames() const noexcept; uint64_t PushedFrames() const noexcept;
  size_t ActorCountAtEnd() const noexcept;                   // actors in the newest frame (not the peak)
};
inline uint64_t Fnv1a64(const void* data, size_t n, uint64_t h = 1469598103934665603ull) noexcept;
```
Interpolation:
- Bones: lerp pos xyz and w; nlerp quat with the shortest-arc sign.
- World/root: lerp positions; `NlerpQuat4Shortest`.
- An actor is interpolated only when bone_count and the prop flag match in both frames; otherwise hold the nearer frame.
- f0-only actors hold f0; f1-only actors hold f1.

### director_config.hpp (Phase 1C)
D6 table, plus:
- `FindBindDef(id)`, `FindBindOwner(cfg, vk, skip_def, skip_alt)`, `IsReservedBindVk(vk)`;
- `AssignBind(cfg, def_index, alt, vk, BindAssignResult*)`, which steals and clears;
- `ParseVkToken(str)`, `MakeCameraHoldTable`;
- the new config fields with their clamps in Load/Save.

Load/Save/Reset loop over the table. Existing field names and tests keep working.

### director_hooks.hpp additions (Phase 2)
```cpp
// RuntimeState (new fields)
uint8_t hist_mode{0}; double hist_start_s{0}, hist_end_s{0}, hist_full_rate_start_s{0}; bool hist_playing{false}; float hist_rate{1.f};
uint32_t hist_epoch{0}; size_t hist_frames{0}, hist_bytes{0}, hist_budget_bytes{0}; uint32_t hist_tracked_actors{0}, hist_tracked_props{0}, hist_applied_actors{0};
float hist_scan_us_avg{0}, hist_sample_us_avg{0}, hist_sample_us_max{0}, hist_apply_us_avg{0}; bool campath_follow{true}; bool can_undo{false}, can_redo{false};
// World history
void ArmWorldHistory(); void DisarmWorldHistory(); bool EnterReview(); bool GoLive(); bool IsReviewing();
void SetReviewPlaying(bool playing); void SetReviewRate(float rate); void ClearWorldHistory();
void ConfigureWorldHistory(size_t budget_bytes, float radius_m, uint32_t max_actors, bool record_props);
std::string WorldHistoryJson(); void SetHistoryDebugFlag(const std::string& name, bool on); void RequestHistoryDiag(); std::string HistoryDiagJson();
// Campath
uint32_t CaptureCurrentCameraKeyEase(KeyEase ease, bool advance_playhead = false); // D1 rule; 0 when refused
uint32_t AppendCameraKey(KeyEase ease);
void SetCampathFollow(bool follow); bool GetCampathFollow();
bool UndoCampath(); bool RedoCampath();
bool StepPlayheadFrames(int frames); bool JumpToAdjacentKey(int dir);
// Camera binds (replaces FlightKeybinds / SetFlightKeybinds)
struct CameraBinds { uint32_t vk[static_cast<int>(CamHold::Count)][2]{}; bool space_ascends_in_look{true}; float look_sens_mul{1.f}; bool invert_y{false}; };
void SetCameraBinds(const CameraBinds& binds);
```
Every campath mutation pushes an undo snapshot first (a drag pushes once, on press; the overlay calls `DirectorHooks::PushCampathUndo()`, which is also exported).

### RPCs (anvil_discovery.cpp, Phase 2)
- History: `hist-info`, `hist-review`, `hist-live`, `hist-time <t>`, `hist-play 0|1`, `hist-rate <r>`, `hist-clear`, `hist-actors`,
  `hist-flag <name> 0|1`, `hist-diag`, `hist-diag-read`.
- Campath: `campath-add <mode> [advance|stay]`, `campath-follow 0|1`, `campath-undo`, `campath-redo`, `campath-append [mode]`.
- Keybinds: `keybind-set <id> <vk|name> [alt]` returns {ok, cleared}; `keybind-list`; `keybind-reset [id]` (with no id resets all).
- The take-* RPCs map onto history.
- Status JSON gains a `history` object built from the RuntimeState hist fields, plus `campath_follow`.

### Overlay (Phase 3), summary
- **E (timeline + interaction):**
  - D3 view.
  - History band [start, end], with archive tiers tinted and a hatched region before StartTime.
  - LIVE pill (red dot, "LIVE · 3:42 buffered") or REVIEW pill (amber, "−00:42.3"), plus a Go Live button. These replace the Record Take and Clear Take
    pills; the trash button with confirm clears history.
  - Play/pause routing:
    - Live: pause = EnterReview.
    - Review, not playing: play = SetReviewPlaying(true), or GoLive at the head.
    - Review, playing: pause = stop playback.
  - With history off, a campath with at least 2 keys means Space previews it from the playhead with the Studio visible (follow=true). Keep F4 as freeze.
  - K/J handler (D1).
  - Double-click keeps the pre-click pose, using the real capture source.
  - Drag threshold and relative, snapped drags.
  - Graph viewer on the same view.
  - Sidebar: no auto-select of key 1; Delete requires a selection; Undo/Redo buttons; "Camera follows path" toggle; Append key button.
  - Shortcuts from the bind table (go_live, history_start, prev/next key, frame step, delete_key, undo/redo), skipped while typing or capturing a bind.
  - Auto-arm in TickAutoFreeRoam Done plus the fallback.
  - Timescale in Review sets the review rate; in Live it sets the world timescale.
- **F (settings + quality):**
  - Keybinds tab built from the table in grouped sections, with a second keycap where an alt exists, right-click to reset a slot,
    steal-and-clear toasts, and an amber rim on ini duplicates.
  - Wheel-mode segmented control, look sensitivity, invert Y, and Space-rises toggle.
  - Alt hygiene: consume WM_SYSKEYUP for VK_MENU/VK_F10, WM_SYSCHAR, and SC_KEYMENU WM_SYSCOMMAND while freecam is on or the Studio is open.
    Alt+F4 must still close the game when neither is on.
  - Route WM_MBUTTONDBLCLK and WM_XBUTTONDBLCLK into the bind handler.
  - World History settings (auto, budget, radius, max actors, props).
  - Game resolution selector.
  - D7 fonts and tabs, D8 Lens cleanup, 1:1 fit.
