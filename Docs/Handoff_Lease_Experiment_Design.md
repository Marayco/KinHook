# Phase 0 Handoff Lease experiment

**Status** Draft design for the first synthetic experiment

## Research question

Can two independently registered tools share a camera handoff with a predictable winner, preserve engine writes that occur during the handoff, and obtain a completion signal that proves their callback data can be reclaimed? The experiment exercises one camera, one serial render boundary, and two owners in a local native harness. Direct calls provide the handoff boundary. Production interception, game adapters, and DLL unloading remain later research.

OpenCAGE RuntimeUtils already saves the native camera state, applies a temporary pose for the engine handoff, and restores the camera afterward. This experiment examines explicit arbitration, preservation of intervening writes, and release completion in one contract. [OpenCAGE camera implementation](https://github.com/OpenCAGE/RuntimeUtils/blob/master/LIVE_CAMERA.cpp)

## Harness and comparison

Use one render thread, one engine writer, and one controller that submits and releases leases. The camera has integer position and field-of-view fields that leases may override, plus an engine-owned frame marker. Use integer values so the test can assert exact snapshots. The mock renderer samples once by value at handoff entry and retains that frame snapshot. The controller can pause the render thread at admission, in the owner callback, and before reconciliation.

| Approach | What it tests |
| --- | --- |
| Copy the pose and override the render input | Reference when a boundary accepts an independent value. Engine state stays isolated, and arbitration and release still apply. |
| Temporarily override a shared slot and reconcile with per-field revisions | Primary experiment for boundaries that consume a shared slot. This exercises preservation when an engine write lands between the renderer sample and cleanup. |
| Temporarily override and restore the saved values unconditionally | Negative control. The engine-update test must detect that this erases a legitimate write. A value-only restore is a second negative control for equal-value writes. |

Use the same owner requests, engine writes, and schedules across modes. Use a single mutex for the shared camera values and revisions, and a separate mutex for lease admission and release state. The harness releases its locks before calling owner code, entering a test gate, or holding the renderer open. Engine updates in this fixture are explicit assignments through synchronized setters. A real adapter would also need to account for reads during substitution, writes it cannot observe, and consumers that retain shared state after the handoff.

## Competing owners

A lease identifies its owner generation, priority, and complete two-field override. At each frame's admission point, choose one eligible owner by descending priority, breaking ties by ascending stable owner ID assigned by the fixture. A losing owner remains eligible for a later frame. Record the winner and the reason each other request lost. Requests and releases take effect for frames whose admission follows their registration or release under the registry mutex. An admitted frame keeps its selected generation through cleanup.

With engine pose `(10, 90)`, owner A supplies `(40, 70)` and owner B supplies `(50, 80)`. Each frame must deliver one complete pose, with zero callback entries for the losing owner.

| Schedule | Required result |
| --- | --- |
| Neither owner eligible | Renderer samples `(10, 90)` and there are zero owner callback entries. |
| Both eligible, B has higher priority | B wins in either registration order. |
| Both eligible at equal priority, A has the lower stable ID | A wins in either registration order. |
| Current winner released while the other owner stays eligible | The admitted frame retains its winner. The next frame selects the remaining owner. |
| Lease published after a frame is admitted | The request first participates in the next frame. |

## Preserve engine updates

1. Under the camera mutex, save each overridden field's value and engine revision, write the winning pose, and let the renderer sample the staged slot into its frame snapshot. Release the mutex after sampling. Lease writes and restores leave engine revisions alone.
2. Each engine setter updates its field and increments that field's revision under the same mutex, including when the written value equals the previous value. Revisions are monotonic within a run.
3. On every exit after staging, reconcile each overridden field under the camera mutex. Restore the saved value if its engine revision is unchanged. Otherwise keep the field's current value and record that an engine write superseded the override. The renderer's sampled pose stays fixed for that frame.

Starting from `(10, 90)` with A selected, pause after sampling `(40, 70)`. Issue the scheduled writes, resume the renderer, and inspect both its recorded snapshot and the final shared state.

| Engine action | Expected final pose and evidence |
| --- | --- |
| No engine write | `(10, 90)`. Both fields were restored. |
| Write field of view `95` | `(10, 95)`. Position was restored and the field-of-view write was preserved. |
| Write position `40`, matching the override | `(40, 90)`. The engine owns the write despite the equal value. |
| Write position `55`, then `40` | `(40, 90)`. The revision records both writes even though the value returned to the override. |
| Update only the frame marker | `(10, 90)` and the updated marker survives. |
| Write field of view `95`, then exit the handoff with an injected error | `(10, 95)`. Reconciliation completes and the handoff records failure. |

## Verify safe release

Admission selects the winner and takes an in-flight reference in one registry critical section. A release request marks that exact generation as retiring under the same mutex. This closes admission to it immediately. A frame that already holds the reference may finish the callback, renderer handoff, and reconciliation. Hold the reference through reconciliation and the last use of callback data. Once the retiring generation has zero in-flight references, claim cleanup once under the registry mutex, reclaim the payload outside the mutex, then signal completion. Keep the completion state independent of the payload so callers can read it after reclamation.

| Controlled schedule | Required result |
| --- | --- |
| Release before admission, or release an eligible owner that lost arbitration | Zero admissions for the released generation after retirement. Completion requires zero in-flight references. |
| Pause after admission and before callback entry, then request release | Completion stays pending. After resuming, the admitted invocation may run once and completion follows cleanup. |
| Block inside the callback, then request release from the controller | Completion stays pending and the payload remains live until the blocked invocation and reconciliation finish. |
| Pause after callback return and before reconciliation, then request release | Completion still stays pending. Reconciliation precedes final reference drop and reclamation. |
| Request release from inside the callback and return | The request returns a pending completion without blocking. An external waiter observes completion after cleanup. |
| Pause inside the payload destructor, then issue a second release | Both callers observe the same pending completion. Resuming destruction yields one reclamation and one completion. |
| Release twice, then reuse the owner ID with a fresh generation | Repeated release of the original handle observes the same completion. A stale generation cannot release or dispatch the replacement. The old payload is reclaimed once. |
| Release while the renderer exits with an injected error after staging | Reconciliation and the final reference drop still occur. Completion follows reclamation on the error path. |

## Pass criteria

Drive each schedule with events or barriers and a bounded watchdog. Record the seed and trace on failure. The harness should assert the actual renderer samples, camera and revision values, callback counts, and payload destructor count independently of the lease's diagnostic receipts. Record frame ID, owner generation, arbitration result, sampled pose, reconciliation result per field, retirement, and completion. Verify this order for a retired generation with work in flight.

`retirement → last callback/cleanup finished → final reference drop → payload reclaimed → completion observed`

Pass when every scripted schedule matches its expected result, the negative controls fail the relevant preservation assertions, and repeated seeded schedules show zero unexpected admissions, lost engine writes, or early completions. Run the same semantic suite on Windows x64 and x86 when those harness builds are available and record the result per architecture. The evidence from this experiment will apply to cooperative, synchronized writers at the modeled boundary.

Project context and the broader validation plan are in the [founding charter](XHook_Project_Overview_and_Founding_Charter.pdf) and [research paper](XHook_Research_Paper_Scoped_Runtime_Interventions.pdf).
