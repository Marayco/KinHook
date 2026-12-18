#pragma once

// KinHook public umbrella header (C++17 compatible, Windows x86 and x64).
// Layered architecture:
//   1. core/         - Target verification, safe memory, caller provenance
//   2. hooks/        - Inline, Mid-function, Shadow VTable, IAT, HookGroup, Receipts
//   3. lifecycle/    - Lock-free rundown, CallScope, SafePointQueue, ProcessPin
//   4. intervention/ - HandoffLease, DemandLease, ObservationLease, SampleBarrier

#include "kinhook/core/memory.hpp"
#include "kinhook/core/provenance.hpp"
#include "kinhook/core/target.hpp"
#include "kinhook/core/types.hpp"

#include "kinhook/lifecycle/call_scope.hpp"
#include "kinhook/lifecycle/rundown.hpp"
#include "kinhook/lifecycle/safe_queue.hpp"

#include "kinhook/hooks/hook_engine.hpp"
#include "kinhook/hooks/hook_group.hpp"
#include "kinhook/hooks/iat_hook.hpp"
#include "kinhook/hooks/mid_hook.hpp"
#include "kinhook/hooks/receipt.hpp"
#include "kinhook/hooks/vtable_hook.hpp"

#include "kinhook/intervention/cursor_lease.hpp"
#include "kinhook/intervention/demand_lease.hpp"
#include "kinhook/intervention/handoff_lease.hpp"
#include "kinhook/intervention/input_lease.hpp"
#include "kinhook/intervention/observation_lease.hpp"
#include "kinhook/intervention/sample_barrier.hpp"
