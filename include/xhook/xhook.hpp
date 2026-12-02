#pragma once

// XHook public umbrella header (C++17 compatible, Windows x86 and x64).
// Layered architecture:
//   1. core/         - Target verification, safe memory, caller provenance
//   2. hooks/        - Inline, Mid-function, Shadow VTable, IAT, HookGroup, Receipts
//   3. lifecycle/    - Lock-free rundown, CallScope, SafePointQueue, ProcessPin
//   4. intervention/ - HandoffLease, DemandLease, ObservationLease, SampleBarrier

#include "xhook/core/memory.hpp"
#include "xhook/core/provenance.hpp"
#include "xhook/core/target.hpp"
#include "xhook/core/types.hpp"

#include "xhook/lifecycle/call_scope.hpp"
#include "xhook/lifecycle/rundown.hpp"
#include "xhook/lifecycle/safe_queue.hpp"

#include "xhook/hooks/hook_engine.hpp"
#include "xhook/hooks/hook_group.hpp"
#include "xhook/hooks/iat_hook.hpp"
#include "xhook/hooks/mid_hook.hpp"
#include "xhook/hooks/receipt.hpp"
#include "xhook/hooks/vtable_hook.hpp"

#include "xhook/intervention/cursor_lease.hpp"
#include "xhook/intervention/demand_lease.hpp"
#include "xhook/intervention/handoff_lease.hpp"
#include "xhook/intervention/input_lease.hpp"
#include "xhook/intervention/observation_lease.hpp"
#include "xhook/intervention/sample_barrier.hpp"
