// Implements the exact Phase 0 synthetic harness from
// Docs/Handoff_Lease_Experiment_Design.md plus restoration-fault latching.
#include <atomic>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "kinhook/intervention/handoff_lease.hpp"

using namespace kinhook;
using namespace kinhook::intervention;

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

struct CameraPose {
  int pos{10};
  int fov{90};
};

enum class ReconcileMode {
  CopyIsolated,
  RevisionReconcile,
  UnconditionalRestoreNegativeControl,
  ValueOnlyRestoreNegativeControl,
};

struct Gate {
  std::mutex m;
  std::condition_variable cv;
  bool arrived{false};
  bool released{false};

  void PauseHere() {
    std::unique_lock<std::mutex> lk(m);
    arrived = true;
    cv.notify_all();
    cv.wait(lk, [this] { return released; });
  }
  void WaitArrived() {
    std::unique_lock<std::mutex> lk(m);
    cv.wait(lk, [this] { return arrived; });
  }
  void Release() {
    std::unique_lock<std::mutex> lk(m);
    released = true;
    cv.notify_all();
  }
  void Reset() {
    std::unique_lock<std::mutex> lk(m);
    arrived = false;
    released = false;
  }
};

struct SyntheticEngine {
  std::mutex camera_mutex;
  int pos{10};
  int fov{90};
  uint64_t pos_rev{1};
  uint64_t fov_rev{1};
  uint64_t frame_marker{0};

  CameraPose last_rendered{};
  HandoffCoordinator<CameraPose> coord;

  void EngineWritePos(int v) {
    std::lock_guard<std::mutex> lk(camera_mutex);
    pos = v;
    ++pos_rev;
  }
  void EngineWriteFov(int v) {
    std::lock_guard<std::mutex> lk(camera_mutex);
    fov = v;
    ++fov_rev;
  }
  void EngineBumpMarker() {
    std::lock_guard<std::mutex> lk(camera_mutex);
    ++frame_marker;
  }

  HandoffReceipt RunFrame(uint64_t frame_id, ReconcileMode mode,
                          Gate* gate_after_admit = nullptr,
                          Gate* gate_before_reconcile = nullptr,
                          bool inject_renderer_error = false,
                          bool inject_restore_failure = false) {
    HandoffCoordinator<CameraPose>::AdmittedLease lease;
    HandoffReceipt receipt;
    const bool admitted = coord.Admit(frame_id, &lease, &receipt);

    if (!admitted) {
      std::lock_guard<std::mutex> lk(camera_mutex);
      last_rendered = {pos, fov};
      return receipt;
    }

    struct AutoFinish {
      HandoffCoordinator<CameraPose>& c;
      HandoffCoordinator<CameraPose>::AdmittedLease& l;
      ~AutoFinish() { c.FinishAdmitted(l); }
    } finish_guard{coord, lease};

    if (gate_after_admit) gate_after_admit->PauseHere();

    CameraPose desired{};
    const bool supplied = lease.callback && lease.callback(frame_id, desired);
    if (!supplied) {
      std::lock_guard<std::mutex> lk(camera_mutex);
      last_rendered = {pos, fov};
      return receipt;
    }

    if (mode == ReconcileMode::CopyIsolated) {
      last_rendered = desired;
      receipt.override_applied = true;
      receipt.field_outcomes = {FieldReconcileOutcome::NotOverridden,
                                FieldReconcileOutcome::NotOverridden};
      if (gate_before_reconcile) gate_before_reconcile->PauseHere();
      if (inject_renderer_error) {
        receipt.handoff_succeeded = false;
        receipt.error = "injected_renderer_error";
      }
      return receipt;
    }

    // Shared-slot staging under camera_mutex (lease writes do NOT bump engine revisions!).
    int saved_pos = 0, saved_fov = 0;
    uint64_t saved_pos_rev = 0, saved_fov_rev = 0;
    {
      std::lock_guard<std::mutex> lk(camera_mutex);
      saved_pos = pos;
      saved_fov = fov;
      saved_pos_rev = pos_rev;
      saved_fov_rev = fov_rev;
      pos = desired.pos;
      fov = desired.fov;
      last_rendered = {pos, fov};
    }
    receipt.override_applied = true;

    if (gate_before_reconcile) gate_before_reconcile->PauseHere();
    if (inject_renderer_error) {
      receipt.handoff_succeeded = false;
      receipt.error = "injected_renderer_error";
    }

    // Always reconcile on every exit after staging.
    {
      std::lock_guard<std::mutex> lk(camera_mutex);
      receipt.field_outcomes.resize(2);
      if (inject_restore_failure) {
        receipt.field_outcomes[0] = FieldReconcileOutcome::RestoreFailed;
        receipt.field_outcomes[1] = FieldReconcileOutcome::RestoreFailed;
        receipt.restoration_fault_latched = true;
        coord.LatchRestorationFault();
        return receipt;
      }
      if (mode == ReconcileMode::UnconditionalRestoreNegativeControl) {
        pos = saved_pos;
        fov = saved_fov;
        receipt.field_outcomes = {FieldReconcileOutcome::Restored,
                                  FieldReconcileOutcome::Restored};
      } else if (mode == ReconcileMode::ValueOnlyRestoreNegativeControl) {
        if (pos == desired.pos) {
          pos = saved_pos;
          receipt.field_outcomes[0] = FieldReconcileOutcome::Restored;
        } else {
          receipt.field_outcomes[0] = FieldReconcileOutcome::PreservedEngineWrite;
        }
        if (fov == desired.fov) {
          fov = saved_fov;
          receipt.field_outcomes[1] = FieldReconcileOutcome::Restored;
        } else {
          receipt.field_outcomes[1] = FieldReconcileOutcome::PreservedEngineWrite;
        }
      } else {
        if (pos_rev == saved_pos_rev) {
          pos = saved_pos;
          receipt.field_outcomes[0] = FieldReconcileOutcome::Restored;
        } else {
          receipt.field_outcomes[0] = FieldReconcileOutcome::PreservedEngineWrite;
        }
        if (fov_rev == saved_fov_rev) {
          fov = saved_fov;
          receipt.field_outcomes[1] = FieldReconcileOutcome::Restored;
        } else {
          receipt.field_outcomes[1] = FieldReconcileOutcome::PreservedEngineWrite;
        }
      }
    }
    return receipt;
  }
};

void TestCompetingOwners() {
  // 1. Neither owner eligible
  {
    SyntheticEngine eng;
    int a_calls = 0, b_calls = 0;
    auto a = eng.coord.Register(1, 10, ScopeKind::Session, [&](uint64_t, CameraPose& p) {
      ++a_calls; p = {40, 70}; return true;
    });
    auto b = eng.coord.Register(2, 20, ScopeKind::Session, [&](uint64_t, CameraPose& p) {
      ++b_calls; p = {50, 80}; return true;
    });
    eng.coord.SetEligible(a, false);
    eng.coord.SetEligible(b, false);
    eng.RunFrame(1, ReconcileMode::RevisionReconcile);
    CHECK(eng.last_rendered.pos == 10 && eng.last_rendered.fov == 90);
    CHECK(a_calls == 0 && b_calls == 0);
  }
  // 2. B higher priority wins regardless of registration order
  for (int order = 0; order < 2; ++order) {
    SyntheticEngine eng;
    int a_calls = 0, b_calls = 0;
    if (order == 0) {
      eng.coord.Register(1, 10, ScopeKind::Session, [&](uint64_t, CameraPose& p) {
        ++a_calls; p = {40, 70}; return true;
      });
      eng.coord.Register(2, 20, ScopeKind::Session, [&](uint64_t, CameraPose& p) {
        ++b_calls; p = {50, 80}; return true;
      });
    } else {
      eng.coord.Register(2, 20, ScopeKind::Session, [&](uint64_t, CameraPose& p) {
        ++b_calls; p = {50, 80}; return true;
      });
      eng.coord.Register(1, 10, ScopeKind::Session, [&](uint64_t, CameraPose& p) {
        ++a_calls; p = {40, 70}; return true;
      });
    }
    auto r = eng.RunFrame(1, ReconcileMode::RevisionReconcile);
    CHECK(r.winner.owner_id == 2);
    CHECK(eng.last_rendered.pos == 50 && eng.last_rendered.fov == 80);
    CHECK(a_calls == 0 && b_calls == 1);
  }
  // 3. Equal priority -> lower stable owner_id A wins in either order
  for (int order = 0; order < 2; ++order) {
    SyntheticEngine eng;
    int a_calls = 0, b_calls = 0;
    if (order == 0) {
      eng.coord.Register(1, 10, ScopeKind::Session, [&](uint64_t, CameraPose& p) {
        ++a_calls; p = {40, 70}; return true;
      });
      eng.coord.Register(2, 10, ScopeKind::Session, [&](uint64_t, CameraPose& p) {
        ++b_calls; p = {50, 80}; return true;
      });
    } else {
      eng.coord.Register(2, 10, ScopeKind::Session, [&](uint64_t, CameraPose& p) {
        ++b_calls; p = {50, 80}; return true;
      });
      eng.coord.Register(1, 10, ScopeKind::Session, [&](uint64_t, CameraPose& p) {
        ++a_calls; p = {40, 70}; return true;
      });
    }
    auto r = eng.RunFrame(1, ReconcileMode::RevisionReconcile);
    CHECK(r.winner.owner_id == 1);
    CHECK(eng.last_rendered.pos == 40 && eng.last_rendered.fov == 70);
    CHECK(a_calls == 1 && b_calls == 0);
  }
}

void TestPreserveEngineUpdates() {
  auto run_scenario = [](ReconcileMode mode, int scenario, bool err = false) {
    SyntheticEngine eng;
    eng.coord.Register(1, 10, ScopeKind::Session, [](uint64_t, CameraPose& p) {
      p = {40, 70}; return true;
    });
    Gate before_reconcile;
    HandoffReceipt receipt;
    std::thread render([&] {
      receipt = eng.RunFrame(1, mode, nullptr, &before_reconcile, err);
    });
    before_reconcile.WaitArrived();
    if (scenario == 1) eng.EngineWriteFov(95);
    else if (scenario == 2) eng.EngineWritePos(40);
    else if (scenario == 3) { eng.EngineWritePos(55); eng.EngineWritePos(40); }
    else if (scenario == 4) eng.EngineBumpMarker();
    else if (scenario == 5) eng.EngineWriteFov(95);
    before_reconcile.Release();
    render.join();
    return std::tuple<CameraPose, CameraPose, uint64_t, HandoffReceipt>{
        eng.last_rendered, CameraPose{eng.pos, eng.fov}, eng.frame_marker, receipt};
  };

  // Primary RevisionReconcile mode passes all 6 schedules from Experiment Design.
  {
    auto [rend, fin, mk, r] = run_scenario(ReconcileMode::RevisionReconcile, 0);
    CHECK(rend.pos == 40 && rend.fov == 70 && fin.pos == 10 && fin.fov == 90);
  }
  {
    auto [rend, fin, mk, r] = run_scenario(ReconcileMode::RevisionReconcile, 1);
    CHECK(rend.pos == 40 && rend.fov == 70 && fin.pos == 10 && fin.fov == 95);
    CHECK(r.field_outcomes[0] == FieldReconcileOutcome::Restored);
    CHECK(r.field_outcomes[1] == FieldReconcileOutcome::PreservedEngineWrite);
  }
  {
    // Equal-value write (pos=40 matching override): engine owns the write!
    auto [rend, fin, mk, r] = run_scenario(ReconcileMode::RevisionReconcile, 2);
    CHECK(fin.pos == 40 && fin.fov == 90);
    CHECK(r.field_outcomes[0] == FieldReconcileOutcome::PreservedEngineWrite);
  }
  {
    // ABA write (55 -> 40): revision preserves engine write!
    auto [rend, fin, mk, r] = run_scenario(ReconcileMode::RevisionReconcile, 3);
    CHECK(fin.pos == 40 && fin.fov == 90);
  }
  {
    auto [rend, fin, mk, r] = run_scenario(ReconcileMode::RevisionReconcile, 4);
    CHECK(fin.pos == 10 && fin.fov == 90 && mk == 1);
  }
  {
    // Error path still reconciles and records failure!
    auto [rend, fin, mk, r] = run_scenario(ReconcileMode::RevisionReconcile, 5, true);
    CHECK(fin.pos == 10 && fin.fov == 95 && !r.handoff_succeeded);
  }

  // Negative controls MUST detect failure!
  {
    auto [rend, fin, mk, r] =
        run_scenario(ReconcileMode::UnconditionalRestoreNegativeControl, 1);
    CHECK(fin.fov == 90);  // proves unconditional restore clobbered 95!
  }
  {
    auto [rend, fin, mk, r] =
        run_scenario(ReconcileMode::ValueOnlyRestoreNegativeControl, 2);
    CHECK(fin.pos == 10);  // proves value-only restore clobbered equal-value write 40!
  }
}

void TestSafeReleaseAndFaultLatch() {
  // Ordered event log proving: retirement -> callback/cleanup -> payload reclaimed -> completion
  std::mutex log_m;
  std::vector<std::string> events;
  auto log = [&](const std::string& e) {
    std::lock_guard<std::mutex> lk(log_m);
    events.push_back(e);
  };

  struct TrackedPayload {
    std::atomic<int>& dtor_count;
    Gate* dtor_gate{nullptr};
    std::function<void()> on_dtor;
    TrackedPayload(std::atomic<int>& c, Gate* g, std::function<void()> cb)
        : dtor_count(c), dtor_gate(g), on_dtor(std::move(cb)) {}
    TrackedPayload(const TrackedPayload&) = delete;
    ~TrackedPayload() {
      if (dtor_gate) dtor_gate->PauseHere();
      ++dtor_count;
      if (on_dtor) on_dtor();
    }
  };

  // Schedule: block inside callback, request release -> completion pending until cleanup & dtor!
  {
    SyntheticEngine eng;
    std::atomic<int> dtors{0};
    Gate cb_gate;
    auto payload = std::make_shared<TrackedPayload>(
        dtors, nullptr, [&] { log("reclaimed"); });
    auto tok = eng.coord.Register(1, 10, ScopeKind::Session, [&](uint64_t, CameraPose& p) {
      cb_gate.PauseHere();
      p = {40, 70};
      log("callback_done");
      return true;
    }, payload);
    payload.reset();  // Coordinator holds the sole surviving reference.

    std::thread render([&] { eng.RunFrame(1, ReconcileMode::RevisionReconcile); });
    cb_gate.WaitArrived();

    log("retire");
    auto comp = eng.coord.Release(tok);
    CHECK(!comp->IsComplete());
    CHECK(dtors.load() == 0);

    cb_gate.Release();
    render.join();
    CHECK(comp->Wait(2000));
    log("completion_observed");
    CHECK(dtors.load() == 1);
    CHECK(events.size() == 4);
    CHECK(events[0] == "retire" && events[1] == "callback_done" &&
          events[2] == "reclaimed" && events[3] == "completion_observed");

    // Repeated release of stale generation + reuse of owner ID 1
    auto tok2 = eng.coord.Register(1, 10, ScopeKind::Session, [](uint64_t, CameraPose& p) {
      p = {60, 65}; return true;
    });
    CHECK(tok2.generation != tok.generation);
    auto comp_dup = eng.coord.Release(tok);
    CHECK(comp_dup.get() == comp.get());
    CHECK(comp_dup->IsComplete());
    auto r2 = eng.RunFrame(2, ReconcileMode::RevisionReconcile);
    CHECK(r2.winner == tok2 && eng.last_rendered.pos == 60);
    CHECK(dtors.load() == 1);
  }

  // Schedule: release from INSIDE callback does not deadlock and completes after return!
  {
    SyntheticEngine eng;
    std::atomic<int> dtors{0};
    OwnerToken tok{};
    std::shared_ptr<ReleaseCompletion> inner_comp;
    auto payload = std::make_shared<TrackedPayload>(dtors, nullptr, nullptr);
    tok = eng.coord.Register(1, 10, ScopeKind::Session, [&](uint64_t, CameraPose& p) {
      inner_comp = eng.coord.Release(tok);
      CHECK(!inner_comp->IsComplete());
      p = {40, 70};
      return true;
    }, payload);
    payload.reset();
    eng.RunFrame(1, ReconcileMode::RevisionReconcile);
    CHECK(inner_comp && inner_comp->IsComplete());
    CHECK(dtors.load() == 1);
  }

  // Schedule: restoration-fault latch refuses subsequent handoffs until reset!
  {
    SyntheticEngine eng;
    eng.coord.Register(1, 10, ScopeKind::Session, [](uint64_t, CameraPose& p) {
      p = {40, 70}; return true;
    });
    auto r1 = eng.RunFrame(1, ReconcileMode::RevisionReconcile, nullptr, nullptr, false, true);
    CHECK(r1.restoration_fault_latched);
    CHECK(eng.coord.IsRestorationFaulted());
    auto r2 = eng.RunFrame(2, ReconcileMode::RevisionReconcile);
    CHECK(r2.restoration_fault_latched && !r2.override_applied);
  }
}

}  // namespace

int main() {
  TestCompetingOwners();
  TestPreserveEngineUpdates();
  TestSafeReleaseAndFaultLatch();
  std::printf("test_handoff_lease: %d checks, %d failures\n", g_checks, g_failures);
  return g_failures == 0 ? 0 : 1;
}
