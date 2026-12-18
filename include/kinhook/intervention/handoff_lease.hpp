#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "kinhook/core/types.hpp"

namespace kinhook::intervention {

// Explicit completion signal decoupled from the retired payload so callers
// can inspect or wait on completion even after payload reclamation.
class ReleaseCompletion {
 public:
  ReleaseCompletion() = default;

  bool IsComplete() const noexcept {
    return complete_.load(std::memory_order_acquire);
  }

  void SignalComplete() noexcept {
    {
      std::lock_guard<std::mutex> lock(mutex_);
      complete_.store(true, std::memory_order_release);
    }
    cv_.notify_all();
  }

  bool Wait(uint32_t timeout_ms = 5000) const {
    std::unique_lock<std::mutex> lock(mutex_);
    return cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms), [this] {
      return complete_.load(std::memory_order_acquire);
    });
  }

 private:
  mutable std::mutex mutex_;
  mutable std::condition_variable cv_;
  std::atomic<bool> complete_{false};
};

enum class FieldReconcileOutcome : uint8_t {
  Restored,
  PreservedEngineWrite,
  RestoreFailed,
  NotOverridden,
};

inline const char* FieldReconcileOutcomeName(FieldReconcileOutcome o) noexcept {
  switch (o) {
    case FieldReconcileOutcome::Restored: return "restored";
    case FieldReconcileOutcome::PreservedEngineWrite: return "preserved_engine_write";
    case FieldReconcileOutcome::RestoreFailed: return "restore_failed";
    case FieldReconcileOutcome::NotOverridden: return "not_overridden";
  }
  return "unknown";
}

struct ArbitrationDecision {
  OwnerToken token{};
  int32_t priority{0};
  bool won{false};
  std::string reason;
};

struct HandoffReceipt {
  uint64_t frame_id{0};
  OwnerToken winner{};
  bool override_applied{false};
  bool handoff_succeeded{true};
  bool restoration_fault_latched{false};
  std::vector<ArbitrationDecision> candidates;
  std::vector<FieldReconcileOutcome> field_outcomes;
  std::string error;

  std::string ToJson() const {
    std::string out = "{\"frame_id\":" + std::to_string(frame_id) +
                      ",\"winner_owner\":" + std::to_string(winner.owner_id) +
                      ",\"winner_gen\":" + std::to_string(winner.generation) +
                      ",\"override_applied\":" + (override_applied ? "true" : "false") +
                      ",\"handoff_succeeded\":" + (handoff_succeeded ? "true" : "false") +
                      ",\"restoration_fault_latched\":" +
                      (restoration_fault_latched ? "true" : "false") + ",\"fields\":[";
    for (size_t i = 0; i < field_outcomes.size(); ++i) {
      if (i) out += ',';
      out += "\"";
      out += FieldReconcileOutcomeName(field_outcomes[i]);
      out += "\"";
    }
    out += "],\"error\":\"" + JsonEscape(error) + "\"}";
    return out;
  }
};

// Generic SCIC Handoff Lease coordinator implementing:
// 1. Deterministic arbitration (descending priority, tie-break ascending owner_id).
// 2. Generation-safe retirement: closes admission immediately, holds payload
//    alive until in-flight invocation + reconciliation finish, reclaims payload
//    outside registry locks, then signals independent ReleaseCompletion.
// 3. Restoration-fault latching: if restoration fails, later frames refuse to
//    treat corrupted native memory as a clean baseline until explicitly cleared.
template <typename StatePayload>
class HandoffCoordinator {
 public:
  using ComputeCallback = std::function<bool(uint64_t frame_id, StatePayload& out_override)>;

  struct Registration {
    OwnerToken token{};
    int32_t priority{0};
    ScopeKind scope{ScopeKind::Session};
    bool eligible{true};
    ComputeCallback callback;
    std::shared_ptr<void> payload_owner;  // Reclaimed only once in_flight == 0!
  };

  struct AdmittedLease {
    OwnerToken token{};
    int32_t priority{0};
    ComputeCallback callback;
    std::shared_ptr<void> payload_pin;
    std::shared_ptr<struct Slot> slot;
  };

  struct Slot {
    OwnerToken token{};
    int32_t priority{0};
    ScopeKind scope{ScopeKind::Session};
    bool eligible{true};
    bool retiring{false};
    bool cleanup_claimed{false};
    uint64_t in_flight{0};
    ComputeCallback callback;
    std::shared_ptr<void> payload_owner;
    std::shared_ptr<ReleaseCompletion> completion;
  };

  OwnerToken Register(uint64_t owner_id, int32_t priority, ScopeKind scope,
                      ComputeCallback callback, std::shared_ptr<void> payload_owner = {}) {
    std::lock_guard<std::mutex> lock(registry_mutex_);
    const uint64_t gen = ++next_generation_;
    auto slot = std::make_shared<Slot>();
    slot->token = {owner_id, gen};
    slot->priority = priority;
    slot->scope = scope;
    slot->eligible = true;
    slot->callback = std::move(callback);
    slot->payload_owner = std::move(payload_owner);
    slot->completion = std::make_shared<ReleaseCompletion>();
    slots_.push_back(slot);
    completions_.push_back({slot->token, slot->completion});
    return slot->token;
  }

  bool SetEligible(OwnerToken token, bool eligible) {
    std::lock_guard<std::mutex> lock(registry_mutex_);
    for (auto& s : slots_) {
      if (s->token == token && !s->retiring) {
        s->eligible = eligible;
        return true;
      }
    }
    return false;
  }

  // Marks the exact generation as retiring immediately (closing admission).
  // Reclaims payload outside the registry mutex once in_flight hits zero,
  // then signals the returned ReleaseCompletion. Repeated releases on the
  // same token return the exact same ReleaseCompletion; stale tokens never
  // affect a replacement generation.
  std::shared_ptr<ReleaseCompletion> Release(OwnerToken token) {
    std::shared_ptr<void> payload_to_reclaim;
    ComputeCallback callback_to_reclaim;
    std::shared_ptr<ReleaseCompletion> completion;
    bool reclaim_now = false;

    {
      std::lock_guard<std::mutex> lock(registry_mutex_);
      for (auto it = slots_.begin(); it != slots_.end(); ++it) {
        auto& s = *it;
        if (s->token == token) {
          s->retiring = true;
          s->eligible = false;
          completion = s->completion;
          if (s->in_flight == 0 && !s->cleanup_claimed) {
            s->cleanup_claimed = true;
            payload_to_reclaim = std::move(s->payload_owner);
            callback_to_reclaim = std::move(s->callback);
            reclaim_now = true;
            slots_.erase(it);
          }
          break;
        }
      }
      if (!completion) {
        for (const auto& entry : completions_) {
          if (entry.first == token) {
            completion = entry.second;
            break;
          }
        }
      }
    }

    if (reclaim_now) {
      // Reclaim payload and callback outside registry_mutex_!
      callback_to_reclaim = nullptr;
      payload_to_reclaim.reset();
      if (completion) completion->SignalComplete();
    }
    if (!completion) {
      completion = std::make_shared<ReleaseCompletion>();
      completion->SignalComplete();
    }
    return completion;
  }

  // Selects the winning eligible lease atomically under registry_mutex_ and
  // acquires an in-flight reference before returning.
  bool Admit(uint64_t frame_id, AdmittedLease* out_lease, HandoffReceipt* receipt) {
    if (receipt) {
      *receipt = HandoffReceipt{};
      receipt->frame_id = frame_id;
    }
    if (restoration_fault_.load(std::memory_order_acquire)) {
      if (receipt) {
        receipt->restoration_fault_latched = true;
        receipt->handoff_succeeded = false;
        receipt->error = "restoration fault latched; refusing new handoffs";
      }
      return false;
    }

    std::lock_guard<std::mutex> lock(registry_mutex_);
    std::shared_ptr<Slot> winner;
    for (const auto& s : slots_) {
      if (s->retiring || !s->eligible) continue;
      if (!winner || s->priority > winner->priority ||
          (s->priority == winner->priority && s->token.owner_id < winner->token.owner_id)) {
        winner = s;
      }
    }

    if (receipt) {
      for (const auto& s : slots_) {
        ArbitrationDecision d;
        d.token = s->token;
        d.priority = s->priority;
        if (s == winner) {
          d.won = true;
          d.reason = "selected";
        } else if (s->retiring) {
          d.reason = "retiring";
        } else if (!s->eligible) {
          d.reason = "ineligible";
        } else if (winner && s->priority < winner->priority) {
          d.reason = "lower_priority";
        } else {
          d.reason = "higher_owner_id_tiebreak";
        }
        receipt->candidates.push_back(std::move(d));
      }
    }

    if (!winner) return false;

    ++winner->in_flight;
    out_lease->token = winner->token;
    out_lease->priority = winner->priority;
    out_lease->callback = winner->callback;
    out_lease->payload_pin = winner->payload_owner;
    out_lease->slot = winner;
    if (receipt) receipt->winner = winner->token;
    return true;
  }

  // Drops the in-flight reference AFTER reconciliation and last payload use.
  // If the generation retired while in flight and this was the last reference,
  // reclaims payload outside the registry mutex and signals completion.
  void FinishAdmitted(AdmittedLease& lease) {
    if (!lease.slot) return;
    // Release caller's local pins before checking final reclamation.
    lease.callback = nullptr;
    lease.payload_pin.reset();

    std::shared_ptr<void> payload_to_reclaim;
    ComputeCallback callback_to_reclaim;
    std::shared_ptr<ReleaseCompletion> completion;
    bool reclaim_now = false;

    {
      std::lock_guard<std::mutex> lock(registry_mutex_);
      auto& s = lease.slot;
      if (s->in_flight > 0) --s->in_flight;
      if (s->retiring && s->in_flight == 0 && !s->cleanup_claimed) {
        s->cleanup_claimed = true;
        payload_to_reclaim = std::move(s->payload_owner);
        callback_to_reclaim = std::move(s->callback);
        completion = s->completion;
        reclaim_now = true;
        for (auto it = slots_.begin(); it != slots_.end(); ++it) {
          if (*it == s) {
            slots_.erase(it);
            break;
          }
        }
      }
    }
    lease.slot.reset();

    if (reclaim_now) {
      callback_to_reclaim = nullptr;
      payload_to_reclaim.reset();
      if (completion) completion->SignalComplete();
    }
  }

  void LatchRestorationFault() noexcept {
    restoration_fault_.store(true, std::memory_order_release);
  }
  bool IsRestorationFaulted() const noexcept {
    return restoration_fault_.load(std::memory_order_acquire);
  }
  void ClearRestorationFaultForReset() noexcept {
    restoration_fault_.store(false, std::memory_order_release);
  }

 private:
  mutable std::mutex registry_mutex_;
  uint64_t next_generation_{0};
  std::vector<std::shared_ptr<Slot>> slots_;
  std::vector<std::pair<OwnerToken, std::shared_ptr<ReleaseCompletion>>> completions_;
  std::atomic<bool> restoration_fault_{false};
};

}  // namespace kinhook::intervention
