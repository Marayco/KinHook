#pragma once

#include <atomic>
#include <cstdint>
#include <exception>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

#include "kinhook/core/types.hpp"

namespace kinhook::intervention {

// SCIC Demand Lease: OR-aggregated shared resource/mode requests.
// Multiple independent owners/subsystems can demand the same resource
// (e.g., zone streaming, cursor capture, world timestop, HUD suppression).
// Releasing one owner never cancels another owner's active demand; state
// transitions invoke the transition callback only on 0->1 and 1->0 edges.
//
// Callbacks run one at a time and never under the registry lock. An edge made
// while another thread is in the callback is delivered by that thread once its
// callback returns, and edges that cancel out meanwhile are not delivered: treat
// `active` as the state to apply, not as a count of edges. The last value
// delivered matches IsDemanded() once the edges stop.
//
// A transition callback must therefore:
//  - Not throw. If one does, delivery goes on and the delivering caller rethrows
//    the first exception. That caller may not be the thread whose edge failed,
//    and a rethrow inside ScopedDemandLease's destructor ends the process.
//  - Not rely on running on the thread that called Acquire, Release or
//    ReleaseOwner. Another thread's call can deliver the edge.
//  - Not rely on having run by the time Acquire, Release or ReleaseOwner
//    returns. Callers that need the current state read IsDemanded().
// The registry must outlive every call into it, including the callbacks run.
class DemandRegistry {
 public:
  using TransitionFn = std::function<void(bool active)>;

  struct Entry {
    OwnerToken token{};
    ScopeKind scope{ScopeKind::Session};
    std::string label;
  };

  explicit DemandRegistry(std::string resource_name = {}, TransitionFn on_transition = {})
      : resource_name_(std::move(resource_name)), on_transition_(std::move(on_transition)) {}

  void SetTransitionCallback(TransitionFn fn) {
    std::lock_guard<std::mutex> lock(mutex_);
    on_transition_ = std::move(fn);
  }

  OwnerToken Acquire(uint64_t owner_id, ScopeKind scope = ScopeKind::Session,
                     std::string label = {}) {
    OwnerToken tok{};
    bool edge_on = false;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      tok = {owner_id, ++next_gen_};
      const bool was_active = !entries_.empty();
      entries_.push_back({tok, scope, std::move(label)});
      edge_on = !was_active;
      active_.store(true, std::memory_order_release);
    }
    if (edge_on) DeliverTransitions();
    return tok;
  }

  bool Release(OwnerToken token) {
    bool removed = false;
    bool edge_off = false;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      for (auto it = entries_.begin(); it != entries_.end(); ++it) {
        if (it->token == token) {
          entries_.erase(it);
          removed = true;
          break;
        }
      }
      if (removed && entries_.empty()) {
        active_.store(false, std::memory_order_release);
        edge_off = true;
      }
    }
    if (edge_off) DeliverTransitions();
    return removed;
  }

  // Releases all demands belonging to a specific owner_id (e.g., plugin disconnect).
  size_t ReleaseOwner(uint64_t owner_id) {
    size_t removed = 0;
    bool edge_off = false;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      const bool was_active = !entries_.empty();
      for (auto it = entries_.begin(); it != entries_.end();) {
        if (it->token.owner_id == owner_id) {
          it = entries_.erase(it);
          ++removed;
        } else {
          ++it;
        }
      }
      if (was_active && entries_.empty()) {
        active_.store(false, std::memory_order_release);
        edge_off = true;
      }
    }
    if (edge_off) DeliverTransitions();
    return removed;
  }

  // Hot-path lock-free active check.
  bool IsDemanded() const noexcept {
    return active_.load(std::memory_order_acquire);
  }

  size_t DemandCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return entries_.size();
  }

  std::string ToJson() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::string out = "{\"resource\":\"" + JsonEscape(resource_name_) +
                      "\",\"demanded\":" + (entries_.empty() ? "false" : "true") +
                      ",\"count\":" + std::to_string(entries_.size()) + ",\"owners\":[";
    for (size_t i = 0; i < entries_.size(); ++i) {
      if (i) out += ',';
      out += "{\"owner\":" + std::to_string(entries_[i].token.owner_id) +
             ",\"gen\":" + std::to_string(entries_[i].token.generation) +
             ",\"scope\":\"" + ScopeKindName(entries_[i].scope) +
             "\",\"label\":\"" + JsonEscape(entries_[i].label) + "\"}";
    }
    out += "]}";
    return out;
  }

 private:
  // Hands the callback the current state until the last value delivered is the
  // current one. Only one thread delivers at a time; any other thread leaves its
  // edge to that thread, which re-reads the state after every callback.
  void DeliverTransitions() {
    std::unique_lock<std::mutex> lock(mutex_);
    if (delivering_) return;
    delivering_ = true;
    struct EndDelivery {
      std::unique_lock<std::mutex>& lock;
      bool& delivering;
      ~EndDelivery() {
        if (!lock.owns_lock()) lock.lock();
        delivering = false;
      }
    } end_delivery{lock, delivering_};
    std::exception_ptr failure;
    for (;;) {
      const bool now = !entries_.empty();
      if (now == delivered_) break;
      TransitionFn cb = on_transition_;  // copy first: a throwing copy delivers nothing
      delivered_ = now;
      if (!cb) continue;
      lock.unlock();
      try {
        cb(now);
      } catch (...) {
        if (!failure) failure = std::current_exception();
      }
      lock.lock();
    }
    if (failure) std::rethrow_exception(failure);
  }

  std::string resource_name_;
  mutable std::mutex mutex_;
  uint64_t next_gen_{0};
  std::vector<Entry> entries_;
  TransitionFn on_transition_;
  std::atomic<bool> active_{false};
  bool delivered_{false};   // last state handed to the callback (guarded by mutex_)
  bool delivering_{false};  // a thread is running DeliverTransitions (guarded by mutex_)
};

// Move-only RAII Demand Lease handle.
class ScopedDemandLease {
 public:
  ScopedDemandLease() = default;
  ScopedDemandLease(DemandRegistry& registry, uint64_t owner_id,
                    ScopeKind scope = ScopeKind::Session, std::string label = {})
      : registry_(&registry), token_(registry.Acquire(owner_id, scope, std::move(label))) {}
  ~ScopedDemandLease() { Release(); }

  ScopedDemandLease(const ScopedDemandLease&) = delete;
  ScopedDemandLease& operator=(const ScopedDemandLease&) = delete;
  ScopedDemandLease(ScopedDemandLease&& other) noexcept
      : registry_(other.registry_), token_(other.token_) {
    other.registry_ = nullptr;
    other.token_ = {};
  }
  ScopedDemandLease& operator=(ScopedDemandLease&& other) noexcept {
    if (this != &other) {
      Release();
      registry_ = other.registry_;
      token_ = other.token_;
      other.registry_ = nullptr;
      other.token_ = {};
    }
    return *this;
  }

  void Release() {
    if (registry_ && token_.valid()) {
      registry_->Release(token_);
    }
    registry_ = nullptr;
    token_ = {};
  }

  bool active() const noexcept { return registry_ != nullptr && token_.valid(); }
  OwnerToken token() const noexcept { return token_; }

 private:
  DemandRegistry* registry_{nullptr};
  OwnerToken token_{};
};

}  // namespace kinhook::intervention
