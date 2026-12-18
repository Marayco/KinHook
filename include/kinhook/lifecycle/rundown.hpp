#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace kinhook::lifecycle {

// Lock-free striped callback rundown designed for heavily multi-threaded
// engine worker graphs (e.g., AnvilNext 2.0, Fox Engine jobs).
// Hot-path entry/exit touches only a single cache-line-padded stripe hashed
// by thread ID, avoiding global mutex/shared_mutex contention while safely
// handling externally spawned/destroyed threads.
class CallbackRundown {
 public:
  static constexpr size_t kStripeCount = 64;

#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4324)
#endif
  struct alignas(64) Stripe {
    std::atomic<int64_t> active{0};
  };
#ifdef _MSC_VER
#pragma warning(pop)
#endif

  class Guard {
   public:
    Guard() noexcept = default;
    Guard(CallbackRundown* owner, size_t stripe) noexcept
        : owner_(owner), stripe_(stripe), active_(true) {}
    ~Guard() { Release(); }

    Guard(const Guard&) = delete;
    Guard& operator=(const Guard&) = delete;

    Guard(Guard&& other) noexcept
        : owner_(other.owner_), stripe_(other.stripe_), active_(other.active_) {
      other.owner_ = nullptr;
      other.active_ = false;
    }

    Guard& operator=(Guard&& other) noexcept {
      if (this != &other) {
        Release();
        owner_ = other.owner_;
        stripe_ = other.stripe_;
        active_ = other.active_;
        other.owner_ = nullptr;
        other.active_ = false;
      }
      return *this;
    }

    bool engaged() const noexcept { return active_; }
    explicit operator bool() const noexcept { return active_; }

    void Release() noexcept {
      if (active_ && owner_) {
        owner_->Leave(stripe_);
        active_ = false;
        owner_ = nullptr;
      }
    }

   private:
    CallbackRundown* owner_{nullptr};
    size_t stripe_{0};
    bool active_{false};
  };

  // Attempts to enter a callback critical section. Returns an unengaged Guard
  // immediately once Retire() has closed admission.
  Guard TryEnter() noexcept {
    if (retiring_.load(std::memory_order_acquire)) return {};
    const size_t idx = CurrentStripe();
    stripes_[idx].active.fetch_add(1, std::memory_order_acq_rel);
    // Re-check retiring after publishing active count (Dekker-style fence).
    if (retiring_.load(std::memory_order_seq_cst)) {
      stripes_[idx].active.fetch_sub(1, std::memory_order_acq_rel);
      return {};
    }
    return Guard(this, idx);
  }

  // Closes admission to new callbacks immediately. Does not block.
  void BeginRetire() noexcept {
    retiring_.store(true, std::memory_order_seq_cst);
  }

  // Re-opens admission (only valid when fully drained / before reuse).
  void Reset() noexcept {
    retiring_.store(false, std::memory_order_seq_cst);
  }

  bool IsRetiring() const noexcept {
    return retiring_.load(std::memory_order_acquire);
  }

  int64_t InFlightCount() const noexcept {
    int64_t total = 0;
    for (const auto& s : stripes_) {
      total += s.active.load(std::memory_order_seq_cst);
    }
    return total;
  }

  bool IsDrained() const noexcept {
    return retiring_.load(std::memory_order_seq_cst) && InFlightCount() == 0;
  }

  // Waits until all in-flight callbacks exit or timeout expires.
  // Returns true iff quiescent (zero in-flight callbacks).
  bool WaitUntilDrained(uint32_t timeout_ms = 5000) const noexcept {
    if (!retiring_.load(std::memory_order_seq_cst)) return false;
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    uint32_t spins = 0;
    while (InFlightCount() > 0) {
      if (std::chrono::steady_clock::now() >= deadline) return false;
      if (spins < 64) {
        ++spins;
        std::this_thread::yield();
      } else {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
      }
    }
    return true;
  }

 private:
  friend class Guard;

  static size_t CurrentStripe() noexcept;

  void Leave(size_t idx) noexcept {
    stripes_[idx].active.fetch_sub(1, std::memory_order_acq_rel);
  }

  std::atomic<bool> retiring_{false};
  std::array<Stripe, kStripeCount> stripes_{};
};

// Tracks explicit process-lifetime pinning when engine-owned references or
// un-drainable native callbacks prevent safe dynamic FreeLibrary unloading.
class ProcessPinRegistry {
 public:
  bool PinCurrentModule(const std::string& reason);
  bool IsPinned() const noexcept { return pinned_.load(std::memory_order_acquire); }
  std::vector<std::string> Reasons() const;

 private:
  mutable std::mutex mutex_;
  std::atomic<bool> pinned_{false};
  std::vector<std::string> reasons_;
};

ProcessPinRegistry& GlobalPinRegistry();

}  // namespace kinhook::lifecycle
