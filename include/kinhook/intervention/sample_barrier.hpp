#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>

#include "kinhook/core/types.hpp"

namespace kinhook::intervention {

// Engine-agnostic multi-hook Participant Consensus / Epoch Barrier.
// Generalized from MGSV-MVM's AuthoredSampleClock/NativeFrameClock:
// coordinates N independent hooked subsystems (e.g., Camera, Actors, Physics,
// Props, Effects, Present) across worker threads and pipelined frames.
// Each participant observes, withdraws (if superseded), or records zero-alloc
// bitmask decline reasons so stalled renders/tests immediately name the cause.
class SampleBarrier {
 public:
  static constexpr uint32_t kMaxChannels = 32;

  struct Token {
    uint64_t lease_id{0};
    uint64_t generation{0};
    uint64_t epoch{0};
    double sample_time{0.0};

    bool operator==(const Token& o) const noexcept {
      return lease_id == o.lease_id && generation == o.generation &&
             epoch == o.epoch;
    }
  };

  struct Snapshot {
    bool active{false};
    Token token{};
    uint32_t required_mask{0};
    uint32_t observed_mask{0};
    uint32_t missing_mask{0};
    bool ready{false};
  };

  bool Begin(uint64_t generation, uint32_t required_mask, double start_time = 0.0) {
    if (!generation || !required_mask) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    if (active_.load(std::memory_order_relaxed)) return false;
    token_ = {++lease_seq_, generation, 0, start_time};
    required_mask_ = required_mask;
    observed_mask_.store(0, std::memory_order_release);
    for (auto& bits : decline_bits_) bits.store(0, std::memory_order_relaxed);
    for (auto& cnt : decline_counts_) cnt.store(0, std::memory_order_relaxed);
    active_.store(true, std::memory_order_release);
    return true;
  }

  bool AdvanceEpoch(double sample_time) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!active_.load(std::memory_order_relaxed)) return false;
    ++token_.epoch;
    token_.sample_time = sample_time;
    observed_mask_.store(0, std::memory_order_release);
    return true;
  }

  void End() {
    std::lock_guard<std::mutex> lock(mutex_);
    active_.store(false, std::memory_order_release);
    observed_mask_.store(0, std::memory_order_release);
  }

  bool Active() const noexcept {
    return active_.load(std::memory_order_acquire);
  }

  bool CurrentToken(Token* out) const {
    if (!Active() || !out) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    if (!active_.load(std::memory_order_relaxed)) return false;
    *out = token_;
    return true;
  }

  bool Observe(uint32_t channel_bit, const Token& token) {
    if (!Active() || !channel_bit) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    if (!active_.load(std::memory_order_relaxed) || !(token == token_)) return false;
    observed_mask_.fetch_or(channel_bit, std::memory_order_acq_rel);
    return true;
  }

  bool Withdraw(uint32_t channel_bit, const Token& token) {
    if (!Active() || !channel_bit) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    if (!active_.load(std::memory_order_relaxed) || !(token == token_)) return false;
    observed_mask_.fetch_and(~channel_bit, std::memory_order_acq_rel);
    return true;
  }

  // Lock-free zero-allocation decline reason bitmask recording for diagnostics.
  void RecordDecline(uint32_t channel_index, uint32_t reason_bits) noexcept {
    if (channel_index >= kMaxChannels || !Active()) return;
    decline_bits_[channel_index].fetch_or(reason_bits, std::memory_order_relaxed);
    decline_counts_[channel_index].fetch_add(1, std::memory_order_relaxed);
  }

  uint32_t DeclineBits(uint32_t channel_index) const noexcept {
    return channel_index < kMaxChannels
               ? decline_bits_[channel_index].load(std::memory_order_relaxed)
               : 0;
  }

  uint64_t DeclineCount(uint32_t channel_index) const noexcept {
    return channel_index < kMaxChannels
               ? decline_counts_[channel_index].load(std::memory_order_relaxed)
               : 0;
  }

  Snapshot State() const {
    std::lock_guard<std::mutex> lock(mutex_);
    Snapshot s;
    s.active = active_.load(std::memory_order_acquire);
    s.token = token_;
    s.required_mask = required_mask_;
    s.observed_mask = observed_mask_.load(std::memory_order_acquire);
    s.missing_mask = required_mask_ & ~s.observed_mask;
    s.ready = s.active && (s.missing_mask == 0);
    return s;
  }

 private:
  mutable std::mutex mutex_;
  std::atomic<bool> active_{false};
  uint64_t lease_seq_{0};
  Token token_{};
  uint32_t required_mask_{0};
  std::atomic<uint32_t> observed_mask_{0};
  std::array<std::atomic<uint32_t>, kMaxChannels> decline_bits_{};
  std::array<std::atomic<uint64_t>, kMaxChannels> decline_counts_{};
};

}  // namespace kinhook::intervention
