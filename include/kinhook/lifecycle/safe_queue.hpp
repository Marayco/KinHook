#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>

namespace kinhook::lifecycle {

// Bounded MPSC command queue for marshaling work from UI/render/worker threads
// onto a thread-affine engine safe-point hook (e.g., Lua VM main thread,
// AnvilNext world tick, or D3D11 Present thread).
template <typename Command, size_t Capacity = 128>
class SafePointQueue {
 public:
  static_assert(Capacity >= 2, "Capacity must be at least 2");

  struct Stats {
    uint64_t enqueued{0};
    uint64_t drained{0};
    uint64_t dropped{0};
    uint64_t wrong_thread_rejects{0};
    uint32_t pending{0};
  };

  void BindConsumerThread(uint32_t thread_id) noexcept {
    consumer_thread_.store(thread_id, std::memory_order_release);
  }

  uint32_t ConsumerThread() const noexcept {
    return consumer_thread_.load(std::memory_order_acquire);
  }

  bool Enqueue(const Command& cmd) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (count_ >= Capacity) {
      dropped_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    ring_[tail_] = cmd;
    tail_ = (tail_ + 1) % Capacity;
    ++count_;
    pending_.store(static_cast<uint32_t>(count_), std::memory_order_release);
    enqueued_.fetch_add(1, std::memory_order_relaxed);
    return true;
  }

  // Drains up to max_items on the bound consumer thread (if bound).
  template <typename Fn>
  size_t Drain(uint32_t current_thread_id, size_t max_items, Fn&& fn) {
    const uint32_t expected = consumer_thread_.load(std::memory_order_acquire);
    if (expected != 0 && expected != current_thread_id) {
      wrong_thread_rejects_.fetch_add(1, std::memory_order_relaxed);
      return 0;
    }
    size_t processed = 0;
    while (processed < max_items) {
      Command item{};
      {
        std::lock_guard<std::mutex> lock(mutex_);
        if (count_ == 0) break;
        item = ring_[head_];
        head_ = (head_ + 1) % Capacity;
        --count_;
        pending_.store(static_cast<uint32_t>(count_), std::memory_order_release);
      }
      fn(item);
      drained_.fetch_add(1, std::memory_order_relaxed);
      ++processed;
    }
    return processed;
  }

  void Clear() {
    std::lock_guard<std::mutex> lock(mutex_);
    head_ = tail_ = count_ = 0;
    pending_.store(0, std::memory_order_release);
  }

  Stats SnapshotStats() const noexcept {
    return {
        enqueued_.load(std::memory_order_relaxed),
        drained_.load(std::memory_order_relaxed),
        dropped_.load(std::memory_order_relaxed),
        wrong_thread_rejects_.load(std::memory_order_relaxed),
        pending_.load(std::memory_order_acquire),
    };
  }

 private:
  mutable std::mutex mutex_;
  std::array<Command, Capacity> ring_{};
  size_t head_{0};
  size_t tail_{0};
  size_t count_{0};
  std::atomic<uint32_t> consumer_thread_{0};
  std::atomic<uint32_t> pending_{0};
  std::atomic<uint64_t> enqueued_{0};
  std::atomic<uint64_t> drained_{0};
  std::atomic<uint64_t> dropped_{0};
  std::atomic<uint64_t> wrong_thread_rejects_{0};
};

}  // namespace kinhook::lifecycle
