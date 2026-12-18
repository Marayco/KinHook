#pragma once

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "kinhook/core/types.hpp"

namespace kinhook::intervention {

struct ObservationRecord {
  uint64_t timestamp_qpc{0};
  uint32_t thread_id{0};
  uint32_t tag{0};
  uintptr_t caller_address{0};
  uintptr_t arg0{0};
  uintptr_t arg1{0};
  uintptr_t arg2{0};
  uintptr_t arg3{0};
};

// SCIC Observation Lease: opt-in, rate/budget-bounded runtime observation
// channel with zero-allocation hot-path recording, dropped-event counters,
// caller-address histogramming (ideal for AnvilNext/Fox RE discovery),
// and structured JSON export for humans and coding agents.
template <size_t RingCapacity = 1024>
class ObservationChannel {
 public:
  static_assert((RingCapacity & (RingCapacity - 1)) == 0,
                "RingCapacity must be a power of 2");

  struct Stats {
    bool active{false};
    uint64_t recorded{0};
    uint64_t dropped{0};
    uint64_t sampled_out{0};
    uint32_t sample_every_n{1};
    uint32_t subscriber_count{0};
  };

  explicit ObservationChannel(std::string name = {}) : name_(std::move(name)) {}

  OwnerToken Subscribe(uint64_t owner_id, uint32_t sample_every_n = 1) {
    std::lock_guard<std::mutex> lock(sub_mutex_);
    const OwnerToken tok{owner_id, ++next_gen_};
    subscribers_.push_back(tok);
    if (sample_every_n > 0) {
      sample_every_n_.store(sample_every_n, std::memory_order_release);
    }
    enabled_.store(true, std::memory_order_release);
    return tok;
  }

  bool Unsubscribe(OwnerToken token) {
    std::lock_guard<std::mutex> lock(sub_mutex_);
    for (auto it = subscribers_.begin(); it != subscribers_.end(); ++it) {
      if (*it == token) {
        subscribers_.erase(it);
        if (subscribers_.empty()) {
          enabled_.store(false, std::memory_order_release);
        }
        return true;
      }
    }
    return false;
  }

  // Zero-observer fast path: single relaxed atomic load.
  bool IsActive() const noexcept {
    return enabled_.load(std::memory_order_relaxed);
  }

  // Bounded, allocation-free hot-path record. Drops cleanly under contention
  // rather than blocking engine worker threads.
  bool Record(const ObservationRecord& rec) noexcept {
    if (!enabled_.load(std::memory_order_acquire)) return false;
    const uint32_t stride = sample_every_n_.load(std::memory_order_relaxed);
    const uint64_t seq = attempts_.fetch_add(1, std::memory_order_relaxed);
    if (stride > 1 && (seq % stride) != 0) {
      sampled_out_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    std::unique_lock<std::mutex> lock(ring_mutex_, std::try_to_lock);
    if (!lock.owns_lock()) {
      dropped_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    ring_[write_idx_ & (RingCapacity - 1)] = rec;
    ++write_idx_;
    if (count_ < RingCapacity) {
      ++count_;
    } else {
      dropped_.fetch_add(1, std::memory_order_relaxed);
    }
    recorded_.fetch_add(1, std::memory_order_relaxed);
    return true;
  }

  std::vector<ObservationRecord> SnapshotRecords(size_t max_count = RingCapacity) const {
    std::lock_guard<std::mutex> lock(ring_mutex_);
    const size_t n = count_ < max_count ? count_ : max_count;
    std::vector<ObservationRecord> out;
    out.reserve(n);
    const size_t start = (write_idx_ >= count_) ? (write_idx_ - count_) : 0;
    const size_t skip = count_ > n ? (count_ - n) : 0;
    for (size_t i = skip; i < count_; ++i) {
      out.push_back(ring_[(start + i) & (RingCapacity - 1)]);
    }
    return out;
  }

  // Aggregates caller return addresses from the current ring snapshot.
  std::vector<std::pair<uintptr_t, uint64_t>> CallerHistogram() const {
    auto recs = SnapshotRecords();
    std::unordered_map<uintptr_t, uint64_t> counts;
    for (const auto& r : recs) ++counts[r.caller_address];
    std::vector<std::pair<uintptr_t, uint64_t>> sorted(counts.begin(), counts.end());
    std::sort(sorted.begin(), sorted.end(),
              [](const auto& a, const auto& b) { return a.second > b.second; });
    return sorted;
  }

  void Clear() {
    std::lock_guard<std::mutex> lock(ring_mutex_);
    write_idx_ = 0;
    count_ = 0;
  }

  Stats SnapshotStats() const {
    std::lock_guard<std::mutex> lock(sub_mutex_);
    return {
        enabled_.load(std::memory_order_acquire),
        recorded_.load(std::memory_order_relaxed),
        dropped_.load(std::memory_order_relaxed),
        sampled_out_.load(std::memory_order_relaxed),
        sample_every_n_.load(std::memory_order_relaxed),
        static_cast<uint32_t>(subscribers_.size()),
    };
  }

  std::string ToJson(size_t max_records = 32) const {
    const auto st = SnapshotStats();
    const auto hist = CallerHistogram();
    std::string out = "{\"channel\":\"" + JsonEscape(name_) +
                      "\",\"active\":" + (st.active ? "true" : "false") +
                      ",\"recorded\":" + std::to_string(st.recorded) +
                      ",\"dropped\":" + std::to_string(st.dropped) +
                      ",\"sampled_out\":" + std::to_string(st.sampled_out) +
                      ",\"top_callers\":[";
    const size_t hcount = hist.size() < 16 ? hist.size() : 16;
    for (size_t i = 0; i < hcount; ++i) {
      if (i) out += ',';
      out += "{\"address\":\"" + HexAddress(hist[i].first) +
             "\",\"hits\":" + std::to_string(hist[i].second) + "}";
    }
    out += "],\"recent\":[";
    auto recs = SnapshotRecords(max_records);
    for (size_t i = 0; i < recs.size(); ++i) {
      if (i) out += ',';
      out += "{\"tid\":" + std::to_string(recs[i].thread_id) +
             ",\"tag\":" + std::to_string(recs[i].tag) +
             ",\"caller\":\"" + HexAddress(recs[i].caller_address) +
             "\",\"a0\":\"" + HexAddress(recs[i].arg0) +
             "\",\"a1\":\"" + HexAddress(recs[i].arg1) + "\"}";
    }
    out += "]}";
    return out;
  }

 private:
  std::string name_;
  mutable std::mutex sub_mutex_;
  uint64_t next_gen_{0};
  std::vector<OwnerToken> subscribers_;
  std::atomic<bool> enabled_{false};
  std::atomic<uint32_t> sample_every_n_{1};
  std::atomic<uint64_t> attempts_{0};
  std::atomic<uint64_t> recorded_{0};
  std::atomic<uint64_t> dropped_{0};
  std::atomic<uint64_t> sampled_out_{0};

  mutable std::mutex ring_mutex_;
  std::array<ObservationRecord, RingCapacity> ring_{};
  size_t write_idx_{0};
  size_t count_{0};
};

}  // namespace kinhook::intervention
