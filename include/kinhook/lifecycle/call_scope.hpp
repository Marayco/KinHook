#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace kinhook::lifecycle {

// Bounded-depth per-thread call-stack scope for correlating outer hook
// boundaries with inner hooks on the same thread without heap allocation.
// Also serves as a reentrancy depth guard (e.g., preventing synchronous
// User32 WndProc / cursor lease reentrancy deadlocks).
template <typename T, size_t MaxDepth = 8>
class CallScopeStack {
 public:
  static_assert(MaxDepth > 0, "MaxDepth must be positive");

  class ScopedPush {
   public:
    ScopedPush(CallScopeStack& stack, const T& value) noexcept
        : stack_(&stack), pushed_(stack.Push(value)) {}
    ~ScopedPush() {
      if (pushed_ && stack_) stack_->Pop();
    }

    ScopedPush(const ScopedPush&) = delete;
    ScopedPush& operator=(const ScopedPush&) = delete;

    bool pushed() const noexcept { return pushed_; }
    explicit operator bool() const noexcept { return pushed_; }

    T* value() noexcept { return pushed_ ? stack_->Top() : nullptr; }
    const T* value() const noexcept { return pushed_ ? stack_->Top() : nullptr; }

   private:
    CallScopeStack* stack_{nullptr};
    bool pushed_{false};
  };

  bool Push(const T& value) noexcept {
    auto& state = ThreadState();
    if (state.depth >= MaxDepth) return false;
    state.items[state.depth++] = value;
    return true;
  }

  void Pop() noexcept {
    auto& state = ThreadState();
    if (state.depth > 0) {
      --state.depth;
      state.items[state.depth] = T{};
    }
  }

  T* Top() noexcept {
    auto& state = ThreadState();
    return state.depth > 0 ? &state.items[state.depth - 1] : nullptr;
  }

  const T* Top() const noexcept {
    const auto& state = ThreadState();
    return state.depth > 0 ? &state.items[state.depth - 1] : nullptr;
  }

  size_t Depth() const noexcept { return ThreadState().depth; }
  bool Active() const noexcept { return Depth() > 0; }

  // Helper for callers needing a scoped push bound to this stack instance.
  ScopedPush Enter(const T& value) noexcept { return ScopedPush(*this, value); }

 private:
  struct State {
    size_t depth{0};
    std::array<T, MaxDepth> items{};
  };

  // Distinct per-instance thread-local storage is achieved when CallScopeStack
  // is templated on a unique tag type (e.g., struct ClockScopeTag).
  static State& ThreadState() noexcept {
    thread_local State state{};
    return state;
  }
};

// Lightweight per-thread reentrancy guard keyed by a tag type.
template <typename Tag>
class ReentrancyGuard {
 public:
  ReentrancyGuard() noexcept {
    auto& flag = Flag();
    if (!flag) {
      flag = true;
      acquired_ = true;
    }
  }
  ~ReentrancyGuard() {
    if (acquired_) Flag() = false;
  }

  ReentrancyGuard(const ReentrancyGuard&) = delete;
  ReentrancyGuard& operator=(const ReentrancyGuard&) = delete;

  bool entered() const noexcept { return acquired_; }
  explicit operator bool() const noexcept { return acquired_; }

  static bool IsInside() noexcept { return Flag(); }

 private:
  static bool& Flag() noexcept {
    thread_local bool inside = false;
    return inside;
  }
  bool acquired_{false};
};

}  // namespace kinhook::lifecycle
