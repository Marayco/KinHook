#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "kinhook/core/target.hpp"
#include "kinhook/core/types.hpp"
#include "kinhook/hooks/receipt.hpp"
#include "kinhook/lifecycle/rundown.hpp"

namespace kinhook::hooks {

union alignas(16) XmmReg {
  uint8_t u8[16];
  uint32_t u32[4];
  uint64_t u64[2];
  float f32[4];
  double f64[2];
};

#if defined(_M_X64) || defined(__x86_64__)
struct alignas(16) MidHookContext {
  XmmReg xmm[16];  // xmm0..xmm15 preserved across mid-function callback
  uintptr_t rflags;
  uintptr_t r15, r14, r13, r12, r11, r10, r9, r8;
  uintptr_t rdi, rsi, rbp, rbx, rdx, rcx, rax;
  uintptr_t rsp;   // Original native RSP at hook site
  uintptr_t rip;   // Original hook site address (modifiable to redirect flow!)
};
#else
struct alignas(16) MidHookContext {
  XmmReg xmm[8];   // xmm0..xmm7 preserved across mid-function callback
  uintptr_t eflags;
  uintptr_t edi, esi, ebp, ebx, edx, ecx, eax;
  uintptr_t esp;   // Original native ESP at hook site
  uintptr_t eip;   // Original hook site address
};
#endif

using MidHookCallback = void (*)(MidHookContext& ctx, void* user_data);

struct MidHookConfig {
  std::string name;
  uintptr_t target{0};
  MidHookCallback callback{nullptr};
  void* user_data{nullptr};
  OwnerToken owner{};
  ForeignHookPolicy foreign_policy{ForeignHookPolicy::FailClosed};
  std::vector<target::PreimageCheck> preimages;
  bool suspend_threads{true};
  // Permit the longer x64 patch when a rel32 trampoline cannot be allocated.
  bool allow_far_patch{false};
};

// First-class x86/x64 mid-function register-preserving hook.
// Saves/restores GPRs, XMMs, and FLAGS automatically, registers x64 dynamic
// unwind metadata (RtlAddFunctionTable) so SEH/stack-walking remains intact,
// and executes relocated displaced instructions before resuming.
// Eliminates hand-written MASM64 stubs like sandbox_gun_spread_hud.asm.
class MidHook {
 public:
  MidHook();
  ~MidHook();

  MidHook(const MidHook&) = delete;
  MidHook& operator=(const MidHook&) = delete;
  MidHook(MidHook&& other) noexcept;
  MidHook& operator=(MidHook&& other) noexcept;

  Status Install(const MidHookConfig& config);
  // A conflicting patch leaves the hook active. Keep the callback and hook
  // alive until the later owner detaches and Remove succeeds.
  // On Timeout a callback is still inside: call Remove again to finish. Until that returns Ok,
  // Install refuses and the module must stay loaded.
  Status Remove(uint32_t drain_timeout_ms = 5000);

  // False after a Timeout too. Only Remove returning Ok means that the removal is finished.
  bool installed() const noexcept;
  const HookReceipt& Receipt() const noexcept;
  Status VerifyIntegrity() const;
  lifecycle::CallbackRundown& Rundown() noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace kinhook::hooks
