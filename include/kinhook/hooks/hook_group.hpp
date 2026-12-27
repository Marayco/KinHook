#pragma once

#include <memory>
#include <string>
#include <vector>

#include "kinhook/core/target.hpp"
#include "kinhook/core/types.hpp"
#include "kinhook/hooks/hook_engine.hpp"
#include "kinhook/hooks/iat_hook.hpp"
#include "kinhook/hooks/mid_hook.hpp"
#include "kinhook/hooks/receipt.hpp"

namespace kinhook::hooks {

// Transactional verified hook group:
// 1. Evaluates every preimage invariant across the group before patching.
// 2. Installs all inline, mid-function, and IAT hooks in order.
// 3. Verifies every emitted receipt. On failure, attempts rollback in reverse
//    order and includes any cleanup failure in the original status detail.
class HookGroup {
 public:
  explicit HookGroup(std::string group_name = {}) : name_(std::move(group_name)) {}
  ~HookGroup();

  HookGroup(const HookGroup&) = delete;
  HookGroup& operator=(const HookGroup&) = delete;

  HookGroup& AddPreimage(target::PreimageCheck check);
  InlineHook* AddInline(const InlineHookConfig& config);
  MidHook* AddMid(const MidHookConfig& config);
  IatHook* AddIat(const IatHookConfig& config);

  Status Commit();
  // If removal conflicts, keep the group alive and retry Rollback after the
  // newer owner detaches. committed() alone does not prove every hook is gone.
  // After Timeout a call is still inside an inline or mid hook: try again until this returns
  // Ok. Ok means that the counted calls of those hooks have left. Import hooks do not wait for
  // their callers.
  Status Rollback(uint32_t drain_timeout_ms = 5000);

  bool committed() const noexcept { return committed_; }
  Status VerifyAllIntegrity() const;
  std::vector<const HookReceipt*> Receipts() const;
  std::string ToJson() const;

 private:
  struct InlineEntry {
    InlineHookConfig config;
    std::unique_ptr<InlineHook> hook;
  };
  struct MidEntry {
    MidHookConfig config;
    std::unique_ptr<MidHook> hook;
  };
  struct IatEntry {
    IatHookConfig config;
    std::unique_ptr<IatHook> hook;
  };

  // Pending: a hook whose earlier removal timed out.
  Status RemoveAll(uint32_t installed_timeout_ms, uint32_t pending_timeout_ms);

  std::string name_;
  bool committed_{false};
  std::vector<target::PreimageCheck> preimages_;
  std::vector<InlineEntry> inline_entries_;
  std::vector<MidEntry> mid_entries_;
  std::vector<IatEntry> iat_entries_;
};

}  // namespace kinhook::hooks
