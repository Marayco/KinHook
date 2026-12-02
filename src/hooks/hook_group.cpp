#include "xhook/hooks/hook_group.hpp"

namespace xhook::hooks {

HookGroup::~HookGroup() { Rollback(); }

HookGroup& HookGroup::AddPreimage(target::PreimageCheck check) {
  preimages_.push_back(std::move(check));
  return *this;
}

InlineHook* HookGroup::AddInline(const InlineHookConfig& config) {
  InlineEntry e;
  e.config = config;
  e.hook = std::make_unique<InlineHook>();
  InlineHook* ptr = e.hook.get();
  inline_entries_.push_back(std::move(e));
  return ptr;
}

MidHook* HookGroup::AddMid(const MidHookConfig& config) {
  MidEntry e;
  e.config = config;
  e.hook = std::make_unique<MidHook>();
  MidHook* ptr = e.hook.get();
  mid_entries_.push_back(std::move(e));
  return ptr;
}

IatHook* HookGroup::AddIat(const IatHookConfig& config) {
  IatEntry e;
  e.config = config;
  e.hook = std::make_unique<IatHook>();
  IatHook* ptr = e.hook.get();
  iat_entries_.push_back(std::move(e));
  return ptr;
}

Status HookGroup::Commit() {
  if (committed_) {
    return Status::Error(StatusCode::AlreadyHooked, "HookGroup already committed: " + name_);
  }

  // Phase 1: Validate all group-wide preimages before modifying a single byte.
  if (!preimages_.empty()) {
    const Status pre = target::VerifyPreimages(preimages_);
    if (!pre) return pre;
  }

  // Phase 2: Install inline hooks, mid-hooks, and IAT hooks; roll back atomically on any error.
  for (auto& e : inline_entries_) {
    const Status st = e.hook->Install(e.config);
    if (!st) {
      Rollback();
      return st;
    }
  }
  for (auto& e : mid_entries_) {
    const Status st = e.hook->Install(e.config);
    if (!st) {
      Rollback();
      return st;
    }
  }
  for (auto& e : iat_entries_) {
    const Status st = e.hook->Install(e.config);
    if (!st) {
      Rollback();
      return st;
    }
  }

  // Phase 3: Verify every receipt before sealing group commit.
  const Status verify = VerifyAllIntegrity();
  if (!verify) {
    Rollback();
    return verify;
  }

  committed_ = true;
  return Status::Ok("HookGroup committed: " + name_);
}

Status HookGroup::Rollback(uint32_t drain_timeout_ms) {
  Status first_err = Status::Ok();
  for (auto it = iat_entries_.rbegin(); it != iat_entries_.rend(); ++it) {
    if (it->hook && it->hook->installed()) {
      const Status st = it->hook->Remove();
      if (!st && first_err.ok()) first_err = st;
    }
  }
  for (auto it = mid_entries_.rbegin(); it != mid_entries_.rend(); ++it) {
    if (it->hook && it->hook->installed()) {
      const Status st = it->hook->Remove(drain_timeout_ms);
      if (!st && first_err.ok()) first_err = st;
    }
  }
  for (auto it = inline_entries_.rbegin(); it != inline_entries_.rend(); ++it) {
    if (it->hook && it->hook->installed()) {
      const Status st = it->hook->Remove(drain_timeout_ms);
      if (!st && first_err.ok()) first_err = st;
    }
  }
  committed_ = false;
  return first_err;
}

Status HookGroup::VerifyAllIntegrity() const {
  for (const auto& e : inline_entries_) {
    const Status st = e.hook->VerifyIntegrity();
    if (!st) return st;
  }
  for (const auto& e : mid_entries_) {
    const Status st = e.hook->VerifyIntegrity();
    if (!st) return st;
  }
  for (const auto& e : iat_entries_) {
    const Status st = e.hook->Receipt().VerifyIntegrity();
    if (!st) return st;
  }
  return Status::Ok();
}

std::vector<const HookReceipt*> HookGroup::Receipts() const {
  std::vector<const HookReceipt*> out;
  out.reserve(inline_entries_.size() + mid_entries_.size() + iat_entries_.size());
  for (const auto& e : inline_entries_) out.push_back(&e.hook->Receipt());
  for (const auto& e : mid_entries_) out.push_back(&e.hook->Receipt());
  for (const auto& e : iat_entries_) out.push_back(&e.hook->Receipt());
  return out;
}

std::string HookGroup::ToJson() const {
  std::string out = "{\"group\":\"" + JsonEscape(name_) +
                    "\",\"committed\":" + (committed_ ? "true" : "false") +
                    ",\"hooks\":[";
  const auto receipts = Receipts();
  for (size_t i = 0; i < receipts.size(); ++i) {
    if (i) out += ',';
    out += receipts[i]->ToJson();
  }
  out += "]}";
  return out;
}

}  // namespace xhook::hooks
