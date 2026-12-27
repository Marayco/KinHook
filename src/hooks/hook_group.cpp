#include "kinhook/hooks/hook_group.hpp"

#include <type_traits>

namespace kinhook::hooks {
namespace {

// The detour reaches its hook through the pointer that Add gave out. If the hook cannot be
// removed, calls can still come in, so the object is given up instead of freed.
template <typename Hook>
void Discard(std::unique_ptr<Hook>& hook) {
  Status removed;
  if constexpr (std::is_same_v<Hook, IatHook>) {
    removed = hook->Remove();
  } else {
    removed = hook->Remove(hook->installed() ? 5000 : 0);
  }
  if (!removed) (void)hook.release();
}

}  // namespace

HookGroup::~HookGroup() {
  for (auto it = iat_entries_.rbegin(); it != iat_entries_.rend(); ++it) Discard(it->hook);
  for (auto it = mid_entries_.rbegin(); it != mid_entries_.rend(); ++it) Discard(it->hook);
  for (auto it = inline_entries_.rbegin(); it != inline_entries_.rend(); ++it) Discard(it->hook);
}

HookGroup& HookGroup::AddPreimage(target::PreimageCheck check) {
  preimages_.push_back(std::move(check));
  return *this;
}

InlineHook* HookGroup::AddInline(const InlineHookConfig& config) {
  InlineEntry e;
  e.config = config;
  e.hook = std::make_unique<InlineHook>();
  e.hook->SetTarget(config.target);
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
    Status pre = target::VerifyPreimages(preimages_);
    if (!pre) {
      pre.detail = "HookGroup '" + name_ + "' preflight: " + pre.detail;
      return pre;
    }
  }

  // Report the original code and Win32 error even if cleanup also fails.
  const auto fail = [this](Status cause) {
    const Status cleanup = RemoveAll(5000, 0);
    cause.detail = "HookGroup '" + name_ + "' " + cause.detail;
    if (!cleanup) cause.detail += " (cleanup also failed: " + cleanup.detail + ")";
    return cause;
  };

  // Phase 2: A failed install may have no receipt. Identify it from the config.
  const auto install = [](auto& entries, const char* kind) {
    for (size_t i = 0; i < entries.size(); ++i) {
      auto& e = entries[i];
      Status st = e.hook->Install(e.config);
      if (!st) {
        const auto& name = e.config.name;
        const auto label = name.empty() ? "#" + std::to_string(i + 1) : "'" + name + "'";
        st.detail = std::string("install ") + kind + " " + label + ": " + st.detail;
        return st;
      }
    }
    return Status::Ok();
  };
  if (auto st = install(inline_entries_, "inline"); !st) return fail(std::move(st));
  if (auto st = install(mid_entries_, "mid"); !st) return fail(std::move(st));
  if (auto st = install(iat_entries_, "IAT"); !st) return fail(std::move(st));

  // Phase 3: Verify every receipt before sealing group commit.
  Status verify = VerifyAllIntegrity();
  if (!verify) {
    verify.detail = "verify: " + verify.detail;
    return fail(std::move(verify));
  }

  committed_ = true;
  return Status::Ok("HookGroup committed: " + name_);
}

// Every hook is asked, also one that no longer counts as installed: its earlier removal may
// have timed out. Remove returns Ok at once when there is nothing left to do.
Status HookGroup::RemoveAll(uint32_t installed_timeout_ms, uint32_t pending_timeout_ms) {
  const auto timeout = [&](const auto& hook) {
    return hook.installed() ? installed_timeout_ms : pending_timeout_ms;
  };
  Status first_err = Status::Ok();
  for (auto it = iat_entries_.rbegin(); it != iat_entries_.rend(); ++it) {
    const Status st = it->hook->Remove();
    if (!st && first_err.ok()) first_err = st;
  }
  for (auto it = mid_entries_.rbegin(); it != mid_entries_.rend(); ++it) {
    const Status st = it->hook->Remove(timeout(*it->hook));
    if (!st && first_err.ok()) first_err = st;
  }
  for (auto it = inline_entries_.rbegin(); it != inline_entries_.rend(); ++it) {
    const Status st = it->hook->Remove(timeout(*it->hook));
    if (!st && first_err.ok()) first_err = st;
  }
  committed_ = false;
  if (!first_err) first_err.detail = "HookGroup '" + name_ + "' rollback: " + first_err.detail;
  return first_err;
}

Status HookGroup::Rollback(uint32_t drain_timeout_ms) {
  return RemoveAll(drain_timeout_ms, drain_timeout_ms);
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

}  // namespace kinhook::hooks
