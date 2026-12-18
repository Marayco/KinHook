#include "kinhook/hooks/receipt.hpp"

#include <cstdio>
#include <cstring>

#include "kinhook/core/memory.hpp"

namespace kinhook::hooks {
namespace {

std::string BytesToHex(const std::vector<uint8_t>& bytes) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(bytes.size() * 2);
  for (uint8_t b : bytes) {
    out.push_back(kHex[b >> 4]);
    out.push_back(kHex[b & 0x0F]);
  }
  return out;
}

}  // namespace

Status HookReceipt::VerifyIntegrity() const {
  if (!sealed) {
    return Status::Error(StatusCode::NotHooked, "Hook receipt is not sealed: " + name);
  }
  if (!target) {
    return Status::Error(StatusCode::InvalidArgument, "Hook receipt has null target: " + name);
  }

  if (kind == HookKind::Iat) {
    uintptr_t current = 0;
    if (!memory::ReadValue(target, &current)) {
      return Status::Error(StatusCode::PreimageMismatch,
                           "Cannot read IAT slot for " + name + " at " + HexAddress(target));
    }
    if (active && current != detour) {
      return Status::Error(StatusCode::ForeignHookDetected,
                           "IAT slot modified externally for " + name + " (expected " +
                               HexAddress(detour) + ", got " + HexAddress(current) + ")");
    }
    return Status::Ok();
  }

  if (kind == HookKind::ShadowVTable) {
    uintptr_t current_vtable = 0;
    if (!memory::ReadValue(target, &current_vtable)) {
      return Status::Error(StatusCode::PreimageMismatch,
                           "Cannot read object vtable pointer for " + name);
    }
    if (active && current_vtable != relay) {
      return Status::Error(StatusCode::ForeignHookDetected,
                           "Object vtable pointer changed externally for " + name);
    }
    return Status::Ok();
  }

  // InlineDetour / MidFunction integrity verification.
  if (!memory::IsExecutableAddress(target, patched_bytes.size())) {
    return Status::Error(StatusCode::MemoryProtectionFailed,
                         "Target is no longer executable for " + name);
  }

  const auto& expected_target = active ? patched_bytes : original_bytes;
  if (!expected_target.empty()) {
    std::vector<uint8_t> live(expected_target.size());
    if (!memory::ReadSafe(target, live.data(), live.size())) {
      return Status::Error(StatusCode::PreimageMismatch,
                           "Cannot read live target bytes for " + name);
    }
    if (live != expected_target) {
      return Status::Error(StatusCode::ForeignHookDetected,
                           "Target bytes altered externally for " + name + " at " +
                               HexAddress(target));
    }
  }

  if (active && trampoline && !trampoline_bytes.empty()) {
    if (!memory::IsExecutableAddress(trampoline, trampoline_bytes.size())) {
      return Status::Error(StatusCode::MemoryProtectionFailed,
                           "Trampoline is no longer executable for " + name);
    }
    std::vector<uint8_t> live_tramp(trampoline_bytes.size());
    if (!memory::ReadSafe(trampoline, live_tramp.data(), live_tramp.size()) ||
        live_tramp != trampoline_bytes) {
      return Status::Error(StatusCode::ForeignHookDetected,
                           "Trampoline bytes corrupted for " + name + " at " +
                               HexAddress(trampoline));
    }
  }

  return Status::Ok();
}

std::string HookReceipt::ToJson() const {
  std::string out = "{";
  out += "\"name\":\"" + JsonEscape(name) + "\"";
  out += ",\"kind\":\"" + std::string(HookKindName(kind)) + "\"";
  out += ",\"owner_id\":" + std::to_string(owner.owner_id);
  out += ",\"owner_gen\":" + std::to_string(owner.generation);
  out += ",\"target\":\"" + HexAddress(target) + "\"";
  out += ",\"detour\":\"" + HexAddress(detour) + "\"";
  out += ",\"trampoline\":\"" + HexAddress(trampoline) + "\"";
  out += ",\"relay\":\"" + HexAddress(relay) + "\"";
  out += ",\"stolen_bytes\":" + std::to_string(stolen_bytes);
  out += ",\"sealed\":" + std::string(sealed ? "true" : "false");
  out += ",\"active\":" + std::string(active ? "true" : "false");
  out += ",\"original_hex\":\"" + BytesToHex(original_bytes) + "\"";
  out += ",\"patched_hex\":\"" + BytesToHex(patched_bytes) + "\"";
  out += ",\"foreign_detected\":" + std::string(foreign_before.detected ? "true" : "false");
  if (foreign_before.detected) {
    out += ",\"foreign_kind\":\"" +
           std::string(provenance::ForeignPatchKindName(foreign_before.kind)) + "\"";
    out += ",\"foreign_owner\":\"" + JsonEscape(foreign_before.owner_module) + "\"";
    out += ",\"foreign_dest\":\"" + HexAddress(foreign_before.destination) + "\"";
  }
  out += ",\"status\":\"" + std::string(StatusCodeName(last_status.code)) + "\"";
  out += ",\"detail\":\"" + JsonEscape(last_status.detail) + "\"";
  out += "}";
  return out;
}

}  // namespace kinhook::hooks
