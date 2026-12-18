#pragma once

#include <cstdint>
#include <cstddef>
#include <string>

namespace kinhook {

enum class Architecture : uint8_t {
  X86 = 32,
  X64 = 64,
};

#if defined(_M_X64) || defined(__x86_64__)
inline constexpr Architecture kCurrentArch = Architecture::X64;
#elif defined(_M_IX86) || defined(__i386__)
inline constexpr Architecture kCurrentArch = Architecture::X86;
#else
#error "KinHook supports Windows x86 and x64."
#endif

enum class StatusCode : uint32_t {
  Ok = 0,
  InvalidArgument,
  UnsupportedBuild,
  PreimageMismatch,
  UnsupportedRelocation,
  AlreadyHooked,
  NotHooked,
  ForeignHookDetected,
  MemoryProtectionFailed,
  AllocationFailed,
  ThreadCoordinationFailed,
  TargetNotFound,
  ScopeInactive,
  DependencyUnavailable,
  ConflictRejected,
  RestorationFaulted,
  Retiring,
  Timeout,
  InternalError,
};

inline const char* StatusCodeName(StatusCode code) noexcept {
  switch (code) {
    case StatusCode::Ok: return "ok";
    case StatusCode::InvalidArgument: return "invalid_argument";
    case StatusCode::UnsupportedBuild: return "unsupported_build";
    case StatusCode::PreimageMismatch: return "preimage_mismatch";
    case StatusCode::UnsupportedRelocation: return "unsupported_relocation";
    case StatusCode::AlreadyHooked: return "already_hooked";
    case StatusCode::NotHooked: return "not_hooked";
    case StatusCode::ForeignHookDetected: return "foreign_hook_detected";
    case StatusCode::MemoryProtectionFailed: return "memory_protection_failed";
    case StatusCode::AllocationFailed: return "allocation_failed";
    case StatusCode::ThreadCoordinationFailed: return "thread_coordination_failed";
    case StatusCode::TargetNotFound: return "target_not_found";
    case StatusCode::ScopeInactive: return "scope_inactive";
    case StatusCode::DependencyUnavailable: return "dependency_unavailable";
    case StatusCode::ConflictRejected: return "conflict_rejected";
    case StatusCode::RestorationFaulted: return "restoration_faulted";
    case StatusCode::Retiring: return "retiring";
    case StatusCode::Timeout: return "timeout";
    case StatusCode::InternalError: return "internal_error";
  }
  return "unknown";
}

struct Status {
  StatusCode code{StatusCode::Ok};
  uint32_t win32_error{0};
  std::string detail;

  bool ok() const noexcept { return code == StatusCode::Ok; }
  explicit operator bool() const noexcept { return ok(); }

  static Status Ok(std::string msg = {}) { return {StatusCode::Ok, 0, std::move(msg)}; }
  static Status Error(StatusCode c, std::string msg, uint32_t win32 = 0) {
    return {c, win32, std::move(msg)};
  }
};

// Generation-safe owner identity. Stale generations can never release or
// dispatch a replacement lease that reuses the same owner_id.
struct OwnerToken {
  uint64_t owner_id{0};
  uint64_t generation{0};

  bool valid() const noexcept { return owner_id != 0 && generation != 0; }
  bool operator==(const OwnerToken& o) const noexcept {
    return owner_id == o.owner_id && generation == o.generation;
  }
  bool operator!=(const OwnerToken& o) const noexcept { return !(*this == o); }
};

enum class ScopeKind : uint8_t {
  Frame,
  Object,
  Level,
  Connection,
  Session,
  Process,
};

inline const char* ScopeKindName(ScopeKind s) noexcept {
  switch (s) {
    case ScopeKind::Frame: return "frame";
    case ScopeKind::Object: return "object";
    case ScopeKind::Level: return "level";
    case ScopeKind::Connection: return "connection";
    case ScopeKind::Session: return "session";
    case ScopeKind::Process: return "process";
  }
  return "unknown";
}

enum class LeaseState : uint8_t {
  Requested,
  Pending,
  Active,
  Suspended,
  Releasing,
  Released,
  Rejected,
  Faulted,
};

inline const char* LeaseStateName(LeaseState s) noexcept {
  switch (s) {
    case LeaseState::Requested: return "requested";
    case LeaseState::Pending: return "pending";
    case LeaseState::Active: return "active";
    case LeaseState::Suspended: return "suspended";
    case LeaseState::Releasing: return "releasing";
    case LeaseState::Released: return "released";
    case LeaseState::Rejected: return "rejected";
    case LeaseState::Faulted: return "faulted";
  }
  return "unknown";
}

enum class ForeignHookPolicy : uint8_t {
  FailClosed,   // Refuse if target prologue is already patched by a foreign module
  ChainOver,    // Record foreign provenance in receipt and chain cleanly over it
  InspectOnly,  // Do not patch; only report foreign-hook diagnostics
};

inline std::string JsonEscape(const std::string& in) {
  std::string out;
  out.reserve(in.size() + 8);
  for (unsigned char c : in) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (c < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", unsigned(c));
          out += buf;
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  return out;
}

inline std::string HexAddress(uintptr_t addr) {
  char buf[32];
  std::snprintf(buf, sizeof(buf), "0x%llX", static_cast<unsigned long long>(addr));
  return buf;
}

}  // namespace kinhook
