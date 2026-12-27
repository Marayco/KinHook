#include "kinhook/hooks/hook_engine.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <tlhelp32.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <limits>
#include <vector>

#include "Zydis.h"
#include "kinhook/core/memory.hpp"
#include "kinhook/core/provenance.hpp"
#include "patch_lock.hpp"

namespace kinhook::hooks {
namespace {

constexpr size_t kPatchSize = 5;  // E9 rel32 on both x86 and near-relay x64.
constexpr size_t kFarPatchSize = 14;  // FF 25 [rip+0] followed by the x64 destination.

bool FitsInt32(int64_t delta) noexcept {
  return delta >= (std::numeric_limits<int32_t>::min)() &&
         delta <= (std::numeric_limits<int32_t>::max)();
}

// Allocates an executable page within rel32 reach of `near_addr` on x64 (or
// anywhere on x86) so a minimal 5-byte E9 rel32 patch at `near_addr` can reach it.
//
// A streamed open-world game can occupy almost every allocation block around its
// image. The search therefore covers the whole rel32 window (2 GB minus a margin
// for the page itself) and walks region by region outward from the target, so the
// nearest free block wins and a nearly full window costs a few hundred queries.
//
// VirtualQuery describes the pages from the queried one upward: BaseAddress is the
// queried page, not the start of the region. Going up, BaseAddress + RegionSize is
// the next region. Going down, the start of an allocation is its AllocationBase, and
// a free region has none, so the walk probes the highest block below the cursor.
void* AllocExecutableNear(uintptr_t near_addr, size_t size) {
#if defined(_M_X64) || defined(__x86_64__)
  SYSTEM_INFO si{};
  GetSystemInfo(&si);
  const uintptr_t gran = si.dwAllocationGranularity ? si.dwAllocationGranularity : 0x10000;
  const uintptr_t min_sys = reinterpret_cast<uintptr_t>(si.lpMinimumApplicationAddress);
  const uintptr_t max_sys = reinterpret_cast<uintptr_t>(si.lpMaximumApplicationAddress);
  constexpr uintptr_t kMaxRange = 0x7FF00000ull;  // rel32 reach less 1 MiB of margin

  const uintptr_t lo =
      (near_addr > min_sys + kMaxRange) ? (near_addr - kMaxRange) : min_sys;
  const uintptr_t hi =
      (near_addr + kMaxRange < max_sys) ? (near_addr + kMaxRange) : max_sys;
  if (size == 0 || hi < lo + size) return nullptr;

  const auto try_alloc = [&](uintptr_t cand) -> void* {
    return VirtualAlloc(reinterpret_cast<void*>(cand), size, MEM_COMMIT | MEM_RESERVE,
                        PAGE_EXECUTE_READWRITE);
  };

  uintptr_t up = near_addr & ~(gran - 1);  // next address to query going up
  uintptr_t down = up;                     // granularity-aligned; everything from here up is visited
  bool up_done = up >= hi, down_done = down < lo + size;
  while (!up_done || !down_done) {
    // Advance whichever cursor is currently nearer to the target. `up` starts at or
    // below the target, where its distance counts as zero.
    const uintptr_t up_dist = up > near_addr ? up - near_addr : 0;
    const bool go_up = !up_done && (down_done || up_dist <= near_addr - down);
    MEMORY_BASIC_INFORMATION mbi{};
    if (go_up) {
      if (!VirtualQuery(reinterpret_cast<void*>(up), &mbi, sizeof(mbi)) || !mbi.RegionSize) {
        up_done = true;
        continue;
      }
      const uintptr_t base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
      const uintptr_t end = base + mbi.RegionSize;
      if (mbi.State == MEM_FREE) {
        // Lowest aligned base in the free region.
        const uintptr_t cand = ((std::max)(base, lo) + gran - 1) & ~(gran - 1);
        if (cand >= base && cand < end && end - cand >= size && cand + size <= hi) {
          if (void* mem = try_alloc(cand)) return mem;
        }
      }
      up = end;
      if (up >= hi || end <= base) up_done = true;
    } else {
      // Highest aligned base that leaves room for the page below `down`.
      const uintptr_t probe = (down - size) & ~(gran - 1);
      if (probe < lo || !VirtualQuery(reinterpret_cast<void*>(probe), &mbi, sizeof(mbi)) ||
          !mbi.RegionSize) {
        down_done = true;
        continue;
      }
      if (mbi.State == MEM_FREE) {
        if (mbi.RegionSize >= size && probe + size <= hi) {
          if (void* mem = try_alloc(probe)) return mem;
        }
        down = probe;
      } else {
        // Skip the whole allocation in one step.
        const uintptr_t alloc_base = reinterpret_cast<uintptr_t>(mbi.AllocationBase);
        down = (alloc_base && alloc_base < probe) ? (alloc_base & ~(gran - 1)) : probe;
      }
      if (down < lo + size) down_done = true;
    }
  }
  return nullptr;
#else
  (void)near_addr;
  return VirtualAlloc(nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
#endif
}

struct SuspendedThread {
  HANDLE handle{nullptr};
  DWORD tid{0};
};

std::vector<SuspendedThread> SuspendOtherThreads() {
  std::vector<SuspendedThread> list;
  // Pre-reserve BEFORE suspending any thread so vector growth never touches
  // the process heap while a suspended thread may hold the heap lock. A large game
  // can run several hundred threads, and one left out here would go unchecked.
  list.reserve(4096);
  const DWORD pid = GetCurrentProcessId();
  const DWORD self_tid = GetCurrentThreadId();
  HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
  if (snap == INVALID_HANDLE_VALUE) return list;

  THREADENTRY32 te{};
  te.dwSize = sizeof(te);
  if (Thread32First(snap, &te)) {
    do {
      if (te.th32OwnerProcessID == pid && te.th32ThreadID != self_tid) {
        if (list.size() == list.capacity()) break;
        HANDLE h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT,
                              FALSE, te.th32ThreadID);
        if (h) {
          if (SuspendThread(h) != static_cast<DWORD>(-1)) {
            list.push_back({h, te.th32ThreadID});
          } else {
            CloseHandle(h);
          }
        }
      }
    } while (Thread32Next(snap, &te));
  }
  CloseHandle(snap);
  return list;
}

void FixupSuspendedThreadIps(const std::vector<SuspendedThread>& threads,
                             uintptr_t old_start, uintptr_t old_end,
                             const std::vector<std::pair<uintptr_t, uintptr_t>>& ip_map) {
  for (const auto& t : threads) {
    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_CONTROL;
    if (!GetThreadContext(t.handle, &ctx)) continue;
#if defined(_M_X64) || defined(__x86_64__)
    const uintptr_t ip = ctx.Rip;
#else
    const uintptr_t ip = ctx.Eip;
#endif
    if (ip >= old_start && ip < old_end) {
      for (const auto& kv : ip_map) {
        if (kv.first == ip) {
#if defined(_M_X64) || defined(__x86_64__)
          ctx.Rip = kv.second;
#else
          ctx.Eip = static_cast<DWORD>(kv.second);
#endif
          SetThreadContext(t.handle, &ctx);
          break;
        }
      }
    }
  }
}

void ResumeAndCloseThreads(std::vector<SuspendedThread>& threads) {
  for (auto& t : threads) {
    ResumeThread(t.handle);
    CloseHandle(t.handle);
  }
  threads.clear();
}

void EmitAbsJump64(std::vector<uint8_t>& out, uintptr_t target) {
  out.push_back(0xFF);
  out.push_back(0x25);
  out.push_back(0x00);
  out.push_back(0x00);
  out.push_back(0x00);
  out.push_back(0x00);
  const uint64_t val = static_cast<uint64_t>(target);
  const size_t pos = out.size();
  out.resize(pos + 8);
  std::memcpy(out.data() + pos, &val, 8);
}

void EmitRel32Jump(std::vector<uint8_t>& out, uintptr_t dst_ip, uintptr_t target) {
  const int64_t rel = static_cast<int64_t>(target) - static_cast<int64_t>(dst_ip + 5);
  const auto r32 = static_cast<int32_t>(rel);
  out.push_back(0xE9);
  const size_t pos = out.size();
  out.resize(pos + 4);
  std::memcpy(out.data() + pos, &r32, 4);
}

// VirtualProtect returns the old protection of the first page only. Restoring
// that value over a mixed span would silently change the following page.
bool CanPatchSpan(uintptr_t address, size_t size) {
  MEMORY_BASIC_INFORMATION mbi{};
  if (!memory::IsExecutableAddress(address, size) ||
      VirtualQuery(reinterpret_cast<void*>(address), &mbi, sizeof(mbi)) != sizeof(mbi)) {
    return false;
  }
  const auto offset = address - reinterpret_cast<uintptr_t>(mbi.BaseAddress);
  return offset < mbi.RegionSize && size <= mbi.RegionSize - offset;
}

struct RelocationPlan {
  size_t stolen_bytes{0};
  std::vector<uint8_t> original_bytes;
  std::vector<uint8_t> trampoline_code;
  std::vector<std::pair<uintptr_t, uintptr_t>> ip_map;
};

// Enough for the longest displaced span: 13 bytes and one more instruction of 15.
using TargetBytes = std::array<uint8_t, 64>;

// Decodes and relocates the instructions in `src_buf`, a copy of the bytes at `target`, for
// at least `min_bytes` into a trampoline positioned at `trampoline_base`.
Status BuildRelocatedTrampoline(uintptr_t target, const TargetBytes& src_buf,
                                uintptr_t trampoline_base, size_t min_bytes,
                                RelocationPlan* plan) {
  if (!plan) return Status::Error(StatusCode::InvalidArgument, "Null relocation plan");
  *plan = RelocationPlan{};

  ZydisDecoder decoder;
#if defined(_M_X64) || defined(__x86_64__)
  ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
#else
  ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
#endif

  struct DecodedItem {
    size_t offset{0};
    ZydisDecodedInstruction instr{};
    ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT]{};
  };
  std::vector<DecodedItem> items;
  size_t offset = 0;
  while (offset < min_bytes) {
    if (offset >= src_buf.size()) {
      return Status::Error(StatusCode::UnsupportedRelocation,
                           "Stolen prologue exceeds decode buffer");
    }
    DecodedItem item;
    item.offset = offset;
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, src_buf.data() + offset,
                                             src_buf.size() - offset, &item.instr,
                                             item.operands))) {
      return Status::Error(StatusCode::UnsupportedRelocation,
                           "Zydis failed to decode instruction at " +
                               HexAddress(target + offset));
    }
    offset += item.instr.length;
    if (min_bytes == kFarPatchSize && offset < min_bytes) {
      if (item.instr.meta.category == ZYDIS_CATEGORY_RET) {
        return Status::Error(StatusCode::UnsupportedRelocation,
                             "Absolute patch would extend past a return");
      }
      // A thread already inside the callee can return into the new jump's
      // address literal. Repairing its current instruction pointer cannot help.
      if (item.instr.meta.category == ZYDIS_CATEGORY_CALL) {
        return Status::Error(StatusCode::UnsupportedRelocation,
                             "Call would return inside the absolute patch");
      }
    }
    items.push_back(item);
  }

  if (!CanPatchSpan(target, offset)) {
    return Status::Error(StatusCode::MemoryProtectionFailed,
                         "Displaced instructions must fit in one executable memory region");
  }
  plan->stolen_bytes = offset;
  plan->original_bytes.assign(src_buf.begin(), src_buf.begin() + offset);

  // Fail closed if any stolen direct branch targets the interior of the stolen span.
  for (const auto& item : items) {
    if (item.instr.attributes & ZYDIS_ATTRIB_IS_RELATIVE) {
      if (item.instr.meta.branch_type != ZYDIS_BRANCH_TYPE_NONE &&
          item.instr.operand_count > 0 &&
          item.operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        ZyanU64 abs_dest = 0;
        if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&item.instr, &item.operands[0],
                                                  target + item.offset, &abs_dest))) {
          if (abs_dest > target && abs_dest < target + offset) {
            return Status::Error(StatusCode::UnsupportedRelocation,
                                 "Branch jumps into displaced prologue interior");
          }
        }
      }
    }
  }

  // Reserve a literal pointer pool for out-of-range x64 relative calls if needed.
  std::vector<std::pair<size_t, uintptr_t>> call_pool_fixups;

  for (const auto& item : items) {
    const uintptr_t src_ip = target + item.offset;
    const uintptr_t dst_ip = trampoline_base + plan->trampoline_code.size();
    plan->ip_map.push_back({src_ip, dst_ip});

    const uint8_t* raw = src_buf.data() + item.offset;
    const size_t len = item.instr.length;

    if (item.instr.mnemonic == ZYDIS_MNEMONIC_LOOP ||
        item.instr.mnemonic == ZYDIS_MNEMONIC_LOOPE ||
        item.instr.mnemonic == ZYDIS_MNEMONIC_LOOPNE ||
        item.instr.mnemonic == ZYDIS_MNEMONIC_JCXZ ||
        item.instr.mnemonic == ZYDIS_MNEMONIC_JECXZ ||
        item.instr.mnemonic == ZYDIS_MNEMONIC_JRCXZ) {
      return Status::Error(StatusCode::UnsupportedRelocation,
                           "LOOP/JRCXZ instruction in displaced span is unsupported");
    }

    if (!(item.instr.attributes & ZYDIS_ATTRIB_IS_RELATIVE)) {
      plan->trampoline_code.insert(plan->trampoline_code.end(), raw, raw + len);
      continue;
    }

    // 1. Direct relative CALL (exclude indirect memory FF 15 [RIP+disp32] which falls through to #4)
    if (item.instr.mnemonic == ZYDIS_MNEMONIC_CALL &&
        item.instr.meta.branch_type != ZYDIS_BRANCH_TYPE_NONE &&
        item.instr.operand_count > 0 &&
        item.operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
      ZyanU64 abs_dest = 0;
      if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&item.instr, &item.operands[0], src_ip,
                                                 &abs_dest))) {
        return Status::Error(StatusCode::UnsupportedRelocation,
                             "Failed to compute relative CALL destination");
      }
      const int64_t new_rel =
          static_cast<int64_t>(abs_dest) - static_cast<int64_t>(dst_ip + 5);
      if (FitsInt32(new_rel)) {
        const auto r32 = static_cast<int32_t>(new_rel);
        plan->trampoline_code.push_back(0xE8);
        const size_t p = plan->trampoline_code.size();
        plan->trampoline_code.resize(p + 4);
        std::memcpy(plan->trampoline_code.data() + p, &r32, 4);
      } else {
#if defined(_M_X64) || defined(__x86_64__)
        // FF 15 <disp32> (call qword ptr [rip + disp32]) patched after loop.
        plan->trampoline_code.push_back(0xFF);
        plan->trampoline_code.push_back(0x15);
        const size_t disp_pos = plan->trampoline_code.size();
        plan->trampoline_code.resize(disp_pos + 4, 0);
        call_pool_fixups.push_back({disp_pos, static_cast<uintptr_t>(abs_dest)});
#else
        return Status::Error(StatusCode::UnsupportedRelocation, "x86 CALL out of range");
#endif
      }
      continue;
    }

    // 2. Direct unconditional JMP (exclude indirect memory FF 25 [RIP+disp32] which falls through to #4)
    if (item.instr.mnemonic == ZYDIS_MNEMONIC_JMP &&
        item.instr.meta.branch_type != ZYDIS_BRANCH_TYPE_NONE &&
        item.instr.operand_count > 0 &&
        item.operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
      ZyanU64 abs_dest = 0;
      if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&item.instr, &item.operands[0], src_ip,
                                                 &abs_dest))) {
        return Status::Error(StatusCode::UnsupportedRelocation,
                             "Failed to compute relative JMP destination");
      }
      const int64_t new_rel =
          static_cast<int64_t>(abs_dest) - static_cast<int64_t>(dst_ip + 5);
      if (FitsInt32(new_rel)) {
        EmitRel32Jump(plan->trampoline_code, dst_ip, static_cast<uintptr_t>(abs_dest));
      } else {
#if defined(_M_X64) || defined(__x86_64__)
        EmitAbsJump64(plan->trampoline_code, static_cast<uintptr_t>(abs_dest));
#else
        return Status::Error(StatusCode::UnsupportedRelocation, "x86 JMP out of range");
#endif
      }
      continue;
    }

    // 3. Conditional Jcc (including short-branch expansion!)
    if (item.instr.meta.category == ZYDIS_CATEGORY_COND_BR) {
      ZyanU64 abs_dest = 0;
      if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&item.instr, &item.operands[0], src_ip,
                                                 &abs_dest))) {
        return Status::Error(StatusCode::UnsupportedRelocation,
                             "Failed to compute Jcc destination");
      }
      // raw[0] can be a branch hint or another legacy prefix.
      const auto opcode = item.instr.opcode;
      const bool short_jcc = item.instr.opcode_map == ZYDIS_OPCODE_MAP_DEFAULT &&
                             (opcode & 0xF0) == 0x70;
      const bool near_jcc = item.instr.opcode_map == ZYDIS_OPCODE_MAP_0F &&
                            (opcode & 0xF0) == 0x80;
      if (!short_jcc && !near_jcc) {
        return Status::Error(StatusCode::UnsupportedRelocation,
                             "Unsupported conditional branch encoding");
      }
      const uint8_t cc = opcode & 0x0F;
      const int64_t new_rel =
          static_cast<int64_t>(abs_dest) - static_cast<int64_t>(dst_ip + 6);
      if (FitsInt32(new_rel)) {
        const auto r32 = static_cast<int32_t>(new_rel);
        plan->trampoline_code.push_back(0x0F);
        plan->trampoline_code.push_back(static_cast<uint8_t>(0x80 | cc));
        const size_t p = plan->trampoline_code.size();
        plan->trampoline_code.resize(p + 4);
        std::memcpy(plan->trampoline_code.data() + p, &r32, 4);
      } else {
#if defined(_M_X64) || defined(__x86_64__)
        // Inverted short Jcc over 14-byte abs jump.
        plan->trampoline_code.push_back(static_cast<uint8_t>(0x70 | (cc ^ 1)));
        plan->trampoline_code.push_back(14);
        EmitAbsJump64(plan->trampoline_code, static_cast<uintptr_t>(abs_dest));
#else
        return Status::Error(StatusCode::UnsupportedRelocation, "x86 Jcc out of range");
#endif
      }
      continue;
    }

    // 4. x64 RIP-relative memory operand (e.g., MOV RAX, [RIP+disp32], LEA, CMP, etc.)
    if (item.instr.raw.disp.size == 32 && item.instr.raw.disp.offset > 0) {
      int32_t old_disp = 0;
      std::memcpy(&old_disp, raw + item.instr.raw.disp.offset, sizeof(old_disp));
      const int64_t abs_addr =
          static_cast<int64_t>(src_ip + len) + static_cast<int64_t>(old_disp);
      const int64_t new_disp = abs_addr - static_cast<int64_t>(dst_ip + len);
      if (!FitsInt32(new_disp)) {
        return Status::Error(StatusCode::UnsupportedRelocation,
                             "RIP-relative operand out of +-2GB range from trampoline");
      }
      const size_t base_pos = plan->trampoline_code.size();
      plan->trampoline_code.insert(plan->trampoline_code.end(), raw, raw + len);
      const auto d32 = static_cast<int32_t>(new_disp);
      std::memcpy(plan->trampoline_code.data() + base_pos + item.instr.raw.disp.offset, &d32, 4);
      continue;
    }

    return Status::Error(StatusCode::UnsupportedRelocation,
                         "Unsupported relative instruction at " + HexAddress(src_ip));
  }

  // Append jump back to target + stolen_bytes.
  const uintptr_t resume_addr = target + plan->stolen_bytes;
  const uintptr_t jmp_ip = trampoline_base + plan->trampoline_code.size();
  const int64_t back_rel =
      static_cast<int64_t>(resume_addr) - static_cast<int64_t>(jmp_ip + 5);
  if (FitsInt32(back_rel)) {
    EmitRel32Jump(plan->trampoline_code, jmp_ip, resume_addr);
  } else {
#if defined(_M_X64) || defined(__x86_64__)
    EmitAbsJump64(plan->trampoline_code, resume_addr);
#else
    return Status::Error(StatusCode::UnsupportedRelocation, "Cannot emit return jump");
#endif
  }

  // Append literal pool for out-of-range x64 calls.
  if (!call_pool_fixups.empty()) {
    while ((plan->trampoline_code.size() & 7) != 0) plan->trampoline_code.push_back(0xCC);
    for (const auto& fix : call_pool_fixups) {
      const size_t slot_off = plan->trampoline_code.size();
      const uint64_t val = static_cast<uint64_t>(fix.second);
      plan->trampoline_code.resize(slot_off + 8);
      std::memcpy(plan->trampoline_code.data() + slot_off, &val, 8);
      const int32_t disp = static_cast<int32_t>(slot_off - (fix.first + 4));
      std::memcpy(plan->trampoline_code.data() + fix.first, &disp, 4);
    }
  }

  return Status::Ok();
}

}  // namespace

struct InlineHook::Impl {
  std::atomic<uintptr_t> original{0};
  std::atomic<uintptr_t> target{0};
  bool installed{false};
  void* alloc_page{nullptr};
  size_t alloc_size{0};
  HookReceipt receipt;
  lifecycle::CallbackRundown rundown;
  // Open while the patch is in. It counts the calls that `rundown` refuses and that still need
  // the trampoline: the hook was installed again a moment ago, or the owner closed `rundown`.
  lifecycle::CallbackRundown refused;
  bool suspend_threads{true};

  Impl() { refused.BeginRetire(); }
  Status RestoreTarget();
};

InlineHook::InlineHook() = default;

InlineHook::~InlineHook() { Discard(); }

void InlineHook::Discard() noexcept {
  if (!impl_) return;
  // A removal that has timed out before had its wait.
  Remove(impl_->installed ? 5000 : 0);
  // If the page is still held, so is the rundown in Impl: a callback that is inside leaves
  // through both. Give up the memory instead of freeing it under the thread.
  if (impl_->alloc_page) (void)impl_.release();
}

InlineHook::InlineHook(InlineHook&& other) noexcept : impl_(std::move(other.impl_)) {}

InlineHook& InlineHook::operator=(InlineHook&& other) noexcept {
  if (this != &other) {
    Discard();
    impl_ = std::move(other.impl_);
  }
  return *this;
}

Status InlineHook::Install(const InlineHookConfig& config) {
  if (impl_ && impl_->installed) {
    return Status::Error(StatusCode::AlreadyHooked, "InlineHook already installed: " + config.name);
  }
  // Finish a removal that timed out, if its callbacks have left by now.
  if (const Status removed = Remove(0); !removed) return removed;
  if (!config.target || !config.detour) {
    return Status::Error(StatusCode::InvalidArgument, "Target and detour must be non-null");
  }
  if (!memory::IsExecutableAddress(config.target, kPatchSize)) {
    return Status::Error(StatusCode::MemoryProtectionFailed,
                         "Target address is not executable: " + HexAddress(config.target));
  }

  // Read once, before any check. What the checks saw, what is decoded and what stands there
  // when the patch is written are all held against this copy.
  TargetBytes before{};
  const bool readable = memory::ReadSafe(config.target, before.data(), before.size());

  if (!config.preimages.empty()) {
    const Status pre = target::VerifyPreimages(config.preimages);
    if (!pre) return pre;
  }

  const auto foreign = provenance::InspectTargetPrologue(config.target);
  if (foreign.detected) {
    if (config.foreign_policy == ForeignHookPolicy::FailClosed) {
      return Status::Error(StatusCode::ForeignHookDetected,
                           "Foreign patch (" +
                               std::string(provenance::ForeignPatchKindName(foreign.kind)) +
                               ") owned by " + foreign.owner_module + " at " +
                               HexAddress(config.target));
    }
    if (config.foreign_policy == ForeignHookPolicy::InspectOnly) {
      if (!impl_) impl_ = std::make_unique<Impl>();
      impl_->receipt = HookReceipt{};
      impl_->receipt.name = config.name;
      impl_->receipt.target = config.target;
      impl_->receipt.foreign_before = foreign;
      impl_->receipt.last_status = Status::Error(StatusCode::ForeignHookDetected, "InspectOnly");
      return impl_->receipt.last_status;
    }
  }

  if (!readable) {
    return Status::Error(StatusCode::PreimageMismatch,
                         "Cannot read target instructions at " + HexAddress(config.target));
  }

  constexpr size_t kPageAlloc = 4096;
  void* page = AllocExecutableNear(config.target, kPageAlloc);
  bool far_patch = false;
#if defined(_M_X64) || defined(__x86_64__)
  if (!page && config.allow_far_patch) {
    page = VirtualAlloc(nullptr, kPageAlloc, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    far_patch = page != nullptr;
  }
#endif
  if (!page) {
    return Status::Error(StatusCode::AllocationFailed,
                         "Failed to allocate executable trampoline near " +
                             HexAddress(config.target),
                         GetLastError());
  }

  const auto tramp_base = reinterpret_cast<uintptr_t>(page);
  RelocationPlan plan;
  const size_t patch_size = far_patch ? kFarPatchSize : kPatchSize;
  const Status reloc =
      BuildRelocatedTrampoline(config.target, before, tramp_base, patch_size, &plan);
  if (!reloc) {
    VirtualFree(page, 0, MEM_RELEASE);
    return reloc;
  }

  std::memcpy(page, plan.trampoline_code.data(), plan.trampoline_code.size());

  // Only the short patch may need a relay.
  uintptr_t patch_dest = config.detour;
  uintptr_t relay_addr = 0;
  const int64_t direct_rel =
      static_cast<int64_t>(config.detour) - static_cast<int64_t>(config.target + 5);
  if (!far_patch && !FitsInt32(direct_rel)) {
#if defined(_M_X64) || defined(__x86_64__)
    const size_t relay_off = (plan.trampoline_code.size() + 15) & ~size_t(15);
    std::vector<uint8_t> relay_bytes;
    EmitAbsJump64(relay_bytes, config.detour);
    std::memcpy(static_cast<uint8_t*>(page) + relay_off, relay_bytes.data(), relay_bytes.size());
    relay_addr = tramp_base + relay_off;
    patch_dest = relay_addr;
#else
    VirtualFree(page, 0, MEM_RELEASE);
    return Status::Error(StatusCode::UnsupportedRelocation, "Detour out of x86 range");
#endif
  }

  std::vector<uint8_t> patched;
  if (far_patch) {
    EmitAbsJump64(patched, patch_dest);
  } else {
    EmitRel32Jump(patched, config.target, patch_dest);
  }
  while (patched.size() < plan.stolen_bytes) patched.push_back(0x90);

  HookReceipt receipt;
  receipt.name = config.name.empty() ? ("inline@" + HexAddress(config.target)) : config.name;
  receipt.kind = HookKind::InlineDetour;
  receipt.owner = config.owner;
  receipt.target = config.target;
  receipt.detour = config.detour;
  receipt.trampoline = tramp_base;
  receipt.relay = relay_addr;
  receipt.stolen_bytes = plan.stolen_bytes;
  receipt.original_bytes = std::move(plan.original_bytes);
  receipt.patched_bytes = std::move(patched);
  receipt.trampoline_bytes = std::move(plan.trampoline_code);
  receipt.foreign_before = foreign;
  receipt.sealed = true;
  receipt.active = true;
  Status success = Status::Ok("Inline hook installed");
  receipt.last_status = success;

  if (!impl_) impl_ = std::make_unique<Impl>();
  // Switch page protection, suspend threads, fix IPs, write patch, flush icache.
  PatchLock lock;
  DWORD old_protect = 0;
  if (!VirtualProtect(reinterpret_cast<void*>(config.target), plan.stolen_bytes,
                      PAGE_EXECUTE_READWRITE, &old_protect)) {
    const DWORD err = GetLastError();
    VirtualFree(page, 0, MEM_RELEASE);
    return Status::Error(StatusCode::MemoryProtectionFailed,
                         "VirtualProtect failed on target " + HexAddress(config.target), err);
  }

  impl_->receipt = std::move(receipt);
  impl_->alloc_page = page;
  impl_->alloc_size = kPageAlloc;
  impl_->suspend_threads = config.suspend_threads;
  impl_->installed = true;
  const auto& patch_bytes = impl_->receipt.patched_bytes;
  std::vector<SuspendedThread> suspended;
  if (config.suspend_threads) suspended = SuspendOtherThreads();

  // Another tool may have patched the target since it was read. The trampoline would then
  // hold the wrong instructions, and Remove would write stale bytes back.
  const auto& original_bytes = impl_->receipt.original_bytes;
  const bool unchanged = std::memcmp(reinterpret_cast<const void*>(config.target),
                                     original_bytes.data(), original_bytes.size()) == 0;
  if (unchanged) {
    // A detour can run before Install returns. Publish the callable original
    // before routing any caller into the detour, independently of receipt creation.
    FlushInstructionCache(GetCurrentProcess(), page, kPageAlloc);
    // Admission opens after it, for a thread that is still in the detour from last time.
    impl_->original.store(tramp_base, std::memory_order_release);
    impl_->target.store(config.target, std::memory_order_release);
    impl_->refused.Reset();
    impl_->rundown.Reset();
    std::memcpy(reinterpret_cast<void*>(config.target), patch_bytes.data(), patch_bytes.size());
    FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<void*>(config.target),
                          patch_bytes.size());
    FixupSuspendedThreadIps(suspended, config.target, config.target + plan.stolen_bytes,
                            plan.ip_map);
  }
  ResumeAndCloseThreads(suspended);

  DWORD ignored = 0;
  VirtualProtect(reinterpret_cast<void*>(config.target), plan.stolen_bytes, old_protect, &ignored);

  if (!unchanged) {
    impl_->installed = false;
    impl_->alloc_page = nullptr;
    impl_->alloc_size = 0;
    VirtualFree(page, 0, MEM_RELEASE);
    const Status changed =
        Status::Error(StatusCode::PreimageMismatch,
                      "Target changed while the hook was being installed: " + impl_->receipt.name);
    impl_->receipt = HookReceipt{};
    impl_->receipt.last_status = changed;
    return changed;
  }

  return success;
}

Status InlineHook::Remove(uint32_t drain_timeout_ms) {
  return RemoveBehindStub(drain_timeout_ms, EntryStub{});
}

// Puts the original bytes back while they are still covered by this hook's own patch, and
// closes admission to the detour. The trampoline stays for the calls that are inside.
Status InlineHook::Impl::RestoreTarget() {
  auto& r = receipt;
  bool owned = false;
  {
    PatchLock lock;  // Released before the drain, which waits for other threads.
    if (!CanPatchSpan(r.target, r.original_bytes.size())) {
      r.last_status = Status::Error(StatusCode::MemoryProtectionFailed,
                                    "Cannot safely restore target protection for " + r.name);
      return r.last_status;
    }
    DWORD old_protect = 0;
    if (!VirtualProtect(reinterpret_cast<void*>(r.target), r.original_bytes.size(),
                        PAGE_EXECUTE_READWRITE, &old_protect)) {
      return Status::Error(StatusCode::MemoryProtectionFailed,
                           "VirtualProtect failed during hook removal", GetLastError());
    }

    std::vector<SuspendedThread> suspended;
    if (suspend_threads) suspended = SuspendOtherThreads();

    // A newer detour may still forward to us. Compare under the same suspension
    // as the write, without allocating or closing admission on a conflict.
    owned = std::memcmp(reinterpret_cast<const void*>(r.target), r.patched_bytes.data(),
                        r.patched_bytes.size()) == 0;
    if (owned) {
      std::memcpy(reinterpret_cast<void*>(r.target), r.original_bytes.data(),
                  r.original_bytes.size());
      FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<void*>(r.target),
                            r.original_bytes.size());
      // After the bytes, also for a hook that does not stop the threads: a call that both
      // refuse goes to the target.
      rundown.BeginRetire();
      refused.BeginRetire();
    }

    if (suspend_threads) ResumeAndCloseThreads(suspended);

    DWORD ignored = 0;
    VirtualProtect(reinterpret_cast<void*>(r.target), r.original_bytes.size(), old_protect,
                   &ignored);
  }

  if (!owned) {
    r.last_status = Status::Error(StatusCode::ForeignHookDetected,
                                  "Target bytes changed before removal of " + r.name);
    return r.last_status;
  }
  r.active = false;
  installed = false;
  return Status::Ok();
}

Status InlineHook::RemoveBehindStub(uint32_t drain_timeout_ms, const EntryStub& stub) {
  if (!impl_ || (!impl_->installed && !impl_->alloc_page)) return Status::Ok();

  auto& r = impl_->receipt;
  // An earlier Remove may have put the bytes back and timed out after that. This one then
  // only finishes it.
  if (impl_->installed) {
    if (const Status restored = impl_->RestoreTarget(); !restored) return restored;
  }

  // Drain in-flight callbacks before freeing trampoline memory.
  const bool drained = impl_->rundown.WaitUntilDrained(drain_timeout_ms) &&
                       impl_->refused.WaitUntilDrained(drain_timeout_ms);
  if (!drained) {
    // Keep trampoline allocated to prevent UAF if a callback is still stuck!
    r.last_status = Status::Error(StatusCode::Timeout,
                                  "Hook bytes restored, but in-flight callbacks did not drain; "
                                  "trampoline retained to prevent use-after-free");
    return r.last_status;
  }

  // Verify no thread is inside the trampoline/relay page or on its way back to it.
  if (impl_->alloc_page) {
    const auto start = reinterpret_cast<uintptr_t>(impl_->alloc_page);
    const auto end = start + impl_->alloc_size;
    if (!WaitUntilIdle(start, end, stub.start, stub.end, stub.in_flight, drain_timeout_ms)) {
      r.last_status = Status::Error(StatusCode::Timeout,
                                    "Hook bytes restored, but a thread remained inside the "
                                    "hook; trampoline retained to prevent use-after-free");
      return r.last_status;
    }
    impl_->original.store(0, std::memory_order_release);
    VirtualFree(impl_->alloc_page, 0, MEM_RELEASE);
    impl_->alloc_page = nullptr;
    impl_->alloc_size = 0;
  }
  r.last_status = Status::Ok("Inline hook removed and drained");
  return r.last_status;
}

bool WaitUntilNoThreadInRange(uintptr_t range_start, uintptr_t range_end, uint32_t timeout_ms) {
  if (!range_start || range_end <= range_start) return true;
  return WaitUntilIdle(range_start, range_end, 0, 0, nullptr, timeout_ms);
}

bool WaitUntilIdle(uintptr_t first_start, uintptr_t first_end, uintptr_t second_start,
                   uintptr_t second_end, const volatile long* in_flight, uint32_t timeout_ms) {
  const ULONGLONG deadline = GetTickCount64() + timeout_ms;
  while (true) {
    // Stopping every thread is slow and holds up the ones this is waiting for, so let the
    // counter run down first.
    while (in_flight && *in_flight != 0) {
      if (GetTickCount64() >= deadline) return false;
      Sleep(1);
    }
    bool any_inside = false;
    {
      PatchLock lock;
      auto suspended = SuspendOtherThreads();
      for (const auto& t : suspended) {
        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_CONTROL;
        if (GetThreadContext(t.handle, &ctx)) {
#if defined(_M_X64) || defined(__x86_64__)
          const uintptr_t ip = ctx.Rip;
#else
          const uintptr_t ip = ctx.Eip;
#endif
          if ((ip >= first_start && ip < first_end) || (ip >= second_start && ip < second_end)) {
            any_inside = true;
            break;
          }
        }
      }
      // GetThreadContext returns only once its thread has stopped, so the counter is
      // read last.
      if (in_flight && *in_flight != 0) any_inside = true;
      ResumeAndCloseThreads(suspended);
    }
    if (!any_inside) return true;
    if (GetTickCount64() >= deadline) return false;
    Sleep(1);
  }
}

bool InlineHook::installed() const noexcept { return impl_ && impl_->installed; }
uintptr_t InlineHook::target() const noexcept { return impl_ ? impl_->receipt.target : 0; }
uintptr_t InlineHook::trampoline() const noexcept {
  return impl_ ? impl_->original.load(std::memory_order_acquire) : 0;
}

void InlineHook::SetTarget(uintptr_t target) {
  if (!impl_) impl_ = std::make_unique<Impl>();
  impl_->target.store(target, std::memory_order_release);
  impl_->rundown.BeginRetire();
}

// The trampoline is only given out with a guard, taken before the address is read, so Remove
// cannot free it. The target needs none. If the hook was installed again meanwhile, the target
// leads back to the detour and that call counts.
uintptr_t InlineHook::EnterDetour(lifecycle::CallbackRundown::Guard* guard,
                                  bool* admitted) noexcept {
  if (!impl_) return 0;
  *guard = impl_->rundown.TryEnter();
  *admitted = guard->engaged();
  if (!*admitted) *guard = impl_->refused.TryEnter();
  return (*guard ? impl_->original : impl_->target).load(std::memory_order_acquire);
}

const HookReceipt& InlineHook::Receipt() const noexcept {
  static const HookReceipt kEmpty{};
  return impl_ ? impl_->receipt : kEmpty;
}

Status InlineHook::VerifyIntegrity() const {
  if (!impl_) return Status::Error(StatusCode::NotHooked, "InlineHook not initialized");
  return impl_->receipt.VerifyIntegrity();
}

lifecycle::CallbackRundown& InlineHook::Rundown() noexcept {
  if (!impl_) impl_ = std::make_unique<Impl>();
  return impl_->rundown;
}

}  // namespace kinhook::hooks
