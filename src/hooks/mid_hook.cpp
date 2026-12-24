#include "kinhook/hooks/mid_hook.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstddef>
#include <cstring>
#include <vector>

#include "kinhook/core/memory.hpp"
#include "kinhook/core/provenance.hpp"
#include "kinhook/hooks/hook_engine.hpp"

namespace kinhook::hooks {
namespace {

struct MidDispatchData {
  MidHookCallback callback{nullptr};
  void* user_data{nullptr};
  uintptr_t original_target{0};
  uintptr_t trampoline_addr{0};
  lifecycle::CallbackRundown* rundown{nullptr};
  // Threads between the stub's entry and the point where it has stored where to go on.
  // Counted by the stub itself; the rundown only covers the callback.
  volatile long in_flight{0};
};
static_assert(sizeof(long) == 4, "the stub counts with a 32-bit increment");

// Invoked from the generated assembly stub with full 16-byte stack alignment.
// Returns the exact native continuation address (trampoline_addr unless the
// callback explicitly redirected ctx.rip / ctx.eip).
extern "C" uintptr_t __cdecl KinHookMidDispatch(MidHookContext* ctx, MidDispatchData* data) {
  if (!ctx || !data) return 0;
  // Wait for atomic trampoline publication if a concurrent thread hits the
  // hook in the sub-microsecond window between patch write and pointer store.
  uintptr_t tramp = reinterpret_cast<uintptr_t>(
      InterlockedCompareExchangePointer(
          reinterpret_cast<void* volatile*>(&data->trampoline_addr), nullptr, nullptr));
  while (!tramp) {
    YieldProcessor();
    tramp = reinterpret_cast<uintptr_t>(
        InterlockedCompareExchangePointer(
            reinterpret_cast<void* volatile*>(&data->trampoline_addr), nullptr, nullptr));
  }
  auto guard = data->rundown ? data->rundown->TryEnter() : lifecycle::CallbackRundown::Guard{};
  if (guard && data->callback) {
    data->callback(*ctx, data->user_data);
  }
#if defined(_M_X64) || defined(__x86_64__)
  return (ctx->rip != data->original_target) ? ctx->rip : tramp;
#else
  return (ctx->eip != data->original_target) ? ctx->eip : tramp;
#endif
}

void AppendBytes(std::vector<uint8_t>& out, std::initializer_list<uint8_t> bytes) {
  out.insert(out.end(), bytes.begin(), bytes.end());
}

void AppendU32(std::vector<uint8_t>& out, uint32_t v) {
  const size_t p = out.size();
  out.resize(p + 4);
  std::memcpy(out.data() + p, &v, 4);
}

void AppendU64(std::vector<uint8_t>& out, uint64_t v) {
  const size_t p = out.size();
  out.resize(p + 8);
  std::memcpy(out.data() + p, &v, 8);
}

#if defined(_M_X64) || defined(__x86_64__)

static_assert(offsetof(MidHookContext, xmm) == 0x000, "unexpected xmm offset");
static_assert(offsetof(MidHookContext, rflags) == 0x100, "unexpected rflags offset");
static_assert(offsetof(MidHookContext, r15) == 0x108, "unexpected r15 offset");
static_assert(offsetof(MidHookContext, rax) == 0x178, "unexpected rax offset");
static_assert(offsetof(MidHookContext, rsp) == 0x180, "unexpected rsp offset");
static_assert(offsetof(MidHookContext, rip) == 0x188, "unexpected rip offset");
static_assert(sizeof(MidHookContext) == 0x190, "unexpected MidHookContext size");

// Emits mov [rsp + disp32], reg64 (or mov reg64, [rsp + disp32] when load=true).
void EmitGprRspDisp32(std::vector<uint8_t>& out, uint8_t reg_id, int32_t disp, bool load) {
  const uint8_t rex = static_cast<uint8_t>(0x48 | ((reg_id & 8) ? 0x04 : 0x00));
  const uint8_t op = load ? 0x8B : 0x89;
  const uint8_t modrm = static_cast<uint8_t>(0x84 | ((reg_id & 7) << 3));  // [SIB + disp32]
  AppendBytes(out, {rex, op, modrm, 0x24});
  AppendU32(out, static_cast<uint32_t>(disp));
}

// Emits movdqu [rsp + disp32], xmmN (load=false) or movdqu xmmN, [rsp + disp32] (load=true).
void EmitXmmRspDisp32(std::vector<uint8_t>& out, uint8_t xmm_id, int32_t disp, bool load) {
  out.push_back(0xF3);
  if (xmm_id & 8) out.push_back(0x44);
  out.push_back(0x0F);
  out.push_back(load ? 0x6F : 0x7F);
  const uint8_t modrm = static_cast<uint8_t>(0x84 | ((xmm_id & 7) << 3));
  AppendBytes(out, {modrm, 0x24});
  AppendU32(out, static_cast<uint32_t>(disp));
}

struct StubBuildResult {
  size_t code_size{0};
  size_t prolog_size{0};
};

// Generates the x64 register-preserving stub into `stub_buf` and returns its size.
// Frame layout (no memory below RSP is ever read; exit uses `lea rsp,[rsp+0x190]; ret`!):
//   [rsp + 0x000 .. 0x18F] : MidHookContext (0x190 bytes)
//   [rsp + 0x190 .. 0x197] : destination RIP slot popped by final `ret`
//   orig_rsp == rsp + 0x198
StubBuildResult BuildX64MidStub(uint8_t* stub_buf, uintptr_t stub_addr,
                                uintptr_t data_addr, uintptr_t target_addr,
                                uintptr_t dispatch_fn_addr) {
  const uint64_t in_flight_addr =
      static_cast<uint64_t>(data_addr) + offsetof(MidDispatchData, in_flight);
  std::vector<uint8_t> c;
  c.reserve(512);

  // --- ABI-exact 18-byte prolog establishing RBX as frame pointer (UWOP_SET_FPREG) ---
  // 1. lea rsp, [rsp - 0x198]  (7 bytes; preserves RFLAGS completely!)
  AppendBytes(c, {0x48, 0x8D, 0xA4, 0x24});
  AppendU32(c, static_cast<uint32_t>(-0x198));
  // 2. mov [rsp + 0x160], rbx  (8 bytes; save non-volatile RBX into ctx.rbx!)
  EmitGprRspDisp32(c, 3, 0x160, false);
  // 3. mov rbx, rsp            (3 bytes; RBX = &MidHookContext for SEH unwind across alignment!)
  AppendBytes(c, {0x48, 0x89, 0xE3});
  const size_t prolog_size = c.size();  // 18 bytes!

  // Save remaining GPRs (RBX already saved in prolog)
  struct GprSlot { uint8_t reg; int32_t off; };
  constexpr GprSlot kSlots[] = {
      {0, 0x178},  {1, 0x170},  {2, 0x168},  {3, 0x160}, {5, 0x158},
      {6, 0x150},  {7, 0x148},  {8, 0x140},  {9, 0x138}, {10, 0x130},
      {11, 0x128}, {12, 0x120}, {13, 0x118}, {14, 0x110}, {15, 0x108},
  };
  for (const auto& s : kSlots) {
    if (s.reg != 3) EmitGprRspDisp32(c, s.reg, s.off, false);
  }

  // Save RFLAGS: pushfq; pop rax; mov [rsp+0x100], rax
  AppendBytes(c, {0x9C, 0x58});
  EmitGprRspDisp32(c, 0, 0x100, false);

  // mov rax, &data->in_flight; lock inc dword ptr [rax]
  AppendBytes(c, {0x48, 0xB8});
  AppendU64(c, in_flight_addr);
  AppendBytes(c, {0xF0, 0xFF, 0x00});

  // Save original RSP = rsp + 0x198 into ctx.rsp [rsp+0x180]
  AppendBytes(c, {0x48, 0x8D, 0x84, 0x24});
  AppendU32(c, 0x198);
  EmitGprRspDisp32(c, 0, 0x180, false);

  // Save original RIP = target_addr into ctx.rip [rsp+0x188]
  AppendBytes(c, {0x48, 0xB8});
  AppendU64(c, static_cast<uint64_t>(target_addr));
  EmitGprRspDisp32(c, 0, 0x188, false);

  // Save XMM0..XMM15
  for (uint8_t i = 0; i < 16; ++i) EmitXmmRspDisp32(c, i, static_cast<int32_t>(i * 16), false);

  // RBX already holds exact &MidHookContext; align RSP to 16 bytes, allocate shadow space.
  // mov rcx, rbx
  AppendBytes(c, {0x48, 0x89, 0xD9});
  // mov rdx, data_addr
  AppendBytes(c, {0x48, 0xBA});
  AppendU64(c, static_cast<uint64_t>(data_addr));
  // and rsp, -16; sub rsp, 0x20
  AppendBytes(c, {0x48, 0x83, 0xE4, 0xF0, 0x48, 0x83, 0xEC, 0x20});
  // mov rax, dispatch_fn_addr; call rax
  AppendBytes(c, {0x48, 0xB8});
  AppendU64(c, static_cast<uint64_t>(dispatch_fn_addr));
  AppendBytes(c, {0xFF, 0xD0});

  // Restore exact unaligned RSP from RBX and store returned destination into [rsp+0x190].
  // mov rsp, rbx
  AppendBytes(c, {0x48, 0x89, 0xDC});
  EmitGprRspDisp32(c, 0, 0x190, false);

  // From here to the final `ret` the thread's IP stays in the stub.
  // mov rax, &data->in_flight; lock dec dword ptr [rax]
  AppendBytes(c, {0x48, 0xB8});
  AppendU64(c, in_flight_addr);
  AppendBytes(c, {0xF0, 0xFF, 0x08});

  // Restore XMM0..XMM15
  for (uint8_t i = 0; i < 16; ++i) EmitXmmRspDisp32(c, i, static_cast<int32_t>(i * 16), true);

  // Restore RFLAGS: mov rax, [rsp+0x100]; push rax; popfq
  EmitGprRspDisp32(c, 0, 0x100, true);
  AppendBytes(c, {0x50, 0x9D});

  // Restore GPRs
  for (const auto& s : kSlots) EmitGprRspDisp32(c, s.reg, s.off, true);

  // lea rsp, [rsp + 0x190]  (preserves RFLAGS; [rsp] now holds continuation RIP!)
  AppendBytes(c, {0x48, 0x8D, 0xA4, 0x24});
  AppendU32(c, 0x190);
  // ret  (pops continuation RIP and leaves RSP == orig_rsp!)
  c.push_back(0xC3);

  std::memcpy(stub_buf, c.data(), c.size());
  (void)stub_addr;
  return {c.size(), prolog_size};
}

#else

static_assert(offsetof(MidHookContext, xmm) == 0x000, "unexpected xmm offset");
static_assert(offsetof(MidHookContext, eflags) == 0x080, "unexpected eflags offset");
static_assert(offsetof(MidHookContext, edi) == 0x084, "unexpected edi offset");
static_assert(offsetof(MidHookContext, eax) == 0x09C, "unexpected eax offset");
static_assert(offsetof(MidHookContext, esp) == 0x0A0, "unexpected esp offset");
static_assert(offsetof(MidHookContext, eip) == 0x0A4, "unexpected eip offset");
static_assert(sizeof(MidHookContext) == 0x0B0, "unexpected x86 MidHookContext size");

void EmitGprEspDisp32(std::vector<uint8_t>& out, uint8_t reg_id, int32_t disp, bool load) {
  const uint8_t op = load ? 0x8B : 0x89;
  const uint8_t modrm = static_cast<uint8_t>(0x84 | ((reg_id & 7) << 3));
  AppendBytes(out, {op, modrm, 0x24});
  AppendU32(out, static_cast<uint32_t>(disp));
}

void EmitXmmEspDisp32(std::vector<uint8_t>& out, uint8_t xmm_id, int32_t disp, bool load) {
  AppendBytes(out, {0xF3, 0x0F, load ? uint8_t(0x6F) : uint8_t(0x7F)});
  const uint8_t modrm = static_cast<uint8_t>(0x84 | ((xmm_id & 7) << 3));
  AppendBytes(out, {modrm, 0x24});
  AppendU32(out, static_cast<uint32_t>(disp));
}

size_t BuildX86MidStub(uint8_t* stub_buf, uintptr_t data_addr, uintptr_t target_addr,
                       uintptr_t dispatch_fn_addr) {
  // Frame layout: [esp + 0x00 .. 0xAF] = MidHookContext, [esp + 0xB0] = continuation EIP.
  // orig_esp == esp + 0xB4.
  const uint32_t in_flight_addr =
      static_cast<uint32_t>(data_addr + offsetof(MidDispatchData, in_flight));
  std::vector<uint8_t> c;
  c.reserve(320);

  // lea esp, [esp - 0xB4] (preserves EFLAGS!)
  AppendBytes(c, {0x8D, 0xA4, 0x24});
  AppendU32(c, static_cast<uint32_t>(-0xB4));

  struct GprSlot { uint8_t reg; int32_t off; };
  constexpr GprSlot kSlots[] = {
      {0, 0x9C}, {1, 0x98}, {2, 0x94}, {3, 0x90},
      {5, 0x8C}, {6, 0x88}, {7, 0x84},
  };
  for (const auto& s : kSlots) EmitGprEspDisp32(c, s.reg, s.off, false);

  // Save EFLAGS: pushfd; pop eax; mov [esp+0x80], eax
  AppendBytes(c, {0x9C, 0x58});
  EmitGprEspDisp32(c, 0, 0x80, false);

  // mov eax, &data->in_flight; lock inc dword ptr [eax]
  c.push_back(0xB8);
  AppendU32(c, in_flight_addr);
  AppendBytes(c, {0xF0, 0xFF, 0x00});

  // Save orig ESP = esp + 0xB4 into ctx.esp [esp+0xA0]
  AppendBytes(c, {0x8D, 0x84, 0x24});
  AppendU32(c, 0xB4);
  EmitGprEspDisp32(c, 0, 0xA0, false);

  // Save orig EIP = target_addr into ctx.eip [esp+0xA4]
  c.push_back(0xB8);
  AppendU32(c, static_cast<uint32_t>(target_addr));
  EmitGprEspDisp32(c, 0, 0xA4, false);

  // Save XMM0..XMM7
  for (uint8_t i = 0; i < 8; ++i) EmitXmmEspDisp32(c, i, static_cast<int32_t>(i * 16), false);

  // mov ebx, esp; and esp, -16; sub esp, 8; push data_addr; push ebx; mov eax, fn; call eax; mov esp, ebx
  AppendBytes(c, {0x89, 0xE3, 0x83, 0xE4, 0xF0, 0x83, 0xEC, 0x08});
  c.push_back(0x68);
  AppendU32(c, static_cast<uint32_t>(data_addr));
  c.push_back(0x53);  // push ebx
  c.push_back(0xB8);
  AppendU32(c, static_cast<uint32_t>(dispatch_fn_addr));
  AppendBytes(c, {0xFF, 0xD0});  // call eax
  AppendBytes(c, {0x89, 0xDC});  // mov esp, ebx

  // Store returned continuation EIP into [esp + 0xB0]
  EmitGprEspDisp32(c, 0, 0xB0, false);

  // From here to the final `ret` the thread's IP stays in the stub.
  // mov eax, &data->in_flight; lock dec dword ptr [eax]
  c.push_back(0xB8);
  AppendU32(c, in_flight_addr);
  AppendBytes(c, {0xF0, 0xFF, 0x08});

  // Restore XMM0..XMM7
  for (uint8_t i = 0; i < 8; ++i) EmitXmmEspDisp32(c, i, static_cast<int32_t>(i * 16), true);

  // Restore EFLAGS
  EmitGprEspDisp32(c, 0, 0x80, true);
  AppendBytes(c, {0x50, 0x9D});

  // Restore GPRs
  for (const auto& s : kSlots) EmitGprEspDisp32(c, s.reg, s.off, true);

  // lea esp, [esp + 0xB0]; ret
  AppendBytes(c, {0x8D, 0xA4, 0x24});
  AppendU32(c, 0xB0);
  c.push_back(0xC3);

  std::memcpy(stub_buf, c.data(), c.size());
  return c.size();
}
#endif

}  // namespace

struct MidHook::Impl {
  InlineHook inner;
  void* stub_page{nullptr};
  MidDispatchData* dispatch_data{nullptr};
#if defined(_M_X64) || defined(__x86_64__)
  RUNTIME_FUNCTION* runtime_func{nullptr};
  bool unwind_registered{false};
#endif
  HookReceipt receipt;
};

namespace {

// A stub that Remove() could not free still has a thread in it, and that thread uses the
// rundown inside Impl. Give up the memory instead of freeing it under the thread.
template <typename Impl>
void DropImpl(std::unique_ptr<Impl>& impl) {
  if (impl && impl->stub_page) {
    (void)impl.release();
  } else {
    impl.reset();
  }
}

}  // namespace

MidHook::MidHook() = default;

MidHook::~MidHook() {
  Remove();
  DropImpl(impl_);
}

MidHook::MidHook(MidHook&& other) noexcept : impl_(std::move(other.impl_)) {}

MidHook& MidHook::operator=(MidHook&& other) noexcept {
  if (this != &other) {
    Remove();
    DropImpl(impl_);
    impl_ = std::move(other.impl_);
  }
  return *this;
}

Status MidHook::Install(const MidHookConfig& config) {
  if (impl_ && impl_->inner.installed()) {
    return Status::Error(StatusCode::AlreadyHooked, "MidHook already installed: " + config.name);
  }
  if (!config.target || !config.callback) {
    return Status::Error(StatusCode::InvalidArgument, "MidHook target and callback required");
  }

  auto impl = std::make_unique<Impl>();
  constexpr size_t kStubPageSize = 4096;
  impl->stub_page =
      VirtualAlloc(nullptr, kStubPageSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
  if (!impl->stub_page) {
    return Status::Error(StatusCode::AllocationFailed, "Failed to allocate MidHook stub page",
                         GetLastError());
  }

  // Place MidDispatchData at offset 0x800 inside the stub page.
  auto* base = static_cast<uint8_t*>(impl->stub_page);
  impl->dispatch_data = reinterpret_cast<MidDispatchData*>(base + 0x800);
  *impl->dispatch_data = MidDispatchData{};
  impl->dispatch_data->callback = config.callback;
  impl->dispatch_data->user_data = config.user_data;
  impl->dispatch_data->original_target = config.target;
  impl->dispatch_data->rundown = &impl->inner.Rundown();

#if defined(_M_X64) || defined(__x86_64__)
  const auto built = BuildX64MidStub(
      base, reinterpret_cast<uintptr_t>(base),
      reinterpret_cast<uintptr_t>(impl->dispatch_data), config.target,
      reinterpret_cast<uintptr_t>(&KinHookMidDispatch));

  // Register dynamic Windows x64 UNWIND_INFO with RBX as FrameRegister so SEH
  // and stack walkers traverse our MidHook stub cleanly even after dynamic
  // `and rsp, -16; sub rsp, 0x20` stack alignment!
  // Prolog (18 bytes):
  //   0..6   (end=7) : lea rsp, [rsp - 0x198]   (UWOP_ALLOC_LARGE, 0x198/8 = 0x33)
  //   7..14  (end=15): mov [rsp + 0x160], rbx   (UWOP_SAVE_NONVOL RBX, 0x160/8 = 0x2C)
  //   15..17 (end=18): mov rbx, rsp             (UWOP_SET_FPREG, FrameRegister=RBX(3))
  uint8_t* unwind = base + 0x900;
  std::memset(unwind, 0, 32);
  unwind[0] = 0x01;  // Version=1, Flags=0
  unwind[1] = static_cast<uint8_t>(built.prolog_size);  // 18
  unwind[2] = 0x05;  // CountOfCodes = 5 (padded to 6)
  unwind[3] = 0x03;  // FrameRegister=RBX(3), FrameOffset=0
  // Descending CodeOffset order:
  // Slot 0: CodeOffset=18, UWOP_SET_FPREG (3), OpInfo=0
  unwind[4] = 18;
  unwind[5] = 0x03;
  // Slots 1..2: CodeOffset=15, UWOP_SAVE_NONVOL (4), OpInfo=RBX(3), scaled_off=0x160/8
  unwind[6] = 15;
  unwind[7] = static_cast<uint8_t>((3u << 4) | 4u);
  const uint16_t rbx_slot = static_cast<uint16_t>(0x160 / 8);
  std::memcpy(unwind + 8, &rbx_slot, sizeof(rbx_slot));
  // Slots 3..4: CodeOffset=7, UWOP_ALLOC_LARGE (1), OpInfo=0, alloc_units=0x198/8
  unwind[10] = 7;
  unwind[11] = 0x01;
  const uint16_t alloc_units = static_cast<uint16_t>(0x198 / 8);
  std::memcpy(unwind + 12, &alloc_units, sizeof(alloc_units));

  impl->runtime_func = reinterpret_cast<RUNTIME_FUNCTION*>(base + 0x940);
  impl->runtime_func->BeginAddress = 0;
  impl->runtime_func->EndAddress = static_cast<DWORD>(built.code_size);
  impl->runtime_func->UnwindData = 0x900;
  impl->unwind_registered =
      RtlAddFunctionTable(impl->runtime_func, 1, reinterpret_cast<DWORD64>(base)) != FALSE;
#else
  BuildX86MidStub(base, reinterpret_cast<uintptr_t>(impl->dispatch_data), config.target,
                  reinterpret_cast<uintptr_t>(&KinHookMidDispatch));
#endif

  FlushInstructionCache(GetCurrentProcess(), impl->stub_page, kStubPageSize);

  InlineHookConfig ic;
  ic.name = config.name.empty() ? ("mid@" + HexAddress(config.target)) : config.name;
  ic.target = config.target;
  ic.detour = reinterpret_cast<uintptr_t>(impl->stub_page);
  ic.owner = config.owner;
  ic.foreign_policy = config.foreign_policy;
  ic.preimages = config.preimages;
  ic.suspend_threads = config.suspend_threads;
  ic.allow_far_patch = config.allow_far_patch;

  // A thread can reach the stub before trampoline_addr is stored below;
  // KinHookMidDispatch waits for it.
  const Status st = impl->inner.Install(ic);
  if (!st) {
#if defined(_M_X64) || defined(__x86_64__)
    if (impl->unwind_registered) RtlDeleteFunctionTable(impl->runtime_func);
#endif
    VirtualFree(impl->stub_page, 0, MEM_RELEASE);
    return st;
  }

  // Publish trampoline_addr immediately (with release barrier).
  InterlockedExchangePointer(
      reinterpret_cast<void* volatile*>(&impl->dispatch_data->trampoline_addr),
      reinterpret_cast<void*>(impl->inner.trampoline()));

  impl->receipt = impl->inner.Receipt();
  impl->receipt.kind = HookKind::MidFunction;
  impl->receipt.last_status = Status::Ok("Mid-function hook installed");
  DropImpl(impl_);
  impl_ = std::move(impl);
  return impl_->receipt.last_status;
}

Status MidHook::Remove(uint32_t drain_timeout_ms) {
  if (!impl_) return Status::Ok();
  InlineHook::EntryStub stub;
  if (impl_->stub_page) {
    stub.start = reinterpret_cast<uintptr_t>(impl_->stub_page);
    stub.end = stub.start + 4096;
    stub.in_flight = &impl_->dispatch_data->in_flight;
  }
  const Status st = impl_->inner.RemoveBehindStub(drain_timeout_ms, stub);
  impl_->receipt = impl_->inner.Receipt();
  impl_->receipt.kind = HookKind::MidFunction;
  if (!st) return st;

  // Covers a second Remove() after the first one timed out: the inner hook is already
  // off by then and returns at once.
  if (impl_->stub_page &&
      !WaitUntilIdle(stub.start, stub.end, 0, 0, stub.in_flight, drain_timeout_ms)) {
    impl_->receipt.last_status = Status::Error(
        StatusCode::Timeout,
        "Mid-hook bytes restored, but a thread remained inside the stub; "
        "stub retained to prevent use-after-free");
    return impl_->receipt.last_status;
  }

#if defined(_M_X64) || defined(__x86_64__)
  if (impl_->unwind_registered && impl_->runtime_func) {
    RtlDeleteFunctionTable(impl_->runtime_func);
    impl_->unwind_registered = false;
  }
#endif
  if (impl_->stub_page) {
    VirtualFree(impl_->stub_page, 0, MEM_RELEASE);
    impl_->stub_page = nullptr;
    impl_->dispatch_data = nullptr;
  }
  return Status::Ok("Mid-function hook removed and drained");
}

bool MidHook::installed() const noexcept { return impl_ && impl_->inner.installed(); }

const HookReceipt& MidHook::Receipt() const noexcept {
  static const HookReceipt kEmpty{};
  return impl_ ? impl_->receipt : kEmpty;
}

Status MidHook::VerifyIntegrity() const {
  if (!impl_) return Status::Error(StatusCode::NotHooked, "MidHook not initialized");
  return impl_->inner.VerifyIntegrity();
}

lifecycle::CallbackRundown& MidHook::Rundown() noexcept {
  if (!impl_) impl_ = std::make_unique<Impl>();
  return impl_->inner.Rundown();
}

}  // namespace kinhook::hooks
