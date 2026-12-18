#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "kinhook/core/types.hpp"

namespace kinhook::target {

struct SectionRange {
  size_t rva_start{0};
  size_t rva_size{0};
  uint32_t characteristics{0};
  std::string name;
};

struct ModuleInfo {
  uintptr_t base{0};
  size_t size{0};
  uint32_t size_of_image{0};
  uint32_t timestamp{0};
  uint16_t machine{0};
  bool pe64{false};
  std::string name;
  std::wstring full_path;
  std::vector<SectionRange> sections;
};

struct PatternByte {
  uint8_t value{0};
  bool wildcard{false};
};

struct PreimageCheck {
  std::string label;
  uintptr_t address{0};
  std::string pattern_hex;  // e.g. "48 89 5C 24 ?? 57" or contiguous hex "48895c2408"
};

bool QueryMainModule(ModuleInfo* out);
bool QueryModule(const wchar_t* module_name, ModuleInfo* out);
bool QueryModuleByAddress(uintptr_t address, ModuleInfo* out);

// File hash (FNV-1a 64-bit) for fast executable build fingerprinting.
uint64_t HashFileFnv1a64(const std::wstring& path, uint64_t* file_size_out = nullptr);

// Pattern parsing accepts both space-separated IDA style ("E8 ?? ?? ?? ?? 85 C0")
// and compact hex ("4883ec28").
bool ParsePattern(const std::string& text, std::vector<PatternByte>* out);

const uint8_t* FindPatternInRange(const uint8_t* begin, size_t size,
                                  const std::vector<PatternByte>& pattern);

// Scans all executable sections (or a named section like ".text" / ".rdata")
// of a live in-memory module, using safe page reads.
std::vector<uintptr_t> ScanModuleSection(const ModuleInfo& mod,
                                         const std::string& pattern_text,
                                         const char* section_name = nullptr,
                                         size_t max_hits = 16);

// Scans readable sections for an ASCII string (useful for live RTTI/TypeInfo discovery).
std::vector<uintptr_t> ScanModuleAscii(const ModuleInfo& mod,
                                       const std::string& needle,
                                       const char* section_name = nullptr,
                                       size_t max_hits = 32);

// Scans a read-only section (default ".rdata") of `mod` for pointer-aligned
// vtable entries where slot `slot_index` equals `method_va`, returning the
// candidate vtable base addresses (`hit - slot_index * sizeof(uintptr_t)`).
std::vector<uintptr_t> FindVTablesBySlot(const ModuleInfo& mod, uintptr_t method_va,
                                         size_t slot_index,
                                         const char* section_name = ".rdata",
                                         size_t max_hits = 8);

// Resolves relative 32-bit branch/call/RIP-relative operand target.
// target = instr_addr + instr_length + *(int32_t*)(instr_addr + disp_offset).
bool ResolveRel32(uintptr_t instr_addr, size_t disp_offset, size_t instr_length,
                  uintptr_t* target_out) noexcept;

// Verifies one or more expected byte preimages across a call chain before patching.
Status VerifyPreimages(const std::vector<PreimageCheck>& checks);

// Returns true if a section (e.g. ".text" in a runtime-unpacked PE like ACS.exe)
// is currently committed, readable, and contains non-zero code bytes.
bool IsSectionPopulated(const ModuleInfo& mod, const char* section_name,
                        size_t probe_offset = 0, size_t probe_bytes = 64);

}  // namespace kinhook::target
