#include "kinhook/core/target.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstdio>
#include <cstring>
#include <limits>

#include "kinhook/core/memory.hpp"

namespace kinhook::target {
namespace {

bool FillModuleInfo(HMODULE mod, ModuleInfo* out) {
  if (!mod || !out) return false;
  *out = ModuleInfo{};
  const auto base = reinterpret_cast<uintptr_t>(mod);

  IMAGE_DOS_HEADER dos{};
  if (!memory::ReadSafe(base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) {
    return false;
  }

  uint32_t pe_sig = 0;
  IMAGE_FILE_HEADER fh{};
  if (!memory::ReadSafe(base + dos.e_lfanew, &pe_sig, sizeof(pe_sig)) ||
      pe_sig != IMAGE_NT_SIGNATURE ||
      !memory::ReadSafe(base + dos.e_lfanew + sizeof(uint32_t), &fh, sizeof(fh))) {
    return false;
  }

  const uintptr_t opt_addr = base + dos.e_lfanew + sizeof(uint32_t) + sizeof(IMAGE_FILE_HEADER);
  uint16_t magic = 0;
  if (!memory::ReadSafe(opt_addr, &magic, sizeof(magic))) return false;

  out->base = base;
  out->machine = fh.Machine;
  out->timestamp = fh.TimeDateStamp;
  out->pe64 = (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC);

  if (out->pe64) {
    IMAGE_OPTIONAL_HEADER64 opt{};
    if (!memory::ReadSafe(opt_addr, &opt, sizeof(opt))) return false;
    out->size_of_image = opt.SizeOfImage;
  } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
    IMAGE_OPTIONAL_HEADER32 opt{};
    if (!memory::ReadSafe(opt_addr, &opt, sizeof(opt))) return false;
    out->size_of_image = opt.SizeOfImage;
  } else {
    return false;
  }
  out->size = out->size_of_image;

  wchar_t path_buf[MAX_PATH * 2]{};
  const DWORD len = GetModuleFileNameW(mod, path_buf, static_cast<DWORD>(std::size(path_buf)));
  if (len > 0 && len < std::size(path_buf)) {
    out->full_path.assign(path_buf, len);
    const size_t slash = out->full_path.find_last_of(L"\\/");
    const std::wstring wname =
        (slash == std::wstring::npos) ? out->full_path : out->full_path.substr(slash + 1);
    out->name.reserve(wname.size());
    for (wchar_t wc : wname) {
      out->name.push_back(wc < 128 ? static_cast<char>(wc) : '?');
    }
  }

  const uintptr_t sec_addr = opt_addr + fh.SizeOfOptionalHeader;
  for (unsigned i = 0; i < fh.NumberOfSections; ++i) {
    IMAGE_SECTION_HEADER sec{};
    if (!memory::ReadSafe(sec_addr + i * sizeof(IMAGE_SECTION_HEADER), &sec, sizeof(sec))) {
      break;
    }
    SectionRange r;
    r.rva_start = sec.VirtualAddress;
    r.rva_size = sec.Misc.VirtualSize ? sec.Misc.VirtualSize : sec.SizeOfRawData;
    r.characteristics = sec.Characteristics;
    char sname[9]{};
    std::memcpy(sname, sec.Name, 8);
    r.name = sname;
    out->sections.push_back(std::move(r));
  }
  return true;
}

int HexNibble(char c) noexcept {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

}  // namespace

bool QueryMainModule(ModuleInfo* out) {
  return FillModuleInfo(GetModuleHandleW(nullptr), out);
}

bool QueryModule(const wchar_t* module_name, ModuleInfo* out) {
  return FillModuleInfo(GetModuleHandleW(module_name), out);
}

bool QueryModuleByAddress(uintptr_t address, ModuleInfo* out) {
  if (!address || !out) return false;
  HMODULE mod = nullptr;
  if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                              GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                          reinterpret_cast<LPCWSTR>(address), &mod) ||
      !mod) {
    return false;
  }
  return FillModuleInfo(mod, out);
}

uint64_t HashFileFnv1a64(const std::wstring& path, uint64_t* file_size_out) {
  if (file_size_out) *file_size_out = 0;
  FILE* f = nullptr;
  if (_wfopen_s(&f, path.c_str(), L"rb") != 0 || !f) return 0;
  uint64_t hash = 14695981039346656037ull;
  uint64_t total = 0;
  std::vector<uint8_t> buf(1u << 20);
  for (;;) {
    const size_t n = std::fread(buf.data(), 1, buf.size(), f);
    if (n == 0) break;
    for (size_t i = 0; i < n; ++i) {
      hash ^= buf[i];
      hash *= 1099511628211ull;
    }
    total += n;
  }
  std::fclose(f);
  if (file_size_out) *file_size_out = total;
  return hash;
}

bool ParsePattern(const std::string& text, std::vector<PatternByte>* out) {
  if (!out) return false;
  out->clear();
  size_t i = 0;
  while (i < text.size()) {
    while (i < text.size() && (text[i] == ' ' || text[i] == '\t' || text[i] == '\r' || text[i] == '\n')) {
      ++i;
    }
    if (i >= text.size()) break;
    if (text[i] == '?') {
      if (i + 1 < text.size() && text[i + 1] == '?') {
        i += 2;
      } else {
        i += 1;
      }
      out->push_back({0, true});
      continue;
    }
    if (i + 1 >= text.size()) return false;
    const int hi = HexNibble(text[i]);
    const int lo = HexNibble(text[i + 1]);
    if (hi < 0 || lo < 0) return false;
    out->push_back({static_cast<uint8_t>((hi << 4) | lo), false});
    i += 2;
  }
  return !out->empty();
}

const uint8_t* FindPatternInRange(const uint8_t* begin, size_t size,
                                  const std::vector<PatternByte>& pattern) {
  if (!begin || pattern.empty() || size < pattern.size()) return nullptr;
  const size_t last = size - pattern.size();

  size_t anchor = 0;
  size_t best_len = 0;
  size_t run = 0;
  size_t run_start = 0;
  for (size_t i = 0; i < pattern.size(); ++i) {
    if (!pattern[i].wildcard) {
      if (run == 0) run_start = i;
      ++run;
      if (run > best_len) {
        best_len = run;
        anchor = run_start;
      }
    } else {
      run = 0;
    }
  }
  if (best_len == 0) return begin;

  const uint8_t first = pattern[anchor].value;
  for (size_t i = 0; i <= last;) {
    const auto* hit = static_cast<const uint8_t*>(
        std::memchr(begin + i + anchor, first, last - i + 1));
    if (!hit) return nullptr;
    const size_t cand = static_cast<size_t>(hit - begin) - anchor;
    bool match = true;
    for (size_t k = 0; k < pattern.size(); ++k) {
      if (!pattern[k].wildcard && begin[cand + k] != pattern[k].value) {
        match = false;
        break;
      }
    }
    if (match) return begin + cand;
    i = cand + 1;
  }
  return nullptr;
}

std::vector<uintptr_t> ScanModuleSection(const ModuleInfo& mod,
                                         const std::string& pattern_text,
                                         const char* section_name,
                                         size_t max_hits) {
  std::vector<uintptr_t> hits;
  std::vector<PatternByte> pat;
  if (!mod.base || !ParsePattern(pattern_text, &pat) || max_hits == 0) return hits;

  constexpr size_t kChunk = 256u * 1024u;
  std::vector<uint8_t> buf(kChunk + pat.size());

  for (const auto& sec : mod.sections) {
    if (section_name) {
      if (sec.name != section_name) continue;
    } else {
      if (!(sec.characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
    }
    const uintptr_t sec_base = mod.base + sec.rva_start;
    const size_t sec_size = sec.rva_size;
    for (size_t off = 0; off < sec_size && hits.size() < max_hits;) {
      const size_t remaining = sec_size - off;
      const size_t to_read = remaining < (kChunk + pat.size()) ? remaining : (kChunk + pat.size());
      if (memory::ReadSafe(sec_base + off, buf.data(), to_read)) {
        size_t pos = 0;
        while (pos + pat.size() <= to_read && hits.size() < max_hits) {
          const uint8_t* found = FindPatternInRange(buf.data() + pos, to_read - pos, pat);
          if (!found) break;
          const size_t rel = static_cast<size_t>(found - buf.data());
          const uintptr_t addr = sec_base + off + rel;
          if (hits.empty() || hits.back() != addr) hits.push_back(addr);
          pos = rel + 1;
        }
        off += kChunk;
      } else {
        // Step by page when crossing uncommitted/guarded boundaries.
        off += 4096;
      }
    }
  }
  return hits;
}

std::vector<uintptr_t> ScanModuleAscii(const ModuleInfo& mod,
                                       const std::string& needle,
                                       const char* section_name,
                                       size_t max_hits) {
  std::vector<uintptr_t> hits;
  if (!mod.base || needle.empty() || max_hits == 0) return hits;
  std::vector<PatternByte> pat;
  pat.reserve(needle.size());
  for (unsigned char c : needle) pat.push_back({c, false});

  constexpr size_t kChunk = 256u * 1024u;
  std::vector<uint8_t> buf(kChunk + pat.size());

  for (const auto& sec : mod.sections) {
    if (section_name && sec.name != section_name) continue;
    if (!(sec.characteristics & IMAGE_SCN_MEM_READ)) continue;
    const uintptr_t sec_base = mod.base + sec.rva_start;
    const size_t sec_size = sec.rva_size;
    for (size_t off = 0; off < sec_size && hits.size() < max_hits;) {
      const size_t remaining = sec_size - off;
      const size_t to_read = remaining < (kChunk + pat.size()) ? remaining : (kChunk + pat.size());
      if (memory::ReadSafe(sec_base + off, buf.data(), to_read)) {
        size_t pos = 0;
        while (pos + pat.size() <= to_read && hits.size() < max_hits) {
          const uint8_t* found = FindPatternInRange(buf.data() + pos, to_read - pos, pat);
          if (!found) break;
          const size_t rel = static_cast<size_t>(found - buf.data());
          const uintptr_t addr = sec_base + off + rel;
          if (hits.empty() || hits.back() != addr) hits.push_back(addr);
          pos = rel + 1;
        }
        off += kChunk;
      } else {
        off += 4096;
      }
    }
  }
  return hits;
}

std::vector<uintptr_t> FindVTablesBySlot(const ModuleInfo& mod, uintptr_t method_va,
                                         size_t slot_index, const char* section_name,
                                         size_t max_hits) {
  std::vector<uintptr_t> hits;
  if (!mod.base || !method_va || max_hits == 0 || slot_index > 1024) return hits;

  constexpr size_t kPtrSize = sizeof(uintptr_t);
  constexpr size_t kChunk = 512u * 1024u;
  std::vector<uint8_t> buf(kChunk);
  std::vector<uintptr_t> slot_check(slot_index + 1);
  const uintptr_t mod_end = mod.base + mod.size_of_image;

  for (const auto& sec : mod.sections) {
    if (section_name && sec.name != section_name) continue;
    if (!(sec.characteristics & IMAGE_SCN_MEM_READ)) continue;

    const uintptr_t sec_base = mod.base + sec.rva_start;
    const size_t sec_size = sec.rva_size;
    const size_t slot_off = slot_index * kPtrSize;
    for (size_t off = 0; off + kPtrSize <= sec_size && hits.size() < max_hits;) {
      const size_t remaining = sec_size - off;
      const size_t to_read = (remaining < kChunk) ? remaining : kChunk;
      if (memory::ReadSafe(sec_base + off, buf.data(), to_read)) {
        for (size_t i = 0; i + kPtrSize <= to_read && hits.size() < max_hits; i += kPtrSize) {
          uintptr_t val = 0;
          std::memcpy(&val, buf.data() + i, kPtrSize);
          if (val != method_va) continue;

          const uintptr_t entry_va = sec_base + off + i;
          if (entry_va < sec_base + slot_off) continue;

          const uintptr_t vtbl_va = entry_va - slot_off;
          if (!memory::ReadSafe(vtbl_va, slot_check.data(), slot_check.size() * kPtrSize)) {
            continue;
          }
          if (slot_check[0] < mod.base || slot_check[0] >= mod_end) continue;
          if (slot_check[slot_index] != method_va) continue;

          bool dup = false;
          for (uintptr_t prev : hits) {
            if (prev == vtbl_va) {
              dup = true;
              break;
            }
          }
          if (!dup) hits.push_back(vtbl_va);
        }
        off += kChunk;
      } else {
        off += 4096;
      }
    }
  }
  return hits;
}

bool ResolveRel32(uintptr_t instr_addr, size_t disp_offset, size_t instr_length,
                  uintptr_t* target_out) noexcept {
  if (!instr_addr || !target_out) return false;
  int32_t disp = 0;
  if (!memory::ReadValue(instr_addr + disp_offset, &disp)) return false;
  const int64_t next_ip = static_cast<int64_t>(instr_addr + instr_length);
  const int64_t resolved = next_ip + static_cast<int64_t>(disp);
  if (resolved <= 0) return false;
  *target_out = static_cast<uintptr_t>(resolved);
  return true;
}

Status VerifyPreimages(const std::vector<PreimageCheck>& checks) {
  for (const auto& chk : checks) {
    std::vector<PatternByte> pat;
    if (!chk.address || !ParsePattern(chk.pattern_hex, &pat)) {
      return Status::Error(StatusCode::InvalidArgument,
                           "Invalid preimage check spec: " + chk.label);
    }
    std::vector<uint8_t> actual(pat.size());
    if (!memory::ReadSafe(chk.address, actual.data(), actual.size())) {
      return Status::Error(StatusCode::PreimageMismatch,
                           "Unreadable preimage address for '" + chk.label + "' at " +
                               HexAddress(chk.address));
    }
    for (size_t i = 0; i < pat.size(); ++i) {
      if (!pat[i].wildcard && actual[i] != pat[i].value) {
        char buf[128];
        std::snprintf(buf, sizeof(buf),
                      "Preimage mismatch for '%s' at %s+%zu (expected %02X, got %02X)",
                      chk.label.c_str(), HexAddress(chk.address).c_str(), i,
                      unsigned(pat[i].value), unsigned(actual[i]));
        return Status::Error(StatusCode::PreimageMismatch, buf);
      }
    }
  }
  return Status::Ok();
}

bool IsSectionPopulated(const ModuleInfo& mod, const char* section_name,
                        size_t probe_offset, size_t probe_bytes) {
  if (!mod.base || !section_name || probe_bytes == 0) return false;
  for (const auto& sec : mod.sections) {
    if (sec.name != section_name) continue;
    if (probe_offset + probe_bytes > sec.rva_size) return false;
    std::vector<uint8_t> buf(probe_bytes);
    if (!memory::ReadSafe(mod.base + sec.rva_start + probe_offset, buf.data(), buf.size())) {
      return false;
    }
    for (uint8_t b : buf) {
      if (b != 0) return true;
    }
    return false;
  }
  return false;
}

}  // namespace kinhook::target
