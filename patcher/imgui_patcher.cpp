// Discord Phoenix Patcher — Native Dear ImGui (DX11 / Win32)
// 100% dynamic PE + byte-signature scanner (zero hardcoded offsets/RVAs)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commdlg.h>
#include <dwmapi.h>
#include <d3d11.h>
#include <tchar.h>

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "imgui.h"
#include "imgui_impl_win32.h"
#include "imgui_impl_dx11.h"

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

namespace fs = std::filesystem;

// ---------------------------------------------------------------------------
// Dynamic PE & Byte-Signature Scanner (zero hardcoded offsets)
// ---------------------------------------------------------------------------

struct ScanResult {
    bool valid = false;
    uint64_t off_check_can_add = 0;
    bool check_can_add_patched = false;
    uint64_t off_at_limit = 0;
    bool at_limit_patched = false;
    uint64_t off_split_off = 0;
    bool split_off_patched = false;
    uint64_t off_version_import = 0;
    bool version_import_patched = false;
    uint64_t off_dep_flags = 0;
    bool dep_flags_patched = false;

    uint64_t rva_render = 0;
    uint64_t rva_px = 0;
    uint64_t rva_px_card_ret = 0;
    uint64_t rva_div_style = 0;
    uint64_t rva_modal_drop = 0;
};

struct PESection {
    std::string name;
    uint64_t vaddr = 0;
    uint64_t vsize = 0;
    uint64_t rptr = 0;
    uint64_t rsize = 0;
};

struct PEView {
    const uint8_t* data = nullptr;
    size_t size = 0;
    uint64_t imgbase = 0;
    uint32_t imp_rva = 0;
    uint32_t lc_rva = 0;
    std::vector<PESection> secs;

    template <typename T>
    T rd(size_t off) const {
        T v{};
        std::memcpy(&v, data + off, sizeof(T));
        return v;
    }

    bool parse(const uint8_t* buf, size_t len, std::string& err) {
        data = buf;
        size = len;
        if (len < 0x200 || data[0] != 'M' || data[1] != 'Z') {
            err = "Not a valid PE file (missing MZ header).";
            return false;
        }
        uint32_t pe = rd<uint32_t>(0x3C);
        if (pe + 0x120 > len || std::memcmp(data + pe, "PE\0\0", 4) != 0) {
            err = "Not a valid PE file (missing PE signature).";
            return false;
        }
        uint16_t nsec = rd<uint16_t>(pe + 6);
        uint16_t opt_sz = rd<uint16_t>(pe + 20);
        uint16_t magic = rd<uint16_t>(pe + 24);
        if (magic != 0x20B) {
            err = "Only 64-bit PE32+ executables are supported.";
            return false;
        }
        imgbase = rd<uint64_t>(pe + 24 + 24);
        imp_rva = rd<uint32_t>(pe + 24 + 112 + 8);
        lc_rva  = rd<uint32_t>(pe + 24 + 112 + 10 * 8);

        size_t sec_off = pe + 24 + opt_sz;
        for (uint16_t i = 0; i < nsec; ++i) {
            size_t o = sec_off + i * 40;
            char nm[9] = {};
            std::memcpy(nm, data + o, 8);
            PESection s;
            s.name = nm;
            s.vsize = rd<uint32_t>(o + 8);
            s.vaddr = rd<uint32_t>(o + 12);
            s.rsize = rd<uint32_t>(o + 16);
            s.rptr  = rd<uint32_t>(o + 20);
            secs.push_back(s);
        }
        return true;
    }

    bool rva_to_off(uint64_t rva, uint64_t& out) const {
        for (const auto& s : secs) {
            uint64_t span = (s.vsize > s.rsize) ? s.vsize : s.rsize;
            if (rva >= s.vaddr && rva < s.vaddr + span) {
                out = s.rptr + (rva - s.vaddr);
                return out < size;
            }
        }
        return false;
    }

    bool va_to_off(uint64_t va, uint64_t& out) const {
        if (va < imgbase) return false;
        return rva_to_off(va - imgbase, out);
    }

    const PESection* find_sec(const char* name) const {
        for (const auto& s : secs) {
            if (s.name == name) return &s;
        }
        return nullptr;
    }
};

std::string hex64(uint64_t v) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(v));
    return buf;
}

std::vector<uint64_t> find_string_xrefs(
    const uint8_t* text, size_t text_sz, uint64_t text_va,
    const uint8_t* rdata, size_t rdata_sz, uint64_t rdata_va,
    const char* needle, size_t start = 0, size_t end = SIZE_MAX)
{
    std::vector<uint64_t> targets;
    size_t nlen = std::strlen(needle);
    for (size_t i = 0; i + nlen <= rdata_sz; ++i) {
        if (rdata[i] == static_cast<uint8_t>(needle[0]) && std::memcmp(rdata + i, needle, nlen) == 0) {
            targets.push_back(rdata_va + i);
        }
    }
    std::vector<uint64_t> hits;
    if (targets.empty()) return hits;
    if (end > text_sz) end = text_sz;
    for (size_t i = start; i + 7 <= end; ++i) {
        uint8_t b0 = text[i];
        if ((b0 == 0x48 || b0 == 0x4C) && text[i + 1] == 0x8D && (text[i + 2] & 0xC7) == 0x05) {
            int32_t disp = 0;
            std::memcpy(&disp, text + i + 3, 4);
            uint64_t va = text_va + i;
            uint64_t tgt = static_cast<uint64_t>(static_cast<int64_t>(va + 7) + disp);
            for (uint64_t t : targets) {
                if (tgt == t) {
                    hits.push_back(va);
                    break;
                }
            }
        }
    }
    return hits;
}

bool scan_binary(const fs::path& exe_path, ScanResult& out, std::function<void(const std::string&)> log, std::string& err) {
    out = ScanResult{};
    std::ifstream ifs(exe_path, std::ios::binary | std::ios::ate);
    if (!ifs) {
        err = "Failed to open executable.";
        return false;
    }
    size_t fsz = static_cast<size_t>(ifs.tellg());
    ifs.seekg(0);
    log("Reading " + exe_path.filename().string() + " (" + std::to_string(fsz / (1024 * 1024)) + " MB)...");
    std::vector<uint8_t> data(fsz);
    if (!ifs.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(fsz))) {
        err = "Failed to read executable bytes.";
        return false;
    }

    PEView pe;
    if (!pe.parse(data.data(), data.size(), err)) return false;

    const PESection* s_text = pe.find_sec(".text");
    const PESection* s_rdata = pe.find_sec(".rdata");
    if (!s_text || !s_rdata) {
        err = "Missing .text or .rdata section.";
        return false;
    }
    const uint8_t* text = data.data() + s_text->rptr;
    size_t text_sz = static_cast<size_t>(s_text->rsize);
    uint64_t text_va = pe.imgbase + s_text->vaddr;

    const uint8_t* rdata = data.data() + s_rdata->rptr;
    size_t rdata_sz = static_cast<size_t>(s_rdata->rsize);
    uint64_t rdata_va = pe.imgbase + s_rdata->vaddr;

    // 1. check_can_add: 48 83 fa 05 72 ?? c6 41 18 01
    {
        std::vector<size_t> hits;
        for (size_t i = 0; i + 10 <= text_sz; ++i) {
            if (text[i] == 0x48 && text[i+1] == 0x83 && text[i+2] == 0xFA && text[i+3] == 0x05 &&
                text[i+4] == 0x72 && text[i+6] == 0xC6 && text[i+7] == 0x41 && text[i+8] == 0x18 && text[i+9] == 0x01) {
                hits.push_back(i);
            }
        }
        if (hits.size() != 1) {
            err = "Could not uniquely locate check_can_add (hits=" + std::to_string(hits.size()) + ").";
            return false;
        }
        size_t cmp_idx = hits[0];
        bool found = false;
        for (size_t back = 16; back < 48 && cmp_idx >= back; ++back) {
            size_t p = cmp_idx - back;
            if (text[p] == 0x55 && text[p+1] == 0x56 && text[p+2] == 0x48 && text[p+3] == 0x83 && text[p+4] == 0xEC) {
                out.off_check_can_add = s_text->rptr + p;
                out.check_can_add_patched = false;
                found = true;
                break;
            }
            if (text[p] == 0xB0 && text[p+1] == 0x01 && text[p+2] == 0xC3 && text[p+3] == 0x83 && text[p+4] == 0xEC) {
                out.off_check_can_add = s_text->rptr + p;
                out.check_can_add_patched = true;
                found = true;
                break;
            }
        }
        if (!found) { err = "Found check_can_add body but not prologue."; return false; }
        log("[OK] check_can_add         @ " + hex64(out.off_check_can_add) + (out.check_can_add_patched ? " (patched)" : " (ready)"));
    }

    // 2. at_limit branch: 48 83 [78-7f] 58 04 (77 07 | 90 90) c6 [80-87] 90 00 00 00 00
    {
        std::vector<size_t> hits;
        for (size_t i = 0; i + 14 <= text_sz; ++i) {
            if (text[i] == 0x48 && text[i+1] == 0x83 && text[i+2] >= 0x78 && text[i+2] <= 0x7F &&
                text[i+3] == 0x58 && text[i+4] == 0x04 &&
                ((text[i+5] == 0x77 && text[i+6] == 0x07) || (text[i+5] == 0x90 && text[i+6] == 0x90)) &&
                text[i+7] == 0xC6 && text[i+8] >= 0x80 && text[i+8] <= 0x87 &&
                text[i+9] == 0x90 && text[i+10] == 0x00 && text[i+11] == 0x00 && text[i+12] == 0x00 && text[i+13] == 0x00) {
                hits.push_back(i);
            }
        }
        if (hits.size() != 1) {
            err = "Could not uniquely locate at_limit branch (hits=" + std::to_string(hits.size()) + ").";
            return false;
        }
        out.off_at_limit = s_text->rptr + hits[0] + 5;
        out.at_limit_patched = (text[hits[0] + 5] == 0x90);
        log("[OK] at_limit branch       @ " + hex64(out.off_at_limit) + (out.at_limit_patched ? " (patched)" : " (ready)"));
    }

    // 3. accounts.split_off(5): 48 8b 5a 10 48 83 fb 05 (76|eb) ?? 48 89 d7 48 83 c3 fb
    {
        std::vector<size_t> hits;
        for (size_t i = 0; i + 17 <= text_sz; ++i) {
            if (text[i] == 0x48 && text[i+1] == 0x8B && text[i+2] == 0x5A && text[i+3] == 0x10 &&
                text[i+4] == 0x48 && text[i+5] == 0x83 && text[i+6] == 0xFB && text[i+7] == 0x05 &&
                (text[i+8] == 0x76 || text[i+8] == 0xEB) &&
                text[i+10] == 0x48 && text[i+11] == 0x89 && text[i+12] == 0xD7 &&
                text[i+13] == 0x48 && text[i+14] == 0x83 && text[i+15] == 0xC3 && text[i+16] == 0xFB) {
                hits.push_back(i);
            }
        }
        if (hits.size() != 1) {
            err = "Could not uniquely locate accounts.split_off(5) (hits=" + std::to_string(hits.size()) + ").";
            return false;
        }
        out.off_split_off = s_text->rptr + hits[0] + 8;
        out.split_off_patched = (text[hits[0] + 8] == 0xEB);
        log("[OK] accounts.split_off(5) @ " + hex64(out.off_split_off) + (out.split_off_patched ? " (patched)" : " (ready)"));
    }

    // 4. PE Import Directory: version.dll / vers1on.dll
    {
        uint64_t imp_off = 0;
        if (!pe.rva_to_off(pe.imp_rva, imp_off)) { err = "Failed to resolve PE Import Directory."; return false; }
        bool found = false;
        for (uint64_t cur = imp_off; cur + 20 <= data.size(); cur += 20) {
            uint32_t name_rva = pe.rd<uint32_t>(cur + 12);
            if (!name_rva) break;
            uint64_t noff = 0;
            if (!pe.rva_to_off(name_rva, noff)) continue;
            const char* s = reinterpret_cast<const char*>(data.data() + noff);
            if (_stricmp(s, "version.dll") == 0) {
                out.off_version_import = noff;
                out.version_import_patched = false;
                found = true;
                break;
            }
            if (_stricmp(s, "vers1on.dll") == 0) {
                out.off_version_import = noff;
                out.version_import_patched = true;
                found = true;
                break;
            }
        }
        if (!found) { err = "version.dll import not found in PE Import Directory."; return false; }
        log("[OK] PE version.dll import @ " + hex64(out.off_version_import) + (out.version_import_patched ? " (vers1on.dll)" : " (ready)"));
    }

    // 5. PE LoadConfig: DependentLoadFlags (+0x4E)
    {
        uint64_t lc_off = 0;
        if (!pe.rva_to_off(pe.lc_rva, lc_off)) { err = "Failed to resolve PE LoadConfig."; return false; }
        out.off_dep_flags = lc_off + 0x4E;
        uint16_t flags = pe.rd<uint16_t>(out.off_dep_flags);
        out.dep_flags_patched = (flags == 0);
        log("[OK] DependentLoadFlags    @ " + hex64(out.off_dep_flags) + " (val=" + hex64(flags) + ")");
    }

    // 6a. MultiAccountsList::render
    size_t render_start = 0;
    {
        auto xrefs = find_string_xrefs(text, text_sz, text_va, rdata, rdata_sz, rdata_va, "MULTI_ACCOUNT_MAX_ACCOUNTS_ERROR");
        if (xrefs.size() != 1) { err = "Expected 1 xref to MULTI_ACCOUNT_MAX_ACCOUNTS_ERROR."; return false; }
        size_t xidx = static_cast<size_t>(xrefs[0] - text_va);
        static const uint8_t pro[12] = {0x55,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x56,0x57,0x53};
        bool found = false;
        size_t lo = (xidx > 0x400) ? (xidx - 0x400) : 0;
        for (size_t i = xidx; i > lo; --i) {
            if (i + 12 <= text_sz && std::memcmp(text + i, pro, 12) == 0) {
                render_start = i;
                found = true;
                break;
            }
        }
        if (!found) { err = "Could not locate MultiAccountsList::render prologue."; return false; }
        out.rva_render = (text_va + render_start) - pe.imgbase;
    }

    // 6b. account-card px(16.0)
    {
        auto xrefs = find_string_xrefs(text, text_sz, text_va, rdata, rdata_sz, rdata_va, "account-card", render_start, render_start + 0x2000);
        if (xrefs.empty()) { err = "Could not locate account-card inside MultiAccountsList::render."; return false; }
        size_t cidx = static_cast<size_t>(xrefs[0] - text_va);
        bool found = false;
        for (size_t i = cidx; i + 36 <= text_sz && i < cidx + 0x200; ++i) {
            if (text[i] == 0xB1 && text[i+1] == 0x10 && text[i+2] == 0xE8 && text[i+7] == 0x90) {
                for (size_t j = i + 8; j + 9 <= text_sz && j < i + 36; ++j) {
                    if (text[j] == 0x66 && text[j+1] == 0x0F && text[j+2] == 0x6F && text[j+3] == 0xC8 && text[j+4] == 0xE8) {
                        size_t call_idx = j + 4;
                        int32_t disp = 0;
                        std::memcpy(&disp, text + call_idx + 1, 4);
                        out.rva_px_card_ret = (text_va + call_idx + 5) - pe.imgbase;
                        out.rva_px = static_cast<uint64_t>(static_cast<int64_t>(text_va + call_idx + 5) + disp) - pe.imgbase;
                        found = true;
                        break;
                    }
                }
                if (found) break;
            }
        }
        if (!found) { err = "Could not locate account-card px(16.0) call."; return false; }
    }

    // 6c. Div::style_mut inside Div::px
    {
        size_t pidx = static_cast<size_t>((pe.imgbase + out.rva_px) - text_va);
        bool found = false;
        for (size_t i = pidx; i + 6 <= text_sz && i < pidx + 0x40; ++i) {
            if (text[i] == 0xE8 && text[i+5] == 0x90) {
                int32_t disp = 0;
                std::memcpy(&disp, text + i + 1, 4);
                out.rva_div_style = static_cast<uint64_t>(static_cast<int64_t>(text_va + i + 5) + disp) - pe.imgbase;
                found = true;
                break;
            }
        }
        if (!found) { err = "Could not locate Div::style_mut call inside Div::px."; return false; }
    }

    // 6d. ManageAccounts modal drop_in_place
    {
        auto xrefs = find_string_xrefs(text, text_sz, text_va, rdata, rdata_sz, rdata_va, "SWITCH_ACCOUNTS_MANAGE_ACCOUNTS");
        bool found = false;
        for (uint64_t mx : xrefs) {
            size_t midx = static_cast<size_t>(mx - text_va);
            size_t wstart = (midx > 0x100) ? (midx - 0x100) : 0;
            for (size_t i = wstart; i + 7 <= midx; ++i) {
                uint8_t b0 = text[i];
                if ((b0 == 0x48 || b0 == 0x4C) && text[i+1] == 0x8D && (text[i+2] & 0xC7) == 0x05) {
                    int32_t disp = 0;
                    std::memcpy(&disp, text + i + 3, 4);
                    uint64_t cva = static_cast<uint64_t>(static_cast<int64_t>(text_va + i + 7) + disp);
                    uint64_t coff = 0;
                    if (!pe.va_to_off(cva, coff) || coff + 0x30 > data.size()) continue;
                    uint64_t fn_drop = pe.rd<uint64_t>(coff + 0x00);
                    uint64_t al_v    = pe.rd<uint64_t>(coff + 0x10);
                    uint64_t fn_act  = pe.rd<uint64_t>(coff + 0x20);
                    if (al_v == 8 && fn_drop >= text_va && fn_drop < text_va + text_sz &&
                        fn_act >= text_va && fn_act < text_va + text_sz) {
                        size_t aidx = static_cast<size_t>(fn_act - text_va);
                        static const char acc_tag[8] = {'a','c','c','o','u','n','t','s'};
                        for (size_t k = 0; k + 8 <= 0x120 && aidx + k + 8 <= text_sz; ++k) {
                            if (std::memcmp(text + aidx + k, acc_tag, 8) == 0) {
                                out.rva_modal_drop = fn_drop - pe.imgbase;
                                found = true;
                                break;
                            }
                        }
                    }
                    if (found) break;
                }
            }
            if (found) break;
        }
        if (!found) { err = "Could not locate ManageAccounts modal drop_in_place RVA."; return false; }
    }

    log("[OK] RVAs render=" + hex64(out.rva_render) + " px=" + hex64(out.rva_px) + " ret=" + hex64(out.rva_px_card_ret));
    log("[OK] RVAs div_style=" + hex64(out.rva_div_style) + " modal_drop=" + hex64(out.rva_modal_drop));
    out.valid = true;
    return true;
}

std::string find_gxx() {
    const char* cands[] = {
        "C:\\msys64\\mingw64\\bin\\g++.exe",
        "C:\\msys64\\ucrt64\\bin\\g++.exe",
        "C:\\mingw64\\bin\\g++.exe",
    };
    for (const char* c : cands) {
        if (fs::is_regular_file(c)) return c;
    }
    char buf[MAX_PATH] = {};
    if (SearchPathA(nullptr, "g++.exe", nullptr, MAX_PATH, buf, nullptr)) {
        return buf;
    }
    return "";
}

bool run_command_capture(const std::string& cmd, std::string& output, DWORD& exit_code) {
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE hRead = nullptr, hWrite = nullptr;
    if (!CreatePipe(&hRead, &hWrite, &sa, 0)) return false;
    SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.hStdOutput = hWrite;
    si.hStdError = hWrite;
    si.wShowWindow = SW_HIDE;

    PROCESS_INFORMATION pi{};
    std::string mutable_cmd = cmd;
    BOOL ok = CreateProcessA(nullptr, mutable_cmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(hWrite);
    if (!ok) {
        CloseHandle(hRead);
        return false;
    }

    char tmp[1024];
    DWORD n = 0;
    while (ReadFile(hRead, tmp, sizeof(tmp), &n, nullptr) && n > 0) {
        output.append(tmp, n);
    }
    CloseHandle(hRead);
    WaitForSingleObject(pi.hProcess, INFINITE);
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return true;
}

bool apply_patches(
    const fs::path& exe_path,
    const fs::path& repo_root,
    const ScanResult& scan,
    bool do_unlimited,
    bool do_reorder,
    bool make_backup,
    std::function<void(const std::string&)> log,
    std::string& err)
{
    if (make_backup) {
        fs::path bak = exe_path;
        bak += ".bak";
        if (!fs::exists(bak)) {
            log("Creating backup: " + bak.filename().string() + "...");
            std::error_code ec;
            fs::copy_file(exe_path, bak, ec);
            if (ec) { err = "Backup failed: " + ec.message(); return false; }
        } else {
            log("[OK] Backup already exists: " + bak.filename().string());
        }
    }

    if (do_reorder) {
        std::string gxx = find_gxx();
        if (gxx.empty()) {
            err = "MinGW-w64 g++.exe not found. Install MSYS2 (pacman -S mingw-w64-x86_64-gcc).";
            return false;
        }
        fs::path src_cpp = repo_root / "src" / "version_proxy.cpp";
        fs::path src_def = repo_root / "src" / "version.def";
        fs::path out_dll = exe_path.parent_path() / "vers1on.dll";
        if (!fs::is_regular_file(src_cpp) || !fs::is_regular_file(src_def)) {
            err = "Missing src/version_proxy.cpp or src/version.def.";
            return false;
        }
        log("Compiling vers1on.dll from source...");
        std::string cmd = "\"" + gxx + "\" -O2 -std=c++20 -shared -static -static-libgcc -static-libstdc++ \"" +
                          src_cpp.string() + "\" \"" + src_def.string() + "\" -o \"" + out_dll.string() +
                          "\" -luser32 -lgdi32 -lshell32 -lole32";
        std::string out_txt;
        DWORD code = 1;
        if (!run_command_capture(cmd, out_txt, code) || code != 0) {
            err = "g++ compilation failed (exit " + std::to_string(code) + "): " + out_txt;
            return false;
        }
        log("[OK] Compiled vers1on.dll");

        fs::path ini = exe_path.parent_path() / "phoenix_hooks.ini";
        std::ofstream ofs(ini, std::ios::trunc);
        ofs << "rva_render=" << hex64(scan.rva_render) << "\n"
            << "rva_px=" << hex64(scan.rva_px) << "\n"
            << "rva_px_card_ret=" << hex64(scan.rva_px_card_ret) << "\n"
            << "rva_div_style=" << hex64(scan.rva_div_style) << "\n"
            << "rva_modal_drop=" << hex64(scan.rva_modal_drop) << "\n";
        log("[OK] Wrote dynamic RVAs -> phoenix_hooks.ini");
    }

    std::fstream f(exe_path, std::ios::in | std::ios::out | std::ios::binary);
    if (!f) {
        err = "Cannot write to DiscordDevelopment.exe — close Discord Phoenix first.";
        return false;
    }

    if (do_unlimited) {
        if (!scan.check_can_add_patched) {
            const uint8_t b[3] = {0xB0, 0x01, 0xC3};
            f.seekp(static_cast<std::streamoff>(scan.off_check_can_add));
            f.write(reinterpret_cast<const char*>(b), 3);
            log("[+] Patched check_can_add (UI 5-account limit bypassed)");
        }
        if (!scan.at_limit_patched) {
            const uint8_t b[2] = {0x90, 0x90};
            f.seekp(static_cast<std::streamoff>(scan.off_at_limit));
            f.write(reinterpret_cast<const char*>(b), 2);
            log("[+] Patched at_limit branch");
        }
        if (!scan.split_off_patched) {
            const uint8_t b = 0xEB;
            f.seekp(static_cast<std::streamoff>(scan.off_split_off));
            f.write(reinterpret_cast<const char*>(&b), 1);
            log("[+] Patched accounts.split_off(5) (accounts persist across restarts)");
        }
    }
    if (do_reorder) {
        if (!scan.version_import_patched) {
            f.seekp(static_cast<std::streamoff>(scan.off_version_import));
            f.write("vers1on.dll", 11);
            log("[+] Redirected PE import version.dll -> vers1on.dll");
        }
        if (!scan.dep_flags_patched) {
            const uint8_t z[2] = {0x00, 0x00};
            f.seekp(static_cast<std::streamoff>(scan.off_dep_flags));
            f.write(reinterpret_cast<const char*>(z), 2);
            log("[+] Cleared LoadConfig.DependentLoadFlags");
        }
    }
    f.flush();
    log("[DONE] All selected patches applied.");
    return true;
}

// ---------------------------------------------------------------------------
// DirectX 11 boilerplate
// ---------------------------------------------------------------------------

static ID3D11Device*           g_pd3dDevice = nullptr;
static ID3D11DeviceContext*    g_pd3dDeviceContext = nullptr;
static IDXGISwapChain*         g_pSwapChain = nullptr;
static ID3D11RenderTargetView* g_mainRenderTargetView = nullptr;
static UINT                    g_resizeW = 0, g_resizeH = 0;

void CreateRenderTarget() {
    ID3D11Texture2D* pBackBuffer = nullptr;
    g_pSwapChain->GetBuffer(0, IID_PPV_ARGS(&pBackBuffer));
    if (pBackBuffer) {
        g_pd3dDevice->CreateRenderTargetView(pBackBuffer, nullptr, &g_mainRenderTargetView);
        pBackBuffer->Release();
    }
}

void CleanupRenderTarget() {
    if (g_mainRenderTargetView) { g_mainRenderTargetView->Release(); g_mainRenderTargetView = nullptr; }
}

bool CreateDeviceD3D(HWND hWnd) {
    DXGI_SWAP_CHAIN_DESC sd{};
    sd.BufferCount = 2;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferDesc.RefreshRate.Numerator = 60;
    sd.BufferDesc.RefreshRate.Denominator = 1;
    sd.Flags = DXGI_SWAP_CHAIN_FLAG_ALLOW_MODE_SWITCH;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = hWnd;
    sd.SampleDesc.Count = 1;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

    D3D_FEATURE_LEVEL fl;
    const D3D_FEATURE_LEVEL fls[2] = {D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0};
    HRESULT hr = D3D11CreateDeviceAndSwapChain(
        nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, fls, 2, D3D11_SDK_VERSION,
        &sd, &g_pSwapChain, &g_pd3dDevice, &fl, &g_pd3dDeviceContext);
    if (FAILED(hr)) {
        hr = D3D11CreateDeviceAndSwapChain(
            nullptr, D3D_DRIVER_TYPE_WARP, nullptr, 0, fls, 2, D3D11_SDK_VERSION,
            &sd, &g_pSwapChain, &g_pd3dDevice, &fl, &g_pd3dDeviceContext);
    }
    if (FAILED(hr)) return false;
    CreateRenderTarget();
    return true;
}

void CleanupDeviceD3D() {
    CleanupRenderTarget();
    if (g_pSwapChain) { g_pSwapChain->Release(); g_pSwapChain = nullptr; }
    if (g_pd3dDeviceContext) { g_pd3dDeviceContext->Release(); g_pd3dDeviceContext = nullptr; }
    if (g_pd3dDevice) { g_pd3dDevice->Release(); g_pd3dDevice = nullptr; }
}

LRESULT WINAPI WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (ImGui_ImplWin32_WndProcHandler(hWnd, msg, wParam, lParam)) return true;
    switch (msg) {
        case WM_SIZE:
            if (wParam != SIZE_MINIMIZED) {
                g_resizeW = LOWORD(lParam);
                g_resizeH = HIWORD(lParam);
            }
            return 0;
        case WM_SYSCOMMAND:
            if ((wParam & 0xfff0) == SC_KEYMENU) return 0;
            break;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

void ApplyImGuiTheme() {
    ImGuiStyle& s = ImGui::GetStyle();
    s.WindowPadding     = ImVec2(14, 12);
    s.FramePadding      = ImVec2(8, 5);
    s.CellPadding       = ImVec2(8, 4);
    s.ItemSpacing       = ImVec2(8, 7);
    s.ItemInnerSpacing  = ImVec2(6, 4);
    s.ScrollbarSize     = 10.0f;
    s.GrabMinSize       = 8.0f;

    s.WindowBorderSize  = 0.0f;
    s.ChildBorderSize   = 1.0f;
    s.PopupBorderSize   = 1.0f;
    s.FrameBorderSize   = 1.0f;
    s.TabBorderSize     = 0.0f;

    s.WindowRounding    = 0.0f;
    s.ChildRounding     = 3.0f;
    s.FrameRounding     = 2.0f;
    s.PopupRounding     = 3.0f;
    s.ScrollbarRounding = 2.0f;
    s.GrabRounding      = 2.0f;
    s.TabRounding       = 2.0f;

    ImVec4* c = s.Colors;
    c[ImGuiCol_Text]                 = ImVec4(0.91f, 0.92f, 0.94f, 1.00f);
    c[ImGuiCol_TextDisabled]         = ImVec4(0.50f, 0.52f, 0.56f, 1.00f);
    c[ImGuiCol_WindowBg]             = ImVec4(0.07f, 0.07f, 0.08f, 1.00f);
    c[ImGuiCol_ChildBg]              = ImVec4(0.10f, 0.10f, 0.12f, 1.00f);
    c[ImGuiCol_PopupBg]              = ImVec4(0.11f, 0.11f, 0.13f, 1.00f);
    c[ImGuiCol_Border]               = ImVec4(0.19f, 0.19f, 0.23f, 1.00f);
    c[ImGuiCol_BorderShadow]         = ImVec4(0.00f, 0.00f, 0.00f, 0.00f);
    c[ImGuiCol_FrameBg]              = ImVec4(0.13f, 0.13f, 0.16f, 1.00f);
    c[ImGuiCol_FrameBgHovered]       = ImVec4(0.17f, 0.18f, 0.21f, 1.00f);
    c[ImGuiCol_FrameBgActive]        = ImVec4(0.20f, 0.21f, 0.26f, 1.00f);
    c[ImGuiCol_TitleBg]              = ImVec4(0.07f, 0.07f, 0.08f, 1.00f);
    c[ImGuiCol_TitleBgActive]        = ImVec4(0.09f, 0.09f, 0.11f, 1.00f);
    c[ImGuiCol_MenuBarBg]            = ImVec4(0.09f, 0.09f, 0.11f, 1.00f);
    c[ImGuiCol_ScrollbarBg]          = ImVec4(0.08f, 0.08f, 0.09f, 1.00f);
    c[ImGuiCol_ScrollbarGrab]        = ImVec4(0.24f, 0.25f, 0.30f, 1.00f);
    c[ImGuiCol_ScrollbarGrabHovered] = ImVec4(0.32f, 0.34f, 0.40f, 1.00f);
    c[ImGuiCol_ScrollbarGrabActive]  = ImVec4(0.40f, 0.43f, 0.52f, 1.00f);
    c[ImGuiCol_CheckMark]            = ImVec4(0.38f, 0.44f, 0.96f, 1.00f);
    c[ImGuiCol_Button]               = ImVec4(0.16f, 0.17f, 0.21f, 1.00f);
    c[ImGuiCol_ButtonHovered]        = ImVec4(0.22f, 0.23f, 0.29f, 1.00f);
    c[ImGuiCol_ButtonActive]         = ImVec4(0.27f, 0.29f, 0.36f, 1.00f);
    c[ImGuiCol_Header]               = ImVec4(0.16f, 0.17f, 0.22f, 1.00f);
    c[ImGuiCol_HeaderHovered]        = ImVec4(0.22f, 0.24f, 0.31f, 1.00f);
    c[ImGuiCol_HeaderActive]         = ImVec4(0.27f, 0.30f, 0.40f, 1.00f);
    c[ImGuiCol_Separator]            = ImVec4(0.19f, 0.19f, 0.23f, 1.00f);
    c[ImGuiCol_Tab]                  = ImVec4(0.11f, 0.11f, 0.14f, 1.00f);
    c[ImGuiCol_TabHovered]           = ImVec4(0.24f, 0.27f, 0.48f, 1.00f);
    c[ImGuiCol_TabSelected]          = ImVec4(0.35f, 0.40f, 0.95f, 0.85f);
    c[ImGuiCol_TableHeaderBg]        = ImVec4(0.13f, 0.13f, 0.16f, 1.00f);
    c[ImGuiCol_TableBorderStrong]    = ImVec4(0.20f, 0.20f, 0.25f, 1.00f);
    c[ImGuiCol_TableBorderLight]     = ImVec4(0.15f, 0.15f, 0.18f, 1.00f);
    c[ImGuiCol_TableRowBg]           = ImVec4(0.00f, 0.00f, 0.00f, 0.00f);
    c[ImGuiCol_TableRowBgAlt]        = ImVec4(1.00f, 1.00f, 1.00f, 0.02f);
}

std::string browse_exe(HWND owner) {
    char buf[MAX_PATH] = {};
    OPENFILENAMEA ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = "Discord Phoenix (DiscordDevelopment.exe)\0DiscordDevelopment.exe\0Executables (*.exe)\0*.exe\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = buf;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrTitle = "Select DiscordDevelopment.exe";
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (GetOpenFileNameA(&ofn)) return buf;
    return "";
}

int main(int argc, char** argv) {
    // CLI self-test mode: phoenix_patcher.exe --scan-only <exe>
    if (argc >= 3 && std::strcmp(argv[1], "--scan-only") == 0) {
        ScanResult sr;
        std::string err;
        bool ok = scan_binary(argv[2], sr, [](const std::string& m) { std::printf("%s\n", m.c_str()); }, err);
        if (!ok) { std::fprintf(stderr, "SCAN_ERR: %s\n", err.c_str()); return 1; }
        std::printf("SCAN_OK\n");
        return 0;
    }

    char self_path[MAX_PATH] = {};
    GetModuleFileNameA(nullptr, self_path, MAX_PATH);
    fs::path repo_root = fs::path(self_path).parent_path().parent_path();

    WNDCLASSEXW wc{sizeof(wc), CS_CLASSDC, WndProc, 0, 0, GetModuleHandleW(nullptr), nullptr, nullptr, nullptr, nullptr, L"PhoenixImGuiPatcher", nullptr};
    RegisterClassExW(&wc);
    HWND hwnd = CreateWindowExW(
        0, wc.lpszClassName, L"Discord Phoenix Patcher [ImGui DX11]",
        WS_OVERLAPPEDWINDOW, 160, 120, 680, 520,
        nullptr, nullptr, wc.hInstance, nullptr);

    // Enable Windows 11 native dark titlebar
    BOOL dark = TRUE;
    DwmSetWindowAttribute(hwnd, 20, &dark, sizeof(dark));

    if (!CreateDeviceD3D(hwnd)) {
        CleanupDeviceD3D();
        UnregisterClassW(wc.lpszClassName, wc.hInstance);
        return 1;
    }

    ShowWindow(hwnd, SW_SHOWDEFAULT);
    UpdateWindow(hwnd);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr;

    ImFont* font_ui = io.Fonts->AddFontFromFileTTF("C:\\Windows\\Fonts\\segoeui.ttf", 16.5f);
    ImFont* font_mono = io.Fonts->AddFontFromFileTTF("C:\\Windows\\Fonts\\consola.ttf", 13.5f);
    if (!font_ui) font_ui = io.Fonts->AddFontDefault();
    if (!font_mono) font_mono = font_ui;

    ApplyImGuiTheme();
    ImGui_ImplWin32_Init(hwnd);
    ImGui_ImplDX11_Init(g_pd3dDevice, g_pd3dDeviceContext);

    // App state
    char exe_buf[512] = {};
    bool opt_unlimited = true;
    bool opt_reorder = true;
    bool opt_backup = true;

    std::mutex mtx;
    std::vector<std::string> logs = {"Ready. Select DiscordDevelopment.exe to scan offsets dynamically."};
    ScanResult scan_res;
    std::atomic<bool> busy{false};
    std::string status_text = "Idle";
    ImVec4 status_col = ImVec4(0.55f, 0.58f, 0.64f, 1.0f);

    auto push_log = [&](const std::string& s) {
        std::lock_guard<std::mutex> lk(mtx);
        logs.push_back(s);
    };

    auto start_scan = [&](const std::string& path_str) {
        if (busy.load() || path_str.empty()) return;
        busy.store(true);
        {
            std::lock_guard<std::mutex> lk(mtx);
            status_text = "Scanning...";
            status_col = ImVec4(0.94f, 0.70f, 0.20f, 1.0f);
            logs.push_back("--- Dynamic Scan ---");
        }
        std::thread([&, path_str]() {
            ScanResult sr;
            std::string err;
            bool ok = scan_binary(path_str, sr, push_log, err);
            std::lock_guard<std::mutex> lk(mtx);
            if (ok) {
                scan_res = sr;
                status_text = "Scan OK (10/10 resolved)";
                status_col = ImVec4(0.24f, 0.80f, 0.48f, 1.0f);
            } else {
                scan_res.valid = false;
                logs.push_back("[ERROR] " + err);
                status_text = "Scan Failed";
                status_col = ImVec4(0.94f, 0.32f, 0.34f, 1.0f);
            }
            busy.store(false);
        }).detach();
    };

    bool running = true;
    while (running) {
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
            if (msg.message == WM_QUIT) running = false;
        }
        if (!running) break;

        if (g_resizeW != 0 && g_resizeH != 0) {
            CleanupRenderTarget();
            g_pSwapChain->ResizeBuffers(0, g_resizeW, g_resizeH, DXGI_FORMAT_UNKNOWN, 0);
            g_resizeW = g_resizeH = 0;
            CreateRenderTarget();
        }

        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();

        ImGui::SetNextWindowPos(ImVec2(0, 0));
        ImGui::SetNextWindowSize(io.DisplaySize);
        ImGui::Begin("##Main", nullptr,
            ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize |
            ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoCollapse | ImGuiWindowFlags_NoBringToFrontOnFocus);

        // Top bar
        ImGui::TextUnformatted("DISCORD PHOENIX PATCHER");
        ImGui::SameLine();
        ImGui::TextDisabled("|  Rust / GPUI  |  Dynamic Scanner");
        {
            std::lock_guard<std::mutex> lk(mtx);
            float w = ImGui::CalcTextSize(status_text.c_str()).x;
            ImGui::SameLine(ImGui::GetContentRegionAvail().x + ImGui::GetCursorPosX() - w);
            ImGui::TextColored(status_col, "%s", status_text.c_str());
        }
        ImGui::Separator();

        if (ImGui::BeginTabBar("##Tabs")) {
            // --- TAB 1: PATCHER ---
            if (ImGui::BeginTabItem("Patcher")) {
                ImGui::Spacing();
                ImGui::TextDisabled("TARGET EXECUTABLE");
                ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x - 165.0f);
                ImGui::InputTextWithHint("##exe", "Select DiscordDevelopment.exe...", exe_buf, sizeof(exe_buf));
                ImGui::SameLine();
                ImGui::BeginDisabled(busy.load());
                if (ImGui::Button("Browse...", ImVec2(82, 0))) {
                    std::string p = browse_exe(hwnd);
                    if (!p.empty()) {
                        std::strncpy(exe_buf, p.c_str(), sizeof(exe_buf) - 1);
                        start_scan(p);
                    }
                }
                ImGui::SameLine();
                if (ImGui::Button("Scan", ImVec2(72, 0))) {
                    start_scan(exe_buf);
                }
                ImGui::EndDisabled();

                ImGui::Spacing();
                ImGui::BeginChild("##Opts", ImVec2(0, 108), ImGuiChildFlags_Borders);
                ImGui::TextDisabled("PATCH OPTIONS");
                ImGui::Checkbox("Unlimited Accounts (> 5 accounts: UI cap + accounts.json persistence)", &opt_unlimited);
                ImGui::Checkbox("Account Reorder (60 FPS drag & drop overlay, compiled from src/)", &opt_reorder);
                ImGui::Checkbox("Create backup (DiscordDevelopment.exe.bak)", &opt_backup);
                ImGui::EndChild();

                ImGui::Spacing();
                ImGui::BeginDisabled(busy.load() || exe_buf[0] == '\0');
                ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.35f, 0.40f, 0.95f, 1.0f));
                ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.42f, 0.47f, 0.98f, 1.0f));
                ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(0.28f, 0.32f, 0.80f, 1.0f));
                if (ImGui::Button("Apply Patches", ImVec2(140, 30))) {
                    std::string path_str = exe_buf;
                    bool u = opt_unlimited, r = opt_reorder, b = opt_backup;
                    busy.store(true);
                    {
                        std::lock_guard<std::mutex> lk(mtx);
                        status_text = "Patching...";
                        status_col = ImVec4(0.94f, 0.70f, 0.20f, 1.0f);
                        logs.push_back("--- Applying Patches ---");
                    }
                    std::thread([&, path_str, u, r, b]() {
                        ScanResult sr;
                        std::string err;
                        bool ok = scan_binary(path_str, sr, push_log, err);
                        if (ok) {
                            ok = apply_patches(path_str, repo_root, sr, u, r, b, push_log, err);
                        }
                        if (ok) {
                            // Re-scan to refresh status table
                            scan_binary(path_str, sr, [](const std::string&){}, err);
                        }
                        std::lock_guard<std::mutex> lk(mtx);
                        if (ok) {
                            scan_res = sr;
                            status_text = "Patched OK";
                            status_col = ImVec4(0.24f, 0.80f, 0.48f, 1.0f);
                        } else {
                            logs.push_back("[ERROR] " + err);
                            status_text = "Patch Failed";
                            status_col = ImVec4(0.94f, 0.32f, 0.34f, 1.0f);
                        }
                        busy.store(false);
                    }).detach();
                }
                ImGui::PopStyleColor(3);

                ImGui::SameLine();
                if (ImGui::Button("Restore Backup", ImVec2(130, 30))) {
                    fs::path exe = exe_buf;
                    fs::path bak = exe; bak += ".bak";
                    if (!fs::is_regular_file(bak)) {
                        push_log("[ERROR] Backup not found: " + bak.string());
                    } else {
                        std::error_code ec;
                        fs::copy_file(bak, exe, fs::copy_options::overwrite_existing, ec);
                        if (ec) {
                            push_log("[ERROR] Restore failed (close Discord first): " + ec.message());
                        } else {
                            fs::remove(exe.parent_path() / "vers1on.dll", ec);
                            fs::remove(exe.parent_path() / "phoenix_hooks.ini", ec);
                            push_log("[OK] Restored original DiscordDevelopment.exe from backup.");
                            start_scan(exe_buf);
                        }
                    }
                }
                ImGui::SameLine();
                if (ImGui::Button("Clear Log", ImVec2(85, 30))) {
                    std::lock_guard<std::mutex> lk(mtx);
                    logs.clear();
                }
                ImGui::EndDisabled();

                ImGui::Spacing();
                ImGui::BeginChild("##Console", ImVec2(0, 0), ImGuiChildFlags_Borders);
                ImGui::PushFont(font_mono);
                {
                    std::lock_guard<std::mutex> lk(mtx);
                    for (const auto& line : logs) {
                        ImVec4 col = ImVec4(0.68f, 0.71f, 0.76f, 1.0f);
                        if (line.rfind("[OK]", 0) == 0 || line.rfind("[DONE]", 0) == 0) col = ImVec4(0.28f, 0.84f, 0.52f, 1.0f);
                        else if (line.rfind("[+]", 0) == 0) col = ImVec4(0.54f, 0.62f, 1.00f, 1.0f);
                        else if (line.rfind("[ERROR]", 0) == 0) col = ImVec4(0.96f, 0.36f, 0.38f, 1.0f);
                        ImGui::TextColored(col, "%s", line.c_str());
                    }
                }
                if (ImGui::GetScrollY() >= ImGui::GetScrollMaxY()) ImGui::SetScrollHereY(1.0f);
                ImGui::PopFont();
                ImGui::EndChild();

                ImGui::EndTabItem();
            }

            // --- TAB 2: RESOLVED OFFSETS TABLE ---
            if (ImGui::BeginTabItem("Offsets")) {
                ImGui::Spacing();
                std::lock_guard<std::mutex> lk(mtx);
                if (!scan_res.valid) {
                    ImGui::TextDisabled("No binary scanned yet. Select DiscordDevelopment.exe in the Patcher tab.");
                } else {
                    ImGui::PushFont(font_mono);
                    if (ImGui::BeginTable("##OffTable", 3, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingStretchProp)) {
                        ImGui::TableSetupColumn("Target", ImGuiTableColumnFlags_WidthStretch, 1.8f);
                        ImGui::TableSetupColumn("Resolved Address", ImGuiTableColumnFlags_WidthStretch, 1.1f);
                        ImGui::TableSetupColumn("State", ImGuiTableColumnFlags_WidthStretch, 0.8f);
                        ImGui::TableHeadersRow();

                        auto row = [](const char* name, uint64_t val, const char* st, ImVec4 col) {
                            ImGui::TableNextRow();
                            ImGui::TableNextColumn(); ImGui::TextUnformatted(name);
                            ImGui::TableNextColumn(); ImGui::Text("0x%llx", static_cast<unsigned long long>(val));
                            ImGui::TableNextColumn(); ImGui::TextColored(col, "%s", st);
                        };
                        ImVec4 g(0.28f, 0.84f, 0.52f, 1.0f), y(0.94f, 0.72f, 0.25f, 1.0f), b(0.54f, 0.62f, 1.0f, 1.0f);

                        row("check_can_add (file)",       scan_res.off_check_can_add,  scan_res.check_can_add_patched ? "PATCHED" : "READY", scan_res.check_can_add_patched ? g : y);
                        row("at_limit branch (file)",     scan_res.off_at_limit,       scan_res.at_limit_patched      ? "PATCHED" : "READY", scan_res.at_limit_patched ? g : y);
                        row("accounts.split_off(5)",      scan_res.off_split_off,      scan_res.split_off_patched     ? "PATCHED" : "READY", scan_res.split_off_patched ? g : y);
                        row("PE version.dll import",      scan_res.off_version_import, scan_res.version_import_patched? "PATCHED" : "READY", scan_res.version_import_patched ? g : y);
                        row("LoadConfig.DepLoadFlags",    scan_res.off_dep_flags,      scan_res.dep_flags_patched     ? "PATCHED" : "READY", scan_res.dep_flags_patched ? g : y);
                        row("RVA MultiAccounts::render",  scan_res.rva_render,         "HOOK", b);
                        row("RVA Div::px",                scan_res.rva_px,             "HOOK", b);
                        row("RVA account-card px ret",    scan_res.rva_px_card_ret,    "HOOK", b);
                        row("RVA Div::style_mut",         scan_res.rva_div_style,      "HOOK", b);
                        row("RVA ManageAccounts::drop",   scan_res.rva_modal_drop,     "HOOK", b);
                        ImGui::EndTable();
                    }
                    ImGui::PopFont();
                }
                ImGui::EndTabItem();
            }

            // --- TAB 3: ABOUT ---
            if (ImGui::BeginTabItem("About")) {
                ImGui::Spacing();
                ImGui::TextUnformatted("Discord Phoenix Patcher (Rust / GPUI)");
                ImGui::TextDisabled("Built with Dear ImGui v1.91.8 + DirectX 11");
                ImGui::Separator();
                ImGui::Spacing();
                ImGui::TextWrapped(
                    "This tool dynamically scans DiscordDevelopment.exe via PE headers, byte patterns, "
                    "and .rdata string xrefs — zero hardcoded build offsets.\n\n"
                    "- Removes the 5-account limit both in UI and accounts.json persistence.\n"
                    "- Compiles vers1on.dll directly from src/ and writes dynamic RVAs to phoenix_hooks.ini.\n"
                    "- Adds 60 FPS drag & drop account reordering inside Manage Accounts."
                );
                ImGui::EndTabItem();
            }

            ImGui::EndTabBar();
        }

        ImGui::End();

        ImGui::Render();
        const float clear[4] = {0.07f, 0.07f, 0.08f, 1.0f};
        g_pd3dDeviceContext->OMSetRenderTargets(1, &g_mainRenderTargetView, nullptr);
        g_pd3dDeviceContext->ClearRenderTargetView(g_mainRenderTargetView, clear);
        ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
        g_pSwapChain->Present(1, 0);
    }

    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();
    CleanupDeviceD3D();
    DestroyWindow(hwnd);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
    return 0;
}
