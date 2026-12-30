// Discord Phoenix 2.0.102043 - 60 FPS Fluid Account Reorder Drag & Drop (vers1on.dll)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlobj.h>
#include <cstdint>
#include <cstring>
#include <cmath>
#include <cstdio>
#include <vector>
#include <string>
#include <algorithm>
#include <fstream>
#include <atomic>

namespace {

// Default RVAs (Discord Phoenix 2.0.102043 win-x64); overridden dynamically by phoenix_hooks.ini written by patcher
uintptr_t g_rva_render      = 0x0870703B;
uintptr_t g_rva_px          = 0x087925D6;
uintptr_t g_rva_px_card_ret = 0x0870856C;
uintptr_t g_rva_div_style   = 0x08810D20;
uintptr_t g_rva_modal_drop  = 0x00AAA160;
size_t    g_len_render      = 19;
size_t    g_len_px          = 14;
size_t    g_len_drop        = 18;

// Rust Vec<Account> layout at MultiAccountsList + 0x48: { cap: +0x48, ptr: +0x50, len: +0x58 }
constexpr size_t ACCOUNT_STRIDE          = 0x68;
constexpr size_t ACCOUNT_ID_OFFSET       = 0x60;
constexpr size_t LIST_VEC_PTR_OFF        = 0x50;
constexpr size_t LIST_VEC_LEN_OFF        = 0x58;

constexpr UINT WM_OVERLAY_SHOW           = WM_APP + 1;
constexpr UINT WM_OVERLAY_HIDE           = WM_APP + 2;
constexpr UINT_PTR TIMER_SYNC            = 1;
constexpr UINT_PTR TIMER_ANIM            = 2;

using FnRender   = void* (*)(void* self, void* cx);
using FnPx       = void* (*)(void* div_ptr, float left_px);
using FnDivStyle = uint8_t* (*)(void** div_slot);
using FnDrop     = void (*)(void* self);

uintptr_t  g_exe_base     = 0;
FnRender   g_orig_render  = nullptr;
FnPx       g_orig_px      = nullptr;
FnDivStyle g_fn_div_style = nullptr;
FnDrop     g_orig_drop    = nullptr;

CRITICAL_SECTION g_cs;
std::atomic<bool> g_modal_open{false};

size_t g_account_count  = 0;
float  g_ui_scale       = 1.0f;
bool   g_has_notice     = false;

// Pending final move queued by overlay thread, executed safely on GPUI's main thread
int    g_pending_src    = -1;
int    g_pending_dst    = -1;
bool   g_pending_save   = false;

HWND   g_discord_hwnd   = nullptr;
HWND   g_overlay_hwnd   = nullptr;
std::atomic<bool> g_overlay_started{false};

std::vector<uint64_t> g_saved_order;
bool g_saved_order_loaded = false;

// --- Overlay & 60 FPS Animation State (overlay thread only) ---
enum class AnimMode {
    Idle,       // Slim 28px strip with ⋮⋮ handles only
    Dragging,   // Full list overlay, 60 FPS fluid floating card + sliding rows
    Snapping,   // 100ms smooth snap-back into final slot
    Settling    // 45ms hold while GPUI repaints underneath (zero flicker)
};

AnimMode g_mode        = AnimMode::Idle;
int      g_hover_row   = -1;

// Geometry (screen pixels)
int   g_list_x         = 0;
int   g_list_y         = 0;
int   g_list_w         = 432;
int   g_list_h         = 390;
int   g_row_h          = 65;
int   g_handle_x_off   = 400; // relative to g_list_x
int   g_handle_w       = 28;
int   g_cur_count      = 0;
float g_cur_scale      = 1.0f;

// Captured row textures (BGRA, opaque) for the current drag session
std::vector<std::vector<uint32_t>> g_row_tex;
uint8_t g_card_bg_r = 43, g_card_bg_g = 45, g_card_bg_b = 49;

// Fluid drag physics
std::vector<int>   g_order;     // g_order[slot] = orig_row
std::vector<float> g_anim_y;    // g_anim_y[orig_row] = current animated Y
int      g_drag_orig_row   = -1;
int      g_drag_init_slot  = -1;
int      g_drag_slot       = -1;
float    g_drag_y          = 0.0f;
float    g_grab_offset_y   = 0.0f;
uint64_t g_last_anim_tick  = 0;
uint64_t g_settle_end_tick = 0;

// --- Minimal x64 inline hook ---
bool install_hook(uintptr_t target_addr, size_t prologue_len, const uint8_t* expected, size_t expected_len, void* detour, void** orig_out) {
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQuery(reinterpret_cast<void*>(target_addr), &mbi, sizeof(mbi)) ||
        mbi.State != MEM_COMMIT ||
        (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD))) {
        return false;
    }
    uint8_t* target = reinterpret_cast<uint8_t*>(target_addr);
    if (std::memcmp(target, expected, expected_len) != 0) {
        return false;
    }
    uint8_t* tramp = reinterpret_cast<uint8_t*>(
        VirtualAlloc(nullptr, prologue_len + 14, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    if (!tramp) return false;

    std::memcpy(tramp, target, prologue_len);
    uint8_t* jmp_back = tramp + prologue_len;
    jmp_back[0] = 0xFF;
    jmp_back[1] = 0x25;
    *reinterpret_cast<uint32_t*>(jmp_back + 2) = 0;
    *reinterpret_cast<uint64_t*>(jmp_back + 6) = target_addr + prologue_len;

    DWORD old_prot = 0;
    if (!VirtualProtect(target, prologue_len, PAGE_EXECUTE_READWRITE, &old_prot)) {
        VirtualFree(tramp, 0, MEM_RELEASE);
        return false;
    }
    target[0] = 0xFF;
    target[1] = 0x25;
    *reinterpret_cast<uint32_t*>(target + 2) = 0;
    *reinterpret_cast<uint64_t*>(target + 6) = reinterpret_cast<uint64_t>(detour);
    for (size_t i = 14; i < prologue_len; ++i) {
        target[i] = 0x90;
    }
    VirtualProtect(target, prologue_len, old_prot, &old_prot);
    FlushInstructionCache(GetCurrentProcess(), target, prologue_len);

    *orig_out = tramp;
    return true;
}

// --- Persistence: %APPDATA%\DiscordPhoenix\account_order.json & accounts.json ---
std::wstring get_phoenix_dir() {
    wchar_t path[MAX_PATH] = {};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_APPDATA, nullptr, 0, path))) {
        return std::wstring(path) + L"\\DiscordPhoenix";
    }
    return L"";
}

void load_saved_order_locked() {
    if (g_saved_order_loaded) return;
    g_saved_order_loaded = true;
    std::wstring dir = get_phoenix_dir();
    if (dir.empty()) return;
    std::wstring order_path = dir + L"\\account_order.json";
    std::ifstream ifs(order_path.c_str());
    if (!ifs) return;
    std::string content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    g_saved_order.clear();
    size_t i = 0;
    while (i < content.size()) {
        if (content[i] >= '0' && content[i] <= '9') {
            uint64_t val = 0;
            while (i < content.size() && content[i] >= '0' && content[i] <= '9') {
                val = val * 10 + (content[i] - '0');
                ++i;
            }
            if (val > 0) g_saved_order.push_back(val);
        } else {
            ++i;
        }
    }
}

void save_order_to_disk(const std::vector<uint64_t>& ids) {
    if (ids.empty()) return;
    std::wstring dir = get_phoenix_dir();
    if (dir.empty()) return;

    {
        std::wstring order_path = dir + L"\\account_order.json";
        std::ofstream ofs(order_path.c_str(), std::ios::trunc);
        if (ofs) {
            ofs << "[\n";
            for (size_t i = 0; i < ids.size(); ++i) {
                ofs << "  \"" << ids[i] << "\"" << (i + 1 < ids.size() ? "," : "") << "\n";
            }
            ofs << "]\n";
        }
    }

    std::wstring acc_path = dir + L"\\accounts.json";
    std::ifstream ifs(acc_path.c_str(), std::ios::binary);
    if (!ifs) return;
    std::string json((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    ifs.close();

    struct JsonObj {
        std::string raw;
        uint64_t id = 0;
    };
    std::vector<JsonObj> objs;
    size_t n = json.size();
    size_t pos = json.find('[');
    if (pos == std::string::npos) return;
    ++pos;

    while (pos < n) {
        while (pos < n && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n' || json[pos] == ',')) ++pos;
        if (pos >= n || json[pos] == ']') break;
        if (json[pos] != '{') return;
        size_t start = pos;
        int depth = 0;
        bool in_str = false;
        while (pos < n) {
            char c = json[pos];
            if (in_str) {
                if (c == '\\' && pos + 1 < n) { pos += 2; continue; }
                if (c == '"') in_str = false;
            } else {
                if (c == '"') in_str = true;
                else if (c == '{') ++depth;
                else if (c == '}') {
                    --depth;
                    if (depth == 0) { ++pos; break; }
                }
            }
            ++pos;
        }
        if (depth != 0) return;
        std::string obj_str = json.substr(start, pos - start);
        uint64_t id_val = 0;
        size_t id_pos = obj_str.find("\"id\"");
        if (id_pos != std::string::npos) {
            size_t colon = obj_str.find(':', id_pos + 4);
            if (colon != std::string::npos) {
                size_t p2 = colon + 1;
                while (p2 < obj_str.size() && (obj_str[p2] == ' ' || obj_str[p2] == '"')) ++p2;
                while (p2 < obj_str.size() && obj_str[p2] >= '0' && obj_str[p2] <= '9') {
                    id_val = id_val * 10 + (obj_str[p2] - '0');
                    ++p2;
                }
            }
        }
        objs.push_back({std::move(obj_str), id_val});
    }

    if (objs.size() < 2) return;

    auto rank_of = [&](uint64_t id) -> size_t {
        for (size_t k = 0; k < ids.size(); ++k) {
            if (ids[k] == id) return k;
        }
        return ids.size() + 1000;
    };
    std::stable_sort(objs.begin(), objs.end(), [&](const JsonObj& a, const JsonObj& b) {
        return rank_of(a.id) < rank_of(b.id);
    });

    std::ofstream ofs(acc_path.c_str(), std::ios::binary | std::ios::trunc);
    if (ofs) {
        ofs << "[\n";
        for (size_t i = 0; i < objs.size(); ++i) {
            ofs << "  " << objs[i].raw << (i + 1 < objs.size() ? ",\n" : "\n");
        }
        ofs << "]\n";
    }
}

void apply_saved_order_to_vec_locked(uint8_t* vec_ptr, size_t vec_len) {
    if (!vec_ptr || reinterpret_cast<uintptr_t>(vec_ptr) < 0x10000 || vec_len < 2 || vec_len > 128) return;
    if (g_saved_order.empty()) return;

    auto rank_of = [&](uint64_t id) -> size_t {
        for (size_t k = 0; k < g_saved_order.size(); ++k) {
            if (g_saved_order[k] == id) return k;
        }
        return g_saved_order.size() + 1000;
    };

    bool sorted = true;
    for (size_t i = 0; i + 1 < vec_len; ++i) {
        uint64_t id_a = *reinterpret_cast<uint64_t*>(vec_ptr + i * ACCOUNT_STRIDE + ACCOUNT_ID_OFFSET);
        uint64_t id_b = *reinterpret_cast<uint64_t*>(vec_ptr + (i + 1) * ACCOUNT_STRIDE + ACCOUNT_ID_OFFSET);
        if (rank_of(id_a) > rank_of(id_b)) { sorted = false; break; }
    }
    if (sorted) return;

    uint8_t tmp[ACCOUNT_STRIDE];
    for (size_t i = 1; i < vec_len; ++i) {
        uint64_t id_i = *reinterpret_cast<uint64_t*>(vec_ptr + i * ACCOUNT_STRIDE + ACCOUNT_ID_OFFSET);
        size_t r_i = rank_of(id_i);
        size_t j = i;
        std::memcpy(tmp, vec_ptr + i * ACCOUNT_STRIDE, ACCOUNT_STRIDE);
        while (j > 0) {
            uint64_t id_prev = *reinterpret_cast<uint64_t*>(vec_ptr + (j - 1) * ACCOUNT_STRIDE + ACCOUNT_ID_OFFSET);
            if (rank_of(id_prev) <= r_i) break;
            std::memcpy(vec_ptr + j * ACCOUNT_STRIDE, vec_ptr + (j - 1) * ACCOUNT_STRIDE, ACCOUNT_STRIDE);
            --j;
        }
        if (j != i) {
            std::memcpy(vec_ptr + j * ACCOUNT_STRIDE, tmp, ACCOUNT_STRIDE);
        }
    }
}

void wake_discord_redraw() {
    if (g_discord_hwnd && IsWindow(g_discord_hwnd)) {
        RECT cr{};
        GetClientRect(g_discord_hwnd, &cr);
        int cw = cr.right - cr.left;
        int ch = cr.bottom - cr.top;
        static int toggle = 0;
        toggle ^= 1;
        int mx = toggle ? (cw / 2 + 100) : (cw / 2 - 200);
        int my = toggle ? (ch / 2) : (ch / 2 - 100);
        PostMessageW(g_discord_hwnd, WM_MOUSEMOVE, 0, MAKELPARAM(mx, my));
        InvalidateRect(g_discord_hwnd, nullptr, FALSE);
    }
}

void commit_final_reorder(int src, int dst) {
    if (src == dst || src < 0 || dst < 0) return;
    EnterCriticalSection(&g_cs);
    g_pending_src = src;
    g_pending_dst = dst;
    g_pending_save = true;
    LeaveCriticalSection(&g_cs);
    wake_discord_redraw();
}

// --- Window discovery ---
BOOL CALLBACK enum_windows_cb(HWND hwnd, LPARAM lparam) {
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != GetCurrentProcessId()) return TRUE;
    if (hwnd == g_overlay_hwnd) return TRUE;
    if (!IsWindowVisible(hwnd)) return TRUE;
    wchar_t cls[64] = {};
    GetClassNameW(hwnd, cls, 64);
    if (std::wcscmp(cls, L"Zed::Window") != 0) return TRUE;
    *reinterpret_cast<HWND*>(lparam) = hwnd;
    return FALSE;
}

HWND find_discord_hwnd() {
    if (g_discord_hwnd && IsWindow(g_discord_hwnd) && IsWindowVisible(g_discord_hwnd)) {
        return g_discord_hwnd;
    }
    HWND found = nullptr;
    EnumWindows(enum_windows_cb, reinterpret_cast<LPARAM>(&found));
    g_discord_hwnd = found;
    return found;
}

float get_dpi_scale(HWND hwnd) {
    using FnGetDpiForWindow = UINT (WINAPI*)(HWND);
    static FnGetDpiForWindow fn = reinterpret_cast<FnGetDpiForWindow>(
        GetProcAddress(GetModuleHandleW(L"user32.dll"), "GetDpiForWindow"));
    if (fn && hwnd) {
        UINT dpi = fn(hwnd);
        if (dpi >= 96 && dpi <= 384) return static_cast<float>(dpi) / 96.0f;
    }
    return 1.0f;
}

// --- Premultiplied BGRA drawing helpers ---
inline void blend_pixel(uint32_t* buf, int w, int h, int x, int y, uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
    if (x < 0 || y < 0 || x >= w || y >= h || a == 0) return;
    uint32_t& dst = buf[y * w + x];
    uint8_t da = (dst >> 24) & 0xFF;
    uint8_t dr = (dst >> 16) & 0xFF;
    uint8_t dg = (dst >> 8)  & 0xFF;
    uint8_t db = (dst)       & 0xFF;

    uint32_t sr = (r * a + 127) / 255;
    uint32_t sg = (g * a + 127) / 255;
    uint32_t sb = (b * a + 127) / 255;
    uint32_t inv_a = 255 - a;

    uint8_t out_a = static_cast<uint8_t>(a + (da * inv_a + 127) / 255);
    uint8_t out_r = static_cast<uint8_t>(sr + (dr * inv_a + 127) / 255);
    uint8_t out_g = static_cast<uint8_t>(sg + (dg * inv_a + 127) / 255);
    uint8_t out_b = static_cast<uint8_t>(sb + (db * inv_a + 127) / 255);
    dst = (uint32_t(out_a) << 24) | (uint32_t(out_r) << 16) | (uint32_t(out_g) << 8) | uint32_t(out_b);
}

void draw_filled_circle_aa(uint32_t* buf, int w, int h, float cx, float cy, float radius, uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
    int x0 = std::max(0, static_cast<int>(std::floor(cx - radius - 1.0f)));
    int x1 = std::min(w - 1, static_cast<int>(std::ceil(cx + radius + 1.0f)));
    int y0 = std::max(0, static_cast<int>(std::floor(cy - radius - 1.0f)));
    int y1 = std::min(h - 1, static_cast<int>(std::ceil(cy + radius + 1.0f)));
    for (int y = y0; y <= y1; ++y) {
        for (int x = x0; x <= x1; ++x) {
            float dx = (x + 0.5f) - cx;
            float dy = (y + 0.5f) - cy;
            float dist = std::sqrt(dx * dx + dy * dy);
            float cov = std::clamp(radius + 0.5f - dist, 0.0f, 1.0f);
            if (cov > 0.0f) {
                blend_pixel(buf, w, h, x, y, r, g, b, static_cast<uint8_t>(a * cov));
            }
        }
    }
}

void draw_rounded_rect(uint32_t* buf, int w, int h, int rx, int ry, int rw, int rh, float rad, uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
    int x0 = std::max(0, rx);
    int y0 = std::max(0, ry);
    int x1 = std::min(w, rx + rw);
    int y1 = std::min(h, ry + rh);
    for (int y = y0; y < y1; ++y) {
        for (int x = x0; x < x1; ++x) {
            float px = (x + 0.5f) - rx;
            float py = (y + 0.5f) - ry;
            float dx = std::max(0.0f, std::max(rad - px, px - (rw - rad)));
            float dy = std::max(0.0f, std::max(rad - py, py - (rh - rad)));
            float dist = std::sqrt(dx * dx + dy * dy);
            float cov = std::clamp(rad + 0.5f - dist, 0.0f, 1.0f);
            if (cov > 0.0f) {
                blend_pixel(buf, w, h, x, y, r, g, b, static_cast<uint8_t>(a * cov));
            }
        }
    }
}

void draw_grip_handle(uint32_t* buf, int w, int h, float cx, float cy, float scale, bool active, bool draw_pill) {
    if (draw_pill) {
        uint8_t pill_a = active ? 32 : 1;
        int hw = static_cast<int>(std::round(26.0f * scale));
        int hh = static_cast<int>(std::round(28.0f * scale));
        draw_rounded_rect(buf, w, h,
                          static_cast<int>(cx) - hw / 2, static_cast<int>(cy) - hh / 2,
                          hw, hh, 6.0f * scale,
                          255, 255, 255, pill_a);
    }
    float dot_r  = 1.45f * scale;
    float col_dx = 2.6f * scale;
    float row_dy = 4.6f * scale;
    uint8_t cr = active ? 242 : 171;
    uint8_t cg = active ? 243 : 172;
    uint8_t cb = active ? 245 : 178;
    uint8_t ca = 255;
    for (int dr = -1; dr <= 1; ++dr) {
        draw_filled_circle_aa(buf, w, h, cx - col_dx, cy + dr * row_dy, dot_r, cr, cg, cb, ca);
        draw_filled_circle_aa(buf, w, h, cx + col_dx, cy + dr * row_dy, dot_r, cr, cg, cb, ca);
    }
}

bool update_geometry() {
    HWND main_hwnd = find_discord_hwnd();
    if (!main_hwnd || IsIconic(main_hwnd) || !IsWindowVisible(main_hwnd)) {
        return false;
    }
    if (g_mode == AnimMode::Idle) {
        HWND fg = GetForegroundWindow();
        if (fg != main_hwnd && fg != g_overlay_hwnd) return false;
    }

    size_t count = 0;
    float ui_scale = 1.0f;
    bool has_notice = false;
    EnterCriticalSection(&g_cs);
    count = g_account_count;
    ui_scale = (g_ui_scale >= 0.5f && g_ui_scale <= 3.0f) ? g_ui_scale : 1.0f;
    has_notice = g_has_notice;
    LeaveCriticalSection(&g_cs);

    if (count < 2) return false;

    float scale = ui_scale * get_dpi_scale(main_hwnd);
    RECT cr{};
    GetClientRect(main_hwnd, &cr);
    POINT origin{0, 0};
    ClientToScreen(main_hwnd, &origin);
    int cw = cr.right - cr.left;
    int ch = cr.bottom - cr.top;

    int modal_w  = static_cast<int>(std::round(480.0f * scale));
    int header_h = static_cast<int>(std::round((has_notice ? 162.0f : 100.0f) * scale));
    int row_h    = static_cast<int>(std::round(65.0f * scale));
    int footer_h = static_cast<int>(std::round(89.0f * scale));
    int list_h   = row_h * static_cast<int>(count);
    int modal_h  = header_h + list_h + footer_h;

    int modal_x   = origin.x + (cw - modal_w) / 2;
    int modal_y   = origin.y + (ch - modal_h) / 2;
    int pad_modal = static_cast<int>(std::round(24.0f * scale));

    g_cur_count    = static_cast<int>(count);
    g_cur_scale    = scale;
    g_list_x       = modal_x + pad_modal;
    g_list_y       = modal_y + header_h;
    g_list_w       = modal_w - 2 * pad_modal;
    g_list_h       = list_h;
    g_row_h        = row_h;
    g_handle_w     = static_cast<int>(std::round(24.0f * scale));
    // With account-card padding-right = 38px, '...' ends at card_right - 51px.
    // Place ⋮⋮ centered at card_right - 28px (~19px clean gap after '...', ~25px grey margin on right).
    g_handle_x_off = g_list_w - static_cast<int>(std::round(40.0f * scale));
    return true;
}

// Capture crisp bitmap of each account row directly from DWM screen DC
bool capture_row_snapshots() {
    if (g_cur_count < 2 || g_list_w <= 0 || g_list_h <= 0 || g_row_h <= 0) return false;

    // Temporarily hide overlay so we capture pure Discord rows without hover pill
    ShowWindow(g_overlay_hwnd, SW_HIDE);

    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = g_list_w;
    bmi.bmiHeader.biHeight = -g_list_h;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    HDC screen_dc = GetDC(nullptr);
    HDC mem_dc = CreateCompatibleDC(screen_dc);
    void* bits = nullptr;
    HBITMAP bmp = CreateDIBSection(mem_dc, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
    HGDIOBJ old_bmp = SelectObject(mem_dc, bmp);

    BOOL ok = BitBlt(mem_dc, 0, 0, g_list_w, g_list_h, screen_dc, g_list_x, g_list_y, SRCCOPY);

    uint32_t* src = reinterpret_cast<uint32_t*>(bits);
    if (ok && src) {
        // Sample clean inner card background color (away from rounded corners)
        int sy_s = std::min(12, g_row_h - 1);
        int sx_s = std::min(12, g_list_w - 1);
        uint32_t sample = src[sy_s * g_list_w + sx_s];
        g_card_bg_r = (sample >> 16) & 0xFF;
        g_card_bg_g = (sample >> 8)  & 0xFF;
        g_card_bg_b = (sample)       & 0xFF;
        uint32_t card_bg_px = 0xFF000000u | (uint32_t(g_card_bg_r) << 16) | (uint32_t(g_card_bg_g) << 8) | uint32_t(g_card_bg_b);

        float corner_r = 9.0f * g_cur_scale;
        int cr_i = static_cast<int>(std::ceil(corner_r));

        g_row_tex.assign(static_cast<size_t>(g_cur_count), std::vector<uint32_t>(static_cast<size_t>(g_list_w) * g_row_h));
        for (int r = 0; r < g_cur_count; ++r) {
            uint32_t* dst = g_row_tex[r].data();
            for (int y = 0; y < g_row_h; ++y) {
                int sy = r * g_row_h + y;
                const uint32_t* srow = src + sy * g_list_w;
                uint32_t* drow = dst + y * g_list_w;
                for (int x = 0; x < g_list_w; ++x) {
                    // Clean baked-in outer rounded corners on row 0 / row N-1 so they look clean in any slot
                    bool clean_corner = false;
                    if (r == 0 && y < cr_i && (x < cr_i || x >= g_list_w - cr_i)) {
                        float dx = (x < cr_i) ? (corner_r - (x + 0.5f)) : ((x + 0.5f) - (g_list_w - corner_r));
                        float dy = corner_r - (y + 0.5f);
                        if (dx > 0 && dy > 0 && (dx * dx + dy * dy) >= (corner_r - 1.5f) * (corner_r - 1.5f)) clean_corner = true;
                    } else if (r == g_cur_count - 1 && y >= g_row_h - cr_i && (x < cr_i || x >= g_list_w - cr_i)) {
                        float dx = (x < cr_i) ? (corner_r - (x + 0.5f)) : ((x + 0.5f) - (g_list_w - corner_r));
                        float dy = (y + 0.5f) - (g_row_h - corner_r);
                        if (dx > 0 && dy > 0 && (dx * dx + dy * dy) >= (corner_r - 1.5f) * (corner_r - 1.5f)) clean_corner = true;
                    }
                    drow[x] = clean_corner ? card_bg_px : ((srow[x] & 0x00FFFFFFu) | 0xFF000000u);
                }
            }
        }
    }

    SelectObject(mem_dc, old_bmp);
    DeleteObject(bmp);
    DeleteDC(mem_dc);
    ReleaseDC(nullptr, screen_dc);
    return ok != FALSE;
}

void blit_row_card(uint32_t* canvas, int cw, int ch, int dy, const uint32_t* row_px, int rw, int rh, bool lifted) {
    // Soft rounded corners clipping + optional slight brightness lift for floating card
    int pad_x = lifted ? 2 : 0;
    int lift = lifted ? 9 : 0;
    for (int y = 0; y < rh; ++y) {
        int ty = dy + y;
        if (ty < 0 || ty >= ch) continue;
        // Skip bottom 1px separator on floating card so it looks like a clean standalone card
        if (lifted && y >= rh - 1) continue;
        for (int x = pad_x; x < rw - pad_x; ++x) {
            if (x < 0 || x >= cw) continue;
            // Round corners on lifted card (radius 6px)
            if (lifted) {
                bool corner = false;
                if ((x < pad_x + 3 && y < 3) || (x >= rw - pad_x - 3 && y < 3) ||
                    (x < pad_x + 3 && y >= rh - 4) || (x >= rw - pad_x - 3 && y >= rh - 4)) {
                    int cx = (x < rw / 2) ? (pad_x + 3) : (rw - pad_x - 4);
                    int cy = (y < rh / 2) ? 3 : (rh - 5);
                    int d2 = (x - cx) * (x - cx) + (y - cy) * (y - cy);
                    if (d2 > 11) corner = true;
                }
                if (corner) continue;
            }
            uint32_t p = row_px[y * rw + x];
            if (lift > 0) {
                int r = std::min(255, int((p >> 16) & 0xFF) + lift);
                int g = std::min(255, int((p >> 8)  & 0xFF) + lift);
                int b = std::min(255, int((p)       & 0xFF) + lift);
                p = 0xFF000000u | (uint32_t(r) << 16) | (uint32_t(g) << 8) | uint32_t(b);
            }
            canvas[ty * cw + x] = p;
        }
    }

    if (lifted) {
        // Subtle 1px top/bottom/side highlight border on the lifted card
        for (int x = pad_x + 3; x < rw - pad_x - 3; ++x) {
            blend_pixel(canvas, cw, ch, x, dy, 255, 255, 255, 34);
            blend_pixel(canvas, cw, ch, x, dy + rh - 2, 255, 255, 255, 22);
        }
        for (int y = 3; y < rh - 4; ++y) {
            blend_pixel(canvas, cw, ch, pad_x, dy + y, 255, 255, 255, 26);
            blend_pixel(canvas, cw, ch, rw - pad_x - 1, dy + y, 255, 255, 255, 26);
        }
    }
}

void draw_floating_shadow(uint32_t* canvas, int cw, int ch, int card_y, int card_h) {
    // Soft vertical drop shadow above & below the lifted card
    constexpr int shadow_sz = 12;
    for (int s = 1; s <= shadow_sz; ++s) {
        float t = 1.0f - (static_cast<float>(s) / (shadow_sz + 1));
        uint8_t a_bot = static_cast<uint8_t>(t * t * 115.0f);
        uint8_t a_top = static_cast<uint8_t>(t * t * 70.0f);
        int yt = card_y - s;
        int yb = card_y + card_h - 1 + s;
        for (int x = 2; x < cw - 2; ++x) {
            blend_pixel(canvas, cw, ch, x, yt, 0, 0, 0, a_top);
            blend_pixel(canvas, cw, ch, x, yb, 0, 0, 0, a_bot);
        }
    }
}

void present_bitmap(int win_x, int win_y, int win_w, int win_h, const uint32_t* pixels) {
    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = win_w;
    bmi.bmiHeader.biHeight = -win_h;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    HDC screen_dc = GetDC(nullptr);
    HDC mem_dc = CreateCompatibleDC(screen_dc);
    void* bits = nullptr;
    HBITMAP bmp = CreateDIBSection(mem_dc, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
    HGDIOBJ old_bmp = SelectObject(mem_dc, bmp);

    std::memcpy(bits, pixels, static_cast<size_t>(win_w) * win_h * 4);

    POINT pt_src{0, 0};
    POINT pt_dst{win_x, win_y};
    SIZE  sz{win_w, win_h};
    BLENDFUNCTION bf{};
    bf.BlendOp = AC_SRC_OVER;
    bf.SourceConstantAlpha = 255;
    bf.AlphaFormat = AC_SRC_ALPHA;

    SetWindowPos(g_overlay_hwnd, HWND_TOPMOST, win_x, win_y, win_w, win_h,
                 SWP_NOACTIVATE | SWP_SHOWWINDOW);
    UpdateLayeredWindow(g_overlay_hwnd, screen_dc, &pt_dst, &sz, mem_dc, &pt_src, 0, &bf, ULW_ALPHA);

    SelectObject(mem_dc, old_bmp);
    DeleteObject(bmp);
    DeleteDC(mem_dc);
    ReleaseDC(nullptr, screen_dc);
}

void render_idle_overlay() {
    if (!g_overlay_hwnd || !g_modal_open.load()) return;
    if (!update_geometry()) {
        ShowWindow(g_overlay_hwnd, SW_HIDE);
        return;
    }

    int win_x = g_list_x + g_handle_x_off;
    int win_y = g_list_y;
    int win_w = g_handle_w;
    int win_h = g_list_h;

    std::vector<uint32_t> pixels(static_cast<size_t>(win_w) * win_h, 0);
    float cx = win_w * 0.5f;
    for (int i = 0; i < g_cur_count; ++i) {
        float cy = i * g_row_h + g_row_h * 0.5f;
        draw_grip_handle(pixels.data(), win_w, win_h, cx, cy, g_cur_scale, (g_hover_row == i), true);
    }
    present_bitmap(win_x, win_y, win_w, win_h, pixels.data());
}

void render_anim_frame() {
    if (!g_overlay_hwnd || g_row_tex.size() != static_cast<size_t>(g_cur_count)) return;

    int win_x = g_list_x;
    int win_y = g_list_y;
    int win_w = g_list_w;
    int win_h = g_list_h;

    std::vector<uint32_t> canvas(static_cast<size_t>(win_w) * win_h, 0);

    // Fill background with slightly darkened card color (shows a clean recessed well under dragged row)
    uint8_t br = static_cast<uint8_t>(std::max(0, int(g_card_bg_r) - 8));
    uint8_t bg = static_cast<uint8_t>(std::max(0, int(g_card_bg_g) - 8));
    uint8_t bb = static_cast<uint8_t>(std::max(0, int(g_card_bg_b) - 8));
    uint32_t well_px = 0xFF000000u | (uint32_t(br) << 16) | (uint32_t(bg) << 8) | uint32_t(bb);
    std::fill(canvas.begin(), canvas.end(), well_px);

    float handle_cx = g_handle_x_off + g_handle_w * 0.5f;

    // 1. Draw all non-dragged rows at their smoothly interpolated Y positions
    for (int slot = 0; slot < g_cur_count; ++slot) {
        int orig = g_order[slot];
        if (orig == g_drag_orig_row) continue;
        int dy = static_cast<int>(std::round(g_anim_y[orig]));
        blit_row_card(canvas.data(), win_w, win_h, dy, g_row_tex[orig].data(), g_list_w, g_row_h, false);
        draw_grip_handle(canvas.data(), win_w, win_h, handle_cx, dy + g_row_h * 0.5f, g_cur_scale, false, false);
    }

    // 2. Draw floating dragged row on top with soft shadow & subtle elevation
    if (g_drag_orig_row >= 0 && g_drag_orig_row < g_cur_count) {
        int dy = static_cast<int>(std::round(g_drag_y));
        bool lifted = (g_mode == AnimMode::Dragging || g_mode == AnimMode::Snapping);
        if (lifted) {
            draw_floating_shadow(canvas.data(), win_w, win_h, dy, g_row_h);
        }
        blit_row_card(canvas.data(), win_w, win_h, dy, g_row_tex[g_drag_orig_row].data(), g_list_w, g_row_h, lifted);
        draw_grip_handle(canvas.data(), win_w, win_h, handle_cx, dy + g_row_h * 0.5f, g_cur_scale, lifted, lifted);
    }

    // 3. Apply crisp anti-aliased 8px rounded-rectangle alpha mask to match Discord's accounts-list corners!
    float rad = 8.0f * g_cur_scale;
    int ri = static_cast<int>(std::ceil(rad + 1.0f));
    for (int y = 0; y < win_h; ++y) {
        if (y >= ri && y < win_h - ri) continue;
        for (int x = 0; x < win_w; ++x) {
            if (x >= ri && x < win_w - ri) continue;
            float px = x + 0.5f;
            float py = y + 0.5f;
            float dx = std::max(0.0f, std::max(rad - px, px - (win_w - rad)));
            float dy = std::max(0.0f, std::max(rad - py, py - (win_h - rad)));
            float dist = std::sqrt(dx * dx + dy * dy);
            float cov = std::clamp(rad + 0.5f - dist, 0.0f, 1.0f);
            if (cov < 1.0f) {
                uint32_t& p = canvas[y * win_w + x];
                uint8_t a = static_cast<uint8_t>(((p >> 24) & 0xFF) * cov);
                uint8_t r = static_cast<uint8_t>(((p >> 16) & 0xFF) * cov);
                uint8_t g = static_cast<uint8_t>(((p >> 8)  & 0xFF) * cov);
                uint8_t b = static_cast<uint8_t>(((p)       & 0xFF) * cov);
                p = (uint32_t(a) << 24) | (uint32_t(r) << 16) | (uint32_t(g) << 8) | uint32_t(b);
            }
        }
    }

    present_bitmap(win_x, win_y, win_w, win_h, canvas.data());
}

void step_animation() {
    uint64_t now = GetTickCount64();
    float dt = std::clamp(static_cast<float>(now - g_last_anim_tick) / 1000.0f, 0.001f, 0.05f);
    g_last_anim_tick = now;

    // Exponential ease-out factor (~110ms smooth slide)
    float alpha = 1.0f - std::exp(-dt * 24.0f);

    bool all_settled = true;
    for (int slot = 0; slot < g_cur_count; ++slot) {
        int orig = g_order[slot];
        if (orig == g_drag_orig_row) continue;
        float target_y = static_cast<float>(slot * g_row_h);
        float diff = target_y - g_anim_y[orig];
        if (std::fabs(diff) > 0.35f) {
            g_anim_y[orig] += diff * alpha;
            all_settled = false;
        } else {
            g_anim_y[orig] = target_y;
        }
    }

    if (g_mode == AnimMode::Snapping) {
        float target_drag_y = static_cast<float>(g_drag_slot * g_row_h);
        float diff = target_drag_y - g_drag_y;
        if (std::fabs(diff) > 0.35f) {
            g_drag_y += diff * (1.0f - std::exp(-dt * 30.0f));
            all_settled = false;
        } else {
            g_drag_y = target_drag_y;
        }

        if (all_settled) {
            // Commit final reorder to GPUI & disk, then hold 50ms for flicker-free handoff
            if (g_drag_init_slot >= 0 && g_drag_slot >= 0 && g_drag_init_slot != g_drag_slot) {
                commit_final_reorder(g_drag_init_slot, g_drag_slot);
            }
            g_mode = AnimMode::Settling;
            g_settle_end_tick = now + 55;
        }
    } else if (g_mode == AnimMode::Settling) {
        if (now >= g_settle_end_tick) {
            KillTimer(g_overlay_hwnd, TIMER_ANIM);
            g_mode = AnimMode::Idle;
            g_drag_orig_row = -1;
            g_drag_init_slot = -1;
            g_drag_slot = -1;
            g_row_tex.clear();
            render_idle_overlay();
            return;
        }
    }

    render_anim_frame();
}

int row_from_local_y(int y) {
    if (g_row_h <= 0 || g_cur_count <= 0) return -1;
    int r = y / g_row_h;
    if (r < 0) r = 0;
    if (r >= g_cur_count) r = g_cur_count - 1;
    return r;
}

void begin_drag(HWND hwnd, int local_y) {
    int r = row_from_local_y(local_y);
    if (r < 0 || r >= g_cur_count) return;
    if (!capture_row_snapshots()) return;

    g_order.resize(static_cast<size_t>(g_cur_count));
    g_anim_y.resize(static_cast<size_t>(g_cur_count));
    for (int i = 0; i < g_cur_count; ++i) {
        g_order[i] = i;
        g_anim_y[i] = static_cast<float>(i * g_row_h);
    }

    g_drag_orig_row  = r;
    g_drag_init_slot = r;
    g_drag_slot      = r;
    g_drag_y         = static_cast<float>(r * g_row_h);
    g_grab_offset_y  = static_cast<float>(local_y) - g_drag_y;
    g_mode           = AnimMode::Dragging;
    g_last_anim_tick = GetTickCount64();

    SetCapture(hwnd);
    SetTimer(hwnd, TIMER_ANIM, 16, nullptr); // ~60 FPS
    render_anim_frame();
}

void finish_drag(HWND hwnd) {
    if (g_mode != AnimMode::Dragging) return;
    ReleaseCapture();
    g_mode = AnimMode::Snapping;
    g_last_anim_tick = GetTickCount64();
}

LRESULT CALLBACK overlay_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_MOUSEACTIVATE:
            return MA_NOACTIVATE;

        case WM_SETCURSOR:
            SetCursor(LoadCursorA(nullptr, (g_mode == AnimMode::Dragging) ? IDC_SIZENS : IDC_HAND));
            return TRUE;

        case WM_MOUSEMOVE: {
            int y = static_cast<short>(HIWORD(lp));
            if (g_mode == AnimMode::Dragging) {
                float raw_y = static_cast<float>(y) - g_grab_offset_y;
                float min_y = -4.0f;
                float max_y = static_cast<float>((g_cur_count - 1) * g_row_h) + 4.0f;
                g_drag_y = std::clamp(raw_y, min_y, max_y);

                float center_y = g_drag_y + g_row_h * 0.5f;
                int target_slot = std::clamp(static_cast<int>(std::floor(center_y / g_row_h)), 0, g_cur_count - 1);
                if (target_slot != g_drag_slot) {
                    // Shift logical order so neighbor rows glide smoothly into the vacated slot!
                    g_order.erase(g_order.begin() + g_drag_slot);
                    g_order.insert(g_order.begin() + target_slot, g_drag_orig_row);
                    g_drag_slot = target_slot;
                }
                render_anim_frame();
            } else if (g_mode == AnimMode::Idle) {
                int r = row_from_local_y(y);
                if (r != g_hover_row) {
                    g_hover_row = r;
                    render_idle_overlay();
                }
                TRACKMOUSEEVENT tme{sizeof(tme), TME_LEAVE, hwnd, 0};
                TrackMouseEvent(&tme);
            }
            return 0;
        }

        case WM_MOUSELEAVE:
            if (g_mode == AnimMode::Idle && g_hover_row != -1) {
                g_hover_row = -1;
                render_idle_overlay();
            }
            return 0;

        case WM_LBUTTONDOWN: {
            if (g_mode == AnimMode::Idle) {
                int y = static_cast<short>(HIWORD(lp));
                begin_drag(hwnd, y);
            }
            return 0;
        }

        case WM_LBUTTONUP:
            finish_drag(hwnd);
            return 0;

        case WM_CAPTURECHANGED:
            if (g_mode == AnimMode::Dragging) {
                g_mode = AnimMode::Snapping;
                g_last_anim_tick = GetTickCount64();
            }
            return 0;

        case WM_OVERLAY_SHOW:
            if (g_mode == AnimMode::Idle) {
                render_idle_overlay();
            }
            return 0;

        case WM_OVERLAY_HIDE:
            KillTimer(hwnd, TIMER_ANIM);
            g_mode = AnimMode::Idle;
            g_drag_orig_row = -1;
            g_hover_row = -1;
            g_row_tex.clear();
            ShowWindow(hwnd, SW_HIDE);
            return 0;

        case WM_TIMER:
            if (wp == TIMER_ANIM) {
                if (g_mode != AnimMode::Idle) {
                    step_animation();
                } else {
                    KillTimer(hwnd, TIMER_ANIM);
                }
            } else if (wp == TIMER_SYNC) {
                if (!g_modal_open.load()) {
                    KillTimer(hwnd, TIMER_ANIM);
                    g_mode = AnimMode::Idle;
                    ShowWindow(hwnd, SW_HIDE);
                } else if (g_mode == AnimMode::Idle) {
                    render_idle_overlay();
                }
            }
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

DWORD WINAPI overlay_thread_proc(LPVOID) {
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = overlay_wndproc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"DiscordPhoenixAccountReorderOverlay";
    RegisterClassExW(&wc);

    g_overlay_hwnd = CreateWindowExW(
        WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TOPMOST,
        wc.lpszClassName,
        L"",
        WS_POPUP,
        0, 0, 1, 1,
        nullptr, nullptr, wc.hInstance, nullptr);

    if (!g_overlay_hwnd) return 0;
    SetTimer(g_overlay_hwnd, TIMER_SYNC, 33, nullptr);
    if (g_modal_open.load()) {
        PostMessageW(g_overlay_hwnd, WM_OVERLAY_SHOW, 0, 0);
    }

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}

void ensure_overlay_thread() {
    bool expected = false;
    if (g_overlay_started.compare_exchange_strong(expected, true)) {
        HANDLE h = CreateThread(nullptr, 0, overlay_thread_proc, nullptr, 0, nullptr);
        if (h) CloseHandle(h);
    }
}

// --- Detours ---
void* hooked_render(void* self, void* cx) {
    std::vector<uint64_t> ids_to_save;

    EnterCriticalSection(&g_cs);
    load_saved_order_locked();

    uint8_t* vec_ptr = *reinterpret_cast<uint8_t**>(reinterpret_cast<uint8_t*>(self) + LIST_VEC_PTR_OFF);
    size_t   vec_len = *reinterpret_cast<size_t*>(reinterpret_cast<uint8_t*>(self) + LIST_VEC_LEN_OFF);

    if (g_pending_src >= 0 && g_pending_dst >= 0 &&
        vec_ptr && reinterpret_cast<uintptr_t>(vec_ptr) >= 0x10000 &&
        static_cast<size_t>(g_pending_src) < vec_len &&
        static_cast<size_t>(g_pending_dst) < vec_len) {
        int src = g_pending_src;
        int dst = g_pending_dst;
        g_pending_src = -1;
        g_pending_dst = -1;

        uint8_t tmp[ACCOUNT_STRIDE];
        std::memcpy(tmp, vec_ptr + src * ACCOUNT_STRIDE, ACCOUNT_STRIDE);
        if (src < dst) {
            std::memmove(vec_ptr + src * ACCOUNT_STRIDE,
                         vec_ptr + (src + 1) * ACCOUNT_STRIDE,
                         static_cast<size_t>(dst - src) * ACCOUNT_STRIDE);
        } else {
            std::memmove(vec_ptr + (dst + 1) * ACCOUNT_STRIDE,
                         vec_ptr + dst * ACCOUNT_STRIDE,
                         static_cast<size_t>(src - dst) * ACCOUNT_STRIDE);
        }
        std::memcpy(vec_ptr + dst * ACCOUNT_STRIDE, tmp, ACCOUNT_STRIDE);

        g_saved_order.clear();
        g_saved_order.reserve(vec_len);
        for (size_t i = 0; i < vec_len; ++i) {
            g_saved_order.push_back(*reinterpret_cast<uint64_t*>(vec_ptr + i * ACCOUNT_STRIDE + ACCOUNT_ID_OFFSET));
        }
        if (g_pending_save) {
            g_pending_save = false;
            ids_to_save = g_saved_order;
        }
    } else {
        apply_saved_order_to_vec_locked(vec_ptr, vec_len);
        if (g_pending_save && !g_saved_order.empty()) {
            g_pending_save = false;
            ids_to_save = g_saved_order;
        }
    }

    g_account_count = vec_len;
    int64_t notice = *reinterpret_cast<int64_t*>(reinterpret_cast<uint8_t*>(self) + 0x78);
    g_has_notice = (notice != -2);
    g_modal_open.store(true);
    LeaveCriticalSection(&g_cs);

    if (!ids_to_save.empty()) {
        save_order_to_disk(ids_to_save);
    }

    ensure_overlay_thread();

    void* ret = g_orig_render(self, cx);

    if (g_overlay_hwnd) {
        PostMessageW(g_overlay_hwnd, WM_OVERLAY_SHOW, 0, 0);
    }
    return ret;
}

void* hooked_px(void* div_ptr, float left_px) {
    void* ret_addr = __builtin_return_address(0);
    void* ret = g_orig_px(div_ptr, left_px);
    if (g_fn_div_style && ret_addr == reinterpret_cast<void*>(g_exe_base + g_rva_px_card_ret)) {
        if (left_px >= 8.0f && left_px <= 48.0f) {
            g_ui_scale = left_px / 16.0f;
            // +0x1A0 is padding.right (keep +0x1B0 padding.left at 16px!)
            float right_px = left_px * (38.0f / 16.0f); // 16px -> 38px (balanced ~12px gap between ... and ⋮⋮)
            uint32_t right_bits = 0;
            std::memcpy(&right_bits, &right_px, 4);
            void* slot = ret;
            uint8_t* style = g_fn_div_style(&slot);
            if (style) {
                *reinterpret_cast<uint64_t*>(style + 0x1A0) = static_cast<uint64_t>(right_bits) << 32;
            }
            return slot;
        }
    }
    return ret;
}

void hooked_drop(void* self) {
    EnterCriticalSection(&g_cs);
    g_modal_open.store(false);
    g_pending_src = -1;
    g_pending_dst = -1;
    LeaveCriticalSection(&g_cs);
    if (g_overlay_hwnd) {
        PostMessageW(g_overlay_hwnd, WM_OVERLAY_HIDE, 0, 0);
    }
    g_orig_drop(self);
}

void load_hook_config(const std::wstring& exe_path) {
    size_t slash = exe_path.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return;
    std::wstring ini_path = exe_path.substr(0, slash + 1) + L"phoenix_hooks.ini";
    std::ifstream ifs(ini_path.c_str());
    if (!ifs) return;
    std::string line;
    while (std::getline(ifs, line)) {
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = line.substr(0, eq);
        std::string v = line.substr(eq + 1);
        auto trim = [](std::string& s) {
            while (!s.empty() && (s.back() == '\r' || s.back() == '\n' || s.back() == ' ' || s.back() == '\t')) s.pop_back();
            size_t i = 0;
            while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) ++i;
            s.erase(0, i);
        };
        trim(k); trim(v);
        if (v.empty()) continue;
        uintptr_t val = std::strtoull(v.c_str(), nullptr, 0);
        if (val == 0) continue;
        if      (k == "rva_render")      g_rva_render      = val;
        else if (k == "rva_px")          g_rva_px          = val;
        else if (k == "rva_px_card_ret") g_rva_px_card_ret = val;
        else if (k == "rva_div_style")   g_rva_div_style   = val;
        else if (k == "rva_modal_drop")  g_rva_modal_drop  = val;
        else if (k == "len_render" && val >= 14 && val <= 32) g_len_render = static_cast<size_t>(val);
        else if (k == "len_px"     && val >= 14 && val <= 32) g_len_px     = static_cast<size_t>(val);
        else if (k == "len_drop"   && val >= 14 && val <= 32) g_len_drop   = static_cast<size_t>(val);
    }
}

bool install_hook_unchecked(uintptr_t target_addr, size_t prologue_len, void* detour, void** orig_out) {
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQuery(reinterpret_cast<void*>(target_addr), &mbi, sizeof(mbi)) ||
        mbi.State != MEM_COMMIT ||
        (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD))) {
        return false;
    }
    uint8_t* target = reinterpret_cast<uint8_t*>(target_addr);
    uint8_t* tramp = reinterpret_cast<uint8_t*>(
        VirtualAlloc(nullptr, prologue_len + 14, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    if (!tramp) return false;

    std::memcpy(tramp, target, prologue_len);
    uint8_t* jmp_back = tramp + prologue_len;
    jmp_back[0] = 0xFF;
    jmp_back[1] = 0x25;
    *reinterpret_cast<uint32_t*>(jmp_back + 2) = 0;
    *reinterpret_cast<uint64_t*>(jmp_back + 6) = target_addr + prologue_len;

    DWORD old_prot = 0;
    if (!VirtualProtect(target, prologue_len, PAGE_EXECUTE_READWRITE, &old_prot)) {
        VirtualFree(tramp, 0, MEM_RELEASE);
        return false;
    }
    target[0] = 0xFF;
    target[1] = 0x25;
    *reinterpret_cast<uint32_t*>(target + 2) = 0;
    *reinterpret_cast<uint64_t*>(target + 6) = reinterpret_cast<uint64_t>(detour);
    for (size_t i = 14; i < prologue_len; ++i) {
        target[i] = 0x90;
    }
    VirtualProtect(target, prologue_len, old_prot, &old_prot);
    FlushInstructionCache(GetCurrentProcess(), target, prologue_len);

    *orig_out = tramp;
    return true;
}

void init_hooks() {
    wchar_t exe_path[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, exe_path, MAX_PATH);
    std::wstring exe_w(exe_path);
    if (exe_w.find(L"DiscordDevelopment.exe") == std::wstring::npos) {
        return;
    }
    HMODULE exe = GetModuleHandleW(nullptr);
    if (!exe) return;
    g_exe_base = reinterpret_cast<uintptr_t>(exe);

    load_hook_config(exe_w);
    g_fn_div_style = reinterpret_cast<FnDivStyle>(g_exe_base + g_rva_div_style);

    install_hook_unchecked(g_exe_base + g_rva_render,     g_len_render, reinterpret_cast<void*>(&hooked_render), reinterpret_cast<void**>(&g_orig_render));
    install_hook_unchecked(g_exe_base + g_rva_px,         g_len_px,     reinterpret_cast<void*>(&hooked_px),     reinterpret_cast<void**>(&g_orig_px));
    install_hook_unchecked(g_exe_base + g_rva_modal_drop, g_len_drop,   reinterpret_cast<void*>(&hooked_drop),   reinterpret_cast<void**>(&g_orig_drop));
}

} // namespace

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinst);
        InitializeCriticalSection(&g_cs);
        init_hooks();
    } else if (reason == DLL_PROCESS_DETACH) {
        DeleteCriticalSection(&g_cs);
    }
    return TRUE;
}
