// Cross-platform icon / logo / locale / Windows DWM titlebar support for Windows & Linux
// (macOS uses c/icon_mac.m with AppKit/CoreGraphics).

#include "compat.h"
#include "logo_data.h"

#ifdef _WIN32
#include <shellapi.h>
#include "app_icon_win.h"

enum { BM_MAX_ICONS = 256, BM_ICON_SZ = 40, BM_ICON_BYTES = BM_ICON_SZ * BM_ICON_SZ * 4 };

typedef struct {
    char path[MAX_PATH];
    uint8_t rgba[BM_ICON_BYTES];
    bool valid;
} WinIconEntry;

static pthread_mutex_t g_wicon_mu = PTHREAD_MUTEX_INITIALIZER;
static WinIconEntry g_wicons[BM_MAX_ICONS];
static uint32_t g_wicon_count = 0;

static bool extract_win_icon_rgba(const char *path, uint8_t out_rgba[BM_ICON_BYTES]) {
    HICON hIcon = NULL;
    // PrivateExtractIconsA extracts high-res 32-bit ARGB icons (48x48/64x64) cleanly downsampled to 40x40
    if (PrivateExtractIconsA(path, 0, BM_ICON_SZ, BM_ICON_SZ, &hIcon, NULL, 1, 0) == 0 || !hIcon) {
        SHFILEINFOA sfi;
        memset(&sfi, 0, sizeof(sfi));
        if (!SHGetFileInfoA(path, 0, &sfi, sizeof(sfi), SHGFI_ICON | SHGFI_LARGEICON) || !sfi.hIcon) {
            return false;
        }
        hIcon = sfi.hIcon;
    }

    HDC hdc = CreateCompatibleDC(NULL);
    if (!hdc) { DestroyIcon(hIcon); return false; }

    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = BM_ICON_SZ;
    bmi.bmiHeader.biHeight = -BM_ICON_SZ; // top-down
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    void *bits = NULL;
    HBITMAP hbm = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (!hbm || !bits) {
        if (hbm) DeleteObject(hbm);
        DeleteDC(hdc);
        DestroyIcon(hIcon);
        return false;
    }

    HGDIOBJ old = SelectObject(hdc, hbm);
    SetStretchBltMode(hdc, HALFTONE);
    memset(bits, 0, BM_ICON_BYTES);
    DrawIconEx(hdc, 0, 0, hIcon, BM_ICON_SZ, BM_ICON_SZ, 0, NULL, DI_NORMAL);

    const uint8_t *src = (const uint8_t *)bits;
    bool has_alpha = false;
    for (int i = 0; i < BM_ICON_SZ * BM_ICON_SZ; i++) {
        if (src[i * 4 + 3] != 0) { has_alpha = true; break; }
    }
    for (int i = 0; i < BM_ICON_SZ * BM_ICON_SZ; i++) {
        uint8_t b = src[i * 4 + 0];
        uint8_t g = src[i * 4 + 1];
        uint8_t r = src[i * 4 + 2];
        uint8_t a = src[i * 4 + 3];
        if (!has_alpha && (r | g | b)) a = 255;
        out_rgba[i * 4 + 0] = r;
        out_rgba[i * 4 + 1] = g;
        out_rgba[i * 4 + 2] = b;
        out_rgba[i * 4 + 3] = a;
    }

    SelectObject(hdc, old);
    DeleteObject(hbm);
    DeleteDC(hdc);
    DestroyIcon(hIcon);
    return true;
}

uint32_t bp_icon_for_path(const char *path) {
    if (!path || !path[0]) return 0;
    pthread_mutex_lock(&g_wicon_mu);
    for (uint32_t i = 0; i < g_wicon_count; i++) {
        if (strcasecmp(g_wicons[i].path, path) == 0) {
            uint32_t id = g_wicons[i].valid ? (i + 1) : 0;
            pthread_mutex_unlock(&g_wicon_mu);
            return id;
        }
    }
    if (g_wicon_count >= BM_MAX_ICONS) {
        pthread_mutex_unlock(&g_wicon_mu);
        return 0;
    }
    uint32_t idx = g_wicon_count++;
    snprintf(g_wicons[idx].path, sizeof(g_wicons[idx].path), "%s", path);
    g_wicons[idx].valid = extract_win_icon_rgba(path, g_wicons[idx].rgba);
    uint32_t id = g_wicons[idx].valid ? (idx + 1) : 0;
    pthread_mutex_unlock(&g_wicon_mu);
    return id;
}

int64_t bp_icon_rgba(uint32_t icon_id, uint8_t *out, uint64_t cap) {
    if (icon_id == 0 || !out || cap < BM_ICON_BYTES) return 0;
    pthread_mutex_lock(&g_wicon_mu);
    uint32_t idx = icon_id - 1;
    int64_t ret = 0;
    if (idx < g_wicon_count && g_wicons[idx].valid) {
        memcpy(out, g_wicons[idx].rgba, BM_ICON_BYTES);
        ret = BM_ICON_BYTES;
    }
    pthread_mutex_unlock(&g_wicon_mu);
    return ret;
}

typedef HRESULT (WINAPI *DwmSetWindowAttributeFn)(HWND, DWORD, LPCVOID, DWORD);

static HICON g_app_icon_sm = NULL;
static HICON g_app_icon_lg = NULL;

static BOOL CALLBACK bm_style_enum_cb(HWND hwnd, LPARAM lparam) {
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != GetCurrentProcessId()) return TRUE;
    if (GetWindow(hwnd, GW_OWNER) != NULL) return TRUE;
    if (!g_app_icon_sm) {
        g_app_icon_sm = CreateIconFromResourceEx((PBYTE)BM_APP_ICON_32_PNG, (DWORD)sizeof(BM_APP_ICON_32_PNG), TRUE, 0x00030000, 32, 32, LR_DEFAULTCOLOR);
    }
    if (!g_app_icon_lg) {
        g_app_icon_lg = CreateIconFromResourceEx((PBYTE)BM_APP_ICON_48_PNG, (DWORD)sizeof(BM_APP_ICON_48_PNG), TRUE, 0x00030000, 48, 48, LR_DEFAULTCOLOR);
    }
    if (g_app_icon_sm) SendMessageA(hwnd, WM_SETICON, ICON_SMALL, (LPARAM)g_app_icon_sm);
    if (g_app_icon_lg) SendMessageA(hwnd, WM_SETICON, ICON_BIG, (LPARAM)g_app_icon_lg);
    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    if (!dwm) return TRUE;
    DwmSetWindowAttributeFn fn = (DwmSetWindowAttributeFn)GetProcAddress(dwm, "DwmSetWindowAttribute");
    if (fn) {
        uint32_t dark = (uint32_t)lparam;
        BOOL use_dark = dark ? TRUE : FALSE;
        // COLORREF is 0x00BBGGRR: dark card #141416 -> 0x00161414; light #FFFFFF -> 0x00FFFFFF
        DWORD cap_col = dark ? 0x00161414u : 0x00FFFFFFu;
        fn(hwnd, 20, &use_dark, sizeof(use_dark)); // DWMWA_USE_IMMERSIVE_DARK_MODE
        fn(hwnd, 35, &cap_col, sizeof(cap_col));   // DWMWA_CAPTION_COLOR
        fn(hwnd, 36, &cap_col, sizeof(cap_col));   // DWMWA_TEXT_COLOR (hide redundant title text)
    }
    FreeLibrary(dwm);
    return TRUE;
}

void bp_style_win_titlebar(uint32_t dark) {
    EnumWindows(bm_style_enum_cb, (LPARAM)dark);
}
#else
uint32_t bp_icon_for_path(const char *path) { (void)path; return 0; }
int64_t bp_icon_rgba(uint32_t icon_id, uint8_t *out, uint64_t cap) {
    (void)icon_id; (void)out; (void)cap; return 0;
}
void bp_style_win_titlebar(uint32_t dark) { (void)dark; }
#endif

// Decodes the baked 340x56 2x Retina CoreGraphics BloodMITM logo (pixel-identical to macOS)
int64_t bp_logo_rgba(uint32_t dark, uint8_t *out, uint64_t cap) {
    const uint64_t need = 340u * 56u * 4u;
    if (!out || cap < need) return 0;
    const uint32_t *rle = dark ? BM_LOGO_DARK_RLE : BM_LOGO_LIGHT_RLE;
    const size_t n = dark ? (sizeof(BM_LOGO_DARK_RLE) / sizeof(BM_LOGO_DARK_RLE[0]))
                          : (sizeof(BM_LOGO_LIGHT_RLE) / sizeof(BM_LOGO_LIGHT_RLE[0]));
    uint64_t pos = 0;
    for (size_t i = 0; i + 1 < n && pos < need; i += 2) {
        uint32_t run = rle[i];
        uint32_t px = rle[i + 1];
        uint8_t r = (uint8_t)(px & 0xFFu);
        uint8_t g = (uint8_t)((px >> 8) & 0xFFu);
        uint8_t b = (uint8_t)((px >> 16) & 0xFFu);
        uint8_t a = (uint8_t)((px >> 24) & 0xFFu);
        for (uint32_t k = 0; k < run && pos + 4 <= need; k++) {
            out[pos++] = r;
            out[pos++] = g;
            out[pos++] = b;
            out[pos++] = a;
        }
    }
    return (int64_t)need;
}

// 1 = Russian, 0 = English (fallback)
uint32_t bp_system_lang(void) {
#ifdef _WIN32
    LANGID lid = GetUserDefaultUILanguage();
    if ((lid & 0x3FF) == LANG_RUSSIAN) return 1;
    return 0;
#else
    const char *lang = getenv("LC_ALL");
    if (!lang || !lang[0]) lang = getenv("LANG");
    if (lang && (strncasecmp(lang, "ru", 2) == 0)) return 1;
    return 0;
#endif
}
