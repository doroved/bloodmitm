// Cross-platform icon / logo / locale support for Windows & Linux
// (macOS uses c/icon_mac.m with AppKit/CoreGraphics).

#include "compat.h"

#ifdef _WIN32
#include <shellapi.h>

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
    SHFILEINFOA sfi;
    memset(&sfi, 0, sizeof(sfi));
    if (!SHGetFileInfoA(path, 0, &sfi, sizeof(sfi), SHGFI_ICON | SHGFI_LARGEICON) || !sfi.hIcon) {
        return false;
    }

    HDC hdc = CreateCompatibleDC(NULL);
    if (!hdc) { DestroyIcon(sfi.hIcon); return false; }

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
        DestroyIcon(sfi.hIcon);
        return false;
    }

    HGDIOBJ old = SelectObject(hdc, hbm);
    memset(bits, 0, BM_ICON_BYTES);
    DrawIconEx(hdc, 0, 0, sfi.hIcon, BM_ICON_SZ, BM_ICON_SZ, 0, NULL, DI_NORMAL);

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
    DestroyIcon(sfi.hIcon);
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
#else
uint32_t bp_icon_for_path(const char *path) { (void)path; return 0; }
int64_t bp_icon_rgba(uint32_t icon_id, uint8_t *out, uint64_t cap) {
    (void)icon_id; (void)out; (void)cap; return 0;
}
#endif

int64_t bp_logo_rgba(uint32_t dark, uint8_t *out, uint64_t cap) {
    (void)dark; (void)out; (void)cap;
    return 0; // Cross-platform vector logo drawn in main.blood via v.canvas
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
