// Cross-platform icon / logo / locale stubs for Linux & Windows
// (macOS uses c/icon_mac.m with AppKit/CoreGraphics).

#include "compat.h"

uint32_t bp_icon_for_path(const char *path) {
    (void)path;
    return 0;
}

int64_t bp_icon_rgba(uint32_t icon_id, uint8_t *out, uint64_t cap) {
    (void)icon_id; (void)out; (void)cap;
    return 0;
}

int64_t bp_logo_rgba(uint32_t dark, uint8_t *out, uint64_t cap) {
    (void)dark; (void)out; (void)cap;
    return 0;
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
