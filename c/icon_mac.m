// Extracts real macOS app/file icons via NSWorkspace into 16x16 straight RGBA bitmaps.
#import <AppKit/AppKit.h>
#import <CoreGraphics/CoreGraphics.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>

enum {
    BP_ICON_DIM = 40,
    BP_ICON_BYTES = BP_ICON_DIM * BP_ICON_DIM * 4,
    BP_MAX_ICONS = 64,
};

typedef struct {
    char path[512];
    uint8_t rgba[BP_ICON_BYTES];
    int valid;
} IconSlot;

static pthread_mutex_t g_icon_lock = PTHREAD_MUTEX_INITIALIZER;
static IconSlot g_icons[BP_MAX_ICONS];
static uint32_t g_icon_count = 0;

static int render_icon_16x16(const char *path, uint8_t *out_rgba) {
    @autoreleasepool {
        NSString *nsPath = (path && path[0]) ? [NSString stringWithUTF8String:path] : @"/usr/bin/env";
        if (!nsPath) return 0;
        NSImage *img = [[NSWorkspace sharedWorkspace] iconForFile:nsPath];
        if (!img) return 0;

        memset(out_rgba, 0, BP_ICON_BYTES);
        CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
        if (!cs) return 0;
        CGContextRef ctx = CGBitmapContextCreate(
            out_rgba, BP_ICON_DIM, BP_ICON_DIM, 8, BP_ICON_DIM * 4,
            cs, kCGImageAlphaPremultipliedLast | kCGBitmapByteOrder32Big
        );
        CGColorSpaceRelease(cs);
        if (!ctx) return 0;

        CGContextSetInterpolationQuality(ctx, kCGInterpolationHigh);
        NSGraphicsContext *gc = [NSGraphicsContext graphicsContextWithCGContext:ctx flipped:NO];
        NSGraphicsContext *prev = [NSGraphicsContext currentContext];
        [NSGraphicsContext setCurrentContext:gc];
        [img drawInRect:NSMakeRect(0, 0, BP_ICON_DIM, BP_ICON_DIM)
               fromRect:NSZeroRect
              operation:NSCompositingOperationCopy
               fraction:1.0];
        [NSGraphicsContext setCurrentContext:prev];
        CGContextRelease(ctx);

        // Un-premultiply RGB so straight RGBA colors look crisp in sRGB
        for (int i = 0; i < BP_ICON_DIM * BP_ICON_DIM; i++) {
            uint8_t a = out_rgba[i * 4 + 3];
            if (a > 0 && a < 255) {
                for (int ch = 0; ch < 3; ch++) {
                    unsigned v = ((unsigned)out_rgba[i * 4 + ch] * 255u) / (unsigned)a;
                    out_rgba[i * 4 + ch] = v > 255u ? 255u : (uint8_t)v;
                }
            }
        }
        return 1;
    }
}

uint32_t bp_icon_for_path(const char *path) {
    const char *key = (path && path[0]) ? path : "/usr/bin/env";
    pthread_mutex_lock(&g_icon_lock);
    for (uint32_t i = 0; i < g_icon_count; i++) {
        if (strcmp(g_icons[i].path, key) == 0) {
            pthread_mutex_unlock(&g_icon_lock);
            return i + 1; // 1-based; 0 means none
        }
    }
    if (g_icon_count >= BP_MAX_ICONS) {
        pthread_mutex_unlock(&g_icon_lock);
        return 0;
    }
    uint32_t idx = g_icon_count;
    snprintf(g_icons[idx].path, sizeof(g_icons[idx].path), "%s", key);
    g_icons[idx].valid = render_icon_16x16(key, g_icons[idx].rgba);
    g_icon_count++;
    uint32_t id = g_icons[idx].valid ? (idx + 1) : 0;
    pthread_mutex_unlock(&g_icon_lock);
    return id;
}

int64_t bp_icon_rgba(uint32_t icon_id, uint8_t *out, uint64_t cap) {
    if (icon_id == 0 || cap < BP_ICON_BYTES || !out) return 0;
    pthread_mutex_lock(&g_icon_lock);
    uint32_t idx = icon_id - 1;
    int64_t ret = 0;
    if (idx < g_icon_count && g_icons[idx].valid) {
        memcpy(out, g_icons[idx].rgba, BP_ICON_BYTES);
        ret = BP_ICON_BYTES;
    }
    pthread_mutex_unlock(&g_icon_lock);
    return ret;
}

// Renders a crisp, self-contained 2x Retina (340x56) Audiowide-style geometric "BLOOD MITM" wordmark.
// Pure CoreGraphics vector paths — zero external font files, exact pixel-perfect vertical centering.
enum {
    BP_LOGO_W = 340,
    BP_LOGO_H = 56,
    BP_LOGO_BYTES = BP_LOGO_W * BP_LOGO_H * 4,
};

// Note: CoreGraphics y=0 is bottom, so top = y0 + h, bottom = y0.
static void stroke_path(CGContextRef ctx, CGMutablePathRef p, CGFloat lw) {
    CGContextAddPath(ctx, p);
    CGContextSetLineWidth(ctx, lw);
    CGContextSetLineCap(ctx, kCGLineCapRound);
    CGContextSetLineJoin(ctx, kCGLineJoinRound);
    CGContextStrokePath(ctx);
    CGPathRelease(p);
}

static void draw_glyph(CGContextRef ctx, char ch, CGFloat x, CGFloat y0, CGFloat w, CGFloat h, CGFloat lw) {
    CGFloat top = y0 + h;
    CGFloat mid = y0 + h * 0.5;
    CGFloat r = 6.5;
    CGMutablePathRef p = CGPathCreateMutable();

    switch (ch) {
        case 'B': {
            // Left stem + top bar + upper rounded bowl + middle bar + lower rounded bowl
            CGPathMoveToPoint(p, NULL, x, y0);
            CGPathAddLineToPoint(p, NULL, x, top);
            CGPathAddLineToPoint(p, NULL, x + w - r - 1.5, top);
            CGPathAddArcToPoint(p, NULL, x + w - 1.5, top, x + w - 1.5, mid, r * 0.85);
            CGPathAddArcToPoint(p, NULL, x + w - 1.5, mid, x + w - r - 1.5, mid, r * 0.85);
            CGPathAddLineToPoint(p, NULL, x, mid);
            CGPathMoveToPoint(p, NULL, x + w - r, mid);
            CGPathAddArcToPoint(p, NULL, x + w, mid, x + w, y0, r * 0.9);
            CGPathAddArcToPoint(p, NULL, x + w, y0, x + w - r, y0, r * 0.9);
            CGPathAddLineToPoint(p, NULL, x, y0);
            break;
        }
        case 'L': {
            // Vertical stem + rounded bottom-left corner (Audiowide style)
            CGPathMoveToPoint(p, NULL, x, top);
            CGPathAddLineToPoint(p, NULL, x, y0 + r);
            CGPathAddArcToPoint(p, NULL, x, y0, x + r, y0, r);
            CGPathAddLineToPoint(p, NULL, x + w, y0);
            break;
        }
        case 'O': {
            // Wide geometric squircle
            CGPathAddRoundedRect(p, NULL, CGRectMake(x, y0, w, h), r + 1.0, r + 1.0);
            break;
        }
        case 'D': {
            // Straight left + wide rounded right (Audiowide style)
            CGPathMoveToPoint(p, NULL, x, y0);
            CGPathAddLineToPoint(p, NULL, x, top);
            CGPathAddLineToPoint(p, NULL, x + w - r - 2.0, top);
            CGPathAddArcToPoint(p, NULL, x + w, top, x + w, mid, r + 2.0);
            CGPathAddArcToPoint(p, NULL, x + w, y0, x + w - r - 2.0, y0, r + 2.0);
            CGPathCloseSubpath(p);
            break;
        }
        case 'M': {
            // Wide techno M with rounded upper shoulders and central dip
            CGPathMoveToPoint(p, NULL, x, y0);
            CGPathAddLineToPoint(p, NULL, x, top - r);
            CGPathAddArcToPoint(p, NULL, x, top, x + r, top, r);
            CGPathAddLineToPoint(p, NULL, x + w * 0.5 - 2.0, top);
            CGPathAddLineToPoint(p, NULL, x + w * 0.5, mid - 2.0);
            CGPathAddLineToPoint(p, NULL, x + w * 0.5 + 2.0, top);
            CGPathAddLineToPoint(p, NULL, x + w - r, top);
            CGPathAddArcToPoint(p, NULL, x + w, top, x + w, top - r, r);
            CGPathAddLineToPoint(p, NULL, x + w, y0);
            break;
        }
        case 'I': {
            CGPathMoveToPoint(p, NULL, x + w * 0.5, y0);
            CGPathAddLineToPoint(p, NULL, x + w * 0.5, top);
            break;
        }
        case 'T': {
            CGPathMoveToPoint(p, NULL, x, top);
            CGPathAddLineToPoint(p, NULL, x + w, top);
            CGPathMoveToPoint(p, NULL, x + w * 0.5, top);
            CGPathAddLineToPoint(p, NULL, x + w * 0.5, y0);
            break;
        }
    }
    stroke_path(ctx, p, lw);
}

int64_t bp_logo_rgba(uint32_t dark, uint8_t *out, uint64_t cap) {
    if (!out || cap < BP_LOGO_BYTES) return 0;
    memset(out, 0, BP_LOGO_BYTES);
    CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
    if (!cs) return 0;
    CGContextRef ctx = CGBitmapContextCreate(
        out, BP_LOGO_W, BP_LOGO_H, 8, BP_LOGO_W * 4,
        cs, kCGImageAlphaPremultipliedLast | kCGBitmapByteOrder32Big
    );
    CGColorSpaceRelease(cs);
    if (!ctx) return 0;

    CGContextSetAllowsAntialiasing(ctx, true);
    CGContextSetShouldAntialias(ctx, true);

    CGFloat lw = 5.4;
    CGFloat h = 28.0;
    CGFloat y0 = (BP_LOGO_H - h) * 0.5; // Exact geometric vertical center!
    CGFloat x = 6.0;
    CGFloat gap = 9.0;

    // "BLOOD" in crimson red
    CGContextSetRGBStrokeColor(ctx, 0.93, 0.13, 0.24, 1.0);
    const char *w1 = "BLOOD";
    for (int i = 0; w1[i]; i++) {
        CGFloat gw = (w1[i] == 'L') ? 21.0 : 25.0;
        draw_glyph(ctx, w1[i], x, y0, gw, h, lw);
        x += gw + gap;
    }

    x += 8.0; // Clean word spacing

    // "MITM" in crisp white (dark theme) or deep ink (light theme)
    if (dark) CGContextSetRGBStrokeColor(ctx, 0.96, 0.97, 0.99, 1.0);
    else      CGContextSetRGBStrokeColor(ctx, 0.09, 0.10, 0.13, 1.0);
    const char *w2 = "MITM";
    for (int i = 0; w2[i]; i++) {
        CGFloat gw = (w2[i] == 'I') ? 8.0 : (w2[i] == 'M' ? 30.0 : 23.0);
        draw_glyph(ctx, w2[i], x, y0, gw, h, lw);
        x += gw + gap;
    }

    CGContextRelease(ctx);

    // Un-premultiply for straight RGBA
    for (int i = 0; i < BP_LOGO_W * BP_LOGO_H; i++) {
        uint8_t a = out[i * 4 + 3];
        if (a > 0 && a < 255) {
            for (int ch = 0; ch < 3; ch++) {
                unsigned v = ((unsigned)out[i * 4 + ch] * 255u) / (unsigned)a;
                out[i * 4 + ch] = v > 255u ? 255u : (uint8_t)v;
            }
        }
    }
    return BP_LOGO_BYTES;
}

// Returns 1 if macOS preferred UI language is Russian ("ru..."), 0 otherwise (EN fallback).
uint32_t bp_system_lang(void) {
    @autoreleasepool {
        NSArray<NSString *> *langs = [NSLocale preferredLanguages];
        if (langs && langs.count > 0) {
            NSString *first = langs[0];
            if ([first hasPrefix:@"ru"] || [first hasPrefix:@"RU"]) return 1;
        }
        return 0;
    }
}

void bp_style_win_titlebar(uint32_t dark) { (void)dark; }
