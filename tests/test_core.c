/* test_core.c - headless robustness tests. Run: make test
   Covers core primitives + the vendored otto face. No SDL window. */
#include <stdio.h>
#include <string.h>
#include <math.h>
#include "app_types.h"
#include "app_core.h"
#include "font.h"
#include "app_font_blob.h"
#include "checksum.h"
#include "core.h"
#include "fnt1.h"

static int failures = 0, checks = 0;
#define CHECK(cond) do { checks++; if (!(cond)) { failures++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)

int main(void) {
    /* clamp NaN safety */
    CHECK(clampf(0.0f / 0.0f, 2.0f, 5.0f) == 2.0f);
    CHECK(clampf(-1.0f, 0.0f, 1.0f) == 0.0f);
    CHECK(clampf(9.0f, 0.0f, 1.0f) == 1.0f);
    /* arena: alloc, alignment, overflow fails clean */
    {
        Arena a;
        CHECK(arena_init(&a, 256));
        void *p = arena_alloc(&a, 100, 16);
        CHECK(p != NULL && ((uintptr_t)p % 16) == 0);
        CHECK(arena_alloc(&a, 100000, 1) == NULL);
        char *s = arena_strdup(&a, "hello");
        CHECK(s && !strcmp(s, "hello"));
        arena_reset(&a); CHECK(a.used == 0);
        arena_free(&a);
    }
    /* StrBuf overflow reports false, content stays valid */
    {
        char buf[8]; StrBuf sb; sb_init(&sb, buf, sizeof buf);
        CHECK(sb_append(&sb, "abc"));
        CHECK(!sb_append(&sb, "abcdefghij"));
        CHECK(!strcmp(sb_str(&sb), "abc"));
    }
    /* hashing stable */
    CHECK(hash_str("App Shell") == hash_str("App Shell"));
    CHECK(hash_str("a") != hash_str("b"));
    /* compiled-in face (JetBrains Mono subset): decode, coverage, metrics, AA */
    {
        FontFace f; char err[256]; err[0] = 0;
        memset(&f, 0, sizeof f);
        CHECK(font_decode(&f, APP_FONT_BLOB, APP_FONT_BLOB_LEN, err));
        CHECK(f.glyphs == 334 && f.ascent == 1020 && f.descent == -300);
        for (int c = 32; c <= 126; c++) CHECK(font_map(&f, (uint32_t)c) != 0);
        CHECK(font_map(&f, 0xE9) != 0); /* Latin-1 (e-acute) */
        CHECK(font_map(&f, 0x141) != 0); /* Latin Extended-A (L-stroke) */
        CHECK(font_map(&f, 0x2192) != 0); /* arrow */
        CHECK(font_map(&f, 0x1B7) == 0); /* waived: falls back to .notdef */
        CHECK(font_map(&f, 0x4E2D) == 0); /* unmapped CJK falls back to .notdef */
        CHECK(font_advance(&f, font_map(&f, 'A'), 26.0) > 5.0);
        /* monospace: every advance identical */
        CHECK(font_advance(&f, font_map(&f, ' '), 26.0) == font_advance(&f, font_map(&f, 'W'), 26.0));
        FontGlyphBitmap b;
        CHECK(font_glyph_bitmap(&f, font_map(&f, 'A'), 26.0, &b, err));
        CHECK(b.width > 8 && b.height > 8 && b.alpha != NULL);
        int levels = 0, seen[256] = {0};
        for (int i = 0; i < b.width * b.height; i++) if (!seen[b.alpha[i]]) { seen[b.alpha[i]] = 1; levels++; }
        CHECK(levels > 8); /* multi-level AA, not a bitmap */
        /* corrupt blob must fail closed */
        {
            FontFace bad; uint8_t copy[64];
            memset(&bad, 0, sizeof bad);
            memcpy(copy, APP_FONT_BLOB, sizeof copy); copy[10] ^= 0xFF;
            CHECK(!font_decode(&bad, copy, sizeof copy, err));
        }
        font_free(&f);
    }
    /* --- robustness pass regressions --- */
    {
        Arena a;
        CHECK(arena_init(&a, 256));
        CHECK(arena_alloc(&a, (size_t)-1, 1) == NULL); /* size wrap must fail */
        CHECK(arena_alloc(&a, 8, 3) == NULL);          /* non-power-of-two align */
        CHECK(arena_alloc(&a, 8, 24) == NULL);
        CHECK(a.used == 0);
        CHECK(arena_alloc(&a, 8, 0) != NULL);          /* align 0 means none */
        arena_free(&a);
        CHECK(arena_alloc(NULL, 8, 1) == NULL);
    }
    {
        char buf[8]; StrBuf sb; sb_init(&sb, buf, sizeof buf);
        CHECK(!sb_append(NULL, "x"));
        CHECK(!sb_append(&sb, NULL));
        CHECK(sb_append(&sb, "1234567"));              /* exactly fills + NUL */
        CHECK(!sb_append(&sb, "x"));
        CHECK(!strcmp(sb_str(&sb), "1234567"));
    }
    CHECK(checksum_crc32(NULL, 0) == 0);
    CHECK(checksum_crc32_update(0x1234u, NULL, 0) == 0x1234u);
    CHECK(checksum_crc32_update(0x1234u, NULL, 5) == 0x1234u); /* no deref */
    CHECK(checksum_crc32("123456789", 9) == 0xCBF43926u);      /* standard check value */
    {
        Buffer b;
        memset(&b, 0, sizeof b);
        b.len = (size_t)-1 - 3; b.capacity = (size_t)-1; /* near-wrapped len */
        buffer_append(&b, "hello", 5);
        CHECK(b.truncated && b.len == (size_t)-1 - 3);   /* rejected, no wrap */
        buffer_free(&b);
    }
    {
        Fnt1Face f; FontFace ff;
        memset(&f, 0, sizeof f); memset(&ff, 0, sizeof ff);
        CHECK(!fnt1_decode(&f, NULL, 0, NULL));          /* NULL error buf */
        CHECK(!fnt1_decode(&f, "shortjunk", 8, NULL));
        CHECK(!font_decode(&ff, NULL, 0, NULL));
        fnt1_free(&f); font_free(&ff);
    }
    printf("%s: %d checks, %d failures\n", failures ? "FAIL" : "PASS", checks, failures);
    return failures ? 1 : 0;
}
