/* test_scalpel.c - headless engine tests. Run: make test
   Covers binary parsing (demo ELF), x86-64 + ARM64 disassembly,
   strings, entropy, functions/xrefs, search, patch save roundtrip,
   and truncated-file robustness. No SDL window. */
#define _POSIX_C_SOURCE 200809L /* setenv/unsetenv under -std=c99 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "scalpel_binary.h"
#include "scalpel_disasm.h"
#include "scalpel_analysis.h"
#include "scalpel_state.h"
#include "scalpel_deobf.h"
#include "scalpel_json.h"
#include "scalpel_intel.h"
#include "scalpel_chronicle.h"
#include "scalpel_collab.h"
#include "scalpel_mcp.h"
#include "scalpel_net.h"
#include "scalpel_emu.h"
#include "scalpel_swarm.h"

static int failures = 0, checks = 0;
#define CHECK(cond) do { checks++; if (!(cond)) { failures++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)

static void put32le(uint8_t *b, size_t off, uint32_t v);

static BinaryFile load_demo(void) {
    BinaryFile b;
    uint8_t *buf = NULL;
    size_t len = 0;
    memset(&b, 0, sizeof b);
    CHECK(binary_make_demo(&buf, &len));
    CHECK(buf != NULL && len > 0x1600);
    CHECK(binary_parse(&b, buf, len));
    free(buf);
    return b;
}
static const BinSection *find_sec(const BinaryFile *b, const char *name) {
    int i;
    for (i = 0; i < b->nsec; i++) if (!strcmp(b->secs[i].name, name)) return &b->secs[i];
    return NULL;
}
static const BinSymbol *find_sym(const BinaryFile *b, const char *name) {
    int i;
    for (i = 0; i < b->nsym; i++) if (!strcmp(b->syms[i].name, name)) return &b->syms[i];
    return NULL;
}

static void test_parse(void) {
    BinaryFile b = load_demo();
    const BinSection *text = find_sec(&b, ".text");
    const BinSection *rodata = find_sec(&b, ".rodata");
    const BinSymbol *start = find_sym(&b, "_start");
    const BinSymbol *helper = find_sym(&b, "helper");
    size_t off = 0;
    uint64_t va = 0;
    CHECK(b.format == BIN_ELF64);
    CHECK(b.arch == ARCH_X86_64);
    CHECK(b.entry == 0x401000);
    CHECK(text != NULL && (text->flags & BIN_SEC_EXEC));
    CHECK(rodata != NULL && !(rodata->flags & BIN_SEC_EXEC));
    CHECK(start != NULL && start->type == 2 && start->addr == 0x401000);
    CHECK(helper != NULL && helper->type == 2 && helper->addr > 0x401000);
    CHECK(binary_va_to_off(&b, 0x401000, &off) && off == 0x1000);
    CHECK(binary_off_to_va(&b, 0x1000, &va) && va == 0x401000);
    CHECK(binary_off_to_va(&b, 0x100, &va) && va == 0x402000);
    CHECK(!binary_va_to_off(&b, 0xDEAD0000, &off));
    /* image_base: lowest PT_LOAD vaddr wins over lowest section VA */
    CHECK(b.image_base == 0x401000);
    {
        uint8_t *buf = NULL; size_t len = 0;
        BinaryFile m;
        memset(&m, 0, sizeof m);
        CHECK(binary_make_demo(&buf, &len));
        /* lower second PT_LOAD vaddr (phdr at 120, +16) below .text VA */
        buf[120 + 16] = 0x00; buf[120 + 17] = 0x00;
        buf[120 + 18] = 0x40; buf[120 + 19] = 0x00;
        CHECK(binary_parse(&m, buf, len));
        CHECK(m.image_base == 0x400000);
        binary_free(&m);
        /* SHT_NOBITS (.data sh_type at SH_OFF 0x1600 + 192 + 4) retained */
        buf[120 + 16] = 0x00; buf[120 + 17] = 0x10;
        buf[120 + 18] = 0x40; buf[120 + 19] = 0x00;
        buf[0x1600 + 192 + 4] = 8;
        memset(&m, 0, sizeof m);
        CHECK(binary_parse(&m, buf, len));
        {
            const BinSection *data_sec = find_sec(&m, ".data");
            CHECK(data_sec != NULL);
            CHECK(data_sec->file_size == 0 && data_sec->mem_size == 0x200);
        }
        binary_free(&m);
        /* ET_DYN also uses the PT_LOAD base */
        buf[16] = 3;
        memset(&m, 0, sizeof m);
        CHECK(binary_parse(&m, buf, len));
        CHECK(m.image_base == 0x401000);
        binary_free(&m);
        free(buf);
    }
    /* ELF32 linked exe: PT_LOAD base wins, NOBITS .bss retained */
    {
        uint8_t e[288];
        BinaryFile m;
        const BinSection *bss;
        memset(e, 0, sizeof e);
        memset(&m, 0, sizeof m);
        e[0] = 0x7F; e[1] = 'E'; e[2] = 'L'; e[3] = 'F';
        e[4] = 1; e[5] = 1; e[6] = 1;
        e[16] = 2; e[18] = 3; /* ET_EXEC, EM_386 */
        put32le(e, 20, 1);
        put32le(e, 24, 0x8048100u); /* entry */
        put32le(e, 28, 52);         /* phoff */
        put32le(e, 32, 84);         /* shoff */
        e[40] = 52; e[42] = 32; e[44] = 1; /* ehsize, phentsize, phnum */
        e[46] = 40; e[48] = 4; e[50] = 3;  /* shentsize, shnum, shstrndx */
        put32le(e, 52 + 0, 1);             /* PT_LOAD */
        put32le(e, 52 + 8, 0x8048000u);    /* p_vaddr below .text VA */
        put32le(e, 52 + 16, 0x1000u);
        put32le(e, 52 + 20, 0x1000u);
        put32le(e, 52 + 24, 5);
        /* shdr 1: .text */
        put32le(e, 124 + 0, 1); put32le(e, 124 + 4, 1);
        put32le(e, 124 + 8, 6); put32le(e, 124 + 12, 0x8048100u);
        put32le(e, 124 + 16, 267); put32le(e, 124 + 20, 4);
        /* shdr 2: .bss (NOBITS) */
        put32le(e, 164 + 0, 7); put32le(e, 164 + 4, 8);
        put32le(e, 164 + 8, 3); put32le(e, 164 + 12, 0x8049000u);
        put32le(e, 164 + 16, 271); put32le(e, 164 + 20, 0x40u);
        /* shdr 3: .shstrtab */
        put32le(e, 204 + 0, 13); put32le(e, 204 + 4, 3);
        put32le(e, 204 + 16, 244); put32le(e, 204 + 20, 23);
        memcpy(e + 244, "\0.text\0.bss\0.shstrtab\0", 23);
        CHECK(binary_parse(&m, e, sizeof e));
        CHECK(m.format == BIN_ELF32 && m.arch == ARCH_X86 && !m.is64);
        CHECK(m.entry == 0x8048100ULL && m.image_base == 0x8048000ULL);
        bss = find_sec(&m, ".bss");
        CHECK(bss != NULL && bss->file_size == 0 && bss->mem_size == 0x40);
        CHECK(find_sec(&m, ".text") != NULL);
        binary_free(&m);
    }
    /* truncated ELF must not crash and must stay sane */
    {
        BinaryFile t;
        uint8_t *buf = NULL; size_t len = 0;
        memset(&t, 0, sizeof t);
        CHECK(binary_make_demo(&buf, &len));
        CHECK(binary_parse(&t, buf, 20));
        CHECK(t.len == 20);
        binary_free(&t);
        /* garbage truncations at several lengths */
        {
            size_t cuts[] = { 1, 4, 16, 63, 64, 100, 0x100, 0x1000 };
            size_t ci;
            for (ci = 0; ci < sizeof cuts / sizeof cuts[0]; ci++) {
                BinaryFile g;
                memset(&g, 0, sizeof g);
                CHECK(binary_parse(&g, buf, cuts[ci]));
                CHECK(g.data != NULL && g.len == cuts[ci]);
                binary_free(&g);
            }
        }
        free(buf);
    }
    /* raw fallback */
    {
        BinaryFile r;
        const char *junk = "hello raw world, not a real format at all........";
        memset(&r, 0, sizeof r);
        CHECK(binary_parse(&r, (const uint8_t *)junk, strlen(junk)));
        CHECK(r.format == BIN_RAW);
        CHECK(r.nsec == 1);
        binary_free(&r);
    }
    binary_free(&b);
}

static void put16le(uint8_t *b, size_t off, uint16_t v) {
    b[off] = (uint8_t)v; b[off + 1] = (uint8_t)(v >> 8);
}
static void put32le(uint8_t *b, size_t off, uint32_t v) {
    b[off] = (uint8_t)v; b[off + 1] = (uint8_t)(v >> 8);
    b[off + 2] = (uint8_t)(v >> 16); b[off + 3] = (uint8_t)(v >> 24);
}
static void put64le(uint8_t *b, size_t off, uint64_t v) {
    put32le(b, off, (uint32_t)v);
    put32le(b, off + 4, (uint32_t)(v >> 32));
}

/* Hostile/truncated Mach-O + ELF32 must parse without over-reads
   (regression: unguarded segname reads, short symtab entsize). */
static void test_parse_hostile(void) {
    uint8_t m64[104], m32[84], e32[192];
    size_t t;
    memset(m64, 0, sizeof m64);
    memset(m32, 0, sizeof m32);
    memset(e32, 0, sizeof e32);
    /* minimal Mach-O 64 LE: header + one LC_SEGMENT_64, no sections
       (on-disk magic bytes are CF FA ED FE) */
    put32le(m64, 0, 0xFEEDFACFu); put32le(m64, 4, 0x0100000Cu);
    put32le(m64, 12, 2); put32le(m64, 16, 1); put32le(m64, 20, 72);
    put32le(m64, 32, 0x19); put32le(m64, 36, 72);
    memcpy(m64 + 40, "__TEXT", 6);
    put64le(m64, 56, 0x100000000ULL); put64le(m64, 64, 0x1000);
    put64le(m64, 80, 0x1000);
    put32le(m64, 88, 5); put32le(m64, 92, 5);
    /* minimal Mach-O 32 LE: header + one LC_SEGMENT, no sections
       (on-disk magic bytes are CE FA ED FE) */
    put32le(m32, 0, 0xFEEDFACEu); put32le(m32, 4, 7);
    put32le(m32, 12, 2); put32le(m32, 16, 1); put32le(m32, 20, 56);
    put32le(m32, 28, 1); put32le(m32, 32, 56);
    memcpy(m32 + 36, "__TEXT", 6);
    put32le(m32, 52, 0x1000); put32le(m32, 56, 0x1000);
    put32le(m32, 64, 0x1000);
    put32le(m32, 68, 5); put32le(m32, 72, 5);
    /* full files parse to one exec section */
    {
        BinaryFile b;
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, m64, sizeof m64));
        CHECK(b.format == BIN_MACHO64 && b.arch == ARCH_ARM64);
        CHECK(b.nsec == 1 && (b.secs[0].flags & BIN_SEC_EXEC));
        binary_free(&b);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, m32, sizeof m32));
        CHECK(b.format == BIN_MACHO32 && b.arch == ARCH_X86);
        CHECK(b.nsec == 1 && (b.secs[0].flags & BIN_SEC_EXEC));
        binary_free(&b);
    }
    /* every truncation length parses without crashing */
    for (t = 1; t < sizeof m64; t++) {
        BinaryFile b;
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, m64, t));
        binary_free(&b);
    }
    for (t = 1; t < sizeof m32; t++) {
        BinaryFile b;
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, m32, t));
        binary_free(&b);
    }
    /* wild command header fields */
    {
        static const uint32_t vals[] = { 0, 1, 7, 8, 72, 0x80000000u, 0xFFFFFFFFu };
        static const size_t offs[] = { 16, 36, 96 };
        size_t vi, oi;
        for (oi = 0; oi < sizeof offs / sizeof offs[0]; oi++)
            for (vi = 0; vi < sizeof vals / sizeof vals[0]; vi++) {
                BinaryFile b;
                uint8_t tmp[sizeof m64];
                memcpy(tmp, m64, sizeof tmp);
                put32le(tmp, offs[oi], vals[vi]);
                memset(&b, 0, sizeof b);
                CHECK(binary_parse(&b, tmp, sizeof tmp));
                binary_free(&b);
            }
    }
    /* ELF32 with a short symtab entsize (sh_entsize = 8 < 16) */
    e32[0] = 0x7F; e32[1] = 'E'; e32[2] = 'L'; e32[3] = 'F';
    e32[4] = 1; e32[5] = 1; e32[6] = 1;
    e32[16] = 2; e32[18] = 3;
    put32le(e32, 32, 52); /* shoff */
    e32[46] = 40; e32[48] = 3; /* shentsize, shnum */
    put32le(e32, 92 + 4, 2); /* shdr1: SYMTAB */
    put32le(e32, 92 + 16, 172); put32le(e32, 92 + 20, 16);
    put32le(e32, 92 + 24, 2); /* link -> strtab */
    put32le(e32, 92 + 36, 8); /* hostile entsize */
    put32le(e32, 132 + 4, 3); /* shdr2: STRTAB */
    put32le(e32, 132 + 16, 188); put32le(e32, 132 + 20, 4);
    put32le(e32, 172, 1); /* st_name */
    put32le(e32, 176, 0x8048000); put32le(e32, 180, 16);
    e32[184] = 0x12; /* FUNC */
    e32[189] = 'a';
    for (t = 1; t < sizeof e32; t++) {
        BinaryFile b;
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, e32, t));
        binary_free(&b);
    }
    /* every entsize 0..40 on the full file */
    {
        uint32_t e;
        for (e = 0; e <= 40; e++) {
            BinaryFile b;
            uint8_t tmp[sizeof e32];
            memcpy(tmp, e32, sizeof tmp);
            put32le(tmp, 92 + 36, e);
            memset(&b, 0, sizeof b);
            CHECK(binary_parse(&b, tmp, sizeof tmp));
            binary_free(&b);
        }
    }
    /* the short-entsize file still yields its symbol */
    {
        BinaryFile b;
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, e32, sizeof e32));
        CHECK(b.format == BIN_ELF32 && b.nsym == 1);
        CHECK(b.syms[0].addr == 0x8048000 && b.syms[0].type == 2);
        CHECK(!strcmp(b.syms[0].name, "a"));
        binary_free(&b);
    }
}

/* Synthetic PE32+ (x64, one section) and PE32 (x86, two sections):
   the PE parser previously had zero test coverage. */
static void build_pe64(uint8_t *p) {
    memset(p, 0, 0x400);
    p[0] = 'M'; p[1] = 'Z';
    put32le(p, 0x3C, 0x40);
    memcpy(p + 0x40, "PE\0\0", 4);
    put16le(p, 0x44, 0x8664); put16le(p, 0x46, 1); put16le(p, 0x54, 0xF0);
    put16le(p, 0x58, 0x20B);
    put32le(p, 0x58 + 16, 0x1000);
    put64le(p, 0x58 + 24, 0x140000000ULL);
    memcpy(p + 0x148, ".text", 5);
    put32le(p, 0x148 + 8, 0x200); put32le(p, 0x148 + 12, 0x1000);
    put32le(p, 0x148 + 16, 0x200); put32le(p, 0x148 + 20, 0x200);
    put32le(p, 0x148 + 36, 0x60000020u);
    p[0x200] = 0x55; p[0x201] = 0x48; p[0x202] = 0x89; p[0x203] = 0xE5; p[0x204] = 0xC3;
}
static void build_pe32(uint8_t *p) {
    memset(p, 0, 0x600);
    p[0] = 'M'; p[1] = 'Z';
    put32le(p, 0x3C, 0x40);
    memcpy(p + 0x40, "PE\0\0", 4);
    put16le(p, 0x44, 0x14C); put16le(p, 0x46, 2); put16le(p, 0x54, 0xE0);
    put16le(p, 0x58, 0x10B);
    put32le(p, 0x58 + 16, 0x1000);
    put32le(p, 0x58 + 28, 0x400000);
    memcpy(p + 0x138, ".text", 5);
    put32le(p, 0x138 + 8, 0x200); put32le(p, 0x138 + 12, 0x1000);
    put32le(p, 0x138 + 16, 0x200); put32le(p, 0x138 + 20, 0x200);
    put32le(p, 0x138 + 36, 0x60000020u);
    memcpy(p + 0x160, ".data", 5);
    put32le(p, 0x160 + 8, 0x100); put32le(p, 0x160 + 12, 0x2000);
    put32le(p, 0x160 + 16, 0x200); put32le(p, 0x160 + 20, 0x400);
    put32le(p, 0x160 + 36, 0xC0000040u);
    p[0x200] = 0x55; p[0x201] = 0x89; p[0x202] = 0xE5; p[0x203] = 0xC3;
    memcpy(p + 0x400, "PE-data-here", 12);
}
static void put_shdr64(uint8_t *p, size_t off, uint32_t name, uint32_t type,
                       uint64_t flags, uint64_t addr, uint64_t offset,
                       uint64_t size, uint32_t link, uint64_t entsize) {
    put32le(p, off + 0, name);
    put32le(p, off + 4, type);
    put64le(p, off + 8, flags);
    put64le(p, off + 16, addr);
    put64le(p, off + 24, offset);
    put64le(p, off + 32, size);
    put32le(p, off + 40, link);
    put64le(p, off + 56, entsize);
}
/* Minimal ELF64: .plt (3 stubs @0x401000), .dynsym (puts/printf/myfunc),
   .rela.plt mapping stubs 1,2 to syms 1,2. */
static void build_elf64_plt(uint8_t *p) {
    memset(p, 0, 0x1400);
    memcpy(p, "\x7f" "ELF", 4);
    p[4] = 2; p[5] = 1; p[6] = 1;
    put16le(p, 16, 2);
    put16le(p, 18, 0x3E);
    put32le(p, 20, 1);
    put64le(p, 24, 0x401000);
    put64le(p, 40, 0x200); /* shoff */
    put16le(p, 52, 64);
    put16le(p, 58, 64);    /* shentsize */
    put16le(p, 60, 6);     /* shnum */
    put16le(p, 62, 5);     /* shstrndx */
    memset(p + 0x1000, 0x90, 48); /* .plt bytes */
    put32le(p, 0x400 + 24, 1);  p[0x400 + 24 + 4] = 0x12; /* dynsym[1] puts */
    put32le(p, 0x400 + 48, 6);  p[0x400 + 48 + 4] = 0x12; /* dynsym[2] printf */
    put32le(p, 0x400 + 72, 13); p[0x400 + 72 + 4] = 0x12; /* dynsym[3] myfunc */
    put64le(p, 0x400 + 72 + 8, 0x401100);
    memcpy(p + 0x500, "\0puts\0printf\0myfunc\0", 20);
    put64le(p, 0x600 + 0, 0x404000);
    put64le(p, 0x600 + 8, (1ULL << 32) | 7); /* sym 1, JUMP_SLOT */
    put64le(p, 0x618 + 0, 0x404008);
    put64le(p, 0x618 + 8, (2ULL << 32) | 7); /* sym 2 */
    memcpy(p + 0x700, "\0.plt\0.dynsym\0.dynstr\0.rela.plt\0.shstrtab\0", 42);
    put_shdr64(p, 0x200 + 64 * 1, 1, 1, 6, 0x401000, 0x1000, 48, 0, 16);  /* .plt */
    put_shdr64(p, 0x200 + 64 * 2, 6, 11, 2, 0x402000, 0x400, 96, 3, 24);  /* .dynsym */
    put_shdr64(p, 0x200 + 64 * 3, 14, 3, 2, 0x402100, 0x500, 20, 0, 0);   /* .dynstr */
    put_shdr64(p, 0x200 + 64 * 4, 22, 4, 2, 0x402200, 0x600, 48, 2, 24);  /* .rela.plt */
    put_shdr64(p, 0x200 + 64 * 5, 32, 3, 0, 0, 0x700, 42, 0, 0);          /* .shstrtab */
}
/* Like build_elf64_plt but AArch64: 32-byte PLT0, 16-byte stubs, first
   stub word adrp x16 (0x90000010) unless bti (0xD503245F, 24-byte-entry
   variant marker that must disable naming). */
static void build_elf64_pltaarch64(uint8_t *p, int bti) {
    memset(p, 0, 0x1400);
    memcpy(p, "\x7f" "ELF", 4);
    p[4] = 2; p[5] = 1; p[6] = 1;
    put16le(p, 16, 2);
    put16le(p, 18, 183);        /* EM_AARCH64 */
    put32le(p, 20, 1);
    put64le(p, 24, 0x401000);
    put64le(p, 40, 0x200); /* shoff */
    put16le(p, 52, 64);
    put16le(p, 58, 64);    /* shentsize */
    put16le(p, 60, 6);     /* shnum */
    put16le(p, 62, 5);     /* shstrndx */
    put32le(p, 0x1000 + 32, bti ? 0xD503245Fu : 0x90000010u); /* stub0 word0 */
    put32le(p, 0x400 + 24, 1);  p[0x400 + 24 + 4] = 0x12; /* dynsym[1] puts */
    put32le(p, 0x400 + 48, 6);  p[0x400 + 48 + 4] = 0x12; /* dynsym[2] printf */
    put32le(p, 0x400 + 72, 13); p[0x400 + 72 + 4] = 0x12; /* dynsym[3] myfunc */
    put64le(p, 0x400 + 72 + 8, 0x401100);
    memcpy(p + 0x500, "\0puts\0printf\0myfunc\0", 20);
    put64le(p, 0x600 + 0, 0x404000);
    put64le(p, 0x600 + 8, (1ULL << 32) | 275); /* sym 1, R_AARCH64_JUMP_SLOT */
    put64le(p, 0x618 + 0, 0x404008);
    put64le(p, 0x618 + 8, (2ULL << 32) | 275); /* sym 2 */
    memcpy(p + 0x700, "\0.plt\0.dynsym\0.dynstr\0.rela.plt\0.shstrtab\0", 42);
    put_shdr64(p, 0x200 + 64 * 1, 1, 1, 6, 0x401000, 0x1000, 64, 0, 16);  /* .plt */
    put_shdr64(p, 0x200 + 64 * 2, 6, 11, 2, 0x402000, 0x400, 96, 3, 24);  /* .dynsym */
    put_shdr64(p, 0x200 + 64 * 3, 14, 3, 2, 0x402100, 0x500, 20, 0, 0);   /* .dynstr */
    put_shdr64(p, 0x200 + 64 * 4, 22, 4, 2, 0x402200, 0x600, 48, 2, 24);  /* .rela.plt */
    put_shdr64(p, 0x200 + 64 * 5, 32, 3, 0, 0, 0x700, 42, 0, 0);          /* .shstrtab */
}
/* AArch64 BTI PLT variant: 24-byte entries (stub word0 = bti) plus a
   .note.gnu.property FEATURE_1_AND with the BTI bit set. */
static void build_elf64_pltaarch64_bti(uint8_t *p) {
    memset(p, 0, 0x1400);
    memcpy(p, "\x7f" "ELF", 4);
    p[4] = 2; p[5] = 1; p[6] = 1;
    put16le(p, 16, 2);
    put16le(p, 18, 183);        /* EM_AARCH64 */
    put32le(p, 20, 1);
    put64le(p, 24, 0x401000);
    put64le(p, 40, 0x200); /* shoff */
    put16le(p, 52, 64);
    put16le(p, 58, 64);    /* shentsize */
    put16le(p, 60, 7);     /* shnum */
    put16le(p, 62, 6);     /* shstrndx */
    put32le(p, 0x1000 + 32, 0xD503245Fu); /* stub0: bti c */
    put32le(p, 0x1000 + 56, 0xD503245Fu); /* stub1: bti c */
    put32le(p, 0x400 + 24, 1);  p[0x400 + 24 + 4] = 0x12; /* dynsym[1] puts */
    put32le(p, 0x400 + 48, 6);  p[0x400 + 48 + 4] = 0x12; /* dynsym[2] printf */
    put32le(p, 0x400 + 72, 13); p[0x400 + 72 + 4] = 0x12; /* dynsym[3] myfunc */
    put64le(p, 0x400 + 72 + 8, 0x401100);
    memcpy(p + 0x500, "\0puts\0printf\0myfunc\0", 20);
    put64le(p, 0x600 + 0, 0x404000);
    put64le(p, 0x600 + 8, (1ULL << 32) | 275); /* sym 1, R_AARCH64_JUMP_SLOT */
    put64le(p, 0x618 + 0, 0x404008);
    put64le(p, 0x618 + 8, (2ULL << 32) | 275); /* sym 2 */
    /* .note.gnu.property @0x800: GNU note, one FEATURE_1_AND property = BTI */
    put32le(p, 0x800 + 0, 4);   /* namesz */
    put32le(p, 0x800 + 4, 12);  /* descsz */
    put32le(p, 0x800 + 8, 5);   /* NT_GNU_PROPERTY_TYPE_0 */
    memcpy(p + 0x800 + 12, "GNU", 4);
    put32le(p, 0x800 + 20, 0xC0000000u); /* GNU_PROPERTY_AARCH64_FEATURE_1_AND */
    put32le(p, 0x800 + 24, 4);           /* pr_datasz */
    put32le(p, 0x800 + 28, 1);           /* BTI bit */
    memcpy(p + 0x700, "\0.plt\0.dynsym\0.dynstr\0.rela.plt\0.note.gnu.property\0.shstrtab\0", 62);
    put_shdr64(p, 0x200 + 64 * 1, 1, 1, 6, 0x401000, 0x1000, 80, 0, 16);  /* .plt */
    put_shdr64(p, 0x200 + 64 * 2, 6, 11, 2, 0x402000, 0x400, 96, 3, 24);  /* .dynsym */
    put_shdr64(p, 0x200 + 64 * 3, 14, 3, 2, 0x402100, 0x500, 20, 0, 0);   /* .dynstr */
    put_shdr64(p, 0x200 + 64 * 4, 22, 4, 2, 0x402200, 0x600, 48, 2, 24);  /* .rela.plt */
    put_shdr64(p, 0x200 + 64 * 5, 32, 7, 2, 0, 0x800, 36, 0, 8);          /* .note.gnu.property */
    put_shdr64(p, 0x200 + 64 * 6, 51, 3, 0, 0, 0x700, 62, 0, 0);          /* .shstrtab */
}
/* Minimal ELF64 with .eh_frame_hdr (GNU ld layout: datarel/sdata4
   table entries, udata4 count): starts at 0x401000/0x401080/0x401120.
   e_entry points past the starts so the entry seed cannot mask them. */
static void build_elf64_ehframe(uint8_t *p) {
    memset(p, 0, 0x2400);
    memcpy(p, "\x7f" "ELF", 4);
    p[4] = 2; p[5] = 1; p[6] = 1;
    put16le(p, 16, 2);
    put16le(p, 18, 0x3E);
    put32le(p, 20, 1);
    put64le(p, 24, 0x401200); /* e_entry, clear of the starts */
    put64le(p, 40, 0x200);    /* shoff */
    put16le(p, 52, 64);
    put16le(p, 58, 64);       /* shentsize */
    put16le(p, 60, 5);        /* shnum */
    put16le(p, 62, 4);        /* shstrndx */
    /* .text @0x401000 (file 0x1000): scan-pattern prologues at starts 1,2 */
    p[0x1000] = 0x55; p[0x1001] = 0x48; p[0x1002] = 0x89; p[0x1003] = 0xE5; p[0x1004] = 0xC3;
    p[0x1080] = 0x55; p[0x1081] = 0x48; p[0x1082] = 0x89; p[0x1083] = 0xE5; p[0x1084] = 0xC3;
    p[0x1120] = 0xC3; /* start 3: bare ret */
    /* .eh_frame_hdr @0x402000 (file 0x2000), 36 bytes */
    p[0x2000] = 1; p[0x2001] = 0x3B; p[0x2002] = 0x03; p[0x2003] = 0x3B;
    put32le(p, 0x2004, 0x100);                 /* eh_frame_ptr: 0x402100 */
    put32le(p, 0x2008, 3);                     /* fde_count (udata4) */
    put32le(p, 0x200C, (uint32_t)-0x1000); put32le(p, 0x2010, 0x110); /* 0x401000 / 0x402110 */
    put32le(p, 0x2014, (uint32_t)-0xF80);  put32le(p, 0x2018, 0x140); /* 0x401080 / 0x402140 */
    put32le(p, 0x201C, (uint32_t)-0xEE0);  put32le(p, 0x2020, 0x170); /* 0x401120 / 0x402170 */
    memcpy(p + 0x2200, "\0.text\0.eh_frame_hdr\0.eh_frame\0.shstrtab\0", 41);
    put_shdr64(p, 0x200 + 64 * 1, 1, 1, 6, 0x401000, 0x1000, 0x200, 0, 0);  /* .text */
    put_shdr64(p, 0x200 + 64 * 2, 7, 1, 2, 0x402000, 0x2000, 36, 0, 0);    /* .eh_frame_hdr */
    put_shdr64(p, 0x200 + 64 * 3, 21, 1, 2, 0x402100, 0x2100, 0x40, 0, 0); /* .eh_frame */
    put_shdr64(p, 0x200 + 64 * 4, 31, 3, 0, 0, 0x2200, 41, 0, 0);         /* .shstrtab */
}
/* Minimal ELF64 with .note.gnu.build-id: "GNU" note type 3, descriptor
   bytes 0x00..0x13 (a SHA-1-shaped 20-byte id). */
static void build_elf64_buildid(uint8_t *p) {
    int i;
    memset(p, 0, 0x2400);
    memcpy(p, "\x7f" "ELF", 4);
    p[4] = 2; p[5] = 1; p[6] = 1;
    put16le(p, 16, 2);
    put16le(p, 18, 0x3E);
    put32le(p, 20, 1);
    put64le(p, 24, 0x401000);
    put64le(p, 40, 0x200);
    put16le(p, 52, 64);
    put16le(p, 58, 64);
    put16le(p, 60, 4);          /* shnum: null, .text, note, .shstrtab */
    put16le(p, 62, 3);          /* shstrndx */
    p[0x1000] = 0xC3;
    put32le(p, 0x2000, 4); put32le(p, 0x2004, 20); put32le(p, 0x2008, 3);
    memcpy(p + 0x200C, "GNU", 4); /* includes terminating NUL */
    for (i = 0; i < 20; i++) p[0x2010 + i] = (uint8_t)i;
    memcpy(p + 0x2200, "\0.text\0.note.gnu.build-id\0.shstrtab\0", 36);
    put_shdr64(p, 0x200 + 64 * 1, 1, 1, 6, 0x401000, 0x1000, 0x100, 0, 0);
    put_shdr64(p, 0x200 + 64 * 2, 7, 7, 2, 0x402000, 0x2000, 36, 0, 0);
    put_shdr64(p, 0x200 + 64 * 3, 26, 3, 0, 0, 0x2200, 36, 0, 0);
}
/* Minimal ELF64 with .gnu_debuglink: "hello.debug" name + CRC32 tail. */
static void build_elf64_debuglink(uint8_t *p) {
    memset(p, 0, 0x2400);
    memcpy(p, "\x7f" "ELF", 4);
    p[4] = 2; p[5] = 1; p[6] = 1;
    put16le(p, 16, 2);
    put16le(p, 18, 0x3E);
    put32le(p, 20, 1);
    put64le(p, 24, 0x401000);
    put64le(p, 40, 0x200);
    put16le(p, 52, 64);
    put16le(p, 58, 64);
    put16le(p, 60, 4);          /* shnum: null, .text, .gnu_debuglink, .shstrtab */
    put16le(p, 62, 3);          /* shstrndx */
    p[0x1000] = 0xC3;
    memcpy(p + 0x2000, "hello.debug", 12); /* incl NUL */
    put32le(p, 0x200C, 0xEFBEADDEu);       /* CRC32 of debug file (unchecked) */
    memcpy(p + 0x2200, "\0.text\0.gnu_debuglink\0.shstrtab\0", 33);
    put_shdr64(p, 0x200 + 64 * 1, 1, 1, 6, 0x401000, 0x1000, 0x100, 0, 0);
    put_shdr64(p, 0x200 + 64 * 2, 7, 1, 2, 0, 0x2000, 16, 0, 0);
    put_shdr64(p, 0x200 + 64 * 3, 22, 3, 0, 0, 0x2200, 33, 0, 0);
}
/* Minimal ELF64 with .gnu_debugaltlink: name + 20-byte build-id tail. */
static void build_elf64_debugaltlink(uint8_t *p) {
    int i;
    memset(p, 0, 0x2400);
    memcpy(p, "\x7f" "ELF", 4);
    p[4] = 2; p[5] = 1; p[6] = 1;
    put16le(p, 16, 2);
    put16le(p, 18, 0x3E);
    put32le(p, 20, 1);
    put64le(p, 24, 0x401000);
    put64le(p, 40, 0x200);
    put16le(p, 52, 64);
    put16le(p, 58, 64);
    put16le(p, 60, 4);          /* shnum: null, .text, .gnu_debugaltlink, .shstrtab */
    put16le(p, 62, 3);          /* shstrndx */
    p[0x1000] = 0xC3;
    memcpy(p + 0x2000, "hello.debug", 12); /* incl NUL */
    for (i = 0; i < 20; i++) p[0x200C + i] = (uint8_t)(0x10 + i); /* build-id tail */
    memcpy(p + 0x2200, "\0.text\0.gnu_debugaltlink\0.shstrtab\0", 36);
    put_shdr64(p, 0x200 + 64 * 1, 1, 1, 6, 0x401000, 0x1000, 0x100, 0, 0);
    put_shdr64(p, 0x200 + 64 * 2, 7, 1, 2, 0, 0x2000, 32, 0, 0);
    put_shdr64(p, 0x200 + 64 * 3, 26, 3, 0, 0, 0x2200, 36, 0, 0);
}
/* Minimal ELF64 with .init_array/.preinit_array/.fini_array pointer
   tables into .text. */
static void build_elf64_ctors(uint8_t *p) {
    memset(p, 0, 0x2400);
    memcpy(p, "\x7f" "ELF", 4);
    p[4] = 2; p[5] = 1; p[6] = 1;
    put16le(p, 16, 2);
    put16le(p, 18, 0x3E);
    put32le(p, 20, 1);
    put64le(p, 24, 0x401000);
    put64le(p, 40, 0x200);
    put16le(p, 52, 64);
    put16le(p, 58, 64);
    put16le(p, 60, 6);          /* shnum */
    put16le(p, 62, 5);          /* shstrndx */
    p[0x1000] = 0xC3;
    put64le(p, 0x2000, 0x401000); put64le(p, 0x2008, 0x401080); /* .init_array */
    put64le(p, 0x2100, 0x401040);                                 /* .preinit_array */
    put64le(p, 0x2200, 0x4010C0);                                 /* .fini_array */
    memcpy(p + 0x2300, "\0.text\0.init_array\0.preinit_array\0.fini_array\0.shstrtab\0", 56);
    put_shdr64(p, 0x200 + 64 * 1, 1, 1, 6, 0x401000, 0x1000, 0x200, 0, 0);
    put_shdr64(p, 0x200 + 64 * 2, 7, 14, 3, 0x402000, 0x2000, 16, 0, 0);
    put_shdr64(p, 0x200 + 64 * 3, 19, 16, 3, 0x402100, 0x2100, 8, 0, 0);
    put_shdr64(p, 0x200 + 64 * 4, 34, 15, 3, 0x402200, 0x2200, 8, 0, 0);
    put_shdr64(p, 0x200 + 64 * 5, 46, 3, 0, 0, 0x2300, 56, 0, 0);
}
/* Minimal ELF64 with one PT_DYNAMIC segment: DT_NEEDED libfoo.so +
   libSystem.so (DT_STRTAB listed between them), NULL-terminated. */
static void build_elf64_needed(uint8_t *p) {
    memset(p, 0, 0x2400);
    memcpy(p, "\x7f" "ELF", 4);
    p[4] = 2; p[5] = 1; p[6] = 1;
    put16le(p, 16, 3);          /* ET_DYN */
    put16le(p, 18, 0x3E);
    put32le(p, 20, 1);
    put64le(p, 24, 0x401000);
    put64le(p, 32, 0x1000);     /* e_phoff */
    put64le(p, 40, 0x200);      /* e_shoff */
    put16le(p, 52, 64);
    put16le(p, 54, 56);         /* e_phentsize */
    put16le(p, 56, 1);          /* e_phnum */
    put16le(p, 58, 64);         /* e_shentsize */
    put16le(p, 60, 4);          /* e_shnum */
    put16le(p, 62, 3);          /* e_shstrndx */
    p[0x1000 + 0] = 2;          /* PT_DYNAMIC */
    put32le(p, 0x1000 + 8, 0x2000);      /* p_offset */
    put64le(p, 0x1000 + 16, 0x402000);   /* p_vaddr */
    put64le(p, 0x1000 + 32, 64);         /* p_filesz: 4 entries */
    /* dynamic entries @0x2000: NEEDED 1, STRTAB, NEEDED 11, NULL */
    put64le(p, 0x2000, 1); put64le(p, 0x2008, 1);
    put64le(p, 0x2010, 5); put64le(p, 0x2018, 0x402100);
    put64le(p, 0x2020, 1); put64le(p, 0x2028, 11);
    put64le(p, 0x2030, 0); put64le(p, 0x2038, 0);
    memcpy(p + 0x2100, "\0libfoo.so\0libSystem.so\0", 24); /* .dynstr @0x402100 */
    memcpy(p + 0x2200, "\0.text\0.dynstr\0.shstrtab\0", 25);
    put_shdr64(p, 0x200 + 64 * 1, 1, 1, 6, 0x401000, 0x1000, 0x100, 0, 0);
    put_shdr64(p, 0x200 + 64 * 2, 7, 3, 2, 0x402100, 0x2100, 24, 0, 0);
    put_shdr64(p, 0x200 + 64 * 3, 15, 3, 0, 0, 0x2200, 25, 0, 0);
}
/* Minimal ELF64 with .gnu.version/.gnu.version_d/.gnu.version_r and a
   PT_DYNAMIC carrying DT_VERSYM/VERDEF/VERNEED. Dynsyms: [1] undefined
   imported_func (VERNEED ndx 3), [2] defined_func (VERDEF ndx 2, default),
   [3] old_func (VERDEF ndx 4, hidden), [4] plain_func (ndx 1, unversioned). */
static void build_elf64_versym(uint8_t *p) {
    memset(p, 0, 0x2400);
    memcpy(p, "\x7f" "ELF", 4);
    p[4] = 2; p[5] = 1; p[6] = 1;
    put16le(p, 16, 3);          /* ET_DYN */
    put16le(p, 18, 0x3E);
    put32le(p, 20, 1);
    put64le(p, 24, 0x401000);
    put64le(p, 32, 0x1000);     /* e_phoff */
    put64le(p, 40, 0x200);      /* e_shoff */
    put16le(p, 52, 64);
    put16le(p, 54, 56);         /* e_phentsize */
    put16le(p, 56, 1);          /* e_phnum */
    put16le(p, 58, 64);         /* e_shentsize */
    put16le(p, 60, 8);          /* e_shnum */
    put16le(p, 62, 7);          /* e_shstrndx */
    p[0x1000] = 0xC3;
    p[0x1000 + 0] = 2;          /* PT_DYNAMIC phdr */
    put32le(p, 0x1000 + 8, 0x2000);
    put64le(p, 0x1000 + 16, 0x402500);
    put64le(p, 0x1000 + 32, 96);
    /* dynsym @0x400 (24B each): st_name, st_info, st_shndx, st_value */
    put32le(p, 0x400 + 24 + 0, 1);  p[0x400 + 24 + 4] = 0x12;                 /* [1] undef */
    put32le(p, 0x400 + 48 + 0, 15); p[0x400 + 48 + 4] = 0x12;
    put16le(p, 0x400 + 48 + 6, 1);  put64le(p, 0x400 + 48 + 8, 0x401000);     /* [2] defined */
    put32le(p, 0x400 + 72 + 0, 28); p[0x400 + 72 + 4] = 0x12;
    put16le(p, 0x400 + 72 + 6, 1);  put64le(p, 0x400 + 72 + 8, 0x401010);     /* [3] defined */
    put32le(p, 0x400 + 96 + 0, 37); p[0x400 + 96 + 4] = 0x12;
    put16le(p, 0x400 + 96 + 6, 1);  put64le(p, 0x400 + 96 + 8, 0x401020);     /* [4] defined */
    memcpy(p + 0x500, "\0imported_func\0defined_func\0old_func\0plain_func\0"
                      "MYLIB_1.0\0MYLIB_0.9\0GLIBC_2.2.5\0libc.so.6\0", 90);
    /* .gnu.version @0x600: 5 halfwords */
    put16le(p, 0x600 + 0, 0);
    put16le(p, 0x600 + 2, 3);
    put16le(p, 0x600 + 4, 2);
    put16le(p, 0x600 + 6, 0x8004);
    put16le(p, 0x600 + 8, 1);
    /* VERDEF @0x700: 3 entries of 28B (verdef 20 + verdaux 8) */
    put16le(p, 0x700 + 0, 1); put16le(p, 0x700 + 2, 1); /* base */
    put16le(p, 0x700 + 4, 1); put16le(p, 0x700 + 6, 1);
    put32le(p, 0x700 + 12, 20); put32le(p, 0x700 + 16, 28);
    put32le(p, 0x700 + 20, 48);
    put16le(p, 0x700 + 28 + 0, 1); put16le(p, 0x700 + 28 + 4, 2); /* MYLIB_1.0 */
    put32le(p, 0x700 + 28 + 12, 20); put32le(p, 0x700 + 28 + 16, 28);
    put32le(p, 0x700 + 28 + 20, 48);
    put16le(p, 0x700 + 56 + 0, 1); put16le(p, 0x700 + 56 + 4, 4); /* MYLIB_0.9 */
    put32le(p, 0x700 + 56 + 12, 20); put32le(p, 0x700 + 56 + 16, 0);
    put32le(p, 0x700 + 56 + 20, 58);
    /* VERNEED @0x800: 1 entry (16B) + vernaux (20B) */
    put16le(p, 0x800 + 0, 1); put16le(p, 0x800 + 2, 1);
    put32le(p, 0x800 + 4, 80); put32le(p, 0x800 + 8, 16); put32le(p, 0x800 + 12, 0);
    put16le(p, 0x800 + 16 + 8, 3); put32le(p, 0x800 + 16 + 12, 68);
    /* dynamic entries @0x2000 */
    put64le(p, 0x2000, 0x6ffffff0ULL); put64le(p, 0x2008, 0x402200); /* VERSYM */
    put64le(p, 0x2010, 0x6ffffffcULL); put64le(p, 0x2018, 0x402300); /* VERDEF */
    put64le(p, 0x2020, 0x6ffffffdULL); put64le(p, 0x2028, 3);        /* VERDEFNUM */
    put64le(p, 0x2030, 0x6ffffffeULL); put64le(p, 0x2038, 0x402400); /* VERNEED */
    put64le(p, 0x2040, 0x6fffffffULL); put64le(p, 0x2048, 1);        /* VERNEEDNUM */
    put64le(p, 0x2050, 0); put64le(p, 0x2058, 0);
    memcpy(p + 0x2200, "\0.text\0.dynsym\0.dynstr\0.gnu.version\0.gnu.version_d\0.gnu.version_r\0.shstrtab\0", 76);
    put_shdr64(p, 0x200 + 64 * 1, 1, 1, 6, 0x401000, 0x1000, 0x100, 0, 0);
    put_shdr64(p, 0x200 + 64 * 2, 7, 11, 2, 0x402000, 0x400, 120, 3, 24);
    put_shdr64(p, 0x200 + 64 * 3, 15, 3, 2, 0x402100, 0x500, 90, 0, 0);
    put_shdr64(p, 0x200 + 64 * 4, 23, 0x6fffffffu, 2, 0x402200, 0x600, 10, 2, 2);
    put_shdr64(p, 0x200 + 64 * 5, 36, 0x6ffffffdu, 2, 0x402300, 0x700, 84, 3, 0);
    put_shdr64(p, 0x200 + 64 * 6, 51, 0x6ffffffeu, 2, 0x402400, 0x800, 36, 3, 0);
    put_shdr64(p, 0x200 + 64 * 7, 66, 3, 0, 0, 0x2200, 76, 0, 0);
}
/* Minimal ELF64 with PT_DYNAMIC DT_INIT/DT_FINI and a dynsym _init at
   the DT_INIT address (dedupe: only one _init may surface). */
static void build_elf64_initfini(uint8_t *p) {
    memset(p, 0, 0x2400);
    memcpy(p, "\x7f" "ELF", 4);
    p[4] = 2; p[5] = 1; p[6] = 1;
    put16le(p, 16, 3);          /* ET_DYN */
    put16le(p, 18, 0x3E);
    put32le(p, 20, 1);
    put64le(p, 24, 0x401000);
    put64le(p, 32, 0x1000);     /* e_phoff */
    put64le(p, 40, 0x200);      /* e_shoff */
    put16le(p, 52, 64);
    put16le(p, 54, 56);         /* e_phentsize */
    put16le(p, 56, 1);          /* e_phnum */
    put16le(p, 58, 64);         /* e_shentsize */
    put16le(p, 60, 5);          /* e_shnum */
    put16le(p, 62, 4);          /* e_shstrndx */
    p[0x1000 + 0] = 2;          /* PT_DYNAMIC */
    put32le(p, 0x1000 + 8, 0x2000);
    put64le(p, 0x1000 + 16, 0x402000);
    put64le(p, 0x1000 + 32, 48);
    put64le(p, 0x2000, 12); put64le(p, 0x2008, 0x401080); /* DT_INIT */
    put64le(p, 0x2010, 13); put64le(p, 0x2018, 0x4010C0); /* DT_FINI */
    put64le(p, 0x2020, 0);  put64le(p, 0x2028, 0);
    /* dynsym[1] _init at 0x401080 */
    put32le(p, 0x400 + 24 + 0, 1); p[0x400 + 24 + 4] = 0x12;
    put16le(p, 0x400 + 24 + 6, 1); put64le(p, 0x400 + 24 + 8, 0x401080);
    memcpy(p + 0x500, "\0_init\0", 7);
    memcpy(p + 0x2200, "\0.text\0.dynsym\0.dynstr\0.shstrtab\0", 33);
    put_shdr64(p, 0x200 + 64 * 1, 1, 1, 6, 0x401000, 0x1000, 0x100, 0, 0);
    put_shdr64(p, 0x200 + 64 * 2, 7, 11, 2, 0x402000, 0x400, 48, 3, 24);
    put_shdr64(p, 0x200 + 64 * 3, 15, 3, 2, 0x402100, 0x500, 7, 0, 0);
    put_shdr64(p, 0x200 + 64 * 4, 23, 3, 0, 0, 0x2200, 33, 0, 0);
}
/* Minimal ELF64 with PT_DYNAMIC: DT_NEEDED libfoo.so + DT_RUNPATH /opt/lib */
static void build_elf64_rpath(uint8_t *p) {
    memset(p, 0, 0x2400);
    memcpy(p, "\x7f" "ELF", 4);
    p[4] = 2; p[5] = 1; p[6] = 1;
    put16le(p, 16, 3);          /* ET_DYN */
    put16le(p, 18, 0x3E);
    put32le(p, 20, 1);
    put64le(p, 24, 0x401000);
    put64le(p, 32, 0x1000);     /* e_phoff */
    put64le(p, 40, 0x200);      /* e_shoff */
    put16le(p, 52, 64);
    put16le(p, 54, 56);         /* e_phentsize */
    put16le(p, 56, 1);          /* e_phnum */
    put16le(p, 58, 64);         /* e_shentsize */
    put16le(p, 60, 4);          /* e_shnum */
    put16le(p, 62, 3);          /* e_shstrndx */
    p[0x1000 + 0] = 2;          /* PT_DYNAMIC */
    put32le(p, 0x1000 + 8, 0x2000);
    put64le(p, 0x1000 + 16, 0x402000);
    put64le(p, 0x1000 + 32, 64);
    /* dynamic entries @0x2000: NEEDED 1, STRTAB, RUNPATH 11, NULL */
    put64le(p, 0x2000, 1);  put64le(p, 0x2008, 1);
    put64le(p, 0x2010, 5);  put64le(p, 0x2018, 0x402100);
    put64le(p, 0x2020, 29); put64le(p, 0x2028, 11); /* DT_RUNPATH */
    put64le(p, 0x2030, 0);  put64le(p, 0x2038, 0);
    memcpy(p + 0x2100, "\0libfoo.so\0/opt/lib\0", 20); /* .dynstr @0x402100 */
    memcpy(p + 0x2200, "\0.text\0.dynstr\0.shstrtab\0", 25);
    put_shdr64(p, 0x200 + 64 * 1, 1, 1, 6, 0x401000, 0x1000, 0x100, 0, 0);
    put_shdr64(p, 0x200 + 64 * 2, 7, 3, 2, 0x402100, 0x2100, 20, 0, 0);
    put_shdr64(p, 0x200 + 64 * 3, 15, 3, 0, 0, 0x2200, 25, 0, 0);
}
/* Minimal ELF64 with PT_DYNAMIC: DT_NEEDED libfoo.so + DT_SONAME libfoo.so.1 */
static void build_elf64_soname(uint8_t *p) {
    memset(p, 0, 0x2400);
    memcpy(p, "\x7f" "ELF", 4);
    p[4] = 2; p[5] = 1; p[6] = 1;
    put16le(p, 16, 3);          /* ET_DYN */
    put16le(p, 18, 0x3E);
    put32le(p, 20, 1);
    put64le(p, 24, 0x401000);
    put64le(p, 32, 0x1000);     /* e_phoff */
    put64le(p, 40, 0x200);      /* e_shoff */
    put16le(p, 52, 64);
    put16le(p, 54, 56);         /* e_phentsize */
    put16le(p, 56, 1);          /* e_phnum */
    put16le(p, 58, 64);         /* e_shentsize */
    put16le(p, 60, 4);          /* e_shnum */
    put16le(p, 62, 3);          /* e_shstrndx */
    p[0x1000 + 0] = 2;          /* PT_DYNAMIC */
    put32le(p, 0x1000 + 8, 0x2000);
    put64le(p, 0x1000 + 16, 0x402000);
    put64le(p, 0x1000 + 32, 64);
    /* dynamic entries @0x2000: NEEDED 1, STRTAB, SONAME 11, NULL */
    put64le(p, 0x2000, 1);  put64le(p, 0x2008, 1);
    put64le(p, 0x2010, 5);  put64le(p, 0x2018, 0x402100);
    put64le(p, 0x2020, 14); put64le(p, 0x2028, 11); /* DT_SONAME */
    put64le(p, 0x2030, 0);  put64le(p, 0x2038, 0);
    memcpy(p + 0x2100, "\0libfoo.so\0libfoo.so.1\0", 23); /* .dynstr @0x402100 */
    memcpy(p + 0x2200, "\0.text\0.dynstr\0.shstrtab\0", 25);
    put_shdr64(p, 0x200 + 64 * 1, 1, 1, 6, 0x401000, 0x1000, 0x100, 0, 0);
    put_shdr64(p, 0x200 + 64 * 2, 7, 3, 2, 0x402100, 0x2100, 23, 0, 0);
    put_shdr64(p, 0x200 + 64 * 3, 15, 3, 0, 0, 0x2200, 25, 0, 0);
}
static void test_parse_pe(void) {
    uint8_t p64[0x400], p32[0x600];
    size_t t;
    build_pe64(p64);
    build_pe32(p32);
    /* full PE32+ */
    {
        BinaryFile b;
        Insn in;
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, p64, sizeof p64));
        CHECK(b.format == BIN_PE64 && b.arch == ARCH_X86_64 && b.is64);
        CHECK(b.entry == 0x140001000ULL && b.image_base == 0x140000000ULL);
        CHECK(b.nsec == 1);
        CHECK(!strcmp(b.secs[0].name, ".text"));
        CHECK(b.secs[0].vaddr == 0x140001000ULL);
        CHECK(b.secs[0].file_off == 0x200 && b.secs[0].file_size == 0x200);
        CHECK((b.secs[0].flags & (BIN_SEC_EXEC | BIN_SEC_READ | BIN_SEC_ALLOC)) ==
              (BIN_SEC_EXEC | BIN_SEC_READ | BIN_SEC_ALLOC));
        memset(&in, 0, sizeof in);
        CHECK(disasm_at_off(&b, 0x200, &in) >= 1 && !strcmp(in.mnemonic, "push"));
        {
            size_t off = 0;
            uint64_t va = 0;
            CHECK(binary_va_to_off(&b, 0x140001000ULL, &off) && off == 0x200);
            CHECK(binary_off_to_va(&b, 0x200, &va) && va == 0x140001000ULL);
        }
        binary_free(&b);
    }
    /* full PE32 */
    {
        BinaryFile b;
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, p32, sizeof p32));
        CHECK(b.format == BIN_PE32 && b.arch == ARCH_X86 && !b.is64);
        CHECK(b.entry == 0x401000 && b.image_base == 0x400000);
        CHECK(b.nsec == 2);
        CHECK(!strcmp(b.secs[1].name, ".data"));
        CHECK((b.secs[1].flags & (BIN_SEC_WRITE | BIN_SEC_READ | BIN_SEC_ALLOC)) ==
              (BIN_SEC_WRITE | BIN_SEC_READ | BIN_SEC_ALLOC));
        CHECK(!(b.secs[1].flags & BIN_SEC_EXEC));
        binary_free(&b);
    }
    /* PE32+ imports: named + ordinal thunks become DLL!Name symbols at
       their IAT slots (structures at RVA 0x1100 inside .text raw space) */
    {
        uint8_t imp[sizeof p64];
        BinaryFile b;
        int found_named = 0, found_ord = 0, i;
        memcpy(imp, p64, sizeof imp);
        put32le(imp, 0x58 + 108, 16);         /* NumberOfRvaAndSizes */
        put32le(imp, 0x58 + 112 + 8, 0x1100); /* import directory RVA */
        put32le(imp, 0x58 + 112 + 12, 40);    /* import directory size */
        put32le(imp, 0x300 + 0, 0x1140);      /* descriptor: OriginalFirstThunk */
        put32le(imp, 0x300 + 12, 0x1180);     /* descriptor: Name */
        put32le(imp, 0x300 + 16, 0x1160);     /* descriptor: FirstThunk */
        put64le(imp, 0x340, 0x11A0);          /* ILT[0]: hint/name RVA */
        put64le(imp, 0x348, 0x800000000000002AULL); /* ILT[1]: ordinal 42 */
        put64le(imp, 0x350, 0);
        put64le(imp, 0x360, 0x11A0);          /* IAT mirrors ILT */
        put64le(imp, 0x368, 0x800000000000002AULL);
        put64le(imp, 0x370, 0);
        memcpy(imp + 0x380, "KERNEL32.dll", 13); /* RVA 0x1180 incl NUL */
        put16le(imp, 0x3A0, 0);               /* hint */
        memcpy(imp + 0x3A2, "CreateFileA", 12);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, imp, sizeof imp));
        CHECK(b.nsym >= 2);
        for (i = 0; i < b.nsym; i++) {
            if (!strcmp(b.syms[i].name, "KERNEL32.dll!CreateFileA") &&
                b.syms[i].addr == 0x140000000ULL + 0x1160 && b.syms[i].type == 2 && b.syms[i].defined) found_named = 1;
            if (!strcmp(b.syms[i].name, "KERNEL32.dll#42") &&
                b.syms[i].addr == 0x140000000ULL + 0x1168) found_ord = 1;
        }
        CHECK(found_named && found_ord);
        binary_free(&b);
    }
    /* PE32+ delay-load imports (directory 13): DLL!Name symbols at the
       delay IAT slots; both RVA-form and VA-form (grAttrs bit0) descriptors */
    {
        uint8_t imp[sizeof p64];
        BinaryFile b;
        int found_named = 0, found_ord = 0, i, va_form;
        for (va_form = 0; va_form <= 1; va_form++) {
            uint32_t bias = va_form ? 0x40000000u : 0u; /* low32 of image base */
            found_named = found_ord = 0;
            memcpy(imp, p64, sizeof imp);
            put32le(imp, 0x58 + 108, 16);                 /* NumberOfRvaAndSizes */
            put32le(imp, 0x58 + 112 + 13 * 8, 0x1100);    /* delay-load dir RVA */
            put32le(imp, 0x300 + 0, (uint32_t)va_form);   /* grAttrs */
            put32le(imp, 0x300 + 4, bias + 0x1180);       /* szName */
            put32le(imp, 0x300 + 12, bias + 0x1160);      /* pIAT */
            put32le(imp, 0x300 + 16, bias + 0x1140);      /* pINT */
            put64le(imp, 0x340, 0x11A0);                  /* INT[0]: hint/name */
            put64le(imp, 0x348, 0x800000000000002AULL);   /* INT[1]: ordinal 42 */
            put64le(imp, 0x350, 0);
            memcpy(imp + 0x380, "ucrtbase.dll", 13);      /* RVA 0x1180 */
            put16le(imp, 0x3A0, 0);
            memcpy(imp + 0x3A2, "malloc", 7);             /* RVA 0x11A0 */
            memset(&b, 0, sizeof b);
            CHECK(binary_parse(&b, imp, sizeof imp));
            for (i = 0; i < b.nsym; i++) {
                if (!strcmp(b.syms[i].name, "ucrtbase.dll!malloc") &&
                    b.syms[i].addr == 0x140000000ULL + 0x1160 && b.syms[i].defined) found_named = 1;
                if (!strcmp(b.syms[i].name, "ucrtbase.dll#42") &&
                    b.syms[i].addr == 0x140000000ULL + 0x1168) found_ord = 1;
            }
            CHECK(found_named && found_ord);
            binary_free(&b);
        }
    }
    /* PE32+ exports (directory 0): named exports at their RVAs, the
       unnamed middle function surfaces as ordinal_<base+idx> */
    {
        uint8_t exp[sizeof p64];
        BinaryFile b;
        int found_a = 0, found_b = 0, found_o = 0, i;
        memcpy(exp, p64, sizeof exp);
        put32le(exp, 0x58 + 108, 16);
        put32le(exp, 0x58 + 112 + 0, 0x1100); /* export directory RVA */
        put32le(exp, 0x58 + 112 + 4, 0xC8);   /* export directory size */
        put32le(exp, 0x300 + 12, 0x1180);     /* Name RVA */
        put32le(exp, 0x300 + 16, 1);          /* ordinal Base */
        put32le(exp, 0x300 + 20, 3);          /* NumberOfFunctions */
        put32le(exp, 0x300 + 24, 2);          /* NumberOfNames */
        put32le(exp, 0x300 + 28, 0x1140);     /* AddressOfFunctions */
        put32le(exp, 0x300 + 32, 0x1160);     /* AddressOfNames */
        put32le(exp, 0x300 + 36, 0x1170);     /* AddressOfNameOrdinals */
        put32le(exp, 0x340 + 0, 0x1050);      /* functions[0] */
        put32le(exp, 0x340 + 4, 0x1060);      /* functions[1] (unnamed) */
        put32le(exp, 0x340 + 8, 0x1070);      /* functions[2] */
        put32le(exp, 0x360 + 0, 0x1190);      /* names[0] -> alpha_func */
        put32le(exp, 0x360 + 4, 0x11A0);      /* names[1] -> beta_var */
        put16le(exp, 0x370 + 0, 0);           /* ordinals[0] = 0 */
        put16le(exp, 0x370 + 2, 2);           /* ordinals[1] = 2 */
        memcpy(exp + 0x380, "test.dll", 9);   /* RVA 0x1180 */
        memcpy(exp + 0x390, "alpha_func", 11);/* RVA 0x1190 */
        memcpy(exp + 0x3A0, "beta_var", 9);   /* RVA 0x11A0 */
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, exp, sizeof exp));
        for (i = 0; i < b.nsym; i++) {
            if (!strcmp(b.syms[i].name, "alpha_func") &&
                b.syms[i].addr == 0x140000000ULL + 0x1050 && b.syms[i].type == 2 && b.syms[i].defined) found_a = 1;
            if (!strcmp(b.syms[i].name, "beta_var") &&
                b.syms[i].addr == 0x140000000ULL + 0x1070) found_b = 1;
            if (!strcmp(b.syms[i].name, "ordinal_2") &&
                b.syms[i].addr == 0x140000000ULL + 0x1060) found_o = 1;
        }
        CHECK(found_a && found_b && found_o);
        binary_free(&b);
    }
    /* PE32+ named forwarder: function RVA inside the export directory
       range names the target DLL export in parentheses */
    {
        uint8_t fwd[sizeof p64];
        BinaryFile b;
        int found_f = 0, found_bare = 0, i;
        memcpy(fwd, p64, sizeof fwd);
        put32le(fwd, 0x58 + 108, 16);
        put32le(fwd, 0x58 + 112 + 0, 0x1100); /* export directory RVA */
        put32le(fwd, 0x58 + 112 + 4, 0xC8);   /* export directory size */
        put32le(fwd, 0x300 + 12, 0x1180);
        put32le(fwd, 0x300 + 16, 1);
        put32le(fwd, 0x300 + 20, 3);
        put32le(fwd, 0x300 + 24, 2);
        put32le(fwd, 0x300 + 28, 0x1140);
        put32le(fwd, 0x300 + 32, 0x1160);
        put32le(fwd, 0x300 + 36, 0x1170);
        put32le(fwd, 0x340 + 0, 0x1050);
        put32le(fwd, 0x340 + 8, 0x11B0);      /* functions[2]: forwarder string RVA */
        put32le(fwd, 0x360 + 0, 0x1190);
        put32le(fwd, 0x360 + 4, 0x11A0);
        put16le(fwd, 0x370 + 0, 0);
        put16le(fwd, 0x370 + 2, 2);
        memcpy(fwd + 0x380, "test.dll", 9);
        memcpy(fwd + 0x390, "alpha_func", 11);
        memcpy(fwd + 0x3A0, "beta_var", 9);
        memcpy(fwd + 0x3B0, "NTDLL.RtlFoo", 13); /* RVA 0x11B0, inside export range */
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, fwd, sizeof fwd));
        for (i = 0; i < b.nsym; i++) {
            if (!strcmp(b.syms[i].name, "beta_var (NTDLL.RtlFoo)") &&
                b.syms[i].addr == 0x140000000ULL + 0x11B0) found_f = 1;
            if (!strcmp(b.syms[i].name, "beta_var")) found_bare = 1;
        }
        CHECK(found_f && !found_bare);
        binary_free(&b);
    }
    /* PE32+ TLS directory (directory 9): callback array VAs become
       tls_callback_N FUNC symbols */
    {
        uint8_t tls[sizeof p64];
        BinaryFile b;
        int found0 = 0, found1 = 0, i;
        memcpy(tls, p64, sizeof tls);
        put32le(tls, 0x58 + 108, 16);
        put32le(tls, 0x58 + 112 + 72, 0x1100); /* TLS directory RVA */
        put32le(tls, 0x58 + 112 + 76, 40);     /* TLS directory size */
        put64le(tls, 0x300 + 24, 0x140001180ULL); /* AddressOfCallBacks VA */
        put64le(tls, 0x380 + 0, 0x140001050ULL);  /* callbacks[0] */
        put64le(tls, 0x380 + 8, 0x140001060ULL);  /* callbacks[1] */
        /* callbacks[2] left zero: terminator */
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, tls, sizeof tls));
        for (i = 0; i < b.nsym; i++) {
            if (!strcmp(b.syms[i].name, "tls_callback_0") &&
                b.syms[i].addr == 0x140001050ULL && b.syms[i].type == 2 && b.syms[i].defined) found0 = 1;
            if (!strcmp(b.syms[i].name, "tls_callback_1") &&
                b.syms[i].addr == 0x140001060ULL) found1 = 1;
        }
        CHECK(found0 && found1);
        binary_free(&b);
    }
    /* PE32+ certificate table (directory 4, FILE OFFSET not RVA):
       WIN_CERTIFICATE dwLength validated, range recorded as codesig */
    {
        uint8_t cert[sizeof p64];
        BinaryFile b;
        memcpy(cert, p64, sizeof cert);
        put32le(cert, 0x58 + 108, 16);
        put32le(cert, 0x58 + 112 + 32, 0x380); /* cert table FILE offset */
        put32le(cert, 0x58 + 112 + 36, 16);    /* cert table size */
        put32le(cert, 0x380 + 0, 16);          /* dwLength */
        put16le(cert, 0x380 + 4, 0x0200);      /* wRevision */
        put16le(cert, 0x380 + 6, 0x0002);      /* wCertificateType = PKCS */
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, cert, sizeof cert));
        CHECK(b.codesig_off == 0x380 && b.codesig_size == 16);
        binary_free(&b);
    }
    /* PE32+ load config GuardCF table (directory 10): entry VAs seed
       fstarts (x64 offsets: table +128, count +136) */
    {
        uint8_t lc[sizeof p64];
        BinaryFile b;
        BinFunction *fs = NULL;
        int nf, i;
        int g0 = 0, g1 = 0;
        memcpy(lc, p64, sizeof lc);
        put32le(lc, 0x58 + 108, 16);
        put32le(lc, 0x58 + 112 + 80, 0x1140); /* load-config directory RVA */
        put32le(lc, 0x58 + 112 + 84, 144);    /* load-config directory size */
        put32le(lc, 0x340 + 0, 144);          /* struct Size */
        put64le(lc, 0x340 + 128, 0x140001180ULL); /* GuardCFFunctionTable VA */
        put64le(lc, 0x340 + 136, 2);              /* GuardCFFunctionCount */
        put64le(lc, 0x380 + 0, 0x140001050ULL);   /* table[0] */
        put64le(lc, 0x380 + 8, 0x140001060ULL);   /* table[1] */
        lc[0x250] = 0x55; lc[0x251] = 0x48; lc[0x252] = 0x89; lc[0x253] = 0xE5; /* scan bait at table[0] */
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, lc, sizeof lc));
        CHECK(b.nfstarts == 2 && b.fstarts[0] == 0x140001050ULL && b.fstarts[1] == 0x140001060ULL);
        nf = analysis_functions(&b, &fs);
        for (i = 0; i < nf; i++) {
            if (fs[i].addr == 0x140001050ULL && fs[i].source == 5) g0 = 1;
            if (fs[i].addr == 0x140001060ULL && fs[i].source == 5) g1 = 1;
        }
        CHECK(g0 && g1);
        free(fs);
        binary_free(&b);
    }
    /* PE32 load config GuardCF (DWORD table @+80, count @+84) */
    {
        uint8_t lc[sizeof p32];
        BinaryFile b;
        BinFunction *fs = NULL;
        int nf, i;
        int g0 = 0, g1 = 0;
        memcpy(lc, p32, sizeof lc);
        put32le(lc, 0x58 + 92, 16);                    /* NumberOfRvaAndSizes */
        put32le(lc, 0x58 + 96 + 80, 0x2040);           /* load-config RVA */
        put32le(lc, 0x58 + 96 + 84, 88);               /* load-config size */
        put32le(lc, 0x440 + 0, 88);                    /* struct Size */
        put32le(lc, 0x440 + 80, 0x402080);             /* GuardCFFunctionTable VA (.data RVA 0x2080) */
        put32le(lc, 0x440 + 84, 2);                    /* GuardCFFunctionCount */
        put32le(lc, 0x480 + 0, 0x401050);              /* table[0] */
        put32le(lc, 0x480 + 4, 0x401060);              /* table[1] */
        lc[0x250] = 0x55; lc[0x251] = 0x89; lc[0x252] = 0xE5; /* scan bait */
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, lc, sizeof lc));
        CHECK(b.nfstarts == 2 && b.fstarts[0] == 0x401050 && b.fstarts[1] == 0x401060);
        nf = analysis_functions(&b, &fs);
        for (i = 0; i < nf; i++) {
            if (fs[i].addr == 0x401050 && fs[i].source == 5) g0 = 1;
            if (fs[i].addr == 0x401060 && fs[i].source == 5) g1 = 1;
        }
        CHECK(g0 && g1);
        free(fs);
        binary_free(&b);
    }
    /* PE32+ debug directory (directory 6): CodeView RSDS path surfaces */
    {
        uint8_t dbg[sizeof p64];
        BinaryFile b;
        memcpy(dbg, p64, sizeof dbg);
        put32le(dbg, 0x58 + 108, 16);
        put32le(dbg, 0x58 + 112 + 48, 0x1100); /* debug directory RVA */
        put32le(dbg, 0x58 + 112 + 52, 28);     /* debug directory size */
        put32le(dbg, 0x300 + 12, 2);           /* Type = CODEVIEW */
        put32le(dbg, 0x300 + 16, 35);          /* SizeOfData */
        put32le(dbg, 0x300 + 24, 0x340);       /* PointerToRawData */
        memcpy(dbg + 0x340, "RSDS", 4);
        put32le(dbg, 0x340 + 20, 1);           /* age */
        memcpy(dbg + 0x340 + 24, "hello.pdb", 10); /* incl NUL */
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, dbg, sizeof dbg));
        CHECK(!strcmp(b.pdb_path, "hello.pdb"));
        binary_free(&b);
        for (t = 1; t < sizeof dbg; t += 7) {
            BinaryFile tb;
            memset(&tb, 0, sizeof tb);
            CHECK(binary_parse(&tb, dbg, t));
            binary_free(&tb);
        }
    }
    /* PE32+ .pdata (directory 3): begins seed functions with exact
       sizes (src=pdata); a call target strictly inside a range is bogus */
    {
        uint8_t pd[sizeof p64];
        BinaryFile b;
        BinFunction *fs = NULL;
        int nf, i;
        int f1 = 0, f2 = 0, junk = 0;
        memcpy(pd, p64, sizeof pd);
        put32le(pd, 0x58 + 108, 16);
        put32le(pd, 0x58 + 112 + 24, 0x1100); /* exception directory RVA */
        put32le(pd, 0x58 + 112 + 28, 36);     /* 3 entries * 12 bytes */
        put32le(pd, 0x300 + 0, 0x1010); put32le(pd, 0x300 + 4, 0x1080);
        put32le(pd, 0x300 + 12, 0x1090); put32le(pd, 0x300 + 16, 0x10C0);
        /* third entry left zero (padding terminator some linkers emit) */
        pd[0x210] = 0x55; pd[0x211] = 0x48; pd[0x212] = 0x89; pd[0x213] = 0xE5; pd[0x214] = 0xC3;
        pd[0x290] = 0x55; pd[0x291] = 0x48; pd[0x292] = 0x89; pd[0x293] = 0xE5; pd[0x294] = 0xC3;
        pd[0x241] = 0xE8; put32le(pd, 0x242, 0xA); /* call -> RVA 0x1050 (interior); odd file off keeps sweep parity */
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, pd, sizeof pd));
        nf = analysis_functions(&b, &fs);
        CHECK(nf >= 2);
        for (i = 0; i < nf; i++) {
            if (fs[i].addr == 0x140000000ULL + 0x1010 && fs[i].source == 4 && fs[i].size == 0x70) f1 = 1;
            if (fs[i].addr == 0x140000000ULL + 0x1090 && fs[i].source == 4 && fs[i].size == 0x30) f2 = 1;
            if (fs[i].addr == 0x140000000ULL + 0x1050) junk = 1;
        }
        CHECK(f1 && f2 && !junk);
        free(fs);
        binary_free(&b);
    }
    /* PE32 imports: 4-byte thunks via .data (structures at RVA 0x2100) */
    {
        uint8_t imp[sizeof p32];
        BinaryFile b;
        int found = 0, i;
        memcpy(imp, p32, sizeof imp);
        put32le(imp, 0x58 + 92, 16);
        put32le(imp, 0x58 + 96 + 8, 0x2100);
        put32le(imp, 0x58 + 96 + 12, 40);
        put32le(imp, 0x500 + 0, 0x2140);
        put32le(imp, 0x500 + 12, 0x2180);
        put32le(imp, 0x500 + 16, 0x2160);
        put32le(imp, 0x540, 0x21A0); put32le(imp, 0x544, 0);
        put32le(imp, 0x560, 0x21A0); put32le(imp, 0x564, 0);
        memcpy(imp + 0x580, "USER32.dll", 11);
        put16le(imp, 0x5A0, 0);
        memcpy(imp + 0x5A2, "MessageBoxA", 12);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, imp, sizeof imp));
        for (i = 0; i < b.nsym; i++)
            if (!strcmp(b.syms[i].name, "USER32.dll!MessageBoxA") &&
                b.syms[i].addr == 0x400000ULL + 0x2160) found = 1;
        CHECK(found);
        binary_free(&b);
        /* truncated inside the import structures: parses, no crash */
        for (t = 1; t < sizeof imp; t += 5) {
            BinaryFile tb;
            memset(&tb, 0, sizeof tb);
            CHECK(binary_parse(&tb, imp, t));
            binary_free(&tb);
        }
    }
    /* ELF64 PLT naming: .rela.plt stubs carry .dynsym names */
    {
        uint8_t ep[0x1400];
        BinaryFile b;
        int found_puts = 0, found_printf = 0, i;
        build_elf64_plt(ep);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, ep, sizeof ep));
        CHECK(b.format == BIN_ELF64 && b.arch == ARCH_X86_64);
        for (i = 0; i < b.nsym; i++) {
            if (!strcmp(b.syms[i].name, "puts") && b.syms[i].addr == 0x401010 &&
                b.syms[i].type == 2 && b.syms[i].defined) found_puts = 1;
            if (!strcmp(b.syms[i].name, "printf") && b.syms[i].addr == 0x401020) found_printf = 1;
        }
        CHECK(found_puts && found_printf);
        binary_free(&b);
        for (t = 1; t < sizeof ep; t += 7) {
            BinaryFile tb;
            memset(&tb, 0, sizeof tb);
            CHECK(binary_parse(&tb, ep, t));
            binary_free(&tb);
        }
    }
    /* ELF64 AArch64 PLT: 32-byte PLT0 names stubs at +32/+48; the BTI
       (24-byte entry) variant gets no stub names */
    {
        uint8_t ap[0x1400];
        BinaryFile b;
        int fp = 0, fpr = 0, i;
        build_elf64_pltaarch64(ap, 0);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, ap, sizeof ap));
        CHECK(b.format == BIN_ELF64 && b.arch == ARCH_ARM64);
        for (i = 0; i < b.nsym; i++) {
            if (!strcmp(b.syms[i].name, "puts") && b.syms[i].addr == 0x401020 &&
                b.syms[i].type == 2 && b.syms[i].defined) fp = 1;
            if (!strcmp(b.syms[i].name, "printf") && b.syms[i].addr == 0x401030) fpr = 1;
        }
        CHECK(fp && fpr);
        binary_free(&b);
        build_elf64_pltaarch64(ap, 1);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, ap, sizeof ap));
        fp = 0; fpr = 0;
        for (i = 0; i < b.nsym; i++) {
            if (!strcmp(b.syms[i].name, "puts") && b.syms[i].addr != 0) fp = 1;
            if (!strcmp(b.syms[i].name, "printf") && b.syms[i].addr != 0) fpr = 1;
        }
        CHECK(!fp && !fpr); /* BTI variant: no stub naming */
        binary_free(&b);
    }
    /* ELF64 AArch64 BTI PLT: .note.gnu.property BTI bit -> 24-byte entries */
    {
        uint8_t bp[0x1400];
        BinaryFile b;
        int fp = 0, fpr = 0, i;
        build_elf64_pltaarch64_bti(bp);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, bp, sizeof bp));
        for (i = 0; i < b.nsym; i++) {
            if (!strcmp(b.syms[i].name, "puts") && b.syms[i].addr == 0x401020 &&
                b.syms[i].type == 2 && b.syms[i].defined) fp = 1;
            if (!strcmp(b.syms[i].name, "printf") && b.syms[i].addr == 0x401038) fpr = 1;
        }
        CHECK(fp && fpr);
        binary_free(&b);
    }
    /* ELF64 .eh_frame_hdr: table starts seed discovery (src=fstarts) */
    {
        uint8_t em[0x2400];
        BinaryFile b;
        BinFunction *fs = NULL;
        int nf, i;
        int f1 = 0, f2 = 0, f3 = 0;
        build_elf64_ehframe(em);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, em, sizeof em));
        CHECK(b.nfstarts == 3);
        nf = analysis_functions(&b, &fs);
        CHECK(nf >= 3);
        for (i = 0; i < nf; i++) {
            if (fs[i].addr == 0x401000 && fs[i].source == 5) f1 = 1;
            if (fs[i].addr == 0x401080 && fs[i].source == 5) f2 = 1;
            if (fs[i].addr == 0x401120 && fs[i].source == 5) f3 = 1;
        }
        CHECK(f1 && f2 && f3);
        free(fs);
        binary_free(&b);
    }
    /* ELF64 build-id: .note.gnu.build-id descriptor hex-encoded */
    {
        uint8_t bm[0x2400];
        BinaryFile b;
        build_elf64_buildid(bm);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, bm, sizeof bm));
        CHECK(!strcmp(b.build_id, "000102030405060708090a0b0c0d0e0f10111213"));
        binary_free(&b);
    }
    /* ELF64 debugaltlink: .gnu_debugaltlink name surfaces */
    {
        uint8_t adm[0x2400];
        BinaryFile b;
        build_elf64_debugaltlink(adm);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, adm, sizeof adm));
        CHECK(!strcmp(b.debugaltlink, "hello.debug") && !b.debuglink[0]);
        binary_free(&b);
    }
    /* ELF64 debuglink: .gnu_debuglink name surfaces */
    {
        uint8_t dm[0x2400];
        BinaryFile b;
        build_elf64_debuglink(dm);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, dm, sizeof dm));
        CHECK(!strcmp(b.debuglink, "hello.debug"));
        binary_free(&b);
    }
    /* ELF64 ctor arrays: init/preinit/fini pointers become named symbols */
    {
        uint8_t cm[0x2400];
        BinaryFile b;
        int ia0 = 0, ia1 = 0, pa0 = 0, fa0 = 0, i;
        build_elf64_ctors(cm);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, cm, sizeof cm));
        for (i = 0; i < b.nsym; i++) {
            if (!strcmp(b.syms[i].name, "init_array_0") &&
                b.syms[i].addr == 0x401000 && b.syms[i].type == 2 && b.syms[i].defined) ia0 = 1;
            if (!strcmp(b.syms[i].name, "init_array_1") &&
                b.syms[i].addr == 0x401080) ia1 = 1;
            if (!strcmp(b.syms[i].name, "preinit_array_0") &&
                b.syms[i].addr == 0x401040) pa0 = 1;
            if (!strcmp(b.syms[i].name, "fini_array_0") &&
                b.syms[i].addr == 0x4010C0) fa0 = 1;
        }
        CHECK(ia0 && ia1 && pa0 && fa0);
        binary_free(&b);
    }
    /* ELF64 DT_NEEDED: library names collect into b.libs */
    {
        uint8_t nm2[0x2400];
        BinaryFile b;
        build_elf64_needed(nm2);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, nm2, sizeof nm2));
        CHECK(!strcmp(b.libs, "libfoo.so; libSystem.so"));
        binary_free(&b);
    }
    /* ELF64 DT_SONAME surfaces in b.soname */
    {
        uint8_t sn[0x2400];
        BinaryFile b;
        build_elf64_soname(sn);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, sn, sizeof sn));
        CHECK(!strcmp(b.libs, "libfoo.so") && !strcmp(b.soname, "libfoo.so.1"));
        binary_free(&b);
    }
    /* ELF64 DT_RUNPATH surfaces in b.rpath */
    {
        uint8_t rp[0x2400];
        BinaryFile b;
        build_elf64_rpath(rp);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, rp, sizeof rp));
        CHECK(!strcmp(b.libs, "libfoo.so") && !strcmp(b.rpath, "/opt/lib"));
        binary_free(&b);
    }
    /* ELF64 DT_INIT/DT_FINI: _fini surfaces, _init deduped vs dynsym */
    {
        uint8_t im[0x2400];
        BinaryFile b;
        int ninit = 0, nfini = 0, i;
        build_elf64_initfini(im);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, im, sizeof im));
        for (i = 0; i < b.nsym; i++) {
            if (!strcmp(b.syms[i].name, "_init") && b.syms[i].addr == 0x401080) ninit++;
            if (!strcmp(b.syms[i].name, "_fini") && b.syms[i].addr == 0x4010C0 &&
                b.syms[i].type == 2 && b.syms[i].defined) nfini++;
        }
        CHECK(ninit == 1 && nfini == 1);
        binary_free(&b);
    }
    /* ELF64 symbol versions: VERDEF @@/@ suffixes, VERNEED @, plain kept */
    {
        uint8_t vm[0x2400];
        BinaryFile b;
        int imp = 0, def = 0, old = 0, plain = 0, i;
        build_elf64_versym(vm);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, vm, sizeof vm));
        for (i = 0; i < b.nsym; i++) {
            if (!strcmp(b.syms[i].name, "imported_func@GLIBC_2.2.5")) imp = 1;
            if (!strcmp(b.syms[i].name, "defined_func@@MYLIB_1.0")) def = 1;
            if (!strcmp(b.syms[i].name, "old_func@MYLIB_0.9")) old = 1;
            if (!strcmp(b.syms[i].name, "plain_func")) plain = 1;
        }
        CHECK(imp && def && old && plain);
        binary_free(&b);
    }
    /* every truncation parses without crashing */
    for (t = 1; t < sizeof p64; t++) {
        BinaryFile b;
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, p64, t));
        binary_free(&b);
    }
    for (t = 1; t < sizeof p32; t += 3) {
        BinaryFile b;
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, p32, t));
        binary_free(&b);
    }
    /* wild header fields */
    {
        static const uint32_t vals[] = { 0, 1, 0x40, 0x3FF, 0x80000000u, 0xFFFFFFFFu };
        static const size_t offs[] = { 0x3C, 0x46, 0x54, 0x58 + 16, 0x148 + 20 };
        size_t vi, oi;
        for (oi = 0; oi < sizeof offs / sizeof offs[0]; oi++)
            for (vi = 0; vi < sizeof vals / sizeof vals[0]; vi++) {
                BinaryFile b;
                uint8_t tmp[sizeof p64];
                memcpy(tmp, p64, sizeof tmp);
                if (offs[oi] == 0x46 || offs[oi] == 0x54)
                    put16le(tmp, offs[oi], (uint16_t)vals[vi]);
                else
                    put32le(tmp, offs[oi], vals[vi]);
                memset(&b, 0, sizeof b);
                CHECK(binary_parse(&b, tmp, sizeof tmp));
                binary_free(&b);
            }
    }
    /* PE signature at the very end: short COFF, error recorded, no crash */
    {
        BinaryFile b;
        uint8_t tmp[0x44];
        memset(&b, 0, sizeof b);
        memset(tmp, 0, sizeof tmp);
        tmp[0] = 'M'; tmp[1] = 'Z';
        put32le(tmp, 0x3C, 0x40);
        memcpy(tmp + 0x40, "PE\0\0", 4);
        CHECK(binary_parse(&b, tmp, sizeof tmp));
        CHECK(b.format == BIN_PE64 && b.nsec == 0 && b.load_error[0]);
        binary_free(&b);
    }
    /* COFF object (no MZ): machine 0x8664, 2 sections detected as BIN_COFF */
    {
        BinaryFile b;
        static uint8_t co[0x200];
        const char *n1 = ".text", *n2 = ".data";
        memset(&b, 0, sizeof b);
        memset(co, 0, sizeof co);
        put16le(co, 0, 0x8664); put16le(co, 2, 2); /* machine, nsec */
        memcpy(co + 20, n1, 5);
        put32le(co, 20 + 8, 0x10); put32le(co, 20 + 12, 0); put32le(co, 20 + 16, 0x20); put32le(co, 20 + 20, 0x100);
        put32le(co, 20 + 36, 0x60000020u);
        memcpy(co + 60, n2, 5);
        put32le(co, 60 + 8, 0x30); put32le(co, 60 + 16, 0x10); put32le(co, 60 + 20, 0x120);
        put32le(co, 60 + 36, 0xC0000040u);
        CHECK(binary_parse(&b, co, sizeof co));
        CHECK(b.format == BIN_COFF && b.arch == ARCH_X86_64 && b.is64);
        CHECK(b.nsec == 2 && !strcmp(b.secs[0].name, ".text") && !strcmp(b.secs[1].name, ".data"));
        CHECK(b.secs[0].file_off == 0x100 && b.secs[0].file_size == 0x20 && b.secs[0].mem_size == 0x10);
        CHECK(b.secs[0].flags & BIN_SEC_EXEC);
        binary_free(&b);
    }
    /* unknown machine + bad optional magic still parse */
    {
        BinaryFile b;
        uint8_t tmp[sizeof p64];
        memcpy(tmp, p64, sizeof tmp);
        put16le(tmp, 0x44, 0xFFFF);
        put16le(tmp, 0x58, 0xFFFF);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, tmp, sizeof tmp));
        CHECK(b.format == BIN_PE64 && b.arch == ARCH_UNKNOWN);
        binary_free(&b);
    }
}

static void put32be(uint8_t *b, size_t off, uint32_t v) {
    b[off] = (uint8_t)(v >> 24); b[off + 1] = (uint8_t)(v >> 16);
    b[off + 2] = (uint8_t)(v >> 8); b[off + 3] = (uint8_t)v;
}
/* Mach-O 64 with a 2-section __TEXT segment, symtab (2 symbols), LC_MAIN. */
static void build_macho_full(uint8_t *m, size_t cap, uint64_t vmaddr, uint32_t cputype) {
    size_t symoff = 0x400, stroff = 0x420;
    memset(m, 0, cap);
    put32le(m, 0, 0xFEEDFACFu); put32le(m, 4, cputype);
    put32le(m, 12, 2); put32le(m, 16, 3); put32le(m, 20, 232 + 24 + 24);
    /* LC_SEGMENT_64 */
    put32le(m, 32, 0x19); put32le(m, 36, 232);
    memcpy(m + 40, "__TEXT", 6);
    put64le(m, 56, vmaddr); put64le(m, 64, 0x2000);
    put64le(m, 80, 0x4000);
    put32le(m, 88, 5); put32le(m, 92, 5); put32le(m, 96, 2);
    /* section __text */
    memcpy(m + 104, "__text", 6); memcpy(m + 120, "__TEXT", 6);
    put64le(m, 136, vmaddr); put64le(m, 144, 0x1000);
    put32le(m, 152, 0x1000); put32le(m, 176, 0x80000400u);
    /* section __data */
    memcpy(m + 184, "__data", 6); memcpy(m + 200, "__DATA", 6);
    put64le(m, 216, vmaddr + 0x1000); put64le(m, 224, 0x100);
    put32le(m, 232, 0x2000); put32le(m, 256, 0u);
    /* LC_SYMTAB */
    put32le(m, 264, 0x2); put32le(m, 268, 24);
    put32le(m, 272, (uint32_t)symoff); put32le(m, 276, 2);
    put32le(m, 280, (uint32_t)stroff); put32le(m, 284, 14);
    /* LC_MAIN */
    put32le(m, 288, 0x80000028u); put32le(m, 292, 24);
    put64le(m, 296, 0x100); put64le(m, 304, 0);
    /* code: ret sled + marker */
    m[0x1000] = 0xC0; m[0x1001] = 0x03; m[0x1002] = 0x5F; m[0x1003] = 0xD6;
    m[0x100] = 0x55;
    /* symbols */
    put32le(m, symoff, 1); m[symoff + 4] = 0x0E; m[symoff + 5] = 1;
    put64le(m, symoff + 8, vmaddr + 0x100);
    put32le(m, symoff + 16, 7); m[symoff + 20] = 0x0E; m[symoff + 21] = 2;
    put64le(m, symoff + 24, vmaddr + 0x1000);
    memcpy(m + stroff + 1, "_main", 5);
    memcpy(m + stroff + 7, "_data", 5);
}
/* Minimal Mach-O64 with classic indirect symbols: __stubs (2x12B) and
   __la_symbol_ptr naming _puts/_printf via LC_DYSYMTAB. */
static void build_macho_stubs(uint8_t *p, uint64_t base) {
    size_t c0 = 32, c1, c2, c3;
    memset(p, 0, 0x1C00);
    put32le(p, 0, 0xFEEDFACFu); put32le(p, 4, 0x0100000Cu);
    put32le(p, 12, 2); put32le(p, 16, 4);
    put32le(p, 20, 232 + 152 + 24 + 80);
    /* LC_SEGMENT_64 __TEXT: __text + __stubs */
    c0 = 32;
    put32le(p, c0, 0x19); put32le(p, c0 + 4, 232);
    memcpy(p + c0 + 8, "__TEXT", 6);
    put64le(p, c0 + 24, base); put64le(p, c0 + 32, 0x1000);
    put64le(p, c0 + 40, 0); put64le(p, c0 + 48, 0x1000);
    put32le(p, c0 + 56, 5); put32le(p, c0 + 60, 5); put32le(p, c0 + 64, 2);
    memcpy(p + c0 + 72, "__text", 6); memcpy(p + c0 + 88, "__TEXT", 6);
    put64le(p, c0 + 104, base); put64le(p, c0 + 112, 0x10);
    put32le(p, c0 + 120, 0x100); put32le(p, c0 + 136, 0x80000400u);
    memcpy(p + c0 + 152, "__stubs", 7); memcpy(p + c0 + 168, "__TEXT", 6);
    put64le(p, c0 + 184, base + 0x200); put64le(p, c0 + 192, 24);
    put32le(p, c0 + 200, 0x200);
    put32le(p, c0 + 216, 0x80000400u); /* flags */
    put32le(p, c0 + 220, 0);          /* reserved1: first indirect index */
    put32le(p, c0 + 224, 12);         /* reserved2: stub size */
    /* LC_SEGMENT_64 __DATA_CONST: __la_symbol_ptr */
    c1 = c0 + 232;
    put32le(p, c1, 0x19); put32le(p, c1 + 4, 152);
    memcpy(p + c1 + 8, "__DATA_CONST", 12);
    put64le(p, c1 + 24, base + 0x1000); put64le(p, c1 + 32, 0x1000);
    put64le(p, c1 + 40, 0x1000); put64le(p, c1 + 48, 0x1000);
    put32le(p, c1 + 56, 3); put32le(p, c1 + 60, 3); put32le(p, c1 + 64, 1);
    memcpy(p + c1 + 72, "__la_symbol_ptr", 15); memcpy(p + c1 + 88, "__DATA_CONST", 12);
    put64le(p, c1 + 104, base + 0x1000); put64le(p, c1 + 112, 16);
    put32le(p, c1 + 120, 0x1000);
    put32le(p, c1 + 136, 7u); /* flags: S_LAZY_SYMBOL_POINTERS */
    put32le(p, c1 + 140, 2);  /* reserved1: indirect index 2 */
    /* LC_SYMTAB */
    c2 = c1 + 152;
    put32le(p, c2, 0x2); put32le(p, c2 + 4, 24);
    put32le(p, c2 + 8, 0x1800); put32le(p, c2 + 12, 4);
    put32le(p, c2 + 16, 0x1900); put32le(p, c2 + 20, 20);
    /* LC_DYSYMTAB */
    c3 = c2 + 24;
    put32le(p, c3, 0xB); put32le(p, c3 + 4, 80);
    put32le(p, c3 + 56, 0x1A00); /* indirectsymoff */
    put32le(p, c3 + 60, 3);      /* nindirectsyms */
    /* symtab @0x1800: null, _puts(undef), _printf(undef), _main(def) */
    put32le(p, 0x1800 + 16, 7); p[0x1800 + 16 + 4] = 0x01;
    put32le(p, 0x1800 + 32, 13); p[0x1800 + 32 + 4] = 0x01;
    put32le(p, 0x1800 + 48, 1); p[0x1800 + 48 + 4] = 0x0F;
    put64le(p, 0x1800 + 48 + 8, base + 0x100);
    memcpy(p + 0x1900, "\0_main\0_puts\0_printf\0", 20);
    /* indirect table @0x1A00: stubs -> puts, printf; la_ptr -> printf (dup) */
    put32le(p, 0x1A00, 1); put32le(p, 0x1A04, 2); put32le(p, 0x1A08, 2);
}
/* Minimal Mach-O64 with LC_DYLD_CHAINED_FIXUPS: __TEXT + __DATA_CONST
   (__got with two bind slots), payload binds _puts (next=2) and _printf. */
static void build_macho_chained(uint8_t *p, uint64_t base) {
    size_t fx = 0x2000;
    memset(p, 0, 0x2100);
    put32le(p, 0, 0xFEEDFACFu); put32le(p, 4, 0x0100000Cu);
    put32le(p, 12, 2); put32le(p, 16, 3); put32le(p, 20, 152 + 152 + 16);
    /* LC_SEGMENT_64 __TEXT + __text */
    put32le(p, 32, 0x19); put32le(p, 36, 152);
    memcpy(p + 40, "__TEXT", 6);
    put64le(p, 56, base); put64le(p, 64, 0x1000);
    put64le(p, 72, 0); put64le(p, 80, 0x1000);
    put32le(p, 88, 5); put32le(p, 92, 5); put32le(p, 96, 1);
    memcpy(p + 104, "__text", 6); memcpy(p + 120, "__TEXT", 6);
    put64le(p, 136, base); put64le(p, 144, 0x100); put32le(p, 152, 0x100);
    put32le(p, 168, 0x80000400u); put32le(p, 176, 0x80000400u);
    /* LC_SEGMENT_64 __DATA_CONST + __got */
    put32le(p, 184, 0x19); put32le(p, 188, 152);
    memcpy(p + 192, "__DATA_CONST", 12);
    put64le(p, 208, base + 0x1000); put64le(p, 216, 0x1000);
    put64le(p, 224, 0x1000); put64le(p, 232, 0x1000);
    put32le(p, 240, 3); put32le(p, 244, 3); put32le(p, 248, 1); /* nsects */
    memcpy(p + 256, "__got", 5); memcpy(p + 272, "__DATA_CONST", 12);
    put64le(p, 288, base + 0x1000); put64le(p, 296, 0x10); put32le(p, 304, 0x1000);
    put32le(p, 320, 7u); put32le(p, 328, 7u);
    /* LC_DYLD_CHAINED_FIXUPS */
    put32le(p, 336, 0x80000034u); put32le(p, 340, 16);
    put32le(p, 344, (uint32_t)fx); put32le(p, 348, 88);
    /* __got slots: bind ord0 next=2 (stride 4 -> +8), bind ord1 next=0 */
    put64le(p, 0x1000, (1ULL << 63) | (2ULL << 51));
    put64le(p, 0x1008, (1ULL << 63) | 1ULL);
    /* payload header */
    put32le(p, fx + 0, 0);
    put32le(p, fx + 4, 28);  /* starts_offset */
    put32le(p, fx + 8, 64);  /* imports_offset */
    put32le(p, fx + 12, 72); /* symbols_offset */
    put32le(p, fx + 16, 2);  /* imports_count */
    put32le(p, fx + 20, 1);  /* imports_format: DYLD_CHAINED_IMPORT */
    put32le(p, fx + 24, 0);  /* symbols_format: raw */
    /* starts_in_image @ fx+28: seg_count=2, offsets {0, 12} */
    put32le(p, fx + 28, 2);
    put32le(p, fx + 32, 0);
    put32le(p, fx + 36, 12);
    /* starts_in_segment @ fx+40: one 0x1000 page, format 6 (PTR_64_OFFSET) */
    put32le(p, fx + 40, 24);
    put16le(p, fx + 44, 0x1000);
    put16le(p, fx + 46, 6);
    put64le(p, fx + 48, 0x1000); /* segment_offset (vm offset from base) */
    put32le(p, fx + 56, 0);
    put16le(p, fx + 60, 1);      /* page_count */
    put16le(p, fx + 62, 0);      /* page_start[0] */
    /* imports @ fx+64: {lib0, name_off0}, {lib0, name_off6} */
    put32le(p, fx + 64, 0);
    put32le(p, fx + 68, 6u << 9);
    memcpy(p + fx + 72, "_puts\0_printf\0", 13);
}
/* 32-bit Mach-O, DYLD_CHAINED_PTR_32 (format 3): bind ordinal:20,
   next:5 (x4), bind bit31. Chain: rebase -> bind _puts -> bind _printf. */
static void build_macho_chained32(uint8_t *p, uint32_t base) {
    size_t fx = 0x2000;
    memset(p, 0, 0x2100);
    put32le(p, 0, 0xFEEDFACEu); put32le(p, 4, 12u); /* MH_MAGIC, CPU_TYPE_ARM */
    put32le(p, 12, 2); put32le(p, 16, 3); put32le(p, 20, 124 + 124 + 16);
    /* LC_SEGMENT __TEXT + __text */
    put32le(p, 28, 0x1); put32le(p, 32, 124);
    memcpy(p + 36, "__TEXT", 6);
    put32le(p, 52, base); put32le(p, 56, 0x1000);
    put32le(p, 60, 0); put32le(p, 64, 0x1000);
    put32le(p, 68, 5); put32le(p, 72, 5); put32le(p, 76, 1);
    memcpy(p + 84, "__text", 6); memcpy(p + 100, "__TEXT", 6);
    put32le(p, 116, base); put32le(p, 120, 0x100); put32le(p, 124, 0x100);
    put32le(p, 140, 0x80000400u);
    /* LC_SEGMENT __DATA + __got */
    put32le(p, 152, 0x1); put32le(p, 156, 124);
    memcpy(p + 160, "__DATA", 6);
    put32le(p, 176, base + 0x1000); put32le(p, 180, 0x1000);
    put32le(p, 184, 0x1000); put32le(p, 188, 0x1000);
    put32le(p, 192, 3); put32le(p, 196, 3); put32le(p, 200, 1);
    memcpy(p + 208, "__got", 5); memcpy(p + 224, "__DATA", 6);
    put32le(p, 240, base + 0x1000); put32le(p, 244, 0x10); put32le(p, 248, 0x1000);
    put32le(p, 264, 7u);
    /* LC_DYLD_CHAINED_FIXUPS */
    put32le(p, 276, 0x80000034u); put32le(p, 280, 16);
    put32le(p, 284, (uint32_t)fx); put32le(p, 288, 88);
    /* __got slots (32-bit chained ptrs) */
    put32le(p, 0x1000, (1u << 26) | 0x100u);                    /* rebase, next=1 */
    put32le(p, 0x1004, (1u << 31) | (1u << 26) | 0u);           /* bind ord0, next=1 */
    put32le(p, 0x1008, (1u << 31) | 1u);                        /* bind ord1 */
    /* payload header */
    put32le(p, fx + 0, 0);
    put32le(p, fx + 4, 28);
    put32le(p, fx + 8, 64);
    put32le(p, fx + 12, 72);
    put32le(p, fx + 16, 2);
    put32le(p, fx + 20, 1);
    put32le(p, fx + 24, 0);
    put32le(p, fx + 28, 2);
    put32le(p, fx + 32, 0);
    put32le(p, fx + 36, 12);
    /* starts_in_segment @ fx+40: one page, format 3 (PTR_32) */
    put32le(p, fx + 40, 24);
    put16le(p, fx + 44, 0x1000);
    put16le(p, fx + 46, 3);
    put64le(p, fx + 48, 0x1000);
    put32le(p, fx + 56, 0);
    put16le(p, fx + 60, 1);
    put16le(p, fx + 62, 0);
    put32le(p, fx + 64, 0);
    put32le(p, fx + 68, 6u << 9);
    memcpy(p + fx + 72, "_puts\0_printf\0", 13);
}
/* Mach-O dylib whose exports live only in LC_DYLD_EXPORTS_TRIE:
   root "_" -> branch(alpha_func@+0x100, beta_data@+0x180).
   Child offsets are absolute from trie start; terminal payloads are
   flags=0 + uleb address offset. */
static void build_macho_trie(uint8_t *p, uint64_t base) {
    static const uint8_t trie[40] = {
        0x00, 0x01, 0x5F, 0x00, 0x05,
        0x00, 0x02,
        'a','l','p','h','a','_','f','u','n','c',0x00, 0x1E,
        'b','e','t','a','_','d','a','t','a',0x00, 0x23,
        0x03, 0x00, 0x80, 0x02, 0x00,
        0x03, 0x00, 0x80, 0x03, 0x00
    };
    memset(p, 0, 0x1100);
    put32le(p, 0, 0xFEEDFACFu); put32le(p, 4, 0x0100000Cu);
    put32le(p, 12, 6); put32le(p, 16, 2); put32le(p, 20, 152 + 16);
    /* LC_SEGMENT_64 __TEXT + __text */
    put32le(p, 32, 0x19); put32le(p, 36, 152);
    memcpy(p + 40, "__TEXT", 6);
    put64le(p, 56, base); put64le(p, 64, 0x1000);
    put64le(p, 72, 0); put64le(p, 80, 0x1000);
    put32le(p, 88, 5); put32le(p, 92, 5); put32le(p, 96, 1);
    memcpy(p + 104, "__text", 6); memcpy(p + 120, "__TEXT", 6);
    put64le(p, 136, base); put64le(p, 144, 0x200); put32le(p, 152, 0x100);
    put32le(p, 168, 0x80000400u);
    /* LC_DYLD_EXPORTS_TRIE */
    put32le(p, 184, 0x80000033u); put32le(p, 188, 16);
    put32le(p, 192, 0x1000); put32le(p, 196, 40);
    memcpy(p + 0x1000, trie, 40);
}
/* Mach-O LC_FUNCTION_STARTS: uleb128 deltas (0x100, 0x80, 0x40, 0=end).
   First two starts also match the ARM64 prologue scan; the third is
   reachable only through the function-starts table. */
static void build_macho_fstarts(uint8_t *p, uint64_t base) {
    static const uint8_t starts[6] = {0x80, 0x02, 0x80, 0x01, 0x40, 0x00};
    memset(p, 0, 0x1100);
    put32le(p, 0, 0xFEEDFACFu); put32le(p, 4, 0x0100000Cu);
    put32le(p, 12, 2); put32le(p, 16, 2); put32le(p, 20, 152 + 16);
    /* LC_SEGMENT_64 __TEXT + __text */
    put32le(p, 32, 0x19); put32le(p, 36, 152);
    memcpy(p + 40, "__TEXT", 6);
    put64le(p, 56, base); put64le(p, 64, 0x1000);
    put64le(p, 72, 0); put64le(p, 80, 0x1000);
    put32le(p, 88, 5); put32le(p, 92, 5); put32le(p, 96, 1);
    memcpy(p + 104, "__text", 6); memcpy(p + 120, "__TEXT", 6);
    put64le(p, 136, base); put64le(p, 144, 0x300); put32le(p, 152, 0x100);
    put32le(p, 168, 0x80000400u);
    /* LC_FUNCTION_STARTS */
    put32le(p, 184, 0x26); put32le(p, 188, 16);
    put32le(p, 192, 0x1000); put32le(p, 196, 6);
    memcpy(p + 0x1000, starts, 6);
    /* ARM64 prologue words at starts 1 and 2 (file 0x200 / 0x280) */
    put32le(p, 0x200, 0xA9BF7BFDu);
    put32le(p, 0x280, 0xA9BF7BFDu);
    put32le(p, 0x240, 0xA9BF7BFDu); /* interior scan bait at VA +0x140 */
    p[0x2C0] = 0xC0; p[0x2C1] = 0x03; p[0x2C2] = 0x5F; p[0x2C3] = 0xD6; /* ret at start 3 */
}
/* Like build_macho_chained but imports_format is ADDEND (8-byte entries:
   name_offset u32 + addend i32) or ADDEND64 (16-byte entries:
   name_offset in the high 32 bits of a u64, then u64 addend). */
static void build_macho_chain_addend(uint8_t *p, uint64_t base, uint32_t fmt) {
    size_t fx = 0x2000;
    uint32_t esz = (fmt == 2) ? 8 : 16;
    uint32_t symoff = 64 + 2 * esz;
    memset(p, 0, 0x2100);
    put32le(p, 0, 0xFEEDFACFu); put32le(p, 4, 0x0100000Cu);
    put32le(p, 12, 2); put32le(p, 16, 3); put32le(p, 20, 152 + 152 + 16);
    put32le(p, 32, 0x19); put32le(p, 36, 152);
    memcpy(p + 40, "__TEXT", 6);
    put64le(p, 56, base); put64le(p, 64, 0x1000);
    put64le(p, 72, 0); put64le(p, 80, 0x1000);
    put32le(p, 88, 5); put32le(p, 92, 5); put32le(p, 96, 1);
    memcpy(p + 104, "__text", 6); memcpy(p + 120, "__TEXT", 6);
    put64le(p, 136, base); put64le(p, 144, 0x100); put32le(p, 152, 0x100);
    put32le(p, 168, 0x80000400u); put32le(p, 176, 0x80000400u);
    put32le(p, 184, 0x19); put32le(p, 188, 152);
    memcpy(p + 192, "__DATA_CONST", 12);
    put64le(p, 208, base + 0x1000); put64le(p, 216, 0x1000);
    put64le(p, 224, 0x1000); put64le(p, 232, 0x1000);
    put32le(p, 240, 3); put32le(p, 244, 3); put32le(p, 248, 1);
    memcpy(p + 256, "__got", 5); memcpy(p + 272, "__DATA_CONST", 12);
    put64le(p, 288, base + 0x1000); put64le(p, 296, 0x10); put32le(p, 304, 0x1000);
    put32le(p, 320, 7u); put32le(p, 328, 7u);
    put32le(p, 336, 0x80000034u); put32le(p, 340, 16);
    put32le(p, 344, (uint32_t)fx); put32le(p, 348, symoff + 16);
    put64le(p, 0x1000, (1ULL << 63) | (2ULL << 51));
    put64le(p, 0x1008, (1ULL << 63) | 1ULL);
    put32le(p, fx + 0, 0);
    put32le(p, fx + 4, 28);
    put32le(p, fx + 8, 64);
    put32le(p, fx + 12, symoff);
    put32le(p, fx + 16, 2);
    put32le(p, fx + 20, fmt);
    put32le(p, fx + 24, 0);
    put32le(p, fx + 28, 2);
    put32le(p, fx + 32, 0);
    put32le(p, fx + 36, 12);
    put32le(p, fx + 40, 24);
    put16le(p, fx + 44, 0x1000);
    put16le(p, fx + 46, 6);
    put64le(p, fx + 48, 0x1000);
    put32le(p, fx + 56, 0);
    put16le(p, fx + 60, 1);
    put16le(p, fx + 62, 0);
    if (fmt == 2) {
        put32le(p, fx + 64 + 0, 0);      put32le(p, fx + 64 + 4, 24);  /* ord0: name0, addend 24 */
        put32le(p, fx + 64 + 8, 6u << 9); put32le(p, fx + 64 + 12, (uint32_t)-8); /* ord1: name6, addend -8 */
    } else {
        put64le(p, fx + 64 + 0, 0);            put64le(p, fx + 64 + 8, 24);
        put64le(p, fx + 64 + 16, 6ULL << 32);  put64le(p, fx + 64 + 24, (uint64_t)-8);
    }
    memcpy(p + fx + symoff, "_puts\0_printf\0", 13);
}
/* Mach-O constructor tables: __init_offsets (u32 text-relative) and
   __mod_init_func (VA pointers) inside one __TEXT segment. */
static void build_macho_ctors(uint8_t *p, uint64_t base) {
    memset(p, 0, 0x1100);
    put32le(p, 0, 0xFEEDFACFu); put32le(p, 4, 0x0100000Cu);
    put32le(p, 12, 2); put32le(p, 16, 1); put32le(p, 20, 312);
    put32le(p, 32, 0x19); put32le(p, 36, 312);
    memcpy(p + 40, "__TEXT", 6);
    put64le(p, 56, base); put64le(p, 64, 0x1000);
    put64le(p, 72, 0); put64le(p, 80, 0x1000);
    put32le(p, 88, 5); put32le(p, 92, 5); put32le(p, 96, 3);
    memcpy(p + 104, "__text", 6); memcpy(p + 120, "__TEXT", 6);
    put64le(p, 136, base); put64le(p, 144, 0x300); put32le(p, 152, 0x100);
    put32le(p, 168, 0x80000400u);
    memcpy(p + 184, "__init_offsets", 14); memcpy(p + 200, "__TEXT", 6);
    put64le(p, 216, base + 0x300); put64le(p, 224, 8); put32le(p, 232, 0x400);
    memcpy(p + 264, "__mod_init_func", 15); memcpy(p + 280, "__TEXT", 6);
    put64le(p, 296, base + 0x310); put64le(p, 304, 16); put32le(p, 312, 0x410);
    put32le(p, 328, 9);
    put32le(p, 0x400, 0x100); put32le(p, 0x404, 0x180);       /* init_offsets */
    put64le(p, 0x410, base + 0x110); put64le(p, 0x418, base + 0x190); /* mod_init_func */
}
/* Like build_macho_trie plus an LC_LOAD_DYLIB for libSystem. */
static void build_macho_libs(uint8_t *p, uint64_t base) {
    static const uint8_t trie[40] = {
        0x00, 0x01, 0x5F, 0x00, 0x05,
        0x00, 0x02,
        'a','l','p','h','a','_','f','u','n','c',0x00, 0x1E,
        'b','e','t','a','_','d','a','t','a',0x00, 0x23,
        0x03, 0x00, 0x80, 0x02, 0x00,
        0x03, 0x00, 0x80, 0x03, 0x00
    };
    memset(p, 0, 0x1100);
    put32le(p, 0, 0xFEEDFACFu); put32le(p, 4, 0x0100000Cu);
    put32le(p, 12, 6); put32le(p, 16, 4); put32le(p, 20, 152 + 16 + 56 + 16);
    put32le(p, 32, 0x19); put32le(p, 36, 152);
    memcpy(p + 40, "__TEXT", 6);
    put64le(p, 56, base); put64le(p, 64, 0x1000);
    put64le(p, 72, 0); put64le(p, 80, 0x1000);
    put32le(p, 88, 5); put32le(p, 92, 5); put32le(p, 96, 1);
    memcpy(p + 104, "__text", 6); memcpy(p + 120, "__TEXT", 6);
    put64le(p, 136, base); put64le(p, 144, 0x200); put32le(p, 152, 0x100);
    put32le(p, 168, 0x80000400u);
    put32le(p, 184, 0x80000033u); put32le(p, 188, 16);
    put32le(p, 192, 0x1000); put32le(p, 196, 40);
    memcpy(p + 0x1000, trie, 40);
    /* LC_LOAD_DYLIB at 200: lc_str.offset=24 (name at cmd+24) */
    put32le(p, 200, 0xC); put32le(p, 204, 56);
    put32le(p, 208, 24);
    memcpy(p + 224, "/usr/lib/libSystem.B.dylib", 27);
    /* LC_CODE_SIGNATURE at 256: dataoff 0x1000, datasize 0x1234 */
    put32le(p, 256, 0x1D); put32le(p, 260, 16);
    put32le(p, 264, 0x1000); put32le(p, 268, 0x1234);
}
/* Mach-O 64 with two segments and LC_DYLD_INFO_ONLY classic bind streams:
   bind stream binds _puts at __DATA+0 (twice: dedupe) and __DATA+8
   (DO_BIND_ADD_ADDR_ULEB); lazy stream has two DONE-separated groups:
   _lazy1 at __DATA+16, _lazy2 at __DATA+24 and +32 (imm-scaled advance). */
static void build_macho_binds(uint8_t *p, uint64_t base) {
    static const uint8_t bind_stream[] = {
        0x11,                               /* SET_DYLIB_ORDINAL_IMM 1 */
        0x40, '_','p','u','t','s',0x00,     /* SET_SYMBOL "_puts" */
        0x51,                               /* SET_TYPE_IMM 1 (pointer) */
        0x71, 0x00,                         /* SET_SEGMENT_AND_OFFSET seg1 +0 */
        0x90,                               /* DO_BIND */
        0x90,                               /* DO_BIND again (dedupe) */
        0xA0, 0x00,                         /* DO_BIND_ADD_ADDR_ULEB 0 (advance to +8) */
        0x90,                               /* DO_BIND at +8 */
        0x00                                /* DONE */
    };
    static const uint8_t lazy_stream[] = {
        0x40, '_','l','a','z','y','1',0x00,
        0x71, 0x10,                         /* seg1 +16 */
        0x90, 0x00,                         /* DO_BIND, DONE */
        0x40, '_','l','a','z','y','2',0x00,
        0x71, 0x18,                         /* seg1 +24 */
        0xB0,                               /* DO_BIND_ADD_ADDR_IMM_SCALED 0 */
        0x90, 0x00                          /* DO_BIND (+32), DONE */
    };
    memset(p, 0, 0x2000);
    put32le(p, 0, 0xFEEDFACFu); put32le(p, 4, 0x0100000Cu);
    put32le(p, 12, 6); put32le(p, 16, 3); put32le(p, 20, 152 + 152 + 48);
    /* LC_SEGMENT_64 __TEXT at 32 (152 = 72 + 1 section) */
    put32le(p, 32, 0x19); put32le(p, 36, 152);
    memcpy(p + 40, "__TEXT", 6);
    put64le(p, 56, base); put64le(p, 64, 0x1000);
    put64le(p, 72, 0); put64le(p, 80, 0x1000);
    put32le(p, 88, 5); put32le(p, 92, 5); put32le(p, 96, 1);
    memcpy(p + 104, "__text", 6); memcpy(p + 120, "__TEXT", 6);
    put64le(p, 136, base + 0x300); put64le(p, 144, 0x100); put32le(p, 152, 0x300);
    put32le(p, 168, 0x80000400u);
    /* LC_SEGMENT_64 __DATA at 184 */
    put32le(p, 184, 0x19); put32le(p, 188, 152);
    memcpy(p + 192, "__DATA", 6);
    put64le(p, 208, base + 0x4000); put64le(p, 216, 0x1000);
    put64le(p, 224, 0x400); put64le(p, 232, 0x1000);
    put32le(p, 240, 3); put32le(p, 244, 3); put32le(p, 248, 1);
    memcpy(p + 256, "__data", 6); memcpy(p + 272, "__DATA", 6);
    put64le(p, 288, base + 0x4000); put64le(p, 296, 0x40); put32le(p, 304, 0x400);
    /* LC_DYLD_INFO_ONLY at 336 (48B): bind +16/+20, weak +24/+28, lazy +32/+36 */
    put32le(p, 336, 0x22); put32le(p, 340, 48);
    put32le(p, 336 + 16, 0x500); put32le(p, 336 + 20, sizeof bind_stream);
    put32le(p, 336 + 32, 0x520); put32le(p, 336 + 36, sizeof lazy_stream);
    memcpy(p + 0x500, bind_stream, sizeof bind_stream);
    memcpy(p + 0x520, lazy_stream, sizeof lazy_stream);
}
/* Mach-O 64 with one LC_RPATH command (path at cmd+12). */
static void build_macho_rpath(uint8_t *p, uint64_t base) {
    memset(p, 0, 0x1100);
    put32le(p, 0, 0xFEEDFACFu); put32le(p, 4, 0x0100000Cu);
    put32le(p, 12, 6); put32le(p, 16, 2); put32le(p, 20, 152 + 40);
    put32le(p, 32, 0x19); put32le(p, 36, 152);
    memcpy(p + 40, "__TEXT", 6);
    put64le(p, 56, base); put64le(p, 64, 0x1000);
    put64le(p, 72, 0); put64le(p, 80, 0x1000);
    put32le(p, 88, 5); put32le(p, 92, 5); put32le(p, 96, 1);
    memcpy(p + 104, "__text", 6); memcpy(p + 120, "__TEXT", 6);
    put64le(p, 136, base); put64le(p, 144, 0x200); put32le(p, 152, 0x200);
    put32le(p, 168, 0x80000400u);
    /* LC_RPATH at 184: lc_str.offset=12 (name at cmd+12) */
    put32le(p, 184, 0x8000001Cu); put32le(p, 188, 40);
    put32le(p, 192, 12);
    memcpy(p + 196, "/usr/local/lib:/opt/lib", 24);
}
/* Mach-O 64 with one LC_ID_DYLIB (install name at cmd+24). */
static void build_macho_soname(uint8_t *p, uint64_t base) {
    memset(p, 0, 0x1100);
    put32le(p, 0, 0xFEEDFACFu); put32le(p, 4, 0x0100000Cu);
    put32le(p, 12, 6); put32le(p, 16, 2); put32le(p, 20, 152 + 56);
    put32le(p, 32, 0x19); put32le(p, 36, 152);
    memcpy(p + 40, "__TEXT", 6);
    put64le(p, 56, base); put64le(p, 64, 0x1000);
    put64le(p, 72, 0); put64le(p, 80, 0x1000);
    put32le(p, 88, 5); put32le(p, 92, 5); put32le(p, 96, 1);
    memcpy(p + 104, "__text", 6); memcpy(p + 120, "__TEXT", 6);
    put64le(p, 136, base); put64le(p, 144, 0x200); put32le(p, 152, 0x200);
    put32le(p, 168, 0x80000400u);
    /* LC_ID_DYLIB at 184: name.offset=24 (install name at cmd+24) */
    put32le(p, 184, 0xD); put32le(p, 188, 56);
    put32le(p, 192, 24);
    memcpy(p + 208, "/usr/local/lib/libfoo.dylib", 28);
}
/* Mach-O 64 with one LC_UUID (bytes 0x00..0x0F). */
static void build_macho_uuid(uint8_t *p, uint64_t base) {
    int i;
    memset(p, 0, 0x1100);
    put32le(p, 0, 0xFEEDFACFu); put32le(p, 4, 0x0100000Cu);
    put32le(p, 12, 6); put32le(p, 16, 2); put32le(p, 20, 152 + 24);
    put32le(p, 32, 0x19); put32le(p, 36, 152);
    memcpy(p + 40, "__TEXT", 6);
    put64le(p, 56, base); put64le(p, 64, 0x1000);
    put64le(p, 72, 0); put64le(p, 80, 0x1000);
    put32le(p, 88, 5); put32le(p, 92, 5); put32le(p, 96, 1);
    memcpy(p + 104, "__text", 6); memcpy(p + 120, "__TEXT", 6);
    put64le(p, 136, base); put64le(p, 144, 0x200); put32le(p, 152, 0x200);
    put32le(p, 168, 0x80000400u);
    /* LC_UUID at 184: 16 uuid bytes at cmd+8 */
    put32le(p, 184, 0x1B); put32le(p, 188, 24);
    for (i = 0; i < 16; i++) p[192 + i] = (uint8_t)i;
}
/* Mach-O 64 with LC_BUILD_VERSION (macOS 12.1, SDK 13.2.3) or, when
   legacy, LC_VERSION_MIN_MACOSX (10.13, sdk field zero). */
static void build_macho_target(uint8_t *p, uint64_t base, int legacy) {
    memset(p, 0, 0x1100);
    put32le(p, 0, 0xFEEDFACFu); put32le(p, 4, 0x0100000Cu);
    put32le(p, 12, 6); put32le(p, 16, 2);
    put32le(p, 20, 152 + (legacy ? 16 : 24));
    put32le(p, 32, 0x19); put32le(p, 36, 152);
    memcpy(p + 40, "__TEXT", 6);
    put64le(p, 56, base); put64le(p, 64, 0x1000);
    put64le(p, 72, 0); put64le(p, 80, 0x1000);
    put32le(p, 88, 5); put32le(p, 92, 5); put32le(p, 96, 1);
    memcpy(p + 104, "__text", 6); memcpy(p + 120, "__TEXT", 6);
    put64le(p, 136, base); put64le(p, 144, 0x200); put32le(p, 152, 0x200);
    put32le(p, 168, 0x80000400u);
    if (legacy) {
        put32le(p, 184, 0x24); put32le(p, 188, 16);      /* LC_VERSION_MIN_MACOSX */
        put32le(p, 192, 0x000A0D00u);                    /* version 10.13 */
        put32le(p, 196, 0);                              /* sdk/reserved */
    } else {
        put32le(p, 184, 0x32); put32le(p, 188, 24);      /* LC_BUILD_VERSION */
        put32le(p, 192, 1);                              /* PLATFORM_MACOS */
        put32le(p, 196, 0x000C0100u);                    /* minos 12.1 */
        put32le(p, 200, 0x000D0203u);                    /* sdk 13.2.3 */
        put32le(p, 204, 0);                              /* ntools */
    }
}
/* Mach-O 64 with a __unwind_info section: header + 3 index entries
   (direct, regular page, compressed page) + trailing sentinel.
   Function offsets seeded: 0x300, 0x340, 0x380, 0x3C0, 0x400. */
static void build_macho_unwind(uint8_t *p, uint64_t base) {
    memset(p, 0, 0x1100);
    put32le(p, 0, 0xFEEDFACFu); put32le(p, 4, 0x0100000Cu);
    put32le(p, 12, 6); put32le(p, 16, 1); put32le(p, 20, 232);
    put32le(p, 32, 0x19); put32le(p, 36, 232);
    memcpy(p + 40, "__TEXT", 6);
    put64le(p, 56, base); put64le(p, 64, 0x1000);
    put64le(p, 72, 0); put64le(p, 80, 0x1000);
    put32le(p, 88, 7); put32le(p, 92, 5); put32le(p, 96, 2);
    memcpy(p + 104, "__text", 6); memcpy(p + 120, "__TEXT", 6);
    put64le(p, 136, base + 0x300); put64le(p, 144, 0x100); put32le(p, 152, 0x300);
    put32le(p, 168, 0x80000400u);
    memcpy(p + 184, "__unwind_info", 13); memcpy(p + 200, "__TEXT", 6);
    put64le(p, 216, base + 0x400); put64le(p, 224, 128); put32le(p, 232, 0x400);
    /* header @0x400: version=1, ce_off=28, ce_cnt=0, pa_off=28, pa_cnt=0, idx_off=28, idx_cnt=4 */
    put32le(p, 0x400 + 0, 1);
    put32le(p, 0x400 + 4, 28);
    put32le(p, 0x400 + 12, 28);
    put32le(p, 0x400 + 20, 28);
    put32le(p, 0x400 + 24, 4);
    /* index entries @0x400+28 (12B each) */
    put32le(p, 0x400 + 28 + 0, 0x300);  put32le(p, 0x400 + 28 + 4, 0);   /* direct */
    put32le(p, 0x400 + 40 + 0, 0x340);  put32le(p, 0x400 + 40 + 4, 76);  /* regular page @76 */
    put32le(p, 0x400 + 52 + 0, 0x3C0);  put32le(p, 0x400 + 52 + 4, 100); /* compressed page @100 */
    put32le(p, 0x400 + 64 + 0, 0x401);                                       /* sentinel */
    /* regular page @0x400+76: kind=2, entryPageOffset=8, entryCount=2 */
    put32le(p, 0x400 + 76 + 0, 2);
    put16le(p, 0x400 + 76 + 4, 8); put16le(p, 0x400 + 76 + 6, 2);
    put32le(p, 0x400 + 84 + 0, 0x340);
    put32le(p, 0x400 + 92 + 0, 0x380);
    /* compressed page @0x400+100: kind=3, entryPageOffset=12, entryCount=2, encPageOffset=28, encCount=2 */
    put32le(p, 0x400 + 100 + 0, 3);
    put16le(p, 0x400 + 100 + 4, 12); put16le(p, 0x400 + 100 + 6, 2);
    put16le(p, 0x400 + 100 + 8, 28); put16le(p, 0x400 + 100 + 10, 2);
    put32le(p, 0x400 + 112 + 0, 0x00000000u); /* delta 0 */
    put32le(p, 0x400 + 116 + 0, 0x01000040u); /* delta 0x40, encoding 1 */
}
static void test_parse_macho_full(void) {
    uint8_t m[0x2200];
    size_t t;
    build_macho_full(m, sizeof m, 0x100000000ULL, 0x0100000Cu);
    /* full file */
    {
        BinaryFile b;
        Insn in;
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, m, sizeof m));
        CHECK(b.format == BIN_MACHO64 && b.arch == ARCH_ARM64);
        CHECK(b.nsec == 2);
        CHECK(!strcmp(b.secs[0].name, "__text"));
        CHECK(b.secs[0].vaddr == 0x100000000ULL && b.secs[0].file_off == 0x1000);
        CHECK((b.secs[0].flags & (BIN_SEC_EXEC | BIN_SEC_ALLOC)) == (BIN_SEC_EXEC | BIN_SEC_ALLOC));
        CHECK(!(b.secs[1].flags & BIN_SEC_EXEC));
        CHECK(b.entry == 0x100000100ULL); /* LC_MAIN + __text vmaddr */
        CHECK(b.image_base == 0x100000000ULL);
        CHECK(b.nsym == 2);
        CHECK(!strcmp(b.syms[0].name, "_main") && b.syms[0].type == 2);
        CHECK(!strcmp(b.syms[1].name, "_data") && b.syms[1].type == 1);
        memset(&in, 0, sizeof in);
        CHECK(disasm_at_off(&b, 0x1000, &in) >= 1 && !strcmp(in.mnemonic, "ret"));
        binary_free(&b);
    }
    /* image_base is the __TEXT segment vmaddr, not the lowest section VA */
    {
        BinaryFile b;
        uint8_t mm[sizeof m];
        memcpy(mm, m, sizeof mm);
        put64le(mm, 136, 0x100000000ULL + 0x328); /* __text addr above segment base */
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, mm, sizeof mm));
        CHECK(b.image_base == 0x100000000ULL);
        binary_free(&b);
    }
    /* VA-0 defined symbol (object file): defined=1, exec section gives type 2 */
    {
        BinaryFile b;
        uint8_t mm[sizeof m];
        memcpy(mm, m, sizeof mm);
        put64le(mm, 0x400 + 8, 0); /* sym0 value 0; section __text starts at vmaddr too */
        put64le(mm, 56, 0); put64le(mm, 136, 0); /* segment/section vmaddr 0 (object-like) */
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, mm, sizeof mm));
        CHECK(b.nsym == 2 && b.syms[0].defined && b.syms[0].type == 2);
        binary_free(&b);
    }
    /* LC_DYLD_CHAINED_FIXUPS: bind slots become import symbols */
    {
        uint8_t cm[0x2100];
        BinaryFile b;
        int found_puts = 0, found_printf = 0, i;
        build_macho_chained(cm, 0x100000000ULL);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, cm, sizeof cm));
        CHECK(b.arch == ARCH_ARM64);
        for (i = 0; i < b.nsym; i++) {
            if (!strcmp(b.syms[i].name, "_puts") &&
                b.syms[i].addr == 0x100000000ULL + 0x1000 && b.syms[i].defined) found_puts = 1;
            if (!strcmp(b.syms[i].name, "_printf") &&
                b.syms[i].addr == 0x100000000ULL + 0x1008) found_printf = 1;
        }
        CHECK(found_puts && found_printf);
        binary_free(&b);
        for (t = 1; t < sizeof cm; t += 7) {
            BinaryFile tb;
            memset(&tb, 0, sizeof tb);
            CHECK(binary_parse(&tb, cm, t));
            binary_free(&tb);
        }
    }
    /* classic bind opcodes: pointer slots named from bind/lazy streams */
    {
        uint8_t bm2[0x2000];
        BinaryFile b;
        int nputs = 0, p0 = 0, p8 = 0, l1 = 0, l2a = 0, l2b = 0, i;
        build_macho_binds(bm2, 0x100000000ULL);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, bm2, sizeof bm2));
        for (i = 0; i < b.nsym; i++) {
            if (!strcmp(b.syms[i].name, "_puts")) {
                nputs++;
                if (b.syms[i].addr == 0x100000000ULL + 0x4000) p0 = 1;
                if (b.syms[i].addr == 0x100000000ULL + 0x4008) p8 = 1;
            }
            if (!strcmp(b.syms[i].name, "_lazy1") &&
                b.syms[i].addr == 0x100000000ULL + 0x4010) l1 = 1;
            if (!strcmp(b.syms[i].name, "_lazy2") &&
                b.syms[i].addr == 0x100000000ULL + 0x4018) l2a = 1;
            if (!strcmp(b.syms[i].name, "_lazy2") &&
                b.syms[i].addr == 0x100000000ULL + 0x4020) l2b = 1;
        }
        CHECK(p0 && p8 && nputs == 2 && l1 && l2a && l2b);
        binary_free(&b);
    }
    /* LC_BUILD_VERSION / LC_VERSION_MIN_MACOSX format into b.target */
    {
        uint8_t tm[0x1100];
        BinaryFile b;
        build_macho_target(tm, 0x100000000ULL, 0);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, tm, sizeof tm));
        CHECK(!strcmp(b.target, "macOS 12.1 (SDK 13.2.3)"));
        binary_free(&b);
        build_macho_target(tm, 0x100000000ULL, 1);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, tm, sizeof tm));
        CHECK(!strcmp(b.target, "macOS 10.13"));
        binary_free(&b);
    }
    /* LC_UUID hex-encodes into b.build_id (Mach-O build identifier) */
    {
        uint8_t um[0x1100];
        BinaryFile b;
        build_macho_uuid(um, 0x100000000ULL);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, um, sizeof um));
        CHECK(!strcmp(b.build_id, "000102030405060708090a0b0c0d0e0f"));
        binary_free(&b);
    }
    /* LC_ID_DYLIB install name surfaces in b.soname */
    {
        uint8_t sm[0x1100];
        BinaryFile b;
        build_macho_soname(sm, 0x100000000ULL);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, sm, sizeof sm));
        CHECK(!strcmp(b.soname, "/usr/local/lib/libfoo.dylib"));
        binary_free(&b);
    }
    /* LC_RPATH surfaces in b.rpath */
    {
        uint8_t rm[0x1100];
        BinaryFile b;
        build_macho_rpath(rm, 0x100000000ULL);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, rm, sizeof rm));
        CHECK(!strcmp(b.rpath, "/usr/local/lib:/opt/lib"));
        binary_free(&b);
    }
    /* __unwind_info index seeds discovery (src=fstarts); sentinel skipped */
    {
        uint8_t uw[0x1100];
        BinaryFile b;
        BinFunction *fs = NULL;
        int nf, i;
        int ok300 = 0, ok340 = 0, ok380 = 0, ok3c0 = 0, ok400 = 0, bad401 = 0;
        build_macho_unwind(uw, 0x100000000ULL);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, uw, sizeof uw));
        nf = analysis_functions(&b, &fs);
        for (i = 0; i < nf; i++) {
            uint64_t a = fs[i].addr;
            if (a == 0x100000000ULL + 0x300) ok300 = 1;
            if (a == 0x100000000ULL + 0x340 && fs[i].source == 5) ok340 = 1;
            if (a == 0x100000000ULL + 0x380 && fs[i].source == 5) ok380 = 1;
            if (a == 0x100000000ULL + 0x3C0 && fs[i].source == 5) ok3c0 = 1;
            if (a == 0x100000000ULL + 0x400 && fs[i].source == 5) ok400 = 1;
            if (a == 0x100000000ULL + 0x401) bad401 = 1;
        }
        CHECK(ok300 && ok340 && ok380 && ok3c0 && ok400 && !bad401);
        free(fs);
        binary_free(&b);
    }
    /* LC_FUNCTION_STARTS: starts seed discovery (src=fstarts) */
    {
        uint8_t fm[0x1100];
        BinaryFile b;
        BinFunction *fs = NULL;
        int nf, i;
        int f1 = 0, f2 = 0, f3 = 0, junk = 0;
        build_macho_fstarts(fm, 0x100000000ULL);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, fm, sizeof fm));
        nf = analysis_functions(&b, &fs);
        CHECK(nf >= 3);
        for (i = 0; i < nf; i++) {
            if (fs[i].addr == 0x100000000ULL + 0x100 && fs[i].source == 5) f1 = 1;
            if (fs[i].addr == 0x100000000ULL + 0x180 && fs[i].source == 5) f2 = 1;
            if (fs[i].addr == 0x100000000ULL + 0x1C0 && fs[i].source == 5) f3 = 1;
            if (fs[i].addr == 0x100000000ULL + 0x140) junk = 1; /* inside [0x100,0x180) */
        }
        CHECK(f1 && f2 && f3 && !junk);
        free(fs);
        binary_free(&b);
    }
    /* Mach-O ctor tables: init_offset_N / mod_init_func_N symbols */
    {
        uint8_t cm[0x1100];
        BinaryFile b;
        int io0 = 0, io1 = 0, mf0 = 0, mf1 = 0, i;
        build_macho_ctors(cm, 0x100000000ULL);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, cm, sizeof cm));
        for (i = 0; i < b.nsym; i++) {
            if (!strcmp(b.syms[i].name, "init_offset_0") &&
                b.syms[i].addr == 0x100000000ULL + 0x100 && b.syms[i].type == 2 && b.syms[i].defined) io0 = 1;
            if (!strcmp(b.syms[i].name, "init_offset_1") &&
                b.syms[i].addr == 0x100000000ULL + 0x180) io1 = 1;
            if (!strcmp(b.syms[i].name, "mod_init_func_0") &&
                b.syms[i].addr == 0x100000000ULL + 0x110) mf0 = 1;
            if (!strcmp(b.syms[i].name, "mod_init_func_1") &&
                b.syms[i].addr == 0x100000000ULL + 0x190) mf1 = 1;
        }
        CHECK(io0 && io1 && mf0 && mf1);
        binary_free(&b);
    }
    /* LC_LOAD_DYLIB names collect into b.libs */
    {
        uint8_t lm[0x1100];
        BinaryFile b;
        build_macho_libs(lm, 0x100000000ULL);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, lm, sizeof lm));
        CHECK(!strcmp(b.libs, "/usr/lib/libSystem.B.dylib"));
        binary_free(&b);
    }
    /* LC_CODE_SIGNATURE range recorded (same builder carries a dylib cmd) */
    {
        uint8_t sm[0x1100];
        BinaryFile b;
        build_macho_libs(sm, 0x100000000ULL);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, sm, sizeof sm));
        CHECK(b.codesig_size == 0x1234 && b.codesig_off == 0x1000);
        binary_free(&b);
    }
    /* LC_DYLD_EXPORTS_TRIE: trie symbols land at image_base + offset */
    {
        uint8_t tm[0x1100];
        BinaryFile b;
        int found_a = 0, found_b = 0, i;
        build_macho_trie(tm, 0x100000000ULL);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, tm, sizeof tm));
        for (i = 0; i < b.nsym; i++) {
            if (!strcmp(b.syms[i].name, "_alpha_func") &&
                b.syms[i].addr == 0x100000000ULL + 0x100 && b.syms[i].type == 2 && b.syms[i].defined) found_a = 1;
            if (!strcmp(b.syms[i].name, "_beta_data") &&
                b.syms[i].addr == 0x100000000ULL + 0x180) found_b = 1;
        }
        CHECK(found_a && found_b);
        binary_free(&b);
        for (t = 1; t < sizeof tm; t += 7) {
            BinaryFile tb;
            memset(&tb, 0, sizeof tb);
            CHECK(binary_parse(&tb, tm, t));
            binary_free(&tb);
        }
    }
    /* chained imports ADDEND (2) / ADDEND64 (3): same names via wider entries */
    {
        uint8_t am[0x2100];
        BinaryFile b;
        int found_puts, found_printf, i;
        uint32_t fmt;
        for (fmt = 2; fmt <= 3; fmt++) {
            found_puts = found_printf = 0;
            build_macho_chain_addend(am, 0x100000000ULL, fmt);
            memset(&b, 0, sizeof b);
            CHECK(binary_parse(&b, am, sizeof am));
            for (i = 0; i < b.nsym; i++) {
                if (!strcmp(b.syms[i].name, "_puts") &&
                    b.syms[i].addr == 0x100000000ULL + 0x1000 && b.syms[i].defined) found_puts = 1;
                if (!strcmp(b.syms[i].name, "_printf") &&
                    b.syms[i].addr == 0x100000000ULL + 0x1008) found_printf = 1;
            }
            CHECK(found_puts && found_printf);
            binary_free(&b);
        }
    }
    /* 32-bit chained fixups (format 3): binds after a rebase entry */
    {
        uint8_t cm[0x2100];
        BinaryFile b;
        int found_puts = 0, found_printf = 0, i;
        build_macho_chained32(cm, 0x1000u);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, cm, sizeof cm));
        CHECK(b.arch == ARCH_ARM);
        for (i = 0; i < b.nsym; i++) {
            if (!strcmp(b.syms[i].name, "_puts") &&
                b.syms[i].addr == 0x2004ULL && b.syms[i].defined) found_puts = 1;
            if (!strcmp(b.syms[i].name, "_printf") &&
                b.syms[i].addr == 0x2008ULL) found_printf = 1;
        }
        CHECK(found_puts && found_printf);
        binary_free(&b);
    }
    /* classic indirect symbols: __stubs stubs named via LC_DYSYMTAB,
       la_symbol_ptr duplicate of the same import not re-emitted */
    {
        uint8_t sm[0x1C00];
        BinaryFile b;
        int found_puts = 0, found_printf = 0, printf_count = 0, i;
        build_macho_stubs(sm, 0x100000000ULL);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, sm, sizeof sm));
        CHECK(b.arch == ARCH_ARM64);
        for (i = 0; i < b.nsym; i++) {
            if (!strcmp(b.syms[i].name, "_puts") && b.syms[i].addr == 0x100000000ULL + 0x200 &&
                b.syms[i].type == 2 && b.syms[i].defined) found_puts = 1;
            if (!strcmp(b.syms[i].name, "_printf") && b.syms[i].defined) {
                printf_count++;
                if (b.syms[i].addr == 0x100000000ULL + 0x20C) found_printf = 1;
            }
        }
        CHECK(found_puts && found_printf);
        CHECK(printf_count == 1); /* stub wins; la_ptr slot not re-emitted */
        binary_free(&b);
        for (t = 1; t < sizeof sm; t += 7) {
            BinaryFile tb;
            memset(&tb, 0, sizeof tb);
            CHECK(binary_parse(&tb, sm, t));
            binary_free(&tb);
        }
    }
    /* every truncation parses without crashing */
    for (t = 1; t < sizeof m; t++) {
        BinaryFile b;
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, m, t));
        binary_free(&b);
    }
    /* wild symtab/section fields */
    {
        static const uint32_t vals[] = { 0, 1, 2, 100000, 0x80000000u, 0xFFFFFFFFu };
        static const size_t offs[] = { 96, 272, 276, 280, 284 };
        size_t vi, oi;
        for (oi = 0; oi < sizeof offs / sizeof offs[0]; oi++)
            for (vi = 0; vi < sizeof vals / sizeof vals[0]; vi++) {
                BinaryFile b;
                uint8_t tmp[sizeof m];
                memcpy(tmp, m, sizeof tmp);
                put32le(tmp, offs[oi], vals[vi]);
                memset(&b, 0, sizeof b);
                CHECK(binary_parse(&b, tmp, sizeof tmp));
                binary_free(&b);
            }
    }
}
static void test_parse_fat(void) {
    /* two thin slices: x86_64 @0x1000, arm64 @0x4000 */
    static uint8_t fat[0x7000];
    size_t t;
    memset(fat, 0, sizeof fat);
    put32be(fat, 0, 0xCAFEBABEu); put32be(fat, 4, 2);
    put32be(fat, 8, 0x01000007u); put32be(fat, 12, 3);
    put32be(fat, 16, 0x1000); put32be(fat, 20, 0x2200); put32be(fat, 24, 12);
    put32be(fat, 28, 0x0100000Cu); put32be(fat, 32, 0);
    put32be(fat, 36, 0x4000); put32be(fat, 40, 0x2200); put32be(fat, 44, 12);
    build_macho_full(fat + 0x1000, 0x2200, 0x100000000ULL, 0x01000007u);
    build_macho_full(fat + 0x4000, 0x2200, 0x200000000ULL, 0x0100000Cu);
    /* first 64-bit slice wins (x86_64 here) */
    {
        BinaryFile b;
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, fat, sizeof fat));
        CHECK(b.format == BIN_FAT && b.arch == ARCH_X86_64);
        CHECK(b.image_base == 0x100000000ULL && b.entry == 0x100000100ULL);
        CHECK(b.nsec == 2);
        binary_free(&b);
    }
    /* slices list names every fat_arch entry, in file order */
    {
        BinaryFile b;
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, fat, sizeof fat));
        CHECK(!strcmp(b.slices, "x86-64; ARM64"));
        binary_free(&b);
        /* arm64e subtype (2) on slice 2 distinguishes it from plain ARM64 */
        {
            uint8_t tmp[sizeof fat];
            memcpy(tmp, fat, sizeof tmp);
            put32be(tmp, 28 + 4, 2);
            memset(&b, 0, sizeof b);
            CHECK(binary_parse(&b, tmp, sizeof tmp));
            CHECK(!strcmp(b.slices, "x86-64; ARM64e"));
            binary_free(&b);
        }
    }
    /* arm64-first fat picks arm64 */
    {
        BinaryFile b;
        uint8_t tmp[sizeof fat];
        memcpy(tmp, fat, sizeof tmp);
        put32be(tmp, 8, 0x0100000Cu); put32be(tmp, 16, 0x4000);
        put32be(tmp, 28, 0x01000007u); put32be(tmp, 36, 0x1000);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, tmp, sizeof tmp));
        CHECK(b.format == BIN_FAT && b.arch == ARCH_ARM64);
        CHECK(b.image_base == 0x200000000ULL);
        binary_free(&b);
    }
    /* every truncation parses without crashing */
    for (t = 1; t < sizeof fat; t += 7) {
        BinaryFile b;
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, fat, t));
        binary_free(&b);
    }
    /* wild fat fields */
    {
        static const uint32_t vals[] = { 0, 1, 2, 64, 65, 0xFFFFFFFFu };
        static const size_t offs[] = { 4, 8, 16, 20, 28, 36 };
        size_t vi, oi;
        for (oi = 0; oi < sizeof offs / sizeof offs[0]; oi++)
            for (vi = 0; vi < sizeof vals / sizeof vals[0]; vi++) {
                BinaryFile b;
                uint8_t tmp[sizeof fat];
                memcpy(tmp, fat, sizeof tmp);
                put32be(tmp, offs[oi], vals[vi]);
                memset(&b, 0, sizeof b);
                CHECK(binary_parse(&b, tmp, sizeof tmp));
                binary_free(&b);
            }
    }
}

static void test_disasm_x86(void) {
    BinaryFile b = load_demo();
    Insn ins;
    const BinSymbol *helper = find_sym(&b, "helper");
    size_t hoff = 0;
    /* _start: 55 48 89 e5 48 83 ec 20 48 8d 35 <rel> e8 <rel> ... */
    CHECK(disasm_at_off(&b, 0x1000, &ins) == 1);
    CHECK(ins.valid && !strcmp(ins.mnemonic, "push"));
    CHECK(strstr(ins.text, "rbp") != NULL);
    CHECK(disasm_at_off(&b, 0x1001, &ins) == 3);
    CHECK(!strcmp(ins.mnemonic, "mov") && strstr(ins.text, "rbp, rsp") != NULL);
    CHECK(disasm_at_off(&b, 0x1004, &ins) == 4);
    CHECK(!strcmp(ins.mnemonic, "sub") && strstr(ins.text, "rsp") != NULL);
    CHECK(disasm_at_off(&b, 0x1008, &ins) == 7);
    CHECK(!strcmp(ins.mnemonic, "lea") && strstr(ins.text, "rsi") != NULL);
    CHECK(strstr(ins.text, "0x402000") != NULL); /* rip target resolved */
    CHECK(disasm_at_off(&b, 0x100F, &ins) == 5);
    CHECK(ins.is_call && ins.has_target);
    CHECK(helper != NULL && ins.target == helper->addr);
    CHECK(binary_va_to_off(&b, helper->addr, &hoff));
    CHECK(disasm_at_off(&b, hoff, &ins) == 1 && !strcmp(ins.mnemonic, "push"));
    /* crafted encodings */
    {
        const uint8_t code[] = {
            0x48, 0x89, 0xE5,             /* mov rbp, rsp */
            0x0F, 0x05,                   /* syscall */
            0x48, 0x83, 0xC4, 0x20,       /* add rsp, 0x20 */
            0xEB, 0xFE,                   /* jmp $ */
            0x74, 0x05,                   /* je +5 */
            0xB8, 0x2A, 0x00, 0x00, 0x00, /* mov eax, 0x2a */
            0xC3,                         /* ret */
            0xCC,                         /* int3 */
            0x48, 0x8B, 0x45, 0xFC,       /* mov rax, [rbp-0x4] */
            0xFF, 0xD0                    /* call rax */
        };
        static const int lens[] = { 3, 2, 4, 2, 2, 5, 1, 1, 4, 2 };
        size_t off = 0;
        int i;
        for (i = 0; i < 10; i++) {
            int st = disasm_at_arch(code, sizeof code, off, 0x1000 + off, ARCH_X86_64, &ins);
            CHECK(st == lens[i]);
            CHECK(ins.valid);
            off += (size_t)st;
        }
        CHECK(disasm_at_arch(code, sizeof code, 3, 0x1003, ARCH_X86_64, &ins) == 2);
        CHECK(!strcmp(ins.mnemonic, "syscall"));
        CHECK(disasm_at_arch(code, sizeof code, 9, 0x1009, ARCH_X86_64, &ins) == 2);
        CHECK(ins.is_branch && ins.has_target && ins.target == 0x1009); /* jmp $ */
        CHECK(disasm_at_arch(code, sizeof code, 11, 0x100B, ARCH_X86_64, &ins) == 2);
        CHECK(!strncmp(ins.mnemonic, "je", 2) && ins.target == 0x1012);
        CHECK(disasm_at_arch(code, sizeof code, 24, 0x1018, ARCH_X86_64, &ins) == 2);
        CHECK(ins.is_call); /* ff d0 call rax: branch flag, no absolute target */
        CHECK(!ins.has_target);
        /* truncated instruction falls back without overrun */
        CHECK(disasm_at_arch(code, sizeof code, sizeof code - 1, 0x2000, ARCH_X86_64, &ins) >= 1);
        CHECK(disasm_at_arch(code, 2, 0, 0x2000, ARCH_X86_64, &ins) == 1); /* 48 89 alone: db */
        CHECK(!ins.valid);
    }
    binary_free(&b);
}

static void test_disasm_arm64(void) {
    /* ret, nop, svc 0, b +8, bl, add x0,x1,#0x20, mov x0,#0x1234 (movz enc), ldr x0,[x1,#8], stp */
    const uint8_t code[] = {
        0xC0, 0x03, 0x5F, 0xD6,  /* ret */
        0x1F, 0x20, 0x03, 0xD5,  /* nop */
        0x01, 0x00, 0x00, 0xD4,  /* svc #0 */
        0x02, 0x00, 0x00, 0x14,  /* b +8 */
        0x00, 0x00, 0x00, 0x94,  /* bl +0 */
        0x20, 0x80, 0x00, 0x91,  /* add x0, x1, #8 -- imm12=2? see below */
        0x80, 0x46, 0x82, 0xD2,  /* movz x0, #0x1234 */
        0x20, 0x08, 0x40, 0xF9,  /* ldr x0, [x1, #16] */
        0xFD, 0x7B, 0xBF, 0xA9   /* stp x29, x30, [sp, #-16]! */
    };
    Insn ins;
    CHECK(disasm_at_arch(code, sizeof code, 0, 0x1000, ARCH_ARM64, &ins) == 4);
    CHECK(ins.valid && !strcmp(ins.mnemonic, "ret"));
    CHECK(disasm_at_arch(code, sizeof code, 4, 0x1004, ARCH_ARM64, &ins) == 4);
    CHECK(!strcmp(ins.mnemonic, "nop"));
    CHECK(disasm_at_arch(code, sizeof code, 8, 0x1008, ARCH_ARM64, &ins) == 4);
    CHECK(!strcmp(ins.mnemonic, "svc"));
    CHECK(disasm_at_arch(code, sizeof code, 12, 0x100C, ARCH_ARM64, &ins) == 4);
    CHECK(ins.is_branch && !ins.is_call && ins.has_target && ins.target == 0x1014);
    CHECK(disasm_at_arch(code, sizeof code, 16, 0x1010, ARCH_ARM64, &ins) == 4);
    CHECK(ins.is_call && ins.target == 0x1010);
    CHECK(disasm_at_arch(code, sizeof code, 24, 0x1018, ARCH_ARM64, &ins) == 4);
    CHECK(!strcmp(ins.mnemonic, "mov") && strstr(ins.text, "#0x1234") != NULL);
    CHECK(disasm_at_arch(code, sizeof code, 28, 0x101C, ARCH_ARM64, &ins) == 4);
    CHECK(!strcmp(ins.mnemonic, "ldr") && strstr(ins.text, "x0") != NULL && strstr(ins.text, "x1") != NULL);
    CHECK(disasm_at_arch(code, sizeof code, 32, 0x1020, ARCH_ARM64, &ins) == 4);
    CHECK(!strcmp(ins.mnemonic, "stp"));
    /* odd tail */
    CHECK(disasm_at_arch(code, 2, 0, 0x1000, ARCH_ARM64, &ins) == 2);
    CHECK(!ins.valid);
}

/* Regression tests for the decoder bug pass. Every encoding below was
   cross-checked against clang/otool (ARM64 + x86-64 system assemblers). */
#define CHECK_ARM_W(word, want_mn) do { \
    uint8_t aw_[4]; Insn ai_; \
    aw_[0] = (uint8_t)(word); aw_[1] = (uint8_t)((word) >> 8); \
    aw_[2] = (uint8_t)((word) >> 16); aw_[3] = (uint8_t)((word) >> 24); \
    CHECK(disasm_at_arch(aw_, 4, 0, 0x1000, ARCH_ARM64, &ai_) == 4); \
    CHECK(!strcmp(ai_.mnemonic, want_mn)); \
} while (0)
#define CHECK_ARM_OPS(word, want_mn, want_sub) do { \
    uint8_t aw_[4]; Insn ai_; \
    aw_[0] = (uint8_t)(word); aw_[1] = (uint8_t)((word) >> 8); \
    aw_[2] = (uint8_t)((word) >> 16); aw_[3] = (uint8_t)((word) >> 24); \
    CHECK(disasm_at_arch(aw_, 4, 0, 0x1000, ARCH_ARM64, &ai_) == 4); \
    CHECK(!strcmp(ai_.mnemonic, want_mn) && strstr(ai_.operands, want_sub) != NULL); \
} while (0)
#define CHECK_X86(code_, want_len, want_mn) do { \
    Insn xi_; \
    CHECK(disasm_at_arch(code_, sizeof code_, 0, 0x1000, ARCH_X86_64, &xi_) == want_len); \
    CHECK(!strcmp(xi_.mnemonic, want_mn)); \
} while (0)
#define CHECK_X86_OPS(code_, want_len, want_mn, want_sub) do { \
    Insn xi_; \
    CHECK(disasm_at_arch(code_, sizeof code_, 0, 0x1000, ARCH_X86_64, &xi_) == want_len); \
    CHECK(!strcmp(xi_.mnemonic, want_mn) && strstr(xi_.operands, want_sub) != NULL); \
} while (0)

static void test_disasm_fixes(void) {
    Insn ins;
    /* x86 operand widths */
    { static const uint8_t c[] = { 0x48, 0x6B, 0xC0, 0x05 }; CHECK_X86_OPS(c, 4, "imul", "rax, rax"); }
    { static const uint8_t c[] = { 0x0F, 0x28, 0xC1 }; CHECK_X86_OPS(c, 3, "movaps", "xmm0, xmm1"); }
    { static const uint8_t c[] = { 0x66, 0x68, 0x34, 0x12 }; CHECK_X86_OPS(c, 4, "push", "0x1234"); }
    { static const uint8_t c[] = { 0x66, 0x91 }; CHECK_X86_OPS(c, 2, "xchg", "ax, cx"); }
    /* x86 lengths + new mnemonics */
    { static const uint8_t c[] = { 0xE4, 0x80 }; CHECK_X86_OPS(c, 2, "in", "al, 0x80"); }
    { static const uint8_t c[] = { 0xD7 }; CHECK_X86(c, 1, "xlatb"); }
    { static const uint8_t c[] = { 0xF3, 0x0F, 0x1E, 0xFA }; CHECK_X86(c, 4, "endbr64"); }
    { static const uint8_t c[] = { 0xC5, 0xF8, 0x77 }; CHECK_X86(c, 3, "vzeroupper"); }
    { static const uint8_t c[] = { 0xC5, 0xFC, 0x77 }; CHECK_X86(c, 3, "vzeroall"); }
    { static const uint8_t c[] = { 0xC5, 0xFC, 0x57, 0xC0 }; CHECK_X86_OPS(c, 4, "vxorps", "ymm0, ymm0, ymm0"); }
    { static const uint8_t c[] = { 0xC5, 0xF8, 0xC2, 0xC0, 0x00 }; CHECK_X86_OPS(c, 5, "vcmpeqps", "xmm0, xmm0, xmm0"); }
    { static const uint8_t c[] = { 0x0F, 0x57, 0xC0 }; CHECK_X86_OPS(c, 3, "xorps", "xmm0, xmm0"); }
    { static const uint8_t c[] = { 0x0F, 0xC2, 0xC0, 0x00 }; CHECK_X86(c, 4, "cmpeqps"); }
    /* x86 SSE core + FF near forms (real-binary validation) */
    { static const uint8_t c[] = { 0xFF, 0x5D, 0xF7 }; CHECK_X86_OPS(c, 3, "call", "[rbp-0x9]"); }
    { static const uint8_t c[] = { 0xFF, 0x2E }; CHECK_X86_OPS(c, 2, "jmp", "[rsi]"); }
    { static const uint8_t c[] = { 0xFF, 0xD8 }; CHECK_X86(c, 2, "db"); }
    { static const uint8_t c[] = { 0x9F }; CHECK_X86(c, 1, "lahf"); }
    { static const uint8_t c[] = { 0x9E }; CHECK_X86(c, 1, "sahf"); }
    { static const uint8_t c[] = { 0x6C }; CHECK_X86(c, 1, "insb"); }
    { static const uint8_t c[] = { 0x6F }; CHECK_X86(c, 1, "outsd"); }
    { static const uint8_t c[] = { 0xD2, 0xF6 }; CHECK_X86(c, 2, "db"); }
    { static const uint8_t c[] = { 0xC0, 0xF6, 0x06 }; CHECK_X86(c, 3, "db"); }
    { static const uint8_t c[] = { 0xA0, 0xF8, 0xFF, 0xFF, 0x55, 0x48, 0x89, 0xE5, 0x41 };
      CHECK_X86(c, 9, "movabs"); }
    { static const uint8_t c[] = { 0x0F, 0x10, 0x08 }; CHECK_X86_OPS(c, 3, "movups", "xmm1, [rax]"); }
    { static const uint8_t c[] = { 0x66, 0x0F, 0x28, 0xC1 }; CHECK_X86(c, 4, "movapd"); }
    { static const uint8_t c[] = { 0xF3, 0x0F, 0x6F, 0x08 }; CHECK_X86_OPS(c, 4, "movdqu", "xmm1, [rax]"); }
    { static const uint8_t c[] = { 0x66, 0x0F, 0xEF, 0xC0 }; CHECK_X86(c, 4, "pxor"); }
    { static const uint8_t c[] = { 0x66, 0x0F, 0x70, 0xC8, 0x1B }; CHECK_X86_OPS(c, 5, "pshufd", "0x1b"); }
    { static const uint8_t c[] = { 0x66, 0x0F, 0x73, 0xD9, 0x02 }; CHECK_X86_OPS(c, 5, "psrldq", "xmm1, 0x2"); }
    { static const uint8_t c[] = { 0xF2, 0x0F, 0x12, 0xC8 }; CHECK_X86(c, 4, "movddup"); }
    { static const uint8_t c[] = { 0x0F, 0xC2, 0xC8, 0x01 }; CHECK_X86(c, 4, "cmpltps"); }
    { static const uint8_t c[] = { 0x66, 0x0F, 0xD6, 0xC8 }; CHECK_X86_OPS(c, 4, "movq", "xmm0, xmm1"); }
    { static const uint8_t c[] = { 0x48, 0x0F, 0x6E, 0xC8 }; CHECK_X86(c, 4, "movq"); }
    { static const uint8_t c[] = { 0x66, 0x48, 0x0F, 0x7E, 0xC8 }; CHECK_X86(c, 5, "movq"); }
    /* x86 AVX/VEX + 0F38/0F3A three-byte */
    { static const uint8_t c[] = { 0xC5, 0xFC, 0x57, 0xC8 }; CHECK_X86_OPS(c, 4, "vxorps", "ymm1, ymm0, ymm0"); }
    { static const uint8_t c[] = { 0xC5, 0xF8, 0x10, 0x08 }; CHECK_X86_OPS(c, 4, "vmovups", "xmm1, [rax]"); }
    { static const uint8_t c[] = { 0xC5, 0xF0, 0x58, 0xC8 }; CHECK_X86_OPS(c, 4, "vaddps", "xmm1, xmm1, xmm0"); }
    { static const uint8_t c[] = { 0xC5, 0xF9, 0x73, 0xD9, 0x02 }; CHECK_X86_OPS(c, 5, "vpsrldq", "xmm0, xmm1, 0x2"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0x7D, 0x98, 0xC8 }; CHECK_X86_OPS(c, 5, "vfmadd132ps", "ymm1, ymm0, ymm0"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0x79, 0x29, 0xC8 }; CHECK_X86(c, 5, "vpcmpeqq"); }
    { static const uint8_t c[] = { 0xC4, 0xE3, 0x79, 0xDF, 0xC8, 0x01 }; CHECK_X86(c, 6, "vaeskeygenassist"); }
    { static const uint8_t c[] = { 0x66, 0x0F, 0x38, 0x00, 0xC8 }; CHECK_X86(c, 5, "pshufb"); }
    { static const uint8_t c[] = { 0xF2, 0x48, 0x0F, 0x38, 0xF1, 0xC8 }; CHECK_X86_OPS(c, 6, "crc32", "rcx, rax"); }
    { static const uint8_t c[] = { 0x0F, 0x38, 0xF0, 0x08 }; CHECK_X86_OPS(c, 4, "movbe", "ecx, [rax]"); }
    { static const uint8_t c[] = { 0x66, 0x0F, 0x3A, 0x0E, 0xC8, 0x01 }; CHECK_X86_OPS(c, 6, "pblendw", "xmm1, xmm0, 0x1"); }
    { static const uint8_t c[] = { 0xF2, 0x0F, 0x38, 0x00, 0xC8 }; CHECK_X86_OPS(c, 5, "pshufb", "mm1, mm0"); }
    { static const uint8_t c[] = { 0x66, 0x0F, 0x38, 0xF0, 0x08 }; CHECK_X86_OPS(c, 5, "movbe", "cx, [rax]"); }
    { static const uint8_t c[] = { 0x66, 0x0F, 0x3A, 0x20, 0xC8, 0x01 }; CHECK_X86_OPS(c, 6, "pinsrb", "xmm1, eax, 0x1"); }
    { static const uint8_t c[] = { 0x66, 0x0F, 0x38, 0xCB, 0xC8 }; CHECK_X86_OPS(c, 5, "sha256rnds2", "xmm1, xmm0, xmm0"); }
    { static const uint8_t c[] = { 0x66, 0x0F, 0x38, 0x14, 0xC8 }; CHECK_X86_OPS(c, 5, "blendvps", "xmm1, xmm0, xmm0"); }
    { static const uint8_t c[] = { 0x0F, 0x38, 0x8A, 0x08 }; CHECK_X86_OPS(c, 4, "movrs", "cl, [rax]"); }
    { static const uint8_t c[] = { 0x66, 0x48, 0x0F, 0x38, 0x8B, 0x08 }; CHECK_X86_OPS(c, 6, "movrs", "rcx, [rax]"); }
    { static const uint8_t c[] = { 0x66, 0x0F, 0x38, 0xDC, 0xC8 }; CHECK_X86(c, 5, "aesenc"); }
    { static const uint8_t c[] = { 0x0F, 0x38, 0xC9, 0xC8 }; CHECK_X86(c, 4, "sha1msg1"); }
    { static const uint8_t c[] = { 0x0F, 0x50, 0xC8 }; CHECK_X86_OPS(c, 3, "movmskps", "ecx, xmm0"); }
    { static const uint8_t c[] = { 0x0F, 0x0D, 0x08 }; CHECK_X86(c, 3, "prefetchw"); }
    { static const uint8_t c[] = { 0x48, 0x0F, 0x07 }; CHECK_X86(c, 3, "sysretq"); }
    { static const uint8_t c[] = { 0xC8, 0x10, 0x00, 0x02 }; CHECK_X86_OPS(c, 4, "enter", "0x10, 0x2"); }
    { static const uint8_t c[] = { 0xCA, 0x04, 0x00 }; CHECK_X86_OPS(c, 3, "retf", "0x4"); }
    { static const uint8_t c[] = { 0xCB }; CHECK_X86(c, 1, "retf"); }
    { static const uint8_t c[] = { 0xD9, 0xC0 }; CHECK_X86_OPS(c, 2, "fld", "st(0)"); }
    { static const uint8_t c[] = { 0xD9, 0xC1 }; CHECK_X86_OPS(c, 2, "fld", "st(1)"); }
    { static const uint8_t c[] = { 0xD8, 0x00 }; CHECK_X86_OPS(c, 2, "fadd", "[rax]"); }
    { static const uint8_t c[] = { 0xDD, 0xC0 }; CHECK_X86_OPS(c, 2, "ffree", "st(0)"); }
    { static const uint8_t c[] = { 0xD9, 0xE8 }; CHECK_X86(c, 2, "fld1"); }
    { static const uint8_t c[] = { 0xDE, 0xF7 }; CHECK_X86_OPS(c, 2, "fdivrp", "st(7), st"); }
    { static const uint8_t c[] = { 0xDB, 0xE2 }; CHECK_X86(c, 2, "fnclex"); }
    { static const uint8_t c[] = { 0x62, 0xF1, 0x7C, 0x48, 0x58, 0xC8 }; CHECK_X86_OPS(c, 6, "vaddps", "zmm1, zmm0, zmm0"); }
    { static const uint8_t c[] = { 0x62, 0xF1, 0x7C, 0x48, 0x58, 0x48, 0x01 }; CHECK_X86_OPS(c, 7, "vaddps", "[rax+0x40]"); }
    { static const uint8_t c[] = { 0x62, 0xF1, 0x7C, 0x48, 0x58, 0x48, 0xFF }; CHECK_X86_OPS(c, 7, "vaddps", "[rax-0x40]"); }
    { static const uint8_t c[] = { 0x62, 0xF1, 0x74, 0x58, 0x58, 0x40, 0x01 }; CHECK_X86_OPS(c, 7, "vaddps", "[rax+0x4]{1to16}"); }
    { static const uint8_t c[] = { 0x62, 0xF9, 0x7C, 0x2F, 0x11, 0xC8 }; CHECK_X86_OPS(c, 6, "vmovups", "ymm16{k7}, ymm1"); }
    { static const uint8_t c[] = { 0x62, 0xF9, 0x7C, 0x29, 0x11, 0x48, 0x01 }; CHECK_X86_OPS(c, 7, "vmovups", "[r16+0x20]{k1}"); }
    { static const uint8_t c[] = { 0x62, 0xF9, 0x7D, 0xA9, 0x78, 0x48, 0x01 }; CHECK_X86_OPS(c, 7, "vcvttps2uqq", "[r16+0x10]"); }
    { static const uint8_t c[] = { 0x62, 0xF9, 0x7D, 0xBB, 0xDB, 0x48, 0x01 }; CHECK_X86_OPS(c, 7, "vpandd", "[r16+0x4]{1to8}"); }
    { static const uint8_t c[] = { 0x62, 0xFA, 0x7D, 0xA9, 0x62, 0x48, 0x01 }; CHECK_X86_OPS(c, 7, "vpexpandb", "[r16+0x1]"); }
    { static const uint8_t c[] = { 0x62, 0xF9, 0x7D, 0xA9, 0xD1, 0x48, 0x01 }; CHECK_X86_OPS(c, 7, "vpsrlw", "[r16+0x10]"); }
    { static const uint8_t c[] = { 0xC4, 0xE1, 0x70, 0x54, 0x44, 0xC8, 0x02 }; CHECK_X86_OPS(c, 7, "vandps", "[rax+8*rcx+0x2]"); }
    { static const uint8_t c[] = { 0x8B, 0x44, 0xC8, 0x02 }; CHECK_X86_OPS(c, 4, "mov", "[rax+8*rcx+0x2]"); }
    { static const uint8_t c[] = { 0x8B, 0x04, 0x25, 0x10, 0x00, 0x00, 0x00 }; CHECK_X86_OPS(c, 7, "mov", "[0x10]"); }
    { static const uint8_t c[] = { 0x67, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00 }; CHECK_X86_OPS(c, 7, "mov", "[eip+0x10]"); }
    { static const uint8_t c[] = { 0x67, 0x42, 0x8B, 0x04, 0x25, 0x10, 0x00, 0x00, 0x00 }; CHECK_X86_OPS(c, 9, "mov", "[1*r12d+0x10]"); }
    { static const uint8_t c[] = { 0x62, 0xF9, 0x7C, 0x08, 0x58, 0x04, 0x20 }; CHECK_X86_OPS(c, 7, "vaddps", "[r16+riz]"); }
    { static const uint8_t c[] = { 0x62, 0xF9, 0x7C, 0x08, 0x58, 0x04, 0x8D }; CHECK_X86_OPS(c, 7, "vaddps", "[r21+4*rcx]"); }
    { static const uint8_t c[] = { 0xD9, 0x05, 0x10, 0x00, 0x00, 0x00 }; CHECK_X86_OPS(c, 6, "fld", "[rip+0x10]"); }
    { static const uint8_t c[] = { 0x67, 0xD9, 0x05, 0x10, 0x00, 0x00, 0x00 }; CHECK_X86_OPS(c, 7, "fld", "[eip+0x10]"); }
    { static const uint8_t c[] = { 0xDB, 0x2D, 0x10, 0x00, 0x00, 0x00 }; CHECK_X86_OPS(c, 6, "fld", "[rip+0x10]"); }
    { static const uint8_t c[] = { 0xDD, 0x1C, 0x8D, 0x10, 0x00, 0x00, 0x00 }; CHECK_X86_OPS(c, 7, "fstp", "[4*rcx+0x10]"); }
    { static const uint8_t c[] = { 0x62, 0xF1, 0x7C, 0x48, 0x5A, 0x40, 0x01 }; CHECK_X86_OPS(c, 7, "vcvtps2pd", "[rax+0x20]"); }
    { static const uint8_t c[] = { 0x62, 0xF2, 0x7E, 0x48, 0x33, 0x40, 0x01 }; CHECK_X86_OPS(c, 7, "vpmovdw", "[rax+0x20]"); }
    { static const uint8_t c[] = { 0x62, 0xF2, 0x7D, 0x48, 0x20, 0x40, 0x01 }; CHECK_X86_OPS(c, 7, "vpmovsxbw", "zmm0, [rax+0x20]"); }
    { static const uint8_t c[] = { 0x62, 0xF2, 0x7D, 0x48, 0x22, 0x40, 0x01 }; CHECK_X86_OPS(c, 7, "vpmovsxbq", "zmm0, [rax+0x8]"); }
    { static const uint8_t c[] = { 0x62, 0xF2, 0x7D, 0x48, 0x13, 0x40, 0x01 }; CHECK_X86_OPS(c, 7, "vcvtph2ps", "zmm0, [rax+0x20]"); }
    { static const uint8_t c[] = { 0x62, 0xF1, 0xFD, 0x48, 0x5A, 0x40, 0x01 }; CHECK_X86_OPS(c, 7, "vcvtpd2ps", "ymm0, [rax+0x40]"); }
    { static const uint8_t c[] = { 0x62, 0xF1, 0x7C, 0xCB, 0x58, 0xC8 }; CHECK_X86_OPS(c, 6, "vaddps", "zmm1{k3}{z}"); }
    { static const uint8_t c[] = { 0x62, 0xF1, 0x7C, 0x58, 0x58, 0x08 }; CHECK_X86_OPS(c, 6, "vaddps", "{1to16}"); }
    { static const uint8_t c[] = { 0x62, 0xF1, 0x7C, 0x08, 0xC2, 0xC8, 0x01 }; CHECK_X86_OPS(c, 7, "vcmpltps", "k1, xmm0"); }
    { static const uint8_t c[] = { 0x62, 0xF1, 0x7D, 0x08, 0x73, 0xD8, 0x01 }; CHECK_X86_OPS(c, 7, "vpsrldq", "xmm0, xmm0, 0x1"); }
    { static const uint8_t c[] = { 0x62, 0xFA, 0x7D, 0x08, 0x96, 0xC8 }; CHECK_X86_OPS(c, 6, "vfmaddsub132ps", "xmm1, xmm0, xmm16"); }
    { static const uint8_t c[] = { 0x62, 0xFA, 0x7D, 0x08, 0x50, 0xC8 }; CHECK_X86_OPS(c, 6, "vpdpbusd", "xmm16"); }
    { static const uint8_t c[] = { 0x62, 0xFA, 0x7D, 0x48, 0x16, 0xC8 }; CHECK_X86_OPS(c, 6, "vpermps", "zmm1, zmm0, zmm16"); }
    { static const uint8_t c[] = { 0x62, 0xFA, 0x7D, 0x48, 0x1A, 0x08 }; CHECK_X86_OPS(c, 6, "vbroadcastf32x4", "zmm1, [r16]"); }
    { static const uint8_t c[] = { 0x62, 0xFB, 0x7D, 0x48, 0x18, 0xC8, 0x01 }; CHECK_X86_OPS(c, 7, "vinsertf32x4", "zmm1, zmm0"); }
    { static const uint8_t c[] = { 0x62, 0xF9, 0x7D, 0x08, 0x72, 0x08, 0x01 }; CHECK_X86_OPS(c, 7, "vprold", "xmm0, [r16], 0x1"); }
    { static const uint8_t c[] = { 0x62, 0xF9, 0x7D, 0x08, 0x64, 0xC8 }; CHECK_X86_OPS(c, 6, "vpcmpgtb", "k1, xmm0, xmm16"); }
    { static const uint8_t c[] = { 0x62, 0xFA, 0x7D, 0x48, 0x9B, 0xC8 }; CHECK_X86_OPS(c, 6, "vfmsub132ss", "xmm1, xmm0, xmm16"); }
    { static const uint8_t c[] = { 0x62, 0xF9, 0x7F, 0x08, 0x2A, 0xC8 }; CHECK_X86_OPS(c, 6, "vcvtsi2sd", "xmm1, xmm0, r16d"); }
    { static const uint8_t c[] = { 0x62, 0xFB, 0x7D, 0x08, 0x22, 0xC8, 0x01 }; CHECK_X86_OPS(c, 7, "vpinsrd", "xmm1, xmm0, r16d, 0x1"); }
    { static const uint8_t c[] = { 0xC5, 0xF6, 0x58, 0xC8 }; CHECK_X86_OPS(c, 4, "vaddss", "xmm1, xmm1, xmm0"); }
    { static const uint8_t c[] = { 0xC4, 0xE3, 0x71, 0x20, 0xC8, 0x01 }; CHECK_X86_OPS(c, 6, "vpinsrb", "xmm1, xmm1, eax, 0x1"); }
    { static const uint8_t c[] = { 0xC4, 0xE3, 0xE9, 0x68, 0xCC, 0x30 }; CHECK_X86_OPS(c, 6, "vfmaddps", "xmm1, xmm2, xmm3, xmm4"); }
    { static const uint8_t c[] = { 0xC4, 0xE3, 0x69, 0x48, 0xCB, 0x31 }; CHECK_X86_OPS(c, 6, "vpermil2ps", "xmm1, xmm2, xmm3, xmm3, 0x1"); }
    { static const uint8_t c[] = { 0x62, 0xFA, 0x7D, 0x08, 0x59, 0xC8 }; CHECK_X86_OPS(c, 6, "vbroadcasti32x2", "xmm1, xmm16"); }
    { static const uint8_t c[] = { 0xC5, 0xF9, 0x92, 0xC8 }; CHECK_X86_OPS(c, 4, "kmovb", "k1, eax"); }
    { static const uint8_t c[] = { 0xC5, 0xF9, 0x93, 0xC1 }; CHECK_X86_OPS(c, 4, "kmovb", "eax, k1"); }
    { static const uint8_t c[] = { 0xC5, 0xF8, 0x90, 0x08 }; CHECK_X86_OPS(c, 4, "kmovw", "k1, [rax]"); }
    { static const uint8_t c[] = { 0xC4, 0xE1, 0xFB, 0x92, 0xE0 }; CHECK_X86_OPS(c, 5, "kmovq", "k4, rax"); }
    { static const uint8_t c[] = { 0xC5, 0xED, 0x41, 0xCB }; CHECK_X86_OPS(c, 4, "kandb", "k1, k2, k3"); }
    { static const uint8_t c[] = { 0xC4, 0xE1, 0xED, 0x47, 0xCB }; CHECK_X86_OPS(c, 5, "kxord", "k1, k2, k3"); }
    { static const uint8_t c[] = { 0xC5, 0xF9, 0x44, 0xCA }; CHECK_X86_OPS(c, 4, "knotb", "k1, k2"); }
    { static const uint8_t c[] = { 0xC4, 0xE3, 0xF9, 0x32, 0xCA, 0x05 }; CHECK_X86_OPS(c, 6, "kshiftlw", "k1, k2, 0x5"); }
    { static const uint8_t c[] = { 0xC5, 0xEC, 0x4B, 0xCB }; CHECK_X86_OPS(c, 4, "kunpckwd", "k1, k2, k3"); }
    { static const uint8_t c[] = { 0xC5, 0xF9, 0x98, 0xCA }; CHECK_X86_OPS(c, 4, "kortestb", "k1, k2"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0x71, 0xF7, 0xD0 }; CHECK_X86_OPS(c, 5, "shlx", "edx, eax, ecx"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0xF3, 0xF7, 0xD0 }; CHECK_X86_OPS(c, 5, "shrx", "rdx, rax, rcx"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0x7B, 0xF6, 0xD1 }; CHECK_X86_OPS(c, 5, "mulx", "edx, eax, ecx"); }
    { static const uint8_t c[] = { 0x0F, 0x38, 0xF9, 0x00 }; CHECK_X86_OPS(c, 4, "movdiri", "[rax], eax"); }
    { static const uint8_t c[] = { 0x48, 0x0F, 0x38, 0xF9, 0x00 }; CHECK_X86_OPS(c, 5, "movdiri", "[rax], rax"); }
    { static const uint8_t c[] = { 0x66, 0x0F, 0x38, 0xF8, 0x00 }; CHECK_X86_OPS(c, 5, "movdir64b", "rax, [rax]"); }
    { static const uint8_t c[] = { 0x66, 0x0F, 0x38, 0xF6, 0xC1 }; CHECK_X86_OPS(c, 5, "adcx", "eax, ecx"); }
    { static const uint8_t c[] = { 0xF2, 0x0F, 0x38, 0xF6, 0x00 }; CHECK_X86_OPS(c, 5, "wrssd", "[rax], eax"); }
    { static const uint8_t c[] = { 0x62, 0xFA, 0x7D, 0x08, 0xE0, 0x08 }; CHECK_X86_OPS(c, 6, "cmpoxadd", "[r16], ecx, eax"); }
    { static const uint8_t c[] = { 0x62, 0xF9, 0x7C, 0x48, 0x28, 0x00 }; CHECK_X86_OPS(c, 6, "vmovaps", "zmm0, [r16]"); }
    { static const uint8_t c[] = { 0x62, 0xF1, 0x78, 0x48, 0x28, 0x04, 0x20 }; CHECK_X86_OPS(c, 7, "vmovaps", "zmm0, [rax+r20]"); }
    { static const uint8_t c[] = { 0x62, 0x09, 0x08, 0x40, 0x58, 0x3C, 0x3F }; CHECK_X86_OPS(c, 7, "vaddps", "zmm31, zmm30, [r31+r31]"); }
    { static const uint8_t c[] = { 0x67, 0x62, 0xF9, 0x7C, 0x48, 0x28, 0x00 }; CHECK_X86_OPS(c, 7, "vmovaps", "zmm0, [r16d]"); }
    { static const uint8_t c[] = { 0x66, 0x0F, 0x38, 0x80, 0x08 }; CHECK_X86_OPS(c, 5, "invept", "rcx, [rax]"); }
    { static const uint8_t c[] = { 0x66, 0x0F, 0x38, 0xF5, 0x08 }; CHECK_X86_OPS(c, 5, "wrussd", "[rax], ecx"); }
    { static const uint8_t c[] = { 0x0F, 0x38, 0xFC, 0x08 }; CHECK_X86_OPS(c, 4, "aadd", "[rax], ecx"); }
    { static const uint8_t c[] = { 0xF3, 0x0F, 0x38, 0xD8, 0x08 }; CHECK_X86_OPS(c, 5, "aesencwide128kl", "[rax]"); }
    { static const uint8_t c[] = { 0xF3, 0x0F, 0x38, 0xDC, 0xC8 }; CHECK_X86_OPS(c, 5, "loadiwkey", "xmm1, xmm0"); }
    { static const uint8_t c[] = { 0xF3, 0x0F, 0x38, 0xFA, 0xC8 }; CHECK_X86_OPS(c, 5, "encodekey128", "ecx, eax"); }
    { static const uint8_t c[] = { 0xF2, 0x48, 0x0F, 0x38, 0xF6, 0x08 }; CHECK_X86_OPS(c, 6, "wrssq", "[rax], rcx"); }
    { static const uint8_t c[] = { 0x0F, 0xB1, 0xC8 }; CHECK_X86_OPS(c, 3, "cmpxchg", "eax, ecx"); }
    { static const uint8_t c[] = { 0xF3, 0x0F, 0xBC, 0xC8 }; CHECK_X86_OPS(c, 4, "tzcnt", "ecx, eax"); }
    { static const uint8_t c[] = { 0x0F, 0xA4, 0xC8, 0x01 }; CHECK_X86_OPS(c, 4, "shld", "eax, ecx, 0x1"); }
    { static const uint8_t c[] = { 0xF3, 0x0F, 0xB8, 0xC8 }; CHECK_X86_OPS(c, 4, "popcnt", "ecx, eax"); }
    { static const uint8_t c[] = { 0x0F, 0x20, 0xC8 }; CHECK_X86_OPS(c, 3, "mov", "rax, cr1"); }
    { static const uint8_t c[] = { 0x0F, 0xC7, 0xF0 }; CHECK_X86_OPS(c, 3, "rdrand", "eax"); }
    { static const uint8_t c[] = { 0x0F, 0xAE, 0xF0 }; CHECK_X86(c, 3, "mfence"); }
    { static const uint8_t c[] = { 0x0F, 0x01, 0xC8 }; CHECK_X86(c, 3, "monitor"); }
    { static const uint8_t c[] = { 0x48, 0x0F, 0x07 }; CHECK_X86(c, 3, "sysretq"); }
    { static const uint8_t c[] = { 0x66, 0x0F, 0x78, 0xC8, 0x01, 0x02 }; CHECK_X86_OPS(c, 6, "extrq", "xmm0, 0x1, 0x2"); }
    { static const uint8_t c[] = { 0x0F, 0xFC, 0xC8 }; CHECK_X86_OPS(c, 3, "paddb", "mm1, mm0"); }
    { static const uint8_t c[] = { 0xF2, 0x0F, 0xD6, 0xC8 }; CHECK_X86_OPS(c, 4, "movdq2q", "mm1, xmm0"); }
    { static const uint8_t c[] = { 0xF3, 0x0F, 0xD6, 0xC8 }; CHECK_X86_OPS(c, 4, "movq2dq", "xmm1, mm0"); }
    { static const uint8_t c[] = { 0x0F, 0x2C, 0xC8 }; CHECK_X86_OPS(c, 3, "cvttps2pi", "mm1, xmm0"); }
    { static const uint8_t c[] = { 0x4C, 0x0F, 0x2C, 0xC0 }; CHECK_X86_OPS(c, 4, "cvttps2pi", "mm0, xmm0"); } /* REX does not extend mm regs */
    { static const uint8_t c[] = { 0x66, 0x48, 0xF7, 0xC0, 0x01, 0x02, 0x03, 0x04 }; CHECK_X86_OPS(c, 8, "test", "rax, 0x4030201"); } /* 66+REX.W imm32 */
    { static const uint8_t c[] = { 0x66, 0x8F, 0xC0 }; CHECK_X86_OPS(c, 3, "pop", "ax"); } /* 66 pop rm16 */
    { static const uint8_t c[] = { 0x66, 0x41, 0x8F, 0xC0 }; CHECK_X86_OPS(c, 4, "pop", "r8w"); }
    { static const uint8_t c[] = { 0x0F, 0xA6, 0xC0 }; CHECK_X86_OPS(c, 3, "montmul", ""); } /* PadLock reg0 */
    { static const uint8_t c[] = { 0x0F, 0xA7, 0xE8 }; CHECK_X86_OPS(c, 3, "xcryptofb", ""); } /* PadLock reg5 */
    { static const uint8_t c[] = { 0xF3, 0x0F, 0x38, 0xD8, 0x00 }; CHECK_X86_OPS(c, 5, "aesencwide128kl", "[rax]"); }
    { static const uint8_t c[] = { 0x0F, 0x2A, 0xC8 }; CHECK_X86_OPS(c, 3, "cvtpi2ps", "xmm1, mm0"); }
    { static const uint8_t c[] = { 0x0F, 0xC4, 0xC8, 0x01 }; CHECK_X86_OPS(c, 4, "pinsrw", "mm1, eax, 0x1"); }
    { static const uint8_t c[] = { 0x0F, 0xC5, 0xC8, 0x01 }; CHECK_X86_OPS(c, 4, "pextrw", "ecx, mm0, 0x1"); }
    { static const uint8_t c[] = { 0xF3, 0x48, 0x0F, 0x7E, 0xC8 }; CHECK_X86_OPS(c, 5, "movq", "rax, mm1"); }
    { static const uint8_t c[] = { 0x66, 0x0F, 0xC3, 0x08 }; CHECK_X86_OPS(c, 4, "movnti", "[rax], ecx"); }
    { static const uint8_t c[] = { 0xC5, 0xF9, 0x70, 0xC8, 0x01 }; CHECK_X86_OPS(c, 5, "vpshufd", "xmm1, xmm0, 0x1"); }
    { static const uint8_t c[] = { 0xC5, 0xF2, 0x51, 0xC8 }; CHECK_X86_OPS(c, 4, "vsqrtss", "xmm1, xmm1, xmm0"); }
    { static const uint8_t c[] = { 0xC5, 0xF3, 0x5A, 0xC8 }; CHECK_X86_OPS(c, 4, "vcvtsd2ss", "xmm1, xmm1, xmm0"); }
    { static const uint8_t c[] = { 0xC5, 0xF8, 0x12, 0x08 }; CHECK_X86_OPS(c, 4, "vmovlps", "xmm1, xmm0, [rax]"); }
    { static const uint8_t c[] = { 0xC5, 0xF0, 0x77 }; CHECK_X86(c, 3, "db"); }
    { static const uint8_t c[] = { 0xC5, 0xF8, 0x77 }; CHECK_X86(c, 3, "vzeroupper"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0x68, 0xF2, 0xC1 }; CHECK_X86_OPS(c, 5, "andn", "eax, edx, ecx"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0xE0, 0xF3, 0xD8 }; CHECK_X86_OPS(c, 5, "blsi", "rbx, rax"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0xE0, 0xF3, 0xC8 }; CHECK_X86_OPS(c, 5, "blsr", "rbx, rax"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0xF0, 0xF5, 0xD8 }; CHECK_X86_OPS(c, 5, "bzhi", "rbx, rax, rcx"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0xFB, 0xF5, 0xD9 }; CHECK_X86_OPS(c, 5, "pdep", "rbx, rax, rcx"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0xFA, 0xF5, 0xD9 }; CHECK_X86_OPS(c, 5, "pext", "rbx, rax, rcx"); }
    { static const uint8_t c[] = { 0xC4, 0xE3, 0x71, 0x4A, 0xC2, 0x30 }; CHECK_X86_OPS(c, 6, "vblendvps", "xmm0, xmm1, xmm2, xmm3"); }
    { static const uint8_t c[] = { 0xC4, 0xE3, 0x71, 0x4A, 0xC2, 0x90 }; CHECK_X86_OPS(c, 6, "vblendvps", "xmm0, xmm1, xmm2, xmm9"); }
    { static const uint8_t c[] = { 0xC4, 0x63, 0x71, 0x4A, 0xC2, 0x30 }; CHECK_X86_OPS(c, 6, "vblendvps", "xmm8, xmm1, xmm2, xmm3"); }
    { static const uint8_t c[] = { 0xC4, 0xE3, 0x7B, 0xF0, 0xC8, 0x05 }; CHECK_X86_OPS(c, 6, "rorx", "ecx, eax, 0x5"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0x79, 0x1C, 0xC8 }; CHECK_X86_OPS(c, 5, "vpabsb", "xmm1, xmm0"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0x60, 0x48, 0xCA }; CHECK_X86_OPS(c, 5, "ttmmultf32ps", "tmm1, tmm2, tmm3"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0x63, 0x5E, 0xCA }; CHECK_X86_OPS(c, 5, "tdpbssd", "tmm1, tmm2, tmm3"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0x7B, 0x49, 0xE0 }; CHECK_X86_OPS(c, 5, "tilezero", "tmm4"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0x7A, 0x5F, 0xCA }; CHECK_X86_OPS(c, 5, "ttransposed", "tmm1, tmm2"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0xE0, 0x6B, 0xCA }; CHECK_X86_OPS(c, 5, "tconjtcmmimfp16ps", "tmm1, tmm2, tmm3"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0x7B, 0x4B, 0x0C, 0x20 }; CHECK_X86_OPS(c, 6, "tileloadd", "tmm1, [rax]"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0x7A, 0x4B, 0x1C, 0x20 }; CHECK_X86_OPS(c, 6, "tilestored", "[rax], tmm3"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0x78, 0x49, 0x00 }; CHECK_X86_OPS(c, 5, "ldtilecfg", "[rax]"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0x79, 0x49, 0x01 }; CHECK_X86_OPS(c, 5, "sttilecfg", "[rcx]"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0x7B, 0x4A, 0x0C, 0x20 }; CHECK_X86_OPS(c, 6, "tileloaddrs", "tmm1, [rax]"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0x79, 0x4A, 0x0C, 0x20 }; CHECK_X86_OPS(c, 6, "tileloaddrst1", "tmm1, [rax]"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0x79, 0x4B, 0x0C, 0x20 }; CHECK_X86_OPS(c, 6, "tileloaddt1", "tmm1, [rax]"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0x7B, 0x49, 0xCA }; CHECK_X86(c, 5, "db"); } /* tilezero rm constraint: full-length rejection */
    { static const uint8_t c[] = { 0x48, 0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF }; CHECK_X86_OPS(c, 10, "movabs", "rax, 0xffffffffffffffff"); }
    { static const uint8_t c[] = { 0x66, 0x81, 0xC8, 0x00, 0x90 }; CHECK_X86_OPS(c, 5, "or", "ax, 0x9000"); }
    { static const uint8_t c[] = { 0xC6, 0xFF }; CHECK_X86(c, 2, "db"); }
    { static const uint8_t c[] = { 0x8D, 0xF9 }; CHECK_X86(c, 2, "db"); }
    { static const uint8_t c[] = { 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x2E, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00 }; CHECK_X86_OPS(c, 15, "nop", "[rax+rax]"); }
    { static const uint8_t c[] = { 0x0F, 0x00, 0xC8 }; CHECK_X86_OPS(c, 3, "str", "eax"); }
    { static const uint8_t c[] = { 0x8E, 0xD8 }; CHECK_X86_OPS(c, 2, "mov", "ds, eax"); }
    { static const uint8_t c[] = { 0x04, 0xC8 }; CHECK_X86_OPS(c, 2, "add", "al, -0x38"); }
    { static const uint8_t c[] = { 0xA4 }; CHECK_X86_OPS(c, 1, "movsb", "es:[rdi], [rsi]"); }
    { static const uint8_t c[] = { 0xAA }; CHECK_X86_OPS(c, 1, "stosb", "es:[rdi], al"); }
    { static const uint8_t c[] = { 0xD0, 0xC8 }; CHECK_X86_OPS(c, 2, "ror", "al"); }
    { static const uint8_t c[] = { 0x48, 0xFF, 0x58, 0x00 }; CHECK_X86_OPS(c, 4, "lcall", "[rax]"); }
    { static const uint8_t c[] = { 0xFF, 0x58, 0x00 }; CHECK_X86_OPS(c, 3, "call", "[rax]"); }
    { static const uint8_t c[] = { 0x66, 0xFF, 0x68, 0x00 }; CHECK_X86_OPS(c, 4, "ljmp", "[rax]"); }
    { static const uint8_t c[] = { 0xFF, 0x68, 0x00 }; CHECK_X86_OPS(c, 3, "jmp", "[rax]"); }
    { static const uint8_t c[] = { 0x66, 0x50 }; CHECK_X86_OPS(c, 2, "push", "ax"); }
    { static const uint8_t c[] = { 0x66, 0x48, 0x50 }; CHECK_X86_OPS(c, 3, "push", "rax"); }
    { static const uint8_t c[] = { 0xCF }; CHECK_X86(c, 1, "iretd"); }
    { static const uint8_t c[] = { 0x66, 0xCF }; CHECK_X86(c, 2, "iret"); }
    { static const uint8_t c[] = { 0x87, 0x08 }; CHECK_X86_OPS(c, 2, "xchg", "[rax], ecx"); }
    { static const uint8_t c[] = { 0x91 }; CHECK_X86_OPS(c, 1, "xchg", "eax, ecx"); }
    { static const uint8_t c[] = { 0x48, 0x6D }; CHECK_X86_OPS(c, 2, "insd", "es:[rdi], dx"); }
    { static const uint8_t c[] = { 0x48, 0x05, 0xFF, 0xFF, 0xFF, 0xFF }; CHECK_X86_OPS(c, 6, "add", "rax, -0x1"); }
    { static const uint8_t c[] = { 0xC2, 0xFF, 0xFF }; CHECK_X86_OPS(c, 3, "ret", "-0x1"); }
    { static const uint8_t c[] = { 0xF3, 0x48, 0x90 }; CHECK_X86_OPS(c, 3, "xchg", "rax, rax"); }
    { static const uint8_t c[] = { 0x48, 0x90 }; CHECK_X86(c, 2, "nop"); }
    { static const uint8_t c[] = { 0x67, 0xE3, 0x00 }; CHECK_X86_OPS(c, 3, "jecxz", "0x1003"); }
    { static const uint8_t c[] = { 0xE3, 0x00 }; CHECK_X86_OPS(c, 2, "jrcxz", "0x1002"); }
    { static const uint8_t c[] = { 0xF3, 0xA4 }; CHECK_X86(c, 2, "movsb"); }
    { static const uint8_t c[] = { 0xF3, 0x48, 0xAB }; CHECK_X86(c, 3, "stosq"); }
    { static const uint8_t c[] = { 0x48, 0xF3, 0xAB }; CHECK_X86(c, 3, "stosd"); }
    { static const uint8_t c[] = { 0x40, 0x48, 0x90 }; CHECK_X86(c, 3, "nop"); }
    { static const uint8_t c[] = { 0xEC }; CHECK_X86_OPS(c, 1, "in", "al, dx"); }
    { static const uint8_t c[] = { 0x9B }; CHECK_X86(c, 1, "wait"); }
    { static const uint8_t c[] = { 0x8B, 0x04, 0x25, 0x00, 0x00, 0x00, 0x00 };
      CHECK_X86_OPS(c, 7, "mov", "[0x0]"); }
    { static const uint8_t c[] = { 0xF4 };
      CHECK(disasm_at_arch(c, sizeof c, 0, 0x1000, ARCH_X86_64, &ins) == 1);
      CHECK(!strcmp(ins.mnemonic, "hlt") && ins.is_branch); }
    { static const uint8_t c[] = { 0xF1 }; /* int1 invalid in 64-bit (assembler/objdump agree) */
      CHECK(disasm_at_arch(c, sizeof c, 0, 0x1000, ARCH_X86_64, &ins) == 1);
      CHECK(!strcmp(ins.mnemonic, "db") && !ins.valid); }
    { static const uint8_t c[] = { 0xC6, 0xF8, 0x90 }; CHECK_X86_OPS(c, 3, "xabort", "-0x70"); }
    { static const uint8_t c[] = { 0xC7, 0xF8, 0x00, 0x00, 0x00, 0x00 }; CHECK_X86_OPS(c, 6, "xbegin", "0x1006"); }
    { static const uint8_t c[] = { 0xF3, 0x0F, 0xC7, 0xF8 }; CHECK_X86_OPS(c, 4, "rdpid", "rax"); }
    { static const uint8_t c[] = { 0xF3, 0x0F, 0xC7, 0xF0 }; CHECK_X86_OPS(c, 4, "senduipi", "rax"); }
    { static const uint8_t c[] = { 0x0F, 0xC7, 0xF8 }; CHECK_X86_OPS(c, 3, "rdseed", "eax"); }
    { static const uint8_t c[] = { 0x0F, 0x1C, 0x00 }; CHECK_X86_OPS(c, 3, "cldemote", "[rax]"); }
    { static const uint8_t c[] = { 0xF3, 0x0F, 0x3A, 0xF0, 0xC0, 0x42 }; CHECK_X86_OPS(c, 6, "hreset", "0x42"); }
    { static const uint8_t c[] = { 0x0F, 0x0F, 0xC0, 0x90 }; CHECK_X86_OPS(c, 4, "pfcmpge", "mm0, mm0"); }
    /* strict x86 sweep: k-op VEX.L/vvvv gates, vmaskmovdqu L0, C4 vzero, CMPccXADD/SM3/tilerelease */
    { static const uint8_t c[] = { 0xC5, 0xFC, 0x41, 0xC0 }; CHECK_X86_OPS(c, 4, "kandw", "k0, k0, k0"); }
    { static const uint8_t c[] = { 0xC5, 0x84, 0x41, 0xC0 }; CHECK_X86(c, 4, "db"); } /* kandw L/vvvv constraint: full-length rejection */
    { static const uint8_t c[] = { 0xC5, 0xF9, 0xF7, 0xC0 }; CHECK_X86(c, 4, "vmaskmovdqu"); }
    { static const uint8_t c[] = { 0xC5, 0xFD, 0xF7, 0xC0 }; CHECK_X86(c, 3, "db"); }
    { static const uint8_t c[] = { 0xC4, 0xE1, 0x78, 0x77 }; CHECK_X86(c, 4, "vzeroupper"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0x79, 0xE3, 0x00 }; CHECK_X86_OPS(c, 5, "cmpaexadd", "[rax], eax, eax"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0x78, 0xDA, 0xC0 }; CHECK_X86(c, 5, "vsm3msg1"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0x78, 0x49, 0xC0 }; CHECK_X86(c, 5, "tilerelease"); }
    /* EVEX: masked vaddps ok, masked vpsadbw rejected, BMI/tile GP forms, cmp imm not predicate */
    { static const uint8_t c[] = { 0x62, 0xF1, 0x7C, 0x42, 0x58, 0xC0 }; CHECK_X86_OPS(c, 6, "vaddps", "{k2}"); }
    { static const uint8_t c[] = { 0x62, 0xF1, 0x7D, 0x02, 0xF6, 0xC0 }; CHECK_X86(c, 5, "db"); }
    { static const uint8_t c[] = { 0x62, 0xF2, 0x7C, 0x00, 0xF2, 0xC0 }; CHECK_X86_OPS(c, 6, "andn", "r16d"); }
    { static const uint8_t c[] = { 0x62, 0xF2, 0x7D, 0x40, 0x4A, 0xC0 }; CHECK_X86_OPS(c, 6, "tilemovrow", "tmm0"); }
    { static const uint8_t c[] = { 0x62, 0xF3, 0x7C, 0x00, 0xC2, 0xC0, 0x90 }; CHECK_X86_OPS(c, 7, "vcmpph", "0x90"); }
    /* VEX/EVEX operand sweep fixes: pextr GP dest widths, extract order, broadcast dest, pmovmskb eax, BMI shift order, V' +16 on GP vvvv */
    { static const uint8_t c[] = { 0xC4, 0xE3, 0x79, 0x14, 0xC0, 0x90 }; CHECK_X86_OPS(c, 6, "vpextrb", "eax, xmm0, 0x90"); }
    { static const uint8_t c[] = { 0xC4, 0xE3, 0xF9, 0x16, 0xC0, 0x90 }; CHECK_X86_OPS(c, 6, "vpextrq", "rax, xmm0, 0x90"); }
    { static const uint8_t c[] = { 0xC4, 0xE3, 0xF9, 0x17, 0xC0, 0x90 }; CHECK_X86_OPS(c, 6, "vextractps", "eax, xmm0, 0x90"); }
    { static const uint8_t c[] = { 0xC4, 0xE3, 0x7D, 0x19, 0xC0, 0x90 }; CHECK_X86_OPS(c, 6, "vextractf128", "xmm0, ymm0, 0x90"); }
    { static const uint8_t c[] = { 0xC4, 0xE2, 0x7D, 0x18, 0xC0 }; CHECK_X86_OPS(c, 5, "vbroadcastss", "ymm0, xmm0"); }
    { static const uint8_t c[] = { 0xC4, 0xE1, 0xF9, 0xD7, 0xC0 }; CHECK_X86_OPS(c, 5, "vpmovmskb", "eax, xmm0"); }
    { static const uint8_t c[] = { 0x62, 0xF2, 0x7D, 0x00, 0xF7, 0xC0 }; CHECK_X86_OPS(c, 6, "shlx", "eax, eax, r16d"); }
    { static const uint8_t c[] = { 0x62, 0xF2, 0x7D, 0x00, 0xE0, 0x00 }; CHECK_X86_OPS(c, 6, "cmpoxadd", "[rax], eax, r16d"); }
    { static const uint8_t c[] = { 0x62, 0xF2, 0x7D, 0x40, 0x4A, 0xC0 }; CHECK_X86_OPS(c, 6, "tilemovrow", "zmm0, tmm0, r16d"); }
    { static const uint8_t c[] = { 0x62, 0xF2, 0x7C, 0x40, 0x6D, 0xC0 }; CHECK_X86_OPS(c, 6, "tcvtrowps2phh", "zmm0, tmm0, r16d"); }
    /* FF group register widths (real-corpus find): near call/jmp r/m64 always (66h ignored); push honors 66h else r/m64; inc/dec stay operand-sized */
    { static const uint8_t c[] = { 0xFF, 0xD0 }; CHECK_X86_OPS(c, 2, "call", "rax"); }
    { static const uint8_t c[] = { 0x66, 0xFF, 0xD0 }; CHECK_X86_OPS(c, 3, "call", "rax"); }
    { static const uint8_t c[] = { 0xFF, 0xE0 }; CHECK_X86_OPS(c, 2, "jmp", "rax"); }
    { static const uint8_t c[] = { 0x66, 0xFF, 0xE0 }; CHECK_X86_OPS(c, 3, "jmp", "rax"); }
    { static const uint8_t c[] = { 0xFF, 0xF0 }; CHECK_X86_OPS(c, 2, "push", "rax"); }
    { static const uint8_t c[] = { 0x41, 0xFF, 0xF7 }; CHECK_X86_OPS(c, 3, "push", "r15"); }
    { static const uint8_t c[] = { 0x41, 0xFF, 0xC7 }; CHECK_X86_OPS(c, 3, "inc", "r15d"); }
    /* SIB riz pseudo-index: printed iff scale > 1 or base field != 100 with a base present */
    { static const uint8_t c[] = { 0x8B, 0x44, 0x20, 0x10 }; CHECK_X86_OPS(c, 4, "mov", "[rax+riz+0x10]"); }
    { static const uint8_t c[] = { 0x8B, 0x04, 0x65, 0x00, 0x04, 0x00, 0x00 }; CHECK_X86_OPS(c, 7, "mov", "[2*riz+0x400]"); }
    { static const uint8_t c[] = { 0x49, 0x8B, 0x34, 0x24 }; CHECK_X86_OPS(c, 4, "mov", "[r12]"); }
    { static const uint8_t c[] = { 0x8B, 0x04, 0x25, 0x00, 0x04, 0x00, 0x00 }; CHECK_X86_OPS(c, 7, "mov", "[0x400]"); }
    { static const uint8_t c[] = { 0x8C, 0x24, 0xA4 }; CHECK_X86_OPS(c, 3, "mov", "[rsp+4*riz]"); }
    { static const uint8_t c[] = { 0x66, 0xFF, 0xF0 };
      CHECK(disasm_at_arch(c, sizeof c, 0, 0x1000, ARCH_X86_64, &ins) == 3);
      CHECK(!strcmp(ins.mnemonic, "push") && !strcmp(ins.operands, "ax")); }
    /* EVEX disp8xN arbitration: narrower mem tuples scale by element/half size, unscaled forms by 1 */
    { static const uint8_t c[] = { 0x62, 0xF1, 0x7C, 0x08, 0x12, 0x40, 0x08 }; CHECK_X86_OPS(c, 7, "vmovlps", "[rax+0x40]"); }
    { static const uint8_t c[] = { 0x62, 0xF1, 0x7D, 0x08, 0x6E, 0x40, 0x08 }; CHECK_X86_OPS(c, 7, "vmovd", "[rax+0x20]"); }
    { static const uint8_t c[] = { 0x62, 0xF2, 0x7D, 0x08, 0x8A, 0x40, 0x08 }; CHECK_X86_OPS(c, 7, "vcompressps", "[rax+0x20]"); }
    { static const uint8_t c[] = { 0x62, 0xF2, 0x7D, 0x00, 0xE0, 0x40, 0x08 }; CHECK_X86_OPS(c, 7, "cmpoxadd", "[rax+0x8], eax, r16d"); }
    { static const uint8_t c[] = { 0x62, 0xF2, 0x7C, 0x08, 0xF2, 0x40, 0x08 }; CHECK_X86_OPS(c, 7, "andn", "eax, eax, [rax+0x8]"); }
    /* EVEX kmov mem / tilecfg / rorx forms */
    { static const uint8_t c[] = { 0x62, 0xF1, 0x7C, 0x08, 0x90, 0x40, 0x08 }; CHECK_X86_OPS(c, 7, "kmovw", "k0, [rax+0x8]"); }
    { static const uint8_t c[] = { 0x62, 0xF1, 0x7C, 0x08, 0x91, 0x40, 0x08 }; CHECK_X86_OPS(c, 7, "kmovw", "[rax+0x8], k0"); }
    { static const uint8_t c[] = { 0x62, 0xF2, 0x7C, 0x08, 0x49, 0x40, 0x08 }; CHECK_X86_OPS(c, 7, "ldtilecfg", "[rax+0x8]"); }
    { static const uint8_t c[] = { 0x62, 0xF2, 0x7D, 0x08, 0x49, 0x40, 0x08 }; CHECK_X86_OPS(c, 7, "sttilecfg", "[rax+0x8]"); }
    { static const uint8_t c[] = { 0x62, 0xF3, 0x7F, 0x08, 0xF0, 0x40, 0x08, 0x90 }; CHECK_X86_OPS(c, 8, "rorx", "eax, [rax+0x8], 0x90"); }
    /* EVEX.b validity: broadcast only where the ISA allows it; vexp2 packed is 512-bit only */
    { static const uint8_t c[] = { 0x62, 0xF1, 0x7D, 0x58, 0xFC, 0x40, 0x08 }; CHECK_X86(c, 5, "db"); }
    { static const uint8_t c[] = { 0x62, 0xF1, 0x7E, 0x18, 0x58, 0x40, 0x08 }; CHECK_X86(c, 7, "db"); } /* scalar broadcast-to-mem: full-length rejection */
    { static const uint8_t c[] = { 0x62, 0xF2, 0x7D, 0x28, 0xC8, 0x40, 0x08 }; CHECK_X86(c, 5, "db"); }
    { static const uint8_t c[] = { 0x62, 0xF2, 0x7D, 0x48, 0xC8, 0x40, 0x08 }; CHECK_X86_OPS(c, 7, "vexp2ps", "[rax+0x200]"); }
    /* EVEX SAE/rounding decoration on reg-reg forms (b=1, mod=3): {rn/rd/ru/rz-sae} or plain {sae} */
    { static const uint8_t c[] = { 0x62, 0xF1, 0x7C, 0x18, 0x58, 0xC8 }; CHECK_X86_OPS(c, 6, "vaddps", "zmm1, zmm0, zmm0, {rn-sae}"); }
    { static const uint8_t c[] = { 0x62, 0xF1, 0x7C, 0x78, 0x58, 0xC8 }; CHECK_X86_OPS(c, 6, "vaddps", "zmm1, zmm0, zmm0, {rz-sae}"); }
    { static const uint8_t c[] = { 0x62, 0xF1, 0x7E, 0x18, 0x58, 0xC8 }; CHECK_X86_OPS(c, 6, "vaddss", "xmm1, xmm0, xmm0, {rn-sae}"); }
    { static const uint8_t c[] = { 0x62, 0xF1, 0x7C, 0x58, 0x51, 0xC8 }; CHECK_X86_OPS(c, 6, "vsqrtps", "zmm1, zmm0, {ru-sae}"); }
    { static const uint8_t c[] = { 0x62, 0xF3, 0x7C, 0x18, 0x56, 0xC8, 0x00 }; CHECK_X86_OPS(c, 7, "vreduceph", "zmm1, zmm0, {sae}, 0x0"); }
    { static const uint8_t c[] = { 0x62, 0xF2, 0x7D, 0x18, 0xC8, 0xC8 }; CHECK_X86_OPS(c, 6, "vexp2ps", "zmm1, zmm0, {sae}"); }
    { static const uint8_t c[] = { 0x62, 0xF1, 0xFF, 0x18, 0x5F, 0xC8 }; CHECK_X86_OPS(c, 6, "vmaxsd", "xmm1, xmm0, xmm0, {sae}"); }
    { static const uint8_t c[] = { 0x62, 0xF3, 0x7D, 0x58, 0x1D, 0xD1, 0x03 }; CHECK_X86_OPS(c, 7, "vcvtps2ph", "ymm1, zmm2, {sae}, 0x3"); }
    { static const uint8_t c[] = { 0x62, 0xF3, 0x7C, 0x38, 0x0A, 0xC8, 0x00 }; CHECK_X86_OPS(c, 7, "vrndscalesh", "xmm1, xmm0, xmm0, {sae}, 0x0"); }
    /* Rejection length on invalid encodings: prefix+opcode only (reference decoder
       stops at the failed opcode lookup; map=0 prefixes are not even followed by opcode).
       Operand-constraint failures after a key match (unused-vvvv, k-op mod3/R/vvvv,
       scalar non-move broadcast-to-mem) consume the full ModRM instead. */
    { static const uint8_t c[] = { 0xC5, 0xF9, 0xFF, 0xC8 }; CHECK_X86(c, 3, "db"); }
    { static const uint8_t c[] = { 0xC4, 0xE1, 0x79, 0xFF, 0xC8 }; CHECK_X86(c, 4, "db"); }
    { static const uint8_t c[] = { 0xC4, 0xE0, 0x79, 0xFF, 0xC8 }; CHECK_X86(c, 3, "db"); }
    { static const uint8_t c[] = { 0x62, 0xF1, 0x7D, 0x08, 0xFF, 0xC8 }; CHECK_X86(c, 5, "db"); }
    { static const uint8_t c[] = { 0x62, 0xF0, 0x7D, 0x08, 0x58, 0xC8 }; CHECK_X86(c, 4, "db"); }
    { static const uint8_t c[] = { 0x66, 0xC5, 0xF9, 0xFF, 0xC8 }; CHECK_X86(c, 4, "db"); }
    { static const uint8_t c[] = { 0x0F, 0xFF, 0xC8 }; CHECK_X86(c, 2, "db"); }
    { static const uint8_t c[] = { 0x0F, 0x38, 0xFF, 0xC8 }; CHECK_X86(c, 3, "db"); }
    { static const uint8_t c[] = { 0x0F, 0x3A, 0xFF, 0xC8, 0x00 }; CHECK_X86(c, 3, "db"); }
    { static const uint8_t c[] = { 0xC5, 0x84, 0x28, 0xC8 }; CHECK_X86(c, 4, "db"); } /* VEX unused-vvvv gate: full */
    { static const uint8_t c[] = { 0xC5, 0x80, 0x44, 0xC0 }; CHECK_X86(c, 4, "db"); } /* knot vvvv constraint: full */
    { static const uint8_t c[] = { 0xC5, 0xFC, 0x41, 0x00 }; CHECK_X86(c, 4, "db"); } /* kandw mem form: full */
    { static const uint8_t c[] = { 0x62, 0xF2, 0x01, 0x48, 0x18, 0xC8 }; CHECK_X86(c, 6, "db"); } /* EVEX unused-vvvv gate: full */
    { static const uint8_t c[] = { 0x62, 0xF1, 0x7E, 0x18, 0x2D, 0x40, 0x08 }; CHECK_X86(c, 7, "db"); } /* vcvtss2si broadcast-to-mem: full */
    { static const uint8_t c[] = { 0x62, 0xF1, 0x7E, 0x18, 0x10, 0x40, 0x08 }; CHECK_X86(c, 5, "db"); } /* vmovss broadcast-to-mem: prefix+opcode */
    { static const uint8_t c[] = { 0xC4, 0xE2, 0x79, 0x49, 0x08 }; CHECK_X86(c, 5, "db"); } /* sttilecfg reg-field constraint: full */
    { static const uint8_t c[] = { 0x62, 0xF2, 0x7C, 0x08, 0x49, 0x08 }; CHECK_X86(c, 6, "db"); } /* EVEX ldtilecfg reg-field constraint: full */
    /* Truncated ModRM on a rejected form: opcode-stage length still reported */
    { static const uint8_t c[] = { 0xC5, 0xF9, 0xFF }; CHECK_X86(c, 3, "db"); }
    { static const uint8_t c[] = { 0x0F, 0x38, 0xFF }; CHECK_X86(c, 3, "db"); }
    { static const uint8_t c[] = { 0x0F, 0xFF }; CHECK_X86(c, 2, "db"); }
    { static const uint8_t c[] = { 0x62, 0xF1, 0x7D, 0x08, 0xFF }; CHECK_X86(c, 5, "db"); }
    /* EVEX VSIB gather/scatter: vector index, writemask required, disp8 scaled by element */
    { static const uint8_t c[] = { 0x62, 0xF2, 0x7D, 0x4A, 0x92, 0x04, 0x88 }; CHECK_X86_OPS(c, 7, "vgatherdps", "zmm0{k2}, [rax+4*zmm1]"); }
    { static const uint8_t c[] = { 0x62, 0xF2, 0xFD, 0x4A, 0x92, 0x04, 0xC8 }; CHECK_X86_OPS(c, 7, "vgatherdpd", "[rax+8*ymm1]"); }
    { static const uint8_t c[] = { 0x62, 0xF2, 0x7D, 0x4A, 0x93, 0x04, 0x88 }; CHECK_X86_OPS(c, 7, "vgatherqps", "ymm0{k2}, [rax+4*zmm1]"); }
    { static const uint8_t c[] = { 0x62, 0xF2, 0x7D, 0x0A, 0x93, 0x04, 0x88 }; CHECK_X86_OPS(c, 7, "vgatherqps", "xmm0{k2}, [rax+4*xmm1]"); }
    { static const uint8_t c[] = { 0x62, 0xF2, 0x7D, 0x4A, 0xA2, 0x04, 0x88 }; CHECK_X86_OPS(c, 7, "vscatterdps", "[rax+4*zmm1]{k2}, zmm0"); }
    { static const uint8_t c[] = { 0x62, 0xF2, 0x7D, 0x4A, 0xA3, 0x04, 0x88 }; CHECK_X86_OPS(c, 7, "vscatterqps", "[rax+4*zmm1]{k2}, ymm0"); }
    { static const uint8_t c[] = { 0x62, 0xF2, 0x7D, 0x42, 0x92, 0x04, 0x88 }; CHECK_X86_OPS(c, 7, "vgatherdps", "[rax+4*zmm17]"); }
    { static const uint8_t c[] = { 0x62, 0xF2, 0x7D, 0x4A, 0x92, 0x04, 0x8D, 0x00, 0x04, 0x00, 0x00 }; CHECK_X86_OPS(c, 11, "vgatherdps", "[4*zmm1+0x400]"); }
    { static const uint8_t c[] = { 0x62, 0xF2, 0x7D, 0x48, 0x92, 0x04, 0x88 }; CHECK_X86(c, 5, "db"); }
    /* FS/GS segment overrides print (last prefix wins); CS/DS/ES dropped */
    { static const uint8_t c[] = { 0x64, 0x8B, 0x00 }; CHECK_X86_OPS(c, 3, "mov", "fs:[rax]"); }
    { static const uint8_t c[] = { 0x65, 0x8B, 0x00 }; CHECK_X86_OPS(c, 3, "mov", "gs:[rax]"); }
    { static const uint8_t c[] = { 0x64, 0x65, 0x8B, 0x00 }; CHECK_X86_OPS(c, 4, "mov", "gs:[rax]"); }
    { static const uint8_t c[] = { 0x2E, 0x8B, 0x00 }; CHECK_X86_OPS(c, 3, "mov", "[rax]"); }
    { static const uint8_t c[] = { 0x64, 0xA4 }; CHECK_X86_OPS(c, 2, "movsb", "es:[rdi], fs:[rsi]"); }
    { static const uint8_t c[] = { 0x64, 0xA1, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00 };
      CHECK_X86_OPS(c, 10, "movabs", "fs:[0x100000]"); }
    { static const uint8_t c[] = { 0x0F, 0x0F, 0xC0, 0x00 }; CHECK_X86(c, 4, "db"); }
    /* ARM64 register/unprivileged loads (bit 21 selects) */
    CHECK_ARM_OPS(0xf8626820u, "ldr", "x0, [x1, x2]");
    CHECK_ARM_OPS(0xb8627820u, "ldr", "w0, [x1, x2, lsl #2]");
    CHECK_ARM_OPS(0xb8400820u, "ldtr", "w0, [x1]");
    CHECK_ARM_OPS(0xb8000820u, "sttr", "w0, [x1]");
    CHECK_ARM_OPS(0xf8406820u, "ldtr", "x0, [x1, #0x6]");
    CHECK_ARM_OPS(0xb85f8820u, "ldtr", "w0, [x1, #-0x8]");
    /* ARM64 signed loads: mnemonic + destination width */
    CHECK_ARM_OPS(0xb9800020u, "ldrsw", "x0, [x1]");
    CHECK_ARM_OPS(0x39800020u, "ldrsb", "x0, [x1]");
    CHECK_ARM_OPS(0x39c00020u, "ldrsb", "w0, [x1]");
    CHECK_ARM_OPS(0x79800020u, "ldrsh", "x0, [x1]");
    CHECK_ARM_OPS(0x79c00020u, "ldrsh", "w0, [x1]");
    CHECK_ARM_OPS(0xb89f8020u, "ldursw", "x0, [x1, #-0x8]");
    CHECK_ARM_OPS(0x389f8020u, "ldursb", "x0, [x1, #-0x8]");
    CHECK_ARM_OPS(0x38c00820u, "ldtrsb", "w0, [x1]");
    /* ARM64 prefetch */
    CHECK_ARM_OPS(0xf9800020u, "prfm", "pldl1keep, [x1]");
    CHECK_ARM_OPS(0xf9800821u, "prfm", "pldl1strm");
    CHECK_ARM_OPS(0xf980083cu, "prfm", "#0x1c");
    CHECK_ARM_OPS(0xf9801ce7u, "prfm", "pldslcstrm, [x7, #0x38]"); /* slc prfop names */
    CHECK_ARM_OPS(0xf8a0eaf8u, "rprfm", "#0x30, x0, [x23]"); /* Rt>=24 reg-offset PRFM */
    CHECK_ARM_OPS(0xd3401ce7u, "ubfx", "x7, x7, #0, #8"); /* sf=1: no uxtb alias */
    CHECK_ARM_OPS(0xf8800020u, "prfum", "pldl1keep, [x1]");
    CHECK_ARM_OPS(0xf8a26820u, "prfm", "pldl1keep, [x1, x2]");
    /* ARM64 register branches + traps */
    CHECK_ARM_OPS(0xd61f0120u, "br", "x9");
    CHECK_ARM_OPS(0xd63f0140u, "blr", "x10");
    CHECK_ARM_OPS(0xd61f093fu, "braaz", "x9");
    CHECK_ARM_OPS(0xd63f095fu, "blraaz", "x10");
    CHECK_ARM_OPS(0xd71f092au, "braa", "x9, x10");
    CHECK_ARM_OPS(0xd73f092au, "blraa", "x9, x10");
    CHECK_ARM_OPS(0xd71f0d2au, "brab", "x9, x10");
    CHECK_ARM_W(0xd65f0bffu, "retaa");
    CHECK_ARM_W(0xd65f0fffu, "retab");
    CHECK_ARM_W(0xd69f03e0u, "eret");
    CHECK_ARM_W(0xd6bf03e0u, "drps");
    CHECK_ARM_OPS(0xd4200020u, "brk", "#0x1");
    { uint8_t b[4] = { 0x20, 0x01, 0x1F, 0xD6 }; /* br x9 ends the block */
      CHECK(disasm_at_arch(b, 4, 0, 0x1000, ARCH_ARM64, &ins) == 4);
      CHECK(ins.is_branch && !ins.is_call); }
    { uint8_t b[4] = { 0x40, 0x01, 0x3F, 0xD6 }; /* blr x10 is a call */
      CHECK(disasm_at_arch(b, 4, 0, 0x1000, ARCH_ARM64, &ins) == 4);
      CHECK(ins.is_branch && ins.is_call); }
    /* ARM64 literal + pair */
    CHECK_ARM_OPS(0x98000024u, "ldrsw", "x4");
    CHECK_ARM_OPS(0xd8000080u, "prfm", "pldl1keep");
    CHECK_ARM_OPS(0x69400440u, "ldpsw", "x0, x1, [x2]");
    CHECK_ARM_OPS(0x69000440u, "stgp", "x0, x1, [x2]");
    CHECK_ARM_OPS(0x69008440u, "stgp", "#0x10");
    CHECK_ARM_OPS(0xf8008c20u, "str", "x0, [x1, #0x8]!");
    CHECK_ARM_OPS(0xf8408420u, "ldr", "x0, [x1], #0x8");
    CHECK_ARM_OPS(0x38001c20u, "strb", "w0, [x1, #0x1]!");
    { uint8_t b[4] = { 0xC0, 0xFF, 0xFF, 0x58 }; /* ldr x0, #-8 (negative shift) */
      CHECK(disasm_at_arch(b, 4, 0, 0x1000, ARCH_ARM64, &ins) == 4);
      CHECK(!strcmp(ins.mnemonic, "ldr") && ins.has_target && ins.target == 0xFF8u); }
    /* ARM64 FP/SIMD (V=1) loads/stores: unsigned, unscaled, pre/post,
       register-offset, literal, pair (cross-checked vs otool) */
    CHECK_ARM_OPS(0x3dc00000u, "ldr", "q0, [x0]");
    CHECK_ARM_OPS(0x3d800401u, "str", "q1, [x0, #0x10]");
    CHECK_ARM_OPS(0xbd400020u, "ldr", "s0, [x1]");
    CHECK_ARM_OPS(0xfd400420u, "ldr", "d0, [x1, #0x8]");
    CHECK_ARM_OPS(0x7d400020u, "ldr", "h0, [x1]");
    CHECK_ARM_OPS(0x3d000420u, "str", "b0, [x1, #0x1]");
    CHECK_ARM_OPS(0xfc1f8c62u, "str", "d2, [x3, #-0x8]!");
    CHECK_ARM_OPS(0x3cdf0000u, "ldur", "q0, [x0, #-0x10]");
    CHECK_ARM_OPS(0xfc008000u, "stur", "d0, [x0, #0x8]");
    CHECK_ARM_OPS(0x3c1ff000u, "stur", "b0, [x0, #-0x1]");
    CHECK_ARM_OPS(0x7c403041u, "ldur", "h1, [x2, #0x3]");
    CHECK_ARM_OPS(0xbc004400u, "str", "s0, [x0], #0x4");
    CHECK_ARM_OPS(0x3c008400u, "str", "b0, [x0], #0x8");
    CHECK_ARM_OPS(0x3c9f0fe0u, "str", "q0, [sp, #-0x10]!");
    CHECK_ARM_OPS(0x3ce16800u, "ldr", "q0, [x0, x1]");
    CHECK_ARM_OPS(0x3ce17800u, "ldr", "q0, [x0, x1, lsl #4]");
    CHECK_ARM_OPS(0x3c61681fu, "ldr", "b31, [x0, x1]");
    CHECK_ARM_OPS(0x6d402448u, "ldp", "d8, d9, [x2]");
    CHECK_ARM_OPS(0xadbf07e0u, "stp", "q0, q1, [sp, #-0x20]!");
    CHECK_ARM_OPS(0x2d410440u, "ldp", "s0, s1, [x2, #0x8]");
    CHECK_ARM_OPS(0x2c400440u, "ldnp", "s0, s1, [x2]");
    CHECK_ARM_OPS(0x1cfffe40u, "ldr", "s0,");
    CHECK_ARM_OPS(0x9cfffe20u, "ldr", "q0,");
    { uint8_t b[4] = { 0x40, 0xFE, 0xFF, 0x1C }; /* ldr s0, #-56 -> 0xfc8 at va 0x1000 */
      CHECK(disasm_at_arch(b, 4, 0, 0x1000, ARCH_ARM64, &ins) == 4);
      CHECK(!strcmp(ins.mnemonic, "ldr") && ins.has_target && ins.target == 0xFC8u); }
    /* ARM64 SIMD structure loads/stores (cross-checked vs otool) */
    CHECK_ARM_OPS(0x4c402000u, "ld1.16b", "{ v0, v1, v2, v3 }, [x0]");
    CHECK_ARM_OPS(0x4d40c000u, "ld1r.16b", "{ v0 }, [x0]");
    CHECK_ARM_OPS(0x4cdfa000u, "ld1.16b", "[x0], #32");
    CHECK_ARM_OPS(0x4c407000u, "ld1.16b", "{ v0 }, [x0]");
    CHECK_ARM_OPS(0x0c407000u, "ld1.8b", "{ v0 }");
    CHECK_ARM_OPS(0x4c40a000u, "ld1.16b", "{ v0, v1 }");
    CHECK_ARM_OPS(0x4c402800u, "ld1.4s", "{ v0, v1, v2, v3 }");
    CHECK_ARM_OPS(0x4c007000u, "st1.16b", "{ v0 }");
    CHECK_ARM_OPS(0x4c408000u, "ld2.16b", "{ v0, v1 }");
    CHECK_ARM_OPS(0x4c008000u, "st2.16b", "{ v0, v1 }");
    CHECK_ARM_OPS(0x4c404000u, "ld3.16b", "{ v0, v1, v2 }");
    CHECK_ARM_OPS(0x4c400000u, "ld4.16b", "{ v0, v1, v2, v3 }");
    CHECK_ARM_OPS(0x4c000000u, "st4.16b", "{ v0, v1, v2, v3 }");
    CHECK_ARM_OPS(0x4cdf7000u, "ld1.16b", "[x0], #16");
    CHECK_ARM_OPS(0x4cdf8000u, "ld2.16b", "[x0], #32");
    CHECK_ARM_OPS(0x4cc17000u, "ld1.16b", "[x0], x1");
    CHECK_ARM_OPS(0x4c9f7000u, "st1.16b", "[x0], #16");
    CHECK_ARM_OPS(0x4c40001fu, "ld4.16b", "{ v31, v0, v1, v2 }");
    CHECK_ARM_OPS(0x0d400000u, "ld1.b", "{ v0 }[0], [x0]");
    CHECK_ARM_OPS(0x0d400400u, "ld1.b", "{ v0 }[1]");
    CHECK_ARM_OPS(0x4d401c00u, "ld1.b", "{ v0 }[15]");
    CHECK_ARM_OPS(0x0d404800u, "ld1.h", "{ v0 }[1]");
    CHECK_ARM_OPS(0x4d405800u, "ld1.h", "{ v0 }[7]");
    CHECK_ARM_OPS(0x0d409000u, "ld1.s", "{ v0 }[1]");
    CHECK_ARM_OPS(0x4d409000u, "ld1.s", "{ v0 }[3]");
    CHECK_ARM_OPS(0x0d408400u, "ld1.d", "{ v0 }[0]");
    CHECK_ARM_OPS(0x4d408400u, "ld1.d", "{ v0 }[1]");
    CHECK_ARM_OPS(0x0d600c00u, "ld2.b", "{ v0, v1 }[3]");
    CHECK_ARM_OPS(0x4d406800u, "ld3.h", "{ v0, v1, v2 }[5]");
    CHECK_ARM_OPS(0x4d603c00u, "ld4.b", "{ v0, v1, v2, v3 }[15]");
    CHECK_ARM_OPS(0x4d40a000u, "ld3.s", "{ v0, v1, v2 }[2]");
    CHECK_ARM_OPS(0x4de3a400u, "ld4.d", "[x0], x3");
    CHECK_ARM_OPS(0x4d009000u, "st1.s", "{ v0 }[3]");
    CHECK_ARM_OPS(0x0da20400u, "st2.b", "[x0], x2");
    CHECK_ARM_OPS(0x0ddf0800u, "ld1.b", "[x0], #1");
    CHECK_ARM_OPS(0x0d40c000u, "ld1r.8b", "{ v0 }");
    CHECK_ARM_OPS(0x4d40c000u, "ld1r.16b", "{ v0 }");
    CHECK_ARM_OPS(0x4d40c800u, "ld1r.4s", "{ v0 }");
    CHECK_ARM_OPS(0x4d40cc00u, "ld1r.2d", "{ v0 }");
    CHECK_ARM_OPS(0x4d60c000u, "ld2r.16b", "{ v0, v1 }");
    CHECK_ARM_OPS(0x0d40e000u, "ld3r.8b", "{ v0, v1, v2 }");
    CHECK_ARM_OPS(0x4d60e400u, "ld4r.8h", "{ v0, v1, v2, v3 }");
    CHECK_ARM_OPS(0x4ddfc000u, "ld1r.16b", "[x0], #1");
    CHECK_ARM_OPS(0x4ddfc800u, "ld1r.4s", "[x0], #4");
    /* ARM64 LSE atomics, CAS, acquire/release, exclusives, LDRA
       (cross-checked vs otool) */
    CHECK_ARM_OPS(0x38200041u, "ldaddb", "w0, w1, [x2]");
    CHECK_ARM_OPS(0xf8200041u, "ldadd", "x0, x1, [x2]");
    CHECK_ARM_OPS(0x3821005fu, "staddb", "w1, [x2]");
    CHECK_ARM_OPS(0xf861005fu, "staddl", "x1, [x2]");
    CHECK_ARM_OPS(0xf8a00041u, "ldadda", "x0, x1, [x2]");
    CHECK_ARM_OPS(0xf8e00041u, "ldaddal", "x0, x1, [x2]");
    CHECK_ARM_OPS(0x38e00041u, "ldaddalb", "w0, w1, [x2]");
    CHECK_ARM_OPS(0x38201041u, "ldclrb", "w0, w1, [x2]");
    CHECK_ARM_OPS(0x38207041u, "lduminb", "w0, w1, [x2]");
    CHECK_ARM_OPS(0x38208041u, "swpb", "w0, w1, [x2]");
    CHECK_ARM_OPS(0xf8e08041u, "swpal", "x0, x1, [x2]");
    CHECK_ARM_OPS(0x10000002u, "adr", "x2, 0x1000");
    CHECK_ARM_OPS(0x10000022u, "adr", "x2, 0x1004");
    CHECK_ARM_OPS(0x90000002u, "adrp", "x2, 0x1000");
    CHECK_ARM_OPS(0xf83f9022u, "st64b", "x2, [x1]");
    CHECK_ARM_OPS(0xf83ea022u, "st64bv0", "x30, x2, [x1]");
    CHECK_ARM_OPS(0xf83eb022u, "st64bv", "x30, x2, [x1]");
    CHECK_ARM_OPS(0x783e9022u, "rcwsclr", "x30, x2, [x1]");
    CHECK_ARM_W(0xb83e9022u, ".word"); /* rcw size2 invalid */
    CHECK_ARM_W(0xf83e9022u, ".word"); /* st64b Rs!=31 invalid */
    CHECK_ARM_OPS(0x38209041u, "rcwclr", "x0, x1, [x2]");
    CHECK_ARM_OPS(0x3820a041u, "rcwswp", "x0, x1, [x2]");
    CHECK_ARM_OPS(0xf8a1005fu, "ldadda", "x1, xzr, [x2]");
    CHECK_ARM_OPS(0x3820805fu, "swpb", "w0, wzr, [x2]");
    CHECK_ARM_OPS(0x38bfc020u, "ldaprb", "w0, [x1]");
    CHECK_ARM_OPS(0xf8bfc020u, "ldapr", "x0, [x1]");
    CHECK_ARM_OPS(0x08a07c41u, "casb", "w0, w1, [x2]");
    CHECK_ARM_OPS(0xc8a07c41u, "cas", "x0, x1, [x2]");
    CHECK_ARM_OPS(0xc8e07c41u, "casa", "x0, x1, [x2]");
    CHECK_ARM_OPS(0xc8a0fc41u, "casl", "x0, x1, [x2]");
    CHECK_ARM_OPS(0xc8e0fc41u, "casal", "x0, x1, [x2]");
    CHECK_ARM_OPS(0x08207c82u, "casp", "w0, w1, w2, w3, [x4]");
    CHECK_ARM_OPS(0x48207c82u, "casp", "x0, x1, x2, x3, [x4]");
    CHECK_ARM_OPS(0x0860fc82u, "caspal", "w0, w1, w2, w3, [x4]");
    CHECK_ARM_OPS(0x08607c82u, "caspa", "w0, w1, w2, w3, [x4]");
    CHECK_ARM_OPS(0x08dffc20u, "ldarb", "w0, [x1]");
    CHECK_ARM_OPS(0xc8dffc20u, "ldar", "x0, [x1]");
    CHECK_ARM_OPS(0x089ffc20u, "stlrb", "w0, [x1]");
    CHECK_ARM_OPS(0xc89ffc20u, "stlr", "x0, [x1]");
    CHECK_ARM_OPS(0xc8007c41u, "stxr", "w0, x1, [x2]");
    CHECK_ARM_OPS(0xc800fc41u, "stlxr", "w0, x1, [x2]");
    CHECK_ARM_OPS(0xc85f7c40u, "ldxr", "x0, [x2]");
    CHECK_ARM_OPS(0xc85ffc40u, "ldaxr", "x0, [x2]");
    CHECK_ARM_OPS(0x08007c41u, "stxrb", "w0, w1, [x2]");
    CHECK_ARM_OPS(0x88200881u, "stxp", "w0, w1, w2, [x4]");
    CHECK_ARM_OPS(0xc87f0881u, "ldxp", "x1, x2, [x4]");
    CHECK_ARM_OPS(0x195ff020u, "ldapurb", "w0, [x1, #-0x1]");
    CHECK_ARM_OPS(0x595fe020u, "ldapurh", "w0, [x1, #-0x2]");
    CHECK_ARM_OPS(0x995fc020u, "ldapur", "w0, [x1, #-0x4]");
    CHECK_ARM_OPS(0xd95f8020u, "ldapur", "x0, [x1, #-0x8]");
    CHECK_ARM_OPS(0x999fc020u, "ldapursw", "x0, [x1, #-0x4]");
    CHECK_ARM_OPS(0x199ff020u, "ldapursb", "x0, [x1, #-0x1]");
    CHECK_ARM_OPS(0x19dff020u, "ldapursb", "w0, [x1, #-0x1]");
    CHECK_ARM_OPS(0x599ff020u, "ldapursh", "x0, [x1, #-0x1]");
    CHECK_ARM_OPS(0xd91f8020u, "stlur", "x0, [x1, #-0x8]");
    CHECK_ARM_OPS(0xd91f0e19u, "gcsstr", "x25, [x16]"); /* idx3+imm9[8:1]=0xF8 */
    CHECK_ARM_OPS(0xd91f1ce7u, "gcssttr", "x7, [x7]");
    CHECK_ARM_OPS(0x19001020u, "stlurb", "w0, [x1, #0x1]");
    CHECK_ARM_OPS(0xf8200420u, "ldraa", "x0, [x1]");
    CHECK_ARM_OPS(0xf8201420u, "ldraa", "x0, [x1, #0x8]");
    CHECK_ARM_OPS(0xf87ff420u, "ldraa", "x0, [x1, #-0x8]");
    CHECK_ARM_OPS(0xf8201c20u, "ldraa", "x0, [x1, #0x8]!");
    CHECK_ARM_OPS(0xf8a01420u, "ldrab", "x0, [x1, #0x8]");
    CHECK_ARM_OPS(0xf8fff420u, "ldrab", "x0, [x1, #-0x8]");
    /* ARM64 MTE tag load/store (cross-checked vs otool) */
    CHECK_ARM_OPS(0xd9200820u, "stg", "x0, [x1]");
    CHECK_ARM_OPS(0xd9201820u, "stg", "[x1, #0x10]");
    CHECK_ARM_OPS(0xd93ff820u, "stg", "[x1, #-0x10]");
    CHECK_ARM_OPS(0xd9201c20u, "stg", "[x1, #0x10]!");
    CHECK_ARM_OPS(0xd9201fffu, "stg", "sp, [sp, #0x10]!"); /* Rt=31 is sp for STG family */
    CHECK_ARM_OPS(0xd9201420u, "stg", "[x1], #0x10");
    CHECK_ARM_OPS(0xd9601820u, "stzg", "[x1, #0x10]");
    CHECK_ARM_OPS(0xd9a02820u, "st2g", "[x1, #0x20]");
    CHECK_ARM_OPS(0xd9ffec20u, "stz2g", "[x1, #-0x20]!");
    CHECK_ARM_OPS(0xd9600020u, "ldg", "x0, [x1]");
    CHECK_ARM_OPS(0xd9601020u, "ldg", "[x1, #0x10]");
    CHECK_ARM_OPS(0xd9200020u, "stzgm", "x0, [x1]");
    CHECK_ARM_OPS(0xd9a00020u, "stgm", "x0, [x1]");
    CHECK_ARM_OPS(0xd9e00020u, "ldgm", "x0, [x1]");
    CHECK_ARM_OPS(0x19200420u, "ldtadd", "w0, w0, [x1]");
    CHECK_ARM_OPS(0x59200420u, "ldtadd", "x0, x0, [x1]");
    CHECK_ARM_OPS(0x19e00420u, "ldtaddal", "w0, w0, [x1]");
    CHECK_ARM_OPS(0x19200820u, "rcwcas", "x0, x0, [x1]");
    CHECK_ARM_OPS(0x59200820u, "rcwscas", "x0, x0, [x1]");
    CHECK_ARM_OPS(0x19200c20u, "rcwcasp", "x0, x1, x0, x1, [x1]");
    CHECK_ARM_OPS(0x59e00c20u, "rcwscaspal", "x0, x1, x0, x1, [x1]");
    CHECK_ARM_OPS(0xe9008440u, "sttp", "x0, x1, [x2, #0x8]");
    CHECK_ARM_OPS(0xe9408440u, "ldtp", "x0, x1, [x2, #0x8]");
    CHECK_ARM_OPS(0xe8008440u, "sttnp", "x0, x1, [x2, #0x8]");
    CHECK_ARM_OPS(0xe8408440u, "ldtnp", "x0, x1, [x2, #0x8]");
    CHECK_ARM_OPS(0xec008440u, "sttnp", "q0, q1, [x2, #0x10]");
    CHECK_ARM_OPS(0xed408440u, "ldtp", "q0, q1, [x2, #0x10]");
    CHECK_ARM_OPS(0xec104440u, "sttnp", "q0, q17, [x2, #0x200]");
    /* ARM64 SVE contiguous ld/st + predicated/unpredicated arithmetic
       (cross-checked vs llvm-objdump) */
    CHECK_ARM_OPS(0xa400a000u, "ld1b", "{ z0.b }, p0/z, [x0]");
    CHECK_ARM_OPS(0xa4a0a000u, "ld1h", "{ z0.h }");
    CHECK_ARM_OPS(0xa540a000u, "ld1w", "{ z0.s }");
    CHECK_ARM_OPS(0xa5e0a000u, "ld1d", "{ z0.d }");
    CHECK_ARM_OPS(0xe400e000u, "st1b", "{ z0.b }, p0, [x0]");
    CHECK_ARM_OPS(0xa400e000u, "ldnt1b", "{ z0.b }");
    CHECK_ARM_OPS(0xe590e000u, "stnt1d", "{ z0.d }");
    CHECK_ARM_OPS(0xa41f6000u, "ldff1b", "{ z0.b }, p0/z, [x0]");
    CHECK_ARM_OPS(0xa420e000u, "ld2b", "{ z0.b, z1.b }");
    CHECK_ARM_OPS(0xa5c0e000u, "ld3d", "{ z0.d - z2.d }");
    CHECK_ARM_OPS(0xa4e0e000u, "ld4h", "{ z0.h - z3.h }");
    CHECK_ARM_OPS(0xe530e000u, "st2w", "{ z0.s, z1.s }");
    CHECK_ARM_OPS(0xe470e000u, "st4b", "{ z0.b - z3.b }");
    CHECK_ARM_OPS(0xa580a000u, "ld1sb", "{ z0.d }");
    CHECK_ARM_OPS(0xa500a000u, "ld1sh", "{ z0.d }");
    CHECK_ARM_OPS(0xa480a000u, "ld1sw", "{ z0.d }");
    CHECK_ARM_OPS(0xa401a000u, "ld1b", "[x0, #0x1, mul vl]");
    CHECK_ARM_OPS(0xa41fa000u, "ldnf1b", "[x0, #-0x1, mul vl]");
    CHECK_ARM_OPS(0xa4014000u, "ld1b", "[x0, x1]");
    CHECK_ARM_OPS(0x8580571au, "ldr", "z26, [x24, #0x5, mul vl]"); /* mul-vl imm9 low3=Pg */
    CHECK_ARM_OPS(0xe0000000u, "ld1b", "{za0h.b[w12, 0]}, p0/z, [x0, x0]");
    CHECK_ARM_OPS(0x24a24420u, "cmphs", "p0.s, p1/z, z1.s, #0x9"); /* imm5 bits20-14 walk-verified */
    CHECK_ARM_OPS(0x24a04420u, "cmphs", "p0.s, p1/z, z1.s, #0x1");
    CHECK_ARM_OPS(0x2427dfe0u, "cmphs", "p0.b, p7/z, z31.b, #0x1f");
    CHECK_ARM_OPS(0x246448b3u, "cmphi", "p3.h, p2/z, z5.h, #0x11");
    CHECK_ARM_OPS(0xa4a14000u, "ld1h", "[x0, x1, lsl #1]");
    CHECK_ARM_OPS(0xa420c000u, "ld2b", "{ z0.b, z1.b }, p0/z, [x0, x0]");
    CHECK_ARM_OPS(0xe5306000u, "st2w", "[x0, x16, lsl #2]");
    CHECK_ARM_OPS(0x04000020u, "add", "z0.b, p0/m, z0.b, z1.b");
    CHECK_ARM_OPS(0x04410020u, "sub", "z0.h, p0/m, z0.h, z1.h");
    CHECK_ARM_OPS(0x04900020u, "mul", "z0.s, p0/m, z0.s, z1.s");
    CHECK_ARM_OPS(0x04c80020u, "smax", "z0.d, p0/m, z0.d, z1.d");
    CHECK_ARM_OPS(0x04da0020u, "and", "z0.d, p0/m, z0.d, z1.d");
    CHECK_ARM_OPS(0x04940020u, "sdiv", "z0.s, p0/m, z0.s, z1.s");
    CHECK_ARM_OPS(0x04d38020u, "lsl", "z0.d, p0/m, z0.d, z1.d");
    CHECK_ARM_OPS(0x04108020u, "asr", "z0.b, p0/m, z0.b, z1.b");
    CHECK_ARM_OPS(0x04024020u, "mla", "z0.b, p0/m, z1.b, z2.b");
    CHECK_ARM_OPS(0x0481e040u, "msb", "z0.s, p0/m, z1.s, z2.s");
    CHECK_ARM_OPS(0x04e20020u, "add", "z0.d, z1.d, z2.d");
    CHECK_ARM_OPS(0x04a20420u, "sub", "z0.s, z1.s, z2.s");
    CHECK_ARM_OPS(0x04223020u, "and", "z0.d, z1.d, z2.d");
    CHECK_ARM_OPS(0x65808020u, "fadd", "z0.s, p0/m, z0.s, z1.s");
    CHECK_ARM_OPS(0x65428020u, "fmul", "z0.h, p0/m, z0.h, z1.h");
    CHECK_ARM_OPS(0x65820020u, "fadd", "z0.s, z1.s, z2.s");
    CHECK_ARM_OPS(0x65a20020u, "fmla", "z0.s, p0/m, z1.s, z2.s");
    CHECK_ARM_OPS(0x65d08020u, "ftmad", "z0.d, z0.d, z1.d, #0x0");
    /* ARM64 unallocated forms stay .word */
    CHECK_ARM_OPS(0xa9400040u, "ldp", "x0, x0, [x2]"); /* Rt2==Rt: constrained-unpredictable, oracle decodes */
    CHECK_ARM_W(0xb9c00020u, ".word");
    CHECK_ARM_W(0xf9c00020u, ".word");
    CHECK_ARM_W(0xf8c00020u, ".word");
    CHECK_ARM_W(0xb8c00020u, ".word");
    CHECK_ARM_W(0xd65f07ffu, ".word");
    CHECK_ARM_W(0xd61f0c00u, ".word");
    CHECK_ARM_W(0xd71f012au, ".word");
    CHECK_ARM_W(0xf8620820u, ".word");
    CHECK_ARM_W(0xf8800820u, ".word");
    CHECK_ARM_W(0x7d800000u, ".word"); /* FP unsigned: size=01 opc=10 */
    CHECK_ARM_W(0xfdc00000u, ".word"); /* FP unsigned: size=11 opc=11 */
    CHECK_ARM_W(0xdc000020u, ".word"); /* FP literal opc=3 */
    CHECK_ARM_W(0x68400440u, ".word"); /* GP pair opc=1 mode=0 */
    CHECK_ARM_OPS(0x6d400000u, "ldp", "d0, d0, [x0]"); /* Rt2==Rt: oracle decodes */
    CHECK_ARM_W(0x7c402820u, ".word"); /* FP unprivileged form: unallocated */
    CHECK_ARM_W(0x3c208400u, ".word"); /* FP unscaled with bit21=1 */
    CHECK_ARM_W(0x4c607000u, ".word"); /* structure multiple bit21=1 */
    CHECK_ARM_W(0x4c507000u, ".word"); /* structure multiple no-post bit20=1 */
    CHECK_ARM_W(0x4c457000u, ".word"); /* structure multiple no-post Rm!=0 */
    CHECK_ARM_W(0x0d410000u, ".word"); /* structure single no-post Rm!=0 */
    CHECK_ARM_W(0x4c401000u, ".word"); /* structure multiple opcode 0001 */
    CHECK_ARM_W(0x0d404400u, ".word"); /* lane H fixed bit10=1 */
    CHECK_ARM_W(0x0d409400u, ".word"); /* lane D fixed bit12=1 */
    CHECK_ARM_W(0x0d408c00u, ".word"); /* lane S fixed bit11=1 */
    CHECK_ARM_W(0x0d40d000u, ".word"); /* replicate bit12=1 */
    CHECK_ARM_W(0x4d00c000u, ".word"); /* store replicate */
    CHECK_ARM_W(0x3820d041u, ".word"); /* LSE opc=13 */
    CHECK_ARM_W(0x3820f041u, ".word"); /* LSE opc=15 */
    CHECK_ARM_W(0x88a07841u, ".word"); /* CAS fixed bits14-10 */
    CHECK_ARM_W(0x08217c82u, ".word"); /* CASP Rs odd */
    CHECK_ARM_W(0x08207c83u, ".word"); /* CASP Rt odd */
    CHECK_ARM_W(0x38bfc420u, ".word"); /* LDAPR bits11-10!=00 */
    CHECK_ARM_W(0x99dff020u, ".word"); /* LDAPUR size=10 opc=11 */
    CHECK_ARM_W(0xd99ff020u, ".word"); /* LDAPUR size=3 opc=10 */
    CHECK_ARM_W(0x197ff020u, ".word"); /* LDAPUR bit21=1 */
    CHECK_ARM_W(0xd9201020u, ".word"); /* stzgm imm9!=0 */
    CHECK_ARM_W(0x19210c20u, ".word"); /* rcwcasp Rs odd */
    CHECK_ARM_W(0x19200020u, ".word"); /* rcw class bits11-10=00 */
    CHECK_ARM_W(0x99200820u, ".word"); /* tag class size=2 */
    CHECK_ARM_OPS(0xa420a000u, "ld1b", "{ z0.h }, p0/z, [x0]"); /* dtype4=1: byte load, half dest */
    CHECK_ARM_OPS(0x04c08020u, "asr", "z0.d, p0/m, z0.d, #0x1f"); /* SVE shift-by-immediate */
    CHECK_ARM_OPS(0x65d88020u, "fadd", "z0.d, p0/m, z0.d, #1.0"); /* SVE FP immediate */
    /* SVE batch A: compares, logical, while, ptrue, int-imm, unary,
       reductions, index/addvl, copy/permutation (oracle: llvm-objdump) */
    CHECK_ARM_OPS(0x2481a000u, "cmpeq", "p0.s, p0/z, z0.s, z1.s");
    CHECK_ARM_OPS(0x24c08821u, "cmpge", "p1.d, p2/z, z1.d, z0.d");
    CHECK_ARM_OPS(0x2481a010u, "cmpne", "p0.s, p0/z, z0.s, z1.s");
    CHECK_ARM_OPS(0x25050010u, "cmpgt", "p0.b, p0/z, z0.b, #0x5");
    CHECK_ARM_OPS(0x25432000u, "cmplt", "p0.h, p0/z, z0.h, #0x3");
    CHECK_ARM_OPS(0x25808000u, "cmpeq", "p0.s, p0/z, z0.s, #0x0");
    CHECK_ARM_OPS(0x251f0000u, "cmpge", "#-0x1");
    CHECK_ARM_OPS(0x25044861u, "and", "p1.b, p2/z, p3.b, p4.b");
    CHECK_ARM_OPS(0x25844861u, "orr", "p1.b, p2/z, p3.b, p4.b");
    CHECK_ARM_OPS(0x25444861u, "ands", "p1.b, p2/z, p3.b, p4.b");
    CHECK_ARM_OPS(0x25044a61u, "eor", "p1.b, p2/z, p3.b, p4.b");
    CHECK_ARM_OPS(0x25044a71u, "sel", "p1.b, p2, p3.b, p4.b");
    CHECK_ARM_OPS(0x2504c861u, "brkpa", "p1.b, p2/z, p3.b, p4.b");
    CHECK_ARM_W(0x251f4861u, ".word"); /* logical Pm=31 */
    CHECK_ARM_OPS(0x25211400u, "whilelt", "p0.b, x0, x1");
    CHECK_ARM_OPS(0x25a10400u, "whilelt", "p0.s, w0, w1");
    CHECK_ARM_OPS(0x25211410u, "whilele", "p0.b, x0, x1");
    CHECK_ARM_OPS(0x25211000u, "whilege", "p0.b, x0, x1");
    CHECK_ARM_OPS(0x25209000u, "cntp", "x0, p4, p0.b");
    CHECK_ARM_OPS(0x25219000u, "firstp", "x0, p4, p0.b");
    CHECK_ARM_OPS(0x25228860u, "lastp", "x0, p2, p3.b");
    CHECK_ARM_W(0x25239000u, ".word"); /* firstp-family opc=3 */
    CHECK_ARM_OPS(0x2520d400u, "add", "z0.b, z0.b, #0xa0 ; =160");
    CHECK_ARM_OPS(0x2528d400u, "smax", "z0.b, z0.b, #-0x60");
    CHECK_ARM_OPS(0x2529d400u, "umax", "z0.b, z0.b, #0xa0");
    CHECK_ARM_OPS(0x2538d400u, "mov", "z0.b, #0xa0 ; =160");
    CHECK_ARM_OPS(0x25b8d400u, "mov", "z0.s, #0xffffffa0 ; =4294967200");
    CHECK_ARM_OPS(0x25f8d400u, "mov", "z0.d, #0xffffffffffffffa0 ; =-96");
    CHECK_ARM_OPS(0x2560e7e0u, "add", "z0.h, z0.h, #0x3f00 ; =16128");
    CHECK_ARM_OPS(0x2563f400u, "subr", "z0.h, z0.h, #0xa000 ; =40960");
    CHECK_ARM_OPS(0x25b9d400u, "fmov", "z0.s, #-8.00000000");
    CHECK_ARM_W(0x2539d400u, ".word"); /* fmov imm size=0 */
    CHECK_ARM_OPS(0x2598e3e0u, "ptrue", "p0.s");
    CHECK_ARM_OPS(0x2518e001u, "ptrue", "p1.b, pow2");
    CHECK_ARM_OPS(0x2519e001u, "ptrues", "p1.b, pow2");
    CHECK_ARM_OPS(0x2518e401u, "pfalse", "p1.b");
    CHECK_ARM_OPS(0x2518f001u, "rdffr", "p1.b, p0/z");
    CHECK_ARM_OPS(0x2558f001u, "rdffrs", "p1.b, p0/z");
    CHECK_ARM_OPS(0x2519f001u, "rdffr", "p1.b");
    CHECK_ARM_W(0x2518e01fu, ".word"); /* ptrue Pd=31 */
    CHECK_ARM_OPS(0x0496a000u, "abs", "z0.s, p0/m, z0.s");
    CHECK_ARM_OPS(0x04d7a000u, "neg", "z0.d, p0/m, z0.d");
    CHECK_ARM_OPS(0x04c4a000u, "sxtw", "z0.d, p0/z, z0.d");
    CHECK_ARM_W(0x0412a000u, ".word"); /* sxth size=0 */
    CHECK_ARM_OPS(0x6580a000u, "frintn", "z0.s, p0/m, z0.s");
    CHECK_ARM_OPS(0x65c2a000u, "frintm", "z0.d, p0/m, z0.d");
    CHECK_ARM_OPS(0x658da000u, "fsqrt", "z0.s, p0/m, z0.s");
    CHECK_ARM_OPS(0x6588a000u, "fcvt", "z0.h, p0/m, z0.s");
    CHECK_ARM_OPS(0x650aa000u, "fcvtx", "z0.s, p0/m, z0.d");
    CHECK_ARM_OPS(0x658aa000u, "bfcvt", "z0.h, p0/m, z0.s");
    CHECK_ARM_OPS(0x65cba000u, "fcvt", "z0.d, p0/m, z0.s");
    CHECK_ARM_OPS(0x6510a000u, "frint32z", "z0.s, p0/m, z0.s");
    CHECK_ARM_OPS(0x6554a000u, "scvtf", "z0.h, p0/m, z0.s");
    CHECK_ARM_OPS(0x04002020u, "saddv", "d0, p0, z1.b");
    CHECK_ARM_OPS(0x04c12020u, "uaddv", "d0, p0, z1.d");
    CHECK_ARM_OPS(0x04082020u, "smaxv", "b0, p0, z1.b");
    CHECK_ARM_OPS(0x04052020u, "addqv", "v0.16b, p0, z1.b");
    CHECK_ARM_OPS(0x04102020u, "movprfx", "z0.b, p0/z, z1.b");
    CHECK_ARM_W(0x04c02020u, ".word"); /* saddv size=3 */
    CHECK_ARM_OPS(0x65c02440u, "faddv", "d0, p1, z2.d");
    CHECK_ARM_OPS(0x65862021u, "fmaxv", "s1, p0, z1.s");
    CHECK_ARM_OPS(0x65d02440u, "fcmge", "p0.d, p1/z, z2.d, #0.0");
    CHECK_ARM_OPS(0x65d82440u, "fadda", "d0, p1, d0, z2.d");
    CHECK_ARM_OPS(0x04205020u, "addvl", "x0, x0, #0x1");
    CHECK_ARM_OPS(0x043f57dfu, "addvl", "sp, sp, #-0x2");
    CHECK_ARM_OPS(0x04605060u, "addpl", "x0, x0, #0x3");
    CHECK_ARM_OPS(0x04205820u, "addsvl", "x0, x0, #0x1");
    CHECK_ARM_OPS(0x04e14000u, "index", "z0.d, #0x0, #0x1");
    CHECK_ARM_OPS(0x04e14800u, "index", "z0.d, #0x0, x1");
    CHECK_ARM_OPS(0x04b0e3e0u, "incw", "x0");
    CHECK_ARM_OPS(0x0430e7e2u, "decb", "x2");
    CHECK_ARM_OPS(0x0430e3ffu, "incb", "xzr");
    CHECK_ARM_OPS(0x05a2c020u, "sel", "z0.s, p0, z1.s, z2.s");
    CHECK_ARM_OPS(0x0529e889u, "mov", "z9.b, p10/m, z4.b"); /* sel Zm==Zd alias */
    CHECK_ARM_OPS(0x250f7fffu, "mov", "p15.b, p15/m, p15.b"); /* predicate sel Pn2==Pd alias */
    CHECK_ARM_OPS(0x11c20000u, "smax", "w0, w0, #-0x80"); /* max-imm sel0 signed imm8 */
    CHECK_ARM_OPS(0x11c40000u, "umax", "w0, w0, #0x0"); /* max-imm sel1 */
    CHECK_ARM_OPS(0x2a207fffu, "mvn", "wzr, w0, lsl #31"); /* orn rn31 any shift */
    CHECK_ARM_OPS(0x330103e5u, "bfi", "w5, wzr, #31, #1"); /* no bfc alias in oracle */
    CHECK_ARM_OPS(0x4e21e889u, "frint32z.4s", "v9, v4"); /* arr elem=sz+1 */
    CHECK_ARM_OPS(0x4e61e889u, "frint32z.2d", "v9, v4");
    CHECK_ARM_OPS(0x9adf3090u, "pacga", "x16, x4, sp"); /* Xm sp-class */
    CHECK_ARM_OPS(0xb20103ffu, "mov", "sp, #-0x7fffffff80000000 ; =-9223372034707292160");
    CHECK_ARM_OPS(0x05a26020u, "zip1", "z0.s, z1.s, z2.s");
    CHECK_ARM_OPS(0x05a24020u, "zip1", "p0.s, p1.s, p2.s");
    CHECK_ARM_OPS(0x05a28020u, "lasta", "s0, p0, z1.s");
    CHECK_ARM_OPS(0x0521a020u, "lastb", "w0, p0, z1.b");
    CHECK_ARM_OPS(0x05a18020u, "compact", "z0.s, p0, z1.s");
    CHECK_ARM_OPS(0x05a48020u, "revb", "z0.s, p0/m, z1.s");
    CHECK_ARM_OPS(0x05e68020u, "revw", "z0.d, p0/m, z1.d");
    CHECK_ARM_OPS(0x053c2020u, "mov", "z0.s, z1.s[3]");
    CHECK_ARM_OPS(0x05222020u, "mov", "z0.h, h1");
    CHECK_ARM_OPS(0x05222400u, "dupq", "z0.h, z0.h[0]");
    CHECK_ARM_OPS(0x053c2820u, "tbl", "z0.b, { z1.b, z2.b }, z28.b");
    CHECK_ARM_OPS(0x05212c20u, "tbx", "z0.b, z1.b, z1.b");
    CHECK_ARM_OPS(0x05213420u, "tbxq", "z0.b, z1.b, z1.b");
    CHECK_ARM_OPS(0x05a03800u, "mov", "z0.s, w0");
    CHECK_ARM_OPS(0x05a03820u, "mov", "z0.s, w1");
    CHECK_ARM_OPS(0x05220020u, "ext", "z0.b, z0.b, z1.b, #0x10");
    CHECK_ARM_OPS(0x05620020u, "ext", "z0.b, { z1.b, z2.b }, #0x10");
    CHECK_ARM_OPS(0x05612400u, "extq", "z0.b, z0.b, z0.b, #0x1");
    /* SVE batch D: gather/scatter, quad forms, shift-immediate, fcmp, dot */
    CHECK_ARM_OPS(0xa5010000u, "ld1rqw", "{ z0.s }, p0/z, [x0, x1, lsl #2]");
    CHECK_ARM_OPS(0xa5012000u, "ld1rqw", "{ z0.s }, p0/z, [x0, #0x10]");
    CHECK_ARM_OPS(0xa4a18000u, "ld2q", "{ z0.q, z1.q }, p0/z, [x0, x1, lsl #4]");
    CHECK_ARM_OPS(0xa5018000u, "ld1w", "{ z0.q }, p0/z, [x0, x1, lsl #2]");
    CHECK_ARM_OPS(0xa49fe000u, "ld2q", "{ z0.q, z1.q }, p0/z, [x0, #-0x2, mul vl]");
    CHECK_ARM_OPS(0xa51f2000u, "ld1w", "{ z0.q }, p0/z, [x0, #-0x1, mul vl]");
    CHECK_ARM_OPS(0xe5810000u, "str", "p0, [x0, #0x8, mul vl]");
    CHECK_ARM_OPS(0xe5814000u, "str", "z0, [x0, #0x8, mul vl]");
    CHECK_ARM_OPS(0xe4212000u, "st1q", "{ z0.q }, p0, [z0.d, x1]");
    CHECK_ARM_OPS(0xe4018000u, "st1b", "{ z0.d }, p0, [x0, z1.d, uxtw]");
    CHECK_ARM_OPS(0xe401c000u, "st1b", "{ z0.d }, p0, [x0, z1.d, sxtw]");
    CHECK_ARM_OPS(0xe441a000u, "st1b", "{ z0.d }, p0, [z0.d, #0x1]");
    CHECK_ARM_OPS(0xe4410000u, "st2q", "{ z0.q, z1.q }, p0, [x0, #0x2, mul vl]");
    CHECK_ARM_W(0xe5c18000u, ".word"); /* scatter dtype=3 subop=2 */
    CHECK_ARM_OPS(0x04408020u, "asr", "z0.s, p0/m, z0.s, #0x1f");
    CHECK_ARM_OPS(0x04438020u, "lsl", "z0.s, p0/m, z0.s, #0x1");
    CHECK_ARM_OPS(0x047d9020u, "asr", "z0.s, z1.s, #0x3");
    CHECK_ARM_OPS(0x047d8020u, "asr", "z0.h, z1.h, z29.d");
    CHECK_ARM_OPS(0x65804030u, "fcmgt", "p0.s, p0/z, z1.s, z0.s");
    CHECK_ARM_OPS(0x6540e030u, "facgt", "p0.h, p0/z, z1.h, z0.h");
    CHECK_ARM_OPS(0x44820020u, "sdot", "z0.s, z1.b, z2.b");
    CHECK_ARM_OPS(0x44820420u, "udot", "z0.s, z1.b, z2.b");
    CHECK_ARM_OPS(0x44420820u, "sqdmlalbt", "z0.h, z1.b, z2.b");
    CHECK_ARM_OPS(0x44821020u, "cdot", "z0.s, z1.b, z2.b, #0");
    CHECK_ARM_OPS(0x44620820u, "mla", "z0.h, z1.h, z2.h[4]");
    CHECK_ARM_OPS(0x44a20020u, "sdot", "z0.s, z1.b, z2.b[0]");
    /* SVE class 0x64: pairwise FP, FCADD/FCMLA, narrow/long CVT, FRINT, vecshift */
    CHECK_ARM_OPS(0x64908020u, "faddp", "z0.s, p0/m, z0.s, z1.s");
    CHECK_ARM_OPS(0x64808020u, "fcadd", "z0.s, p0/m, z0.s, z1.s, #90");
    CHECK_ARM_OPS(0x64400020u, "fcmla", "z0.h, p0/m, z1.h, z0.h, #0");
    CHECK_ARM_OPS(0x64406020u, "fcmla", "z0.h, p0/m, z1.h, z0.h, #270");
    CHECK_ARM_OPS(0x6480a020u, "fcvtnt", "z0.h, p0/z, z1.s");
    CHECK_ARM_OPS(0x6490a020u, "faddqv", "v0.4s, p0, z1.s");
    CHECK_ARM_OPS(0x6498a020u, "frintp", "z0.s, p0/z, z1.s");
    CHECK_ARM_OPS(0x641c8020u, "frint32z", "z0.s, p0/z, z1.s");
    CHECK_ARM_OPS(0x641ea020u, "flogb", "z0.h, p0/z, z1.h");
    CHECK_ARM_OPS(0x04588020u, "asr", "z0.h, p0/m, z0.h, z1.d");
    /* SME slice 1: SMSTART/SMSTOP, ZERO {za}, outer products */
    CHECK_ARM_OPS(0xd503457fu, "smstart", "za");
    CHECK_ARM_OPS(0xd503427fu, "smstop", "sm");
    CHECK_ARM_OPS(0x80812000u, "fmopa", "za0.s, p0/m, p1/m, z0.s, z1.s");
    CHECK_ARM_OPS(0xc123181du, "sub", "za.s[w8, 5, vgx2], { z0.s, z1.s }, z3.s"); /* slice bits2-0 */
    CHECK_ARM_OPS(0xc1a17889u, "fmls", "za.s[w11, 1, vgx4], { z4.s - z7.s }, { z0.s - z3.s }"); /* zm.0 range4 */
    CHECK_ARM_OPS(0xc1a15f8cu, "fsub", "za.s[w10, 4, vgx4], { z28.s - z31.s }");
    CHECK_ARM_OPS(0x81812000u, "bfmopa", "za0.s, p0/m, p1/m, z0.h, z1.h");
    CHECK_ARM_OPS(0xa0812000u, "smopa", "za0.s, p0/m, p1/m, z0.b, z1.b");
    CHECK_ARM_OPS(0xa1812008u, "umopa", "za0.s, p0/m, p1/m, z0.h, z1.h");
    CHECK_ARM_OPS(0xc0080001u, "zero", "{za0.d}");
    CHECK_ARM_OPS(0xc0080011u, "zero", "{za0.s}");
    CHECK_ARM_OPS(0xc0080055u, "zero", "{za0.h}");
    CHECK_ARM_OPS(0xc00800ffu, "zero", "{za}");
    /* SVE ld/st multi-reg lists (tops 0xA0/0xA1) + MOPA bit21 forms */
    CHECK_ARM_OPS(0xa100a220u, "ld1h", "{ z0.h, z4.h, z8.h, z12.h }, pn8/z, [x17, x0, lsl #1]");
    CHECK_ARM_OPS(0xa0000001u, "ldnt1b", "{ z0.b, z1.b }, pn8/z, [x0, x0]");
    CHECK_ARM_OPS(0xa141a220u, "ld1h", "{ z0.h, z4.h, z8.h, z12.h }, pn8/z, [x17, #0x4, mul vl]");
    CHECK_ARM_OPS(0xa0a00000u, "sumopa", "za0.s, p0/m, p0/m, z0.b, z0.b");
    CHECK_ARM_OPS(0xa1a03400u, "umopa", "za0.s, p5/m, p1/m, z0.b, z0.b");
    CHECK_ARM_OPS(0x81a03400u, "fmopa", "za0.s, p5/m, p1/m, z0.h, z0.h");
    /* SME slice 2: ZA tile ld/st (0xE0/0xE1), ldr/str za-slice, zt0 */
    CHECK_ARM_OPS(0xe0012000u, "ld1b", "{za0h.b[w13, 0]}, p0/z, [x0, x1]");
    CHECK_ARM_OPS(0xe0c12003u, "ld1d", "{za1h.d[w13, 1]}, p0/z, [x0, x1, lsl #3]");
    CHECK_ARM_OPS(0xe1002001u, "ldr", "za[w13, 1], [x0, #0x1, mul vl]");
    CHECK_ARM_OPS(0xe11f8000u, "ldr", "zt0, [x0]");
    CHECK_ARM_OPS(0xe13f8000u, "str", "zt0, [x0]");
    CHECK_ARM_OPS(0xe1c1200fu, "ld1q", "{za15h.q[w13, 0]}, p0/z, [x0, x1, lsl #4]");
    /* SME slice 3: MOV/MOVAZ tile slice, lane/vector outer products */
    CHECK_ARM_OPS(0xc0c12000u, "mov", "za0h.q[w13, 0], p0/m, z0.q");
    CHECK_ARM_OPS(0xc0022000u, "mov", "z0.b, p0/m, za0h.b[w13, 0]");
    CHECK_ARM_OPS(0xc0022200u, "movaz", "z0.b, za0h.b[w13, 0]");
    CHECK_ARM_OPS(0xc1012000u, "smlall", "za.s[w9, 0x0:0x3], z0.b, z1.b[0]");
    CHECK_ARM_OPS(0xc1102000u, "smlall", "za.s[w9, 0x0:0x3, vgx2], { z0.b, z1.b }, z0.b[0]");
    CHECK_ARM_OPS(0xc1a02000u, "smlall", "za.s[w9, 0x0:0x3, vgx2], { z0.b, z1.b }, { z0.b, z1.b }");
    CHECK_ARM_OPS(0xc1502000u, "fmla", "za.s[w9, 0, vgx2], { z0.s, z1.s }, z0.s[0]");
    /* SME slice 4: dot-vec, fmlal family, fcvt pair, vecpair clamp/max */
    CHECK_ARM_OPS(0xc1207400u, "sdot", "za.s[w11, 0, vgx2], { z0.b, z1.b }, z0.b");
    CHECK_ARM_OPS(0xc1a07400u, "sdot", "za.s[w11, 0, vgx2], { z0.b, z1.b }, { z0.b, z1.b }");
    CHECK_ARM_OPS(0xc1807000u, "fmlal", "za.s[w11, 0x0:0x1], z0.h, z0.h[0]");
    CHECK_ARM_OPS(0xc1206800u, "fmlal", "za.s[w11, 0x0:0x1, vgx2], { z0.h, z1.h }, z0.h");
    CHECK_ARM_OPS(0xc120e000u, "fcvt", "z0.h, { z0.s, z1.s }");
    CHECK_ARM_OPS(0xc121e000u, "fcvtzs", "{ z0.s, z1.s }, { z0.s, z1.s }");
    CHECK_ARM_OPS(0xc120a000u, "smax", "{ z0.b, z1.b }, { z0.b, z1.b }, z0.b");
    CHECK_ARM_OPS(0xc160a000u, "smax", "{ z0.h, z1.h }, { z0.h, z1.h }, z0.h");
    /* SME ZERO slice(s) + zt0 */
    CHECK_ARM_OPS(0xc00c0001u, "zero", "za.d[w8, 1, vgx2]");
    CHECK_ARM_OPS(0xc00e0002u, "zero", "za.d[w8, 2, vgx4]");
    CHECK_ARM_OPS(0xc00c6001u, "zero", "za.d[w11, 1, vgx2]");
    CHECK_ARM_OPS(0xc00c8000u, "zero", "za.d[w8, 0x0:0x1]");
    CHECK_ARM_OPS(0xc00d8001u, "zero", "za.d[w8, 0x2:0x3, vgx4]");
    CHECK_ARM_OPS(0xc00f0001u, "zero", "za.d[w8, 0x4:0x7, vgx2]");
    CHECK_ARM_OPS(0xc0480001u, "zero", "{ zt0 }");
    CHECK_ARM_W(0xc00d0004u, ".word");
    CHECK_ARM_W(0xc00801ffu, ".word");
    /* SME MOV/MOVAZ vector-list forms + MOVT */
    CHECK_ARM_OPS(0xc0040000u, "mov", "za0h.b[w12, 0x0:0x1], { z0.b, z1.b }");
    CHECK_ARM_OPS(0xc0040400u, "mov", "za0h.b[w12, 0x0:0x3], { z0.b - z3.b }");
    CHECK_ARM_OPS(0xc0440004u, "mov", "za1h.h[w12, 0x0:0x1], { z0.h, z1.h }");
    CHECK_ARM_OPS(0xc0c40407u, "mov", "za7h.d[w12, 0x0:0x3], { z0.d - z3.d }");
    CHECK_ARM_OPS(0xc0060000u, "mov", "{ z0.b, z1.b }, za0h.b[w12, 0x0:0x1]");
    CHECK_ARM_OPS(0xc0060200u, "movaz", "{ z0.b, z1.b }, za0h.b[w12, 0x0:0x1]");
    CHECK_ARM_OPS(0xc0040801u, "mov", "za.d[w8, 1, vgx2], { z0.d, z1.d }");
    CHECK_ARM_OPS(0xc0060e20u, "movaz", "{ z0.d - z3.d }, za.d[w8, 1, vgx4]");
    CHECK_ARM_OPS(0xc04c03e0u, "movt", "x0, zt0[0]");
    CHECK_ARM_OPS(0xc04e13ffu, "movt", "zt0[8], xzr");
    CHECK_ARM_W(0xc0040008u, ".word");
    CHECK_ARM_W(0xc0041000u, ".word");
    /* SME2 LUTI2/LUTI4 */
    CHECK_ARM_OPS(0xc0ca0000u, "luti4", "z0.b, zt0, z0[0]");
    CHECK_ARM_OPS(0xc0cc03e0u, "luti2", "z0.b, zt0, z31[0]");
    CHECK_ARM_OPS(0xc0ca1001u, "luti4", "z1.h, zt0, z0[0]");
    CHECK_ARM_OPS(0xc08a4000u, "luti4", "{ z0.b, z1.b }, zt0, z0[0]");
    CHECK_ARM_OPS(0xc09a4014u, "luti4", "{ z20.b, z28.b }, zt0, z0[0]");
    CHECK_ARM_OPS(0xc08c8000u, "luti2", "{ z0.b - z3.b }, zt0, z0[0]");
    CHECK_ARM_OPS(0xc09c8010u, "luti2", "{ z16.b, z20.b, z24.b, z28.b }, zt0, z0[0]");
    CHECK_ARM_W(0xc09c8004u, ".word");
    /* SME2 LUTI6 single + LUTI4 quad pair-index (C0 tail) */
    CHECK_ARM_OPS(0xc0c84041u, "luti6", "z1.b, zt0, z2");
    CHECK_ARM_OPS(0xc09b0041u, "luti4", "{ z1.b, z5.b, z9.b, z13.b }, zt0, { z2, z3 }");
    CHECK_ARM_W(0xc0c94041u, ".word");
    CHECK_ARM_W(0xc09b0044u, ".word");
    /* SME2 lane/vector tail (C1): T2M1 smlall, T3M1 fmla/sdot, fvdotb/fvdott */
    CHECK_ARM_OPS(0xc1900041u, "smlall", "za.d[w8, 0x4:0x7, vgx2], { z2.h, z3.h }, z0.h[0]");
    CHECK_ARM_OPS(0xc1900049u, "smlsll", "za.d[w8, 0x4:0x7, vgx2], { z2.h, z3.h }, z0.h[0]");
    CHECK_ARM_OPS(0xc1900051u, "umlall", "za.d[w8, 0x4:0x7, vgx2], { z2.h, z3.h }, z0.h[0]");
    CHECK_ARM_OPS(0xc1900059u, "umlsll", "za.d[w8, 0x4:0x7, vgx2], { z2.h, z3.h }, z0.h[0]");
    CHECK_ARM_OPS(0xc1d00041u, "fmla", "za.d[w8, 1, vgx2], { z2.d, z3.d }, z0.d[0]");
    CHECK_ARM_OPS(0xc1d00049u, "sdot", "za.d[w8, 1, vgx2], { z2.h, z3.h }, z0.h[0]");
    CHECK_ARM_OPS(0xc1d00051u, "fmls", "za.d[w8, 1, vgx2], { z2.d, z3.d }, z0.d[0]");
    CHECK_ARM_OPS(0xc1d00059u, "udot", "za.d[w8, 1, vgx2], { z2.h, z3.h }, z0.h[0]");
    CHECK_ARM_OPS(0xc1d00849u, "fvdotb", "");
    CHECK_ARM_OPS(0xc1d00851u, "fvdott", "");
    CHECK_ARM_OPS(0xc1f00041u, "smlall", "za.d[w8, 0x4:0x7, vgx2], { z2.h, z3.h }, { z16.h, z17.h }");
    CHECK_ARM_OPS(0xc1f01841u, "fmla", "za.d[w8, 1, vgx2], { z2.d, z3.d }, { z16.d, z17.d }");
    CHECK_ARM_OPS(0xc1c00841u, "fmlal", "za.h[w8, 0x2:0x3], z2.b, z0.b[4]");
    /* SME2 wide-field tail: sub43/slice/zn-parity forms (wide sweeps A+B) */
    CHECK_ARM_OPS(0xc166e040u, "bf1cvt", "{ z0.h, z1.h }, z2.b");
    CHECK_ARM_OPS(0xc1a0e040u, "fcvt", "{ z0.s, z1.s }, z2.h");
    CHECK_ARM_OPS(0xc1a8e040u, "frintn", "{ z0.s, z1.s }, { z2.s, z3.s }");
    CHECK_ARM_OPS(0xc1209040u, "sel", "{ z0.b, z1.b }, pn12, { z2.b, z3.b }, { z0.b, z1.b }");
    CHECK_ARM_OPS(0xc1201050u, "bfdot", "za.s[w8, 0, vgx2], { z2.h, z3.h }, z0.h");
    CHECK_ARM_OPS(0xc1201048u, "fdot", "za.h[w8, 0, vgx2], { z2.b, z3.b }, z0.b");
    CHECK_ARM_OPS(0xc1a01049u, "fmla", "za.h[w8, 1, vgx2], { z2.h, z3.h }, { z0.h, z1.h }");
    CHECK_ARM_OPS(0xc120c040u, "bfclamp", "{ z0.h, z1.h }, z2.h, z0.h");
    CHECK_ARM_OPS(0xc120e440u, "bfmul", "{ z0.h, z1.h }, { z2.h, z3.h }, { z0.h, z1.h }");
    CHECK_ARM_OPS(0xc120f440u, "luti6", "{ z0.h - z3.h }, { z2.h, z3.h }, { z0, z1 }[0]");
    CHECK_ARM_OPS(0xc1200c47u, "fmlal", "za.s[w8, 0xe:0xf], z2.h, z0.h");
    CHECK_ARM_OPS(0xc1600c47u, "smlal", "za.s[w8, 0xe:0xf], z2.h, z0.h");
    CHECK_ARM_OPS(0xc1d00821u, "fdot", "za.h[w8, 1, vgx2], { z0.b, z1.b }, z0.b[4]");
    CHECK_ARM_OPS(0xc1d01021u, "fvdot", "za.h[w8, 1, vgx2], { z0.b, z1.b }, z0.b[0]");
    CHECK_ARM_OPS(0xc120b001u, "umax", "{ z0.b, z1.b }, { z0.b, z1.b }, { z0.b, z1.b }");
    /* strict SME sweep gates */
    CHECK_ARM_OPS(0xc08a0384u, "luti6", "{ z4.b - z7.b }, zt0, { z7 - z9 }");
    CHECK_ARM_W(0xc0d4fca3u, ".word");
    CHECK_ARM_OPS(0xc14ffca3u, "fmlall", "za.s[w11, 0xc:0xf], z5.b, z15.b[15]");
    CHECK_ARM_W(0xc1dfef84u, ".word");
    CHECK_ARM_W(0xc17f64a3u, ".word");
    CHECK_ARM_OPS(0xc136e384u, "zip", "{ z4.b - z7.b }, { z28.b - z31.b }");
    CHECK_ARM_OPS(0xc137e084u, "zip", "{ z4.q - z7.q }, { z4.q - z7.q }");
    CHECK_ARM_OPS(0xc1b8e384u, "frintn", "{ z4.s - z7.s }, { z28.s - z31.s }");
    CHECK_ARM_OPS(0xc12ffca3u, "luti6", "{ z3.h, z7.h, z11.h, z15.h }, { z5.h, z6.h }, { z15, z16 }[0]");
    CHECK_ARM_OPS(0xc13eb224u, "srshl", "{ z4.b, z5.b }, { z4.b, z5.b }, { z30.b, z31.b }");
    CHECK_ARM_OPS(0xc134e0a3u, "fcvtn", "z3.b, { z4.s - z7.s }");
    CHECK_ARM_OPS(0xc160d801u, "sqrshr", "z1.b, { z0.s - z3.s }, #0x20");
    CHECK_ARM_OPS(0xc160d821u, "uqrshr", "z1.b, { z0.s - z3.s }, #0x20");
    CHECK_ARM_OPS(0xc1e11c01u, "fadd", "za.d[w8, 1, vgx4], { z0.d - z3.d }");
    CHECK_ARM_OPS(0xc1e51c01u, "bfadd", "za.h[w8, 1, vgx4], { z0.h - z3.h }");
    CHECK_ARM_OPS(0xc1a00021u, "fmlall", "za.s[w8, 0x4:0x7, vgx2], { z0.b, z1.b }, { z0.b, z1.b }");
    CHECK_ARM_OPS(0xc1109001u, "fmla", "za.h[w8, 1, vgx4], { z0.h - z3.h }, z0.h[0]");
    CHECK_ARM_OPS(0xc1109021u, "bfmla", "za.h[w8, 1, vgx4], { z0.h - z3.h }, z0.h[0]");
    CHECK_ARM_OPS(0xc1d08401u, "fmla", "za.d[w8, 1, vgx4], { z0.d - z3.d }, z0.d[1]");
    /* SME2 C0 wide tail: movt mul-vl, luti6 range-index, luti4 range dest, addha za7 */
    CHECK_ARM_OPS(0xc04f03e1u, "movt", "zt0, z1");
    CHECK_ARM_OPS(0xc04f13e1u, "movt", "zt0[1, mul vl], z1");
    CHECK_ARM_OPS(0xc04f23e1u, "movt", "zt0[2, mul vl], z1");
    CHECK_ARM_OPS(0xc09a0001u, "luti6", "{ z1.b, z5.b, z9.b, z13.b }, zt0, { z0 - z2 }");
    CHECK_ARM_OPS(0xc08b0040u, "luti4", "{ z0.b - z3.b }, zt0, { z2, z3 }");
    CHECK_ARM_OPS(0xc08b0048u, "luti4", "{ z8.b - z11.b }, zt0, { z2, z3 }");
    CHECK_ARM_OPS(0xc0d00047u, "addha", "za7.d, p0/m, p0/m, z2.d");
    CHECK_ARM_OPS(0xc0d10047u, "addva", "za7.d, p0/m, p0/m, z2.d");
    /* SME2 ADDHA/ADDVA */
    CHECK_ARM_OPS(0xc0900000u, "addha", "za0.s, p0/m, p0/m, z0.s");
    CHECK_ARM_OPS(0xc0910000u, "addva", "za0.s, p0/m, p0/m, z0.s");
    CHECK_ARM_OPS(0xc09077e3u, "addha", "za3.s, p5/m, p3/m, z31.s");
    CHECK_ARM_OPS(0xc09103e0u, "addva", "za0.s, p0/m, p0/m, z31.s");
    CHECK_ARM_W(0xc0900004u, ".word");
    /* MRS/MSR (register) named + generic sysregs */
    CHECK_ARM_OPS(0xd53b4200u, "mrs", "x0, NZCV");
    CHECK_ARM_OPS(0xd5318001u, "mrs", "x1, BRBINF0_EL1");
    CHECK_ARM_OPS(0xd50b7e70u, "dc", "cigvac, x16");
    CHECK_ARM_OPS(0xd51b4200u, "msr", "NZCV, x0");
    CHECK_ARM_OPS(0xd5300000u, "mrs", "x0, S2_0_C0_C0_0");
    CHECK_ARM_OPS(0xd5380000u, "mrs", "x0, MIDR_EL1");
    CHECK_ARM_OPS(0xd5180000u, "msr", "S3_0_C0_C0_0, x0");
    CHECK_ARM_OPS(0xd53b4400u, "mrs", "x0, FPCR");
    CHECK_ARM_OPS(0xd53f4201u, "mrs", "x1, S3_7_C4_C2_0");
    /* system class: HINT/barriers/SYS/MSR-imm */
    CHECK_ARM_OPS(0xd503205fu, "wfe", "");
    CHECK_ARM_OPS(0xd503207fu, "wfi", "");
    CHECK_ARM_OPS(0xd5033fdfu, "isb", "");
    CHECK_ARM_OPS(0xd5033f9fu, "dsb", "sy");
    CHECK_ARM_OPS(0xd5033bbfu, "dmb", "ish");
    CHECK_ARM_OPS(0xd5033f5fu, "clrex", "");
    CHECK_ARM_OPS(0xd50341dfu, "msr", "DAIFSet, #0x1");
    CHECK_ARM_OPS(0xd501421fu, "msr", "PM, #0x0");
    CHECK_ARM_OPS(0xd508711fu, "ic", "ialluis");
    CHECK_ARM_OPS(0xd5087625u, "dc", "ivac, x5");
    CHECK_ARM_OPS(0xd5080000u, "sys", "#0x0, c0, c0, #0x0, x0");
    CHECK_ARM_OPS(0xd5280000u, "sysl", "x0, #0x0, c0, c0, #0x0");
    CHECK_ARM_OPS(0xd503437fu, "smstart", "sm");
    CHECK_ARM_OPS(0xd50342ffu, "msr", "DAIFClr, #0x2");
    CHECK_ARM_OPS(0xd503407fu, "msr", "S0_3_C4_C0_3, xzr");
    /* SVE gather loads / PRF / LD1R / LDR mul-vl */
    CHECK_ARM_OPS(0x84000000u, "ld1sb", "{ z0.s }, p0/z, [x0, z0.s, uxtw]");
    CHECK_ARM_OPS(0x84005500u, "ld1b", "{ z0.s }, p5/z, [x8, z0.s, uxtw]");
    CHECK_ARM_OPS(0xc5000000u, "ld1sw", "{ z0.d }, p0/z, [x0, z0.d, uxtw]");
    CHECK_ARM_OPS(0x84002000u, "ldff1sb", "{ z0.s }, p0/z, [x0, z0.s, uxtw]");
    CHECK_ARM_OPS(0x84800000u, "ld1sh", "{ z0.s }, p0/z, [x0, z0.s, uxtw]");
    CHECK_ARM_OPS(0x84218000u, "ld1sb", "{ z0.s }, p0/z, [z0.s, #0x1]");
    CHECK_ARM_OPS(0x84408e98u, "ld1rb", "{ z24.b }, p3/z, [x20]");
    CHECK_ARM_OPS(0x8409c5eau, "prfb", "pstl2keep, p1, [x15, x9]");
    CHECK_ARM_OPS(0xc400a000u, "ld1q", "{ z0.q }, p0/z, [z0.d, x0]");
    CHECK_ARM_OPS(0x85a04000u, "ldr", "z0, [x0, #-0x100, mul vl]");
    CHECK_ARM_OPS(0x85c00000u, "prfb", "pldl1keep, p0, [x0]");
    CHECK_ARM_OPS(0xc580c000u, "ldnt1d", "{ z0.d }, p0/z, [z0.d, x0]");
    CHECK_ARM_W(0x85808000u, ".word");
    /* NEON by-element (lane) multiply + FP fused scalar */
    CHECK_ARM_OPS(0x0f408000u, "mul.4h", "v0, v0, v0[0]");
    CHECK_ARM_OPS(0x6f400000u, "mla.8h", "v0, v0, v0[0]");
    CHECK_ARM_OPS(0x0f40a000u, "smull.4s", "v0, v0, v0[0]");
    CHECK_ARM_OPS(0x0f40c000u, "sqdmulh.4h", "v0, v0, v0[0]");
    CHECK_ARM_OPS(0x0f901000u, "fmla.2s", "v0, v0, v16[0]");
    CHECK_ARM_OPS(0x0f009000u, "fmul.4h", "v0, v0, v0[0]");
    CHECK_ARM_OPS(0x0f50f000u, "bfdot.2s", "v0, v0, v16[0]");
    CHECK_ARM_OPS(0x0fc0f000u, "bfmlalb.4s", "v0, v0, v0[0]");
    CHECK_ARM_OPS(0x5f40c000u, "sqdmulh.h", "h0, h0, v0[0]");
    CHECK_ARM_OPS(0x5f001000u, "fmla.h", "h0, h0, v0[0]");
    CHECK_ARM_OPS(0x5fc01000u, "fmla.d", "d0, d0, v0[0]");
    CHECK_ARM_OPS(0x1f208000u, "fnmsub", "s0, s0, s0, s0");
    CHECK_ARM_OPS(0x1f238122u, "fnmsub", "s2, s9, s3, s0");
    CHECK_ARM_OPS(0x1f030122u, "fmadd", "s2, s9, s3, s0");
    CHECK_ARM_W(0x5fc0c000u, ".word");
    /* FP pair gate boundary: bit25=1 NEON words must not decode as pairs */
    CHECK_ARM_OPS(0x2c000000u, "stnp", "s0, s0, [x0]");
    CHECK_ARM_OPS(0x2e000122u, "ext.8b", "v2, v9, v0, #0x0");
    /* scalar 3-same + fnmul */
    CHECK_ARM_OPS(0x5e200d22u, "sqadd", "b2, b9, b0");
    CHECK_ARM_OPS(0x7e200d22u, "uqadd", "b2, b9, b0");
    CHECK_ARM_OPS(0x5e203922u, "suqadd", "b2, b9");
    CHECK_ARM_OPS(0x1e208922u, "fnmul", "s2, s9, s0");
    CHECK_ARM_OPS(0x5ea0c922u, "fcmgt", "s2, s9, #0.0");
    CHECK_ARM_OPS(0x5e609122u, "sqdmlal", "s2, h9, h0");
    CHECK_ARM_OPS(0x5e401d22u, "fmulx", "h2, h9, h0");
    CHECK_ARM_OPS(0x5ee08922u, "cmgt", "d2, d9, #0");
    /* scalar unary/convert + pairwise + FP converts */
    CHECK_ARM_OPS(0x5e214922u, "sqxtn", "b2, h9");
    CHECK_ARM_OPS(0x1e634122u, "bfcvt", "h2, s9");
    CHECK_ARM_OPS(0x1e300122u, "fcvtms", "w2, s9");
    CHECK_ARM_OPS(0x5e79a922u, "fcvtns", "h2, h9");
    CHECK_ARM_OPS(0x5ef1b922u, "addp.2d", "d2, v9");
    CHECK_ARM_OPS(0x5e30d922u, "faddp.2h", "h2, v9");
    CHECK_ARM_OPS(0x1e7e0122u, "fjcvtzs", "w2, d9");
    /* class19/1D GCS + RCW pair forms + stilp (strict matrix harvest) */
    CHECK_ARM_OPS(0x19001471u, "cpyfpwt", "[x17]!, [x0]!, x3!");
    CHECK_ARM_OPS(0x19c51471u, "setpt", "[x17]!, x3!, x5");
    CHECK_ARM_W(0x19000631u, ".word"); /* cpyfp Rt==Rn: register alias */
    CHECK_ARM_OPS(0xd9020870u, "stilp", "x16, x2, [x3, #-16]!");
    CHECK_ARM_OPS(0x19251712u, "ldtclr", "w5, w18, [x24]");
    CHECK_ARM_OPS(0x19203090u, "ldsetp", "x16, x0, [x4]");
    CHECK_ARM_W(0x193f3090u, ".word"); /* ldsetp Rs=31 */
    CHECK_ARM_OPS(0x1d001471u, "cpypwt", "[x17]!, [x0]!, x3!");
    CHECK_ARM_OPS(0x1d00e889u, "stlur", "b9, [x4]");
    CHECK_ARM_OPS(0x1d80e889u, "stlur", "q9, [x4]");
    /* FP atomics + FP-dest fixed-point converts */
    CHECK_ARM_OPS(0x7c250312u, "ldfadd", "h5, h18, [x24]");
    CHECK_ARM_OPS(0x3c254312u, "ldbfmax", "h5, h18, [x24]");
    CHECK_ARM_OPS(0x1e6a0000u, "fcvtns", "s0, d0");
    /* mov-wide hw>=2 (W) / bitmask N=1 W / extended amount>4 stay .word */
    CHECK_ARM_W(0x12c00038u, ".word");
    CHECK_ARM_W(0x1240ffffu, ".word");
    CHECK_ARM_W(0x0b207e70u, ".word");
    /* BC/RETAA-PC + CMPBR + CAST/CASPT + DP-1src ctz/cnt/abs (strict matrix 40-7F) */
    CHECK_ARM_OPS(0x54003090u, "bc.eq", "0x1610");
    CHECK_ARM_OPS(0x550003ffu, "retaasppc", "f84");
    CHECK_ARM_OPS(0x552003ffu, "retabsppc", "f84");
    CHECK_ARM_OPS(0x74030011u, "cbgt", "w17, w3, 0x1000");
    CHECK_ARM_OPS(0x74038011u, "cbbgt", "w17, w3");
    CHECK_ARM_OPS(0x7403c011u, "cbhgt", "w17, w3");
    CHECK_ARM_OPS(0x75230011u, "cblt", "w17, #0x6, 0x1000");
    CHECK_ARM_OPS(0x49807e70u, "caspt", "x0, x1, x16, x17, [x19]");
    CHECK_ARM_OPS(0xc9807e70u, "cast", "x0, x16, [x19]");
    CHECK_ARM_OPS(0x5ac01ce7u, "cnt", "w7, w7");
    CHECK_ARM_OPS(0x5ac018e7u, "ctz", "w7, w7");
    CHECK_ARM_OPS(0x5ac020e7u, "abs", "w7, w7");
    /* batch 80-BF: ADDG tag bits, maddpt, addpt/subpt, sttxr, sf gates */
    CHECK_ARM_OPS(0x91804210u, "addg", "x16, x16, #0x0, #0x0");
    CHECK_ARM_OPS(0x9b627c20u, "maddpt", "x0, x1, x2, xzr");
    CHECK_ARM_OPS(0x9a003090u, "addpt", "x16, x4, x0, lsl #4");
    CHECK_ARM_OPS(0x89000000u, "sttxr", "w0, w0, [x0]");
    CHECK_ARM_OPS(0x89408001u, "ldatxr", "w1, [x0]");
    CHECK_ARM_OPS(0x9e2a0000u, "fcvtns", "d0, s0");
    CHECK_ARM_W(0x9e200e19u, ".word"); /* fcsel sf=1 */
    CHECK_ARM_W(0x9e6a0000u, ".word"); /* fpfix sf=1 ty=1 */
    /* SME MOPA blocks 80/81/A0/A1 (strict matrix harvest) */
    CHECK_ARM_OPS(0x80800000u, "fmopa", "za0.s, p0/m, p0/m, z0.s, z0.s");
    CHECK_ARM_OPS(0x80000000u, "fmop4a", "za0.s, z0.s, z16.s");
    CHECK_ARM_OPS(0x80400000u, "ftmopa", "za0.s, { z0.s, z1.s }, z0.s, z20[0]");
    CHECK_ARM_OPS(0xa0c00000u, "smopa", "za0.d, p0/m, p0/m, z0.h, z0.h");
    CHECK_ARM_OPS(0x81a0e889u, "bfmopa", "za1.h, p2/m, p7/m, z4.h, z0.h");
    CHECK_ARM_W(0x80a0370au, ".word"); /* fmopa za.h index>1 */
    /* SVE LD1RO + FMOV lane (batch 80-BF tail) */
    CHECK_ARM_OPS(0xa4200000u, "ld1rob", "{ z0.b }, p0/z, [x0, x0]");
    CHECK_ARM_OPS(0xa4a00000u, "ld1roh", "{ z0.h }, p0/z, [x0, x0, lsl #1]");
    CHECK_ARM_OPS(0xa4252071u, "ld1rob", "{ z17.b }, p0/z, [x3, #0xa0]");
    CHECK_ARM_OPS(0x9eae0000u, "fmov.d", "x0, v0[1]");
    CHECK_ARM_OPS(0x9eaf0000u, "fmov.d", "v0[1], x0");
    CHECK_ARM_W(0x9fae0000u, ".word"); /* fmov.d lane top=9F */
    /* scalar frint32/64 valid s/d only, never h */
    CHECK_ARM_OPS(0x1e284020u, "frint32z", "s0, s1");
    CHECK_ARM_OPS(0x1e694020u, "frint64z", "d0, d1");
    CHECK_ARM_W(0x1ee84020u, ".word");
    CHECK_ARM_W(0x1ee94020u, ".word");
    /* INS element (mov lane) source index */
    CHECK_ARM_OPS(0x6e010d22u, "mov.b", "v2[0], v9[1]");
    CHECK_ARM_OPS(0x6e021522u, "mov.h", "v2[0], v9[1]");
    CHECK_ARM_W(0x6e018522u, ".word");
    /* tbl/tbx list spacing */
    CHECK_ARM_OPS(0x0e000122u, "tbl.8b", "v2, { v9 }, v0");
    CHECK_ARM_OPS(0x0e002122u, "tbl.8b", "v2, { v9, v10 }, v0");
    CHECK_ARM_OPS(0x0e001122u, "tbx.8b", "v2, { v9 }, v0");
    /* permute class */
    CHECK_ARM_OPS(0x0e001922u, "uzp1.8b", "v2, v9, v0");
    CHECK_ARM_OPS(0x4e001922u, "uzp1.16b", "v2, v9, v0");
    CHECK_ARM_OPS(0x4e003922u, "zip1.16b", "v2, v9, v0");
    CHECK_ARM_OPS(0x0e002922u, "trn1.8b", "v2, v9, v0");
    /* copy-class guards + FP16 3-reg + vector FP D forms + rev */
    CHECK_ARM_OPS(0x4e080522u, "dup.2d", "v2, v9[0]");
    CHECK_ARM_OPS(0x4e042d22u, "smov.s", "x2, v9[0]");
    CHECK_ARM_W(0x0e042d22u, ".word");
    CHECK_ARM_OPS(0x0e400d22u, "fmla.4h", "v2, v9, v0");
    CHECK_ARM_OPS(0x6e401d22u, "fmul.8h", "v2, v9, v0");
    CHECK_ARM_OPS(0x4e60e522u, "fcmeq.2d", "v2, v9, v0");
    CHECK_ARM_OPS(0x0e200922u, "rev64.8b", "v2, v9");
    /* 2-reg misc map + wide ops */
    CHECK_ARM_OPS(0x0e204922u, "cls.8b", "v2, v9");
    CHECK_ARM_OPS(0x0e203922u, "suqadd.8b", "v2, v9");
    CHECK_ARM_OPS(0x0e201122u, "saddw.8h", "v2, v9, v0");
    CHECK_ARM_OPS(0x0e205d22u, "sqrshl.8b", "v2, v9, v0");
    CHECK_ARM_OPS(0x0e206522u, "smax.8b", "v2, v9, v0");
    CHECK_ARM_OPS(0x0ea0d922u, "fcmeq.2s", "v2, v9, #0.0");
    CHECK_ARM_OPS(0x0e20a922u, "cmlt.8b", "v2, v9, #0");
    CHECK_ARM_OPS(0x0e809522u, "sdot.2s", "v2, v9, v0");
    /* scalar NEON harvest: SHA, fmlal2, fcadd/fcmla, lane forms */
    CHECK_ARM_OPS(0x5e0800a2u, "sha1c.4s", "q2, s5, v8");
    CHECK_ARM_OPS(0x5e2808a2u, "sha1h", "s2, s5");
    CHECK_ARM_OPS(0x5e0840a2u, "sha256h.4s", "q2, q5, v8");
    CHECK_ARM_OPS(0x2e20cca2u, "fmlal2.2s", "v2, v5, v0");
    CHECK_ARM_OPS(0x6f4010a2u, "fcmla.8h", "v2, v5, v0[0], #0");
    CHECK_ARM_OPS(0x6f8010a2u, "fcmla.4s", "v2, v5, v0[0], #0");
    CHECK_ARM_OPS(0x2f0080a2u, "fmlallbb", "v2, v5, v0[0]");
    CHECK_ARM_OPS(0x7e4084a2u, "sqrdmlah", "h2, h5, h0");
    CHECK_ARM_OPS(0x2f8080a2u, "fmlal2", "v2, v5, v0[0]");
    CHECK_ARM_OPS(0x2e80e4a2u, "fcadd.2s", "v2, v5, v0, #90");
    CHECK_ARM_OPS(0x2e2128a2u, "sqxtun.8b", "v2, v5");
    CHECK_ARM_OPS(0x2ea150a2u, "uabal.2d", "v2, v5, v1");
    CHECK_ARM_OPS(0x2e6168a2u, "fcvtxn", "v2.2s, v5.2d");
    CHECK_ARM_OPS(0x2ea1d8a2u, "frsqrte.2s", "v2, v5");
    CHECK_ARM_W(0x6e00eca2u, ".word");
    /* strict SVE sweep gates: pmov/cmpeq/ptest/fmlall/ftmad/scvtf/fcvtn/fcmeq */
    CHECK_ARM_OPS(0x056f38a4u, "pmov", "z4[3], p5.s");
    CHECK_ARM_W(0x056f3ba4u, ".word");
    CHECK_ARM_W(0x052a38beu, ".word");
    CHECK_ARM_OPS(0x24c000a3u, "cmphs", "p3.d, p0/z, z5.d, z0.d");
    CHECK_ARM_W(0x24df20a3u, ".word");
    CHECK_ARM_OPS(0x2550c0a0u, "ptest", "p0, p5.b");
    CHECK_ARM_W(0x2550c0beu, ".word");
    CHECK_ARM_W(0x45b00f84u, ".word");
    CHECK_ARM_OPS(0x6420c0beu, "fmlallbb", "z30.s, z5.b, z0.b[0]");
    CHECK_ARM_W(0x6420d0beu, ".word");
    CHECK_ARM_W(0x651080beu, ".word");
    CHECK_ARM_W(0x655084beu, ".word");
    CHECK_ARM_W(0x650c30beu, ".word");
    CHECK_ARM_W(0x650a30beu, ".word");
    CHECK_ARM_W(0x655220bcu, ".word");
    /* across-lanes reductions */
    CHECK_ARM_W(0x2e30c922u, ".word");
    CHECK_ARM_OPS(0x6e30c922u, "fmaxnmv.4s", "s2, v9");
    CHECK_ARM_OPS(0x4e30f922u, "fmaxv.8h", "h2, v9");
    CHECK_ARM_OPS(0x4eb03922u, "saddlv.4s", "d2, v9");
    CHECK_ARM_W(0x4e31f922u, ".word");
    CHECK_ARM_W(0x0eb03922u, ".word");
    /* SVE logical immediate / MOV imm / compare imm */
    CHECK_ARM_OPS(0x05000122u, "orr", "z2.s, z2.s, #0x3ff");
    CHECK_ARM_OPS(0x05100122u, "mov", "z2.b, p0/z, #0x9 ; =9");
    CHECK_ARM_OPS(0x05c00002u, "dupm", "z2.s, #0x1");
    CHECK_ARM_OPS(0x24200122u, "cmphs", "p2.b, p0/z, z9.b, #0x0");
    /* SVE predicate ops: psel / while-pair / whilewr / cterm / pext / cntp-pn / inc-dec family */
    CHECK_ARM_OPS(0x25e44122u, "psel", "p2, p0, p9.b[w12, 12]");
    CHECK_ARM_OPS(0x25244138u, "whilegt", "pn8.b, x9, x4, vlx2");
    CHECK_ARM_OPS(0x25245131u, "whilegt", "{ p0.b, p1.b }, x9, x4");
    CHECK_ARM_OPS(0x25243122u, "whilewr", "p2.b, x9, x4");
    CHECK_ARM_OPS(0x25a02010u, "ctermne", "w0, w0");
    CHECK_ARM_OPS(0x25a02000u, "ctermeq", "w0, w0");
    CHECK_ARM_OPS(0x25607132u, "pext", "p2.h, pn9[1]");
    CHECK_ARM_OPS(0x25607532u, "pext", "{ p2.h, p3.h }, pn9[1]");
    CHECK_ARM_OPS(0x252083ffu, "cntp", "xzr, pn15.b, vlx2");
    CHECK_ARM_OPS(0x25688122u, "sqincp", "z2.h, p9.h");
    CHECK_ARM_OPS(0x25288922u, "sqincp", "x2, p9.b, w2");
    CHECK_ARM_OPS(0x25298922u, "uqincp", "w2, p9.b");
    CHECK_ARM_OPS(0x252c8922u, "incp", "x2, p9.b");
    CHECK_ARM_OPS(0x25ad8122u, "decp", "z2.s, p9.s");
    CHECK_ARM_OPS(0x2560e010u, "add", "#0x0, lsl #8");
    CHECK_ARM_OPS(0x2578e010u, "mov", "#0x0, lsl #8");
    /* SVE 0x04 unpredicated: adr/ftssel/fexpa/mul family/xar/bsl/VL inc-dec-cnt/rdvl */
    CHECK_ARM_OPS(0x0420a010u, "adr", "z16.d, [z0.d, z0.d, sxtw]");
    CHECK_ARM_OPS(0x04a4a922u, "adr", "[z9.s, z4.s, lsl #2]");
    CHECK_ARM_OPS(0x04206010u, "mul", "z16.b, z0.b, z0.b");
    CHECK_ARM_OPS(0x04206402u, "pmul", "z2.b, z0.b, z0.b");
    CHECK_ARM_OPS(0x04647122u, "sqdmulh", "z2.h, z9.h, z4.h");
    CHECK_ARM_OPS(0x04643522u, "xar", "z2.s, z2.s, z9.s, #0x1c");
    CHECK_ARM_OPS(0x04643d22u, "bsl1n", "z2.d, z2.d, z4.d, z9.d");
    CHECK_ARM_OPS(0x04243922u, "eor3", "z2.d, z2.d, z4.d, z9.d");
    CHECK_ARM_OPS(0x04613022u, "mov", "z2.d, z1.d");
    CHECK_ARM_OPS(0x0470c002u, "inch", "z2.h, pow2");
    CHECK_ARM_OPS(0x0464c122u, "sqinch", "z2.h, vl16, mul #0x5");
    CHECK_ARM_OPS(0x0421e3e2u, "cntb", "x2, all, mul #0x2");
    CHECK_ARM_OPS(0x0424f122u, "sqincb", "x2, w2, vl16, mul #0x5");
    CHECK_ARM_OPS(0x0424f522u, "uqincb", "w2, vl16, mul #0x5");
    CHECK_ARM_OPS(0x0430e402u, "decb", "x2, pow2");
    CHECK_ARM_OPS(0x04a4b122u, "ftssel", "z2.s, z9.s, z4.s");
    CHECK_ARM_OPS(0x04a0b822u, "fexpa", "z2.s, z1.s");
    CHECK_ARM_OPS(0x04bf5022u, "rdvl", "x2, #0x1");
    CHECK_ARM_OPS(0x04245922u, "addsvl", "x2, x4, #0x9");
    CHECK_ARM_OPS(0x04120010u, "smulh", "z16.b, p0/m, z16.b, z0.b");
    CHECK_ARM_OPS(0x04008122u, "asr", "z2.b, p0/m, z2.b, #0x7");
    CHECK_ARM_W(0x04840010u, ".word"); /* predicated addpt does not exist */
    /* SVE2 match / histcnt / histseg / brkpas / brkpbs / pfirst / pnext */
    CHECK_ARM_OPS(0x45208122u, "match", "p2.b, p0/z, z9.b, z0.b");
    CHECK_ARM_OPS(0x45248132u, "nmatch", "p2.b, p0/z, z9.b, z4.b");
    CHECK_ARM_OPS(0x45a4c122u, "histcnt", "z2.s, p0/z, z9.s, z4.s");
    CHECK_ARM_OPS(0x4524a122u, "histseg", "z2.b, z9.b, z4.b");
    CHECK_ARM_OPS(0x2543c132u, "brkpbs", "p2.b, p0/z, p9.b, p3.b");
    CHECK_ARM_OPS(0x2543c122u, "brkpas", "p2.b, p0/z, p9.b, p3.b");
    CHECK_ARM_OPS(0x2519c522u, "pnext", "p2.b, p9, p2.b");
    CHECK_ARM_OPS(0x2558c122u, "pfirst", "p2.b, p9, p2.b");
    CHECK_ARM_W(0x2518e522u, ".word"); /* pfalse requires pattern field 0 */
    /* SVE 0x45 long / wide / narrow / shift-imm / paired cvt */
    CHECK_ARM_OPS(0x45400010u, "saddlb", "z16.h, z0.b, z0.b");
    CHECK_ARM_OPS(0x45404010u, "saddwb", "z16.h, z0.h, z0.b");
    CHECK_ARM_OPS(0x45406010u, "sqdmullb", "z16.h, z0.b, z0.b");
    CHECK_ARM_OPS(0x4540c010u, "sabalb", "z16.h, z0.b, z0.b");
    /* SVE class 65 FP16 leftovers */
    CHECK_ARM_OPS(0x65400c41u, "ftsmul", "z1.h, z2.h, z0.h");
    CHECK_ARM_OPS(0x654e3041u, "frecpe", "z1.h, z2.h");
    CHECK_ARM_OPS(0x654f3041u, "frsqrte", "z1.h, z2.h");
    /* SVE2 class 44 tail */
    CHECK_ARM_OPS(0x4440d441u, "sabal", "z1.h, z2.b, z0.b");
    CHECK_ARM_OPS(0x4440dc41u, "uabal", "z1.h, z2.b, z0.b");
    CHECK_ARM_OPS(0x44c0d041u, "mlapt", "z1.d, z2.d, z0.d");
    CHECK_ARM_OPS(0x44c0d841u, "madpt", "z1.d, z0.d, z2.d");
    CHECK_ARM_OPS(0x4410a041u, "subp", "z1.b, p0/m, z1.b, z2.b");
    CHECK_ARM_OPS(0x44807841u, "usdot", "z1.s, z2.b, z0.b");
    CHECK_ARM_OPS(0x44a01841u, "usdot", "z1.s, z2.b, z0.b[0]");
    CHECK_ARM_OPS(0x44a01c41u, "sudot", "z1.s, z2.b, z0.b[0]");
    /* SVE2 class 45 tail */
    CHECK_ARM_OPS(0x4500b041u, "bext", "z1.b, z2.b, z0.b");
    CHECK_ARM_OPS(0x4500b441u, "bdep", "z1.b, z2.b, z0.b");
    CHECK_ARM_OPS(0x4500b841u, "bgrp", "z1.b, z2.b, z0.b");
    CHECK_ARM_OPS(0x45006841u, "pmullb", "z1.q, z2.d, z0.d");
    CHECK_ARM_OPS(0x45436841u, "pmullb", "z1.h, z2.b, z3.b");
    CHECK_ARM_OPS(0x45009841u, "smmla", "z1.s, z2.b, z0.b");
    CHECK_ARM_OPS(0x45809841u, "usmmla", "z1.s, z2.b, z0.b");
    CHECK_ARM_OPS(0x45c09841u, "ummla", "z1.s, z2.b, z0.b");
    CHECK_ARM_OPS(0x4520a841u, "luti2", "z1.h, { z2.h }, z0[0]");
    CHECK_ARM_OPS(0x4525b441u, "luti4", "z1.h, { z2.h, z3.h }, z5[0]");
    CHECK_ARM_OPS(0x4525bc41u, "luti4", "z1.h, { z2.h }, z5[0]");
    CHECK_ARM_OPS(0x4525ac41u, "luti6", "z1.b, { z2.b, z3.b }, z5");
    CHECK_ARM_OPS(0x45e5ac41u, "luti6", "z1.h, { z2.h, z3.h }, z5[1]");
    CHECK_ARM_OPS(0x4522e061u, "aese", "z1.b, z1.b, z3.b");
    CHECK_ARM_OPS(0x4523e061u, "sm4e", "z1.s, z1.s, z3.s");
    CHECK_ARM_OPS(0x4523f041u, "sm4ekey", "z1.s, z2.s, z3.s");
    CHECK_ARM_OPS(0x4523f441u, "rax1", "z1.d, z2.d, z3.d");
    CHECK_ARM_OPS(0x45b02841u, "sqrshrn", "z1.h, { z2.s, z3.s }, #0x10");
    CHECK_ARM_OPS(0x45b00841u, "sqrshrun", "z1.h, { z2.s, z3.s }, #0x10");
    /* SVE2 class45 crypto pairs/singles + pmull pair (wide sweeps) */
    CHECK_ARM_OPS(0x4520e001u, "aesmc", "z1.b, z1.b");
    CHECK_ARM_OPS(0x4520e401u, "aesimc", "z1.b, z1.b");
    CHECK_ARM_OPS(0x4522e862u, "aese", "{ z2.b, z3.b }, { z2.b, z3.b }, z3.q[0]");
    CHECK_ARM_OPS(0x4522ec62u, "aesd", "{ z2.b, z3.b }, { z2.b, z3.b }, z3.q[0]");
    CHECK_ARM_OPS(0x4523e862u, "aesemc", "{ z2.b, z3.b }, { z2.b, z3.b }, z3.q[0]");
    CHECK_ARM_OPS(0x4527ec64u, "aesdimc", "{ z4.b - z7.b }, { z4.b - z7.b }, z3.q[0]");
    CHECK_ARM_OPS(0x4525f862u, "pmull", "{ z2.q, z3.q }, z3.d, z5.d");
    CHECK_ARM_OPS(0x4524fc62u, "pmlal", "{ z2.q, z3.q }, z3.d, z4.d");
    /* SVE class65 BF16 size0 + imm + converts (wide sweeps) */
    CHECK_ARM_OPS(0x65000001u, "bfadd", "z1.h, z0.h, z0.h");
    CHECK_ARM_OPS(0x65000401u, "bfsub", "z1.h, z0.h, z0.h");
    CHECK_ARM_OPS(0x65000801u, "bfmul", "z1.h, z0.h, z0.h");
    CHECK_ARM_OPS(0x65200001u, "bfmla", "z1.h, p0/m, z0.h, z0.h");
    CHECK_ARM_OPS(0x65202001u, "bfmls", "z1.h, p0/m, z0.h, z0.h");
    CHECK_ARM_OPS(0x65008001u, "bfadd", "z1.h, p0/m, z1.h, z0.h");
    CHECK_ARM_OPS(0x65098001u, "bfscale", "z1.h, p0/m, z1.h, z0.h");
    CHECK_ARM_OPS(0x65083801u, "bf1cvt", "z1.h, z0.b");
    CHECK_ARM_OPS(0x650a3801u, "bfcvtn", "z1.b, { z0.h, z1.h }");
    CHECK_ARM_OPS(0x654d3001u, "fcvtzsn", "z1.b, { z0.h, z1.h }");
    CHECK_ARM_OPS(0x654c3001u, "scvtf", "z1.h, z0.b");
    CHECK_ARM_OPS(0x65588021u, "fadd", "z1.h, p0/m, z1.h, #1.0");
    CHECK_ARM_OPS(0x655a8021u, "fmul", "z1.h, p0/m, z1.h, #2.0");
    CHECK_ARM_OPS(0x6550205fu, "fcmgt", "p15.h, p0/z, z2.h, #0.0");
    CHECK_ARM_OPS(0x05203be1u, "mov", "z1.b, wsp"); /* class05 GP=31 prints wsp */
    /* SME C1 mid-slice harvest (wide+mid sweeps clean) */
    CHECK_ARM_OPS(0xc11010b2u, "bfmls", "za.h[w8, 2, vgx2], { z4.h, z5.h }, z0.h[0]");
    CHECK_ARM_OPS(0xc11090b2u, "bfmls", "za.h[w8, 2, vgx4], { z4.h - z7.h }, z0.h[0]");
    CHECK_ARM_OPS(0xc1d000aau, "fdot", "za.h[w8, 2, vgx2], { z4.b, z5.b }, z0.b[1]");
    CHECK_ARM_OPS(0xc1a010b2u, "fdot", "za.s[w8, 2, vgx2], { z4.b, z5.b }, { z0.b, z1.b }");
    CHECK_ARM_OPS(0xc15000bau, "fdot", "za.s[w8, 2, vgx2], { z4.b, z5.b }, z0.b[0]");
    CHECK_ARM_OPS(0xc19090aau, "fmlal", "za.h[w8, 0x4:0x5, vgx4], { z4.b - z7.b }, z0.b[2]");
    CHECK_ARM_OPS(0xc19010b2u, "fmlal", "za.h[w8, 0x4:0x5, vgx2], { z4.b, z5.b }, z0.b[0]");
    CHECK_ARM_OPS(0xc12000a2u, "fmlall", "za.s[w8, 0x0:0x3, vgx2], { z5.b, z6.b }, z0.b");
    CHECK_ARM_OPS(0xc13000a2u, "fmlall", "za.s[w8, 0x0:0x3, vgx4], { z5.b - z8.b }, z0.b");
    CHECK_ARM_OPS(0xc120a10eu, "bfmax", "{ z14.h, z15.h }, { z14.h, z15.h }, z0.h");
    CHECK_ARM_OPS(0xc120a22eu, "srshl", "{ z14.b, z15.b }, { z14.b, z15.b }, z0.b");
    CHECK_ARM_OPS(0xc120b22bu, "urshl", "{ z10.b, z11.b }, { z10.b, z11.b }, { z0.b, z1.b }");
    /* NEON dot/BF16/LUTI harvest (0E/4E/0F/4F sweeps clean) */
    CHECK_ARM_OPS(0x4e00fca2u, "fdot.4s", "v2, v5, v0");
    CHECK_ARM_OPS(0x4e00c4a2u, "fmlalltb.4s", "v2, v5, v0");
    CHECK_ARM_OPS(0x0e00f4a2u, "fcvtn", "v2.8b, v5.4s, v0.4s");
    CHECK_ARM_OPS(0x4e00f633u, "fcvtn2.16b", "v19, v17, v0");
    CHECK_ARM_OPS(0x0f80e0a2u, "sdot", "v2, v5, v0[0]");
    CHECK_ARM_OPS(0x0fc800a2u, "fmlalb", "v2, v5, v0[1]");
    CHECK_ARM_OPS(0x4e8310a2u, "luti2", "v2.16b, { v5.16b }, v3[0]");
    CHECK_ARM_OPS(0x4e7998a2u, "frintm.8h", "v2, v5");
    CHECK_ARM_OPS(0x0ef9a8a2u, "fcvtps.4h", "v2, v5");
    CHECK_ARM_OPS(0x0ee0e0a2u, "pmull.1q", "v2, v5, v0");
    CHECK_ARM_OPS(0x4ee0dca2u, "famax.2d", "v2, v5, v0");
    CHECK_ARM_OPS(0x0e2170a2u, "sabdl.8h", "v2, v5, v1");
    CHECK_ARM_OPS(0x0e20eca2u, "fmlal.2s", "v2, v5, v0");
    CHECK_ARM_W(0x4e80a4a2u, ".word"); /* smmla: assembler-rejected, LLVM bare-mnemonic leniency */
    CHECK_ARM_OPS(0x0d0184a2u, "stl1", "{ v2.d }[0], [x5]"); /* RCpc3 single-lane */
    /* SVE classes 04/05/25/64 fine-sweep leftovers */
    CHECK_ARM_OPS(0x04c40041u, "addpt", "z1.d, p0/m, z1.d, z2.d");
    CHECK_ARM_OPS(0x04e00841u, "addpt", "z1.d, z2.d, z0.d");
    CHECK_ARM_OPS(0x04e00c41u, "subpt", "z1.d, z2.d, z0.d");
    CHECK_ARM_OPS(0x04207841u, "addqp", "z1.b, z2.b, z0.b");
    CHECK_ARM_OPS(0x04207c41u, "addsubp", "z1.b, z2.b, z0.b");
    CHECK_ARM_OPS(0x05203841u, "mov", "z1.b, w2");
    CHECK_ARM_OPS(0x0528a041u, "mov", "z1.b, p0/m, w2");
    CHECK_ARM_OPS(0x05243841u, "insr", "z1.b, w2");
    CHECK_ARM_OPS(0x05343841u, "insr", "z1.b, b2");
    CHECK_ARM_OPS(0x052a3841u, "pmov", "p1.b, z2");
    CHECK_ARM_OPS(0x052b3841u, "pmov", "z1, p2.b");
    CHECK_ARM_OPS(0x052c3841u, "pmov", "p1.h, z2[0]");
    CHECK_ARM_OPS(0x05683841u, "pmov", "p1.s, z2[0]");
    CHECK_ARM_OPS(0x05e83841u, "pmov", "p1.d, z2[4]");
    CHECK_ARM_OPS(0x05383841u, "rev", "z1.b, z2.b");
    CHECK_ARM_OPS(0x05344041u, "rev", "p1.b, p2.b");
    CHECK_ARM_OPS(0x05304041u, "punpklo", "p1.h, p2.b");
    CHECK_ARM_OPS(0x05a00041u, "zip1", "z1.q, z2.q, z0.q");
    CHECK_ARM_OPS(0x05288041u, "clasta", "z1.b, p0, z1.b, z2.b");
    CHECK_ARM_OPS(0x052a8041u, "clasta", "b1, p0, b1, z2.b");
    CHECK_ARM_OPS(0x0530a041u, "clasta", "w1, p0, w1, z2.b");
    CHECK_ARM_OPS(0x052c8041u, "splice", "z1.b, p0, z1.b, z2.b");
    CHECK_ARM_OPS(0x052d8041u, "splice", "z1.b, p0, { z2.b, z3.b }");
    CHECK_ARM_OPS(0x05318041u, "expand", "z1.b, p0, z2.b");
    CHECK_ARM_OPS(0x052e8041u, "revd", "z1.q, p0/m, z2.q");
    CHECK_ARM_OPS(0x052ea041u, "revd", "z1.q, p0/z, z2.q");
    CHECK_ARM_OPS(0x0527a041u, "rbit", "z1.b, p0/z, z2.b");
    CHECK_ARM_OPS(0x64200841u, "bfmla", "z1.h, z2.h, z0.h[0]");
    CHECK_ARM_OPS(0x64202441u, "bfclamp", "z1.h, z2.h, z0.h");
    CHECK_ARM_OPS(0x64204441u, "fdot", "z1.h, z2.b, z0.b[0]");
    CHECK_ARM_OPS(0x6420e041u, "fmmla", "z1.s, z2.b, z0.b");
    CHECK_ARM_OPS(0x6420c041u, "fmlallbb", "z1.s, z2.b, z0.b[0]");
    CHECK_ARM_OPS(0x25824841u, "mov", "p1.b, p2.b");
    CHECK_ARM_OPS(0x25c24841u, "movs", "p1.b, p2.b");
    CHECK_ARM_OPS(0x4500d122u, "adclb", "z2.s, z9.s, z0.s");
    CHECK_ARM_OPS(0x4540d922u, "cadd", "z2.h, z2.h, z9.h, #90");
    CHECK_ARM_OPS(0x4541d922u, "sqcadd", "z2.h, z2.h, z9.h, #90");
    CHECK_ARM_OPS(0x45448122u, "saddlbt", "z2.h, z9.b, z4.b");
    CHECK_ARM_OPS(0x45449122u, "eorbt", "z2.h, z9.h, z4.h");
    CHECK_ARM_OPS(0x4508a010u, "sshllb", "z16.h, z0.b, #0x0");
    CHECK_ARM_OPS(0x4508e010u, "ssra", "z16.b, z0.b, #0x8");
    CHECK_ARM_OPS(0x4544f922u, "saba", "z2.h, z9.h, z4.h");
    CHECK_ARM_OPS(0x45280010u, "sqshrunb", "z16.b, z0.h, #0x8");
    CHECK_ARM_OPS(0x45284010u, "sqxtnb", "z16.b, z0.h");
    CHECK_ARM_OPS(0x45606010u, "addhnb", "z16.b, z0.h, z0.h");
    CHECK_ARM_OPS(0x45314010u, "sqcvtn", "z16.h, { z0.s, z1.s }");
    /* SVE by-element dot/FP classes (0x44/0x64): vector, lane, predicated */
    CHECK_ARM_OPS(0x44002010u, "cmla", "z16.b, z0.b, z0.b, #0");
    CHECK_ARM_OPS(0x44201122u, "sqrdmlah", "z2.h, z9.h, z0.h[0]");
    CHECK_ARM_OPS(0x44088122u, "sqshl", "z2.b, p0/m, z2.b, z9.b");
    CHECK_ARM_OPS(0x4408a010u, "sqabs", "z16.b, p0/m, z0.b");
    CHECK_ARM_OPS(0x4444a010u, "sadalp", "z16.h, p0/m, z0.b");
    CHECK_ARM_OPS(0x4482a010u, "urecpe", "z16.s, p0/z, z0.s");
    CHECK_ARM_OPS(0x44404010u, "smlalb", "z16.h, z0.b, z0.b");
    CHECK_ARM_OPS(0x4400e010u, "zipq1", "z16.b, z0.b, z0.b");
    CHECK_ARM_OPS(0x4440f922u, "tblq", "z2.h, { z9.h }, z0.h");
    CHECK_ARM_OPS(0x4400c010u, "sclamp", "z16.b, z0.b, z0.b");
    CHECK_ARM_OPS(0x64400122u, "fcmla", "z2.h, p0/m, z9.h, z0.h, #0");
    CHECK_ARM_OPS(0x64600010u, "fmla", "z16.h, z0.h, z0.h[4]");
    CHECK_ARM_OPS(0x64a01022u, "fcmla", "z2.h, z1.h, z0.h[0], #0");
    CHECK_ARM_OPS(0x64a04010u, "fmlalb", "z16.s, z0.h, z0.h[0]");
    CHECK_ARM_OPS(0x64604010u, "bfdot", "z16.s, z0.h, z0.h[0]");
    CHECK_ARM_OPS(0x6460e522u, "bfmmla", "z2.s, z9.h, z0.h");
    /* GP exclusives / CAS / relaxed acquire-release (0x08 class) */
    CHECK_ARM_OPS(0x485f7c22u, "ldxrh", "w2, [x1]");
    CHECK_ARM_OPS(0x485ffc22u, "ldaxrh", "w2, [x1]");
    CHECK_ARM_OPS(0x48a07c22u, "cash", "w0, w2, [x1]");
    CHECK_ARM_OPS(0x88200c22u, "stxp", "w0, w2, w3, [x1]");
    CHECK_ARM_OPS(0x88208c22u, "stlxp", "w0, w2, w3, [x1]");
    CHECK_ARM_OPS(0x887f0c22u, "ldxp", "w2, w3, [x1]");
    CHECK_ARM_OPS(0x887f8c22u, "ldaxp", "w2, w3, [x1]");
    CHECK_ARM_OPS(0x88df7c22u, "ldlar", "w2, [x1]");
    CHECK_ARM_OPS(0x889f7c22u, "stllr", "w2, [x1]");
    CHECK_ARM_W(0x48400010u, ".word"); /* ldxrh Rt2 field RES0: strict */
    CHECK_ARM_W(0x88200022u, ".word"); /* stxp pair field wrong: strict */
    /* SVE single-structure ld/st (0xA5/0xE5 GP-index, sext, wrap lists) */
    CHECK_ARM_OPS(0xa5a04010u, "ld1sb", "{ z16.s }, p0/z, [x0, x0]");
    CHECK_ARM_OPS(0xa5204010u, "ld1sh", "{ z16.s }, p0/z, [x0, x0, lsl #1]");
    CHECK_ARM_OPS(0xa590a010u, "ldnf1sb", "{ z16.d }, p0/z, [x0]");
    CHECK_ARM_OPS(0xe5004010u, "st1w", "{ z16.q }, p0, [x0, x0, lsl #2]");
    CHECK_ARM_OPS(0xe540a010u, "st1w", "{ z16.d }, p0, [z0.d]");
    CHECK_ARM_OPS(0xe5002010u, "stnt1w", "{ z16.d }, p0, [z0.d, x0]");
    CHECK_ARM_OPS(0xa510e1ffu, "ld3q", "{ z31.q, z0.q, z1.q }, p0/z, [x15]");
    /* GP smalls: udf, mov-wide alias comment */
    CHECK_ARM_OPS(0x00001234u, "udf", "#0x1234");
    CHECK_ARM_OPS(0xd2824680u, "mov", "#0x1234 ; =4660");
    CHECK_ARM_OPS(0xd2a24680u, "mov", "#0x12340000 ; =305397760");
    CHECK_ARM_OPS(0x92824680u, "mov", "#-0x1235 ; =-4661");
    CHECK_ARM_OPS(0x52bfffe0u, "mov", "#-0x10000 ; =-65536");
    CHECK_ARM_OPS(0x129fffe0u, "movn", "#0xffff");
    /* NEON modified immediate + shift by immediate */
    CHECK_ARM_OPS(0x0f000420u, "movi.2s", "v0, #0x1");
    CHECK_ARM_OPS(0x0f001420u, "orr.2s", "v0, #0x1");
    CHECK_ARM_OPS(0x0f00c420u, "movi.2s", "v0, #0x1, msl #8");
    CHECK_ARM_OPS(0x2f00e420u, "movi", "d0, #0x000000000000ff");
    CHECK_ARM_OPS(0x0f00f420u, "fmov.2s", "v0, #2.12500000");
    CHECK_ARM_OPS(0x0f00fc20u, "fmov.4h", "v0, #2.12500000");
    CHECK_ARM_OPS(0x6f00f420u, "fmov.2d", "v0, #2.12500000");
    CHECK_ARM_OPS(0x0f200420u, "sshr.2s", "v0, v1, #0x20");
    CHECK_ARM_OPS(0x4f10a420u, "sshll2.4s", "v0, v1, #0x0");
    CHECK_ARM_OPS(0x0f208c20u, "rshrn.2s", "v0, v1, #0x20");
    CHECK_ARM_OPS(0x5f10e420u, "scvtf", "h0, h1, #0x10");
    CHECK_ARM_OPS(0x5f087420u, "sqshl", "b0, b1, #0x0");
    CHECK_ARM_OPS(0x5f089c20u, "sqrshrn", "b0, h1, #0x8");
    CHECK_ARM_W(0x0f400420u, ".word");
    /* SVE 0x05 immediates: logical N/immr/imms layout, mov/fmov predicated */
    CHECK_ARM_OPS(0x05000020u, "orr", "z0.s, z0.s, #0x3");
    CHECK_ARM_OPS(0x05c20000u, "dupm", "z0.d, #0x1");
    CHECK_ARM_OPS(0x05c38e20u, "mov", "z0.d, #0xffffffffffff8001 ; =-32767");
    CHECK_ARM_OPS(0x05104020u, "mov", "z0.b, p0/m, #0x1 ; =1");
    CHECK_ARM_OPS(0x0550c020u, "fmov", "z0.h, p0/m, #2.12500000");
    CHECK_ARM_W(0x05040020u, ".word");
    CHECK_ARM_W(0x05108020u, ".word");
    /* SVE 0x25 predicate logical: brka/brkb/brkn, mov/movs aliases */
    CHECK_ARM_OPS(0x25104020u, "brka", "p0.b, p0/z, p1.b");
    CHECK_ARM_OPS(0x25104030u, "brka", "p0.b, p0/m, p1.b");
    CHECK_ARM_OPS(0x25904020u, "brkb", "p0.b, p0/z, p1.b");
    CHECK_ARM_OPS(0x25184020u, "brkn", "p0.b, p0/z, p1.b, p0.b");
    CHECK_ARM_OPS(0x25584020u, "brkns", "p0.b, p0/z, p1.b, p0.b");
    CHECK_ARM_OPS(0x25014020u, "mov", "p0.b, p0/z, p1.b");
    CHECK_ARM_OPS(0x25414020u, "movs", "p0.b, p0/z, p1.b");
    CHECK_ARM_OPS(0x25004210u, "mov", "p0.b, p0/m, p0.b");
    CHECK_ARM_W(0x25504010u, ".word");
    /* SVE 0x25 bit21=1 remainder: cntp pn-form, pext index/pair, ptrue pn8, wrffr/setffr */
    CHECK_ARM_OPS(0x25208210u, "cntp", "x16, pn0.b, vlx2");
    CHECK_ARM_OPS(0x25208610u, "cntp", "x16, pn0.b, vlx4");
    CHECK_ARM_OPS(0x25207210u, "pext", "p0.b, pn8[2]");
    CHECK_ARM_OPS(0x25207510u, "pext", "{ p0.b, p1.b }, pn8[1]");
    CHECK_ARM_OPS(0x25207810u, "ptrue", "pn8.b");
    CHECK_ARM_OPS(0x25289000u, "wrffr", "p0.b");
    CHECK_ARM_W(0x252c9000u, "setffr");
    CHECK_ARM_W(0x25244200u, ".word");
    /* GCS: subps (S twin of subp, SP-form sources); rmif bare-prints like LLVM */
    CHECK_ARM_OPS(0xbac00010u, "subps", "x16, x0, x0");
    CHECK_ARM_OPS(0xbac003f0u, "subps", "x16, sp, x0");
    CHECK_ARM_W(0xba008400u, "rmif");
    /* NEON lane/imm scalar tops require bit31=0 (DF/FF are not encodings) */
    CHECK_ARM_W(0xdf001020u, ".word");
    CHECK_ARM_W(0xff009020u, ".word");
    CHECK_ARM_OPS(0x5f001020u, "fmla.h", "h0, h1, v0[0]");
    /* PAC branches: braa/brabz/eretaa field gates (bits20-16 must be 31) */
    CHECK_ARM_OPS(0xd71f0820u, "braa", "x1, x0");
    CHECK_ARM_OPS(0xd71f0bffu, "braa", "xzr, sp");
    CHECK_ARM_OPS(0xd61f0fffu, "brabz", "xzr");
    CHECK_ARM_W(0xd69f0bffu, "eretaa");
    CHECK_ARM_W(0xd7000820u, ".word");
    /* SME mov vgx form: bit15 must be 0 */
    CHECK_ARM_W(0xc0068820u, ".word");
    CHECK_ARM_OPS(0xc0060820u, "mov", "{ z0.d, z1.d }, za.d[w8, 1, vgx2]");
    /* NEON structure: multi-reg .1d needs Q=1; replicate immamt scales by nregs */
    CHECK_ARM_W(0x0c000c20u, ".word");
    CHECK_ARM_OPS(0x0c002c20u, "st1.1d", "{ v0, v1, v2, v3 }, [x1]");
    CHECK_ARM_OPS(0x0ddfe020u, "ld3r.8b", "{ v0, v1, v2 }, [x1], #3");
    /* PAC hint aliases print bare mnemonics; shifted add-imm gets ; =value comment */
    CHECK_ARM_W(0xd503237fu, "pacibsp");
    CHECK_ARM_W(0xd50323ffu, "autibsp");
    CHECK_ARM_W(0xd50320ffu, "xpaclri");
    CHECK_ARM_OPS(0xd50324dfu, "bti", "jc");
    CHECK_ARM_OPS(0xd503251fu, "chkfeat", "x16");
    CHECK_ARM_OPS(0x91401820u, "add", "x0, x1, #0x6, lsl #12 ; =0x6000");
    CHECK_ARM_OPS(0x7140191fu, "cmp", "w8, #0x6, lsl #12 ; =0x6000");
    /* real-binary finds: ror/neg aliases, CE crypto block, addsub-ror RES */
    CHECK_ARM_OPS(0x93cc418du, "ror", "x13, x12, #0x10");
    CHECK_ARM_OPS(0xcb8807f8u, "neg", "x24, x8, asr #1");
    CHECK_ARM_OPS(0xce020c20u, "eor3.16b", "v0, v1, v2, v3");
    CHECK_ARM_OPS(0xce808020u, "xar.2d", "v0, v1, v0, #0x20");
    CHECK_ARM_OPS(0xce608020u, "sha512h.2d", "q0, q1, v0");
    CHECK_ARM_OPS(0xce408020u, "sm3tt1a.4s", "v0, v1, v0[0]");
    CHECK_ARM_OPS(0x8b0203e0u, "add", "x0, xzr, x2");
    CHECK_ARM_W(0x8bc20000u, ".word");
    /* batch C0-FF: tenter (imm7 bits11-5, nb form bits20-16=2), tchange sel bits20-16 */
    CHECK_ARM_OPS(0xd4e00000u, "tenter", "#0x0");
    CHECK_ARM_OPS(0xd4e00fe0u, "tenter", "#0x7f");
    CHECK_ARM_OPS(0xd4e20080u, "tenter", "#0x4, nb");
    CHECK_ARM_W(0xd4e10000u, ".word");
    CHECK_ARM_OPS(0xd5840041u, "tchangeb", "x1, x2");
    CHECK_ARM_OPS(0xd5900e19u, "tchangef", "x25, #0x70");
    CHECK_ARM_OPS(0xd5940e19u, "tchangeb", "x25, #0x70");
    /* SYSP pair: only tlbi (non-nxs) names print, as tlbip; Rt=31 forms */
    CHECK_ARM_OPS(0xd54c847au, "tlbip", "ripas2e1os, x26, x27");
    CHECK_ARM_OPS(0xd54b7e70u, "sysp", "#0x3, c7, c14, #0x3, x16, x17");
    CHECK_ARM_OPS(0xd54803ffu, "sysp", "#0x0, c0, c3, #0x7");
    CHECK_ARM_OPS(0xd548811fu, "tlbip", "vmalle1os, xzr, xzr");
    /* D4 exception forms + F3 autiasppc/autibsppc */
    CHECK_ARM_W(0xd4a00001u, "dcps1");
    CHECK_ARM_W(0xd4600000u, "tcancel");
    CHECK_ARM_W(0xf380001fu, "autiasppc");
    CHECK_ARM_W(0xf3a0001fu, "autibsppc");
    CHECK_ARM_W(0xf380001eu, ".word");
    /* SME T3M1 bit15 range-lane dots + T3M2/M3 range4 smlall (zbase%4 gate) */
    CHECK_ARM_OPS(0xc1d0e889u, "svdot", "za.d[w11, 1, vgx4], { z4.h - z7.h }, z0.h[0]");
    CHECK_ARM_OPS(0xc1e10000u, "smlall", "za.d[w8, 0x0:0x3, vgx4], { z0.h - z3.h }, { z0.h - z3.h }");
    CHECK_ARM_W(0xc1e30000u, ".word");
    /* ADDG/SUBG tag is uimm4 at bits13-10 (not bits13-12 scaled) */
    CHECK_ARM_OPS(0x91800e19u, "addg", "x25, x16, #0x0, #0x3");
    CHECK_ARM_OPS(0xd1800e19u, "subg", "x25, x16, #0x0, #0x3");
    CHECK_ARM_OPS(0x91803c00u, "addg", "x0, x0, #0x0, #0xf");
    /* LD1RO immediate offset is sext4(imm) << 5 (signed) */
    CHECK_ARM_OPS(0xa4293090u, "ld1rob", "{ z16.b }, p4/z, [x4, #-0xe0]");
}

static void test_analysis(void) {
    BinaryFile b = load_demo();
    BinString *strs = NULL;
    int nstr = 0, i, found_banner = 0, found_helper = 0;
    BinFunction *funcs = NULL;
    int nfunc;
    Xref *xrefs = NULL;
    int nxref = 0;
    const BinSymbol *helper = find_sym(&b, "helper");
    double e0, e8;
    uint8_t zeros[64];
    uint8_t all[256];
    /* Decoder exposes data refs structurally (Insn.has_ref/ref), not
       only via the resolved-address text suffix; branches stay refs-free. */
    {
        Insn ins;
        static const uint8_t lea[] = { 0x48, 0x8D, 0x35, 0x19, 0x00, 0x00, 0x00 }; /* lea rsi,[rip+0x19] */
        static const uint8_t cal[] = { 0xE8, 0x00, 0x00, 0x00, 0x00 };               /* call next */
        uint32_t adr = 0x10000080u, ldr = 0x580000E1u;
        memset(&ins, 0, sizeof ins);
        CHECK(disasm_at_arch(lea, sizeof lea, 0, 0x1000, ARCH_X86_64, &ins) == 7);
        CHECK(ins.has_ref && ins.ref == 0x1000 + 7 + 0x19);
        CHECK(!ins.has_target && !ins.is_branch);
        memset(&ins, 0, sizeof ins);
        CHECK(disasm_at_arch(cal, sizeof cal, 0, 0x1000, ARCH_X86_64, &ins) == 5);
        CHECK(!ins.has_ref && ins.has_target && ins.is_branch);
        memset(&ins, 0, sizeof ins);
        CHECK(disasm_at_arch((uint8_t *)&adr, 4, 0, 0x100000000ULL, ARCH_ARM64, &ins) == 4);
        CHECK(ins.has_ref && ins.ref == 0x100000000ULL + 0x10);
        memset(&ins, 0, sizeof ins);
        CHECK(disasm_at_arch((uint8_t *)&ldr, 4, 0, 0x100000000ULL, ARCH_ARM64, &ins) == 4);
        CHECK(ins.has_ref && ins.ref == 0x100000000ULL + 0x1C);
        /* every x86 decode path that resolves [rip+disp] sets has_ref:
           0F map, 0F-db fallback, multi-byte nop, VEX3, x87, indirect */
        {
            static const uint8_t movss[] = {0xF3,0x0F,0x10,0x05,0x10,0,0,0};
            static const uint8_t nop[]   = {0x0F,0x1F,0x05,0x10,0,0,0};
            static const uint8_t ud0[]   = {0x0F,0xFF,0x05,0x10,0,0,0};
            static const uint8_t vex3[]  = {0xC4,0xE1,0x78,0x28,0x05,0x10,0,0,0};
            static const uint8_t fld[]   = {0xD9,0x05,0x10,0,0,0};
            static const uint8_t jmpd[]  = {0xFF,0x25,0x10,0,0,0};
            /* ud0: rejected at opcode (len2) but ref still surfaced from the would-be ModRM */
            static const struct { const uint8_t *c; int n; int len; uint64_t ref; } paths[] = {
                { movss, 8, 8, 0x1018 }, { nop, 7, 7, 0x1017 }, { ud0, 7, 2, 0x1017 },
                { vex3, 9, 9, 0x1019 }, { fld, 6, 6, 0x1016 }, { jmpd, 6, 6, 0x1016 }
            };
            int pi;
            for (pi = 0; pi < 6; pi++) {
                memset(&ins, 0, sizeof ins);
                CHECK(disasm_at_arch(paths[pi].c, (size_t)paths[pi].n, 0, 0x1000, ARCH_X86_64, &ins) == paths[pi].len);
                CHECK(ins.has_ref && ins.ref == paths[pi].ref);
            }
        }
    }
    CHECK(analysis_strings(&b, &strs, &nstr));
    CHECK(nstr >= 5);
    for (i = 0; i < nstr; i++) {
        if (strstr(strs[i].text, "SCALPEL demo")) found_banner = 1;
        if (!strcmp(strs[i].text, "hello from helper")) found_helper = 1;
    }
    CHECK(found_banner && found_helper);
    analysis_free_strings(strs);

    /* UTF-16LE wide strings: unaligned run, odd-offset run after a
       printable prefix byte, and a too-short run that must be skipped. */
    {
        uint8_t raw[256];
        size_t p = 0, wide_off, ascii_off, odd_off;
        const char *w1 = "WideStringOk";
        const char *w2 = "OddOffset";
        BinaryFile rb;
        BinString *rs = NULL;
        int rn = 0, ri, found_wide = 0, found_ascii = 0, found_odd = 0, found_short = 0, sorted = 1;
        memset(&rb, 0, sizeof rb);
        raw[p++] = 0x01;
        wide_off = p;
        for (ri = 0; w1[ri]; ri++) { raw[p++] = (uint8_t)w1[ri]; raw[p++] = 0; }
        raw[p++] = 0x01;
        ascii_off = p;
        memcpy(raw + p, "PlainAscii", 10); p += 10;
        raw[p++] = 0x01;
        raw[p++] = 'A'; raw[p++] = 0; raw[p++] = 'B'; raw[p++] = 0; /* 2 chars: below minimum */
        raw[p++] = 0x01;
        odd_off = p;
        raw[p++] = 'Q'; /* printable prefix: wide run starts one byte later */
        for (ri = 0; w2[ri]; ri++) { raw[p++] = (uint8_t)w2[ri]; raw[p++] = 0; }
        raw[p++] = 0x01;
        CHECK(binary_parse(&rb, raw, p));
        CHECK(analysis_strings(&rb, &rs, &rn));
        for (ri = 0; ri < rn; ri++) {
            if (ri > 0 && rs[ri].off < rs[ri - 1].off) sorted = 0;
            if (rs[ri].enc == BIN_STR_UTF16LE && !strcmp(rs[ri].text, "WideStringOk")) {
                found_wide = 1;
                CHECK(rs[ri].off == wide_off);
                CHECK(rs[ri].len == (int)(2 * strlen(w1)));
            }
            if (rs[ri].enc == BIN_STR_UTF16LE && !strcmp(rs[ri].text, "OddOffset")) {
                found_odd = 1;
                CHECK(rs[ri].off == odd_off + 1);
            }
            if (rs[ri].enc == BIN_STR_ASCII && !strcmp(rs[ri].text, "PlainAscii")) {
                found_ascii = 1;
                CHECK(rs[ri].off == ascii_off);
            }
            if (rs[ri].enc == BIN_STR_UTF16LE && !strcmp(rs[ri].text, "Ab")) found_short = 1;
        }
        CHECK(found_wide && found_odd && found_ascii);
        CHECK(!found_short);
        CHECK(sorted);
        analysis_free_strings(rs);
        binary_free(&rb);
    }

    /* Data xrefs: x86-64 RIP-relative LEAs (RAW image: VA == file offset).
       Two LEAs target 0x20, one targets 0x30. The bytes at 0x20 are also
       swept as code, so assert per-target counts, not grand totals. */
    {
        uint8_t raw[64];
        BinaryFile rb;
        Xref *dx = NULL, *bx = NULL;
        int ndx = 0, nbx = 0, zi, nz = -1;
        Xref *zx;
        memset(&rb, 0, sizeof rb);
        memset(raw, 0, sizeof raw);
        for (zi = 0x15; zi < 0x20; zi++) raw[zi] = 0x01; /* add [rcx],eax filler: no refs */
        raw[0] = 0x48; raw[1] = 0x8D; raw[2] = 0x35; raw[3] = 0x19; /* lea rsi,[rip+0x19] -> 0x20 */
        raw[7] = 0x48; raw[8] = 0x8D; raw[9] = 0x35; raw[10] = 0x12; /* lea rsi,[rip+0x12] -> 0x20 */
        raw[14] = 0x48; raw[15] = 0x8D; raw[16] = 0x05; raw[17] = 0x1B; /* lea rax,[rip+0x1B] -> 0x30 */
        memcpy(raw + 0x20, "DataRefTarget", 13);
        CHECK(binary_parse(&rb, raw, sizeof raw));
        dx = analysis_data_xrefs(&rb, &ndx);
        bx = analysis_xrefs(&rb, &nbx);
        CHECK(dx != NULL && ndx >= 2);
        CHECK(analysis_xref_count_for(dx, ndx, 0x20) >= 2);
        CHECK(analysis_xref_count_for(dx, ndx, 0x30) >= 1);
        CHECK(analysis_xref_count_for(bx, nbx, 0x20) == 0); /* disjoint from branch xrefs */
        free(dx); free(bx);
        binary_free(&rb);
        zx = analysis_data_xrefs(NULL, &nz);
        CHECK(zx == NULL && nz == 0);
        free(zx);
    }
    /* Data xrefs: ARM64 ADR + LDR-literal in a Mach-O __text (exact counts:
       the remaining __text bytes are zero words, which carry no refs). */
    {
        uint8_t m[0x2200];
        BinaryFile rb;
        Xref *dx = NULL;
        int ndx = 0;
        const uint64_t base = 0x100000000ULL;
        memset(&rb, 0, sizeof rb);
        build_macho_full(m, sizeof m, base, 0x0100000Cu); /* ARM64 */
        put32le(m, 0x1000, 0x10000080u); /* adr x0, +0x10 */
        put32le(m, 0x1004, 0x580000E1u); /* ldr x1, +0x1C -> base+0x20 */
        put32le(m, 0x1008, 0xD65F03C0u); /* ret */
        CHECK(binary_parse(&rb, m, sizeof m));
        CHECK(rb.arch == ARCH_ARM64);
        dx = analysis_data_xrefs(&rb, &ndx);
        CHECK(ndx == 2);
        CHECK(analysis_xref_count_for(dx, ndx, base + 0x10) == 1);
        CHECK(analysis_xref_count_for(dx, ndx, base + 0x20) == 1);
        CHECK(analysis_xref_count_for(dx, ndx, base + 0x18) == 0);
        free(dx);
        binary_free(&rb);
    }
    /* ARM64 prologue scan: stp x29,x30,[sp,#-16]! starts a function even
       when nothing calls it; offset-form stp and other register pairs
       at the same shape must not. */
    {
        uint8_t m[0x2200];
        BinaryFile rb;
        BinFunction *fs = NULL;
        int nf, i, found_pro = 0, found_off = 0, found_pair = 0, src_ok = 0;
        const uint64_t base = 0x100000000ULL;
        memset(&rb, 0, sizeof rb);
        build_macho_full(m, sizeof m, base, 0x0100000Cu); /* ARM64 */
        put32le(m, 0x1000, 0xA9BF7BFDu); /* stp x29, x30, [sp, #-16]! */
        put32le(m, 0x1004, 0xA9017BFDu); /* stp x29, x30, [sp, #16] (no writeback) */
        put32le(m, 0x1008, 0xA9BF53F3u); /* stp x19, x20, [sp, #-16]! */
        put32le(m, 0x100C, 0xD65F03C0u); /* ret */
        CHECK(binary_parse(&rb, m, sizeof m));
        CHECK(rb.arch == ARCH_ARM64);
        nf = analysis_functions(&rb, &fs);
        CHECK(nf >= 1);
        for (i = 0; i < nf; i++) {
            if (fs[i].addr == base) { found_pro = 1; if (fs[i].source == 3) src_ok = 1; }
            if (fs[i].addr == base + 4) found_off = 1;
            if (fs[i].addr == base + 8) found_pair = 1;
        }
        CHECK(found_pro && src_ok);
        CHECK(!found_off && !found_pair);
        free(fs);
        binary_free(&rb);
    }
    /* Range xref counts: refs to a string interior count toward it;
       the end boundary is exclusive and a zero span matches nothing. */
    {
        Xref xr[4] = { {0x1000, 2}, {0x1005, 3}, {0x1009, 1}, {0x1010, 7} };
        CHECK(analysis_xref_count_in(xr, 4, 0x1000, 16) == 6); /* 2+3+1; 0x1010 excluded */
        CHECK(analysis_xref_count_in(xr, 4, 0x1005, 5) == 4);  /* interior start: 3+1 */
        CHECK(analysis_xref_count_in(xr, 4, 0x1000, 0) == 0);
        CHECK(analysis_xref_count_in(xr, 4, 0x2000, 16) == 0);
        CHECK(analysis_xref_count_in(xr, 4, 0x0FF0, 16) == 0); /* ends at first target: excluded */
        CHECK(analysis_xref_count_in(NULL, 0, 0x1000, 16) == 0);
        CHECK(analysis_xref_count_in(xr, 4, 0x1000, UINT64_MAX) == 13); /* huge span: all */
    }
    /* End-to-end: an x86 LEA to string+6 shows as a range ref, not an
       exact-start ref. */
    {
        uint8_t raw[48];
        BinaryFile rb;
        Xref *dx = NULL;
        int ndx = 0, zi;
        memset(&rb, 0, sizeof rb);
        memset(raw, 0, sizeof raw);
        for (zi = 7; zi < 0x20; zi++) raw[zi] = 0x01; /* add [rcx],eax filler: no refs */
        raw[0] = 0x48; raw[1] = 0x8D; raw[2] = 0x35; raw[3] = 0x1F; /* lea rsi,[rip+0x1F] -> 0x26 */
        memset(raw + 0x20, 'A', 13);
        CHECK(binary_parse(&rb, raw, sizeof raw));
        dx = analysis_data_xrefs(&rb, &ndx);
        CHECK(analysis_xref_count_for(dx, ndx, 0x20) == 0);     /* no exact-start ref */
        CHECK(analysis_xref_count_in(dx, ndx, 0x20, 13) >= 1);  /* interior ref counts */
        CHECK(analysis_xref_count_in(dx, ndx, 0x20, 6) == 0);   /* ...but only within span */
        free(dx);
        binary_free(&rb);
    }

    nfunc = analysis_functions(&b, &funcs);
    CHECK(nfunc >= 2);
    {
        int has_start = 0, has_helper = 0;
        for (i = 0; i < nfunc; i++) {
            if (!strcmp(funcs[i].name, "_start")) has_start = 1;
            if (!strcmp(funcs[i].name, "helper")) has_helper = 1;
        }
        CHECK(has_start && has_helper);
    }
    free(funcs);

    xrefs = analysis_xrefs(&b, &nxref);
    CHECK(nxref >= 1);
    CHECK(helper != NULL && analysis_xref_count_for(xrefs, nxref, helper->addr) >= 1);
    CHECK(analysis_xref_count_for(xrefs, nxref, 0xDEAD0000) == 0);
    free(xrefs);

    memset(zeros, 0, sizeof zeros);
    for (i = 0; i < 256; i++) all[i] = (uint8_t)i;
    e0 = shannon_entropy(zeros, sizeof zeros);
    e8 = shannon_entropy(all, sizeof all);
    CHECK(e0 == 0.0);
    CHECK(e8 > 7.9 && e8 <= 8.0);
    {
        EntropyInfo ent;
        memset(&ent, 0, sizeof ent);
        analysis_entropy(&b, &ent);
        CHECK(ent.nblocks > 0 && ent.avg > 0.0 && ent.avg <= 8.0 && ent.max >= ent.avg);
        analysis_free_entropy(&ent);
    }
    /* search */
    {
        size_t hit = analysis_find_text(&b, "hello from helper", 0, false);
        CHECK(hit != SIZE_MAX);
        CHECK(hit == analysis_find_text(&b, "hello from helper", 0, false));
        CHECK(analysis_find_text(&b, "no such string anywhere", 0, true) == SIZE_MAX);
        {
            const uint8_t pat[] = { 0xDE, 0xAD, 0xBE, 0xEF };
            /* demo .data starts with SCALPELDATA, not deadbeef: craft instead */
            const uint8_t pat2[] = { 'S', 'C', 'A', 'L', 'P', 'E', 'L' };
            CHECK(analysis_find_bytes(&b, pat2, sizeof pat2, 0, false) != SIZE_MAX);
            (void)pat;
        }
    }
    /* instruction index */
    {
        InsnIdx *idx = NULL;
        int nidx = 0, at;
        idx = analysis_insn_index(&b, &nidx);
        CHECK(idx != NULL && nidx >= 15);
        at = analysis_insn_find(idx, nidx, 0x1000);
        CHECK(at >= 0 && idx[at].off == 0x1000);
        at = analysis_insn_find(idx, nidx, 0x1002);
        CHECK(at >= 0 && idx[at].off == 0x1001);
        free(idx);
    }
    binary_free(&b);
}

static void test_state_patch_save(void) {
    ScalpelState sc;
    uint8_t *buf = NULL;
    size_t len = 0;
    const char *tmp = "tests/.tmp_demo.bin";
    memset(&sc, 0, sizeof sc);
    scalpel_init(&sc, NULL);
    CHECK(sc.loaded && sc.is_demo);
    CHECK(sc.nfuncs >= 2);
    /* goto by VA text and by symbol name */
    CHECK(scalpel_goto_text(&sc, "0x401000"));
    CHECK(sc.cursor == 0x1000);
    CHECK(scalpel_goto_text(&sc, "helper"));
    CHECK(sc.cursor != 0x1000);
    CHECK(!scalpel_goto_text(&sc, "0xDEAD0000"));
    /* fuzzy goto: unique case-insensitive substring jumps, ambiguous refuses */
    CHECK(scalpel_goto_text(&sc, "HELP"));
    CHECK(sc.cursor == 0x1020); /* helper */
    CHECK(scalpel_goto_text(&sc, "msg_ban"));
    CHECK(sc.cursor == 0x100); /* msg_banner object in .rodata */
    CHECK(!scalpel_goto_text(&sc, "m")); /* msg_banner + demo_marker: ambiguous */
    CHECK(!scalpel_goto_text(&sc, "zzzznope"));
    /* patch + revert bookkeeping */
    scalpel_goto_off(&sc, 0x1000, false);
    {
        uint8_t orig = sc.bin.data[0x1000];
        scalpel_patch_byte(&sc, 0x1000, (uint8_t)(orig ^ 0xFF));
        CHECK(sc.bin.data[0x1000] == (uint8_t)(orig ^ 0xFF));
        CHECK(scalpel_is_patched(&sc, 0x1000) && sc.npatch == 1 && sc.dirty);
        scalpel_patch_byte(&sc, 0x1000, orig);
        CHECK(!scalpel_is_patched(&sc, 0x1000) && sc.npatch == 0 && !sc.dirty);
        scalpel_patch_byte(&sc, 0x1000, (uint8_t)(orig ^ 0xFF));
    }
    /* bookmarks */
    scalpel_toggle_bookmark(&sc);
    CHECK(sc.nmarks == 1);
    scalpel_toggle_bookmark(&sc);
    CHECK(sc.nmarks == 0);
    /* save roundtrip through a real file */
    {
        FILE *f;
        BinaryFile rb;
        memset(&rb, 0, sizeof rb);
        CHECK(binary_make_demo(&buf, &len));
        f = fopen(tmp, "wb");
        CHECK(f != NULL);
        if (f) { fwrite(buf, 1, len, f); fclose(f); }
        free(buf);
        CHECK(scalpel_open_path(&sc, tmp));
        CHECK(!sc.is_demo);
        scalpel_goto_off(&sc, 0x1000, false);
        scalpel_patch_byte(&sc, 0x1000, 0x90);
        CHECK(scalpel_save(&sc));
        CHECK(!sc.dirty);
        CHECK(binary_load(&rb, tmp));
        CHECK(rb.data[0x1000] == 0x90);
        binary_free(&rb);
        /* revert restores original bytes in memory */
        scalpel_revert_patches(&sc);
        CHECK(sc.bin.data[0x1000] == 0x55);
        CHECK(sc.npatch == 0 && sc.nunsaved == 1 && sc.dirty); /* disk still has 0x90 */
        CHECK(scalpel_save(&sc) && !sc.dirty);
        CHECK(binary_load(&rb, tmp));
        CHECK(rb.data && rb.data[0x1000] == 0x55);
        binary_free(&rb);
        remove(tmp);
    }
    /* find via state (text mode) */
    snprintf(sc.find_buf, sizeof sc.find_buf, "hello from helper");
    sc.find_mode = 0;
    scalpel_find_next(&sc, false);
    CHECK(sc.sel_end > sc.sel_start);
    /* hex-mode find */
    snprintf(sc.find_buf, sizeof sc.find_buf, "53 43 41 4c");
    sc.find_mode = 1;
    scalpel_find_next(&sc, false);
    CHECK(sc.sel_end - sc.sel_start == 4);
    /* bad hex pattern is a soft error, not a crash */
    snprintf(sc.find_buf, sizeof sc.find_buf, "zz");
    scalpel_find_next(&sc, false);
    scalpel_free(&sc);
}

/* An unsuccessful replacement must leave the active image usable, including
   its analysis, navigation, unsaved bytes and undo history. */
static void test_workspace_replacement(void) {
    const char *a = "tests/.tmp_switch_a.bin", *b = "tests/.tmp_switch_b.bin";
    const char *missing = "tests/.tmp_switch_missing.bin";
    ScalpelState sc;
    FILE *f;
    uint8_t *image;
    InsnIdx *index;
    int nhist, nundo, nrecents;
    remove(missing);
    scalpel_init(&sc, NULL);
    CHECK(binary_save(&sc.bin, a));
    f = fopen(b, "wb");
    CHECK(f != NULL);
    if (f) fclose(f);
    CHECK(scalpel_open_path(&sc, a));
    scalpel_goto_off(&sc, 0x100, true);
    scalpel_toggle_bookmark(&sc);
    scalpel_patch_byte(&sc, 0x1000, 0x90);
    sc.nibble_high = false;
    image = sc.bin.data;
    index = sc.idx;
    nhist = sc.hist_n;
    nundo = sc.nundo;
    nrecents = sc.nrecents;
    snprintf(sc.path_buf, sizeof sc.path_buf, "%s", missing);
    CHECK(!scalpel_open_path(&sc, sc.path_buf));
    CHECK(strstr(sc.status, "open failed") != NULL);
    CHECK(!scalpel_open_path(&sc, b)); /* empty file */
    CHECK(sc.loaded && !sc.is_demo && sc.bin.data == image);
    CHECK(!strcmp(sc.bin.path, a) && !strcmp(sc.path_buf, missing));
    CHECK(sc.idx == index && sc.nidx > 0 && sc.nfuncs > 0);
    CHECK(sc.cursor == 0x100 && sc.hist_n == nhist && sc.nmarks == 1);
    CHECK(sc.nrecents == nrecents && !strcmp(sc.recents[0], a));
    CHECK(sc.dirty && sc.nundo == nundo && !sc.nibble_high);
    CHECK(sc.bin.data && sc.bin.data[0x1000] == 0x90 && scalpel_is_patched(&sc, 0x1000));
    CHECK(scalpel_undo_patch(&sc) && !sc.dirty);
    CHECK(sc.bin.data && sc.bin.data[0x1000] == 0x55);
    /* Open from the editable field, then a recent entry that moves during
       MRU promotion. Neither path may alias a buffer being overwritten. */
    CHECK(binary_save(&sc.bin, b));
    snprintf(sc.path_buf, sizeof sc.path_buf, "%s", b);
    CHECK(scalpel_open_path(&sc, sc.path_buf));
    CHECK(!strcmp(sc.bin.path, b) && !strcmp(sc.path_buf, b));
    CHECK(sc.nibble_high && !sc.dirty && sc.nundo == 0 && sc.nmarks == 0);
    CHECK(sc.nrecents >= 2 && !strcmp(sc.recents[1], a));
    CHECK(scalpel_open_path(&sc, sc.recents[1]));
    CHECK(!strcmp(sc.bin.path, a) && !strcmp(sc.path_buf, a));
    CHECK(!strcmp(sc.recents[0], a) && !strcmp(sc.recents[1], b));
    CHECK(sc.nmarks == 1);
    CHECK(scalpel_open_path(&sc, sc.bin.path) && !strcmp(sc.path_buf, a));
    CHECK(scalpel_load_demo(&sc) && sc.is_demo && !sc.path_buf[0]);
    scalpel_patch_byte(&sc, 0x1000, 0x90);
    snprintf(sc.path_buf, sizeof sc.path_buf, "%s", a);
    CHECK(!scalpel_save(&sc)); /* a first save must never replace the proposed Open target */
    CHECK(sc.is_demo && sc.dirty && !sc.bin.path[0] && !strcmp(sc.path_buf, a));
    scalpel_toggle_bookmark(&sc);
    CHECK(sc.nmarks == 1);
    CHECK(!scalpel_open_path(&sc, missing));
    CHECK(sc.is_demo && sc.loaded && sc.dirty && scalpel_undo_patch(&sc));
    CHECK(scalpel_open_path(&sc, a) && sc.bin.data[0x1000] == 0x55);
    CHECK(sc.nmarks == 1 && sc.marks[0].off == 0x100);
    scalpel_free(&sc);
    remove(a); remove(b); remove("tests/.tmp_switch_a.bin.scalpel.marks");
}

/* Revert uses the original image. The unsaved marker must instead compare
   with the last successful save, including after undo and bulk edits. */
static void test_workspace_saved_bytes(void) {
    const char *path = "tests/.tmp_saved_bytes.bin";
    const size_t off = 0x1000;
    const uint8_t edited[] = { 0x90, 0x91, 0x92 };
    uint8_t orig[sizeof edited];
    ScalpelState sc;
    remove(path);
    scalpel_init(&sc, NULL);
    memcpy(orig, sc.bin.data + off, sizeof orig);
    scalpel_patch_byte(&sc, off, edited[0]);
    CHECK(!scalpel_save(&sc) && sc.dirty);
    snprintf(sc.path_buf, sizeof sc.path_buf, "%s", path);
    CHECK(scalpel_save(&sc) && !sc.dirty);
    CHECK(scalpel_undo_patch(&sc) && sc.dirty && sc.npatch == 0);
    scalpel_patch_byte(&sc, off, edited[0]);
    CHECK(!sc.dirty && sc.npatch == 1);
    scalpel_patch_byte(&sc, off, orig[0]);
    CHECK(sc.dirty && !scalpel_is_patched(&sc, off));
    CHECK(scalpel_undo_patch(&sc) && !sc.dirty && scalpel_is_patched(&sc, off));
    CHECK(scalpel_patch_bytes(&sc, off, edited, sizeof edited) == 2);
    CHECK(sc.dirty && sc.npatch == 3 && sc.nunsaved == 2);
    CHECK(scalpel_save(&sc) && !sc.dirty);
    CHECK(scalpel_patch_bytes(&sc, off, orig, sizeof orig) == 3);
    CHECK(sc.dirty && sc.npatch == 0 && sc.nunsaved == 3);
    CHECK(scalpel_undo_patch(&sc) && !sc.dirty && sc.npatch == 3);
    CHECK(!memcmp(sc.bin.data + off, edited, sizeof edited));
    scalpel_patch_byte(&sc, off + 1, 0xf0);
    CHECK(sc.dirty && scalpel_undo_patch(&sc) && !sc.dirty);
    scalpel_revert_patches(&sc);
    CHECK(sc.dirty && !sc.npatch && !sc.nundo);
    CHECK(!memcmp(sc.bin.data + off, orig, sizeof orig));
    CHECK(scalpel_open_path(&sc, path) && !sc.dirty && !sc.npatch);
    CHECK(!memcmp(sc.bin.data + off, edited, sizeof edited));
    /* Undo must recreate a record removed by manually typing the original. */
    scalpel_patch_byte(&sc, off, orig[0]);
    scalpel_patch_byte(&sc, off, edited[0]);
    CHECK(!sc.dirty && !sc.npatch);
    CHECK(scalpel_undo_patch(&sc) && sc.dirty && sc.npatch == 1);
    CHECK(scalpel_is_patched(&sc, off));
    /* Insert a bulk edit around an existing record and an unchanged
       island, crossing the initial patch capacity. One undo must restore
       the exact saved baseline, including the unhighlighted byte. */
    {
        uint8_t bytes[130];
        const size_t start = off - 64;
        size_t i;
        CHECK(scalpel_save(&sc) && !sc.nunsaved);
        for (i = 0; i < sizeof bytes; i++)
            bytes[i] = (uint8_t)(sc.bin.data[start + i] ^ 0x80);
        bytes[64] = edited[0];
        bytes[77] = sc.bin.data[start + 77];
        CHECK(scalpel_patch_bytes(&sc, start, bytes, sizeof bytes) == 129);
        CHECK(sc.npatch == 128 && sc.nunsaved == 129);
        CHECK(!scalpel_is_patched(&sc, off) && !scalpel_is_patched(&sc, start + 77));
        CHECK(scalpel_is_patched(&sc, start) && scalpel_is_patched(&sc, start + 129));
        CHECK(scalpel_undo_patch(&sc) && !sc.dirty && !sc.nunsaved);
        CHECK(sc.npatch == 1 && scalpel_is_patched(&sc, off) && sc.bin.data[off] == orig[0]);
    }
    scalpel_free(&sc);
    remove(path);
}

/* Compare the entire last-saved file before writing, including the bytes
   outside the overlay and the file length. Span multiple read/write blocks. */
static void test_workspace_save_conflicts(void) {
    const char *path = "tests/.tmp_save_guard.bin";
    const char *copy = "tests/.tmp_save_copy.bin";
    uint8_t bytes[32769] = {0};
    char long_path[513];
    ScalpelState sc;
    BinaryFile check;
    FILE *f;
    remove(copy);
    f = fopen(path, "wb");
    CHECK(f != NULL);
    if (!f) return;
    CHECK(fwrite(bytes, 1, sizeof bytes, f) == sizeof bytes);
    CHECK(fclose(f) == 0);
    scalpel_init(&sc, path);
    CHECK(!sc.is_demo && sc.bin.len == sizeof bytes);
    if (sc.is_demo || sc.bin.len != sizeof bytes) goto cleanup;
    memset(bytes + 8190, 0x42, 24579);
    CHECK(scalpel_patch_bytes(&sc, 8190, bytes + 8190, 24579) == 24579);
    CHECK(scalpel_save(&sc) && !sc.dirty && sc.npatch == 24579);
    CHECK(binary_load(&check, path));
    CHECK(check.len == sizeof bytes && !memcmp(check.data, bytes, sizeof bytes));
    binary_free(&check);
    scalpel_patch_byte(&sc, 16384, 0x11);
    /* A change outside our edit must also block saving. */
    f = fopen(path, "r+b");
    CHECK(f != NULL);
    if (f) { CHECK(fputc(0x22, f) == 0x22); CHECK(!fclose(f)); }
    CHECK(!scalpel_save(&sc) && sc.dirty && sc.nunsaved == 1 && sc.nundo == 2);
    CHECK(binary_load(&check, path));
    CHECK(check.len == sizeof bytes && check.data[0] == 0x22 && check.data[16384] == 0x42);
    binary_free(&check);
    f = fopen(path, "r+b");
    CHECK(f != NULL);
    if (f) {
        CHECK(fputc(0, f) == 0 && !fseek(f, 0, SEEK_END) && fputc(0x33, f) == 0x33);
        CHECK(!fclose(f));
    }
    CHECK(!scalpel_save(&sc) && sc.dirty && strstr(sc.status, "changed on disk"));
    CHECK(!scalpel_save_new(&sc, path) && sc.dirty);
    CHECK(binary_load(&check, path));
    CHECK(check.len == sizeof bytes + 1 && check.data[sizeof bytes] == 0x33 &&
          !memcmp(check.data, bytes, sizeof bytes));
    binary_free(&check);
    f = fopen(path, "wb");
    CHECK(f != NULL);
    if (f) { CHECK(fwrite(bytes, 1, 16, f) == 16); CHECK(!fclose(f)); }
    CHECK(!scalpel_save(&sc) && sc.dirty && sc.nundo == 2);
    memset(long_path, 'a', sizeof long_path - 1);
    long_path[sizeof long_path - 1] = '\0';
    CHECK(!scalpel_open_path(&sc, long_path) && !scalpel_save_new(&sc, long_path));
    CHECK(!strcmp(sc.bin.path, path) && sc.dirty && sc.nundo == 2);
    CHECK(scalpel_save_new(&sc, copy) && !sc.dirty && sc.nundo == 2);
    CHECK(!strcmp(sc.bin.path, copy) && !strcmp(sc.path_buf, copy));
    CHECK(binary_load(&check, copy));
    bytes[16384] = 0x11;
    CHECK(check.len == sizeof bytes && !memcmp(check.data, bytes, sizeof bytes));
    binary_free(&check);
    CHECK(binary_load(&check, path) && check.len == 16);
    binary_free(&check);
cleanup:
    scalpel_free(&sc);
    remove(path); remove(copy);
}

/* Bookmarks persist per file in a "<path>.scalpel.marks" sidecar
   (decimal offset, tab, note); the demo binary has no path and stays
   in-memory only. */
static void test_state_bookmark_persist(void) {
    ScalpelState sc;
    uint8_t *buf = NULL;
    size_t len = 0;
    const char *tmp = "tests/.tmp_marks.bin";
    const char *side = "tests/.tmp_marks.bin.scalpel.marks";
    FILE *f;
    memset(&sc, 0, sizeof sc);
    remove(tmp); remove(side);
    CHECK(binary_make_demo(&buf, &len));
    f = fopen(tmp, "wb");
    CHECK(f != NULL);
    if (f) { fwrite(buf, 1, len, f); fclose(f); }
    free(buf);
    scalpel_init(&sc, tmp);
    CHECK(sc.loaded && !sc.is_demo);
    CHECK(sc.nmarks == 0);
    scalpel_goto_off(&sc, 0x1000, false);
    scalpel_toggle_bookmark(&sc);
    CHECK(sc.nmarks == 1 && sc.marks[0].off == 0x1000);
    {
        char content[256];
        size_t got = 0;
        FILE *sf = fopen(side, "rb");
        CHECK(sf != NULL);
        if (sf) { got = fread(content, 1, sizeof content - 1, sf); fclose(sf); }
        content[got] = '\0';
        CHECK(got > 0 && strstr(content, "4096\t") != NULL);
    }
    scalpel_free(&sc);
    memset(&sc, 0, sizeof sc);
    scalpel_init(&sc, tmp); /* reloads the bookmark from the sidecar */
    CHECK(sc.nmarks == 1 && sc.marks[0].off == 0x1000);
    scalpel_goto_off(&sc, 0x1000, false);
    scalpel_toggle_bookmark(&sc); /* removal rewrites the sidecar empty */
    CHECK(sc.nmarks == 0);
    scalpel_free(&sc);
    /* malformed sidecar lines are skipped, never fatal */
    f = fopen(side, "wb");
    CHECK(f != NULL);
    if (f) { fputs("notanumber\n999999999\tfar away\n", f); fclose(f); }
    memset(&sc, 0, sizeof sc);
    scalpel_init(&sc, tmp);
    CHECK(sc.nmarks == 0);
    scalpel_free(&sc);
    remove(tmp); remove(side);
}

/* Patch undo: one frame per patch op (single byte or bulk patch);
   undoing an overwrite steps back to the intermediate patched byte,
   and a no-op patch records nothing. */
static void test_state_undo(void) {
    ScalpelState sc;
    uint8_t o0, o1, o2;
    memset(&sc, 0, sizeof sc);
    scalpel_init(&sc, NULL);
    CHECK(sc.loaded && sc.is_demo);
    scalpel_goto_off(&sc, 0x1000, false);
    o0 = sc.bin.data[0x1000]; o1 = sc.bin.data[0x1001]; o2 = sc.bin.data[0x1002];
    scalpel_patch_byte(&sc, 0x1000, (uint8_t)(o0 ^ 0xFF));
    scalpel_patch_byte(&sc, 0x1001, 0x41);
    CHECK(sc.npatch == 2);
    CHECK(scalpel_undo_patch(&sc));
    CHECK(sc.bin.data[0x1001] == o1 && !scalpel_is_patched(&sc, 0x1001) && sc.npatch == 1);
    CHECK(scalpel_undo_patch(&sc));
    CHECK(sc.bin.data[0x1000] == o0 && sc.npatch == 0 && !sc.dirty);
    CHECK(!scalpel_undo_patch(&sc)); /* empty stack */
    /* overwrite a patched byte twice: undo walks back through values */
    scalpel_patch_byte(&sc, 0x1000, 0xAA);
    scalpel_patch_byte(&sc, 0x1000, 0xBB);
    CHECK(scalpel_undo_patch(&sc));
    CHECK(sc.bin.data[0x1000] == 0xAA && scalpel_is_patched(&sc, 0x1000));
    CHECK(scalpel_undo_patch(&sc));
    CHECK(sc.bin.data[0x1000] == o0 && !scalpel_is_patched(&sc, 0x1000));
    /* bulk patch undoes as one step */
    {
        const uint8_t nb[3] = { 0x01, 0x02, 0x03 };
        CHECK(scalpel_patch_bytes(&sc, 0x1000, nb, 3) == 3);
        CHECK(scalpel_undo_patch(&sc));
        CHECK(sc.bin.data[0x1000] == o0 && sc.bin.data[0x1001] == o1 && sc.bin.data[0x1002] == o2);
        CHECK(sc.npatch == 0);
    }
    /* patching a byte to its current value records no frame */
    scalpel_patch_byte(&sc, 0x1000, sc.bin.data[0x1000]);
    CHECK(!scalpel_undo_patch(&sc));
    scalpel_free(&sc);
}

/* Recents persist across states via $SCALPEL_RECENTS_FILE (one path per
   line, most-recent-first), including MRU reordering on reopen. */
static void test_state_recents(void) {
    ScalpelState sc;
    uint8_t *buf = NULL;
    size_t len = 0;
    FILE *f;
    const char *rf = "tests/.tmp_recents.txt";
    const char *fa = "tests/.tmp_recents_a.bin";
    const char *fb = "tests/.tmp_recents_b.bin";
    remove(rf); remove(fa); remove(fb);
    CHECK(setenv("SCALPEL_RECENTS_FILE", rf, 1) == 0);
    CHECK(binary_make_demo(&buf, &len));
    f = fopen(fa, "wb"); CHECK(f != NULL);
    if (f) { fwrite(buf, 1, len, f); fclose(f); }
    f = fopen(fb, "wb"); CHECK(f != NULL);
    if (f) { fwrite(buf, 1, len, f); fclose(f); }
    free(buf);
    memset(&sc, 0, sizeof sc);
    scalpel_init(&sc, fa);
    CHECK(sc.loaded && sc.nrecents == 1 && !strcmp(sc.recents[0], fa));
    CHECK(scalpel_open_path(&sc, fb));
    CHECK(sc.nrecents == 2 && !strcmp(sc.recents[0], fb) && !strcmp(sc.recents[1], fa));
    scalpel_free(&sc);
    memset(&sc, 0, sizeof sc);
    scalpel_init(&sc, NULL); /* demo, but recents reload from the file */
    CHECK(sc.nrecents == 2 && !strcmp(sc.recents[0], fb) && !strcmp(sc.recents[1], fa));
    CHECK(scalpel_open_path(&sc, fa)); /* reopen: a moves back to front */
    CHECK(sc.nrecents == 2 && !strcmp(sc.recents[0], fa));
    scalpel_free(&sc);
    /* stale entries (missing file, non-regular path) prune on load,
       and the cleaned list is written back */
    f = fopen(rf, "a");
    CHECK(f != NULL);
    if (f) { fputs("tests/.tmp_does_not_exist_xyz.bin\ntests\n", f); fclose(f); }
    memset(&sc, 0, sizeof sc);
    scalpel_init(&sc, NULL);
    CHECK(sc.nrecents == 2 && !strcmp(sc.recents[0], fa) && !strcmp(sc.recents[1], fb));
    scalpel_free(&sc);
    {
        char content[1024];
        size_t got = 0;
        FILE *sf = fopen(rf, "rb");
        CHECK(sf != NULL);
        if (sf) { got = fread(content, 1, sizeof content - 1, sf); fclose(sf); }
        content[got] = '\0';
        CHECK(!strstr(content, "does_not_exist"));
    }
    f = fopen(rf, "w");
    CHECK(f != NULL);
    if (f) {
        int i;
        for (i = 0; i < 1023; i++) fputc('x', f);
        fprintf(f, "%s\n%s\n", fa, fb);
        fclose(f);
    }
    scalpel_init(&sc, NULL);
    CHECK(sc.nrecents == 1 && !strcmp(sc.recents[0], fb));
    scalpel_free(&sc);
    setenv("SCALPEL_RECENTS_FILE", "tests/.tmp_recents_suite.txt", 1); /* restore suite default */
    remove(rf); remove(fa); remove(fb);
}

/* Enter/follow: branch targets still follow, and data refs
   (lea [rip+...]) now follow to the referenced address too. */
static void test_state_follow(void) {
    ScalpelState sc;
    uint8_t raw[64];
    const char *tmp = "tests/.tmp_follow.bin";
    FILE *f;
    int zi;
    memset(raw, 0, sizeof raw);
    for (zi = 7; zi < 0x20; zi++) raw[zi] = 0x01;
    raw[0] = 0x48; raw[1] = 0x8D; raw[2] = 0x35; raw[3] = 0x19; /* lea rsi,[rip+0x19] -> 0x20 */
    raw[7] = 0xE8; raw[8] = 0; raw[9] = 0; raw[10] = 0; raw[11] = 0; /* call +0 -> 0x0C */
    memcpy(raw + 0x20, "FollowTarget", 12);
    remove(tmp);
    f = fopen(tmp, "wb");
    CHECK(f != NULL);
    if (f) { fwrite(raw, 1, sizeof raw, f); fclose(f); }
    memset(&sc, 0, sizeof sc);
    scalpel_init(&sc, tmp);
    CHECK(sc.loaded);
    scalpel_goto_off(&sc, 0, false);
    scalpel_follow(&sc);
    CHECK(sc.cursor == 0x20); /* data ref followed */
    scalpel_goto_off(&sc, 7, false);
    scalpel_follow(&sc);
    CHECK(sc.cursor == 0x0C); /* branch still followed */
    scalpel_goto_off(&sc, 0x20, false);
    scalpel_follow(&sc); /* arbitrary bytes here: must not crash */
    scalpel_free(&sc);
    remove(tmp);
}

static int is_func_off(const ScalpelState *sc, size_t off) {
    int i;
    for (i = 0; i < sc->nfuncs; i++) if (sc->funcs[i].off == off) return 1;
    return 0;
}

static void test_state_nav(void) {
    ScalpelState sc;
    size_t prev;
    int steps;
    memset(&sc, 0, sizeof sc);
    /* NULL / empty safety */
    CHECK(!scalpel_next_function(NULL, 1));
    CHECK(!scalpel_next_function(&sc, 1));
    CHECK(!scalpel_next_function(&sc, -1));
    scalpel_init(&sc, NULL);
    CHECK(sc.loaded && sc.nfuncs >= 2);
    /* forward walk: strictly increasing, always a function start */
    scalpel_goto_off(&sc, 0, false);
    prev = sc.cursor;
    steps = 0;
    CHECK(scalpel_next_function(&sc, 1));
    CHECK(sc.cursor > prev && is_func_off(&sc, sc.cursor));
    CHECK(sc.dis_top_off == sc.cursor);
    prev = sc.cursor;
    while (scalpel_next_function(&sc, 1)) {
        CHECK(sc.cursor > prev && is_func_off(&sc, sc.cursor));
        prev = sc.cursor;
        if (++steps > sc.nfuncs + 2) break; /* no infinite walk */
    }
    CHECK(steps <= sc.nfuncs);
    CHECK(!strcmp(sc.status, "no next function"));
    /* backward walk from the topmost landing: strictly decreasing */
    prev = sc.cursor;
    steps = 0;
    while (scalpel_next_function(&sc, -1)) {
        CHECK(sc.cursor < prev && is_func_off(&sc, sc.cursor));
        prev = sc.cursor;
        if (++steps > sc.nfuncs + 2) break;
    }
    CHECK(steps <= sc.nfuncs);
    CHECK(!strcmp(sc.status, "no previous function"));
    /* dir == 0 behaves as forward */
    scalpel_goto_off(&sc, 0, false);
    CHECK(scalpel_next_function(&sc, 0));
    CHECK(is_func_off(&sc, sc.cursor));
    /* reanalyze drops the CFG cache (stale graph after revert) */
    sc.cfg = malloc(16); sc.ncfg = 1; sc.cfg_addr = 0x401000; sc.cfg_size = 0x50;
    scalpel_reanalyze(&sc);
    CHECK(sc.cfg == NULL && sc.ncfg == 0 && sc.cfg_addr == 0 && sc.cfg_size == 0);
    /* opening clears the function filter and requests a graph refit */
    snprintf(sc.func_filter, sizeof sc.func_filter, "zzz-no-such-function");
    sc.graph_zoom = 1.0f;
    CHECK(scalpel_load_demo(&sc));
    CHECK(sc.func_filter[0] == '\0');
    CHECK(sc.graph_zoom < 0.0f);
    scalpel_free(&sc);
}

static void test_cfg(void) {
    /* 0:push rbp 1:mov rbp,rsp 4:test edi,edi 6:je +7 -> 15
       8:mov eax,1 13:jmp +5 -> 20   15:mov eax,2 20:pop rbp 21:ret */
    const uint8_t code[] = {
        0x55,
        0x48, 0x89, 0xE5,
        0x85, 0xFF,
        0x74, 0x07,
        0xB8, 0x01, 0x00, 0x00, 0x00,
        0xEB, 0x05,
        0xB8, 0x02, 0x00, 0x00, 0x00,
        0x5D,
        0xC3
    };
    BinaryFile b;
    CfgBlock *blks = NULL;
    int n;
    memset(&b, 0, sizeof b);
    CHECK(binary_parse(&b, code, sizeof code));
    CHECK(b.format == BIN_RAW);
    n = cfg_build(&b, 0, sizeof code, &blks);
    CHECK(n == 4);
    if (n == 4) {
        CHECK(blks[0].va == 0 && blks[0].term == TERM_JCC);
        CHECK(blks[0].succ1 == 2 && blks[0].edge1_kind == EDGE_BRANCH); /* je -> mov eax,2 */
        CHECK(blks[0].succ2 == 1);                                      /* fall -> mov eax,1 */
        CHECK(blks[1].va == 8 && blks[1].term == TERM_JMP && blks[1].succ1 == 3);
        CHECK(blks[2].va == 15 && blks[2].term == TERM_FALL && blks[2].succ1 == 3);
        CHECK(blks[3].va == 20 && blks[3].term == TERM_RET);
        CHECK(blks[3].succ1 == -1 && blks[3].succ2 == -1);
        CHECK(cfg_block_at(blks, n, 0) == 0);
        CHECK(cfg_block_at(blks, n, 9) == 1);
        CHECK(cfg_block_at(blks, n, 16) == 2);
        CHECK(cfg_block_at(blks, n, 21) == 3);
        CHECK(cfg_block_at(blks, n, 999) == -1);
    }
    free(blks);
    /* demo _start/helper are straight-line: one block each */
    {
        BinaryFile d = load_demo();
        CfgBlock *db = NULL;
        int dn = cfg_build(&d, 0x401000, 0x20, &db);
        CHECK(dn >= 1);
        if (dn >= 1) CHECK(db[0].term == TERM_RET);
        free(db);
        binary_free(&d);
    }
    binary_free(&b);
}

/* independent hash oracle (written from the algorithm, not the engine) */
static uint32_t test_ror13_over(const uint8_t *buf, size_t n) {
    uint32_t h = 0;
    size_t i;
    for (i = 0; i < n; i++) { h = (h >> 13) | (h << 19); h += buf[i]; }
    return h;
}

static void test_deobf(void) {
    /* --- stack string: mov byte [rsp+0..7], "P@ssw0rd" via C6 44 24 disp imm --- */
    {
        uint8_t code[64];
        const char *plain = "P@ssw0rd";
        int i;
        BinaryFile b;
        DeobfResults dr;
        int found = 0;
        memset(code, 0x90, sizeof code);
        for (i = 0; i < 8; i++) {
            code[i * 5 + 0] = 0xC6; code[i * 5 + 1] = 0x44; code[i * 5 + 2] = 0x24;
            code[i * 5 + 3] = (uint8_t)i; code[i * 5 + 4] = (uint8_t)plain[i];
        }
        code[40] = 0xC6; code[41] = 0x44; code[42] = 0x24; code[43] = 8; code[44] = 0;
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, code, sizeof code));
        memset(&dr, 0, sizeof dr);
        CHECK(deobf_analyze(&b, &dr));
        for (i = 0; i < dr.nstrs; i++)
            if (dr.strs[i].kind == DEOBF_STR_STACK && !strcmp(dr.strs[i].text, "P@ssw0rd")) found = 1;
        CHECK(found);
        deobf_free(&dr);
        binary_free(&b);
    }
    /* --- XOR stub: lea rsi,[rip+17]; mov ecx,8; mov al,0x5A; L:xor [rsi],al; inc rsi; dec ecx; jne L; ret; buf --- */
    {
        uint8_t code[64];
        const char *plain = "s3cr3t!";
        uint8_t key = 0x5A;
        int i;
        BinaryFile b;
        DeobfResults dr;
        int found = 0;
        memset(code, 0, sizeof code);
        code[0] = 0x48; code[1] = 0x8D; code[2] = 0x35; code[3] = 17; code[4] = 0; code[5] = 0; code[6] = 0;
        code[7] = 0xB9; code[8] = 8; code[9] = 0; code[10] = 0; code[11] = 0;
        code[12] = 0xB0; code[13] = key;
        code[14] = 0x30; code[15] = 0x06;                 /* L: xor [rsi], al */
        code[16] = 0x48; code[17] = 0xFF; code[18] = 0xC6; /* inc rsi */
        code[19] = 0xFF; code[20] = 0xC9;                 /* dec ecx */
        code[21] = 0x75; code[22] = 0xF7;                 /* jne -9 -> L */
        code[23] = 0xC3;
        for (i = 0; i < 8; i++) code[24 + i] = (uint8_t)(plain[i] ^ key);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, code, sizeof code));
        memset(&dr, 0, sizeof dr);
        CHECK(deobf_analyze(&b, &dr));
        for (i = 0; i < dr.nstrs; i++) {
            if (dr.strs[i].kind == DEOBF_STR_STUB && dr.strs[i].key == key &&
                !strcmp(dr.strs[i].text, "s3cr3t!")) found = 1;
        }
        CHECK(found);
        deobf_free(&dr);
        binary_free(&b);
    }
    /* --- XOR run: "HELLOWORLD" ^ 0x33 surrounded by zeros --- */
    {
        uint8_t buf[4096];
        const char *plain = "HELLOWORLD";
        int i, found = 0;
        BinaryFile b;
        DeobfResults dr;
        memset(buf, 0, sizeof buf);
        for (i = 0; i < 10; i++) buf[1024 + i] = (uint8_t)(plain[i] ^ 0x33);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, buf, sizeof buf));
        memset(&dr, 0, sizeof dr);
        CHECK(deobf_analyze(&b, &dr));
        for (i = 0; i < dr.nstrs; i++)
            if (dr.strs[i].off == 1024 && dr.strs[i].key == 0x33 &&
                !strcmp(dr.strs[i].text, "HELLOWORLD")) found = 1;
        CHECK(found);
        deobf_free(&dr);
        binary_free(&b);
    }
    /* --- ROR13 API hash resolution: mov edi, HASH; ror edi,0xD; add edi,eax; ret --- */
    {
        uint8_t namebuf[32];
        uint32_t hv;
        uint8_t code[24];
        BinaryFile b;
        DeobfResults dr;
        int found = 0, i;
        memcpy(namebuf, "ExitProcess", 12);
        hv = test_ror13_over(namebuf, 12); /* includes NUL */
        code[0] = 0xBF;
        code[1] = (uint8_t)hv; code[2] = (uint8_t)(hv >> 8); code[3] = (uint8_t)(hv >> 16); code[4] = (uint8_t)(hv >> 24);
        code[5] = 0xC1; code[6] = 0xCF; code[7] = 0x0D;   /* ror edi, 0xd */
        code[8] = 0x03; code[9] = 0xF8;                   /* add edi, eax */
        code[10] = 0xC3;
        memset(code + 11, 0x90, sizeof code - 11);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, code, sizeof code));
        memset(&dr, 0, sizeof dr);
        CHECK(deobf_analyze(&b, &dr));
        for (i = 0; i < dr.nhashes; i++)
            if (dr.hashes[i].algo == HASH_ROR13 && dr.hashes[i].hash == hv &&
                strstr(dr.hashes[i].resolved, "ExitProcess")) found = 1;
        CHECK(found);
        deobf_free(&dr);
        binary_free(&b);
    }
    /* --- expanded dictionary: injection/C2/token staples resolve --- */
    {
        static const char *const extra[] = {
            "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtWriteVirtualMemory",
            "CreateRemoteThread", "WriteProcessMemory", "VirtualAllocEx",
            "InternetReadFile", "CryptGenRandom", "RegQueryValueExA",
            "AdjustTokenPrivileges", "CoCreateInstance", "CreateEventA", NULL
        };
        int e, i;
        for (e = 0; extra[e]; e++) {
            uint8_t namebuf[64];
            uint32_t hv;
            uint8_t code[24];
            BinaryFile b;
            DeobfResults dr;
            int found = 0;
            size_t nl = strlen(extra[e]) + 1; /* includes NUL, like real ROR13 */
            memcpy(namebuf, extra[e], nl);
            hv = test_ror13_over(namebuf, nl);
            code[0] = 0xBF;
            code[1] = (uint8_t)hv; code[2] = (uint8_t)(hv >> 8); code[3] = (uint8_t)(hv >> 16); code[4] = (uint8_t)(hv >> 24);
            code[5] = 0xC1; code[6] = 0xCF; code[7] = 0x0D;
            code[8] = 0x03; code[9] = 0xF8;
            code[10] = 0xC3;
            memset(code + 11, 0x90, sizeof code - 11);
            memset(&b, 0, sizeof b);
            CHECK(binary_parse(&b, code, sizeof code));
            memset(&dr, 0, sizeof dr);
            CHECK(deobf_analyze(&b, &dr));
            for (i = 0; i < dr.nhashes; i++)
                if (dr.hashes[i].algo == HASH_ROR13 && dr.hashes[i].hash == hv &&
                    strstr(dr.hashes[i].resolved, extra[e])) found = 1;
            CHECK(found);
            deobf_free(&dr);
            binary_free(&b);
        }
        /* MODULE\0name variant resolves with the module prefix */
        {
            uint8_t namebuf[64];
            uint32_t hv;
            uint8_t code[24];
            BinaryFile b;
            DeobfResults dr;
            int found = 0, i;
            size_t p = 0;
            memcpy(namebuf + p, "NTDLL.DLL", 9); p += 9; namebuf[p++] = 0;
            memcpy(namebuf + p, "NtAllocateVirtualMemory", 23); p += 23; /* no trailing NUL */
            hv = test_ror13_over(namebuf, p);
            code[0] = 0xBF;
            code[1] = (uint8_t)hv; code[2] = (uint8_t)(hv >> 8); code[3] = (uint8_t)(hv >> 16); code[4] = (uint8_t)(hv >> 24);
            code[5] = 0xC1; code[6] = 0xCF; code[7] = 0x0D;
            code[8] = 0x03; code[9] = 0xF8;
            code[10] = 0xC3;
            memset(code + 11, 0x90, sizeof code - 11);
            memset(&b, 0, sizeof b);
            CHECK(binary_parse(&b, code, sizeof code));
            memset(&dr, 0, sizeof dr);
            CHECK(deobf_analyze(&b, &dr));
            for (i = 0; i < dr.nhashes; i++)
                if (dr.hashes[i].algo == HASH_ROR13 && dr.hashes[i].hash == hv &&
                    strstr(dr.hashes[i].resolved, "NTDLL.DLL!NtAllocateVirtualMemory")) found = 1;
            CHECK(found);
            deobf_free(&dr);
            binary_free(&b);
        }
    }
    /* --- junk + subst annotations --- */
    {
        const uint8_t code[] = {
            0x90, 0x90, 0x90, 0x90,       /* nop sled */
            0x89, 0xC0,                   /* mov eax, eax */
            0x31, 0xC0,                   /* xor eax, eax */
            0x50, 0x58,                   /* push rax; pop rax */
            0xB8, 0x00, 0x00, 0x00, 0x00, /* mov eax, 0 */
            0xC3
        };
        BinaryFile b;
        DeobfResults dr;
        int junk = 0, subst = 0, i;
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, code, sizeof code));
        memset(&dr, 0, sizeof dr);
        CHECK(deobf_analyze(&b, &dr));
        for (i = 0; i < dr.nannots; i++) {
            if (dr.annots[i].kind == ANN_JUNK) junk++;
            if (dr.annots[i].kind == ANN_SUBST) subst++;
        }
        CHECK(junk >= 3);
        CHECK(subst >= 2);
        deobf_free(&dr);
        binary_free(&b);
    }
    /* --- flattening recovery --- */
    {
        /* entry: mov [rbp-4],1; jmp disp          @0
           dead:  mov eax,9                        @44 (after B3 ret)
           B1: mov eax,1; mov [rbp-4],2; jmp disp  @9
           B2: mov eax,2; mov [rbp-4],3; jmp disp  @23
           B3: mov eax,3; pop rbp; ret             @37
           disp: cmp [rbp-4],1; je B1; cmp,2; je B2; cmp,3; je B3; pop; ret  @49 */
        uint8_t code[72];
        BinaryFile b;
        DeobfResults dr;
        int found = 0, i;
        memset(code, 0x90, sizeof code);
        /* entry @0 */
        code[0] = 0xC7; code[1] = 0x45; code[2] = 0xFC; code[3] = 1; code[4] = 0; code[5] = 0; code[6] = 0;
        code[7] = 0xEB; code[8] = 40;                    /* jmp -> 49 */
        /* B1 @9 */
        code[9] = 0xB8; code[10] = 1; code[11] = 0; code[12] = 0; code[13] = 0;
        code[14] = 0xC7; code[15] = 0x45; code[16] = 0xFC; code[17] = 2; code[18] = 0; code[19] = 0; code[20] = 0;
        code[21] = 0xEB; code[22] = 26;                 /* jmp -> 49 */
        /* B2 @23 */
        code[23] = 0xB8; code[24] = 2; code[25] = 0; code[26] = 0; code[27] = 0;
        code[28] = 0xC7; code[29] = 0x45; code[30] = 0xFC; code[31] = 3; code[32] = 0; code[33] = 0; code[34] = 0;
        code[35] = 0xEB; code[36] = 12;                 /* jmp -> 49 */
        /* B3 @37 */
        code[37] = 0xB8; code[38] = 3; code[39] = 0; code[40] = 0; code[41] = 0;
        code[42] = 0x5D; code[43] = 0xC3;
        /* dead @44 */
        code[44] = 0xB8; code[45] = 9; code[46] = 0; code[47] = 0; code[48] = 0;
        /* disp @49 */
        code[49] = 0x83; code[50] = 0x7D; code[51] = 0xFC; code[52] = 1;
        code[53] = 0x74; code[54] = 0xD2;               /* je 9 */
        code[55] = 0x83; code[56] = 0x7D; code[57] = 0xFC; code[58] = 2;
        code[59] = 0x74; code[60] = 0xDA;               /* je 23 */
        code[61] = 0x83; code[62] = 0x7D; code[63] = 0xFC; code[64] = 3;
        code[65] = 0x74; code[66] = 0xE2;               /* je 37 */
        code[67] = 0x5D; code[68] = 0xC3;
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, code, 69));
        memset(&dr, 0, sizeof dr);
        CHECK(deobf_analyze(&b, &dr));
        for (i = 0; i < dr.nflats; i++) {
            const FlattenInfo *f = &dr.flats[i];
            if (f->norder == 3 && f->order[0] == 9 && f->order[1] == 23 && f->order[2] == 37 &&
                f->order_state[0] == 1 && f->order_state[1] == 2 && f->order_state[2] == 3)
                found = 1;
            if (f->ndead >= 1) {
                int dj;
                for (dj = 0; dj < f->ndead; dj++)
                    if (f->dead[dj] == 44) found = 1;
            }
        }
        CHECK(found);
        deobf_free(&dr);
        binary_free(&b);
    }
    /* anti-debug literal + PEB bytes */
    {
        uint8_t buf[512];
        int i, adbg = 0;
        BinaryFile b;
        DeobfResults dr;
        static const uint8_t peb[] = { 0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00 };
        memset(buf, 0x90, sizeof buf);
        memcpy(buf + 100, "IsDebuggerPresent", 17);
        memcpy(buf + 200, peb, sizeof peb);
        buf[300] = 0xCD; buf[301] = 0x2D;
        buf[310] = 0x0F; buf[311] = 0x31; /* rdtsc */
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, buf, sizeof buf));
        memset(&dr, 0, sizeof dr);
        CHECK(deobf_analyze(&b, &dr));
        for (i = 0; i < dr.nannots; i++)
            if (dr.annots[i].kind == ANN_ANTIDEBUG) adbg++;
        CHECK(adbg >= 3);
        deobf_free(&dr);
        binary_free(&b);
    }
}

static void test_deobf_fixes(void) {
    /* --- int 0x2d is an anti-debug indicator (single-operand int) --- */
    {
        uint8_t buf[16];
        BinaryFile b;
        DeobfResults dr;
        int i, adbg = 0;
        memset(buf, 0x90, sizeof buf);
        buf[4] = 0xCD; buf[5] = 0x2D;
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, buf, sizeof buf));
        memset(&dr, 0, sizeof dr);
        CHECK(deobf_analyze(&b, &dr));
        for (i = 0; i < dr.nannots; i++)
            if (dr.annots[i].kind == ANN_ANTIDEBUG) adbg++;
        CHECK(adbg >= 1);
        deobf_free(&dr);
        binary_free(&b);
    }
    /* --- truncated stack-string pattern at EOF must not over-read --- */
    {
        uint8_t buf[64];
        BinaryFile b;
        DeobfResults dr;
        memset(buf, 0x90, sizeof buf);
        buf[60] = 0xC6; buf[61] = 0x44; buf[62] = 0x24; buf[63] = 0x10;
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, buf, sizeof buf));
        memset(&dr, 0, sizeof dr);
        CHECK(deobf_analyze(&b, &dr));
        deobf_free(&dr);
        binary_free(&b);
    }
    /* --- ARM stub pattern at offset 0 must not underflow the back-scan --- */
    {
        uint8_t code[32];
        BinaryFile b;
        DeobfResults dr;
        memset(code, 0, sizeof code);
        code[0] = 0x20; code[1] = 0x00; code[2] = 0x40; code[3] = 0x39;
        code[4] = 0x00; code[5] = 0x00; code[6] = 0x02; code[7] = 0x4A;
        code[8] = 0x20; code[9] = 0x14; code[10] = 0x00; code[11] = 0x38;
        code[12] = 0xA0; code[13] = 0xFF; code[14] = 0xFF; code[15] = 0x35;
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, code, sizeof code));
        b.arch = ARCH_ARM64;
        memset(&dr, 0, sizeof dr);
        CHECK(deobf_analyze(&b, &dr));
        deobf_free(&dr);
        binary_free(&b);
    }
    /* --- djb2 trigger needs an exact 0x21 multiplier, not a prefix --- */
    {
        uint8_t code[32];
        BinaryFile b;
        DeobfResults dr;
        int i, djb2 = 0;
        memset(code, 0x90, sizeof code);
        code[0] = 0xB8; code[1] = 0x78; code[2] = 0x56; code[3] = 0x34; code[4] = 0x12;
        code[5] = 0x69; code[6] = 0xC0; code[7] = 0x00; code[8] = 0x21; code[9] = 0x00; code[10] = 0x00;
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, code, sizeof code));
        memset(&dr, 0, sizeof dr);
        CHECK(deobf_analyze(&b, &dr));
        for (i = 0; i < dr.nhashes; i++)
            if (dr.hashes[i].algo == HASH_DJB2) djb2++;
        CHECK(djb2 == 0); /* 0x2100 is not the djb2 multiplier */
        deobf_free(&dr);
        binary_free(&b);
    }
    /* --- r8b key register resolves through mov r8b, imm --- */
    {
        uint8_t code[64];
        const char *plain = "s3cr3t!";
        uint8_t key = 0x5A;
        int i, found = 0;
        BinaryFile b;
        DeobfResults dr;
        memset(code, 0, sizeof code);
        code[0] = 0x41; code[1] = 0xB0; code[2] = key;                 /* mov r8b, key */
        code[3] = 0x48; code[4] = 0x8D; code[5] = 0x35; code[6] = 15;  /* lea rsi,[rip+15] */
        code[7] = 0; code[8] = 0; code[9] = 0;
        code[10] = 0xB9; code[11] = 8; code[12] = 0; code[13] = 0; code[14] = 0;
        code[15] = 0x44; code[16] = 0x30; code[17] = 0x06;             /* xor [rsi], r8b */
        code[18] = 0x48; code[19] = 0xFF; code[20] = 0xC6;             /* inc rsi */
        code[21] = 0xFF; code[22] = 0xC9;                             /* dec ecx */
        code[23] = 0x75; code[24] = 0xF6;                             /* jne -10 -> 15 */
        for (i = 0; i < 8; i++) code[25 + i] = (uint8_t)(plain[i] ^ key);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, code, sizeof code));
        memset(&dr, 0, sizeof dr);
        CHECK(deobf_analyze(&b, &dr));
        for (i = 0; i < dr.nstrs; i++)
            if (dr.strs[i].kind == DEOBF_STR_STUB && dr.strs[i].key == key &&
                !strcmp(dr.strs[i].text, "s3cr3t!")) found = 1;
        CHECK(found);
        deobf_free(&dr);
        binary_free(&b);
    }
    /* --- PEB rcx form + 32-bit form --- */
    {
        uint8_t buf[64];
        BinaryFile b;
        DeobfResults dr;
        int i, peb = 0;
        memset(buf, 0x90, sizeof buf);
        buf[0] = 0x65; buf[1] = 0x48; buf[2] = 0x8B; buf[3] = 0x0C; buf[4] = 0x25;
        buf[5] = 0x60; buf[6] = 0; buf[7] = 0; buf[8] = 0;
        buf[16] = 0x64; buf[17] = 0xA1; buf[18] = 0x30; buf[19] = 0; buf[20] = 0; buf[21] = 0;
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, buf, sizeof buf));
        memset(&dr, 0, sizeof dr);
        CHECK(deobf_analyze(&b, &dr));
        for (i = 0; i < dr.nannots; i++)
            if (dr.annots[i].kind == ANN_ANTIDEBUG && strstr(dr.annots[i].note, "PEB")) peb++;
        CHECK(peb == 2);
        deobf_free(&dr);
        binary_free(&b);
    }
    /* --- goto is decimal-or-0x, never octal --- */
    {
        ScalpelState sc;
        scalpel_init(&sc, NULL);
        CHECK(scalpel_goto_text(&sc, "0100"));
        CHECK(sc.cursor == 100);
        CHECK(scalpel_goto_text(&sc, "0x100"));
        CHECK(sc.cursor == 0x100);
        scalpel_free(&sc);
    }
    /* --- non-allocated sections do not shadow the NULL page --- */
    {
        uint8_t *buf;
        size_t len, off = 0;
        BinaryFile b;
        CHECK(binary_make_demo(&buf, &len));
        CHECK(binary_parse(&b, buf, len));
        CHECK(!binary_va_to_off(&b, 100, &off)); /* symtab is file-only */
        CHECK(binary_section_at_va(&b, 100) == NULL);
        CHECK(binary_va_to_off(&b, 0x401000, &off) && off == 0x1000);
        binary_free(&b);
    }
    /* --- patch_bytes clamps without wrapping --- */
    {
        ScalpelState sc;
        uint8_t data[4] = { 1, 2, 3, 4 };
        int patched;
        scalpel_init(&sc, NULL);
        patched = scalpel_patch_bytes(&sc, sc.bin.len - 1, data, (size_t)-1);
        CHECK(patched <= 1);
        CHECK(sc.bin.data[sc.bin.len - 1] == 1 || patched == 0);
        scalpel_free(&sc);
    }
}

/* --- robustness pass: UB, wraps, extended ELF, KMP search, reverse find --- */
static void test_robustness_pass(void) {
    /* ARM64 MOVZ X0, #0x8000, LSL #48 -> INT64_MIN immediate formatting
       (regression: signed negation of INT64_MIN is UB) */
    {
        uint32_t w = (1u << 31) | (2u << 29) | (0x25u << 23) | (3u << 21) | (0x8000u << 5);
        uint8_t bytes[4];
        Insn ins;
        int i;
        for (i = 0; i < 4; i++) bytes[i] = (uint8_t)(w >> (8 * i));
        CHECK(disasm_at_arch(bytes, 4, 0, 0x1000, ARCH_ARM64, &ins) == 4);
        CHECK(strstr(ins.operands, "#-0x8000000000000000") != NULL);
    }
    /* ELF extended section numbering: e_shnum=0 -> sh_size of section 0,
       e_shstrndx=SHN_XINDEX -> sh_link of section 0 */
    {
        uint8_t *buf = NULL;
        size_t len = 0;
        uint64_t shoff = 0;
        int i;
        BinaryFile b;
        CHECK(binary_make_demo(&buf, &len));
        for (i = 0; i < 8; i++) shoff |= (uint64_t)buf[40 + i] << (8 * i);
        put16le(buf, 60, 0);
        put16le(buf, 62, 0xFFFF);
        put64le(buf, (size_t)shoff + 32, 7);
        put32le(buf, (size_t)shoff + 40, 6);
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, buf, len));
        CHECK(b.nsec == 6);
        CHECK(find_sec(&b, ".text") != NULL);
        CHECK(find_sym(&b, "_start") != NULL);
        binary_free(&b);
        free(buf);
    }
    /* VA span tests must not wrap past 2^64 */
    {
        BinaryFile b;
        size_t off = 0;
        memset(&b, 0, sizeof b);
        b.data = (uint8_t *)calloc(1, 64);
        b.len = 64;
        b.secs = (BinSection *)calloc(1, sizeof(BinSection));
        b.nsec = b.sec_cap = 1;
        b.secs[0].vaddr = UINT64_MAX - 15;
        b.secs[0].file_off = 0;
        b.secs[0].file_size = 64;
        b.secs[0].mem_size = 64;
        b.secs[0].flags = BIN_SEC_READ | BIN_SEC_ALLOC;
        b.syms = (BinSymbol *)calloc(1, sizeof(BinSymbol));
        b.nsym = b.sym_cap = 1;
        b.syms[0].addr = UINT64_MAX - 15;
        b.syms[0].size = 64;
        b.syms[0].defined = true;
        CHECK(!binary_va_to_off(&b, 0x10, &off)); /* wrapped match would succeed */
        CHECK(binary_va_to_off(&b, UINT64_MAX - 10, &off) && off == 5);
        CHECK(binary_symbol_at(&b, 0x10) == NULL);
        CHECK(binary_symbol_at(&b, UINT64_MAX - 10) == &b.syms[0]);
        binary_free(&b);
    }
    /* KMP search: overlapping, wrap, before, guards */
    {
        static const char text[] = "aaaaabaaaaacaaaaa";
        BinaryFile b;
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, (const uint8_t *)text, sizeof text - 1));
        CHECK(analysis_find_text(&b, "aaab", 0, false) == 2);
        CHECK(analysis_find_text(&b, "aaab", 3, true) == 2); /* wrap */
        CHECK(analysis_find_text(&b, "aaab", 3, false) == SIZE_MAX);
        CHECK(analysis_find_bytes_before(&b, (const uint8_t *)"aaaa", 4, 6) == 1);
        CHECK(analysis_find_bytes_before(&b, (const uint8_t *)"aaaa", 4, 0) == SIZE_MAX);
        CHECK(analysis_find_bytes_before(&b, (const uint8_t *)"aaaa", 4, sizeof text - 1) == 13);
        CHECK(analysis_find_bytes(&b, NULL, 4, 0, true) == SIZE_MAX);
        CHECK(analysis_find_bytes(&b, (const uint8_t *)"aaaa", 0, 0, true) == SIZE_MAX);
        CHECK(analysis_find_bytes(&b, (const uint8_t *)text, sizeof text + 4, 0, true) == SIZE_MAX);
        binary_free(&b);
    }
    /* KMP vs brute force on the demo image */
    {
        BinaryFile b = load_demo();
        static const char *const pats[] = { "SCALPEL", "ELF", "helper", "zzz-no-such" };
        size_t pi2;
        for (pi2 = 0; pi2 < sizeof pats / sizeof pats[0]; pi2++) {
            size_t plen = strlen(pats[pi2]), i, want = SIZE_MAX, got;
            for (i = 0; i + plen <= b.len; i++)
                if (!memcmp(b.data + i, pats[pi2], plen)) { want = i; break; }
            got = analysis_find_text(&b, pats[pi2], 0, false);
            CHECK(got == want);
        }
        binary_free(&b);
    }
    /* Mach-O: absurd cmdsize / ncmds must terminate at the buffer end */
    {
        uint8_t m[104];
        BinaryFile b;
        memset(m, 0, sizeof m);
        put32le(m, 0, 0xFEEDFACFu); put32le(m, 4, 0x0100000Cu);
        put32le(m, 16, 0xFFFFFFFFu); /* ncmds */
        put32le(m, 32, 0x19); put32le(m, 36, 0xFFFFFFF0u); /* cmdsize */
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, m, sizeof m));
        CHECK(b.format == BIN_MACHO64);
        binary_free(&b);
    }
    /* reverse find via state: previous match, then wrap to last */
    {
        ScalpelState sc;
        scalpel_init(&sc, NULL);
        strcpy(sc.find_buf, "SCALPEL");
        sc.find_mode = 0;
        scalpel_goto_off(&sc, 0x1200, false);
        scalpel_find_next(&sc, true);
        CHECK(sc.cursor == 0x100);
        CHECK(sc.sel_start == 0x100 && sc.sel_end == 0x107);
        scalpel_find_next(&sc, true);
        CHECK(sc.cursor == 0x1200); /* wrapped to last occurrence */
        scalpel_find_next(&sc, false);
        CHECK(sc.cursor == 0x100); /* forward wraps too */
        scalpel_free(&sc);
    }
    /* parse -> free -> parse reuse cycle */
    {
        BinaryFile b;
        uint8_t *buf = NULL;
        size_t len = 0;
        CHECK(binary_make_demo(&buf, &len));
        memset(&b, 0, sizeof b);
        CHECK(binary_parse(&b, buf, len));
        binary_free(&b);
        CHECK(binary_parse(&b, buf, len));
        CHECK(b.format == BIN_ELF64 && b.nsec == 6);
        binary_free(&b);
        free(buf);
    }
}

/* --- JSON parser + builder tests --- */
static void test_json_engine(void) {
    char err[128];
    /* Round-trip object with escapes, unicode, numbers, arrays, bool, null */
    {
        static const char src[] =
            "{\"name\":\"scalpel\\n\\\"v2\\\"\",\"hex\":\"0x401000\",\"n\":-42,"
            "\"f\":3.5e1,\"ok\":true,\"no\":false,\"nil\":null,\"u\":\"\\u0041\\uD83D\\uDE00\","
            "\"arr\":[1,2,\"three\"]}";
        JsonVal *v = json_parse(src, sizeof src - 1, err, sizeof err);
        uint64_t va = 0;
        const JsonVal *arr;
        CHECK(v != NULL && v->type == JSON_OBJ);
        CHECK(!strcmp(json_get_str(v, "name", ""), "scalpel\n\"v2\""));
        CHECK(json_get_addr(v, "hex", &va) && va == 0x401000ULL);
        CHECK(json_get_i64(v, "n", 0) == -42);
        CHECK(json_get_num(v, "f", 0.0) == 35.0);
        CHECK(json_get_bool(v, "ok", false) == true);
        CHECK(json_get_bool(v, "no", true) == false);
        CHECK(json_obj_get(v, "nil") && json_obj_get(v, "nil")->type == JSON_NULL);
        CHECK(json_get_str(v, "u", "")[0] == 'A');
        arr = json_obj_get(v, "arr");
        CHECK(arr && arr->type == JSON_ARR && arr->u.arr.count == 3);
        json_free(v);
    }
    /* Hostile & invalid inputs: depth overflow, truncation, trailing junk */
    {
        char deep[200];
        int i;
        for (i = 0; i < 80; i++) deep[i] = '[';
        for (i = 0; i < 80; i++) deep[80 + i] = ']';
        deep[160] = '\0';
        CHECK(json_parse(deep, 160, err, sizeof err) == NULL);
        CHECK(json_parse("", 0, err, sizeof err) == NULL);
        CHECK(json_parse("{", 1, err, sizeof err) == NULL);
        CHECK(json_parse("{\"a\":1} trailing", 16, err, sizeof err) == NULL);
        CHECK(json_parse("\"bad\x01ctrl\"", 10, err, sizeof err) == NULL);
    }
    /* Builder -> Parser round-trip */
    {
        JsonBuf jb;
        JsonVal *v;
        uint64_t va = 0;
        jb_init(&jb);
        jb_obj_open(&jb);
        jb_kv_str(&jb, "msg", "line1\nline2\t\"q\"\\b");
        jb_kv_hex64(&jb, "va", 0xdeadbeefULL);
        jb_kv_i64(&jb, "cnt", 7);
        jb_kv_bool(&jb, "flag", true);
        jb_key(&jb, "items"); jb_arr_open(&jb); jb_i64(&jb, 10); jb_str(&jb, "ok"); jb_arr_close(&jb);
        jb_obj_close(&jb);
        CHECK(!jb.oom);
        v = json_parse(jb_str_data(&jb), jb.len, err, sizeof err);
        CHECK(v != NULL);
        CHECK(!strcmp(json_get_str(v, "msg", ""), "line1\nline2\t\"q\"\\b"));
        CHECK(json_get_addr(v, "va", &va) && va == 0xdeadbeefULL);
        CHECK(json_get_i64(v, "cnt", 0) == 7);
        CHECK(json_get_bool(v, "flag", false) == true);
        json_free(v);
        jb_free(&jb);
    }
}

/* --- Directed xrefs, masked hex search, hash resolution, intel & pseudocode --- */
static void test_intel_and_xrefs(void) {
    ScalpelState sc;
    IntelCtx ic;
    BinaryTriage tr;
    FuncIntel fi;
    CallGraphEdge cge[32];
    XrefEdge xe[32];
    uint8_t pat[16], mask[16];
    char code[16384];
    char resolved[96];
    int algo = -1, n;

    scalpel_init(&sc, NULL);
    CHECK(sc.loaded && sc.nxref_edges > 0);

    /* Directed xref edges on demo binary */
    CHECK(sc.nfuncs >= 2);
    n = analysis_xrefs_from(sc.xref_edges, sc.nxref_edges, sc.funcs[0].addr,
                            sc.funcs[0].size ? sc.funcs[0].size : 0x400, xe, 32);
    CHECK(n > 0);

    /* Masked hex wildcard search (including nibble wildcards) */
    CHECK(analysis_parse_masked_hex("7f 45 ?? 46", pat, mask, 16) == 4);
    CHECK(mask[0] == 0xFF && mask[2] == 0x00 && pat[1] == 0x45);
    CHECK(analysis_find_masked(&sc.bin, pat, mask, 4, 0, false) == 0);
    CHECK(analysis_parse_masked_hex("7? ?5 4c 4?", pat, mask, 16) == 4);
    CHECK(analysis_find_masked(&sc.bin, pat, mask, 4, 0, false) == 0);
    CHECK(analysis_find_masked_before(&sc.bin, pat, mask, 4, 16) == 0);

    /* API hash reverse lookup across all 4 hash families */
    CHECK(deobf_resolve_hash(deobf_hash_ror13("VirtualAlloc"), -1, &algo, resolved, sizeof resolved));
    CHECK(algo == HASH_ROR13 && !strcmp(resolved, "VirtualAlloc"));
    CHECK(deobf_resolve_hash(deobf_hash_crc32("IsDebuggerPresent"), HASH_CRC32, &algo, resolved, sizeof resolved));
    CHECK(algo == HASH_CRC32 && !strcmp(resolved, "IsDebuggerPresent"));
    CHECK(deobf_resolve_hash(deobf_hash_djb2("LoadLibraryA"), -1, &algo, resolved, sizeof resolved));
    CHECK(!strcmp(resolved, "LoadLibraryA"));
    CHECK(deobf_resolve_hash(deobf_hash_fnv1a("CreateProcessA"), -1, &algo, resolved, sizeof resolved));
    CHECK(!strcmp(resolved, "CreateProcessA"));

    /* Collaborative rename + prototype + comment reflected in pseudocode */
    scalpel_rename(&sc, sc.funcs[0].addr, "entry_dispatcher", "tester");
    scalpel_set_proto(&sc, sc.funcs[0].addr, "int entry_dispatcher(int argc, char **argv)", "tester");
    scalpel_set_comment(&sc, sc.funcs[0].addr, "main entry checked", "tester");
    CHECK(!strcmp(sc.funcs[0].name, "entry_dispatcher"));

    scalpel_intel_ctx(&sc, &ic);
    CHECK(intel_analyze_func(&ic, &sc.funcs[0], &fi));
    CHECK(!strcmp(fi.name, "entry_dispatcher"));
    CHECK(fi.nblocks >= 1 && fi.complexity >= 1);
    CHECK(intel_decompile_func(&ic, &sc.funcs[0], code, sizeof code) > 0);
    CHECK(strstr(code, "int entry_dispatcher(int argc, char **argv)") != NULL);
    CHECK(strstr(code, "main entry checked") != NULL);

    /* Binary triage + call graph */
    CHECK(intel_triage(&ic, &tr));
    CHECK(tr.total_funcs == sc.nfuncs && tr.ntop_targets > 0);
    CHECK(tr.overall_risk >= 0 && tr.overall_risk <= 100 && tr.verdict[0] != '\0');
    n = intel_call_graph(&ic, sc.funcs[0].addr, 2, true, cge, 32);
    CHECK(n >= 0);

    /* Synthetic ARM64 function pseudocode lifting test */
    {
        BinaryFile ab;
        BinFunction afn;
        IntelCtx aic;
        uint8_t a64[20];
        /* stp x29, x30, [sp, #-16]! ; movz x0, #0x2a ; add x0, x0, #1 ; cbz x0, +4 ; ret */
        put32le(a64, 0,  0xA9BF7BFDu);
        put32le(a64, 4,  0xD2800540u);
        put32le(a64, 8,  0x91000400u);
        put32le(a64, 12, 0xB4000020u);
        put32le(a64, 16, 0xD65F03C0u);
        memset(&ab, 0, sizeof ab);
        ab.data = a64; ab.len = sizeof a64;
        ab.arch = ARCH_ARM64; ab.is64 = true; ab.little_endian = true;
        ab.secs = (BinSection *)calloc(1, sizeof(BinSection));
        ab.nsec = ab.sec_cap = 1;
        strcpy(ab.secs[0].name, ".text");
        ab.secs[0].vaddr = 0x1000; ab.secs[0].file_off = 0;
        ab.secs[0].file_size = sizeof a64; ab.secs[0].mem_size = sizeof a64;
        ab.secs[0].flags = BIN_SEC_READ | BIN_SEC_EXEC | BIN_SEC_ALLOC;
        memset(&afn, 0, sizeof afn);
        afn.addr = 0x1000; afn.off = 0; afn.size = sizeof a64;
        strcpy(afn.name, "arm64_check");
        memset(&aic, 0, sizeof aic);
        aic.bin = &ab; aic.funcs = &afn; aic.nfuncs = 1;
        CHECK(intel_decompile_func(&aic, &afn, code, sizeof code) > 0);
        CHECK(strstr(code, "arm64_check") != NULL);
        CHECK(strstr(code, "return x0;") != NULL);
        CHECK(strstr(code, "if (x0 == 0)") != NULL);
        free(ab.secs);
    }
    scalpel_free(&sc);
}

/* --- Chronicle proprietary spacetime VCS tests (SHA-256, DAG, time-travel, 3-way merge, bundles) --- */
static void test_chronicle_spacetime_vcs(void) {
    char sha[65], err[128], c1[65], c2[65], c3[65];
    ScalpelState sc;
    uint8_t orig0, orig1;
    ChronMergeResult mr;
    ChronDiffSummary ds;

    /* FIPS 180-4 SHA-256 known-answer vectors */
    chron_sha256_hex("", 0, sha);
    CHECK(!strcmp(sha, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    chron_sha256_hex("abc", 3, sha);
    CHECK(!strcmp(sha, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));

    scalpel_init(&sc, NULL);
    CHECK(sc.collab.chron.ncommits == 1); /* genesis commit seeded */
    CHECK(!strcmp(sc.collab.chron.head_branch, "main"));
    orig0 = sc.bin.data[0x1000];
    orig1 = sc.bin.data[0x1001];

    /* Agent A forks timeline 'agent/deobf', patches 0x1000, renames, adds finding, commits */
    CHECK(chron_create_branch(&sc.collab.chron, "agent/deobf", "main", "agent-a", "deobf work", err, sizeof err));
    CHECK(scalpel_chronicle_checkout(&sc, "agent/deobf", err, sizeof err));
    scalpel_patch_byte(&sc, 0x1000, (uint8_t)(orig0 ^ 0xFF));
    scalpel_rename(&sc, sc.funcs[0].addr, "deobf_entry", "agent-a");
    collab_finding_add(&sc.collab, sc.funcs[0].addr, 16, "obfuscation", 3, 85,
                       "XOR loop found", "Single-byte XOR stub", "agent-a");
    CHECK(scalpel_chronicle_commit(&sc, "agent-a", "deobf", "patch 0x1000 & rename entry", c1));
    CHECK(c1[0] != '\0');

    /* Time-travel checkout back to 'main': patch & rename MUST rewind completely! */
    CHECK(scalpel_chronicle_checkout(&sc, "main", err, sizeof err));
    CHECK(sc.bin.data[0x1000] == orig0);
    CHECK(sc.npatch == 0);
    CHECK(collab_get_rename(&sc.collab, sc.funcs[0].addr) == NULL);
    CHECK(sc.collab.nfindings == 0);

    /* Agent B forks 'agent/vuln' from 'main', patches DIFFERENT offset 0x1001, renames func[1], adds finding */
    CHECK(chron_create_branch(&sc.collab.chron, "agent/vuln", "main", "agent-b", "vuln audit", err, sizeof err));
    CHECK(scalpel_chronicle_checkout(&sc, "agent/vuln", err, sizeof err));
    scalpel_patch_byte(&sc, 0x1001, (uint8_t)(orig1 ^ 0x55));
    if (sc.nfuncs >= 2) scalpel_rename(&sc, sc.funcs[1].addr, "parse_packet", "agent-b");
    collab_finding_add(&sc.collab, sc.funcs[0].addr + 4, 8, "vuln", 4, 90,
                       "Bounds check missing", "Unchecked length copy", "agent-b");
    CHECK(scalpel_chronicle_commit(&sc, "agent-b", "vuln", "audit func1 & mark vuln", c2));

    /* Fast-forward main to agent/deobf, then true 3-way semantic merge of agent/vuln! */
    CHECK(scalpel_chronicle_checkout(&sc, "main", err, sizeof err));
    CHECK(scalpel_chronicle_merge(&sc, "agent/deobf", "coord", "coordinator", CHRON_MERGE_STRICT, "", &mr));
    CHECK(mr.ok && mr.fast_forward);
    CHECK(sc.bin.data[0x1000] == (uint8_t)(orig0 ^ 0xFF));

    CHECK(scalpel_chronicle_merge(&sc, "agent/vuln", "coord", "coordinator", CHRON_MERGE_STRICT, "merge vuln into main", &mr));
    CHECK(mr.ok && !mr.fast_forward && mr.nconflicts == 0);
    /* BOTH patches, BOTH renames, AND BOTH findings (auto re-ID'd!) exist simultaneously! */
    CHECK(sc.bin.data[0x1000] == (uint8_t)(orig0 ^ 0xFF));
    CHECK(sc.bin.data[0x1001] == (uint8_t)(orig1 ^ 0x55));
    CHECK(!strcmp(collab_get_rename(&sc.collab, sc.funcs[0].addr), "deobf_entry"));
    if (sc.nfuncs >= 2) CHECK(!strcmp(collab_get_rename(&sc.collab, sc.funcs[1].addr), "parse_packet"));
    CHECK(sc.collab.nfindings == 2);

    /* Semantic conflict test: conflicting patch at 0x1000 on branch exp/conflict */
    CHECK(chron_create_branch(&sc.collab.chron, "exp/conflict", c1, "agent-c", "", err, sizeof err));
    CHECK(scalpel_chronicle_checkout(&sc, "exp/conflict", err, sizeof err));
    scalpel_patch_byte(&sc, 0x1000, 0xCC);
    CHECK(scalpel_chronicle_commit(&sc, "agent-c", "reverser", "int3 breakpoint at 0x1000", c3));
    CHECK(scalpel_chronicle_checkout(&sc, "main", err, sizeof err));
    scalpel_patch_byte(&sc, 0x1000, 0x90);
    CHECK(scalpel_chronicle_commit(&sc, "human", "analyst", "nop at 0x1000", NULL));

    /* Strict merge MUST detect CONFLICT_PATCH and refuse */
    CHECK(!scalpel_chronicle_merge(&sc, "exp/conflict", "coord", "coordinator", CHRON_MERGE_STRICT, "", &mr));
    CHECK(!mr.ok && mr.nconflicts == 1 && mr.conflicts[0].kind == CONFLICT_PATCH && mr.conflicts[0].loc == 0x1000);
    /* Strategy=theirs resolves cleanly to 0xCC */
    CHECK(scalpel_chronicle_merge(&sc, "exp/conflict", "coord", "coordinator", CHRON_MERGE_THEIRS, "", &mr));
    CHECK(mr.ok && sc.bin.data[0x1000] == 0xCC);

    /* Milestone tag + diff + causal log */
    CHECK(chron_create_tag(&sc.collab.chron, "v1-merged", "HEAD", "coord", "verified merge", err, sizeof err));
    CHECK(chron_resolve_ref(&sc.collab.chron, "v1-merged") >= 0);
    {
        int idxs[32], nlog = chron_log(&sc.collab.chron, "HEAD", idxs, 32);
        CHECK(nlog >= 4);
        chron_diff_snapshots(&sc.collab.chron.commits[idxs[nlog - 1]].snap,
                             &sc.collab.chron.commits[idxs[0]].snap, &ds, NULL);
        CHECK(ds.total_changes > 0);
    }

    /* Cross-space Chronicle Bundle Export + Import + Binary SHA-256 verification */
    {
        JsonBuf jb;
        JsonVal *bv;
        ChronRepo remote_ok, remote_bad;
        ChronSyncStats st;
        const char *bpath = "tests/.tmp_test.chron";
        jb_init(&jb);
        chron_export_bundle_json(&sc.collab.chron, &jb);
        bv = json_parse(jb_str_data(&jb), jb.len, err, sizeof err);
        CHECK(bv != NULL);

        /* Matching binary accepts all commits & branches */
        chron_repo_init(&remote_ok, sc.bin.data, sc.bin.len, "demo");
        /* NOTE: remote_ok has patched sc.bin.data so SHA differs unless initialized with matching SHA!
           Test mismatch rejection first, then exact SHA match! */
        CHECK(!chron_import_bundle_json(&remote_ok, bv, "alpha", false, &st));
        CHECK(st.binary_mismatch == true);

        /* Exact binary SHA match succeeds & is idempotent */
        snprintf(remote_ok.binary_sha256, sizeof remote_ok.binary_sha256, "%s", sc.collab.chron.binary_sha256);
        CHECK(chron_import_bundle_json(&remote_ok, bv, "alpha", false, &st));
        CHECK(st.commits_imported == sc.collab.chron.ncommits && st.tags_imported == 1);
        /* Re-importing same bundle deduplicates 100% of commits */
        CHECK(chron_import_bundle_json(&remote_ok, bv, "alpha", false, &st));
        CHECK(st.commits_imported == 0 && st.commits_duplicate == sc.collab.chron.ncommits);

        /* Disk bundle save/load round-trip */
        CHECK(chron_save_file(&sc.collab.chron, bpath));
        chron_repo_init(&remote_bad, NULL, 0, "empty");
        CHECK(chron_load_file(&remote_bad, bpath));
        CHECK(remote_bad.ncommits == sc.collab.chron.ncommits);
        remove(bpath);

        chron_repo_free(&remote_ok);
        chron_repo_free(&remote_bad);
        json_free(bv);
        jb_free(&jb);
    }
    scalpel_free(&sc);
}

/* --- Full MCP JSON-RPC 2.0 + Multi-Agent Swarm + Session Sync tests --- */
static JsonVal *mcp_call_ok(ScalpelState *sc, const char *req_json) {
    JsonBuf resp;
    JsonVal *v;
    jb_init(&resp);
    CHECK(mcp_handle_json(sc, req_json, strlen(req_json), &resp));
    v = json_parse(jb_str_data(&resp), resp.len, NULL, 0);
    jb_free(&resp);
    CHECK(v != NULL && json_obj_get(v, "error") == NULL);
    return v;
}

static void test_multi_agent_and_mcp(void) {
    ScalpelState sc, sc2;
    JsonBuf resp;
    JsonVal *v;
    const char *sess_path = "tests/.tmp_multi_agent.session.json";
    remove(sess_path);

    scalpel_init(&sc, NULL);
    scalpel_set_session(&sc, sess_path);

    /* 1. Protocol lifecycle: initialize, notification (no reply!), ping, tools/list, resources, prompts */
    v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-03-26\"}}");
    CHECK(!strcmp(json_get_str(json_obj_get(json_obj_get(v, "result"), "serverInfo"), "name", ""), "scalpel"));
    json_free(v);

    jb_init(&resp);
    {
        static const char notif[] = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}";
        CHECK(!mcp_handle_json(&sc, notif, sizeof notif - 1, &resp));
    }
    jb_free(&resp);

    v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}");
    {
        const JsonVal *tools = json_obj_get(json_obj_get(v, "result"), "tools");
        CHECK(tools && tools->type == JSON_ARR && tools->u.arr.count >= 45);
    }
    json_free(v);

    v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"resources/read\",\"params\":{\"uri\":\"scalpel://binary/triage\"}}");
    CHECK(json_obj_get(json_obj_get(v, "result"), "contents") != NULL);
    json_free(v);

    v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"prompts/get\",\"params\":{\"name\":\"multi-agent-coordinate\"}}");
    CHECK(json_obj_get(json_obj_get(v, "result"), "messages") != NULL);
    json_free(v);

    /* 2. Multi-agent workflow: register 3 agents, auto-plan, claim + lock conflict, review, Chronicle commit */
    v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/call\",\"params\":{\"name\":\"agent_register\",\"arguments\":{\"agent_id\":\"coord-1\",\"name\":\"Coordinator\",\"role\":\"coordinator\"}}}");
    json_free(v);
    v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"tools/call\",\"params\":{\"name\":\"agent_register\",\"arguments\":{\"agent_id\":\"deobf-1\",\"name\":\"DeobfBot\",\"role\":\"deobf\"}}}");
    json_free(v);
    v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"tools/call\",\"params\":{\"name\":\"agent_register\",\"arguments\":{\"agent_id\":\"verify-1\",\"name\":\"Verifier\",\"role\":\"verifier\"}}}");
    json_free(v);
    CHECK(sc.collab.nagents == 3);

    v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":13,\"method\":\"tools/call\",\"params\":{\"name\":\"task_auto_plan\",\"arguments\":{\"author\":\"coord-1\"}}}");
    json_free(v);
    CHECK(sc.collab.ntasks >= 1);

    /* Acquire region lock for deobf-1 at entry VA; verify verify-1 cannot patch inside locked range! */
    {
        char req[512];
        snprintf(req, sizeof req,
                 "{\"jsonrpc\":\"2.0\",\"id\":14,\"method\":\"tools/call\",\"params\":{\"name\":\"claim_lock\","
                 "\"arguments\":{\"action\":\"acquire\",\"agent_id\":\"deobf-1\",\"start_va\":\"0x%llx\",\"end_va\":\"0x%llx\",\"reason\":\"patching\"}}}",
                 (unsigned long long)sc.bin.entry, (unsigned long long)(sc.bin.entry + 16));
        v = mcp_call_ok(&sc, req);
        json_free(v);

        snprintf(req, sizeof req,
                 "{\"jsonrpc\":\"2.0\",\"id\":15,\"method\":\"tools/call\",\"params\":{\"name\":\"patch_bytes\","
                 "\"arguments\":{\"va\":\"0x%llx\",\"hex\":\"90\",\"agent_id\":\"verify-1\"}}}",
                 (unsigned long long)sc.bin.entry);
        v = mcp_call_ok(&sc, req);
        CHECK(json_get_bool(json_obj_get(v, "result"), "isError", false) == true); /* blocked by lock! */
        json_free(v);

        /* Lock owner deobf-1 CAN patch! */
        snprintf(req, sizeof req,
                 "{\"jsonrpc\":\"2.0\",\"id\":16,\"method\":\"tools/call\",\"params\":{\"name\":\"patch_bytes\","
                 "\"arguments\":{\"va\":\"0x%llx\",\"hex\":\"90\",\"agent_id\":\"deobf-1\"}}}",
                 (unsigned long long)sc.bin.entry);
        v = mcp_call_ok(&sc, req);
        CHECK(json_get_bool(json_obj_get(v, "result"), "isError", false) == false);
        json_free(v);
    }

    /* Submit finding by deobf-1, send handoff message, peer-verify by verify-1, commit to Chronicle */
    v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":17,\"method\":\"tools/call\",\"params\":{\"name\":\"finding_add\",\"arguments\":{\"va\":\"0x401000\",\"category\":\"crypto\",\"severity\":\"high\",\"confidence\":80,\"title\":\"Key schedule identified\",\"detail\":\"XOR key 0x5A\",\"author\":\"deobf-1\"}}}");
    json_free(v);
    v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":18,\"method\":\"tools/call\",\"params\":{\"name\":\"message_send\",\"arguments\":{\"from\":\"deobf-1\",\"to\":\"@verifier\",\"topic\":\"handoff\",\"body\":\"Please verify finding #1\"}}}");
    json_free(v);
    CHECK(collab_msg_unread(&sc.collab, "verify-1", "verifier", 0) == 1);
    v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":19,\"method\":\"tools/call\",\"params\":{\"name\":\"finding_review\",\"arguments\":{\"finding_id\":1,\"reviewer\":\"verify-1\",\"status\":\"verified\",\"confidence\":98,\"note\":\"Confirmed via decompilation\"}}}");
    json_free(v);
    CHECK(sc.collab.findings[0].status == FINDING_VERIFIED && sc.collab.findings[0].confidence == 98);

    v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":20,\"method\":\"tools/call\",\"params\":{\"name\":\"chronicle_commit\",\"arguments\":{\"message\":\"Verified key schedule\",\"author\":\"verify-1\",\"role\":\"verifier\"}}}");
    json_free(v);
    CHECK(sc.collab.chron.ncommits == 2);

    /* GUI control command queued cleanly */
    v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":21,\"method\":\"tools/call\",\"params\":{\"name\":\"gui_control\",\"arguments\":{\"action\":\"page\",\"page\":\"agents\",\"author\":\"coord-1\"}}}");
    json_free(v);
    CHECK(sc.collab.ngui_cmds == 1 && sc.collab.gui_cmds[0].kind == GUI_CMD_PAGE);

    /* Cross-process session reload into a completely fresh ScalpelState */
    scalpel_init(&sc2, NULL);
    scalpel_set_session(&sc2, sess_path);
    CHECK(sc2.collab.nagents == 3);
    CHECK(sc2.collab.nfindings == 1 && sc2.collab.findings[0].status == FINDING_VERIFIED);
    CHECK(sc2.collab.nmsgs >= 1);
    CHECK(sc2.collab.chron.ncommits == 2);

    /* Export Markdown report via MCP */
    v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":22,\"method\":\"tools/call\",\"params\":{\"name\":\"export_report\",\"arguments\":{}}}");
    {
        const JsonVal *c = json_obj_get(json_obj_get(v, "result"), "content");
        const char *txt = (c && c->type == JSON_ARR && c->u.arr.count > 0) ? json_get_str(c->u.arr.items[0], "text", "") : "";
        CHECK(strstr(txt, "Chronicle Spacetime Lineage") != NULL);
        CHECK(strstr(txt, "Key schedule identified") != NULL);
    }
    json_free(v);

    /* Non-blocking HTTP MCP server start/poll/stop smoke test on ephemeral port 0 */
    {
        char nerr[128];
        McpHttpServer *srv = mcp_http_start(0, nerr, sizeof nerr);
        if (srv) {
            CHECK(mcp_http_port(srv) > 0);
            mcp_http_poll(srv, &sc, 0);
            mcp_http_stop(srv);
        }
    }

    scalpel_free(&sc2);
    scalpel_free(&sc);
    remove(sess_path);
}

static void test_emulator_and_autonomous_swarm(void) {
    /* 1. Sandboxed x86-64 micro-emulator: runtime stack string + arithmetic + anti-debug + syscall */
    {
        /* x86-64 machine code:
             55                      push rbp
             48 89 e5                mov rbp, rsp
             c7 45 f0 53 43 41 4c    mov dword [rbp-0x10], 0x4c414353 ("SCAL")
             c7 45 f4 50 45 4c 21    mov dword [rbp-0x0c], 0x214c4550 ("PEL!")
             0f 31                   rdtsc
             b8 2a 00 00 00          mov eax, 42
             83 c0 08                add eax, 8
             0f 05                   syscall
             b8 32 00 00 00          mov eax, 50
             5d                      pop rbp
             c3                      ret
        */
        static const uint8_t code[] = {
            0x55,
            0x48, 0x89, 0xe5,
            0xc7, 0x45, 0xf0, 'S', 'C', 'A', 'L',
            0xc7, 0x45, 0xf4, 'P', 'E', 'L', '!',
            0x0f, 0x31,
            0xb8, 0x2a, 0x00, 0x00, 0x00,
            0x83, 0xc0, 0x08,
            0x0f, 0x05,
            0xb8, 0x32, 0x00, 0x00, 0x00,
            0x5d,
            0xc3
        };
        BinaryFile b;
        BinSection sec;
        EmuTrace tr;
        bool saw_scalpel = false;
        int i;
        memset(&b, 0, sizeof b);
        memset(&sec, 0, sizeof sec);
        b.data = (uint8_t *)malloc(sizeof code);
        CHECK(b.data != NULL);
        memcpy(b.data, code, sizeof code);
        b.len = sizeof code;
        b.format = BIN_ELF64; b.arch = ARCH_X86_64; b.is64 = true;
        b.entry = 0x401000;
        snprintf(sec.name, sizeof sec.name, ".text");
        sec.file_off = 0; sec.file_size = sizeof code;
        sec.vaddr = 0x401000; sec.mem_size = sizeof code;
        sec.flags = BIN_SEC_EXEC | BIN_SEC_READ | BIN_SEC_ALLOC;
        b.secs = &sec; b.nsec = 1;

        CHECK(emu_run(&b, 0x401000, 128, NULL, NULL, NULL, &tr));
        CHECK(tr.steps_executed >= 9);
        CHECK(tr.ret_val == 50);
        CHECK(tr.hit_antidebug);
        CHECK(tr.hit_syscall);
        CHECK(tr.ncalls >= 1 && tr.calls[0].is_syscall);
        for (i = 0; i < tr.nbufs; i++)
            if (tr.bufs[i].is_string && strstr(tr.bufs[i].preview, "SCALPEL!")) saw_scalpel = true;
        CHECK(saw_scalpel);
        /* Verify 100% sandbox isolation: image bytes untouched */
        CHECK(memcmp(b.data, code, sizeof code) == 0);
        free(b.data);
    }

    /* 2. Sandboxed ARM64 micro-emulator: movz x0, #42; add x0, x0, #8; ret */
    {
        static const uint8_t arm_code[] = {
            0x40, 0x05, 0x80, 0xd2, /* movz x0, #42 */
            0x00, 0x20, 0x00, 0x91, /* add x0, x0, #8 */
            0xc0, 0x03, 0x5f, 0xd6  /* ret */
        };
        BinaryFile b;
        BinSection sec;
        EmuTrace tr;
        memset(&b, 0, sizeof b);
        memset(&sec, 0, sizeof sec);
        b.data = (uint8_t *)malloc(sizeof arm_code);
        CHECK(b.data != NULL);
        memcpy(b.data, arm_code, sizeof arm_code);
        b.len = sizeof arm_code;
        b.format = BIN_MACHO64; b.arch = ARCH_ARM64; b.is64 = true;
        b.entry = 0x100004000ULL;
        snprintf(sec.name, sizeof sec.name, "__text");
        sec.file_off = 0; sec.file_size = sizeof arm_code;
        sec.vaddr = 0x100004000ULL; sec.mem_size = sizeof arm_code;
        sec.flags = BIN_SEC_EXEC | BIN_SEC_READ | BIN_SEC_ALLOC;
        b.secs = &sec; b.nsec = 1;

        CHECK(emu_run(&b, 0x100004000ULL, 64, NULL, NULL, NULL, &tr));
        CHECK(tr.steps_executed == 3);
        CHECK(tr.ret_val == 50);
        free(b.data);
    }

    /* 3. Autonomous 6-Agent Hunting Swarm on a rich binary with keys, crypto, locks, IOCs, carving */
    {
        static const uint8_t AES_SBOX[16] = {
            0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76
        };
        static const uint8_t RSA_OID[11] = {
            0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01
        };
        static const uint8_t ZIP_HDR[8] = { 'P','K',0x03,0x04,0x14,0x00,0x00,0x00 };
        static const uint8_t WASM_HDR[8] = { 0x00,'a','s','m',0x01,0x00,0x00,0x00 };
        ScalpelState sc;
        size_t orig_len, extra = 1024;
        uint8_t *big;
        const char *tmp_path = "tests/.tmp_swarm_target.bin";
        FILE *f;
        int steps;
        JsonVal *v;

        scalpel_init(&sc, NULL);
        orig_len = sc.bin.len;
        big = (uint8_t *)calloc(1, orig_len + extra);
        CHECK(big != NULL);
        memcpy(big, sc.bin.data, orig_len);
        /* Append juicy artifacts: keys, IOCs, crypto tables, mutex, Go runtime, ZIP, WASM */
        {
            size_t p = orig_len + 16;
            const char *s1 = "-----BEGIN PRIVATE KEY-----";
            const char *s2 = "AKIA1234567890ABCDEF";
            const char *s3 = "https://c2.example.invalid/beacon";
            const char *s4 = "Global\\ScalpelSingleInstanceMutex";
            const char *s5 = "go.buildid";
            const char *s6 = "expand 32-byte k";
            memcpy(big + p, s1, strlen(s1) + 1); p += 40;
            memcpy(big + p, s2, strlen(s2) + 1); p += 32;
            memcpy(big + p, s3, strlen(s3) + 1); p += 48;
            memcpy(big + p, s4, strlen(s4) + 1); p += 48;
            memcpy(big + p, s5, strlen(s5) + 1); p += 24;
            memcpy(big + p, s6, 16);             p += 24;
            memcpy(big + p, AES_SBOX, sizeof AES_SBOX); p += 24;
            memcpy(big + p, RSA_OID, sizeof RSA_OID);   p += 24;
            memcpy(big + p, ZIP_HDR, sizeof ZIP_HDR);   p += 96;
            memcpy(big + p, WASM_HDR, sizeof WASM_HDR);
        }
        f = fopen(tmp_path, "wb");
        CHECK(f != NULL);
        if (f) { fwrite(big, 1, orig_len + extra, f); fclose(f); }
        free(big);

        CHECK(scalpel_open_path(&sc, tmp_path));
        CHECK(sc.swarm.phase == SWARM_SCOUT);
        steps = scalpel_swarm_run_all(&sc);
        CHECK(steps >= 7);
        CHECK(sc.swarm.phase == SWARM_DONE);
        CHECK(!sc.dirty); /* Autonomous swarm must NEVER mutate binary bytes! */
        CHECK(strstr(sc.swarm.runtime_fp, "Go") != NULL);
        CHECK(sc.swarm.keys_done >= 2);
        CHECK(sc.swarm.crypto_done >= 3);
        CHECK(sc.swarm.locks_done >= 1);
        CHECK(sc.swarm.iocs_done >= 1);
        CHECK(sc.swarm.embedded_done >= 2);
        CHECK(sc.collab.nfindings >= 8);
        CHECK(sc.collab.chron.ncommits >= 2); /* Genesis + Auditor swarm checkpoint */
        CHECK(collab_agent_find(&sc.collab, "scout") != NULL);
        CHECK(collab_agent_find(&sc.collab, "hunter") != NULL);
        CHECK(collab_agent_find(&sc.collab, "deobf") != NULL);
        CHECK(collab_agent_find(&sc.collab, "reverser") != NULL);
        CHECK(collab_agent_find(&sc.collab, "dyn") != NULL);
        CHECK(collab_agent_find(&sc.collab, "auditor") != NULL);

        /* Verify new MCP tools: emu_run_function & swarm_run */
        v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":30,\"method\":\"tools/call\",\"params\":{\"name\":\"emu_run_function\",\"arguments\":{\"max_steps\":128}}}");
        CHECK(v != NULL);
        json_free(v);
        v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":31,\"method\":\"tools/call\",\"params\":{\"name\":\"swarm_run\",\"arguments\":{\"restart\":false,\"run_to_completion\":true}}}");
        CHECK(v != NULL);
        json_free(v);

        scalpel_free(&sc);
        remove(tmp_path);
    }
}

static void test_deep_autonomy_and_workflows(void) {
    /* 1. ARM64 ADRP+ADD data xref fusion + call-path reachability BFS */
    {
        BinaryFile ab;
        BinSection secs[2];
        BinFunction fns[3];
        XrefEdge *edges;
        int nedges = 0;
        uint64_t path[8];
        char ptxt[128];
        uint8_t img[0x2000];
        memset(img, 0, sizeof img);
        memset(&ab, 0, sizeof ab);
        memset(secs, 0, sizeof secs);
        memset(fns, 0, sizeof fns);
        /* 0x1000: fn_a calls fn_b (bl 0x1020); fn_b loads string @ 0x2010 via adrp x0,0x2000; add x0,x0,#0x10 and calls fn_c (bl 0x1040) */
        put32le(img, 0x00, 0x94000008u); /* bl +0x20 -> 0x1020 */
        put32le(img, 0x04, 0xD65F03C0u); /* ret */
        put32le(img, 0x20, 0x90000000u | (1u << 29)); /* adrp x0, 0x2000 (immlo=1, immhi=0) */
        put32le(img, 0x24, 0x91004000u); /* add x0, x0, #0x10 */
        put32le(img, 0x28, 0x94000006u); /* bl +0x18 -> 0x1040 */
        put32le(img, 0x2C, 0xD65F03C0u); /* ret */
        put32le(img, 0x40, 0xD65F03C0u); /* ret */
        memcpy(img + 0x1010, "SecretKey", 10);

        ab.data = img; ab.len = sizeof img;
        ab.format = BIN_MACHO64; ab.arch = ARCH_ARM64; ab.is64 = true; ab.little_endian = true;
        ab.entry = 0x1000;
        strcpy(secs[0].name, ".text"); secs[0].file_off = 0; secs[0].file_size = 0x100;
        secs[0].vaddr = 0x1000; secs[0].mem_size = 0x100; secs[0].flags = BIN_SEC_READ | BIN_SEC_EXEC | BIN_SEC_ALLOC;
        strcpy(secs[1].name, ".rodata"); secs[1].file_off = 0x1000; secs[1].file_size = 0x100;
        secs[1].vaddr = 0x2000; secs[1].mem_size = 0x100; secs[1].flags = BIN_SEC_READ | BIN_SEC_ALLOC;
        ab.secs = secs; ab.nsec = 2;

        fns[0].addr = 0x1000; fns[0].off = 0x00; fns[0].size = 0x20; strcpy(fns[0].name, "fn_entry");
        fns[1].addr = 0x1020; fns[1].off = 0x20; fns[1].size = 0x20; strcpy(fns[1].name, "fn_mid");
        fns[2].addr = 0x1040; fns[2].off = 0x40; fns[2].size = 0x20; strcpy(fns[2].name, "fn_sink");

        edges = analysis_xref_edges(&ab, &nedges);
        CHECK(edges != NULL && nedges >= 3);
        {
            XrefEdge hits[8];
            int nh = analysis_xrefs_to(edges, nedges, 0x2010, 1, hits, 8);
            CHECK(nh >= 1 && hits[0].kind == XREF_DATA && hits[0].from_va == 0x1024);
        }
        {
            int np = analysis_find_call_path(edges, nedges, fns, 3, 0x1000, 0x1040, 6, path, 8);
            CHECK(np == 3 && path[0] == 0x1000 && path[1] == 0x1020 && path[2] == 0x1040);
            analysis_format_call_path(fns, 3, path, np, ptxt, sizeof ptxt);
            CHECK(!strcmp(ptxt, "fn_entry -> fn_mid -> fn_sink"));
        }
        free(edges);
    }

    /* 2. Deobf: C7 45 dword stack string, movabs qword stack string, 2-byte XOR, ADD shift, decoders, hashes */
    {
        uint8_t buf[512];
        BinaryFile b;
        BinSection secs[2];
        DeobfResults dr;
        uint8_t dec[128];
        size_t dn;
        int algo = -1, i;
        bool saw_dword = false, saw_qword = false, saw_mxor = false, saw_add = false;
        char rname[96];

        memset(buf, 0, sizeof buf);
        /* .text: C7 45 f0 "PASS" ; C7 45 f4 "WD12" ; movabs rax, "SECRET!!" ; mov [rbp-0x20], rax ; cmp rax,rax ; jne +2 */
        {
            static const uint8_t code[] = {
                0xC7, 0x45, 0xF0, 'P', 'A', 'S', 'S',
                0xC7, 0x45, 0xF4, 'W', 'D', '1', '2',
                0x48, 0xB8, 'S', 'E', 'C', 'R', 'E', 'T', '!', '!',
                0x48, 0x89, 0x45, 0xE0,
                0x48, 0x39, 0xC0, /* cmp rax, rax */
                0x75, 0x02,       /* jne +2 (opaque) */
                0x90, 0x90, 0xC3
            };
            memcpy(buf, code, sizeof code);
        }
        /* .rodata @ 0x100: 2-byte XOR of "https://hidden.example/c2\0" with {0xAA, 0xBB} */
        {
            const char *msg = "https://hidden.example/c2";
            size_t ml = strlen(msg), k;
            uint8_t keys[2] = { 0xAA, 0xBB };
            for (k = 0; k <= ml; k++) buf[0x100 + k] = (uint8_t)msg[k] ^ keys[k & 1u];
        }
        /* .rodata @ 0x140: ADD +0x55 of "secret admin command line\0" */
        {
            const char *msg = "secret admin command line";
            size_t ml = strlen(msg), k;
            for (k = 0; k <= ml; k++) buf[0x140 + k] = (uint8_t)(msg[k] + 0x55);
        }
        memset(&b, 0, sizeof b);
        memset(secs, 0, sizeof secs);
        b.data = buf; b.len = sizeof buf; b.format = BIN_ELF64; b.arch = ARCH_X86_64; b.is64 = true; b.little_endian = true;
        strcpy(secs[0].name, ".text"); secs[0].file_off = 0; secs[0].file_size = 0x80;
        secs[0].vaddr = 0x401000; secs[0].mem_size = 0x80; secs[0].flags = BIN_SEC_READ | BIN_SEC_EXEC | BIN_SEC_ALLOC;
        strcpy(secs[1].name, ".rodata"); secs[1].file_off = 0x100; secs[1].file_size = 0x100;
        secs[1].vaddr = 0x402000; secs[1].mem_size = 0x100; secs[1].flags = BIN_SEC_READ | BIN_SEC_ALLOC;
        b.secs = secs; b.nsec = 2;

        CHECK(deobf_analyze(&b, &dr));
        for (i = 0; i < dr.nstrs; i++) {
            if (dr.strs[i].kind == DEOBF_STR_STACK && strstr(dr.strs[i].text, "PASSWD12")) saw_dword = true;
            if (dr.strs[i].kind == DEOBF_STR_STACK && strstr(dr.strs[i].text, "SECRET!!")) saw_qword = true;
            if (dr.strs[i].kind == DEOBF_STR_XOR_MULTI && strstr(dr.strs[i].text, "https://hidden.example/c2")) saw_mxor = true;
            if (dr.strs[i].kind == DEOBF_STR_ADD && strstr(dr.strs[i].text, "secret admin command line")) saw_add = true;
        }
        CHECK(saw_dword && saw_qword);
        CHECK(saw_mxor);
        CHECK(saw_add);
        {
            bool saw_op = false;
            for (i = 0; i < dr.nannots; i++)
                if (dr.annots[i].kind == ANN_OPAQUE) saw_op = true;
            CHECK(saw_op);
        }
        deobf_free(&dr);

        /* Decoders + expanded API hashes (incl. uppercase ROR13) */
        dn = deobf_decode_base64("aHR0cHM6Ly9leGFtcGxlLmNvbQ==", 28, dec, sizeof dec - 1);
        dec[dn] = '\0';
        CHECK(dn == 19 && !strcmp((const char *)dec, "https://example.com"));
        CHECK(deobf_resolve_hash(deobf_hash_fnv1a("WinHttpOpen"), HASH_FNV1A, &algo, rname, sizeof rname));
        CHECK(!strcmp(rname, "WinHttpOpen"));
        CHECK(deobf_resolve_hash(deobf_hash_ror13("VIRTUALALLOC"), HASH_ROR13, &algo, rname, sizeof rname));
        CHECK(!strcmp(rname, "VirtualAlloc"));
    }

    /* 3. Emulator deep tests: leave/ret + self-modifying unpack EmuPatch + syscall name + seed_text + ARM64 post-index loop */
    {
        /* x86-64: push rbp; mov rbp, rsp; sub rsp, 16; mov byte [rip+0x12], 'O'; mov byte [rip+0x0d], 'K';
           mov eax, 1; syscall(write); mov eax, 0x77; leave; ret */
        static const uint8_t xcode[] = {
            0x55,                         /* push rbp */
            0x48, 0x89, 0xE5,             /* mov rbp, rsp */
            0x48, 0x83, 0xEC, 0x10,       /* sub rsp, 16 */
            0xC6, 0x05, 0x15, 0x00, 0x00, 0x00, 'O', /* mov byte [rip+0x15], 'O' -> 0x401024 */
            0xC6, 0x05, 0x0F, 0x00, 0x00, 0x00, 'K', /* mov byte [rip+0x0f], 'K' -> 0x401025 */
            0xB8, 0x01, 0x00, 0x00, 0x00, /* mov eax, 1 (write) */
            0x0F, 0x05,                   /* syscall */
            0xB8, 0x77, 0x00, 0x00, 0x00, /* mov eax, 0x77 */
            0xC9,                         /* leave */
            0xC3,                         /* ret */
            0x00, 0x00, 0x00, 0x00        /* target bytes @ 0x401024 */
        };
        BinaryFile b;
        BinSection sec;
        EmuTrace tr;
        uint64_t seed_va = 0;
        memset(&b, 0, sizeof b);
        memset(&sec, 0, sizeof sec);
        b.data = (uint8_t *)malloc(sizeof xcode);
        CHECK(b.data != NULL);
        memcpy(b.data, xcode, sizeof xcode);
        b.len = sizeof xcode; b.format = BIN_ELF64; b.arch = ARCH_X86_64; b.is64 = true; b.entry = 0x401000;
        strcpy(sec.name, ".text"); sec.file_off = 0; sec.file_size = sizeof xcode;
        sec.vaddr = 0x401000; sec.mem_size = sizeof xcode; sec.flags = BIN_SEC_READ | BIN_SEC_EXEC | BIN_SEC_ALLOC;
        b.secs = &sec; b.nsec = 1;

        CHECK(emu_run_ex(&b, 0x401000, 128, NULL, (const uint8_t *)"INPUT", 5, &seed_va, NULL, NULL, &tr));
        CHECK(seed_va >= EMU_HEAP_BASE);
        CHECK(tr.ret_val == 0x77);
        CHECK(tr.self_modified);
        CHECK(tr.npatches == 2 && tr.patches[0].val == 'O' && tr.patches[1].val == 'K');
        CHECK(tr.unique_pcs >= 8);
        CHECK(tr.ncalls >= 1 && strstr(tr.calls[0].target_name, "write") != NULL);
        CHECK(memcmp(b.data, xcode, sizeof xcode) == 0); /* sandbox preserved */
        free(b.data);
    }
    {
        /* ARM64 post-index XOR loop:
           0x00: adrp x0, 0x2000 (immlo=1)  -> 0x90000000 | (1<<29) | 0
           0x04: add x0, x0, #0
           0x08: movz w3, #0x5A
           0x0C: movz x4, #6
           0x10: ldrb w2, [x0]
           0x14: eor w2, w2, w3
           0x18: strb w2, [x0], #1  (post-index writeback!)
           0x1C: subs x4, x4, #1
           0x20: b.ne -0x10 (to 0x10)
           0x24: ret */
        uint8_t img[0x1040];
        BinaryFile ab;
        BinSection secs[2];
        EmuTrace tr;
        int k;
        bool saw_hi = false;
        memset(img, 0, sizeof img);
        put32le(img, 0x00, 0x90000000u | (1u << 29));
        put32le(img, 0x04, 0x91000000u);
        put32le(img, 0x08, 0x52800B43u); /* movz w3, #0x5a */
        put32le(img, 0x0C, 0xD28000C4u); /* movz x4, #6 */
        put32le(img, 0x10, 0x39400002u); /* ldrb w2, [x0] */
        put32le(img, 0x14, 0x4A030042u); /* eor w2, w2, w3 */
        put32le(img, 0x18, 0x38001402u); /* strb w2, [x0], #1 */
        put32le(img, 0x1C, 0xF1000484u); /* subs x4, x4, #1 */
        put32le(img, 0x20, 0x54FFFF81u); /* b.ne -0x10 -> 0x10 */
        put32le(img, 0x24, 0xD65F03C0u); /* ret */
        for (k = 0; k < 6; k++) img[0x1000 + k] = (uint8_t)("SCALP!"[k] ^ 0x5A);

        memset(&ab, 0, sizeof ab);
        memset(secs, 0, sizeof secs);
        ab.data = img; ab.len = sizeof img; ab.format = BIN_MACHO64; ab.arch = ARCH_ARM64; ab.is64 = true; ab.little_endian = true;
        ab.entry = 0x1000;
        strcpy(secs[0].name, ".text"); secs[0].file_off = 0; secs[0].file_size = 0x40;
        secs[0].vaddr = 0x1000; secs[0].mem_size = 0x40; secs[0].flags = BIN_SEC_READ | BIN_SEC_EXEC | BIN_SEC_ALLOC;
        strcpy(secs[1].name, ".data"); secs[1].file_off = 0x1000; secs[1].file_size = 0x40;
        secs[1].vaddr = 0x2000; secs[1].mem_size = 0x40; secs[1].flags = BIN_SEC_READ | BIN_SEC_WRITE | BIN_SEC_ALLOC;
        ab.secs = secs; ab.nsec = 2;

        CHECK(emu_run(&ab, 0x1000, 128, NULL, NULL, NULL, &tr));
        CHECK(tr.npatches == 6);
        for (k = 0; k < tr.nbufs; k++)
            if (tr.bufs[k].is_string && strstr(tr.bufs[k].preview, "SCALP!")) saw_hi = true;
        CHECK(saw_hi);
    }

    /* 4. Decompiler call-arg recovery (ARM64) */
    {
        uint8_t a64[16];
        BinaryFile ab;
        BinFunction fns[2];
        IntelCtx aic;
        char code[8192];
        /* movz x0, #0x2a ; bl +0x0c (0x1010) ; ret */
        put32le(a64, 0, 0xD2800540u);
        put32le(a64, 4, 0x94000003u);
        put32le(a64, 8, 0xD65F03C0u);
        put32le(a64, 12, 0xD65F03C0u);
        memset(&ab, 0, sizeof ab);
        ab.data = a64; ab.len = sizeof a64; ab.arch = ARCH_ARM64; ab.is64 = true; ab.little_endian = true;
        ab.secs = (BinSection *)calloc(1, sizeof(BinSection)); ab.nsec = ab.sec_cap = 1;
        strcpy(ab.secs[0].name, ".text"); ab.secs[0].vaddr = 0x1000; ab.secs[0].file_off = 0;
        ab.secs[0].file_size = 16; ab.secs[0].mem_size = 16; ab.secs[0].flags = BIN_SEC_READ | BIN_SEC_EXEC | BIN_SEC_ALLOC;
        memset(fns, 0, sizeof fns);
        fns[0].addr = 0x1000; fns[0].off = 0; fns[0].size = 12; strcpy(fns[0].name, "caller");
        fns[1].addr = 0x1010; fns[1].off = 12; fns[1].size = 4; strcpy(fns[1].name, "callee");
        memset(&aic, 0, sizeof aic);
        aic.bin = &ab; aic.funcs = fns; aic.nfuncs = 2;
        CHECK(intel_decompile_func(&aic, &fns[0], code, sizeof code) > 0);
        CHECK(strstr(code, "0x2a") != NULL && strstr(code, "callee(") != NULL);
        free(ab.secs);
    }

    /* 5. 8-Phase Autonomous Swarm (Base64 C2, GZIP/PDF/JSON carving, chains, evidence audit, new MCP tools & prompts) */
    {
        static const uint8_t GZIP_HDR[12] = { 0x1f,0x8b,0x08,0x00,0,0,0,0,0,0x03,0xaa,0xbb };
        static const uint8_t PDF_HDR[10]  = "%PDF-1.7\n";
        static const uint8_t AES_SBOX[16] = { 0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76 };
        static const uint8_t EC_OID[9]    = { 0x06,0x07,0x2a,0x86,0x48,0xce,0x3d,0x02,0x01 };
        ScalpelState sc;
        size_t orig_len, extra = 1024;
        uint8_t *big;
        const char *tmp_path = "tests/.tmp_deep_swarm.bin";
        FILE *f;
        JsonVal *v;

        scalpel_init(&sc, NULL);
        orig_len = sc.bin.len;
        big = (uint8_t *)calloc(1, orig_len + extra);
        CHECK(big != NULL);
        memcpy(big, sc.bin.data, orig_len);
        {
            size_t p = orig_len + 16;
            const char *b64_c2 = "aHR0cHM6Ly9iYWNrZG9vci5leGFtcGxlL2MycA=="; /* https://backdoor.example/c2p */
            const char *aws = "AKIAIOSFODNN7EXAMPLE";
            const char *jcfg = "{\"c2\":\"https://cfg.example/api\",\"token\":\"xyz123\"}";
            const char *adbg = "frida-agent-64";
            const char *mtx = "Global\\ImplantLock";
            memcpy(big + p, b64_c2, strlen(b64_c2) + 1); p += 64;
            memcpy(big + p, aws, strlen(aws) + 1);       p += 32;
            memcpy(big + p, jcfg, strlen(jcfg) + 1);     p += 96;
            memcpy(big + p, adbg, strlen(adbg) + 1);     p += 32;
            memcpy(big + p, mtx, strlen(mtx) + 1);       p += 32;
            memcpy(big + p, AES_SBOX, sizeof AES_SBOX);  p += 32;
            memcpy(big + p, EC_OID, sizeof EC_OID);      p += 32;
            memcpy(big + p, GZIP_HDR, sizeof GZIP_HDR);  p += 96;
            memcpy(big + p, PDF_HDR, 9);
        }
        f = fopen(tmp_path, "wb");
        CHECK(f != NULL);
        if (f) { fwrite(big, 1, orig_len + extra, f); fclose(f); }
        free(big);

        CHECK(scalpel_open_path(&sc, tmp_path));
        CHECK(scalpel_swarm_run_all(&sc) >= 8);
        CHECK(sc.swarm.phase == SWARM_DONE);
        CHECK(!sc.dirty);
        CHECK(sc.swarm.b64_decoded_done >= 1);
        CHECK(sc.swarm.decoded_iocs_done >= 1);
        CHECK(sc.swarm.embedded_done >= 2);
        CHECK(sc.swarm.crypto_done >= 2);
        CHECK(sc.swarm.chains_done >= 2);
        CHECK(sc.swarm.verified_done >= 1);
        CHECK(sc.swarm.overall_risk >= 40);
        CHECK(collab_agent_find(&sc.collab, "correlator") != NULL);
        CHECK(collab_agent_find(&sc.collab, "synth") != NULL);
        CHECK(chron_resolve_ref(&sc.collab.chron, "swarm-audit") >= 0);

        /* New MCP tools & workflow prompts */
        v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":40,\"method\":\"tools/list\"}");
        {
            const JsonVal *tools = json_obj_get(json_obj_get(v, "result"), "tools");
            CHECK(tools && tools->type == JSON_ARR && tools->u.arr.count >= 58);
        }
        json_free(v);
        v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":41,\"method\":\"tools/call\",\"params\":{\"name\":\"analyze_secrets_and_iocs\",\"arguments\":{\"include_deobf\":true}}}");
        json_free(v);
        v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":42,\"method\":\"tools/call\",\"params\":{\"name\":\"decode_data\",\"arguments\":{\"encoding\":\"base64\",\"data\":\"aHR0cHM6Ly9iYWNrZG9vci5leGFtcGxlL2MycA==\"}}}");
        {
            const JsonVal *c = json_obj_get(json_obj_get(v, "result"), "content");
            const char *txt = (c && c->type == JSON_ARR && c->u.arr.count > 0) ? json_get_str(c->u.arr.items[0], "text", "") : "";
            CHECK(strstr(txt, "https://backdoor.example/c2p") != NULL);
        }
        json_free(v);
        v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":43,\"method\":\"tools/call\",\"params\":{\"name\":\"find_vuln_sinks\",\"arguments\":{}}}");
        json_free(v);
        v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":44,\"method\":\"tools/call\",\"params\":{\"name\":\"find_call_paths\",\"arguments\":{\"to_va\":\"0x401000\"}}}");
        json_free(v);
        v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":45,\"method\":\"tools/call\",\"params\":{\"name\":\"get_workflow_report\",\"arguments\":{\"run_swarm_if_idle\":false}}}");
        {
            const JsonVal *c = json_obj_get(json_obj_get(v, "result"), "content");
            const char *txt = (c && c->type == JSON_ARR && c->u.arr.count > 0) ? json_get_str(c->u.arr.items[0], "text", "") : "";
            CHECK(strstr(txt, "attack_chains") != NULL);
        }
        json_free(v);
        v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":46,\"method\":\"tools/call\",\"params\":{\"name\":\"emu_unpack_diff\",\"arguments\":{\"max_steps\":64}}}");
        json_free(v);
        v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":47,\"method\":\"prompts/get\",\"params\":{\"name\":\"hunt-secrets-and-crypto\"}}");
        json_free(v);
        v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":48,\"method\":\"prompts/get\",\"params\":{\"name\":\"dynamic-unpack-and-diff\"}}");
        json_free(v);

        scalpel_free(&sc);
        remove(tmp_path);
    }
}

static void test_wave2_deep_capabilities(void) {
    /* 1. Magic constant scanner (TEA delta, FNV-1a prime, VMware VMXh) + recursive data xref tracer */
    {
        uint8_t img[0x200];
        BinaryFile b;
        BinSection secs[2];
        BinFunction fns[2];
        IntelCtx ic;
        MagicConstHit mhits[16];
        int nm;
        memset(img, 0, sizeof img);
        put32le(img, 0x04, 0x9e3779b9u); /* TEA/XTEA delta in .text */
        put32le(img, 0x104, 0x564d5868u); /* VMware VMXh in .rodata */
        memset(&b, 0, sizeof b);
        memset(secs, 0, sizeof secs);
        memset(fns, 0, sizeof fns);
        b.data = img; b.len = sizeof img; b.format = BIN_ELF64; b.arch = ARCH_X86_64; b.is64 = true; b.little_endian = true;
        strcpy(secs[0].name, ".text"); secs[0].file_off = 0; secs[0].file_size = 0x80;
        secs[0].vaddr = 0x401000; secs[0].mem_size = 0x80; secs[0].flags = BIN_SEC_READ | BIN_SEC_EXEC | BIN_SEC_ALLOC;
        strcpy(secs[1].name, ".rodata"); secs[1].file_off = 0x100; secs[1].file_size = 0x80;
        secs[1].vaddr = 0x402000; secs[1].mem_size = 0x80; secs[1].flags = BIN_SEC_READ | BIN_SEC_ALLOC;
        b.secs = secs; b.nsec = 2;
        fns[0].addr = 0x401000; fns[0].off = 0; fns[0].size = 0x40; strcpy(fns[0].name, "tea_round");
        memset(&ic, 0, sizeof ic);
        ic.bin = &b; ic.funcs = fns; ic.nfuncs = 1;
        nm = intel_scan_magic_constants(&ic, mhits, 16);
        CHECK(nm >= 2);
        {
            bool saw_tea = false, saw_vm = false;
            int k;
            for (k = 0; k < nm; k++) {
                if (mhits[k].value == 0x9e3779b9u && mhits[k].in_code && mhits[k].func_va == 0x401000) saw_tea = true;
                if (mhits[k].value == 0x564d5868u && !strcmp(mhits[k].category, "vm")) saw_vm = true;
            }
            CHECK(saw_tea && saw_vm);
        }
    }

    /* 2. 4-byte repeating XOR + hex/URL decoders */
    {
        uint8_t buf[256], dec[128];
        BinaryFile b;
        BinSection sec;
        DeobfResults dr;
        const char *secret = "https://stage2.example/payload";
        const uint8_t key4[4] = { 0xA1, 0xB2, 0xC3, 0xD4 };
        size_t sl = strlen(secret), k, dn;
        bool saw_xor4 = false;
        memset(buf, 0, sizeof buf);
        for (k = 0; k <= sl; k++) buf[0x20 + k] = (uint8_t)secret[k] ^ key4[k & 3u];
        memset(&b, 0, sizeof b);
        memset(&sec, 0, sizeof sec);
        b.data = buf; b.len = sizeof buf; b.format = BIN_ELF64; b.arch = ARCH_X86_64; b.is64 = true; b.little_endian = true;
        strcpy(sec.name, ".rodata"); sec.file_off = 0; sec.file_size = sizeof buf;
        sec.vaddr = 0x402000; sec.mem_size = sizeof buf; sec.flags = BIN_SEC_READ | BIN_SEC_ALLOC;
        b.secs = &sec; b.nsec = 1;
        CHECK(deobf_analyze(&b, &dr));
        for (k = 0; k < (size_t)dr.nstrs; k++)
            if (dr.strs[k].kind == DEOBF_STR_XOR_MULTI && strstr(dr.strs[k].text, "https://stage2.example/payload"))
                saw_xor4 = true;
        CHECK(saw_xor4);
        deobf_free(&dr);

        dn = deobf_decode_hex("68747470733a2f2f612e62", 22, dec, sizeof dec - 1);
        dec[dn] = '\0';
        CHECK(dn == 11 && !strcmp((const char *)dec, "https://a.b"));
        dn = deobf_decode_url("https%3A%2F%2Fc2.invalid%2Fok", 29, dec, sizeof dec - 1);
        dec[dn] = '\0';
        CHECK(dn == 21 && !strcmp((const char *)dec, "https://c2.invalid/ok"));
    }

    /* 3. Structured decompiler: local var decls, single-block if (...) { ... }, magic const annotation */
    {
        /* x86-64: mov [rbp-8], 0x9e3779b9 ; cmp eax, 1 ; jne +4 (to ret) ; mov eax, 2 ; ret */
        static const uint8_t code[] = {
            0xC7, 0x45, 0xF8, 0xB9, 0x79, 0x37, 0x9E, /* mov dword [rbp-8], 0x9e3779b9 */
            0x83, 0xF8, 0x01,                         /* cmp eax, 1 */
            0x75, 0x05,                               /* jne +5 -> ret */
            0xB8, 0x02, 0x00, 0x00, 0x00,             /* mov eax, 2 */
            0xC3                                      /* ret */
        };
        BinaryFile b;
        BinSection sec;
        BinFunction fn;
        IntelCtx ic;
        char out[8192];
        memset(&b, 0, sizeof b);
        memset(&sec, 0, sizeof sec);
        memset(&fn, 0, sizeof fn);
        memset(&ic, 0, sizeof ic);
        b.data = (uint8_t *)code; b.len = sizeof code; b.arch = ARCH_X86_64; b.is64 = true; b.little_endian = true;
        strcpy(sec.name, ".text"); sec.file_off = 0; sec.file_size = sizeof code;
        sec.vaddr = 0x401000; sec.mem_size = sizeof code; sec.flags = BIN_SEC_READ | BIN_SEC_EXEC | BIN_SEC_ALLOC;
        b.secs = &sec; b.nsec = 1;
        fn.addr = 0x401000; fn.off = 0; fn.size = sizeof code; strcpy(fn.name, "tea_gate");
        ic.bin = &b; ic.funcs = &fn; ic.nfuncs = 1;
        CHECK(intel_decompile_func(&ic, &fn, out, sizeof out) > 0);
        CHECK(strstr(out, "int64_t var_8;") != NULL);
        CHECK(strstr(out, "magic: TEA/XTEA") != NULL);
        CHECK(strstr(out, "if (eax == 0x1) {") != NULL || strstr(out, "if (eax == 1) {") != NULL);
    }

    /* 4. Swarm Wave 2 (hex/URL/reversed IOCs, trailing overlay, magic consts) + 6 new compound MCP tools */
    {
        ScalpelState sc;
        size_t orig_len, extra = 512;
        uint8_t *big;
        const char *tmp_path = "tests/.tmp_wave2.bin";
        FILE *f;
        JsonVal *v;
        scalpel_init(&sc, NULL);
        orig_len = sc.bin.len;
        big = (uint8_t *)calloc(1, orig_len + extra);
        CHECK(big != NULL);
        memcpy(big, sc.bin.data, orig_len);
        {
            size_t p = orig_len + 16;
            const char *hex_url = "68747470733a2f2f68657863322e696e76616c6964"; /* https://hexc2.invalid */
            const char *pct_url = "https%3A%2F%2Furlc2.invalid%2Fapi";
            const char *rev_url = "2c/dilavni.ver//:sptth"; /* https://rev.invalid/c2 */
            memcpy(big + p, hex_url, strlen(hex_url) + 1); p += 64;
            memcpy(big + p, pct_url, strlen(pct_url) + 1); p += 64;
            memcpy(big + p, rev_url, strlen(rev_url) + 1); p += 64;
            put32le(big, p, 0x9e3779b9u);
        }
        f = fopen(tmp_path, "wb");
        CHECK(f != NULL);
        if (f) { fwrite(big, 1, orig_len + extra, f); fclose(f); }
        free(big);

        CHECK(scalpel_open_path(&sc, tmp_path));
        CHECK(scalpel_swarm_run_all(&sc) >= 8);
        CHECK(sc.swarm.decoded_iocs_done >= 3);
        CHECK(sc.swarm.overlay_size >= 64);

        /* Verify 64 MCP tools + all 6 new compound workflow tools + 2 new prompts */
        v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":60,\"method\":\"tools/list\"}");
        {
            const JsonVal *tools = json_obj_get(json_obj_get(v, "result"), "tools");
            CHECK(tools && tools->type == JSON_ARR && tools->u.arr.count >= 64);
        }
        json_free(v);
        v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":61,\"method\":\"tools/call\",\"params\":{\"name\":\"inspect_function_deep\",\"arguments\":{\"emulate\":true}}}");
        json_free(v);
        v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":62,\"method\":\"tools/call\",\"params\":{\"name\":\"find_magic_constants\",\"arguments\":{}}}");
        json_free(v);
        v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":63,\"method\":\"tools/call\",\"params\":{\"name\":\"diff_binary_regions\",\"arguments\":{\"off_a\":0,\"off_b\":16,\"length\":16}}}");
        json_free(v);
        v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":64,\"method\":\"tools/call\",\"params\":{\"name\":\"trace_data_xrefs_recursive\",\"arguments\":{\"va\":\"0x402000\",\"max_depth\":2}}}");
        json_free(v);
        v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":65,\"method\":\"tools/call\",\"params\":{\"name\":\"batch_annotate\",\"arguments\":{\"author\":\"wave2\",\"comments\":[{\"va\":\"0x401000\",\"text\":\"batch checked\"}],\"commit_message\":\"wave2 batch\"}}}");
        CHECK(sc.collab.chron.ncommits >= 3);
        json_free(v);
        v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":66,\"method\":\"tools/call\",\"params\":{\"name\":\"auto_analyze_overlay\",\"arguments\":{}}}");
        {
            const JsonVal *c = json_obj_get(json_obj_get(v, "result"), "content");
            const char *txt = (c && c->type == JSON_ARR && c->u.arr.count > 0) ? json_get_str(c->u.arr.items[0], "text", "") : "";
            CHECK(strstr(txt, "\"has_overlay\":true") != NULL);
        }
        json_free(v);
        v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":67,\"method\":\"tools/call\",\"params\":{\"name\":\"decode_data\",\"arguments\":{\"encoding\":\"url\",\"data\":\"https%3A%2F%2Fok.test\"}}}");
        {
            const JsonVal *c = json_obj_get(json_obj_get(v, "result"), "content");
            const char *txt = (c && c->type == JSON_ARR && c->u.arr.count > 0) ? json_get_str(c->u.arr.items[0], "text", "") : "";
            CHECK(strstr(txt, "https://ok.test") != NULL);
        }
        json_free(v);
        v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":68,\"method\":\"prompts/get\",\"params\":{\"name\":\"reverse-crypto-routine\"}}");
        json_free(v);
        v = mcp_call_ok(&sc, "{\"jsonrpc\":\"2.0\",\"id\":69,\"method\":\"prompts/get\",\"params\":{\"name\":\"inspect-overlay-and-payloads\"}}");
        json_free(v);

        scalpel_free(&sc);
        remove(tmp_path);
    }
}

int main(void) {
    /* keep recents persistence hermetic: suite-local file unless the
       caller already chose one */
    setenv("SCALPEL_RECENTS_FILE", "tests/.tmp_recents_suite.txt", 0);
    test_json_engine();
    test_intel_and_xrefs();
    test_chronicle_spacetime_vcs();
    test_multi_agent_and_mcp();
    test_emulator_and_autonomous_swarm();
    test_deep_autonomy_and_workflows();
    test_wave2_deep_capabilities();
    test_robustness_pass();
    test_deobf();
    test_deobf_fixes();
    test_cfg();
    test_parse();
    test_parse_hostile();
    test_parse_pe();
    test_parse_macho_full();
    test_parse_fat();
    test_disasm_x86();
    test_disasm_arm64();
    test_disasm_fixes();
    test_analysis();
    test_state_patch_save();
    test_workspace_replacement();
    test_workspace_saved_bytes();
    test_workspace_save_conflicts();
    test_state_bookmark_persist();
    test_state_undo();
    test_state_recents();
    test_state_follow();
    test_state_nav();
    remove("tests/.tmp_recents_suite.txt");
    printf("%s: %d checks, %d failures\n", failures ? "FAIL" : "PASS", checks, failures);
    return failures ? 1 : 0;
}
